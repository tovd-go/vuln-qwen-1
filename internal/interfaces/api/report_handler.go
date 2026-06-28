package api

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"vuln-glm-1/internal/application"
	"vuln-glm-1/internal/domain"
)

type ReportHandler struct {
	projectRepo domain.ProjectRepository
	taskRepo    domain.ScanTaskRepository
	workerRepo  domain.WorkerNodeRepository
	exportSvc   *application.ExportService
	reportSvc   *application.ReportService
}

func NewReportHandler(
	projectRepo domain.ProjectRepository,
	taskRepo domain.ScanTaskRepository,
	workerRepo domain.WorkerNodeRepository,
	exportSvc *application.ExportService,
	reportSvc *application.ReportService,
) *ReportHandler {
	return &ReportHandler{
		projectRepo: projectRepo,
		taskRepo:    taskRepo,
		workerRepo:  workerRepo,
		exportSvc:   exportSvc,
		reportSvc:   reportSvc,
	}
}

// ---------------------------------------------------------------------------
// Report Handlers
// ---------------------------------------------------------------------------

func (h *ReportHandler) GetProjectReports(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	baseDir := filepath.Join("/tmp/vuln-reports", id.String())
	toolDirs, err := os.ReadDir(baseDir)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"data": []interface{}{}})
		return
	}

	type ReportInfo struct {
		Tool      string    `json:"tool"`
		FileCount int       `json:"file_count"`
		TotalSize int64     `json:"total_size"`
		UpdatedAt time.Time `json:"updated_at"`
	}

	var reports []ReportInfo

	for _, toolDir := range toolDirs {
		if !toolDir.IsDir() {
			continue
		}

		rawDir := filepath.Join(baseDir, toolDir.Name(), "raw")
		files, err := os.ReadDir(rawDir)
		if err != nil {
			continue
		}

		var fileCount int
		var totalSize int64
		var latestMod time.Time

		for _, f := range files {
			if f.IsDir() {
				continue
			}
			info, err := f.Info()
			if err != nil {
				continue
			}
			fileCount++
			totalSize += info.Size()
			if info.ModTime().After(latestMod) {
				latestMod = info.ModTime()
			}
		}

		if fileCount > 0 {
			reports = append(reports, ReportInfo{
				Tool:      toolDir.Name(),
				FileCount: fileCount,
				TotalSize: totalSize,
				UpdatedAt: latestMod,
			})
		}
	}

	if reports == nil {
		reports = []ReportInfo{}
	}

	c.JSON(http.StatusOK, gin.H{"data": reports})
}

func (h *ReportHandler) GetProjectToolReport(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}
	tool := c.Param("tool")
	if tool == "" || strings.Contains(tool, "..") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tool name"})
		return
	}

	toolDir := filepath.Join("/tmp/vuln-reports", id.String(), tool)

	// Re-merge if merged.html is missing or older than raw files
	mergedPath := filepath.Join(toolDir, "merged.html")
	mergedInfo, mergedErr := os.Stat(mergedPath)
	if mergedErr != nil || needsRemerge(toolDir, mergedInfo) {
		mergeReportsForTool(toolDir)
	}

	// Try merged files in order of preference
	mergedFiles := []struct {
		name        string
		contentType string
	}{
		{"merged.html", "text/html; charset=utf-8"},
		{"merged.json", "application/json"},
		{"merged.txt", "text/plain; charset=utf-8"},
	}

	for _, mf := range mergedFiles {
		mergedPath := filepath.Join(toolDir, mf.name)
		if info, err := os.Stat(mergedPath); err == nil && !info.IsDir() {
			c.File(mergedPath)
			return
		}
	}

	// No merged file found — list raw files
	rawDir := filepath.Join(toolDir, "raw")
	entries, err := os.ReadDir(rawDir)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"data": []interface{}{}})
		return
	}

	type RawReport struct {
		TaskID    string    `json:"task_id"`
		Filename  string    `json:"filename"`
		Size      int64     `json:"size"`
		UpdatedAt time.Time `json:"updated_at"`
	}

	var rawReports []RawReport
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		name := e.Name()
		taskID := strings.TrimSuffix(name, filepath.Ext(name))
		rawReports = append(rawReports, RawReport{
			TaskID:    taskID,
			Filename:  name,
			Size:      info.Size(),
			UpdatedAt: info.ModTime(),
		})
	}

	if rawReports == nil {
		rawReports = []RawReport{}
	}

	c.JSON(http.StatusOK, gin.H{"data": rawReports})
}

func (h *ReportHandler) GetTaskReport(c *gin.Context) {
	idStr := c.Param("id")
	taskID := parseIDSafe(idStr)
	if taskID == uuid.Nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid task ID"})
		return
	}

	task, err := h.taskRepo.GetByID(c.Request.Context(), taskID)
	if err != nil {
		errorResponse(c, err)
		return
	}

	if task.ProjectID == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "task has no project"})
		return
	}

	projectID := task.ProjectID.String()
	toolName := task.ToolName
	if toolName == "" {
		toolName = domain.GetToolForTargets(task.Targets, task.ScanType)
	}

	rawDir := filepath.Join("/tmp/vuln-reports", projectID, toolName, "raw")
	entries, err := os.ReadDir(rawDir)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "no report found"})
		return
	}

	prefix := taskID.String() + "."
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasPrefix(e.Name(), prefix) {
			filePath := filepath.Join(rawDir, e.Name())
			c.File(filePath)
			return
		}
	}

	c.JSON(http.StatusNotFound, gin.H{"error": "no report found for task"})
}

func (h *ReportHandler) GetRawReportFile(c *gin.Context) {
	projectIDStr := c.Param("id")
	tool := c.Param("tool")
	filename := c.Param("filename")

	// Path traversal validation
	if strings.Contains(projectIDStr, "..") || strings.Contains(tool, "..") || strings.Contains(filename, "..") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid path"})
		return
	}

	// Validate projectID is a valid UUID
	if _, err := uuid.Parse(projectIDStr); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid project ID"})
		return
	}

	filePath := filepath.Join("/tmp/vuln-reports", projectIDStr, tool, "raw", filename)

	// Ensure resolved path is still under the reports base
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid path"})
		return
	}
	if !strings.HasPrefix(absPath, "/tmp/vuln-reports/") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "access denied"})
		return
	}

	if _, err := os.Stat(absPath); os.IsNotExist(err) {
		c.JSON(http.StatusNotFound, gin.H{"error": "file not found"})
		return
	}

	c.File(absPath)
}

func (h *ReportHandler) DownloadProjectReports(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	project, err := h.projectRepo.GetByID(c.Request.Context(), id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	baseDir := filepath.Join("/tmp/vuln-reports", id.String())
	if _, err := os.Stat(baseDir); os.IsNotExist(err) {
		c.JSON(http.StatusNotFound, gin.H{"error": "no reports found"})
		return
	}

	zipName := fmt.Sprintf("%s_reports.zip", strings.ReplaceAll(project.Name, " ", "_"))
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", zipName))
	c.Header("Content-Type", "application/zip")

	zw := zip.NewWriter(c.Writer)
	defer zw.Close()

	toolDirs, err := os.ReadDir(baseDir)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to read reports"})
		return
	}

	for _, toolDir := range toolDirs {
		if !toolDir.IsDir() {
			continue
		}
		toolPath := filepath.Join(baseDir, toolDir.Name())

		// Add merged files
		for _, merged := range []string{"merged.html", "merged.json", "merged.txt"} {
			mergedPath := filepath.Join(toolPath, merged)
			if info, err := os.Stat(mergedPath); err == nil && !info.IsDir() {
				data, err := os.ReadFile(mergedPath)
				if err != nil {
					continue
				}
				entry := fmt.Sprintf("%s/%s", toolDir.Name(), merged)
				f, err := zw.Create(entry)
				if err != nil {
					continue
				}
				f.Write(data)
			}
		}

		// Add raw files
		rawDir := filepath.Join(toolPath, "raw")
		rawEntries, err := os.ReadDir(rawDir)
		if err != nil {
			continue
		}
		for _, re := range rawEntries {
			if re.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(rawDir, re.Name()))
			if err != nil {
				continue
			}
			entry := fmt.Sprintf("%s/raw/%s", toolDir.Name(), re.Name())
			f, err := zw.Create(entry)
			if err != nil {
				continue
			}
			f.Write(data)
		}
	}
}

// ---------------------------------------------------------------------------
// Export Handlers
// ---------------------------------------------------------------------------

func (h *ReportHandler) CreateExport(c *gin.Context) {
	if h.exportSvc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "export service not available"})
		return
	}

	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		ResourceType string `json:"resource_type" binding:"required"`
		Format       string `json:"format"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	format := req.Format
	if format == "" {
		format = "xlsx"
	}

	ctx := c.Request.Context()

	switch req.ResourceType {
	case "assets":
		result, err := h.exportSvc.ExportAssets(ctx, tenantID, format)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusCreated, result)

	case "vulnerabilities":
		result, err := h.exportSvc.ExportVulnerabilities(ctx, tenantID, format)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusCreated, result)

	case "scans":
		result, err := h.exportSvc.ExportScanTasks(ctx, tenantID, format, h.taskRepo, h.workerRepo)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusCreated, result)

	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported resource_type, use: assets, vulnerabilities, scans"})
	}
}

func (h *ReportHandler) DownloadExport(c *gin.Context) {
	if h.exportSvc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "export service not available"})
		return
	}

	path := c.Query("path")
	if path == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "path required"})
		return
	}

	data, name, err := h.exportSvc.Download(path)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	c.Data(http.StatusOK, "application/octet-stream", data)
}

// ---------------------------------------------------------------------------
// Package-level report merge functions (used by worker_handler.go too)
// ---------------------------------------------------------------------------

// mergeFscanReports merges fscan text reports. Called from worker handler.
func mergeFscanReports(baseDir string) {
	mergeTextReports(baseDir)
}

// mergeReportsForTool detects report file types in raw/ and calls the
// appropriate merge function.
func mergeReportsForTool(baseDir string) {
	rawDir := filepath.Join(baseDir, "raw")
	entries, err := os.ReadDir(rawDir)
	if err != nil {
		return
	}

	hasHTML := false
	hasJSON := false
	hasTXT := false

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		switch {
		case strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".htm"):
			hasHTML = true
		case strings.HasSuffix(name, ".json"):
			hasJSON = true
		case strings.HasSuffix(name, ".txt"):
			hasTXT = true
		}
	}

	// JSON must be merged before HTML (HTML report reads merged.json for grouping)
	if hasJSON {
		mergeJSONReports(baseDir)
	}
	if hasHTML {
		mergeHTMLReports(baseDir)
	}
	if hasTXT {
		mergeTextReports(baseDir)
	}
}

// mergeTextReports reads all text files from raw/, deduplicates lines,
// and writes merged.txt.
func mergeTextReports(baseDir string) {
	rawDir := filepath.Join(baseDir, "raw")
	entries, err := os.ReadDir(rawDir)
	if err != nil {
		return
	}

	seen := map[string]bool{}
	var lines []string

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(rawDir, e.Name()))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !seen[line] {
				seen[line] = true
				lines = append(lines, line)
			}
		}
	}

	output := strings.Join(lines, "\n")
	os.WriteFile(filepath.Join(baseDir, "merged.txt"), []byte(output), 0644)
}

// mergeJSONReports reads all .json files from raw/, deduplicates lines,
// and writes merged.json.
func mergeJSONReports(baseDir string) {
	rawDir := filepath.Join(baseDir, "raw")
	entries, err := os.ReadDir(rawDir)
	if err != nil {
		return
	}

	seen := map[string]bool{}
	var lines []string

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(rawDir, e.Name()))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !seen[line] {
				seen[line] = true
				lines = append(lines, line)
			}
		}
	}

	output := strings.Join(lines, "\n")
	os.WriteFile(filepath.Join(baseDir, "merged.json"), []byte(output), 0644)
}

// mergeHTMLReports reads afrog JSON output from raw/, groups vulnerabilities
// by template, and generates a collapsed-by-default HTML report.
func mergeHTMLReports(baseDir string) {
	// Try to use merged JSON for structured grouping
	mergedJSONPath := filepath.Join(baseDir, "merged.json")
	if _, err := os.Stat(mergedJSONPath); err == nil {
		if generateGroupedReport(baseDir, mergedJSONPath) {
			return
		}
	}

	// Fallback: use raw JSON files directly
	rawDir := filepath.Join(baseDir, "raw")
	entries, err := os.ReadDir(rawDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		jsonPath := filepath.Join(rawDir, e.Name())
		if generateGroupedReport(baseDir, jsonPath) {
			return
		}
	}

	// Last resort: merge HTML files as before (concatenation)
	mergeHTMLFallback(baseDir)
}

// vulnEntry represents a single afrog finding
type vulnEntry struct {
	Target     string                 `json:"target"`
	FullTarget string                 `json:"fulltarget"`
	PocInfo    map[string]interface{} `json:"pocinfo"`
	PocResult  []struct {
		Request  string `json:"request"`
		Response string `json:"response"`
	} `json:"pocresult"`
}

// vulnGroup groups findings by vulnerability template
type vulnGroup struct {
	Name        string
	TemplateID  string
	Severity    string
	Findings    []vulnEntry
}

func generateGroupedReport(baseDir, jsonPath string) bool {
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		return false
	}

	// Parse JSON: afrog -ja produces JSON arrays, merged.json may have
	// multiple arrays (one per line) or JSONL objects
	var entries []vulnEntry
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			// JSON array on this line
			var arr []vulnEntry
			if err := json.Unmarshal([]byte(line), &arr); err == nil {
				entries = append(entries, arr...)
			}
		} else {
			// Single JSON object
			var entry vulnEntry
			if err := json.Unmarshal([]byte(line), &entry); err == nil {
				entries = append(entries, entry)
			}
		}
	}

	// Filter entries that have vulnerability info
	var valid []vulnEntry
	for _, e := range entries {
		if e.PocInfo != nil && e.PocInfo["id"] != nil {
			valid = append(valid, e)
		}
	}
	entries = valid

	if len(entries) == 0 {
		return false
	}

	// Group by template ID
	groupMap := make(map[string]*vulnGroup)
	for _, e := range entries {
		tid := getString(e.PocInfo, "id")
		if tid == "" {
			tid = "unknown"
		}
		g, ok := groupMap[tid]
		if !ok {
			g = &vulnGroup{
				Name:       getString(e.PocInfo, "infoname"),
				TemplateID: tid,
				Severity:   normalizeSeverity(getString(e.PocInfo, "infoseg")),
			}
			groupMap[tid] = g
		}
		g.Findings = append(g.Findings, e)
	}

	// Sort groups: critical first, then by count
	groups := make([]*vulnGroup, 0, len(groupMap))
	for _, g := range groupMap {
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool {
		si := severityOrder(groups[i].Severity)
		sj := severityOrder(groups[j].Severity)
		if si != sj {
			return si < sj
		}
		return len(groups[i].Findings) > len(groups[j].Findings)
	})

	// Count severities
	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, g := range groups {
		counts[g.Severity] += len(g.Findings)
	}

	// Generate HTML
	var sb strings.Builder
	writeReportHeader(&sb, len(entries), len(groups), counts)

	for _, g := range groups {
		writeVulnGroup(&sb, g)
	}

	sb.WriteString("</div>\n</body>\n</html>")

	os.WriteFile(filepath.Join(baseDir, "merged.html"), []byte(sb.String()), 0644)
	return true
}

func writeReportHeader(sb *strings.Builder, totalVulns, totalGroups int, counts map[string]int) {
	sb.WriteString(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Vulnerability Report</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { background: #0f0f1a; color: #e0e0e0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace; padding: 20px; line-height: 1.6; }
.container { max-width: 1200px; margin: 0 auto; }
h1 { color: #00d4ff; margin-bottom: 20px; font-size: 1.8em; border-bottom: 2px solid #00d4ff33; padding-bottom: 10px; }
.summary { display: flex; gap: 12px; margin-bottom: 24px; flex-wrap: wrap; }
.summary-card { padding: 12px 20px; border-radius: 8px; text-align: center; min-width: 100px; }
.summary-card .num { font-size: 1.8em; font-weight: bold; display: block; }
.summary-card .label { font-size: 0.85em; opacity: 0.8; }
.sev-critical { background: #dc262633; border: 1px solid #dc2626; color: #fca5a5; }
.sev-high { background: #ea580c33; border: 1px solid #ea580c; color: #fdba74; }
.sev-medium { background: #ca8a0433; border: 1px solid #ca8a04; color: #fde047; }
.sev-low { background: #2563eb33; border: 1px solid #2563eb; color: #93c5fd; }
.sev-info { background: #6b728033; border: 1px solid #6b7280; color: #d1d5db; }
.sev-total { background: #1e1e3a; border: 1px solid #444; color: #e0e0e0; }

details.vuln-group { margin-bottom: 16px; background: #1a1a2e; border: 1px solid #2a2a4a; border-radius: 8px; overflow: hidden; }
details.vuln-group > summary { padding: 14px 20px; cursor: pointer; font-weight: 600; font-size: 1.05em; display: flex; align-items: center; gap: 12px; user-select: none; background: #16213e; transition: background 0.2s; }
details.vuln-group > summary:hover { background: #1a2940; }
details.vuln-group > summary::marker { content: ''; }
details.vuln-group > summary::-webkit-details-marker { display: none; }
details.vuln-group > summary::before { content: '▶'; font-size: 0.7em; transition: transform 0.2s; display: inline-block; }
details.vuln-group[open] > summary::before { transform: rotate(90deg); }
.badge { padding: 2px 10px; border-radius: 4px; font-size: 0.8em; font-weight: 700; text-transform: uppercase; }
.badge-critical { background: #dc2626; color: white; }
.badge-high { background: #ea580c; color: white; }
.badge-medium { background: #ca8a04; color: #1a1a2e; }
.badge-low { background: #2563eb; color: white; }
.badge-info { background: #6b7280; color: white; }
.count-badge { margin-left: auto; background: #333; color: #aaa; padding: 2px 10px; border-radius: 10px; font-size: 0.85em; }

.findings-body { padding: 0 20px 16px; }
.finding { margin-top: 12px; background: #12121f; border: 1px solid #2a2a4a; border-radius: 6px; padding: 12px 16px; }
.finding-target { color: #00d4ff; font-family: monospace; word-break: break-all; font-size: 0.95em; margin-bottom: 8px; }
.finding-target a { color: #00d4ff; text-decoration: none; }
.finding-target a:hover { text-decoration: underline; }

details.proof { margin-top: 8px; }
details.proof > summary { cursor: pointer; color: #888; font-size: 0.9em; padding: 4px 0; }
details.proof > summary:hover { color: #bbb; }
pre { background: #0a0a14; border: 1px solid #2a2a4a; border-radius: 4px; padding: 12px; overflow-x: auto; font-size: 0.82em; line-height: 1.5; max-height: 400px; overflow-y: auto; white-space: pre-wrap; word-break: break-all; color: #a8d8a8; }
</style>
</head>
<body>
<div class="container">
<h1>Vulnerability Scan Report</h1>
<div class="summary">
  <div class="summary-card sev-total"><span class="num">`)
	sb.WriteString(fmt.Sprintf("%d", totalVulns))
	sb.WriteString(`</span><span class="label">Total</span></div>
  <div class="summary-card sev-critical"><span class="num">`)
	sb.WriteString(fmt.Sprintf("%d", counts["critical"]))
	sb.WriteString(`</span><span class="label">Critical</span></div>
  <div class="summary-card sev-high"><span class="num">`)
	sb.WriteString(fmt.Sprintf("%d", counts["high"]))
	sb.WriteString(`</span><span class="label">High</span></div>
  <div class="summary-card sev-medium"><span class="num">`)
	sb.WriteString(fmt.Sprintf("%d", counts["medium"]))
	sb.WriteString(`</span><span class="label">Medium</span></div>
  <div class="summary-card sev-low"><span class="num">`)
	sb.WriteString(fmt.Sprintf("%d", counts["low"]))
	sb.WriteString(`</span><span class="label">Low</span></div>
  <div class="summary-card sev-info"><span class="num">`)
	sb.WriteString(fmt.Sprintf("%d", counts["info"]))
	sb.WriteString(`</span><span class="label">Info</span></div>
</div>
`)
}

func writeVulnGroup(sb *strings.Builder, g *vulnGroup) {
	name := g.Name
	if name == "" {
		name = g.TemplateID
	}

	sb.WriteString(fmt.Sprintf(`<details class="vuln-group">
<summary>
  <span class="badge badge-%s">%s</span>
  <span>%s</span>
  <span class="count-badge">%d 个目标</span>
</summary>
<div class="findings-body">
`, html.EscapeString(g.Severity), html.EscapeString(strings.ToUpper(g.Severity)), html.EscapeString(name), len(g.Findings)))

	for _, f := range g.Findings {
		target := f.FullTarget
		if target == "" {
			target = f.Target
		}

		sb.WriteString(fmt.Sprintf(`<div class="finding">
  <div class="finding-target"><a href="%s" target="_blank" rel="noopener">%s</a></div>
`, html.EscapeString(target), html.EscapeString(target)))

		// Show proof (request/response) if available
		if len(f.PocResult) > 0 {
			req := f.PocResult[0].Request
			resp := f.PocResult[0].Response

			if req != "" {
				sb.WriteString(`  <details class="proof"><summary>Request</summary>
`)
				sb.WriteString(fmt.Sprintf("    <pre>%s</pre>\n  </details>\n", html.EscapeString(truncate(req, 3000))))
			}
			if resp != "" {
				sb.WriteString(`  <details class="proof"><summary>Response</summary>
`)
				sb.WriteString(fmt.Sprintf("    <pre>%s</pre>\n  </details>\n", html.EscapeString(truncate(resp, 3000))))
			}
		}

		sb.WriteString("</div>\n")
	}

	sb.WriteString("</div>\n</details>\n")
}

func mergeHTMLFallback(baseDir string) {
	rawDir := filepath.Join(baseDir, "raw")
	entries, err := os.ReadDir(rawDir)
	if err != nil {
		return
	}
	var bodies []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if !strings.HasSuffix(name, ".html") && !strings.HasSuffix(name, ".htm") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(rawDir, e.Name()))
		if err != nil {
			continue
		}
		content := string(data)
		lower := strings.ToLower(content)
		bodyStart := strings.Index(lower, "<body")
		bodyEnd := strings.Index(lower, "</body>")
		if bodyStart >= 0 && bodyEnd > bodyStart {
			tagEnd := strings.Index(content[bodyStart:], ">")
			if tagEnd >= 0 {
				body := content[bodyStart+tagEnd+1 : bodyEnd]
				bodies = append(bodies, strings.TrimSpace(body))
			}
		} else {
			bodies = append(bodies, content)
		}
	}
	var sb strings.Builder
	sb.WriteString("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Merged Report</title></head><body>")
	for i, body := range bodies {
		if i > 0 {
			sb.WriteString("<hr>")
		}
		sb.WriteString(body)
	}
	sb.WriteString("</body></html>")
	os.WriteFile(filepath.Join(baseDir, "merged.html"), []byte(sb.String()), 0644)
}

func getString(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func normalizeSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "critical", "high", "medium", "low", "info":
		return s
	case "unknown":
		return "low"
	default:
		return "info"
	}
}

func severityOrder(s string) int {
	switch s {
	case "critical":
		return 1
	case "high":
		return 2
	case "medium":
		return 3
	case "low":
		return 4
	case "info":
		return 5
	default:
		return 6
	}
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "\n... (truncated)"
}

// needsRemerge checks if any raw file is newer than the merged file.
func needsRemerge(toolDir string, mergedInfo os.FileInfo) bool {
	if mergedInfo == nil {
		return true
	}
	rawDir := filepath.Join(toolDir, "raw")
	entries, err := os.ReadDir(rawDir)
	if err != nil {
		return false
	}
	mergedTime := mergedInfo.ModTime()
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(mergedTime) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Report Template CRUD
// ---------------------------------------------------------------------------

func (h *ReportHandler) ListTemplates(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	filter := domain.ReportTemplateFilter{TenantID: tenantID}
	if f := c.Query("format"); f != "" {
		filter.Format = &f
	}

	templates, total, err := h.reportSvc.ListTemplates(c.Request.Context(), filter)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": templates, "total": total})
}

func (h *ReportHandler) GetTemplate(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	tmpl, err := h.reportSvc.GetTemplate(c.Request.Context(), tenantID, id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, tmpl)
}

func (h *ReportHandler) CreateTemplate(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		Name        string `json:"name" binding:"required"`
		Description string `json:"description"`
		Format      string `json:"format"`
		Template    string `json:"template" binding:"required"`
		IsDefault   bool   `json:"is_default"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tmpl := &domain.ReportTemplate{
		TenantID:    tenantID,
		Name:        req.Name,
		Description: req.Description,
		Format:      req.Format,
		Template:    req.Template,
		IsDefault:   req.IsDefault,
	}

	if err := h.reportSvc.CreateTemplate(c.Request.Context(), tmpl); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusCreated, tmpl)
}

func (h *ReportHandler) UpdateTemplate(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Format      string `json:"format"`
		Template    string `json:"template"`
		IsDefault   bool   `json:"is_default"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tmpl := &domain.ReportTemplate{
		Name:        req.Name,
		Description: req.Description,
		Format:      req.Format,
		Template:    req.Template,
		IsDefault:   req.IsDefault,
	}

	if err := h.reportSvc.UpdateTemplate(c.Request.Context(), tenantID, id, tmpl); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "template updated"})
}

func (h *ReportHandler) DeleteTemplate(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	if err := h.reportSvc.DeleteTemplate(c.Request.Context(), tenantID, id); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "template deleted"})
}

func (h *ReportHandler) GenerateCustomReport(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		TemplateID string `json:"template_id" binding:"required"`
		ProjectID  string `json:"project_id"`
		ScanTaskID string `json:"scan_task_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	templateID, err := uuid.Parse(req.TemplateID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid template_id"})
		return
	}

	filter := domain.VulnerabilityFilter{Limit: 10000}
	if req.ScanTaskID != "" {
		if taskID, err := uuid.Parse(req.ScanTaskID); err == nil {
			filter.ScanTaskID = &taskID
		}
	}

	content, contentType, err := h.reportSvc.Generate(c.Request.Context(), tenantID, templateID, filter)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.Header("Content-Type", contentType)
	c.Header("Content-Disposition", "attachment; filename=report")
	c.Data(http.StatusOK, contentType, content)
}
