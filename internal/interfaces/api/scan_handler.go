package api

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/master"
)

type ScanHandler struct {
	taskRepo     domain.ScanTaskRepository
	toolRepo     domain.ToolRepository
	workerRepo   domain.WorkerNodeRepository
	scheduler    *master.Scheduler
	pipelineOrch *master.PipelineOrchestrator
}

func NewScanHandler(
	taskRepo domain.ScanTaskRepository,
	toolRepo domain.ToolRepository,
	workerRepo domain.WorkerNodeRepository,
	scheduler *master.Scheduler,
	pipelineOrch *master.PipelineOrchestrator,
) *ScanHandler {
	return &ScanHandler{
		taskRepo:     taskRepo,
		toolRepo:     toolRepo,
		workerRepo:   workerRepo,
		scheduler:    scheduler,
		pipelineOrch: pipelineOrch,
	}
}

// ---------------------------------------------------------------------------
// Scan Task Handlers
// ---------------------------------------------------------------------------

func (h *ScanHandler) ListScanTasks(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	filter := domain.ScanTaskFilter{
		TenantID: tenantID,
	}

	if status := c.Query("status"); status != "" {
		s := domain.ScanTaskStatus(status)
		filter.Status = &s
	}
	if scanType := c.Query("type"); scanType != "" {
		st := domain.ScanType(scanType)
		filter.ScanType = &st
	}
	if projectID := c.Query("project_id"); projectID != "" {
		pid, err := uuid.Parse(projectID)
		if err == nil {
			filter.ProjectID = &pid
		}
	}

	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	if limit > 500 {
		limit = 500
	}
	if limit < 1 {
		limit = 50
	}
	filter.Limit = limit

	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	if offset < 0 {
		offset = 0
	}
	filter.Offset = offset

	tasks, total, err := h.taskRepo.List(c.Request.Context(), filter)
	if err != nil {
		errorResponse(c, err)
		return
	}

	// Build worker name enrichment map
	workerIDs := map[uuid.UUID]bool{}
	for _, t := range tasks {
		if t.WorkerNodeID != nil {
			workerIDs[*t.WorkerNodeID] = true
		}
	}

	workerNames := map[string]string{}
	if len(workerIDs) > 0 {
		workers, _, _ := h.workerRepo.List(c.Request.Context(), domain.WorkerNodeFilter{Limit: 1000})
		for _, w := range workers {
			workerNames[w.ID.String()] = w.Name
		}
	}

	type scanTaskWithWorker struct {
		*domain.ScanTask
		WorkerName string `json:"worker_name"`
	}

	result := make([]scanTaskWithWorker, 0, len(tasks))
	for _, t := range tasks {
		wn := ""
		if t.WorkerNodeID != nil {
			wn = workerNames[t.WorkerNodeID.String()]
		}
		result = append(result, scanTaskWithWorker{ScanTask: t, WorkerName: wn})
	}

	c.JSON(http.StatusOK, gin.H{
		"data":   result,
		"total":  total,
		"limit":  filter.Limit,
		"offset": filter.Offset,
	})
}

func (h *ScanHandler) CreateScanTask(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		Name      string                 `json:"name" binding:"required"`
		ScanType  string                 `json:"scan_type" binding:"required"`
		Targets   []string               `json:"targets" binding:"required,min=1"`
		Priority  int                    `json:"priority"`
		ToolID    string                 `json:"tool_id"`
		ToolName  string                 `json:"tool_name"`
		Config    map[string]interface{} `json:"config"`
		ProjectID string                 `json:"project_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.Targets) > 100000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "too many targets, max 100000"})
		return
	}

	// Validate and expand targets
	var expandedTargets []string
	for _, t := range req.Targets {
		t = strings.TrimSpace(t)
		if t == "" || len(t) > 512 {
			continue
		}
		if strings.Contains(t, "/") && !strings.HasPrefix(t, "http") {
			ips, err := expandCIDR(t)
			if err == nil {
				expandedTargets = append(expandedTargets, ips...)
				continue
			}
		}
		expandedTargets = append(expandedTargets, t)
	}

	if len(expandedTargets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no valid targets"})
		return
	}

	if len(expandedTargets) > 65536 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "too many targets after expansion, max 65536"})
		return
	}

	scanType := domain.ScanType(req.ScanType)

	applyConfig := func(task *domain.ScanTask) {
		if req.Config != nil {
			if v, ok := req.Config["timeout"]; ok {
				if timeout, ok := v.(float64); ok {
					task.Config.Timeout = int(timeout)
				}
			}
			if v, ok := req.Config["rate_limit"]; ok {
				if rl, ok := v.(float64); ok {
					task.Config.RateLimit = int(rl)
				}
			}
			if v, ok := req.Config["concurrency"]; ok {
				if conc, ok := v.(float64); ok {
					task.Config.Concurrency = int(conc)
				}
			}
			if v, ok := req.Config["ports"]; ok {
				if ports, ok := v.(string); ok {
					task.Config.Ports = ports
				}
			}
			if v, ok := req.Config["tags"]; ok {
				if tags, ok := v.([]interface{}); ok {
					for _, tag := range tags {
						if s, ok := tag.(string); ok {
							task.Config.Tags = append(task.Config.Tags, s)
						}
					}
				}
			}
			if v, ok := req.Config["custom_args"]; ok {
				if args, ok := v.(map[string]interface{}); ok {
					task.Config.CustomArgs = args
				}
			}
		}
		if req.Priority > 0 {
			task.Priority = req.Priority
		}
	}

	chunkSize := 1

	insertBatch := 200
	var allTasks []*domain.ScanTask

	for i := 0; i < len(expandedTargets); i += chunkSize {
		end := i + chunkSize
		if end > len(expandedTargets) {
			end = len(expandedTargets)
		}
		chunk := expandedTargets[i:end]

		var toolNames []string

		if req.ToolName != "" {
			toolNames = []string{req.ToolName}
		} else if req.ToolID != "" {
			toolUUID, err := uuid.Parse(req.ToolID)
			if err == nil {
				tool, err := h.toolRepo.GetByID(c.Request.Context(), toolUUID)
				if err == nil && tool != nil {
					toolNames = []string{tool.Name}
				}
			}
			if len(toolNames) == 0 {
				toolNames = []string{domain.GetToolForTargets(chunk, scanType)}
			}
		} else {
			toolNames = []string{domain.GetToolForTargets(chunk, scanType)}
		}

		for _, toolName := range toolNames {
			taskName := req.Name
			if len(expandedTargets) > 1 {
				taskName = fmt.Sprintf("%s [%d]", req.Name, i/chunkSize+1)
			}
			if len(toolNames) > 1 {
				taskName = fmt.Sprintf("%s (%s)", taskName, toolName)
			}

			task := domain.NewScanTask(tenantID, taskName, scanType, chunk)
			task.ToolName = toolName
			applyConfig(task)

			if req.ProjectID != "" {
				pid, err := uuid.Parse(req.ProjectID)
				if err == nil {
					task.ProjectID = &pid
				}
			}

			allTasks = append(allTasks, task)
		}
	}

	totalCreated := 0
	for i := 0; i < len(allTasks); i += insertBatch {
		end := i + insertBatch
		if end > len(allTasks) {
			end = len(allTasks)
		}
		batch := allTasks[i:end]
		n, err := h.taskRepo.BatchCreate(c.Request.Context(), batch)
		if err != nil {
			log.Printf("Failed to batch create tasks: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create tasks"})
			return
		}
		totalCreated += n
	}

	c.JSON(http.StatusCreated, gin.H{
		"message":       "scan tasks created",
		"total_targets": len(expandedTargets),
		"tasks_created": totalCreated,
	})
}

func (h *ScanHandler) GetScanTask(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	task, err := h.taskRepo.GetByID(c.Request.Context(), id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}
	if task.TenantID != tenantID {
		c.JSON(http.StatusForbidden, gin.H{"error": "permission denied"})
		return
	}

	c.JSON(http.StatusOK, task)
}

func (h *ScanHandler) CancelScanTask(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantID := c.GetString("tenant_id")

	task, err := h.taskRepo.GetByID(c.Request.Context(), id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	if task.TenantID.String() != tenantID {
		c.JSON(http.StatusForbidden, gin.H{"error": "permission denied"})
		return
	}

	if err := h.taskRepo.CancelTask(c.Request.Context(), id); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "task cancelled"})
}

func (h *ScanHandler) DeleteScanTask(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantID := c.GetString("tenant_id")

	task, err := h.taskRepo.GetByID(c.Request.Context(), id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	if task.TenantID.String() != tenantID {
		c.JSON(http.StatusForbidden, gin.H{"error": "permission denied"})
		return
	}

	// If task is running and has a worker, cancel it first
	if task.Status == domain.ScanStatusRunning && task.WorkerNodeID != nil {
		_ = h.taskRepo.CancelTask(c.Request.Context(), id)
	}

	if err := h.taskRepo.Delete(c.Request.Context(), id); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "task deleted"})
}

func (h *ScanHandler) DeleteAllScanTasks(c *gin.Context) {
	tenantID := c.GetString("tenant_id")
	if tenantID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid tenant context"})
		return
	}

	tid, err := uuid.Parse(tenantID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid tenant context"})
		return
	}

	status := c.Query("status")

	deleted, err := h.taskRepo.DeleteAllByTenantID(c.Request.Context(), tid, status)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "tasks deleted",
		"deleted": deleted,
	})
}

func (h *ScanHandler) BatchCreateScanTasks(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		Targets    []string `json:"targets" binding:"required,min=1"`
		ScanTypes  []string `json:"scan_types" binding:"required,min=1"`
		NamePrefix string   `json:"name_prefix"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.Targets) > 1000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "too many targets, max 1000"})
		return
	}

	// Validate and expand targets
	var expandedTargets []string
	for _, t := range req.Targets {
		t = strings.TrimSpace(t)
		if t == "" || len(t) > 512 {
			continue
		}
		if strings.Contains(t, "/") && !strings.HasPrefix(t, "http") {
			ips, err := expandCIDR(t)
			if err == nil {
				expandedTargets = append(expandedTargets, ips...)
				continue
			}
		}
		expandedTargets = append(expandedTargets, t)
	}

	if len(expandedTargets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no valid targets"})
		return
	}

	chunkSize := 1
	prefix := coalesce(req.NamePrefix, "batch-scan")

	var allTasks []*domain.ScanTask

	for _, st := range req.ScanTypes {
		scanType := domain.ScanType(st)

		for i := 0; i < len(expandedTargets); i += chunkSize {
			end := i + chunkSize
			if end > len(expandedTargets) {
				end = len(expandedTargets)
			}
			chunk := expandedTargets[i:end]

			toolName := domain.GetToolForTargets(chunk, scanType)

			taskName := fmt.Sprintf("%s [%s] [%d]", prefix, st, i/chunkSize+1)

			task := domain.NewScanTask(tenantID, taskName, scanType, chunk)
			task.ToolName = toolName
			allTasks = append(allTasks, task)
		}
	}

	totalCreated := 0
	if len(allTasks) > 0 {
		n, err := h.taskRepo.BatchCreate(c.Request.Context(), allTasks)
		if err != nil {
			log.Printf("Failed to batch create tasks: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create tasks"})
			return
		}
		totalCreated = n
	}

	c.JSON(http.StatusCreated, gin.H{
		"created":     totalCreated,
		"targets":     len(expandedTargets),
		"scan_types":  len(req.ScanTypes),
	})
}

func (h *ScanHandler) CreateSmartScan(c *gin.Context) {
	if h.pipelineOrch == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "pipeline orchestrator not available"})
		return
	}

	var req struct {
		Name    string                `json:"name"`
		Targets []string              `json:"targets"`
		Config  domain.PipelineConfig `json:"config"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.Targets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "targets required"})
		return
	}

	cfg := req.Config
	if cfg.Timeout == 0 {
		cfg.Timeout = 1800
	}

	tenantIDVal, _ := c.Get("tenant_id")
	tenantIDStr, ok := tenantIDVal.(string)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid tenant context"})
		return
	}
	tenantID, err := uuid.Parse(tenantIDStr)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid tenant context"})
		return
	}

	name := coalesce(req.Name, "smart-scan")

	pipelines, err := h.pipelineOrch.CreatePipelines(c.Request.Context(), tenantID, name, req.Targets, cfg)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"pipelines":         pipelines,
		"pipelines_created": len(pipelines),
	})
}

// ---------------------------------------------------------------------------
// Tool Handlers
// ---------------------------------------------------------------------------

func (h *ScanHandler) ListTools(c *gin.Context) {
	tools, err := h.toolRepo.List(c.Request.Context())
	if err != nil {
		errorResponse(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": tools})
}

func (h *ScanHandler) CreateTool(c *gin.Context) {
	var req struct {
		Name         string                 `json:"name" binding:"required"`
		DisplayName  string                 `json:"display_name" binding:"required"`
		Category     string                 `json:"category" binding:"required"`
		ExecTemplate string                 `json:"exec_template" binding:"required"`
		OutputType   string                 `json:"output_type" binding:"required"`
		OutputParser string                 `json:"output_parser"`
		DefaultArgs  map[string]interface{} `json:"default_args"`
		Description  string                 `json:"description"`
		Version      string                 `json:"version"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Check duplicate name
	existing, _ := h.toolRepo.GetByName(c.Request.Context(), req.Name)
	if existing != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "tool with this name already exists"})
		return
	}

	tool := &domain.Tool{
		ID:           uuid.New(),
		Name:         req.Name,
		DisplayName:  req.DisplayName,
		Category:     domain.ToolCategory(req.Category),
		ExecTemplate: req.ExecTemplate,
		OutputType:   domain.ToolOutputType(req.OutputType),
		OutputParser: req.OutputParser,
		DefaultArgs:  req.DefaultArgs,
		Description:  req.Description,
		Version:      req.Version,
		IsBuiltin:    false,
		Enabled:      true,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}

	if err := h.toolRepo.Create(c.Request.Context(), tool); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusCreated, tool)
}

func (h *ScanHandler) UpdateTool(c *gin.Context) {
	toolID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tool ID"})
		return
	}

	tool, err := h.toolRepo.GetByID(c.Request.Context(), toolID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "tool not found"})
		return
	}

	if tool.IsBuiltin {
		// Builtin tools: only allow updating a subset of fields
		var req struct {
			ExecTemplate *string                `json:"exec_template"`
			DefaultArgs  map[string]interface{} `json:"default_args"`
			Enabled      *bool                  `json:"enabled"`
			DisplayName  *string                `json:"display_name"`
			Description  *string                `json:"description"`
			Version      *string                `json:"version"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if req.ExecTemplate != nil {
			tool.ExecTemplate = *req.ExecTemplate
		}
		if req.DefaultArgs != nil {
			tool.DefaultArgs = req.DefaultArgs
		}
		if req.Enabled != nil {
			tool.Enabled = *req.Enabled
		}
		if req.DisplayName != nil {
			tool.DisplayName = *req.DisplayName
		}
		if req.Description != nil {
			tool.Description = *req.Description
		}
		if req.Version != nil {
			tool.Version = *req.Version
		}
	} else {
		// Custom tools: allow updating all fields
		var req struct {
			DisplayName  *string                `json:"display_name"`
			Category     *string                `json:"category"`
			ExecTemplate *string                `json:"exec_template"`
			OutputType   *string                `json:"output_type"`
			OutputParser *string                `json:"output_parser"`
			DefaultArgs  map[string]interface{} `json:"default_args"`
			Description  *string                `json:"description"`
			Enabled      *bool                  `json:"enabled"`
			Version      *string                `json:"version"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if req.DisplayName != nil {
			tool.DisplayName = *req.DisplayName
		}
		if req.Category != nil {
			tool.Category = domain.ToolCategory(*req.Category)
		}
		if req.ExecTemplate != nil {
			tool.ExecTemplate = *req.ExecTemplate
		}
		if req.OutputType != nil {
			tool.OutputType = domain.ToolOutputType(*req.OutputType)
		}
		if req.OutputParser != nil {
			tool.OutputParser = *req.OutputParser
		}
		if req.DefaultArgs != nil {
			tool.DefaultArgs = req.DefaultArgs
		}
		if req.Description != nil {
			tool.Description = *req.Description
		}
		if req.Enabled != nil {
			tool.Enabled = *req.Enabled
		}
		if req.Version != nil {
			tool.Version = *req.Version
		}
	}

	tool.UpdatedAt = time.Now()

	if err := h.toolRepo.Update(c.Request.Context(), tool); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, tool)
}

func (h *ScanHandler) DeleteTool(c *gin.Context) {
	toolID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tool ID"})
		return
	}

	if err := h.toolRepo.Delete(c.Request.Context(), toolID); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "tool deleted"})
}
