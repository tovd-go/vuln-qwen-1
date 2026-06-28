package worker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/infrastructure/config"
	"vuln-glm-1/internal/master"
	"vuln-glm-1/internal/toolkit"
)

type Agent struct {
	cfg         *config.WorkerConfig
	client      *http.Client
	executor    *toolkit.Executor
	nodeID      uuid.UUID
	running     bool
	mu          sync.RWMutex
	taskSem       chan struct{}
	serverURLFile string
}

type WorkerAPIClient struct {
	baseURL string
	secret  string
	client  *http.Client
}

func NewAgent(cfg *config.WorkerConfig) (*Agent, error) {
	exec := toolkit.NewExecutor("")

	toolPaths := map[string]string{
		"fscan": filepath.Join(cfg.ToolsDir, "fscan"),
		"afrog": filepath.Join(cfg.ToolsDir, "afrog"),
	}

	for name, path := range toolPaths {
		if _, err := os.Stat(path); err == nil {
			exec.RegisterToolPath(name, path)
		}
	}

	return &Agent{
		cfg:      cfg,
		client:   &http.Client{Timeout: 30 * time.Second},
		executor: exec,
		taskSem:  make(chan struct{}, cfg.MaxConcurrent),
	}, nil
}

func (a *Agent) Start(ctx context.Context) error {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return fmt.Errorf("agent is already running")
	}
	a.running = true
	a.mu.Unlock()

	if err := os.MkdirAll(a.cfg.WorkDir, 0755); err != nil {
		return fmt.Errorf("failed to create work directory: %w", err)
	}

	tools := a.detectTools()

	// Ensure unique name: append hostname suffix if multiple workers share the same base name
	workerName := a.cfg.Name
	if hostname, err := os.Hostname(); err == nil && hostname != "" {
		workerName = a.cfg.Name + "-" + hostname
	}

	req := &master.RegisterRequest{
		Name:           workerName,
		IP:             a.getPublicIP(),
		OSVersion:      runtime.GOOS + "/" + runtime.GOARCH,
		AvailableTools: tools,
		MaxConcurrent:  a.cfg.MaxConcurrent,
	}

	resp, err := a.apiCall("POST", "/api/v1/workers/register", req, nil)
	if err != nil {
		return fmt.Errorf("failed to register: %w", err)
	}
	defer resp.Body.Close()

	var node domain.WorkerNode
	if err := json.NewDecoder(resp.Body).Decode(&node); err != nil {
		return fmt.Errorf("failed to decode registration response: %w", err)
	}

	a.nodeID = node.ID
	log.Printf("Worker registered: %s (ID: %s)", node.Name, node.ID)

	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		a.heartbeatLoop(ctx)
	}()

	go func() {
		defer wg.Done()
		a.taskLoop(ctx)
	}()

	go func() {
		defer wg.Done()
		a.commandLoop(ctx)
	}()

	go func() {
		defer wg.Done()
		a.serverURLWatchLoop(ctx)
	}()

	wg.Wait()
	return nil
}

func (a *Agent) commandLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.pollAndExecCommand(ctx)
		}
	}
}

func (a *Agent) pollAndExecCommand(ctx context.Context) {
	resp, err := a.apiCall("POST", fmt.Sprintf("/api/v1/workers/commands/poll?node_id=%s", a.nodeID), nil, nil)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return
	}

	var cmd struct {
		ID      string `json:"id"`
		Command string `json:"command"`
		Timeout int    `json:"timeout"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&cmd); err != nil || cmd.ID == "" {
		return
	}

	timeout := time.Duration(cmd.Timeout) * time.Second
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	exec := exec.CommandContext(cmdCtx, "sh", "-c", cmd.Command)
	var stdout, stderr bytes.Buffer
	exec.Stdout = &stdout
	exec.Stderr = &stderr
	err = exec.Run()

	output := stdout.String()
	if stderr.Len() > 0 {
		output += "\n" + stderr.String()
	}

	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}

	a.apiCall("POST", fmt.Sprintf("/api/v1/workers/commands/%s/result", cmd.ID), map[string]interface{}{
		"node_id": a.nodeID.String(),
		"output":  output,
		"error":   errMsg,
	}, nil)
}

func (a *Agent) serverURLWatchLoop(ctx context.Context) {
	if a.serverURLFile == "" {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.checkServerURLFile()
		}
	}
}

func (a *Agent) checkServerURLFile() {
	data, err := os.ReadFile(a.serverURLFile)
	if err != nil {
		return
	}
	newURL := strings.TrimSpace(string(data))
	if newURL != "" && newURL != a.cfg.ServerURL {
		log.Printf("[Worker] Server URL updated: %s -> %s", a.cfg.ServerURL, newURL)
		a.cfg.ServerURL = newURL
	}
}

func (a *Agent) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.running {
		return
	}

	a.running = false

	resp, err := a.apiCall("POST", fmt.Sprintf("/api/v1/workers/%s/deregister", a.nodeID), nil, nil)
	if err == nil {
		resp.Body.Close()
	}

	log.Println("Worker stopped")
}

func (a *Agent) detectTools() []string {
	supportedTools := []string{"fscan", "afrog"}

	var found []string
	for _, name := range supportedTools {
		if a.findTool(name, nil) {
			found = append(found, name)
		}
	}

	if len(found) == 0 {
		log.Printf("WARNING: No scanning tools found (fscan/afrog), worker will not be able to claim tasks")
		return supportedTools
	}
	log.Printf("Detected tools on disk: %v", found)
	return found
}

func (a *Agent) findTool(name string, alts []string) bool {
	candidates := []string{name}
	candidates = append(candidates, alts...)
	// Prefer tools dir over PATH
	for _, c := range candidates {
		if _, err := os.Stat(filepath.Join(a.cfg.ToolsDir, c)); err == nil {
			a.executor.RegisterToolPath(name, filepath.Join(a.cfg.ToolsDir, c))
			return true
		}
	}
	// Fall back to PATH
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			a.executor.RegisterToolPath(name, p)
			return true
		}
	}
	return false
}

func (a *Agent) getPublicIP() string {
	// 1. Try cloud metadata (Tencent Cloud)
	if ip := a.fetchURL("http://metadata.tencentyun.com/latest/meta-data/public-ipv4", 2*time.Second); ip != "" {
		return ip
	}
	// 2. Try Tencent private IP
	if ip := a.fetchURL("http://metadata.tencentyun.com/latest/meta-data/local-ipv4", 2*time.Second); ip != "" {
		return ip
	}
	// 3. Public IP services
	for _, url := range []string{
		"http://ip.sb",
		"http://ifconfig.me",
		"http://api.ipify.org",
	} {
		if ip := a.fetchURL(url, 3*time.Second); ip != "" {
			return ip
		}
	}
	// 4. Use hostname as fallback
	hostname, _ := os.Hostname()
	if hostname != "" {
		return hostname
	}
	return "127.0.0.1"
}

func (a *Agent) fetchURL(url string, timeout time.Duration) string {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return ""
	}
	ip := strings.TrimSpace(string(body))
	if ip != "" && !strings.Contains(ip, "\n") && len(ip) < 50 {
		return ip
	}
	return ""
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.sendHeartbeat(ctx)
		}
	}
}

func (a *Agent) sendHeartbeat(ctx context.Context) {
	cpuUsage := a.getCPUUsage()
	memUsage := a.getMemoryUsage()
	diskUsage := a.getDiskUsage()

	a.mu.RLock()
	running := len(a.taskSem)
	a.mu.RUnlock()

	req := &master.HeartbeatRequest{
		NodeID:      a.nodeID,
		CPUUsage:    cpuUsage,
		MemoryUsage: memUsage,
		DiskUsage:   diskUsage,
		Running:     running,
	}

	resp, err := a.apiCall("POST", fmt.Sprintf("/api/v1/workers/%s/heartbeat", a.nodeID), req, nil)
	if err != nil {
		log.Printf("Failed to send heartbeat: %v", err)
		return
	}
	defer resp.Body.Close()
}

func (a *Agent) taskLoop(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.TaskPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Claim one task per tick for fair round-robin distribution
			a.mu.RLock()
			full := len(a.taskSem) >= cap(a.taskSem)
			a.mu.RUnlock()
			if !full {
				a.claimAndExecuteTask(ctx)
			}
		}
	}
}

func (a *Agent) claimAndExecuteTask(ctx context.Context) bool {
	req := map[string]interface{}{
		"node_id": a.nodeID,
	}

	resp, err := a.apiCall("POST", "/api/v1/workers/tasks/claim", req, nil)
	if err != nil {
		log.Printf("Failed to claim task: %v", err)
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return false
	}

	body, _ := io.ReadAll(resp.Body)

	var claimResp struct {
		Task domain.ScanTask  `json:"task"`
		Tool *domain.Tool     `json:"tool"`
	}
	if err := json.Unmarshal(body, &claimResp); err != nil {
		// Fallback: old server format returns task directly
		var task domain.ScanTask
		if err := json.Unmarshal(body, &task); err != nil {
			log.Printf("Failed to decode task: %v", err)
			return false
		}
		claimResp.Task = task
	}

	if claimResp.Task.ID == uuid.Nil {
		return false
	}

	log.Printf("Claimed task %s: %s (tool=%s)", claimResp.Task.ID, claimResp.Task.Name, claimResp.Task.ToolName)

	a.taskSem <- struct{}{}
	go func() {
		defer func() { <-a.taskSem }()
		a.executeTaskWithTool(ctx, &claimResp.Task, claimResp.Tool)
	}()

	return true
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (a *Agent) executeTask(ctx context.Context, task *domain.ScanTask) {
	log.Printf("Executing task %s: %s", task.ID, task.Name)

	tool, err := a.getTool(task.ToolName)
	if err != nil {
		a.reportFailure(task.ID, fmt.Sprintf("Tool not found: %v", err))
		return
	}

	a.executeTaskWithTool(ctx, task, tool)
}

func (a *Agent) executeTaskWithTool(ctx context.Context, task *domain.ScanTask, tool *domain.Tool) {
	log.Printf("Executing task %s: %s", task.ID, task.Name)

	// Use server-provided tool if available, fallback to local lookup
	if tool == nil {
		var err error
		tool, err = a.getTool(task.ToolName)
		if err != nil {
			a.reportFailure(task.ID, fmt.Sprintf("Tool not found: %v", err))
			return
		}
	}

	execCtx := &domain.ToolExecution{
		TaskID:      task.ID,
		Tool:        tool,
		Targets:     task.Targets,
		WorkDir:     a.cfg.WorkDir,
		CustomArgs:  task.Config.CustomArgs,
	}

	timeout := time.Duration(task.Config.Timeout) * time.Second
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	result, err := a.executor.Execute(ctx, execCtx)

	// Upload report files and cleanup work dir
	if len(result.ReportFiles) > 0 {
		for _, f := range result.ReportFiles {
			a.uploadReport(task.ID, f)
		}
	}
	if result.OutputFilePath != "" {
		workDir := filepath.Dir(result.OutputFilePath)
		os.RemoveAll(workDir)
	}

	if err != nil {
		a.reportFailure(task.ID, err.Error())
		return
	}

	if !result.Success && len(result.Results) == 0 {
		errMsg := "execution failed"
		if result.Error != nil {
			errMsg = result.Error.Error()
		}
		a.reportFailure(task.ID, errMsg)
		return
	}

	a.reportSuccess(task.ID, result)
}

func (a *Agent) reportSuccess(taskID uuid.UUID, result *toolkit.ExecutionResult) {
		req := map[string]interface{}{
			"task_id":   taskID,
			"worker_id": a.nodeID,
			"success":   true,
			"results":   result.Results,
			"duration":  result.Duration.Milliseconds(),
		}

	resp, err := a.apiCall("POST", fmt.Sprintf("/api/v1/workers/tasks/%s/result", taskID), req, nil)
	if err != nil {
		log.Printf("Failed to report success: %v", err)
		return
	}
	defer resp.Body.Close()

	log.Printf("Task %s completed successfully", taskID)
}

func (a *Agent) reportFailure(taskID uuid.UUID, errMsg string) {
	req := map[string]interface{}{
		"task_id":   taskID,
		"worker_id": a.nodeID,
		"success":   false,
		"error":     errMsg,
	}

	resp, err := a.apiCall("POST", fmt.Sprintf("/api/v1/workers/tasks/%s/result", taskID), req, nil)
	if err != nil {
		log.Printf("Failed to report failure: %v", err)
		return
	}
	defer resp.Body.Close()

	log.Printf("Task %s failed: %s", taskID, errMsg)
}

func (a *Agent) getTool(name string) (*domain.Tool, error) {
	for _, tool := range domain.BuiltinTools {
		if tool.Name == name {
			return tool, nil
		}
	}
	return nil, fmt.Errorf("tool not found: %s", name)
}

func (a *Agent) apiCall(method, path string, reqBody, respBody interface{}) (*http.Response, error) {
	url := a.cfg.ServerURL + path

	var body io.Reader
	if reqBody != nil {
		jsonData, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(jsonData)
	}

	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Worker-Secret", a.cfg.Secret)

	return a.client.Do(req)
}

func (a *Agent) uploadReport(taskID uuid.UUID, filePath string) {
	file, err := os.Open(filePath)
	if err != nil {
		log.Printf("Failed to open report file %s: %v", filePath, err)
		return
	}
	defer file.Close()

	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("report", filepath.Base(filePath))
	if err != nil {
		log.Printf("Failed to create multipart form: %v", err)
		return
	}
	if _, err := io.Copy(part, file); err != nil {
		log.Printf("Failed to write report to multipart: %v", err)
		return
	}
	w.Close()

	url := a.cfg.ServerURL + fmt.Sprintf("/api/v1/workers/tasks/%s/report", taskID)
	req, err := http.NewRequest("POST", url, &buf)
	if err != nil {
		log.Printf("Failed to create upload request: %v", err)
		return
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("X-Worker-Secret", a.cfg.Secret)

	resp, err := a.client.Do(req)
	if err != nil {
		log.Printf("Failed to upload report: %v", err)
		return
	}
	defer resp.Body.Close()
	log.Printf("Report uploaded: %s (status=%d)", filePath, resp.StatusCode)
}

func (a *Agent) getCPUUsage() float64 {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		return 0
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0
	}

	var vals [5]float64
	for i := 0; i < 5; i++ {
		v, _ := strconv.ParseFloat(fields[i+1], 64)
		vals[i] = v
	}
	idle1 := vals[3] + vals[4]
	total1 := vals[0] + vals[1] + vals[2] + vals[3] + vals[4]

	time.Sleep(100 * time.Millisecond)

	f2, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer f2.Close()
	scanner2 := bufio.NewScanner(f2)
	if !scanner2.Scan() {
		return 0
	}
	fields2 := strings.Fields(scanner2.Text())
	if len(fields2) < 5 {
		return 0
	}
	var vals2 [5]float64
	for i := 0; i < 5; i++ {
		v, _ := strconv.ParseFloat(fields2[i+1], 64)
		vals2[i] = v
	}
	idle2 := vals2[3] + vals2[4]
	total2 := vals2[0] + vals2[1] + vals2[2] + vals2[3] + vals2[4]

	diffIdle := idle2 - idle1
	diffTotal := total2 - total1
	if diffTotal == 0 {
		return 0
	}
	return (1 - diffIdle/diffTotal) * 100
}

func (a *Agent) getMemoryUsage() float64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return float64(m.Alloc) / float64(m.Sys) * 100
	}
	defer f.Close()

	var total, available float64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseFloat(fields[1], 64)
		switch fields[0] {
		case "MemTotal:":
			total = val
		case "MemAvailable:":
			available = val
		}
	}
	if total == 0 {
		return 0
	}
	return (1 - available/total) * 100
}

func (a *Agent) getDiskUsage() float64 {
	var stat syscall.Statfs_t
	wd, _ := os.Getwd()
	if err := syscall.Statfs(wd, &stat); err != nil {
		return 0
	}
	total := float64(stat.Blocks * uint64(stat.Bsize))
	if total == 0 {
		return 0
	}
	used := total - float64(stat.Bavail*uint64(stat.Bsize))
	return used / total * 100
}
