package api

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/master"
)

type WorkerHandler struct {
	workerRepo      domain.WorkerNodeRepository
	taskRepo        domain.ScanTaskRepository
	toolRepo        domain.ToolRepository
	scheduler       *master.Scheduler
	nodeManager     *master.NodeManager
	resultProcessor *master.ResultProcessor
	pipelineOrch    *master.PipelineOrchestrator
	cmdMgr          *master.CommandManager
	sseHub          *SSEHub
}

func NewWorkerHandler(
	workerRepo domain.WorkerNodeRepository,
	taskRepo domain.ScanTaskRepository,
	toolRepo domain.ToolRepository,
	scheduler *master.Scheduler,
	nodeManager *master.NodeManager,
	resultProcessor *master.ResultProcessor,
	pipelineOrch *master.PipelineOrchestrator,
	cmdMgr *master.CommandManager,
	sseHub *SSEHub,
) *WorkerHandler {
	return &WorkerHandler{
		workerRepo: workerRepo, taskRepo: taskRepo, toolRepo: toolRepo,
		scheduler: scheduler, nodeManager: nodeManager,
		resultProcessor: resultProcessor, pipelineOrch: pipelineOrch,
		cmdMgr: cmdMgr, sseHub: sseHub,
	}
}

// ---- Node Management ----

func (h *WorkerHandler) ListNodes(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	filter := domain.WorkerNodeFilter{
		Search: c.Query("search"),
		Limit:  limit,
		Offset: offset,
	}
	if status := c.Query("status"); status != "" {
		s := domain.WorkerStatus(status)
		filter.Status = &s
	}

	nodes, total, err := h.workerRepo.List(c.Request.Context(), filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":  nodes,
		"total": total,
	})
}

func (h *WorkerHandler) GetNodeStats(c *gin.Context) {
	stats, err := h.workerRepo.GetStats(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, stats)
}

func (h *WorkerHandler) DeleteNode(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	// Try to deregister from node manager first (removes from memory cache)
	_ = h.nodeManager.Deregister(c.Request.Context(), id)

	if err := h.workerRepo.Delete(c.Request.Context(), id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "node deleted"})
}

func (h *WorkerHandler) GetNodeDetail(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	node, err := h.workerRepo.GetByID(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "node not found"})
		return
	}

	// Get tasks assigned to this worker
	taskFilter := domain.ScanTaskFilter{
		WorkerNodeID: &id,
		Limit:        50,
		Offset:       0,
		OrderBy:      "created_at",
		OrderDir:     "DESC",
	}
	tasks, taskTotal, _ := h.taskRepo.List(c.Request.Context(), taskFilter)

	// Running tasks
	runningFilter := domain.ScanTaskFilter{
		WorkerNodeID: &id,
		Status:       nodePtrStatus(domain.ScanStatusRunning),
		Limit:        20,
		Offset:       0,
	}
	runningTasks, _, _ := h.taskRepo.List(c.Request.Context(), runningFilter)

	// Completed in last 24h
	completedFilter := domain.ScanTaskFilter{
		WorkerNodeID: &id,
		Status:       nodePtrStatus(domain.ScanStatusCompleted),
		Limit:        50,
		Offset:       0,
		OrderBy:      "completed_at",
		OrderDir:     "DESC",
	}
	completedTasks, completedTotal, _ := h.taskRepo.List(c.Request.Context(), completedFilter)

	// Failed
	failedFilter := domain.ScanTaskFilter{
		WorkerNodeID: &id,
		Status:       nodePtrStatus(domain.ScanStatusFailed),
		Limit:        20,
		Offset:       0,
		OrderBy:      "updated_at",
		OrderDir:     "DESC",
	}
	failedTasks, failedTotal, _ := h.taskRepo.List(c.Request.Context(), failedFilter)

	uptime := time.Since(node.RegisteredAt)
	if node.Status == domain.WorkerStatusOffline {
		uptime = node.LastSeenAt.Sub(node.RegisteredAt)
	}

	c.JSON(http.StatusOK, gin.H{
		"node": node,
		"stats": gin.H{
			"tasks_total":    taskTotal,
			"completed":      completedTotal,
			"failed":         failedTotal,
			"running":        len(runningTasks),
			"uptime_seconds": int64(uptime.Seconds()),
		},
		"running_tasks":   runningTasks,
		"recent_tasks":    tasks,
		"completed_tasks": completedTasks,
		"failed_tasks":    failedTasks,
	})
}

func (h *WorkerHandler) GetNodeTasks(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	limit := 50
	offset := 0
	if l, err := strconv.Atoi(c.Query("limit")); err == nil && l > 0 && l <= 200 {
		limit = l
	}
	if o, err := strconv.Atoi(c.Query("offset")); err == nil && o >= 0 {
		offset = o
	}

	statusStr := c.Query("status")
	taskFilter := domain.ScanTaskFilter{
		WorkerNodeID: &id,
		Limit:        limit,
		Offset:       offset,
		OrderBy:      "created_at",
		OrderDir:     "DESC",
	}
	if statusStr != "" {
		s := domain.ScanTaskStatus(statusStr)
		taskFilter.Status = &s
	}

	tasks, total, err := h.taskRepo.List(c.Request.Context(), taskFilter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":   tasks,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

func (h *WorkerHandler) ControlNode(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	var req struct {
		Action string `json:"action" binding:"required"` // "pause", "resume", "drain"
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	node, err := h.workerRepo.GetByID(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "node not found"})
		return
	}

	switch req.Action {
	case "drain":
		// Mark node as terminating so no new tasks are assigned
		h.nodeManager.Deregister(c.Request.Context(), id)
		c.JSON(http.StatusOK, gin.H{"message": "node draining, no new tasks will be assigned"})
	case "offline":
		node.Status = domain.WorkerStatusOffline
		node.UpdatedAt = time.Now()
		h.workerRepo.Update(c.Request.Context(), node)
		delete(h.nodeManager.GetNodes(), id)
		c.JSON(http.StatusOK, gin.H{"message": "node marked offline"})
	case "clear_tasks":
		affected, err := h.taskRepo.ClearWorkerTasks(c.Request.Context(), id)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		node.RunningTasks = 0
		node.Status = domain.WorkerStatusOnline
		node.UpdatedAt = time.Now()
		h.workerRepo.Update(c.Request.Context(), node)
		c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("cleared %d running tasks, node reset", affected)})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown action, use: drain, offline, clear_tasks"})
	}
}

// ---- Worker Registration & Heartbeat ----

func (h *WorkerHandler) RegisterWorker(c *gin.Context) {
	var req master.RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	node, err := h.nodeManager.Register(c.Request.Context(), &req)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusCreated, node)
}

func (h *WorkerHandler) DeregisterWorker(c *gin.Context) {
	nodeID, ok := parseID(c, "id")
	if !ok {
		return
	}

	if err := h.nodeManager.Deregister(c.Request.Context(), nodeID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "worker deregistered"})
}

func (h *WorkerHandler) WorkerHeartbeat(c *gin.Context) {
	nodeID, ok := parseID(c, "id")
	if !ok {
		return
	}

	var req master.HeartbeatRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	req.NodeID = nodeID

	if err := h.nodeManager.HandleHeartbeat(c.Request.Context(), &req); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "heartbeat received"})
}

// ---- Worker Task Protocol ----

func (h *WorkerHandler) WorkerClaimTask(c *gin.Context) {
	var req struct {
		NodeID uuid.UUID `json:"node_id"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	node, err := h.workerRepo.GetByID(c.Request.Context(), req.NodeID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "worker not found"})
		return
	}

	task, err := h.scheduler.ClaimTask(c.Request.Context(), req.NodeID, node.AvailableTools)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if task == nil {
		c.JSON(http.StatusNoContent, nil)
		return
	}

	// Include tool config so worker uses DB-stored exec_template
	tool, _ := h.toolRepo.GetByName(c.Request.Context(), task.ToolName)
	c.JSON(http.StatusOK, gin.H{
		"task": task,
		"tool": tool,
	})
}

func (h *WorkerHandler) WorkerSubmitResult(c *gin.Context) {
	taskID, ok := parseID(c, "id")
	if !ok {
		return
	}

	var req struct {
		Success  bool                  `json:"success"`
		Results  []domain.ParsedResult `json:"results"`
		Error    string                `json:"error"`
		Duration int64                 `json:"duration"`
		WorkerID uuid.UUID             `json:"worker_id"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	log.Printf("[result-handler] Task %s: success=%v, results=%d, worker=%s", taskID, req.Success, len(req.Results), req.WorkerID)

	if req.Success {
		if err := h.resultProcessor.ProcessTaskResult(c.Request.Context(), taskID, req.WorkerID, req.Results); err != nil {
			log.Printf("[result-handler] ProcessTaskResult failed: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		log.Printf("[result-handler] ProcessTaskResult succeeded for task %s", taskID)

		result := &master.TaskResult{
			TaskID:   taskID,
			WorkerID: req.WorkerID,
			Success:  true,
			Results:  req.Results,
			Duration: time.Duration(req.Duration) * time.Millisecond,
		}
		h.scheduler.SubmitResult(result)

		// Pipeline hook: if this task belongs to a pipeline, advance to next stage
		task, _ := h.taskRepo.GetByID(c.Request.Context(), taskID)
		if h.pipelineOrch != nil && task != nil && task.PipelineID != nil {
			stageIdx := 0
			if task.PipelineStage != nil {
				stageIdx = *task.PipelineStage
			}
			h.pipelineOrch.OnStageComplete(c.Request.Context(), *task.PipelineID, stageIdx, req.Results)
		}

		// Publish SSE event for real-time updates
		if task != nil && h.sseHub != nil {
			h.sseHub.Publish(task.TenantID, SSEEvent{
				Type: "task.completed",
				Data: map[string]interface{}{
					"task_id":     taskID,
					"task_name":   task.Name,
					"results":     len(req.Results),
					"duration_ms": req.Duration,
				},
			})
		}
	} else {
		task, err := h.taskRepo.GetByID(c.Request.Context(), taskID)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "task not found"})
			return
		}
		task.MarkFailed(req.Error)
		h.taskRepo.Update(c.Request.Context(), task)

		// Pipeline failure hook
		if h.pipelineOrch != nil && task.PipelineID != nil {
			stageIdx := 0
			if task.PipelineStage != nil {
				stageIdx = *task.PipelineStage
			}
			h.pipelineOrch.OnStageFailed(c.Request.Context(), *task.PipelineID, stageIdx, req.Error)
		}

		// Publish SSE event for real-time updates
		if h.sseHub != nil {
			h.sseHub.Publish(task.TenantID, SSEEvent{
				Type: "task.failed",
				Data: map[string]interface{}{
					"task_id":   taskID,
					"task_name": task.Name,
					"error":     req.Error,
				},
			})
		}
	}

	c.JSON(http.StatusOK, gin.H{"message": "result received"})
}

func (h *WorkerHandler) WorkerUploadReport(c *gin.Context) {
	taskID := c.Param("id")
	file, header, err := c.Request.FormFile("report")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no report file: " + err.Error()})
		return
	}
	defer file.Close()

	task, err := h.taskRepo.GetByID(c.Request.Context(), parseIDSafe(taskID))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "task not found"})
		return
	}

	projectID := "no-project"
	if task.ProjectID != nil && *task.ProjectID != uuid.Nil {
		projectID = task.ProjectID.String()
	}
	toolName := task.ToolName
	if toolName == "" {
		toolName = "unknown"
	}

	dir := fmt.Sprintf("/tmp/vuln-reports/%s/%s/raw", projectID, toolName)
	os.MkdirAll(dir, 0755)

	ext := filepath.Ext(header.Filename)
	if ext == "" {
		ext = ".txt"
	}
	outPath := filepath.Join(dir, taskID+ext)
	out, err := os.Create(outPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer out.Close()

	written, _ := io.Copy(out, file)
	log.Printf("[report] Saved report for task %s: %s (%d bytes)", taskID, outPath, written)

	// Merge reports for all tools after upload
	go mergeReportsForTool(fmt.Sprintf("/tmp/vuln-reports/%s/%s", projectID, toolName))

	c.JSON(http.StatusOK, gin.H{"message": "report uploaded", "size": written})
}
