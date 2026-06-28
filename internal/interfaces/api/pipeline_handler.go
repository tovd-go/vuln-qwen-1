package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/master"
)

type PipelineHandler struct {
	pipelineOrch *master.PipelineOrchestrator
	taskRepo     domain.ScanTaskRepository
}

func NewPipelineHandler(pipelineOrch *master.PipelineOrchestrator, taskRepo domain.ScanTaskRepository) *PipelineHandler {
	return &PipelineHandler{pipelineOrch: pipelineOrch, taskRepo: taskRepo}
}

func (h *PipelineHandler) GetPipeline(c *gin.Context) {
	if h.pipelineOrch == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "pipeline orchestrator not available"})
		return
	}

	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantIDStr, _ := c.Get("tenant_id")
	tenantID, err := uuid.Parse(tenantIDStr.(string))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid tenant context"})
		return
	}

	pipeline, err := h.pipelineOrch.GetPipeline(c.Request.Context(), id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	if pipeline.TenantID != tenantID {
		c.JSON(http.StatusForbidden, gin.H{"error": "permission denied"})
		return
	}

	c.JSON(http.StatusOK, pipeline)
}

func (h *PipelineHandler) ListPipelines(c *gin.Context) {
	if h.pipelineOrch == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "pipeline orchestrator not available"})
		return
	}

	tenantIDStr, _ := c.Get("tenant_id")
	tenantID, err := uuid.Parse(tenantIDStr.(string))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid tenant context"})
		return
	}

	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))

	pipelines, total, err := h.pipelineOrch.ListPipelines(c.Request.Context(), tenantID, limit, offset)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":  pipelines,
		"total": total,
	})
}

func (h *PipelineHandler) CancelPipeline(c *gin.Context) {
	if h.pipelineOrch == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "pipeline orchestrator not available"})
		return
	}

	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	pipeline, err := h.pipelineOrch.GetPipeline(c.Request.Context(), id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	pipeline.Status = domain.PipelineCancelled
	now := time.Now()
	pipeline.CompletedAt = &now

	if err := h.pipelineOrch.UpdatePipeline(c.Request.Context(), pipeline); err != nil {
		errorResponse(c, err)
		return
	}

	for i := range pipeline.Stages {
		stage := &pipeline.Stages[i]
		if stage.TaskID != nil {
			if stage.Status == domain.ScanStatusPending || stage.Status == domain.ScanStatusRunning || stage.Status == domain.ScanStatusQueued {
				h.taskRepo.CancelTask(c.Request.Context(), *stage.TaskID)
				stage.Status = domain.ScanStatusCancelled
			}
		}
	}

	if err := h.pipelineOrch.UpdatePipeline(c.Request.Context(), pipeline); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "pipeline cancelled"})
}
