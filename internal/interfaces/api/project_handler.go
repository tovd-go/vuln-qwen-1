package api

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"vuln-glm-1/internal/domain"
)

type ProjectHandler struct {
	projectRepo domain.ProjectRepository
	taskRepo    domain.ScanTaskRepository
}

func NewProjectHandler(projectRepo domain.ProjectRepository, taskRepo domain.ScanTaskRepository) *ProjectHandler {
	return &ProjectHandler{projectRepo: projectRepo, taskRepo: taskRepo}
}

func (h *ProjectHandler) ListProjects(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))

	filter := domain.ProjectFilter{
		TenantID: tenantID,
		Limit:    limit,
		Offset:   offset,
	}

	projects, total, err := h.projectRepo.List(c.Request.Context(), filter)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":  projects,
		"total": total,
	})
}

func (h *ProjectHandler) CreateProject(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		Name        string `json:"name" binding:"required"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	project := domain.NewProject(tenantID, req.Name, req.Description)

	if err := h.projectRepo.Create(c.Request.Context(), project); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusCreated, project)
}

func (h *ProjectHandler) UpdateProject(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	project, err := h.projectRepo.GetByID(c.Request.Context(), id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	if project.TenantID != tenantID {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}

	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Status      string `json:"status"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.Name != "" {
		project.Name = req.Name
	}
	if req.Description != "" {
		project.Description = req.Description
	}
	if req.Status != "" {
		project.Status = req.Status
	}

	if err := h.projectRepo.Update(c.Request.Context(), project); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, project)
}

func (h *ProjectHandler) DeleteProject(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	project, err := h.projectRepo.GetByID(c.Request.Context(), id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	if project.TenantID != tenantID {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}

	affected, err := h.taskRepo.DeleteByProjectID(c.Request.Context(), id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	if err := h.projectRepo.Delete(c.Request.Context(), id); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "project deleted", "affected_tasks": affected})
}
