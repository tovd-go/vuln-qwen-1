package api

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

// DiffHandler handles scan result comparison.
type DiffHandler struct {
	vulnRepo domain.VulnerabilityRepository
	taskRepo domain.ScanTaskRepository
}

// NewDiffHandler creates a new diff handler.
func NewDiffHandler(vulnRepo domain.VulnerabilityRepository, taskRepo domain.ScanTaskRepository) *DiffHandler {
	return &DiffHandler{vulnRepo: vulnRepo, taskRepo: taskRepo}
}

// DiffSummary contains aggregate statistics of the comparison.
type DiffSummary struct {
	NewCount      int `json:"new_count"`
	ResolvedCount int `json:"resolved_count"`
	UnchangedCount int `json:"unchanged_count"`
	BaselineTotal int `json:"baseline_total"`
	CompareTotal  int `json:"compare_total"`
}

// DiffResult contains the full comparison output.
type DiffResult struct {
	New       []*domain.Vulnerability `json:"new"`
	Resolved  []*domain.Vulnerability `json:"resolved"`
	Unchanged []*domain.Vulnerability `json:"unchanged"`
	Summary   DiffSummary             `json:"summary"`
}

// vulnKey uniquely identifies a vulnerability for diff purposes.
type vulnKey struct {
	TemplateID string
	MatchedAt  string
}

// CompareScanResults compares vulnerabilities from two scan tasks.
// Query params: ?baseline=<task_id>&compare=<task_id>
func (h *DiffHandler) CompareScanResults(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	baselineIDStr := c.Query("baseline")
	compareIDStr := c.Query("compare")

	if baselineIDStr == "" || compareIDStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "baseline and compare query params are required"})
		return
	}

	baselineID, err := uuid.Parse(baselineIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid baseline ID"})
		return
	}
	compareID, err := uuid.Parse(compareIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid compare ID"})
		return
	}

	// Verify both tasks belong to the tenant
	baselineTask, err := h.taskRepo.GetByID(c.Request.Context(), baselineID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "baseline task not found"})
		return
	}
	if baselineTask.TenantID != tenantID {
		c.JSON(http.StatusForbidden, gin.H{"error": "permission denied"})
		return
	}

	compareTask, err := h.taskRepo.GetByID(c.Request.Context(), compareID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "compare task not found"})
		return
	}
	if compareTask.TenantID != tenantID {
		c.JSON(http.StatusForbidden, gin.H{"error": "permission denied"})
		return
	}

	// Fetch vulnerabilities for both tasks
	baselineFilter := domain.VulnerabilityFilter{
		TenantID:   tenantID,
		ScanTaskID: &baselineID,
		Limit:      10000,
	}
	baselineVulns, _, err := h.vulnRepo.List(c.Request.Context(), baselineFilter)
	if err != nil {
		errorResponse(c, fmt.Errorf("failed to load baseline vulnerabilities: %w", err))
		return
	}

	compareFilter := domain.VulnerabilityFilter{
		TenantID:   tenantID,
		ScanTaskID: &compareID,
		Limit:      10000,
	}
	compareVulns, _, err := h.vulnRepo.List(c.Request.Context(), compareFilter)
	if err != nil {
		errorResponse(c, fmt.Errorf("failed to load compare vulnerabilities: %w", err))
		return
	}

	// Build maps keyed by (TemplateID, MatchedAt)
	baselineMap := make(map[vulnKey]*domain.Vulnerability)
	for _, v := range baselineVulns {
		key := vulnKey{TemplateID: v.TemplateID, MatchedAt: v.MatchedAt}
		baselineMap[key] = v
	}

	compareMap := make(map[vulnKey]*domain.Vulnerability)
	for _, v := range compareVulns {
		key := vulnKey{TemplateID: v.TemplateID, MatchedAt: v.MatchedAt}
		compareMap[key] = v
	}

	result := &DiffResult{}

	// Find new and unchanged (in compare)
	for key, cv := range compareMap {
		if _, exists := baselineMap[key]; exists {
			result.Unchanged = append(result.Unchanged, cv)
		} else {
			result.New = append(result.New, cv)
		}
	}

	// Find resolved (in baseline but not in compare)
	for key, bv := range baselineMap {
		if _, exists := compareMap[key]; !exists {
			result.Resolved = append(result.Resolved, bv)
		}
	}

	result.Summary = DiffSummary{
		NewCount:       len(result.New),
		ResolvedCount:  len(result.Resolved),
		UnchangedCount: len(result.Unchanged),
		BaselineTotal:  len(baselineVulns),
		CompareTotal:   len(compareVulns),
	}

	c.JSON(http.StatusOK, result)
}
