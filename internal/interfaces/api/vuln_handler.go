package api

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"vuln-glm-1/internal/application"
	"vuln-glm-1/internal/domain"
)

type VulnHandler struct {
	vulnSvc *application.VulnService
}

func NewVulnHandler(vulnSvc *application.VulnService) *VulnHandler {
	return &VulnHandler{vulnSvc: vulnSvc}
}

func (h *VulnHandler) ListVulnerabilities(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	filter := domain.VulnerabilityFilter{}

	if s := c.Query("severity"); s != "" {
		sev := domain.VulnerabilitySeverity(s)
		filter.Severity = &sev
	}
	if s := c.Query("status"); s != "" {
		st := domain.VulnerabilityStatus(s)
		filter.Status = &st
	}
	if assetID := c.Query("asset_id"); assetID != "" {
		if parsed, err := uuid.Parse(assetID); err == nil {
			filter.AssetID = &parsed
		}
	}
	if search := c.Query("search"); search != "" {
		filter.Search = search
	}

	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	filter.Limit = limit
	filter.Offset = offset

	vulns, total, err := h.vulnSvc.List(c.Request.Context(), tenantID, filter)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":   vulns,
		"total":  total,
		"limit":  filter.Limit,
		"offset": filter.Offset,
	})
}

func (h *VulnHandler) GetVulnerability(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	vuln, err := h.vulnSvc.GetByID(c.Request.Context(), tenantID, id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, vuln)
}

func (h *VulnHandler) UpdateVulnerabilityStatus(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		Status string `json:"status" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := h.vulnSvc.UpdateStatusWithAuth(c.Request.Context(), tenantID, id, domain.VulnerabilityStatus(req.Status)); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "status updated"})
}

func (h *VulnHandler) DeleteVulnerability(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	if err := h.vulnSvc.Delete(c.Request.Context(), tenantID, id); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "vulnerability deleted"})
}

func (h *VulnHandler) GetVulnerabilityStats(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	stats, err := h.vulnSvc.GetStats(c.Request.Context(), tenantID)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, stats)
}
