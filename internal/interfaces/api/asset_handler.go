package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"vuln-glm-1/internal/application"
	"vuln-glm-1/internal/domain"
)

type AssetHandler struct {
	assetSvc *application.AssetService
	taskRepo domain.ScanTaskRepository
}

func NewAssetHandler(assetSvc *application.AssetService, taskRepo domain.ScanTaskRepository) *AssetHandler {
	return &AssetHandler{assetSvc: assetSvc, taskRepo: taskRepo}
}

func (h *AssetHandler) ListAssets(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	filter := domain.AssetFilter{}

	if t := c.Query("type"); t != "" {
		at := domain.AssetType(t)
		filter.Type = &at
	}
	if s := c.Query("status"); s != "" {
		as := domain.AssetStatus(s)
		filter.Status = &as
	}
	if search := c.Query("search"); search != "" {
		filter.Search = search
	}

	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	filter.Limit = limit
	filter.Offset = offset

	assets, total, err := h.assetSvc.List(c.Request.Context(), tenantID, filter)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":   assets,
		"total":  total,
		"limit":  filter.Limit,
		"offset": filter.Offset,
	})
}

func (h *AssetHandler) CreateAsset(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		Value  string `json:"value" binding:"required"`
		Type   string `json:"type"`
		Source string `json:"source"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	assetType := domain.AssetTypeDomain
	if req.Type != "" {
		assetType = domain.AssetType(req.Type)
	}

	source := domain.AssetSourceManual
	if req.Source != "" {
		source = domain.AssetSource(req.Source)
	}

	asset, err := h.assetSvc.Create(c.Request.Context(), tenantID, assetType, req.Value, source)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusCreated, asset)
}

func (h *AssetHandler) GetAsset(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	asset, err := h.assetSvc.GetByID(c.Request.Context(), tenantID, id)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, asset)
}

func (h *AssetHandler) UpdateAsset(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		Host   string `json:"host"`
		IP     string `json:"ip"`
		Title  string `json:"title"`
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	updates := make(map[string]interface{})
	if req.Status != "" {
		updates["status"] = domain.AssetStatus(req.Status)
	}

	asset, err := h.assetSvc.Update(c.Request.Context(), tenantID, id, updates)
	if err != nil {
		errorResponse(c, err)
		return
	}

	// Apply additional fields not covered by service
	if req.Host != "" {
		asset.Host = req.Host
	}
	if req.IP != "" {
		asset.IP = req.IP
	}
	if req.Title != "" {
		asset.Title = req.Title
	}

	c.JSON(http.StatusOK, asset)
}

func (h *AssetHandler) DeleteAsset(c *gin.Context) {
	id, ok := parseID(c, "id")
	if !ok {
		return
	}

	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	if err := h.assetSvc.Delete(c.Request.Context(), tenantID, id); err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "asset deleted"})
}

func (h *AssetHandler) GetAssetStats(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	stats, err := h.assetSvc.GetStats(c.Request.Context(), tenantID)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusOK, stats)
}

func (h *AssetHandler) DiscoverSubdomains(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		Domain string `json:"domain" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	task, err := h.assetSvc.DiscoverSubdomains(c.Request.Context(), tenantID, req.Domain, h.taskRepo)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"task_id": task.ID,
		"status":  task.Status,
	})
}

func (h *AssetHandler) FingerprintAssets(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	var req struct {
		Targets []string `json:"targets" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.Targets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "targets cannot be empty"})
		return
	}

	var validated []string
	for _, t := range req.Targets {
		if strings.TrimSpace(t) != "" {
			validated = append(validated, strings.TrimSpace(t))
		}
	}

	if len(validated) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no valid targets"})
		return
	}

	task, err := h.assetSvc.Fingerprint(c.Request.Context(), tenantID, validated, h.taskRepo)
	if err != nil {
		errorResponse(c, err)
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"task_id": task.ID,
		"status":  task.Status,
	})
}
