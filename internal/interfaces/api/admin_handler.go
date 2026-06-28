package api

import (
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/master"
)

type AdminHandler struct {
	tenantRepo domain.TenantRepository
	userRepo   domain.UserRepository
	workerRepo domain.WorkerNodeRepository
	assetRepo  domain.AssetRepository
	vulnRepo   domain.VulnerabilityRepository
	scheduler  *master.Scheduler
	appCfg     AppConfig
}

func NewAdminHandler(
	tenantRepo domain.TenantRepository,
	userRepo domain.UserRepository,
	workerRepo domain.WorkerNodeRepository,
	assetRepo domain.AssetRepository,
	vulnRepo domain.VulnerabilityRepository,
	scheduler *master.Scheduler,
	appCfg AppConfig,
) *AdminHandler {
	return &AdminHandler{
		tenantRepo: tenantRepo, userRepo: userRepo, workerRepo: workerRepo,
		assetRepo: assetRepo, vulnRepo: vulnRepo, scheduler: scheduler, appCfg: appCfg,
	}
}

func (h *AdminHandler) HealthCheck(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":    "ok",
		"timestamp": time.Now().Unix(),
	})
}

func (h *AdminHandler) GetDashboardStats(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()

	var assetStats *domain.AssetStats
	var vulnStats *domain.VulnerabilityStats
	var nodeStats *domain.WorkerStats
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); assetStats, _ = h.assetRepo.GetStats(ctx, tenantID) }()
	go func() { defer wg.Done(); vulnStats, _ = h.vulnRepo.GetStats(ctx, tenantID) }()
	go func() { defer wg.Done(); nodeStats, _ = h.workerRepo.GetStats(ctx) }()
	taskStats := h.scheduler.GetStatusWithContext(ctx)
	wg.Wait()

	c.JSON(http.StatusOK, gin.H{
		"assets":          assetStats,
		"vulnerabilities": vulnStats,
		"tasks":           taskStats,
		"nodes":           nodeStats,
	})
}

func (h *AdminHandler) GetObserverStatus(c *gin.Context) {
	ctx := c.Request.Context()
	nodeStats, _ := h.workerRepo.GetStats(ctx)
	taskStatus := h.scheduler.GetStatusWithContext(ctx)

	pendingCount := 0
	if p, ok := taskStatus["pending_tasks"].(int64); ok {
		pendingCount = int(p)
	}
	runningCount := 0
	if r, ok := taskStatus["running_tasks"].(int64); ok {
		runningCount = int(r)
	}

	logs := []map[string]interface{}{}
	logs = append(logs, map[string]interface{}{
		"time":  time.Now().Format(time.RFC3339),
		"level": "info",
		"msg":   fmt.Sprintf("Scheduler: %d pending, %d running tasks", pendingCount, runningCount),
	})

	total := int64(0)
	online := int64(0)
	if nodeStats != nil {
		total = nodeStats.Total
		online = nodeStats.Online
	}

	if online < total && total > 0 {
		logs = append(logs, map[string]interface{}{
			"time":  time.Now().Format(time.RFC3339),
			"level": "warn",
			"msg":   fmt.Sprintf("%d of %d workers offline", total-online, total),
		})
	} else if online > 0 {
		logs = append(logs, map[string]interface{}{
			"time":  time.Now().Format(time.RFC3339),
			"level": "ok",
			"msg":   fmt.Sprintf("All %d workers online and healthy", online),
		})
	}

	status := "healthy"
	if online == 0 && total > 0 {
		status = "critical"
	} else if online < total {
		status = "warning"
	}

	c.JSON(http.StatusOK, gin.H{
		"status":        status,
		"last_check":    time.Now().Format(time.RFC3339),
		"issues_count":  0,
		"auto_fixed":    0,
		"healthy_nodes": online,
		"warning_nodes": total - online,
		"offline_nodes": 0,
		"completed_24h": taskStatus["completed_tasks"],
		"failed_24h":    taskStatus["failed_tasks"],
		"pending_count": pendingCount,
		"logs":          logs,
	})
}

// DownloadWorkerBinary serves the pre-built worker binary for cloud auto-provisioning.
func (h *AdminHandler) DownloadWorkerBinary(c *gin.Context) {
	platform := c.Param("platform")

	safe := "vuln-worker-linux-amd64"
	if platform == "vuln-worker-linux-arm64" || platform == "arm64" {
		safe = "vuln-worker-linux-arm64"
	}

	// Search candidate paths for the worker binary
	candidates := []string{
		"/opt/vuln/worker-bin/" + safe,
		"/opt/vuln-platform/vuln-worker",
		"./vuln-worker",
	}

	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Size() > 100000 {
			c.FileAttachment(p, "vuln-worker")
			return
		}
	}

	c.JSON(http.StatusNotFound, gin.H{"error": "worker binary not found on server"})
}

func (h *AdminHandler) DownloadTool(c *gin.Context) {
	name := c.Param("name")

	allowed := map[string]bool{
		"nuclei": true, "httpx": true, "subfinder": true,
		"naabu": true, "fscan": true, "xray": true, "afrog": true,
	}
	if !allowed[name] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown tool"})
		return
	}

	candidates := []string{
		"/opt/vuln-platform/tools/" + name,
		"/opt/tools/" + name,
		"/opt/vuln/tools/" + name,
	}

	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Size() > 10000 {
			c.FileAttachment(p, name)
			return
		}
	}

	c.JSON(http.StatusNotFound, gin.H{"error": "tool binary not found on server"})
}

func (h *AdminHandler) ListTenants(c *gin.Context) {
	tenants, err := h.tenantRepo.List(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": tenants})
}

func (h *AdminHandler) CreateTenant(c *gin.Context) {
	var req struct {
		Name        string `json:"name" binding:"required"`
		Slug        string `json:"slug" binding:"required"`
		Description string `json:"description"`
		Plan        string `json:"plan"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tenant := &domain.Tenant{
		ID:          uuid.New(),
		Name:        req.Name,
		Slug:        req.Slug,
		Description: req.Description,
		Plan:        "free",
		Status:      "active",
		MaxAssets:   1000,
		MaxWorkers:  10,
		Settings:    domain.TenantSettings{},
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
	if req.Plan != "" {
		tenant.Plan = req.Plan
	}

	if err := h.tenantRepo.Create(c.Request.Context(), tenant); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusCreated, tenant)
}

func (h *AdminHandler) ListAllUsers(c *gin.Context) {
	users, _, err := h.userRepo.List(c.Request.Context(), domain.UserFilter{
		Limit:  200,
		Offset: 0,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	type userInfo struct {
		ID        string `json:"id"`
		TenantID  string `json:"tenant_id"`
		Username  string `json:"username"`
		Email     string `json:"email"`
		Role      string `json:"role"`
		Status    string `json:"status"`
		LastLogin string `json:"last_login"`
	}

	result := make([]userInfo, 0, len(users))
	for _, u := range users {
		ll := ""
		if u.LastLogin != nil {
			ll = u.LastLogin.Format(time.RFC3339)
		}
		result = append(result, userInfo{
			ID: u.ID.String(), TenantID: u.TenantID.String(),
			Username: u.Username, Email: u.Email,
			Role: string(u.Role), Status: u.Status, LastLogin: ll,
		})
	}
	c.JSON(http.StatusOK, gin.H{"data": result})
}
