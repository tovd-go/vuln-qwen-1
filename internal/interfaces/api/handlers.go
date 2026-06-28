package api

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"vuln-glm-1/internal/application"
	"vuln-glm-1/internal/cloud"
	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/master"
)

// AppConfig holds shared configuration that multiple handlers need.
type AppConfig struct {
	ServerURL    string
	WorkerSecret string
	ConfigDir    string
}

// HandlerSet aggregates all sub-handlers for the router.
type HandlerSet struct {
	Asset    *AssetHandler
	Vuln     *VulnHandler
	Scan     *ScanHandler
	Worker   *WorkerHandler
	Cloud    *CloudHandler
	Pipeline *PipelineHandler
	Project  *ProjectHandler
	Report   *ReportHandler
	Admin    *AdminHandler
	SSE      *SSEHandler
	Diff     *DiffHandler
}

// NewHandlerSet creates all sub-handlers with their specific dependencies.
func NewHandlerSet(
	assetRepo domain.AssetRepository,
	vulnRepo domain.VulnerabilityRepository,
	taskRepo domain.ScanTaskRepository,
	toolRepo domain.ToolRepository,
	workerRepo domain.WorkerNodeRepository,
	userRepo domain.UserRepository,
	tenantRepo domain.TenantRepository,
	projectRepo domain.ProjectRepository,
	templateRepo domain.ReportTemplateRepository,
	scheduler *master.Scheduler,
	nodeManager *master.NodeManager,
	resultProcessor *master.ResultProcessor,
	pipelineOrch *master.PipelineOrchestrator,
	cloudClient *cloud.TencentCloudClient,
	exportSvc *application.ExportService,
	appCfg AppConfig,
) *HandlerSet {
	cmdMgr := master.NewCommandManager()

	// Create application services
	assetSvc := application.NewAssetService(assetRepo)
	vulnSvc := application.NewVulnService(vulnRepo)
	reportSvc := application.NewReportService(templateRepo, vulnRepo, taskRepo, assetRepo)

	// Create SSE hub for real-time events
	sseHub := NewSSEHub()

	return &HandlerSet{
		Asset:    NewAssetHandler(assetSvc, taskRepo),
		Vuln:     NewVulnHandler(vulnSvc),
		Scan:     NewScanHandler(taskRepo, toolRepo, workerRepo, scheduler, pipelineOrch),
		Worker:   NewWorkerHandler(workerRepo, taskRepo, toolRepo, scheduler, nodeManager, resultProcessor, pipelineOrch, cmdMgr, sseHub),
		Cloud:    NewCloudHandler(cloudClient, workerRepo, nodeManager, cmdMgr, appCfg),
		Pipeline: NewPipelineHandler(pipelineOrch, taskRepo),
		Project:  NewProjectHandler(projectRepo, taskRepo),
		Report:   NewReportHandler(projectRepo, taskRepo, workerRepo, exportSvc, reportSvc),
		Admin:    NewAdminHandler(tenantRepo, userRepo, workerRepo, assetRepo, vulnRepo, scheduler, appCfg),
		SSE:      NewSSEHandler(sseHub),
		Diff:     NewDiffHandler(vulnRepo, taskRepo),
	}
}

// --- Shared utility functions (package-level, accessible by all sub-handlers) ---

// parseID safely parses a UUID path parameter, returning 400 on failure.
func parseID(c *gin.Context, param string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param(param))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid " + param})
		return uuid.Nil, false
	}
	return id, true
}

// parseTenantID safely extracts tenant_id from JWT context.
func parseTenantID(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.GetString("tenant_id"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid tenant context"})
		return uuid.Nil, false
	}
	return id, true
}

func parseIDSafe(s string) uuid.UUID {
	id, _ := uuid.Parse(s)
	return id
}

func nodePtrStatus(s domain.ScanTaskStatus) *domain.ScanTaskStatus { return &s }

func coalesce(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func expandCIDR(cidrStr string) ([]string, error) {
	_, ipnet, err := net.ParseCIDR(cidrStr)
	if err != nil {
		return nil, err
	}
	var ips []string
	for ip := ipnet.IP.Mask(ipnet.Mask); ipnet.Contains(ip); incrementIP(ip) {
		ips = append(ips, ip.String())
	}
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}
	return ips, nil
}

func incrementIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func isPrivateTarget(target string) bool {
	host := strings.TrimPrefix(target, "http://")
	host = strings.TrimPrefix(host, "https://")
	host = strings.Split(host, "/")[0]
	host = strings.Split(host, ":")[0]
	privateBlocks := []string{
		"127.", "10.", "192.168.", "169.254.", "0.",
		"localhost", "::1", "0.0.0.0",
	}
	for _, prefix := range privateBlocks {
		if strings.HasPrefix(host, prefix) {
			return true
		}
	}
	if strings.HasPrefix(host, "172.") {
		parts := strings.Split(host, ".")
		if len(parts) >= 2 {
			octet, _ := strconv.Atoi(parts[1])
			if octet >= 16 && octet <= 31 {
				return true
			}
		}
	}
	return false
}

// errorResponse maps domain errors to HTTP status codes.
func errorResponse(c *gin.Context, err error) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
	case errors.Is(err, domain.ErrForbidden):
		c.JSON(http.StatusForbidden, gin.H{"error": "permission denied"})
	case errors.Is(err, domain.ErrDuplicate):
		c.JSON(http.StatusConflict, gin.H{"error": "resource already exists"})
	default:
		errMsg := err.Error()
		if strings.Contains(errMsg, "duplicate key") || strings.Contains(errMsg, "unique constraint") || strings.Contains(errMsg, "23505") {
			c.JSON(http.StatusConflict, gin.H{"error": "resource already exists"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsg})
	}
}
