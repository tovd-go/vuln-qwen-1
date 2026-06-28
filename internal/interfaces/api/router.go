package api

import (
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/interfaces/api/static"
)

type Router struct {
	handlers    *HandlerSet
	authHandler *AuthHandler
	middleware  *AuthMiddleware
}

func NewRouter(
	handlers *HandlerSet,
	authHandler *AuthHandler,
	middleware *AuthMiddleware,
) *Router {
	return &Router{
		handlers:    handlers,
		authHandler: authHandler,
		middleware:  middleware,
	}
}

func (r *Router) Setup(engine *gin.Engine) {
	engine.Use(CORS())
	engine.Use(MaxBodySize(10 * 1024 * 1024))

	// Serve embedded frontend (Vite build output from dist/)
	frontendFS, _ := fs.Sub(static.FrontendFS, "dist")

	indexHTML, _ := fs.ReadFile(frontendFS, "index.html")

	engine.GET("/", func(c *gin.Context) {
		c.Data(200, "text/html; charset=utf-8", indexHTML)
	})

	// Serve static assets (JS, CSS) from embedded dist/assets/
	assetsFS, _ := fs.Sub(frontendFS, "assets")
	engine.StaticFS("/assets", http.FS(assetsFS))

	// Worker binary download
	engine.GET("/downloads/worker/:platform", r.handlers.Admin.DownloadWorkerBinary)
	engine.GET("/downloads/worker", r.handlers.Admin.DownloadWorkerBinary)
	engine.GET("/downloads/tools/:name", r.handlers.Admin.DownloadTool)

	engine.NoRoute(func(c *gin.Context) {
		path := c.Request.URL.Path
		if !strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/downloads/") {
			// Try serving the file directly from embedded FS
			cleanPath := strings.TrimPrefix(path, "/")
			if f, err := frontendFS.Open(cleanPath); err == nil {
				f.Close()
				http.FileServer(http.FS(frontendFS)).ServeHTTP(c.Writer, c.Request)
				return
			}
			// SPA fallback
			c.Data(200, "text/html; charset=utf-8", indexHTML)
		} else {
			c.JSON(404, gin.H{"error": "not found"})
		}
	})

	v1 := engine.Group("/api/v1")
	{
		v1.GET("/health", r.handlers.Admin.HealthCheck)
		v1.POST("/auth/login", RateLimit(10, time.Minute), r.authHandler.Login)
		v1.POST("/auth/register", RateLimit(5, time.Minute), r.authHandler.Register)
		v1.GET("/auth/tenants", r.authHandler.ListTenantsPublic)

		auth := v1.Group("/")
		auth.Use(r.middleware.Authenticate())
		auth.Use(AuditLog())
		{
			auth.PUT("/auth/password", r.authHandler.ChangePassword)

			// Dashboard
			auth.GET("/dashboard/stats", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin), string(domain.RoleOperator)), r.handlers.Admin.GetDashboardStats)

			// Assets
			auth.GET("/assets", r.handlers.Asset.ListAssets)
			auth.POST("/assets", r.handlers.Asset.CreateAsset)
			auth.GET("/assets/:id", r.handlers.Asset.GetAsset)
			auth.PUT("/assets/:id", r.handlers.Asset.UpdateAsset)
			auth.DELETE("/assets/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Asset.DeleteAsset)
			auth.GET("/assets/stats", r.handlers.Asset.GetAssetStats)
			auth.POST("/assets/discover/subdomains", r.handlers.Asset.DiscoverSubdomains)
			auth.POST("/assets/fingerprint", r.handlers.Asset.FingerprintAssets)

			// Vulnerabilities
			auth.GET("/vulnerabilities", r.handlers.Vuln.ListVulnerabilities)
			auth.GET("/vulnerabilities/:id", r.handlers.Vuln.GetVulnerability)
			auth.PUT("/vulnerabilities/:id/status", r.handlers.Vuln.UpdateVulnerabilityStatus)
			auth.DELETE("/vulnerabilities/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Vuln.DeleteVulnerability)
			auth.GET("/vulnerabilities/stats", r.handlers.Vuln.GetVulnerabilityStats)

			// Scans
			auth.GET("/scans", r.handlers.Scan.ListScanTasks)
			auth.POST("/scans", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin), string(domain.RoleOperator)), r.handlers.Scan.CreateScanTask)
			auth.GET("/scans/:id", r.handlers.Scan.GetScanTask)
			auth.POST("/scans/:id/cancel", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin), string(domain.RoleOperator)), r.handlers.Scan.CancelScanTask)
			auth.DELETE("/scans", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Scan.DeleteAllScanTasks)
			auth.DELETE("/scans/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Scan.DeleteScanTask)
			auth.POST("/scans/batch", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin), string(domain.RoleOperator)), r.handlers.Scan.BatchCreateScanTasks)
			auth.POST("/scans/smart", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin), string(domain.RoleOperator)), r.handlers.Scan.CreateSmartScan)

			// Tools
			auth.GET("/tools", r.handlers.Scan.ListTools)
			auth.POST("/tools", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Scan.CreateTool)
			auth.PUT("/tools/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Scan.UpdateTool)
			auth.DELETE("/tools/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Scan.DeleteTool)

			// Projects
			auth.GET("/projects", r.handlers.Project.ListProjects)
			auth.POST("/projects", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Project.CreateProject)
			auth.PUT("/projects/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Project.UpdateProject)
			auth.DELETE("/projects/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Project.DeleteProject)

			// Nodes
			auth.GET("/nodes", r.handlers.Worker.ListNodes)
			auth.GET("/nodes/stats", r.handlers.Worker.GetNodeStats)
			auth.DELETE("/nodes/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Worker.DeleteNode)
			auth.GET("/nodes/:id", r.handlers.Worker.GetNodeDetail)
			auth.GET("/nodes/:id/tasks", r.handlers.Worker.GetNodeTasks)
			auth.POST("/nodes/:id/control", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Worker.ControlNode)

			// Cloud
			auth.GET("/cloud/instances", r.handlers.Cloud.ListCloudInstances)
			auth.POST("/cloud/instances", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin), string(domain.RoleOperator)), r.handlers.Cloud.LaunchCloudWorker)
			auth.DELETE("/cloud/instances/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Cloud.TerminateCloudInstance)

			cloudOp := r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin), string(domain.RoleOperator))
			auth.POST("/cloud/exec", cloudOp, r.handlers.Cloud.BatchExecCommand)
			auth.GET("/cloud/exec/:id", cloudOp, r.handlers.Cloud.GetCommandResult)
			auth.DELETE("/cloud/workers/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Cloud.DestroyCloudWorker)
			auth.POST("/cloud/workers/destroy-batch", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Cloud.DestroyCloudWorkersBatch)
			auth.GET("/cloud/regions", r.handlers.Cloud.ListCloudRegions)
			auth.GET("/cloud/zones", r.handlers.Cloud.ListCloudZones)
			auth.GET("/cloud/instance-types", r.handlers.Cloud.ListCloudInstanceTypes)
			auth.GET("/cloud/images", r.handlers.Cloud.ListCloudImages)
			auth.GET("/cloud/vpcs", r.handlers.Cloud.ListCloudVPCs)
			auth.GET("/cloud/subnets", r.handlers.Cloud.ListCloudSubnets)

			// Pipelines
			auth.GET("/pipelines", r.handlers.Pipeline.ListPipelines)
			auth.GET("/pipelines/:id", r.handlers.Pipeline.GetPipeline)
			auth.POST("/pipelines/:id/cancel", r.handlers.Pipeline.CancelPipeline)

			// Exports
			auth.POST("/exports", r.handlers.Report.CreateExport)
			auth.GET("/exports/:id/download", r.handlers.Report.DownloadExport)

			// Reports
			auth.GET("/projects/:id/reports", r.handlers.Report.GetProjectReports)
			auth.GET("/projects/:id/reports/:tool", r.handlers.Report.GetProjectToolReport)
			auth.GET("/projects/:id/reports/download", r.handlers.Report.DownloadProjectReports)
			auth.GET("/projects/:id/reports/:tool/raw/:filename", r.handlers.Report.GetRawReportFile)
			auth.GET("/tasks/:id/report", r.handlers.Report.GetTaskReport)

			// SSE - Real-time events
			auth.GET("/events/stream", r.handlers.SSE.StreamEvents)

			// Diff - Scan result comparison
			auth.GET("/scans/diff", r.handlers.Diff.CompareScanResults)

			// Report Templates
			auth.GET("/report-templates", r.handlers.Report.ListTemplates)
			auth.GET("/report-templates/:id", r.handlers.Report.GetTemplate)
			auth.POST("/report-templates", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Report.CreateTemplate)
			auth.PUT("/report-templates/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Report.UpdateTemplate)
			auth.DELETE("/report-templates/:id", r.middleware.RequireRole(string(domain.RoleSuperAdmin), string(domain.RoleAdmin)), r.handlers.Report.DeleteTemplate)
			auth.POST("/reports/generate", r.handlers.Report.GenerateCustomReport)

			superAdmin := r.middleware.RequireRole(string(domain.RoleSuperAdmin))
			auth.GET("/cloud/config", superAdmin, r.handlers.Cloud.GetCloudConfig)
			auth.PUT("/cloud/config", superAdmin, r.handlers.Cloud.UpdateCloudConfig)

			auth.GET("/observer/status", r.handlers.Admin.GetObserverStatus)

			auth.GET("/tenants", superAdmin, r.handlers.Admin.ListTenants)
			auth.POST("/tenants", superAdmin, r.handlers.Admin.CreateTenant)
			auth.GET("/admin/users", superAdmin, r.handlers.Admin.ListAllUsers)
		}

		workers := v1.Group("/workers")
		workers.Use(r.middleware.WorkerAuth())
		{
			workers.POST("/register", r.handlers.Worker.RegisterWorker)
			workers.POST("/:id/deregister", r.handlers.Worker.DeregisterWorker)
			workers.POST("/:id/heartbeat", r.handlers.Worker.WorkerHeartbeat)
			workers.POST("/tasks/claim", r.handlers.Worker.WorkerClaimTask)
			workers.POST("/tasks/:id/result", r.handlers.Worker.WorkerSubmitResult)
			workers.POST("/tasks/:id/report", r.handlers.Worker.WorkerUploadReport)
			workers.POST("/commands/poll", r.handlers.Cloud.WorkerPollCommand)
			workers.POST("/commands/:id/result", r.handlers.Cloud.WorkerCommandResult)
		}
	}
}
