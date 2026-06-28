package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/gin-gonic/gin"

	"vuln-glm-1/internal/application"
	"vuln-glm-1/internal/cloud"
	"vuln-glm-1/internal/infrastructure/config"
	"vuln-glm-1/internal/infrastructure/logger"
	postgresrepo "vuln-glm-1/internal/infrastructure/persistence/postgres"
	"vuln-glm-1/internal/infrastructure/queue"
	"vuln-glm-1/internal/infrastructure/otel"
	"vuln-glm-1/internal/infrastructure/scanner"
	"vuln-glm-1/internal/interfaces/api"
	"vuln-glm-1/internal/master"
	"vuln-glm-1/internal/notification"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to config file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// Initialize structured logger
	logger.Init(cfg.Log.Level, cfg.Log.Format)
	defer logger.L.Sync()

	logger.L.Info("Starting vuln-platform server")

	if cfg.Server.Mode == "release" {
		gin.SetMode(gin.ReleaseMode)
	}

	// Initialize OpenTelemetry
	if err := otel.Init("vuln-platform"); err != nil {
		logger.L.Warnf("OpenTelemetry init failed: %v", err)
	}

	// Database
	db, err := postgresrepo.NewDB(cfg.Database)
	if err != nil {
		logger.L.Fatalf("Failed to connect to database: %v", err)
	}
	defer db.DB.Close()

	// Repositories
	assetRepo := postgresrepo.NewAssetRepository(db)
	vulnRepo := postgresrepo.NewVulnerabilityRepository(db)
	taskRepo := postgresrepo.NewScanTaskRepository(db)
	toolRepo := postgresrepo.NewToolRepository(db)
	workerRepo := postgresrepo.NewWorkerNodeRepository(db)
	userRepo := postgresrepo.NewUserRepository(db)
	tenantRepo := postgresrepo.NewTenantRepository(db)
	pipelineRepo := postgresrepo.NewPipelineRepository(db)
	projectRepo := postgresrepo.NewProjectRepository(db)
	templateRepo := postgresrepo.NewReportTemplateRepository(db)

	if err := toolRepo.InitializeBuiltin(context.Background()); err != nil {
		logger.L.Warnf("Failed to initialize builtin tools: %v", err)
	}

	// Message queue (in-memory by default, NATS if configured)
	msgQueue := queue.NewMemoryQueue()

	// Master components
	scheduler := master.NewScheduler(taskRepo, workerRepo)
	nodeManager := master.NewNodeManager(workerRepo)
	notifier := notification.NewNotifier()
	resultProcessor := master.NewResultProcessor(assetRepo, vulnRepo, taskRepo, tenantRepo, notifier)
	pipelineOrch := master.NewPipelineOrchestrator(pipelineRepo, taskRepo)

	// Application services (Phase 3: will be wired to handlers)
	_ = application.NewAssetService(assetRepo)
	_ = application.NewVulnService(vulnRepo)
	_ = application.NewScanService(taskRepo, scheduler, pipelineOrch)
	exportService := application.NewExportService(assetRepo, vulnRepo, "/tmp/vuln-exports")

	// Local scanner fallback
	localScanner := scanner.NewLocalScanner(cfg.Worker.ToolsDir, "")
	_ = localScanner // used when no workers are available

	// API layer
	middleware := api.NewAuthMiddleware(cfg.JWT.Secret, cfg.Worker.Secret)
	authHandler := api.NewAuthHandler(userRepo, tenantRepo, cfg.JWT.Secret, cfg.JWT.Expiration)

	// Cloud client
	var cloudClientForHandler *cloud.TencentCloudClient
	if cfg.Cloud.TencentCloud.SecretID == "" {
		// Try loading persisted config
		tempHandlerSet := api.NewHandlerSet(
			assetRepo, vulnRepo, taskRepo, toolRepo, workerRepo, userRepo, tenantRepo,
			projectRepo, templateRepo, scheduler, nodeManager, resultProcessor, pipelineOrch,
			nil, exportService, api.AppConfig{},
		)
		if persisted := tempHandlerSet.Cloud.LoadPersistedCloudConfig(); persisted != nil && persisted.SecretID != "" {
			cfg.Cloud.TencentCloud = *persisted
		}
	}
	if cfg.Cloud.TencentCloud.SecretID != "" {
		cc, err := cloud.NewTencentCloudClient(cfg.Cloud.TencentCloud)
		if err != nil {
			logger.L.Warnf("Cloud client init failed: %v", err)
		} else {
			cloudClientForHandler = cc
		}
	}

	// Determine external URL for workers
	serverExtURL := cfg.Worker.ServerURL
	if strings.Contains(serverExtURL, "localhost") || strings.Contains(serverExtURL, "127.0.0.1") || serverExtURL == "" {
		if resp, err := http.Get("http://metadata.tencentyun.com/latest/meta-data/local-ipv4"); err == nil {
			if ip, err := io.ReadAll(resp.Body); err == nil && len(ip) > 0 {
				serverExtURL = fmt.Sprintf("http://%s:%d", strings.TrimSpace(string(ip)), cfg.Server.Port)
				logger.L.Infof("Detected private IP for worker callback: %s", serverExtURL)
			}
			resp.Body.Close()
		}
		if strings.Contains(serverExtURL, "localhost") || strings.Contains(serverExtURL, "127.0.0.1") || serverExtURL == "" {
			if resp, err := http.Get("http://metadata.tencentyun.com/latest/meta-data/public-ipv4"); err == nil {
				if ip, err := io.ReadAll(resp.Body); err == nil && len(ip) > 0 {
					serverExtURL = fmt.Sprintf("http://%s:%d", strings.TrimSpace(string(ip)), cfg.Server.Port)
					logger.L.Infof("Detected public IP for worker callback: %s", serverExtURL)
				}
				resp.Body.Close()
			}
		}
	}

	// Create HandlerSet with all dependencies
	appCfg := api.AppConfig{
		ServerURL:    serverExtURL,
		WorkerSecret: cfg.Worker.Secret,
		ConfigDir:    "/opt/vuln-platform/config",
	}
	handlerSet := api.NewHandlerSet(
		assetRepo, vulnRepo, taskRepo, toolRepo, workerRepo, userRepo, tenantRepo,
		projectRepo, templateRepo, scheduler, nodeManager, resultProcessor, pipelineOrch,
		cloudClientForHandler, exportService, appCfg,
	)

	// Router
	router := api.NewRouter(handlerSet, authHandler, middleware)

	api.SetAuditDB(db.DB)

	engine := gin.New()
	engine.Use(gin.Recovery())
	router.Setup(engine)

	// Prometheus metrics endpoint
	engine.GET("/metrics", func(c *gin.Context) {
		otel.Handler()(c.Writer, c.Request)
	})

	// Auto-scaler
	var autoScaler *cloud.AutoScaler
	if cfg.Cloud.AutoScale.Enabled && cfg.Cloud.TencentCloud.SecretID != "" {
		tencentClient, err := cloud.NewTencentCloudClient(cfg.Cloud.TencentCloud)
		if err != nil {
			logger.L.Warnf("Failed to create Tencent Cloud client: %v", err)
		} else {
			autoScaler = cloud.NewAutoScaler(tencentClient, workerRepo, taskRepo, cfg.Cloud.AutoScale, serverExtURL, cfg.Worker.Secret)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start background services
	msgQueue.Start(ctx)
	scheduler.Start(ctx)
	nodeManager.Start(ctx)
	if autoScaler != nil {
		autoScaler.Start(ctx)
	}

	// Register worker metrics
	otel.RegisterWorkerMetrics(ctx,
		func() int64 {
			stats, _ := workerRepo.GetStats(context.Background())
			if stats != nil {
				return stats.Online
			}
			return 0
		},
		func() int64 {
			running, _ := taskRepo.GetRunningCount(context.Background())
			return running
		},
	)

	srv := &http.Server{
		Addr:         fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
		Handler:      engine,
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
	}

	go func() {
		logger.L.Infof("Server listening on %s", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.L.Fatalf("Failed to start server: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.L.Info("Shutting down server...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer shutdownCancel()

	scheduler.Stop()
	nodeManager.Stop()
	msgQueue.Stop()
	otel.Shutdown(shutdownCtx)
	if autoScaler != nil {
		autoScaler.Stop()
	}

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.L.Errorf("Server forced to shutdown: %v", err)
	}

	logger.L.Info("Server stopped")
}
