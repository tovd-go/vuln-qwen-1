package application

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/master"
)

type ScanService struct {
	taskRepo     domain.ScanTaskRepository
	scheduler    *master.Scheduler
	pipelineOrch *master.PipelineOrchestrator
}

func NewScanService(
	taskRepo domain.ScanTaskRepository,
	scheduler *master.Scheduler,
	pipelineOrch *master.PipelineOrchestrator,
) *ScanService {
	return &ScanService{
		taskRepo:     taskRepo,
		scheduler:    scheduler,
		pipelineOrch: pipelineOrch,
	}
}

func (s *ScanService) List(ctx context.Context, tenantID uuid.UUID, filter domain.ScanTaskFilter) ([]*domain.ScanTask, int64, error) {
	filter.TenantID = tenantID
	if filter.Limit <= 0 || filter.Limit > 500 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	return s.taskRepo.List(ctx, filter)
}

func (s *ScanService) GetByID(ctx context.Context, tenantID, id uuid.UUID) (*domain.ScanTask, error) {
	task, err := s.taskRepo.GetByID(ctx, id)
	if err != nil {
		return nil, domain.ErrNotFound
	}
	if task.TenantID != tenantID {
		return nil, domain.ErrForbidden
	}
	return task, nil
}

func (s *ScanService) Create(ctx context.Context, tenantID uuid.UUID, name string, scanType domain.ScanType, targets []string, priority int, config domain.ScanConfig) (*domain.ScanTask, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("targets required")
	}
	if len(targets) > 10000 {
		return nil, fmt.Errorf("too many targets (max 10000)")
	}

	validated := make([]string, 0, len(targets))
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if len(t) > 0 && len(t) <= 512 && !isPrivateTarget(t) {
			validated = append(validated, t)
		}
	}
	if len(validated) == 0 {
		return nil, fmt.Errorf("no valid targets")
	}

	task := domain.NewScanTask(tenantID, name, scanType, validated)
	task.Priority = priority
	if task.Priority == 0 {
		task.Priority = 5
	}
	if config.Timeout != 0 {
		task.Config.Timeout = config.Timeout
	}
	if config.RateLimit != 0 {
		task.Config.RateLimit = config.RateLimit
	}
	if config.Concurrency != 0 {
		task.Config.Concurrency = config.Concurrency
	}
	if len(config.Tags) > 0 {
		task.Config.Tags = config.Tags
	}
	if len(config.Severity) > 0 {
		task.Config.Severity = config.Severity
	}

	if err := s.taskRepo.Create(ctx, task); err != nil {
		return nil, err
	}
	return task, nil
}

func (s *ScanService) Cancel(ctx context.Context, id uuid.UUID) error {
	return s.taskRepo.CancelTask(ctx, id)
}

func (s *ScanService) Delete(ctx context.Context, tenantID, id uuid.UUID) error {
	task, err := s.taskRepo.GetByID(ctx, id)
	if err != nil {
		return domain.ErrNotFound
	}
	if task.TenantID != tenantID {
		return domain.ErrForbidden
	}
	return s.taskRepo.Delete(ctx, id)
}

func (s *ScanService) DeleteAll(ctx context.Context, tenantID uuid.UUID, status *domain.ScanTaskStatus) (int64, error) {
	statusStr := ""
	if status != nil {
		statusStr = string(*status)
	}
	return s.taskRepo.DeleteAllByTenantID(ctx, tenantID, statusStr)
}

func (s *ScanService) BatchCreate(ctx context.Context, tenantID uuid.UUID, targets []string, scanTypes []domain.ScanType, namePrefix string) (int, error) {
	if len(targets) > 1000 {
		return 0, fmt.Errorf("too many targets (max 1000)")
	}
	if namePrefix == "" {
		namePrefix = "batch"
	}

	validTargets := make([]string, 0, len(targets))
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t != "" && len(t) <= 512 && !isPrivateTarget(t) {
			validTargets = append(validTargets, t)
		}
	}
	if len(validTargets) == 0 {
		return 0, fmt.Errorf("no valid targets")
	}

	created := 0
	for _, scanType := range scanTypes {
		name := fmt.Sprintf("%s-%s", namePrefix, scanType)
		task := domain.NewScanTask(tenantID, name, scanType, validTargets)
		if err := s.taskRepo.Create(ctx, task); err != nil {
			continue
		}
		created++
	}
	return created, nil
}

func (s *ScanService) SmartScan(ctx context.Context, tenantID uuid.UUID, name string, targets []string, config domain.PipelineConfig) ([]*domain.ScanPipeline, error) {
	if s.pipelineOrch == nil {
		return nil, fmt.Errorf("pipeline orchestrator not configured")
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("targets required")
	}
	if config.Timeout == 0 {
		config.Timeout = 1800
	}
	return s.pipelineOrch.CreatePipelines(ctx, tenantID, name, targets, config)
}

func (s *ScanService) GetStatus(ctx context.Context) map[string]interface{} {
	return s.scheduler.GetStatusWithContext(ctx)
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
			octet := 0
			fmt.Sscanf(parts[1], "%d", &octet)
			if octet >= 16 && octet <= 31 {
				return true
			}
		}
	}
	return false
}
