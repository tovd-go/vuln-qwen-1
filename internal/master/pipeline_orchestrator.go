package master

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type PipelineOrchestrator struct {
	pipelineRepo domain.PipelineRepository
	taskRepo     domain.ScanTaskRepository
}

func NewPipelineOrchestrator(pipelineRepo domain.PipelineRepository, taskRepo domain.ScanTaskRepository) *PipelineOrchestrator {
	return &PipelineOrchestrator{
		pipelineRepo: pipelineRepo,
		taskRepo:     taskRepo,
	}
}

// CreatePipelines classifies targets, creates pipelines per asset type, and starts the first stage.
func (o *PipelineOrchestrator) CreatePipelines(ctx context.Context, tenantID uuid.UUID, name string, targets []string, cfg domain.PipelineConfig) ([]*domain.ScanPipeline, error) {
	groups := domain.ClassifyAssets(targets)
	if len(groups) == 0 {
		return nil, fmt.Errorf("no valid targets")
	}

	var pipelines []*domain.ScanPipeline
	for assetType, typedTargets := range groups {
		pipelineName := fmt.Sprintf("%s (%s)", name, assetType)
		p := domain.NewScanPipeline(tenantID, pipelineName, assetType, typedTargets, cfg)
		p.Status = domain.PipelineRunning
		now := time.Now()
		p.StartedAt = &now

		if err := o.pipelineRepo.Create(ctx, p); err != nil {
			return nil, fmt.Errorf("create pipeline: %w", err)
		}

		// Create first stage task
		if err := o.createStageTask(ctx, p, 0); err != nil {
			log.Printf("[Pipeline] Failed to create first stage task for pipeline %s: %v", p.ID, err)
			p.Status = domain.PipelineFailed
			p.ErrorMessage = fmt.Sprintf("stage 0 failed: %v", err)
			o.pipelineRepo.Update(ctx, p)
			continue
		}

		pipelines = append(pipelines, p)
	}

	return pipelines, nil
}

// OnStageComplete is called when a pipeline stage's task completes successfully.
func (o *PipelineOrchestrator) OnStageComplete(ctx context.Context, pipelineID uuid.UUID, stageIndex int, results []domain.ParsedResult) {
	p, err := o.pipelineRepo.GetByID(ctx, pipelineID)
	if err != nil {
		log.Printf("[Pipeline] Failed to get pipeline %s: %v", pipelineID, err)
		return
	}

	if stageIndex >= len(p.Stages) {
		return
	}

	// Update current stage status
	p.Stages[stageIndex].Status = domain.ScanStatusCompleted
	now := time.Now()
	p.Stages[stageIndex].CompletedAt = &now
	p.Stages[stageIndex].AssetCount = len(results)

	// Extract targets for next stage
	nextStage := stageIndex + 1
	if nextStage >= len(p.Stages) {
		// Pipeline complete
		p.Status = domain.PipelineCompleted
		p.CompletedAt = &now
		p.CurrentStage = stageIndex
		o.pipelineRepo.Update(ctx, p)
		log.Printf("[Pipeline] Pipeline %s completed (%d stages)", p.ID, len(p.Stages))
		return
	}

	nextTargets := extractTargetsForNextStage(p.Stages[stageIndex].OutputKey, p.Stages[nextStage].ToolName, results)
	if len(nextTargets) == 0 {
		// No targets to feed into next stage — skip remaining stages
		log.Printf("[Pipeline] No targets extracted for stage %d, completing pipeline %s", nextStage, p.ID)
		p.Status = domain.PipelineCompleted
		p.CompletedAt = &now
		p.CurrentStage = stageIndex
		o.pipelineRepo.Update(ctx, p)
		return
	}

	// Cap targets if configured
	if p.Config.MaxTargetsPerStage > 0 && len(nextTargets) > p.Config.MaxTargetsPerStage {
		log.Printf("[Pipeline] Capping targets from %d to %d for stage %d", len(nextTargets), p.Config.MaxTargetsPerStage, nextStage)
		nextTargets = nextTargets[:p.Config.MaxTargetsPerStage]
	}

	p.CurrentStage = nextStage
	p.Stages[nextStage].Targets = nextTargets

	if err := o.createStageTask(ctx, p, nextStage); err != nil {
		log.Printf("[Pipeline] Failed to create stage %d task: %v", nextStage, err)
		if p.Config.StopOnFailure {
			p.Status = domain.PipelineFailed
			p.ErrorMessage = fmt.Sprintf("stage %d task creation failed: %v", nextStage, err)
			p.CompletedAt = &now
		}
	}

	o.pipelineRepo.Update(ctx, p)
}

// OnStageFailed is called when a pipeline stage's task fails.
func (o *PipelineOrchestrator) OnStageFailed(ctx context.Context, pipelineID uuid.UUID, stageIndex int, errMsg string) {
	p, err := o.pipelineRepo.GetByID(ctx, pipelineID)
	if err != nil {
		return
	}

	if stageIndex >= len(p.Stages) {
		return
	}

	p.Stages[stageIndex].Status = domain.ScanStatusFailed
	now := time.Now()
	p.Stages[stageIndex].CompletedAt = &now

	if p.Config.StopOnFailure {
		p.Status = domain.PipelineFailed
		p.ErrorMessage = fmt.Sprintf("stage %d failed: %s", stageIndex, errMsg)
		p.CompletedAt = &now
	} else {
		// Try to continue to next stage with original targets
		nextStage := stageIndex + 1
		if nextStage < len(p.Stages) {
			p.Stages[nextStage].Targets = p.Stages[0].Targets
			p.CurrentStage = nextStage
			o.createStageTask(ctx, p, nextStage)
		} else {
			p.Status = domain.PipelineCompleted
			p.CompletedAt = &now
		}
	}

	o.pipelineRepo.Update(ctx, p)
}

func (o *PipelineOrchestrator) createStageTask(ctx context.Context, p *domain.ScanPipeline, stageIndex int) error {
	stage := &p.Stages[stageIndex]
	if len(stage.Targets) == 0 {
		return fmt.Errorf("no targets for stage %d", stageIndex)
	}

	task := domain.NewScanTask(p.TenantID, fmt.Sprintf("%s [stage %d: %s]", p.Name, stageIndex, stage.StageType), stage.StageType, stage.Targets)
	task.PipelineID = &p.ID
	stageIdx := stageIndex
	task.PipelineStage = &stageIdx
	task.TargetSource = fmt.Sprintf("pipeline:%s", stage.OutputKey)
	task.ToolName = stage.ToolName
	task.Priority = 3

	// IP/subnet targets → full port scan
	if p.InputType == domain.AssetTypeIP || p.InputType == domain.AssetTypeSubnet {
		if stage.ToolName == "naabu" {
			task.Config.Ports = "-"
			task.Config.RateLimit = 1000
			task.Config.Timeout = 600
		}
	}

	if err := o.taskRepo.Create(ctx, task); err != nil {
		return fmt.Errorf("create task: %w", err)
	}

	stage.TaskID = &task.ID
	stage.Status = domain.ScanStatusPending
	return nil
}

// extractTargetsForNextStage transforms results from one stage into targets for the next.
func extractTargetsForNextStage(outputKey, nextTool string, results []domain.ParsedResult) []string {
	seen := map[string]bool{}
	var targets []string

	for _, r := range results {
		var t string

		switch outputKey {
		case "subdomains":
			// subfinder results: extract host
			if r.Host != "" {
				t = r.Host
			}
		case "open_ports":
			// naabu results: format as host:port
			if r.Host != "" && r.Port > 0 {
				t = fmt.Sprintf("%s:%d", r.Host, r.Port)
			} else if r.Host != "" {
				t = r.Host
			}
		case "http_services":
			// httpx results: construct URL from host/port/protocol
			if r.Host != "" {
				if r.Protocol != "" && r.Port > 0 {
					t = fmt.Sprintf("%s://%s:%d", r.Protocol, r.Host, r.Port)
				} else if r.Port > 0 {
					t = fmt.Sprintf("%s:%d", r.Host, r.Port)
				} else {
					t = r.Host
				}
			}
		default:
			if r.Host != "" {
				t = r.Host
			}
		}

		if t != "" && !seen[t] {
			seen[t] = true
			targets = append(targets, t)
		}
	}

	return targets
}

func (o *PipelineOrchestrator) GetPipeline(ctx context.Context, id uuid.UUID) (*domain.ScanPipeline, error) {
	return o.pipelineRepo.GetByID(ctx, id)
}

func (o *PipelineOrchestrator) ListPipelines(ctx context.Context, tenantID uuid.UUID, limit, offset int) ([]*domain.ScanPipeline, int64, error) {
	return o.pipelineRepo.List(ctx, tenantID, limit, offset)
}

func (o *PipelineOrchestrator) UpdatePipeline(ctx context.Context, p *domain.ScanPipeline) error {
	return o.pipelineRepo.Update(ctx, p)
}
