package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"vuln-glm-1/internal/domain"
)

type pipelineRepository struct {
	db *DB
}

func NewPipelineRepository(db *DB) domain.PipelineRepository {
	return &pipelineRepository{db: db}
}

func (r *pipelineRepository) Create(ctx context.Context, p *domain.ScanPipeline) error {
	stagesJSON, err := json.Marshal(p.Stages)
	if err != nil {
		return fmt.Errorf("marshal stages: %w", err)
	}
	configJSON, err := json.Marshal(p.Config)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	query := `
		INSERT INTO scan_pipelines (id, tenant_id, name, status, input_type, input_targets,
			stages, config, current_stage, error_message, started_at, completed_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
	`
	_, err = r.db.ExecContext(ctx, query,
		p.ID, p.TenantID, p.Name, p.Status, p.InputType, pq.StringArray(p.InputTargets),
		stagesJSON, configJSON, p.CurrentStage, p.ErrorMessage,
		p.StartedAt, p.CompletedAt, p.CreatedAt, p.UpdatedAt)
	return err
}

func (r *pipelineRepository) Update(ctx context.Context, p *domain.ScanPipeline) error {
	stagesJSON, err := json.Marshal(p.Stages)
	if err != nil {
		return fmt.Errorf("marshal stages: %w", err)
	}
	configJSON, err := json.Marshal(p.Config)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	query := `
		UPDATE scan_pipelines
		SET status = $2, stages = $3, config = $4, current_stage = $5, error_message = $6,
			started_at = $7, completed_at = $8, updated_at = NOW()
		WHERE id = $1
	`
	_, err = r.db.ExecContext(ctx, query,
		p.ID, p.Status, stagesJSON, configJSON, p.CurrentStage, p.ErrorMessage,
		p.StartedAt, p.CompletedAt)
	return err
}

func (r *pipelineRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.ScanPipeline, error) {
	var p domain.ScanPipeline
	var stagesJSON, configJSON []byte
	var inputTargets pq.StringArray

	err := r.db.QueryRowxContext(ctx, "SELECT * FROM scan_pipelines WHERE id = $1", id).Scan(
		&p.ID, &p.TenantID, &p.Name, &p.Status, &p.InputType, &inputTargets,
		&stagesJSON, &configJSON, &p.CurrentStage, &p.ErrorMessage,
		&p.StartedAt, &p.CompletedAt, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}

	p.InputTargets = inputTargets

	if len(stagesJSON) > 0 {
		if err := json.Unmarshal(stagesJSON, &p.Stages); err != nil {
			return nil, fmt.Errorf("unmarshal stages: %w", err)
		}
	}
	if len(configJSON) > 0 {
		if err := json.Unmarshal(configJSON, &p.Config); err != nil {
			return nil, fmt.Errorf("unmarshal config: %w", err)
		}
	}

	return &p, nil
}

func (r *pipelineRepository) List(ctx context.Context, tenantID uuid.UUID, limit, offset int) ([]*domain.ScanPipeline, int64, error) {
	var total int64
	if err := r.db.GetContext(ctx, &total, "SELECT COUNT(*) FROM scan_pipelines WHERE tenant_id = $1", tenantID); err != nil {
		return nil, 0, err
	}

	rows, err := r.db.QueryxContext(ctx,
		"SELECT * FROM scan_pipelines WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3",
		tenantID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var pipelines []*domain.ScanPipeline
	for rows.Next() {
		var p domain.ScanPipeline
		var stagesJSON, configJSON []byte
		var inputTargets pq.StringArray

		if err := rows.Scan(
			&p.ID, &p.TenantID, &p.Name, &p.Status, &p.InputType, &inputTargets,
			&stagesJSON, &configJSON, &p.CurrentStage, &p.ErrorMessage,
			&p.StartedAt, &p.CompletedAt, &p.CreatedAt, &p.UpdatedAt,
		); err != nil {
			return nil, 0, err
		}

		p.InputTargets = inputTargets

		if len(stagesJSON) > 0 {
			json.Unmarshal(stagesJSON, &p.Stages)
		}
		if len(configJSON) > 0 {
			json.Unmarshal(configJSON, &p.Config)
		}

		pipelines = append(pipelines, &p)
	}

	return pipelines, total, nil
}
