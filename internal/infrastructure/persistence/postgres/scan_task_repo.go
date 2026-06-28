package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"vuln-glm-1/internal/domain"
)

type scanTaskRepository struct {
	db *DB
}

func NewScanTaskRepository(db *DB) domain.ScanTaskRepository {
	return &scanTaskRepository{db: db}
}

func (r *scanTaskRepository) Create(ctx context.Context, task *domain.ScanTask) error {
	configJSON, err := json.Marshal(task.Config)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	query := `
		INSERT INTO scan_tasks (id, tenant_id, name, scan_type, status, priority, targets,
			tool_name, worker_node_id, config, result_summary, error_message,
			started_at, completed_at, created_at, updated_at, pipeline_id, pipeline_stage, target_source, project_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
	`

	_, err = r.db.ExecContext(ctx, query,
		task.ID, task.TenantID, task.Name, task.ScanType, task.Status, task.Priority,
		task.Targets, task.ToolName, task.WorkerNodeID, configJSON, task.ResultSummary,
		task.ErrorMessage, task.StartedAt, task.CompletedAt, task.CreatedAt, task.UpdatedAt,
			task.PipelineID, task.PipelineStage, task.TargetSource, task.ProjectID)

	return err
}

func (r *scanTaskRepository) BatchCreate(ctx context.Context, tasks []*domain.ScanTask) (int, error) {
	if len(tasks) == 0 {
		return 0, nil
	}
	batchSize := 500
	created := 0
	for batchStart := 0; batchStart < len(tasks); batchStart += batchSize {
		batchEnd := batchStart + batchSize
		if batchEnd > len(tasks) {
			batchEnd = len(tasks)
		}
		batch := tasks[batchStart:batchEnd]
		valueParts := make([]string, 0, len(batch))
		args := make([]interface{}, 0, len(batch)*20)
		paramIdx := 1
		for _, task := range batch {
			configJSON, _ := json.Marshal(task.Config)
			valueParts = append(valueParts, fmt.Sprintf("($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d)",
				paramIdx, paramIdx+1, paramIdx+2, paramIdx+3, paramIdx+4, paramIdx+5,
				paramIdx+6, paramIdx+7, paramIdx+8, paramIdx+9, paramIdx+10,
				paramIdx+11, paramIdx+12, paramIdx+13, paramIdx+14, paramIdx+15,
				paramIdx+16, paramIdx+17, paramIdx+18, paramIdx+19))
			paramIdx += 20
			args = append(args,
				task.ID, task.TenantID, task.Name, task.ScanType, task.Status, task.Priority,
				task.Targets, task.ToolName, task.WorkerNodeID, configJSON, task.ResultSummary,
				task.ErrorMessage, task.StartedAt, task.CompletedAt, task.CreatedAt, task.UpdatedAt,
				task.PipelineID, task.PipelineStage, task.TargetSource, task.ProjectID)
		}
		query := `INSERT INTO scan_tasks (id, tenant_id, name, scan_type, status, priority, targets,
			tool_name, worker_node_id, config, result_summary, error_message,
			started_at, completed_at, created_at, updated_at, pipeline_id, pipeline_stage, target_source, project_id)
			VALUES ` + strings.Join(valueParts, ",")
		result, err := r.db.ExecContext(ctx, query, args...)
		if err != nil {
			log.Printf("BatchCreate batch %d-%d failed: %v", batchStart, batchEnd, err)
			continue
		}
		affected, _ := result.RowsAffected()
		created += int(affected)
	}
	return created, nil
}

func (r *scanTaskRepository) Update(ctx context.Context, task *domain.ScanTask) error {
	configJSON, err := json.Marshal(task.Config)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	summaryJSON, err := json.Marshal(task.ResultSummary)
	if err != nil {
		return fmt.Errorf("marshal result_summary: %w", err)
	}

	query := `
		UPDATE scan_tasks
		SET status = $2, worker_node_id = $3, config = $4, result_summary = $5,
			error_message = $6, started_at = $7, completed_at = $8, retry_count = $9, updated_at = $10
		WHERE id = $1
	`

	_, err = r.db.ExecContext(ctx, query,
		task.ID, task.Status, task.WorkerNodeID, configJSON, summaryJSON,
		task.ErrorMessage, task.StartedAt, task.CompletedAt, task.RetryCount, task.UpdatedAt)

	return err
}

func (r *scanTaskRepository) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM scan_tasks WHERE id = $1", id)
	return err
}

func (r *scanTaskRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.ScanTask, error) {
	var task domain.ScanTask
	var configJSON, summaryJSON []byte
	var targets pq.StringArray

	err := r.db.QueryRowxContext(ctx, "SELECT * FROM scan_tasks WHERE id = $1", id).Scan(
		&task.ID, &task.TenantID, &task.Name, &task.ScanType, &task.Status, &task.Priority,
		&targets, &task.ToolName, &task.WorkerNodeID, &configJSON, &summaryJSON,
		&task.ErrorMessage, &task.StartedAt, &task.CompletedAt,
		&task.CreatedAt, &task.UpdatedAt, &task.RetryCount,
		&task.PipelineID, &task.PipelineStage, &task.TargetSource, &task.ProjectID,
	)

	if err != nil {
		return nil, err
	}

	task.Targets = targets

	if len(configJSON) > 0 {
		if err := json.Unmarshal(configJSON, &task.Config); err != nil {
			return nil, fmt.Errorf("unmarshal config: %w", err)
		}
	}
	if len(summaryJSON) > 0 {
		if err := json.Unmarshal(summaryJSON, &task.ResultSummary); err != nil {
			return nil, fmt.Errorf("unmarshal result_summary: %w", err)
		}
	}

	return &task, nil
}

func (r *scanTaskRepository) List(ctx context.Context, filter domain.ScanTaskFilter) ([]*domain.ScanTask, int64, error) {
	where := "WHERE 1=1"
	args := []interface{}{}
	argIdx := 1

	if filter.TenantID != uuid.Nil {
		where += fmt.Sprintf(" AND tenant_id = $%d", argIdx)
		args = append(args, filter.TenantID)
		argIdx++
	}

	if filter.Status != nil {
		where += fmt.Sprintf(" AND status = $%d", argIdx)
		args = append(args, *filter.Status)
		argIdx++
	}

	if filter.ScanType != nil {
		where += fmt.Sprintf(" AND scan_type = $%d", argIdx)
		args = append(args, *filter.ScanType)
		argIdx++
	}

	if filter.WorkerNodeID != nil {
		where += fmt.Sprintf(" AND worker_node_id = $%d", argIdx)
		args = append(args, *filter.WorkerNodeID)
		argIdx++
	}

	if filter.ProjectID != nil {
		where += fmt.Sprintf(" AND project_id = $%d", argIdx)
		args = append(args, *filter.ProjectID)
		argIdx++
	}

	if filter.Search != "" {
		where += fmt.Sprintf(" AND name ILIKE $%d", argIdx)
		args = append(args, "%"+filter.Search+"%")
		argIdx++
	}

	countQuery := "SELECT COUNT(*) FROM scan_tasks " + where
	var total int64
	if err := r.db.GetContext(ctx, &total, countQuery, args...); err != nil {
		return nil, 0, err
	}

	orderBy := "created_at DESC"
	if filter.OrderBy != "" {
		allowed := map[string]bool{"created_at": true, "updated_at": true, "status": true, "priority": true, "name": true}
		if allowed[filter.OrderBy] {
			dir := "DESC"
			if strings.EqualFold(filter.OrderDir, "ASC") {
				dir = "ASC"
			}
			orderBy = filter.OrderBy + " " + dir
		}
	}

	query := "SELECT * FROM scan_tasks " + where + " ORDER BY " + orderBy + " LIMIT $" + fmt.Sprint(argIdx) + " OFFSET $" + fmt.Sprint(argIdx+1)
	args = append(args, filter.Limit, filter.Offset)

	rows, err := r.db.QueryxContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var tasks []*domain.ScanTask
	for rows.Next() {
		var task domain.ScanTask
		var configJSON, summaryJSON []byte
		var targets pq.StringArray

		if err := rows.Scan(
			&task.ID, &task.TenantID, &task.Name, &task.ScanType, &task.Status, &task.Priority,
			&targets, &task.ToolName, &task.WorkerNodeID, &configJSON, &summaryJSON,
			&task.ErrorMessage, &task.StartedAt, &task.CompletedAt,
		&task.CreatedAt, &task.UpdatedAt, &task.RetryCount,
		&task.PipelineID, &task.PipelineStage, &task.TargetSource, &task.ProjectID,
		); err != nil {
			return nil, 0, err
		}

		task.Targets = targets

		if len(configJSON) > 0 {
			if err := json.Unmarshal(configJSON, &task.Config); err != nil {
				return nil, 0, fmt.Errorf("unmarshal config: %w", err)
			}
		}
		if len(summaryJSON) > 0 {
			if err := json.Unmarshal(summaryJSON, &task.ResultSummary); err != nil {
				return nil, 0, fmt.Errorf("unmarshal result_summary: %w", err)
			}
		}

		tasks = append(tasks, &task)
	}

	return tasks, total, nil
}

func (r *scanTaskRepository) ClaimTask(ctx context.Context, workerID uuid.UUID, availableTools []string) (*domain.ScanTask, error) {
	if len(availableTools) == 0 {
		return nil, nil
	}

	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var task domain.ScanTask
	var configJSON, summaryJSON []byte
	var targets pq.StringArray

	query := `
		SELECT id, tenant_id, name, scan_type, status, priority, targets, tool_name,
			worker_node_id, config, result_summary, error_message, started_at,
			completed_at, retry_count, pipeline_id, pipeline_stage, target_source,
			created_at, updated_at, project_id
		FROM scan_tasks
		WHERE status IN ('pending', 'queued')
			AND tool_name = ANY($1)
		ORDER BY priority ASC, created_at ASC
		LIMIT 1
		FOR UPDATE SKIP LOCKED
	`

	err = tx.QueryRowx(query, availableTools).Scan(
		&task.ID, &task.TenantID, &task.Name, &task.ScanType, &task.Status, &task.Priority,
		&targets, &task.ToolName, &task.WorkerNodeID, &configJSON, &summaryJSON,
		&task.ErrorMessage, &task.StartedAt, &task.CompletedAt,
		&task.RetryCount, &task.PipelineID, &task.PipelineStage, &task.TargetSource,
		&task.CreatedAt, &task.UpdatedAt, &task.ProjectID,
	)

	if err != nil {
		return nil, nil
	}

	task.Targets = targets

	if len(configJSON) > 0 {
		if err := json.Unmarshal(configJSON, &task.Config); err != nil {
			return nil, fmt.Errorf("unmarshal config: %w", err)
		}
	}
	if len(summaryJSON) > 0 {
		if err := json.Unmarshal(summaryJSON, &task.ResultSummary); err != nil {
			return nil, fmt.Errorf("unmarshal result_summary: %w", err)
		}
	}

	now := time.Now()
	task.Status = domain.ScanStatusRunning
	task.WorkerNodeID = &workerID
	task.StartedAt = &now
	task.UpdatedAt = now

	_, err = tx.Exec(`
		UPDATE scan_tasks
		SET status = $1, worker_node_id = $2, started_at = $3, updated_at = $4
		WHERE id = $5
	`, task.Status, task.WorkerNodeID, task.StartedAt, task.UpdatedAt, task.ID)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &task, nil
}

func (r *scanTaskRepository) GetPendingCount(ctx context.Context) (int64, error) {
	var count int64
	err := r.db.GetContext(ctx, &count, "SELECT COUNT(*) FROM scan_tasks WHERE status IN ('pending', 'queued')")
	return count, err
}

func (r *scanTaskRepository) GetRunningCount(ctx context.Context) (int64, error) {
	var count int64
	err := r.db.GetContext(ctx, &count, "SELECT COUNT(*) FROM scan_tasks WHERE status = 'running'")
	return count, err
}

func (r *scanTaskRepository) CancelTask(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "UPDATE scan_tasks SET status = 'cancelled', updated_at = NOW() WHERE id = $1 AND status IN ('pending', 'queued', 'running')", id)
	return err
}

func (r *scanTaskRepository) ClearWorkerTasks(ctx context.Context, workerID uuid.UUID) (int64, error) {
	result, err := r.db.ExecContext(ctx,
		"UPDATE scan_tasks SET status = 'pending', worker_node_id = NULL, started_at = NULL, updated_at = NOW() WHERE worker_node_id = $1 AND status = 'running'",
		workerID)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (r *scanTaskRepository) DeleteByProjectID(ctx context.Context, projectID uuid.UUID) (int64, error) {
	result, err := r.db.ExecContext(ctx, "DELETE FROM scan_tasks WHERE project_id = $1", projectID)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (r *scanTaskRepository) DeleteAllByTenantID(ctx context.Context, tenantID uuid.UUID, status string) (int64, error) {
	var query string
	var args []interface{}
	if status != "" {
		query = "DELETE FROM scan_tasks WHERE tenant_id = $1 AND status = $2"
		args = []interface{}{tenantID, status}
	} else {
		query = "DELETE FROM scan_tasks WHERE tenant_id = $1"
		args = []interface{}{tenantID}
	}
	result, err := r.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
