package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type workerNodeRepository struct {
	db *DB
}

func NewWorkerNodeRepository(db *DB) domain.WorkerNodeRepository {
	return &workerNodeRepository{db: db}
}

func (r *workerNodeRepository) Create(ctx context.Context, node *domain.WorkerNode) error {
	query := `
		INSERT INTO worker_nodes (id, name, status, available_tools, max_concurrent,
			running_tasks, completed_tasks, failed_tasks, ip_address, os_version,
			cpu_usage, memory_usage, disk_usage, instance_id, is_spot, last_heartbeat,
			last_seen_at, registered_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
		ON CONFLICT (name) DO UPDATE SET
			status = EXCLUDED.status,
			available_tools = EXCLUDED.available_tools,
			max_concurrent = EXCLUDED.max_concurrent,
			ip_address = EXCLUDED.ip_address,
			os_version = EXCLUDED.os_version,
			last_heartbeat = EXCLUDED.last_heartbeat,
			last_seen_at = EXCLUDED.last_seen_at,
			updated_at = EXCLUDED.updated_at
	`

	toolsJSON, err := json.Marshal(node.AvailableTools)
	if err != nil {
		return fmt.Errorf("marshal available_tools: %w", err)
	}
	_, err = r.db.ExecContext(ctx, query,
		node.ID, node.Name, node.Status, toolsJSON, node.MaxConcurrent,
		node.RunningTasks, node.CompletedTasks, node.FailedTasks, node.IPAddress,
		node.OSVersion, node.CPUUsage, node.MemoryUsage, node.DiskUsage,
		node.InstanceID, node.IsSpot, node.LastHeartbeat, node.LastSeenAt,
		node.RegisteredAt, node.CreatedAt, node.UpdatedAt)

	return err
}

func (r *workerNodeRepository) Update(ctx context.Context, node *domain.WorkerNode) error {
	query := `
		UPDATE worker_nodes
		SET status = $2, available_tools = $3, max_concurrent = $4, running_tasks = $5,
			completed_tasks = $6, failed_tasks = $7, ip_address = $8, os_version = $9,
			cpu_usage = $10, memory_usage = $11, disk_usage = $12, instance_id = $13,
			is_spot = $14, last_heartbeat = $15, last_seen_at = $16, updated_at = $17
		WHERE id = $1
	`

	toolsJSON, err := json.Marshal(node.AvailableTools)
	if err != nil {
		return fmt.Errorf("marshal available_tools: %w", err)
	}
	_, err = r.db.ExecContext(ctx, query,
		node.ID, node.Status, toolsJSON, node.MaxConcurrent, node.RunningTasks,
		node.CompletedTasks, node.FailedTasks, node.IPAddress, node.OSVersion,
		node.CPUUsage, node.MemoryUsage, node.DiskUsage, node.InstanceID,
		node.IsSpot, node.LastHeartbeat, node.LastSeenAt, node.UpdatedAt)

	return err
}

func (r *workerNodeRepository) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM worker_nodes WHERE id = $1", id)
	return err
}

func (r *workerNodeRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.WorkerNode, error) {
	return r.scanWorkerNodeRow(ctx, r.db.QueryRowxContext(ctx, "SELECT * FROM worker_nodes WHERE id = $1", id))
}

func (r *workerNodeRepository) GetByName(ctx context.Context, name string) (*domain.WorkerNode, error) {
	return r.scanWorkerNodeRow(ctx, r.db.QueryRowxContext(ctx, "SELECT * FROM worker_nodes WHERE name = $1", name))
}

func (r *workerNodeRepository) List(ctx context.Context, filter domain.WorkerNodeFilter) ([]*domain.WorkerNode, int64, error) {
	where := "WHERE terminated_at IS NULL"
	args := []interface{}{}
	argIdx := 1

	if filter.Status != nil {
		where += fmt.Sprintf(" AND status = $%d", argIdx)
		args = append(args, *filter.Status)
		argIdx++
	}

	if filter.IsSpot != nil {
		where += fmt.Sprintf(" AND is_spot = $%d", argIdx)
		args = append(args, *filter.IsSpot)
		argIdx++
	}

	if filter.Search != "" {
		where += fmt.Sprintf(" AND (name ILIKE $%d OR ip_address ILIKE $%d)", argIdx, argIdx)
		args = append(args, "%"+filter.Search+"%")
		argIdx++
	}

	countQuery := "SELECT COUNT(*) FROM worker_nodes " + where
	var total int64
	if err := r.db.GetContext(ctx, &total, countQuery, args...); err != nil {
		return nil, 0, err
	}

	query := "SELECT * FROM worker_nodes " + where + " ORDER BY registered_at DESC LIMIT $" + fmt.Sprint(argIdx) + " OFFSET $" + fmt.Sprint(argIdx+1)
	args = append(args, filter.Limit, filter.Offset)

	rows, err := r.db.QueryxContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var nodes []*domain.WorkerNode
	for rows.Next() {
		node, err := r.scanWorkerNodeRow(ctx, rows)
		if err != nil {
			return nil, 0, err
		}
		nodes = append(nodes, node)
	}

	return nodes, total, nil
}

func (r *workerNodeRepository) UpdateHeartbeat(ctx context.Context, heartbeat domain.WorkerHeartbeat) error {
	query := `
		UPDATE worker_nodes
		SET cpu_usage = $2, memory_usage = $3, disk_usage = $4,
			running_tasks = $5, last_heartbeat = NOW(), last_seen_at = NOW(),
			status = CASE WHEN $5 >= max_concurrent THEN 'busy' ELSE 'online' END,
			updated_at = NOW()
		WHERE id = $1
	`

	_, err := r.db.ExecContext(ctx, query,
		heartbeat.NodeID, heartbeat.CPUUsage, heartbeat.MemoryUsage,
		heartbeat.DiskUsage, heartbeat.Running)

	return err
}

func (r *workerNodeRepository) GetAvailableNode(ctx context.Context, toolName string) (*domain.WorkerNode, error) {
	var node domain.WorkerNode
	var toolsJSON []byte

	query := `
		SELECT * FROM worker_nodes
		WHERE status = 'online'
			AND running_tasks < max_concurrent
			AND available_tools::jsonb ? $1
			AND terminated_at IS NULL
		ORDER BY running_tasks ASC
		LIMIT 1
		FOR UPDATE SKIP LOCKED
	`

	err := r.db.QueryRowxContext(ctx, query, toolName).Scan(
		&node.ID, &node.Name, &node.Status, &toolsJSON, &node.MaxConcurrent,
		&node.RunningTasks, &node.CompletedTasks, &node.FailedTasks, &node.IPAddress,
		&node.OSVersion, &node.CPUUsage, &node.MemoryUsage, &node.DiskUsage,
		&node.InstanceID, &node.IsSpot, &node.LastHeartbeat, &node.LastSeenAt,
		&node.RegisteredAt, &node.TerminatedAt, &node.CreatedAt, &node.UpdatedAt,
	)

	if err != nil {
		return nil, nil
	}

	if len(toolsJSON) > 0 {
		if err := json.Unmarshal(toolsJSON, &node.AvailableTools); err != nil {
			return nil, fmt.Errorf("unmarshal available_tools: %w", err)
		}
	}

	return &node, nil
}

func (r *workerNodeRepository) GetIdleNodes(ctx context.Context, idleDuration time.Duration) ([]*domain.WorkerNode, error) {
	cutoffTime := time.Now().Add(-idleDuration)

	query := `
		SELECT * FROM worker_nodes
		WHERE status = 'online'
			AND running_tasks = 0
			AND last_heartbeat < $1
			AND is_spot = true
			AND terminated_at IS NULL
		ORDER BY last_heartbeat ASC
	`

	rows, err := r.db.QueryxContext(ctx, query, cutoffTime)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var nodes []*domain.WorkerNode
	for rows.Next() {
		node, err := r.scanWorkerNodeRow(ctx, rows)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}

	return nodes, nil
}

func (r *workerNodeRepository) GetStats(ctx context.Context) (*domain.WorkerStats, error) {
	stats := &domain.WorkerStats{}
	idleCutoff := time.Now().Add(-5 * time.Minute)

	query := `
		SELECT
			COUNT(*) FILTER (WHERE terminated_at IS NULL) AS total,
			COUNT(*) FILTER (WHERE status = 'online' AND terminated_at IS NULL) AS online,
			COUNT(*) FILTER (WHERE status = 'offline' AND terminated_at IS NULL) AS offline,
			COUNT(*) FILTER (WHERE status = 'busy' AND terminated_at IS NULL) AS busy,
			COUNT(*) FILTER (WHERE status = 'provisioning' AND terminated_at IS NULL) AS provisioning,
			COUNT(*) FILTER (WHERE status = 'terminating' AND terminated_at IS NULL) AS terminating,
			COALESCE(SUM(running_tasks) FILTER (WHERE terminated_at IS NULL), 0) AS total_running,
			COALESCE(SUM(max_concurrent) FILTER (WHERE terminated_at IS NULL), 0) AS total_capacity,
			COUNT(*) FILTER (WHERE status = 'online' AND running_tasks = 0 AND last_heartbeat < $1 AND terminated_at IS NULL) AS idle_count
		FROM worker_nodes
	`

	err := r.db.QueryRowxContext(ctx, query, idleCutoff).Scan(
		&stats.Total, &stats.Online, &stats.Offline, &stats.Busy,
		&stats.Provisioning, &stats.Terminating, &stats.TotalRunning,
		&stats.TotalCapacity, &stats.IdleCount,
	)
	if err != nil {
		return nil, fmt.Errorf("query worker stats: %w", err)
	}

	return stats, nil
}

func (r *workerNodeRepository) MarkTerminated(ctx context.Context, id uuid.UUID) error {
	now := time.Now()
	_, err := r.db.ExecContext(ctx, "UPDATE worker_nodes SET status = 'terminating', terminated_at = $1, updated_at = $1 WHERE id = $2", now, id)
	return err
}

func (r *workerNodeRepository) MarkStaleOffline(ctx context.Context, staleBefore time.Time) (int64, error) {
	result, err := r.db.ExecContext(ctx,
		"UPDATE worker_nodes SET status = 'offline', updated_at = NOW() WHERE status IN ('online', 'busy') AND last_heartbeat < $1 AND terminated_at IS NULL",
		staleBefore,
	)
	if err != nil {
		return 0, err
	}
	affected, _ := result.RowsAffected()
	return affected, nil
}

func (r *workerNodeRepository) scanWorkerNodeRow(ctx context.Context, row scanner) (*domain.WorkerNode, error) {
	var node domain.WorkerNode
	var toolsJSON []byte
	err := row.Scan(
		&node.ID, &node.Name, &node.Status, &toolsJSON, &node.MaxConcurrent,
		&node.RunningTasks, &node.CompletedTasks, &node.FailedTasks, &node.IPAddress,
		&node.OSVersion, &node.CPUUsage, &node.MemoryUsage, &node.DiskUsage,
		&node.InstanceID, &node.IsSpot, &node.LastHeartbeat, &node.LastSeenAt,
		&node.RegisteredAt, &node.TerminatedAt, &node.CreatedAt, &node.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if len(toolsJSON) > 0 {
		if err := json.Unmarshal(toolsJSON, &node.AvailableTools); err != nil {
			return nil, fmt.Errorf("unmarshal available_tools: %w", err)
		}
	}
	return &node, nil
}

