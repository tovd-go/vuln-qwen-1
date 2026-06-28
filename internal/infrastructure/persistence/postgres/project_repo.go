package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type projectRepository struct {
	db *DB
}

func NewProjectRepository(db *DB) domain.ProjectRepository {
	return &projectRepository{db: db}
}

func (r *projectRepository) Create(ctx context.Context, p *domain.Project) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO projects (id, tenant_id, name, description, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		p.ID, p.TenantID, p.Name, p.Description, p.Status, p.CreatedAt, p.UpdatedAt)
	return err
}

func (r *projectRepository) Update(ctx context.Context, p *domain.Project) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE projects SET name=$2, description=$3, status=$4, updated_at=$5 WHERE id=$1`,
		p.ID, p.Name, p.Description, p.Status, p.UpdatedAt)
	return err
}

func (r *projectRepository) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM projects WHERE id=$1`, id)
	return err
}

func (r *projectRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.Project, error) {
	var p domain.Project
	err := r.db.GetContext(ctx, &p, `SELECT * FROM projects WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (r *projectRepository) List(ctx context.Context, filter domain.ProjectFilter) ([]*domain.Project, int64, error) {
	where := []string{"1=1"}
	args := []interface{}{}
	argN := 1

	if filter.TenantID != uuid.Nil {
		where = append(where, fmt.Sprintf("tenant_id = $%d", argN))
		args = append(args, filter.TenantID)
		argN++
	}
	if filter.Status != "" {
		where = append(where, fmt.Sprintf("status = $%d", argN))
		args = append(args, filter.Status)
		argN++
	}
	if filter.Search != "" {
		where = append(where, fmt.Sprintf("name ILIKE $%d", argN))
		args = append(args, "%"+filter.Search+"%")
		argN++
	}

	var total int64
	countQ := fmt.Sprintf("SELECT COUNT(*) FROM projects WHERE %s", strings.Join(where, " AND "))
	if err := r.db.GetContext(ctx, &total, countQ, args...); err != nil {
		return nil, 0, err
	}

	if filter.Limit <= 0 {
		filter.Limit = 50
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}

	q := fmt.Sprintf("SELECT * FROM projects WHERE %s ORDER BY updated_at DESC LIMIT $%d OFFSET $%d",
		strings.Join(where, " AND "), argN, argN+1)
	args = append(args, filter.Limit, filter.Offset)

	var projects []*domain.Project
	if err := r.db.SelectContext(ctx, &projects, q, args...); err != nil {
		return nil, 0, err
	}
	return projects, total, nil
}
