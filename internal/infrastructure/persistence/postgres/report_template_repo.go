package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type ReportTemplateRepository struct {
	db *DB
}

func NewReportTemplateRepository(db *DB) *ReportTemplateRepository {
	return &ReportTemplateRepository{db: db}
}

func (r *ReportTemplateRepository) Create(ctx context.Context, template *domain.ReportTemplate) error {
	if template.ID == uuid.Nil {
		template.ID = uuid.New()
	}
	now := time.Now()
	template.CreatedAt = now
	template.UpdatedAt = now

	query := `
		INSERT INTO report_templates (id, tenant_id, name, description, format, template, is_default, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`

	_, err := r.db.ExecContext(ctx, query,
		template.ID, template.TenantID, template.Name, template.Description,
		template.Format, template.Template, template.IsDefault,
		template.CreatedAt, template.UpdatedAt,
	)
	return err
}

func (r *ReportTemplateRepository) Update(ctx context.Context, template *domain.ReportTemplate) error {
	template.UpdatedAt = time.Now()

	query := `
		UPDATE report_templates
		SET name = $1, description = $2, format = $3, template = $4, is_default = $5, updated_at = $6
		WHERE id = $7`

	result, err := r.db.ExecContext(ctx, query,
		template.Name, template.Description, template.Format,
		template.Template, template.IsDefault, template.UpdatedAt, template.ID,
	)
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *ReportTemplateRepository) Delete(ctx context.Context, id uuid.UUID) error {
	result, err := r.db.ExecContext(ctx, "DELETE FROM report_templates WHERE id = $1", id)
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *ReportTemplateRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.ReportTemplate, error) {
	var tmpl domain.ReportTemplate
	query := `SELECT id, tenant_id, name, description, format, template, is_default, created_at, updated_at
	          FROM report_templates WHERE id = $1`
	err := r.db.GetContext(ctx, &tmpl, query, id)
	if err != nil {
		return nil, fmt.Errorf("template not found: %w", domain.ErrNotFound)
	}
	return &tmpl, nil
}

func (r *ReportTemplateRepository) List(ctx context.Context, filter domain.ReportTemplateFilter) ([]*domain.ReportTemplate, int64, error) {
	where := "WHERE tenant_id = $1"
	args := []interface{}{filter.TenantID}
	argIdx := 2

	if filter.Format != nil {
		where += fmt.Sprintf(" AND format = $%d", argIdx)
		args = append(args, *filter.Format)
		argIdx++
	}

	// Count
	var total int64
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM report_templates %s", where)
	if err := r.db.GetContext(ctx, &total, countQuery, args...); err != nil {
		return nil, 0, err
	}

	// Apply limit/offset
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	query := fmt.Sprintf(`
		SELECT id, tenant_id, name, description, format, template, is_default, created_at, updated_at
		FROM report_templates %s
		ORDER BY created_at DESC
		LIMIT $%d OFFSET $%d`, where, argIdx, argIdx+1)
	args = append(args, limit, offset)

	var templates []*domain.ReportTemplate
	if err := r.db.SelectContext(ctx, &templates, query, args...); err != nil {
		return nil, 0, err
	}

	return templates, total, nil
}

func (r *ReportTemplateRepository) GetDefault(ctx context.Context, tenantID uuid.UUID) (*domain.ReportTemplate, error) {
	var tmpl domain.ReportTemplate
	query := `SELECT id, tenant_id, name, description, format, template, is_default, created_at, updated_at
	          FROM report_templates WHERE tenant_id = $1 AND is_default = true LIMIT 1`
	err := r.db.GetContext(ctx, &tmpl, query, tenantID)
	if err != nil {
		return nil, fmt.Errorf("no default template found: %w", domain.ErrNotFound)
	}
	return &tmpl, nil
}
