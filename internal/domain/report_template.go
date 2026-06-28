package domain

import (
	"time"

	"github.com/google/uuid"
)

// ReportTemplate represents a customizable report template.
type ReportTemplate struct {
	ID          uuid.UUID `json:"id" db:"id"`
	TenantID    uuid.UUID `json:"tenant_id" db:"tenant_id"`
	Name        string    `json:"name" db:"name"`
	Description string    `json:"description" db:"description"`
	Format      string    `json:"format" db:"format"`           // "html", "markdown", "json"
	Template    string    `json:"template" db:"template"`       // Go template string
	IsDefault   bool      `json:"is_default" db:"is_default"`
	CreatedAt   time.Time `json:"created_at" db:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" db:"updated_at"`
}

// ReportTemplateFilter for listing templates.
type ReportTemplateFilter struct {
	TenantID uuid.UUID
	Format   *string
	Limit    int
	Offset   int
}
