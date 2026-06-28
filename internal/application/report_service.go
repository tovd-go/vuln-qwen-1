package application

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"time"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

// ReportService handles report generation with custom templates.
type ReportService struct {
	templateRepo domain.ReportTemplateRepository
	vulnRepo     domain.VulnerabilityRepository
	taskRepo     domain.ScanTaskRepository
	assetRepo    domain.AssetRepository
}

// NewReportService creates a new report service.
func NewReportService(
	templateRepo domain.ReportTemplateRepository,
	vulnRepo domain.VulnerabilityRepository,
	taskRepo domain.ScanTaskRepository,
	assetRepo domain.AssetRepository,
) *ReportService {
	return &ReportService{
		templateRepo: templateRepo,
		vulnRepo:     vulnRepo,
		taskRepo:     taskRepo,
		assetRepo:    assetRepo,
	}
}

// ReportData holds the data passed to report templates.
type ReportData struct {
	ProjectName     string
	TenantID        uuid.UUID
	GeneratedAt     time.Time
	Vulnerabilities []*domain.Vulnerability
	Tasks           []*domain.ScanTask
	Summary         ReportSummaryData
}

// ReportSummaryData holds aggregate statistics for reports.
type ReportSummaryData struct {
	TotalVulns  int
	Critical    int
	High        int
	Medium      int
	Low         int
	Info        int
	TotalAssets int
	TotalTasks  int
}

// Generate creates a report using the specified template.
func (s *ReportService) Generate(
	ctx context.Context,
	tenantID uuid.UUID,
	templateID uuid.UUID,
	filter domain.VulnerabilityFilter,
) ([]byte, string, error) {

	tmpl, err := s.templateRepo.GetByID(ctx, templateID)
	if err != nil {
		return nil, "", fmt.Errorf("template not found: %w", err)
	}
	if tmpl.TenantID != tenantID {
		return nil, "", domain.ErrForbidden
	}

	// Fetch vulnerabilities
	filter.TenantID = tenantID
	if filter.Limit <= 0 {
		filter.Limit = 10000
	}
	vulns, _, err := s.vulnRepo.List(ctx, filter)
	if err != nil {
		return nil, "", fmt.Errorf("failed to load vulnerabilities: %w", err)
	}

	// Build summary
	summary := ReportSummaryData{
		TotalVulns: len(vulns),
	}
	for _, v := range vulns {
		switch v.Severity {
		case domain.SeverityCritical:
			summary.Critical++
		case domain.SeverityHigh:
			summary.High++
		case domain.SeverityMedium:
			summary.Medium++
		case domain.SeverityLow:
			summary.Low++
		case domain.SeverityInfo:
			summary.Info++
		}
	}

	data := ReportData{
		TenantID:        tenantID,
		GeneratedAt:     time.Now(),
		Vulnerabilities: vulns,
		Summary:         summary,
	}

	// Execute template
	t, err := template.New("report").Parse(tmpl.Template)
	if err != nil {
		return nil, "", fmt.Errorf("template parse error: %w", err)
	}

	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return nil, "", fmt.Errorf("template execution error: %w", err)
	}

	contentType := "text/html"
	switch tmpl.Format {
	case "markdown":
		contentType = "text/markdown"
	case "json":
		contentType = "application/json"
	}

	return buf.Bytes(), contentType, nil
}

// CreateTemplate creates a new report template.
func (s *ReportService) CreateTemplate(ctx context.Context, tmpl *domain.ReportTemplate) error {
	if tmpl.Name == "" {
		return fmt.Errorf("template name is required")
	}
	if tmpl.Template == "" {
		return fmt.Errorf("template content is required")
	}
	if tmpl.Format == "" {
		tmpl.Format = "html"
	}
	// Validate template syntax
	if _, err := template.New("validate").Parse(tmpl.Template); err != nil {
		return fmt.Errorf("invalid template syntax: %w", err)
	}
	tmpl.ID = uuid.New()
	return s.templateRepo.Create(ctx, tmpl)
}

// UpdateTemplate updates an existing template with tenant isolation.
func (s *ReportService) UpdateTemplate(ctx context.Context, tenantID, id uuid.UUID, tmpl *domain.ReportTemplate) error {
	existing, err := s.templateRepo.GetByID(ctx, id)
	if err != nil {
		return domain.ErrNotFound
	}
	if existing.TenantID != tenantID {
		return domain.ErrForbidden
	}

	if tmpl.Template != "" {
		if _, err := template.New("validate").Parse(tmpl.Template); err != nil {
			return fmt.Errorf("invalid template syntax: %w", err)
		}
		existing.Template = tmpl.Template
	}
	if tmpl.Name != "" {
		existing.Name = tmpl.Name
	}
	if tmpl.Description != "" {
		existing.Description = tmpl.Description
	}
	if tmpl.Format != "" {
		existing.Format = tmpl.Format
	}
	existing.IsDefault = tmpl.IsDefault

	return s.templateRepo.Update(ctx, existing)
}

// DeleteTemplate deletes a template with tenant isolation.
func (s *ReportService) DeleteTemplate(ctx context.Context, tenantID, id uuid.UUID) error {
	existing, err := s.templateRepo.GetByID(ctx, id)
	if err != nil {
		return domain.ErrNotFound
	}
	if existing.TenantID != tenantID {
		return domain.ErrForbidden
	}
	return s.templateRepo.Delete(ctx, id)
}

// ListTemplates lists templates for a tenant.
func (s *ReportService) ListTemplates(ctx context.Context, filter domain.ReportTemplateFilter) ([]*domain.ReportTemplate, int64, error) {
	if filter.Limit <= 0 || filter.Limit > 500 {
		filter.Limit = 100
	}
	return s.templateRepo.List(ctx, filter)
}

// GetTemplate retrieves a single template with tenant isolation.
func (s *ReportService) GetTemplate(ctx context.Context, tenantID, id uuid.UUID) (*domain.ReportTemplate, error) {
	tmpl, err := s.templateRepo.GetByID(ctx, id)
	if err != nil {
		return nil, domain.ErrNotFound
	}
	if tmpl.TenantID != tenantID {
		return nil, domain.ErrForbidden
	}
	return tmpl, nil
}
