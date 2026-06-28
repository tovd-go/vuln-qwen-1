package application

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type AssetService struct {
	assetRepo domain.AssetRepository
}

func NewAssetService(assetRepo domain.AssetRepository) *AssetService {
	return &AssetService{assetRepo: assetRepo}
}

func (s *AssetService) List(ctx context.Context, tenantID uuid.UUID, filter domain.AssetFilter) ([]*domain.Asset, int64, error) {
	filter.TenantID = tenantID
	if filter.Limit <= 0 || filter.Limit > 500 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	return s.assetRepo.List(ctx, filter)
}

func (s *AssetService) GetByID(ctx context.Context, tenantID, id uuid.UUID) (*domain.Asset, error) {
	asset, err := s.assetRepo.GetByID(ctx, id)
	if err != nil {
		return nil, domain.ErrNotFound
	}
	if asset.TenantID != tenantID {
		return nil, domain.ErrForbidden
	}
	return asset, nil
}

func (s *AssetService) Create(ctx context.Context, tenantID uuid.UUID, assetType domain.AssetType, value string, source domain.AssetSource) (*domain.Asset, error) {
	if value == "" {
		return nil, fmt.Errorf("value is required")
	}
	if assetType == "" {
		assetType = domain.AssetTypeDomain
	}
	if source == "" {
		source = domain.AssetSourceManual
	}

	asset := &domain.Asset{
		ID:        uuid.New(),
		TenantID:  tenantID,
		AssetType: assetType,
		Value:     value,
		Host:      value,
		Status:    domain.AssetStatusActive,
		Source:    source,
	}

	if err := s.assetRepo.Create(ctx, asset); err != nil {
		return nil, err
	}
	return asset, nil
}

func (s *AssetService) Delete(ctx context.Context, tenantID, id uuid.UUID) error {
	asset, err := s.assetRepo.GetByID(ctx, id)
	if err != nil {
		return domain.ErrNotFound
	}
	if asset.TenantID != tenantID {
		return domain.ErrForbidden
	}
	return s.assetRepo.Delete(ctx, id)
}

func (s *AssetService) Update(ctx context.Context, tenantID, id uuid.UUID, updates map[string]interface{}) (*domain.Asset, error) {
	asset, err := s.assetRepo.GetByID(ctx, id)
	if err != nil {
		return nil, domain.ErrNotFound
	}
	if asset.TenantID != tenantID {
		return nil, domain.ErrForbidden
	}

	// Apply updates
	if status, ok := updates["status"].(domain.AssetStatus); ok {
		asset.Status = status
	}
	if host, ok := updates["host"].(string); ok {
		asset.Host = host
	}
	if ip, ok := updates["ip"].(string); ok {
		asset.IP = ip
	}
	if title, ok := updates["title"].(string); ok {
		asset.Title = title
	}

	if err := s.assetRepo.Update(ctx, asset); err != nil {
		return nil, err
	}
	return asset, nil
}

func (s *AssetService) GetStats(ctx context.Context, tenantID uuid.UUID) (*domain.AssetStats, error) {
	return s.assetRepo.GetStats(ctx, tenantID)
}

func (s *AssetService) DiscoverSubdomains(ctx context.Context, tenantID uuid.UUID, targetDomain string, taskRepo domain.ScanTaskRepository) (*domain.ScanTask, error) {
	targets := []string{targetDomain}
	task := domain.NewScanTask(tenantID, "Subdomain discovery: "+targetDomain, domain.ScanTypeSubdomain, targets)
	if err := taskRepo.Create(ctx, task); err != nil {
		return nil, err
	}
	return task, nil
}

func (s *AssetService) Fingerprint(ctx context.Context, tenantID uuid.UUID, targets []string, taskRepo domain.ScanTaskRepository) (*domain.ScanTask, error) {
	validated := make([]string, 0, len(targets))
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t != "" {
			validated = append(validated, t)
		}
	}
	if len(validated) == 0 {
		return nil, fmt.Errorf("no valid targets")
	}

	task := domain.NewScanTask(tenantID, "HTTP fingerprint scan", domain.ScanTypeFingerprint, validated)
	if err := taskRepo.Create(ctx, task); err != nil {
		return nil, err
	}
	return task, nil
}
