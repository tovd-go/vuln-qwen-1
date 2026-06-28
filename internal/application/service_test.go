package application

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

// mockAssetRepo implements domain.AssetRepository for testing
type mockAssetRepo struct {
	assets map[uuid.UUID]*domain.Asset
}

func newMockAssetRepo() *mockAssetRepo {
	return &mockAssetRepo{assets: make(map[uuid.UUID]*domain.Asset)}
}

func (m *mockAssetRepo) Create(ctx context.Context, asset *domain.Asset) error {
	m.assets[asset.ID] = asset
	return nil
}

func (m *mockAssetRepo) GetByID(ctx context.Context, id uuid.UUID) (*domain.Asset, error) {
	if asset, ok := m.assets[id]; ok {
		return asset, nil
	}
	return nil, domain.ErrNotFound
}

func (m *mockAssetRepo) Update(ctx context.Context, asset *domain.Asset) error {
	m.assets[asset.ID] = asset
	return nil
}

func (m *mockAssetRepo) Delete(ctx context.Context, id uuid.UUID) error {
	delete(m.assets, id)
	return nil
}

func (m *mockAssetRepo) List(ctx context.Context, filter domain.AssetFilter) ([]*domain.Asset, int64, error) {
	var result []*domain.Asset
	for _, asset := range m.assets {
		if filter.TenantID != uuid.Nil && asset.TenantID != filter.TenantID {
			continue
		}
		result = append(result, asset)
	}
	return result, int64(len(result)), nil
}

func (m *mockAssetRepo) GetStats(ctx context.Context, tenantID uuid.UUID) (*domain.AssetStats, error) {
	stats := &domain.AssetStats{}
	for _, asset := range m.assets {
		if asset.TenantID == tenantID {
			stats.Total++
		}
	}
	return stats, nil
}

func (m *mockAssetRepo) FindByValue(ctx context.Context, tenantID uuid.UUID, value string) (*domain.Asset, error) {
	for _, asset := range m.assets {
		if asset.TenantID == tenantID && asset.Value == value {
			return asset, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockAssetRepo) Upsert(ctx context.Context, asset *domain.Asset) error {
	m.assets[asset.ID] = asset
	return nil
}

func (m *mockAssetRepo) BatchUpsert(ctx context.Context, assets []*domain.Asset) error {
	for _, asset := range assets {
		m.assets[asset.ID] = asset
	}
	return nil
}

func (m *mockAssetRepo) FindByHostOrIP(ctx context.Context, tenantID uuid.UUID, hostOrIP string) (*domain.Asset, error) {
	for _, asset := range m.assets {
		if asset.TenantID == tenantID && (asset.Host == hostOrIP || asset.IP == hostOrIP) {
			return asset, nil
		}
	}
	return nil, domain.ErrNotFound
}

func TestAssetService_Create(t *testing.T) {
	repo := newMockAssetRepo()
	svc := NewAssetService(repo)
	tenantID := uuid.New()

	asset, err := svc.Create(context.Background(), tenantID, domain.AssetTypeDomain, "example.com", domain.AssetSourceManual)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if asset.TenantID != tenantID {
		t.Error("tenant ID mismatch")
	}
	if asset.Value != "example.com" {
		t.Errorf("expected value example.com, got %s", asset.Value)
	}
	if asset.AssetType != domain.AssetTypeDomain {
		t.Errorf("expected type domain, got %s", asset.AssetType)
	}
}

func TestAssetService_Create_EmptyValue(t *testing.T) {
	repo := newMockAssetRepo()
	svc := NewAssetService(repo)

	_, err := svc.Create(context.Background(), uuid.New(), domain.AssetTypeDomain, "", domain.AssetSourceManual)
	if err == nil {
		t.Error("expected error for empty value")
	}
}

func TestAssetService_GetByID_TenantIsolation(t *testing.T) {
	repo := newMockAssetRepo()
	svc := NewAssetService(repo)

	tenant1 := uuid.New()
	tenant2 := uuid.New()

	asset, _ := svc.Create(context.Background(), tenant1, domain.AssetTypeDomain, "example.com", domain.AssetSourceManual)

	// Same tenant should succeed
	_, err := svc.GetByID(context.Background(), tenant1, asset.ID)
	if err != nil {
		t.Errorf("expected success for same tenant, got %v", err)
	}

	// Different tenant should fail
	_, err = svc.GetByID(context.Background(), tenant2, asset.ID)
	if err == nil {
		t.Error("expected error for different tenant")
	}
}

func TestAssetService_Delete_TenantCheck(t *testing.T) {
	repo := newMockAssetRepo()
	svc := NewAssetService(repo)

	tenant1 := uuid.New()
	tenant2 := uuid.New()

	asset, _ := svc.Create(context.Background(), tenant1, domain.AssetTypeDomain, "example.com", domain.AssetSourceManual)

	// Different tenant should fail
	err := svc.Delete(context.Background(), tenant2, asset.ID)
	if err == nil {
		t.Error("expected error for different tenant")
	}

	// Same tenant should succeed
	err = svc.Delete(context.Background(), tenant1, asset.ID)
	if err != nil {
		t.Errorf("expected success for same tenant, got %v", err)
	}
}

func TestAssetService_List(t *testing.T) {
	repo := newMockAssetRepo()
	svc := NewAssetService(repo)

	tenant1 := uuid.New()
	tenant2 := uuid.New()

	svc.Create(context.Background(), tenant1, domain.AssetTypeDomain, "a.com", domain.AssetSourceManual)
	svc.Create(context.Background(), tenant1, domain.AssetTypeDomain, "b.com", domain.AssetSourceManual)
	svc.Create(context.Background(), tenant2, domain.AssetTypeDomain, "c.com", domain.AssetSourceManual)

	assets, total, err := svc.List(context.Background(), tenant1, domain.AssetFilter{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if total != 2 {
		t.Errorf("expected 2 assets for tenant1, got %d", total)
	}
	if len(assets) != 2 {
		t.Errorf("expected 2 assets in result, got %d", len(assets))
	}
}

// mockVulnRepo implements domain.VulnerabilityRepository for testing
type mockVulnRepo struct {
	vulns map[uuid.UUID]*domain.Vulnerability
}

func newMockVulnRepo() *mockVulnRepo {
	return &mockVulnRepo{vulns: make(map[uuid.UUID]*domain.Vulnerability)}
}

func (m *mockVulnRepo) Create(ctx context.Context, vuln *domain.Vulnerability) error {
	m.vulns[vuln.ID] = vuln
	return nil
}

func (m *mockVulnRepo) GetByID(ctx context.Context, id uuid.UUID) (*domain.Vulnerability, error) {
	if vuln, ok := m.vulns[id]; ok {
		return vuln, nil
	}
	return nil, domain.ErrNotFound
}

func (m *mockVulnRepo) UpdateStatus(ctx context.Context, id uuid.UUID, status domain.VulnerabilityStatus) error {
	if vuln, ok := m.vulns[id]; ok {
		vuln.Status = status
		return nil
	}
	return domain.ErrNotFound
}

func (m *mockVulnRepo) Delete(ctx context.Context, id uuid.UUID) error {
	delete(m.vulns, id)
	return nil
}

func (m *mockVulnRepo) List(ctx context.Context, filter domain.VulnerabilityFilter) ([]*domain.Vulnerability, int64, error) {
	var result []*domain.Vulnerability
	for _, vuln := range m.vulns {
		if filter.TenantID != uuid.Nil && vuln.TenantID != filter.TenantID {
			continue
		}
		result = append(result, vuln)
	}
	return result, int64(len(result)), nil
}

func (m *mockVulnRepo) GetStats(ctx context.Context, tenantID uuid.UUID) (*domain.VulnerabilityStats, error) {
	stats := &domain.VulnerabilityStats{}
	for _, vuln := range m.vulns {
		if vuln.TenantID == tenantID {
			stats.Total++
		}
	}
	return stats, nil
}

func (m *mockVulnRepo) Update(ctx context.Context, vuln *domain.Vulnerability) error {
	m.vulns[vuln.ID] = vuln
	return nil
}

func (m *mockVulnRepo) CheckDuplicate(ctx context.Context, tenantID, assetID uuid.UUID, templateID, matchedAt string) (*domain.Vulnerability, error) {
	for _, vuln := range m.vulns {
		if vuln.TenantID == tenantID && vuln.TemplateID == templateID && vuln.MatchedAt == matchedAt {
			return vuln, nil
		}
	}
	return nil, nil
}

func TestVulnService_UpdateStatusWithAuth(t *testing.T) {
	repo := newMockVulnRepo()
	svc := NewVulnService(repo)

	tenant1 := uuid.New()
	tenant2 := uuid.New()

	vuln := &domain.Vulnerability{
		ID:       uuid.New(),
		TenantID: tenant1,
		Severity: domain.SeverityHigh,
	}
	repo.Create(context.Background(), vuln)

	// Different tenant should fail
	err := svc.UpdateStatusWithAuth(context.Background(), tenant2, vuln.ID, domain.VulnStatusFixed)
	if err == nil {
		t.Error("expected error for different tenant")
	}

	// Same tenant should succeed
	err = svc.UpdateStatusWithAuth(context.Background(), tenant1, vuln.ID, domain.VulnStatusFixed)
	if err != nil {
		t.Errorf("expected success for same tenant, got %v", err)
	}
}

func TestVulnService_Delete_TenantCheck(t *testing.T) {
	repo := newMockVulnRepo()
	svc := NewVulnService(repo)

	tenant1 := uuid.New()
	tenant2 := uuid.New()

	vuln := &domain.Vulnerability{
		ID:       uuid.New(),
		TenantID: tenant1,
		Severity: domain.SeverityHigh,
	}
	repo.Create(context.Background(), vuln)

	// Different tenant should fail
	err := svc.Delete(context.Background(), tenant2, vuln.ID)
	if err == nil {
		t.Error("expected error for different tenant")
	}

	// Same tenant should succeed
	err = svc.Delete(context.Background(), tenant1, vuln.ID)
	if err != nil {
		t.Errorf("expected success for same tenant, got %v", err)
	}
}
