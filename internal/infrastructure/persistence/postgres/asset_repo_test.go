package postgres

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

func TestAssetRepository_CRUD(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()

	ctx := context.Background()
	repo := NewAssetRepository(db)

	// Create a test tenant
	tenantID := uuid.New()
	_, err := db.ExecContext(ctx,
		"INSERT INTO tenants (id, name, created_at) VALUES ($1, $2, NOW()) ON CONFLICT DO NOTHING",
		tenantID, "Test Tenant")
	if err != nil {
		t.Fatalf("failed to create test tenant: %v", err)
	}
	defer cleanupTable(t, db, "assets")

	// Test Create
	asset := &domain.Asset{
		ID:        uuid.New(),
		TenantID:  tenantID,
		AssetType: domain.AssetTypeDomain,
		Value:     "test.example.com",
		Host:      "test.example.com",
		Status:    domain.AssetStatusActive,
		Source:    domain.AssetSourceManual,
	}

	err = repo.Create(ctx, asset)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Test GetByID
	retrieved, err := repo.GetByID(ctx, asset.ID)
	if err != nil {
		t.Fatalf("GetByID failed: %v", err)
	}
	if retrieved.Value != asset.Value {
		t.Errorf("expected value %q, got %q", asset.Value, retrieved.Value)
	}
	if retrieved.TenantID != tenantID {
		t.Error("tenant ID mismatch")
	}

	// Test Update
	retrieved.Title = "Updated Title"
	err = repo.Update(ctx, retrieved)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	updated, _ := repo.GetByID(ctx, asset.ID)
	if updated.Title != "Updated Title" {
		t.Errorf("expected title 'Updated Title', got %q", updated.Title)
	}

	// Test List
	filter := domain.AssetFilter{
		TenantID: tenantID,
		Limit:    100,
	}
	assets, total, err := repo.List(ctx, filter)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if total != 1 {
		t.Errorf("expected 1 asset, got %d", total)
	}
	if len(assets) != 1 {
		t.Errorf("expected 1 asset in result, got %d", len(assets))
	}

	// Test Delete
	err = repo.Delete(ctx, asset.ID)
	if err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	_, err = repo.GetByID(ctx, asset.ID)
	if err == nil {
		t.Error("expected error after delete")
	}
}

func TestAssetRepository_GetStats(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()

	ctx := context.Background()
	repo := NewAssetRepository(db)

	tenantID := uuid.New()
	_, _ = db.ExecContext(ctx,
		"INSERT INTO tenants (id, name, created_at) VALUES ($1, $2, NOW()) ON CONFLICT DO NOTHING",
		tenantID, "Test Tenant")
	defer cleanupTable(t, db, "assets")

	// Create multiple assets
	for i := 0; i < 3; i++ {
		asset := &domain.Asset{
			ID:        uuid.New(),
			TenantID:  tenantID,
			AssetType: domain.AssetTypeDomain,
			Value:     "test" + string(rune('0'+i)) + ".example.com",
			Host:      "test.example.com",
			Status:    domain.AssetStatusActive,
			Source:    domain.AssetSourceManual,
		}
		_ = repo.Create(ctx, asset)
	}

	stats, err := repo.GetStats(ctx, tenantID)
	if err != nil {
		t.Fatalf("GetStats failed: %v", err)
	}
	if stats.Total != 3 {
		t.Errorf("expected total 3, got %d", stats.Total)
	}
}
