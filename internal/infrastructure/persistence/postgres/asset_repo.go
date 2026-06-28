package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"log"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type assetRepository struct {
	db *DB
}

func NewAssetRepository(db *DB) domain.AssetRepository {
	return &assetRepository{db: db}
}

func nullableIP(ip string) interface{} {
	if ip == "" {
		return nil
	}
	return ip
}

func (r *assetRepository) Create(ctx context.Context, asset *domain.Asset) error {
	query := `
		INSERT INTO assets (id, tenant_id, asset_type, value, host, ip, port, protocol,
			status_code, title, tech_stack, fingerprints, cdn, waf, tls_info,
			status, source, parent_id, last_seen_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
	`

		techStackJSON, err := json.Marshal(asset.TechStack)
		if err != nil {
			return fmt.Errorf("marshal tech_stack: %w", err)
		}
	fingerprintsJSON, err := json.Marshal(asset.Fingerprints)
	if err != nil {
		return fmt.Errorf("marshal fingerprints: %w", err)
	}
	tlsInfoJSON, err := json.Marshal(asset.TLSInfo)
	if err != nil {
		return fmt.Errorf("marshal tls_info: %w", err)
	}

	_, err = r.db.ExecContext(ctx, query,
		asset.ID, asset.TenantID, asset.AssetType, asset.Value, asset.Host, nullableIP(asset.IP),
		asset.Port, asset.Protocol, asset.StatusCode, asset.Title, techStackJSON,
		fingerprintsJSON, asset.CDN, asset.WAF, tlsInfoJSON, asset.Status,
		asset.Source, asset.ParentID, asset.LastSeenAt, asset.CreatedAt, asset.UpdatedAt)

	return err
}

func (r *assetRepository) Update(ctx context.Context, asset *domain.Asset) error {
	query := `
		UPDATE assets
		SET asset_type = $2, value = $3, host = $4, ip = $5, port = $6, protocol = $7,
			status_code = $8, title = $9, tech_stack = $10, fingerprints = $11,
			cdn = $12, waf = $13, tls_info = $14, status = $15, source = $16,
			parent_id = $17, last_seen_at = $18, updated_at = $19
		WHERE id = $1
	`

		techStackJSON, err := json.Marshal(asset.TechStack)
		if err != nil {
			return fmt.Errorf("marshal tech_stack: %w", err)
		}
	fingerprintsJSON, err := json.Marshal(asset.Fingerprints)
	if err != nil {
		return fmt.Errorf("marshal fingerprints: %w", err)
	}
	tlsInfoJSON, err := json.Marshal(asset.TLSInfo)
	if err != nil {
		return fmt.Errorf("marshal tls_info: %w", err)
	}

	_, err = r.db.ExecContext(ctx, query,
		asset.ID, asset.AssetType, asset.Value, asset.Host, nullableIP(asset.IP), asset.Port,
		asset.Protocol, asset.StatusCode, asset.Title, techStackJSON, fingerprintsJSON,
		asset.CDN, asset.WAF, tlsInfoJSON, asset.Status, asset.Source,
		asset.ParentID, asset.LastSeenAt, asset.UpdatedAt)

	return err
}

func (r *assetRepository) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM assets WHERE id = $1", id)
	return err
}

func (r *assetRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.Asset, error) {
	return r.scanAssetRow(ctx, r.db.QueryRowxContext(ctx,
		"SELECT * FROM assets WHERE id = $1", id))
}

func (r *assetRepository) FindByValue(ctx context.Context, tenantID uuid.UUID, value string) (*domain.Asset, error) {
	return r.scanAssetRow(ctx, r.db.QueryRowxContext(ctx,
		"SELECT * FROM assets WHERE tenant_id = $1 AND value = $2 LIMIT 1", tenantID, value))
}

func (r *assetRepository) FindByHostOrIP(ctx context.Context, tenantID uuid.UUID, hostOrIP string) (*domain.Asset, error) {
	return r.scanAssetRow(ctx, r.db.QueryRowxContext(ctx,
		"SELECT * FROM assets WHERE tenant_id = $1 AND (host = $2 OR ip = $2) LIMIT 1", tenantID, hostOrIP))
}

func (r *assetRepository) List(ctx context.Context, filter domain.AssetFilter) ([]*domain.Asset, int64, error) {
	where := "WHERE tenant_id = $1"
	args := []interface{}{filter.TenantID}
	argIdx := 2

	if filter.Type != nil {
		where += fmt.Sprintf(" AND asset_type = $%d", argIdx)
		args = append(args, *filter.Type)
		argIdx++
	}

	if filter.Status != nil {
		where += fmt.Sprintf(" AND status = $%d", argIdx)
		args = append(args, *filter.Status)
		argIdx++
	}

	if filter.Source != nil {
		where += fmt.Sprintf(" AND source = $%d", argIdx)
		args = append(args, *filter.Source)
		argIdx++
	}

	if filter.ParentID != nil {
		where += fmt.Sprintf(" AND parent_id = $%d", argIdx)
		args = append(args, *filter.ParentID)
		argIdx++
	}

	if filter.Search != "" {
		where += fmt.Sprintf(" AND (value ILIKE $%d OR host ILIKE $%d OR ip::text ILIKE $%d)", argIdx, argIdx+1, argIdx+2)
		searchPattern := "%" + filter.Search + "%"
		args = append(args, searchPattern, searchPattern, searchPattern)
		argIdx += 3
	}

	countQuery := "SELECT COUNT(*) FROM assets " + where
	var total int64
	if err := r.db.GetContext(ctx, &total, countQuery, args...); err != nil {
		return nil, 0, err
	}

	orderBy := "created_at DESC"
	allowedOrder := map[string]bool{"created_at":true,"updated_at":true,"value":true,"status":true,"asset_type":true,"host":true}
	if filter.OrderBy != "" && allowedOrder[filter.OrderBy] {
		dir := "DESC"
		if strings.EqualFold(filter.OrderDir, "ASC") {
			dir = "ASC"
		}
		orderBy = filter.OrderBy + " " + dir
	}

	query := "SELECT * FROM assets " + where + " ORDER BY " + orderBy + " LIMIT $" + fmt.Sprint(argIdx) + " OFFSET $" + fmt.Sprint(argIdx+1)
	args = append(args, filter.Limit, filter.Offset)

	rows, err := r.db.QueryxContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var assets []*domain.Asset
	for rows.Next() {
		asset, err := r.scanAssetRow(ctx, rows)
		if err != nil {
			return nil, 0, err
		}
		assets = append(assets, asset)
	}

	return assets, total, nil
}

func (r *assetRepository) Upsert(ctx context.Context, asset *domain.Asset) error {
	query := `
		INSERT INTO assets (id, tenant_id, asset_type, value, host, ip, port, protocol,
			status_code, title, tech_stack, fingerprints, cdn, waf, tls_info,
			status, source, parent_id, last_seen_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
		ON CONFLICT (tenant_id, value)
		DO UPDATE SET
			host = EXCLUDED.host,
			ip = EXCLUDED.ip,
			port = EXCLUDED.port,
			protocol = EXCLUDED.protocol,
			status_code = EXCLUDED.status_code,
			title = EXCLUDED.title,
			tech_stack = EXCLUDED.tech_stack,
			fingerprints = EXCLUDED.fingerprints,
			cdn = EXCLUDED.cdn,
			waf = EXCLUDED.waf,
			tls_info = EXCLUDED.tls_info,
			status = EXCLUDED.status,
			source = EXCLUDED.source,
			parent_id = EXCLUDED.parent_id,
			last_seen_at = EXCLUDED.last_seen_at,
			updated_at = EXCLUDED.updated_at
	`

		techStackJSON, err := json.Marshal(asset.TechStack)
		if err != nil {
			return fmt.Errorf("marshal tech_stack: %w", err)
		}
	fingerprintsJSON, err := json.Marshal(asset.Fingerprints)
	if err != nil {
		return fmt.Errorf("marshal fingerprints: %w", err)
	}
	tlsInfoJSON, err := json.Marshal(asset.TLSInfo)
	if err != nil {
		return fmt.Errorf("marshal tls_info: %w", err)
	}

	_, err = r.db.ExecContext(ctx, query,
		asset.ID, asset.TenantID, asset.AssetType, asset.Value, asset.Host, nullableIP(asset.IP),
		asset.Port, asset.Protocol, asset.StatusCode, asset.Title, techStackJSON,
		fingerprintsJSON, asset.CDN, asset.WAF, tlsInfoJSON, asset.Status,
		asset.Source, asset.ParentID, asset.LastSeenAt, asset.CreatedAt, asset.UpdatedAt)

	return err
}

func (r *assetRepository) BatchUpsert(ctx context.Context, assets []*domain.Asset) error {
	if len(assets) == 0 {
		return nil
	}

	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	query := `
		INSERT INTO assets (id, tenant_id, asset_type, value, host, ip, port, protocol,
			status_code, title, tech_stack, fingerprints, cdn, waf, tls_info,
			status, source, parent_id, last_seen_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
		ON CONFLICT (tenant_id, value)
		DO UPDATE SET
			host = EXCLUDED.host,
			ip = EXCLUDED.ip,
			port = EXCLUDED.port,
			protocol = EXCLUDED.protocol,
			status_code = EXCLUDED.status_code,
			title = EXCLUDED.title,
			tech_stack = EXCLUDED.tech_stack,
			fingerprints = EXCLUDED.fingerprints,
			cdn = EXCLUDED.cdn,
			waf = EXCLUDED.waf,
			tls_info = EXCLUDED.tls_info,
			status = EXCLUDED.status,
			source = EXCLUDED.source,
			parent_id = EXCLUDED.parent_id,
			last_seen_at = EXCLUDED.last_seen_at,
			updated_at = EXCLUDED.updated_at
	`

	stmt, err := tx.Preparex(query)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, asset := range assets {
		techStackJSON, err := json.Marshal(asset.TechStack)
		if err != nil {
			return fmt.Errorf("marshal tech_stack: %w", err)
		}
		fingerprintsJSON, err := json.Marshal(asset.Fingerprints)
		if err != nil {
			return fmt.Errorf("marshal fingerprints: %w", err)
		}
		tlsInfoJSON, err := json.Marshal(asset.TLSInfo)
		if err != nil {
			return fmt.Errorf("marshal tls_info: %w", err)
		}

		_, err = stmt.ExecContext(ctx,
			asset.ID, asset.TenantID, asset.AssetType, asset.Value, asset.Host, nullableIP(asset.IP),
			asset.Port, asset.Protocol, asset.StatusCode, asset.Title, techStackJSON,
			fingerprintsJSON, asset.CDN, asset.WAF, tlsInfoJSON, asset.Status,
			asset.Source, asset.ParentID, asset.LastSeenAt, asset.CreatedAt, asset.UpdatedAt)

		if err != nil {
			return err
		}
	}

	log.Printf("[BatchUpsert] All inserts OK, committing...")
	if err := tx.Commit(); err != nil {
		log.Printf("[BatchUpsert] COMMIT FAILED: %v", err)
		return err
	}
	log.Printf("[BatchUpsert] COMMIT OK")
	return nil
}

func (r *assetRepository) GetStats(ctx context.Context, tenantID uuid.UUID) (*domain.AssetStats, error) {
	stats := &domain.AssetStats{
		ByType:   make(map[domain.AssetType]int64),
		BySource: make(map[domain.AssetSource]int64),
	}

	var total, active, inactive int64
	err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*),
				COUNT(*) FILTER (WHERE status = 'active'),
				COUNT(*) FILTER (WHERE status = 'inactive')
		FROM assets WHERE tenant_id = $1`, tenantID).Scan(&total, &active, &inactive)
	if err != nil {
		return nil, err
	}

	stats.Total = total
	stats.Active = active
	stats.Inactive = inactive

	rows, err := r.db.QueryContext(ctx, "SELECT asset_type, COUNT(*) FROM assets WHERE tenant_id = $1 GROUP BY asset_type", tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var t string
		var count int64
		if err := rows.Scan(&t, &count); err != nil {
			continue
		}
		stats.ByType[domain.AssetType(t)] = count
	}

	rows2, err2 := r.db.QueryContext(ctx, "SELECT source, COUNT(*) FROM assets WHERE tenant_id = $1 AND source IS NOT NULL GROUP BY source", tenantID)
	if err2 == nil {
		defer rows2.Close()
		for rows2.Next() {
			var s string
			var count int64
			if rows2.Scan(&s, &count) == nil {
				stats.BySource[domain.AssetSource(s)] = count
			}
		}
	}

	return stats, nil
}

type scanner interface{ Scan(dest ...interface{}) error }

func (r *assetRepository) scanAssetRow(ctx context.Context, row scanner) (*domain.Asset, error) {
	var asset domain.Asset
	var fingerprintsJSON, tlsInfoJSON, techStackJSON []byte
	var ip, host, protocol, title, cdn, waf, source sql.NullString

	err := row.Scan(
		&asset.ID, &asset.TenantID, &asset.AssetType, &asset.Value, &host,
		&ip, &asset.Port, &protocol, &asset.StatusCode, &title,
		&techStackJSON, &fingerprintsJSON, &cdn, &waf, &tlsInfoJSON,
		&asset.Status, &source, &asset.ParentID, &asset.LastSeenAt,
		&asset.CreatedAt, &asset.UpdatedAt,
	)

	if err != nil {
		return nil, err
	}

	asset.IP = ip.String
	asset.Host = host.String
	asset.Protocol = protocol.String
	asset.Title = title.String
	asset.CDN = cdn.String
	asset.WAF = waf.String
	asset.Source = domain.AssetSource(source.String)

	if len(techStackJSON) > 0 {
		if err := json.Unmarshal(techStackJSON, &asset.TechStack); err != nil {
			return nil, fmt.Errorf("unmarshal tech_stack: %w", err)
		}
	}
	if len(fingerprintsJSON) > 0 {
		if err := json.Unmarshal(fingerprintsJSON, &asset.Fingerprints); err != nil {
			return nil, fmt.Errorf("unmarshal fingerprints: %w", err)
		}
	}
	if len(tlsInfoJSON) > 0 {
		if err := json.Unmarshal(tlsInfoJSON, &asset.TLSInfo); err != nil {
			return nil, fmt.Errorf("unmarshal tls_info: %w", err)
		}
	}

	return &asset, nil
}
