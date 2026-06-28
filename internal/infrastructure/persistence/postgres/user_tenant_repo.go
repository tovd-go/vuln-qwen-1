package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type userRepository struct {
	db *DB
}

type tenantRepository struct {
	db *DB
}

func NewUserRepository(db *DB) domain.UserRepository {
	return &userRepository{db: db}
}

func NewTenantRepository(db *DB) domain.TenantRepository {
	return &tenantRepository{db: db}
}

func scanUser(scanner interface{ Scan(...interface{}) error }, u *domain.User) error {
	var avatar sql.NullString
	err := scanner.Scan(
		&u.ID, &u.TenantID, &u.Username, &u.Email, &u.Password,
		&u.Role, &avatar, &u.Status, &u.LastLogin, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return err
	}
	u.Avatar = avatar.String
	return nil
}

func (r *userRepository) Create(ctx context.Context, user *domain.User) error {
	query := `
		INSERT INTO users (id, tenant_id, username, email, password, role, avatar, status, last_login, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err := r.db.ExecContext(ctx, query,
		user.ID, user.TenantID, user.Username, user.Email, user.Password,
		user.Role, user.Avatar, user.Status, user.LastLogin, user.CreatedAt, user.UpdatedAt)
	return err
}

func (r *userRepository) Update(ctx context.Context, user *domain.User) error {
	query := `
		UPDATE users
		SET username = $2, email = $3, password = $4, role = $5, avatar = $6, status = $7, updated_at = $8
		WHERE id = $1
	`
	_, err := r.db.ExecContext(ctx, query,
		user.ID, user.Username, user.Email, user.Password, user.Role, user.Avatar, user.Status, user.UpdatedAt)
	return err
}

func (r *userRepository) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM users WHERE id = $1", id)
	return err
}

func (r *userRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	var user domain.User
	err := scanUser(r.db.QueryRowxContext(ctx, "SELECT * FROM users WHERE id = $1", id), &user)
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func (r *userRepository) GetByUsername(ctx context.Context, tenantID uuid.UUID, username string) (*domain.User, error) {
	var user domain.User
	err := scanUser(r.db.QueryRowxContext(ctx, "SELECT * FROM users WHERE tenant_id = $1 AND username = $2", tenantID, username), &user)
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func (r *userRepository) GetByEmail(ctx context.Context, tenantID uuid.UUID, email string) (*domain.User, error) {
	var user domain.User
	err := scanUser(r.db.QueryRowxContext(ctx, "SELECT * FROM users WHERE tenant_id = $1 AND email = $2", tenantID, email), &user)
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func (r *userRepository) List(ctx context.Context, filter domain.UserFilter) ([]*domain.User, int64, error) {
	where := "WHERE 1=1"
	args := []interface{}{}
	argIdx := 1

	if filter.TenantID != uuid.Nil {
		where += fmt.Sprintf(" AND tenant_id = $%d", argIdx)
		args = append(args, filter.TenantID)
		argIdx++
	}

	if filter.Role != nil {
		where += fmt.Sprintf(" AND role = $%d", argIdx)
		args = append(args, *filter.Role)
		argIdx++
	}

	if filter.Status != nil {
		where += fmt.Sprintf(" AND status = $%d", argIdx)
		args = append(args, *filter.Status)
		argIdx++
	}

	if filter.Search != "" {
		where += fmt.Sprintf(" AND (username ILIKE $%d OR email ILIKE $%d)", argIdx, argIdx+1)
		args = append(args, "%"+filter.Search+"%", "%"+filter.Search+"%")
		argIdx += 2
	}

	countQuery := "SELECT COUNT(*) FROM users " + where
	var total int64
	if err := r.db.GetContext(ctx, &total, countQuery, args...); err != nil {
		return nil, 0, err
	}

	query := "SELECT * FROM users " + where + " ORDER BY created_at DESC LIMIT $" + fmt.Sprint(argIdx) + " OFFSET $" + fmt.Sprint(argIdx+1)
	args = append(args, filter.Limit, filter.Offset)

	rows, err := r.db.QueryxContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var users []*domain.User
	for rows.Next() {
		var user domain.User
		if err := scanUser(rows, &user); err != nil {
			return nil, 0, err
		}
		users = append(users, &user)
	}

	return users, total, nil
}

func (r *userRepository) UpdateLastLogin(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "UPDATE users SET last_login = NOW(), updated_at = NOW() WHERE id = $1", id)
	return err
}

func (r *tenantRepository) Create(ctx context.Context, tenant *domain.Tenant) error {
	settingsJSON, err := json.Marshal(tenant.Settings)
	if err != nil {
		return fmt.Errorf("marshal settings: %w", err)
	}

	query := `
		INSERT INTO tenants (id, name, slug, description, plan, status, max_assets, max_workers, settings, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err = r.db.ExecContext(ctx, query,
		tenant.ID, tenant.Name, tenant.Slug, tenant.Description, tenant.Plan,
		tenant.Status, tenant.MaxAssets, tenant.MaxWorkers, settingsJSON,
		tenant.CreatedAt, tenant.UpdatedAt)
	return err
}

func (r *tenantRepository) Update(ctx context.Context, tenant *domain.Tenant) error {
	settingsJSON, err := json.Marshal(tenant.Settings)
	if err != nil {
		return fmt.Errorf("marshal settings: %w", err)
	}

	query := `
		UPDATE tenants
		SET name = $2, slug = $3, description = $4, plan = $5, status = $6,
			max_assets = $7, max_workers = $8, settings = $9, updated_at = $10
		WHERE id = $1
	`
	_, err = r.db.ExecContext(ctx, query,
		tenant.ID, tenant.Name, tenant.Slug, tenant.Description, tenant.Plan,
		tenant.Status, tenant.MaxAssets, tenant.MaxWorkers, settingsJSON, tenant.UpdatedAt)
	return err
}

func (r *tenantRepository) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM tenants WHERE id = $1", id)
	return err
}

func (r *tenantRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.Tenant, error) {
	var tenant domain.Tenant
	var settingsJSON []byte
	err := r.db.QueryRowxContext(ctx, "SELECT * FROM tenants WHERE id = $1", id).Scan(
		&tenant.ID, &tenant.Name, &tenant.Slug, &tenant.Description, &tenant.Plan,
		&tenant.Status, &tenant.MaxAssets, &tenant.MaxWorkers, &settingsJSON,
		&tenant.CreatedAt, &tenant.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if len(settingsJSON) > 0 {
		if err := json.Unmarshal(settingsJSON, &tenant.Settings); err != nil {
			return nil, fmt.Errorf("unmarshal settings: %w", err)
		}
	}
	return &tenant, nil
}

func (r *tenantRepository) GetBySlug(ctx context.Context, slug string) (*domain.Tenant, error) {
	var tenant domain.Tenant
	var settingsJSON []byte
	err := r.db.QueryRowxContext(ctx, "SELECT * FROM tenants WHERE slug = $1", slug).Scan(
		&tenant.ID, &tenant.Name, &tenant.Slug, &tenant.Description, &tenant.Plan,
		&tenant.Status, &tenant.MaxAssets, &tenant.MaxWorkers, &settingsJSON,
		&tenant.CreatedAt, &tenant.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if len(settingsJSON) > 0 {
		if err := json.Unmarshal(settingsJSON, &tenant.Settings); err != nil {
			return nil, fmt.Errorf("unmarshal settings: %w", err)
		}
	}
	return &tenant, nil
}

func (r *tenantRepository) List(ctx context.Context) ([]*domain.Tenant, error) {
	rows, err := r.db.QueryxContext(ctx, "SELECT * FROM tenants ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tenants []*domain.Tenant
	for rows.Next() {
		var tenant domain.Tenant
		var settingsJSON []byte
		if err := rows.Scan(
			&tenant.ID, &tenant.Name, &tenant.Slug, &tenant.Description, &tenant.Plan,
			&tenant.Status, &tenant.MaxAssets, &tenant.MaxWorkers, &settingsJSON,
			&tenant.CreatedAt, &tenant.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if len(settingsJSON) > 0 {
			if err := json.Unmarshal(settingsJSON, &tenant.Settings); err != nil {
				return nil, fmt.Errorf("unmarshal settings: %w", err)
			}
		}
		tenants = append(tenants, &tenant)
	}

	return tenants, nil
}
