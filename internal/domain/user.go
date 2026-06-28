package domain

import (
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type UserRole string

const (
	RoleSuperAdmin UserRole = "super_admin"
	RoleAdmin      UserRole = "admin"
	RoleOperator   UserRole = "operator"
	RoleViewer     UserRole = "viewer"
)

type User struct {
	ID        uuid.UUID `json:"id" db:"id"`
	TenantID  uuid.UUID `json:"tenant_id" db:"tenant_id"`
	Username  string    `json:"username" db:"username"`
	Email     string    `json:"email" db:"email"`
	Password  string    `json:"-" db:"password"`
	Role      UserRole  `json:"role" db:"role"`
	Avatar    string    `json:"avatar" db:"avatar"`
	Status    string    `json:"status" db:"status"`
	LastLogin *time.Time `json:"last_login" db:"last_login"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
}

type UserFilter struct {
	TenantID uuid.UUID
	Role     *UserRole
	Status   *string
	Search   string
	Limit    int
	Offset   int
}

func NewUser(tenantID uuid.UUID, username, email, password string, role UserRole) (*User, error) {
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	return &User{
		ID:        uuid.New(),
		TenantID:  tenantID,
		Username:  username,
		Email:     email,
		Password:  string(hashedPassword),
		Role:      role,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

func (u *User) ValidatePassword(password string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(u.Password), []byte(password))
	return err == nil
}

func (u *User) CanManageUsers() bool {
	return u.Role == RoleSuperAdmin || u.Role == RoleAdmin
}

func (u *User) CanCreateTasks() bool {
	return u.Role == RoleSuperAdmin || u.Role == RoleAdmin || u.Role == RoleOperator
}

func (u *User) CanViewResults() bool {
	return u.Role == RoleSuperAdmin || u.Role == RoleAdmin || u.Role == RoleOperator || u.Role == RoleViewer
}

func (u *User) CanDeleteAssets() bool {
	return u.Role == RoleSuperAdmin || u.Role == RoleAdmin
}

func (u *User) IsSuperAdmin() bool {
	return u.Role == RoleSuperAdmin
}

func (u *User) CanManageTenants() bool {
	return u.Role == RoleSuperAdmin
}

func (u *User) UpdateLogin() {
	now := time.Now()
	u.LastLogin = &now
	u.UpdatedAt = now
}
