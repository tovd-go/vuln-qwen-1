package api

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"vuln-glm-1/internal/domain"
)

type AuthHandler struct {
	userRepo   domain.UserRepository
	tenantRepo domain.TenantRepository
	secret     string
	expiration time.Duration
}

func NewAuthHandler(userRepo domain.UserRepository, tenantRepo domain.TenantRepository, secret string, expiration time.Duration) *AuthHandler {
	return &AuthHandler{
		userRepo:   userRepo,
		tenantRepo: tenantRepo,
		secret:     secret,
		expiration: expiration,
	}
}

type LoginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type LoginResponse struct {
	Token    string `json:"token"`
	UserID   string `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	TenantID string `json:"tenant_id"`
	Tenant   string `json:"tenant_name"`
}

func (h *AuthHandler) Login(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	users, _, err := h.userRepo.List(c.Request.Context(), domain.UserFilter{
		Search: req.Username,
		Limit:  1,
	})
	if err != nil || len(users) == 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户名或密码错误"})
		return
	}

	user := users[0]
	if user.Username != req.Username {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户名或密码错误"})
		return
	}

	if !user.ValidatePassword(req.Password) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户名或密码错误"})
		return
	}

	if user.Status != "active" {
		c.JSON(http.StatusForbidden, gin.H{"error": "账号已被禁用"})
		return
	}

	user.UpdateLogin()
	_ = h.userRepo.UpdateLastLogin(c.Request.Context(), user.ID)

	tenantName := ""
	tenant, err := h.tenantRepo.GetByID(c.Request.Context(), user.TenantID)
	if err == nil && tenant != nil {
		tenantName = tenant.Name
	}

	token, _ := h.generateToken(user.ID.String(), user.TenantID.String(), string(user.Role))
	c.JSON(http.StatusOK, LoginResponse{
		Token:    token,
		UserID:   user.ID.String(),
		Username: user.Username,
		Role:     string(user.Role),
		TenantID: user.TenantID.String(),
		Tenant:   tenantName,
	})
}

type RegisterRequest struct {
	Username string `json:"username" binding:"required,min=3,max=32"`
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required,min=6,max=64"`
	TenantID string `json:"tenant_id" binding:"required"`
}

func (h *AuthHandler) Register(c *gin.Context) {
	var req RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tenantID, err := uuid.Parse(req.TenantID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的组织ID"})
		return
	}

	tenant, err := h.tenantRepo.GetByID(c.Request.Context(), tenantID)
	if err != nil || tenant == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "组织不存在"})
		return
	}

	existing, _, _ := h.userRepo.List(c.Request.Context(), domain.UserFilter{
		TenantID: tenantID,
		Search:   req.Username,
		Limit:    1,
	})
	for _, u := range existing {
		if u.Username == req.Username {
			c.JSON(http.StatusConflict, gin.H{"error": "该用户名已存在"})
			return
		}
		if u.Email == req.Email {
			c.JSON(http.StatusConflict, gin.H{"error": "该邮箱已注册"})
			return
		}
	}

	user, err := domain.NewUser(tenantID, req.Username, req.Email, req.Password, domain.RoleViewer)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建用户失败"})
		return
	}

	if err := h.userRepo.Create(c.Request.Context(), user); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "注册失败"})
		return
	}

	token, _ := h.generateToken(user.ID.String(), user.TenantID.String(), string(user.Role))
	c.JSON(http.StatusCreated, LoginResponse{
		Token:    token,
		UserID:   user.ID.String(),
		Username: user.Username,
		Role:     string(user.Role),
		TenantID: user.TenantID.String(),
		Tenant:   tenant.Name,
	})
}

func (h *AuthHandler) ListTenantsPublic(c *gin.Context) {
	tenants, err := h.tenantRepo.List(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	type tenantItem struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	items := make([]tenantItem, 0, len(tenants))
	for _, t := range tenants {
		if t.Status == "active" {
			items = append(items, tenantItem{ID: t.ID.String(), Name: t.Name, Slug: t.Slug})
		}
	}
	c.JSON(http.StatusOK, gin.H{"data": items})
}

func (h *AuthHandler) generateToken(userID, tenantID, role string) (string, error) {
	claims := JWTClaims{
		UserID:   userID,
		TenantID: tenantID,
		Role:     role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(h.expiration)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "vuln-platform",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(h.secret))
}

func (h *AuthHandler) ChangePassword(c *gin.Context) {
	userID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user"})
		return
	}

	var req struct {
		OldPassword string `json:"old_password" binding:"required"`
		NewPassword string `json:"new_password" binding:"required,min=6,max=64"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	user, err := h.userRepo.GetByID(c.Request.Context(), userID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}

	if !user.ValidatePassword(req.OldPassword) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "旧密码不正确"})
		return
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "密码加密失败"})
		return
	}

	user.Password = string(hashedPassword)
	if err := h.userRepo.Update(c.Request.Context(), user); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "密码更新失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "密码已更新"})
}
