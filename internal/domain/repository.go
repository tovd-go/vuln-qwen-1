package domain

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

var ErrToolNotFound = errors.New("tool not found")
var ErrNotFound = errors.New("resource not found")
var ErrUnauthorized = errors.New("unauthorized")
var ErrForbidden = errors.New("forbidden")
var ErrDuplicate = errors.New("resource already exists")

type AssetRepository interface {
	Create(ctx context.Context, asset *Asset) error
	Update(ctx context.Context, asset *Asset) error
	Delete(ctx context.Context, id uuid.UUID) error
	GetByID(ctx context.Context, id uuid.UUID) (*Asset, error)
	FindByValue(ctx context.Context, tenantID uuid.UUID, value string) (*Asset, error)
	List(ctx context.Context, filter AssetFilter) ([]*Asset, int64, error)
	Upsert(ctx context.Context, asset *Asset) error
	BatchUpsert(ctx context.Context, assets []*Asset) error
	GetStats(ctx context.Context, tenantID uuid.UUID) (*AssetStats, error)
	FindByHostOrIP(ctx context.Context, tenantID uuid.UUID, hostOrIP string) (*Asset, error)
}

type VulnerabilityRepository interface {
	Create(ctx context.Context, vuln *Vulnerability) error
	Update(ctx context.Context, vuln *Vulnerability) error
	Delete(ctx context.Context, id uuid.UUID) error
	GetByID(ctx context.Context, id uuid.UUID) (*Vulnerability, error)
	List(ctx context.Context, filter VulnerabilityFilter) ([]*Vulnerability, int64, error)
	GetStats(ctx context.Context, tenantID uuid.UUID) (*VulnerabilityStats, error)
	UpdateStatus(ctx context.Context, id uuid.UUID, status VulnerabilityStatus) error
	CheckDuplicate(ctx context.Context, tenantID, assetID uuid.UUID, templateID, matchedAt string) (*Vulnerability, error)
}

type ScanTaskRepository interface {
	Create(ctx context.Context, task *ScanTask) error
	BatchCreate(ctx context.Context, tasks []*ScanTask) (int, error)
	Update(ctx context.Context, task *ScanTask) error
	Delete(ctx context.Context, id uuid.UUID) error
	GetByID(ctx context.Context, id uuid.UUID) (*ScanTask, error)
	List(ctx context.Context, filter ScanTaskFilter) ([]*ScanTask, int64, error)
	ClaimTask(ctx context.Context, workerID uuid.UUID, availableTools []string) (*ScanTask, error)
	GetPendingCount(ctx context.Context) (int64, error)
	GetRunningCount(ctx context.Context) (int64, error)
	CancelTask(ctx context.Context, id uuid.UUID) error
	ClearWorkerTasks(ctx context.Context, workerID uuid.UUID) (int64, error)
	DeleteByProjectID(ctx context.Context, projectID uuid.UUID) (int64, error)
	DeleteAllByTenantID(ctx context.Context, tenantID uuid.UUID, status string) (int64, error)
}

type ToolRepository interface {
	Create(ctx context.Context, tool *Tool) error
	Update(ctx context.Context, tool *Tool) error
	Delete(ctx context.Context, id uuid.UUID) error
	GetByID(ctx context.Context, id uuid.UUID) (*Tool, error)
	GetByName(ctx context.Context, name string) (*Tool, error)
	List(ctx context.Context) ([]*Tool, error)
	InitializeBuiltin(ctx context.Context) error
}

type WorkerNodeRepository interface {
	Create(ctx context.Context, node *WorkerNode) error
	Update(ctx context.Context, node *WorkerNode) error
	Delete(ctx context.Context, id uuid.UUID) error
	GetByID(ctx context.Context, id uuid.UUID) (*WorkerNode, error)
	GetByName(ctx context.Context, name string) (*WorkerNode, error)
	List(ctx context.Context, filter WorkerNodeFilter) ([]*WorkerNode, int64, error)
	UpdateHeartbeat(ctx context.Context, heartbeat WorkerHeartbeat) error
	GetAvailableNode(ctx context.Context, toolName string) (*WorkerNode, error)
	GetIdleNodes(ctx context.Context, idleDuration time.Duration) ([]*WorkerNode, error)
	GetStats(ctx context.Context) (*WorkerStats, error)
	MarkTerminated(ctx context.Context, id uuid.UUID) error
	MarkStaleOffline(ctx context.Context, staleBefore time.Time) (int64, error)
}

type TenantRepository interface {
	Create(ctx context.Context, tenant *Tenant) error
	Update(ctx context.Context, tenant *Tenant) error
	Delete(ctx context.Context, id uuid.UUID) error
	GetByID(ctx context.Context, id uuid.UUID) (*Tenant, error)
	GetBySlug(ctx context.Context, slug string) (*Tenant, error)
	List(ctx context.Context) ([]*Tenant, error)
}

type UserRepository interface {
	Create(ctx context.Context, user *User) error
	Update(ctx context.Context, user *User) error
	Delete(ctx context.Context, id uuid.UUID) error
	GetByID(ctx context.Context, id uuid.UUID) (*User, error)
	GetByUsername(ctx context.Context, tenantID uuid.UUID, username string) (*User, error)
	GetByEmail(ctx context.Context, tenantID uuid.UUID, email string) (*User, error)
	List(ctx context.Context, filter UserFilter) ([]*User, int64, error)
	UpdateLastLogin(ctx context.Context, id uuid.UUID) error
}

type PipelineRepository interface {
	Create(ctx context.Context, pipeline *ScanPipeline) error
	Update(ctx context.Context, pipeline *ScanPipeline) error
	GetByID(ctx context.Context, id uuid.UUID) (*ScanPipeline, error)
	List(ctx context.Context, tenantID uuid.UUID, limit, offset int) ([]*ScanPipeline, int64, error)
}

type ProjectRepository interface {
	Create(ctx context.Context, project *Project) error
	Update(ctx context.Context, project *Project) error
	Delete(ctx context.Context, id uuid.UUID) error
	GetByID(ctx context.Context, id uuid.UUID) (*Project, error)
	List(ctx context.Context, filter ProjectFilter) ([]*Project, int64, error)
}

type ReportTemplateRepository interface {
	Create(ctx context.Context, template *ReportTemplate) error
	Update(ctx context.Context, template *ReportTemplate) error
	Delete(ctx context.Context, id uuid.UUID) error
	GetByID(ctx context.Context, id uuid.UUID) (*ReportTemplate, error)
	List(ctx context.Context, filter ReportTemplateFilter) ([]*ReportTemplate, int64, error)
	GetDefault(ctx context.Context, tenantID uuid.UUID) (*ReportTemplate, error)
}
