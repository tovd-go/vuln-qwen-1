package domain

import (
	"time"

	"github.com/google/uuid"
)

type PipelineStatus string

const (
	PipelinePending   PipelineStatus = "pending"
	PipelineRunning   PipelineStatus = "running"
	PipelineCompleted PipelineStatus = "completed"
	PipelineFailed    PipelineStatus = "failed"
	PipelineCancelled PipelineStatus = "cancelled"
)

type ScanPipeline struct {
	ID           uuid.UUID      `json:"id" db:"id"`
	TenantID     uuid.UUID      `json:"tenant_id" db:"tenant_id"`
	Name         string         `json:"name" db:"name"`
	Status       PipelineStatus `json:"status" db:"status"`
	InputType    AssetType      `json:"input_type" db:"input_type"`
	InputTargets []string       `json:"input_targets" db:"input_targets"`
	Stages       []PipelineStage `json:"stages" db:"stages"`
	Config       PipelineConfig `json:"config" db:"config"`
	CurrentStage int            `json:"current_stage" db:"current_stage"`
	ErrorMessage string         `json:"error_message" db:"error_message"`
	StartedAt    *time.Time     `json:"started_at" db:"started_at"`
	CompletedAt  *time.Time     `json:"completed_at" db:"completed_at"`
	CreatedAt    time.Time      `json:"created_at" db:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at" db:"updated_at"`
}

type PipelineStage struct {
	StageIndex  int             `json:"stage_index" db:"stage_index"`
	StageType   ScanType        `json:"stage_type" db:"stage_type"`
	ToolName    string          `json:"tool_name" db:"tool_name"`
	Status      ScanTaskStatus  `json:"status" db:"status"`
	TaskID      *uuid.UUID      `json:"task_id" db:"task_id"`
	Targets     []string        `json:"targets" db:"targets"`
	OutputKey   string          `json:"output_key" db:"output_key"`
	AssetCount  int             `json:"asset_count" db:"asset_count"`
	StartedAt   *time.Time      `json:"started_at" db:"started_at"`
	CompletedAt *time.Time      `json:"completed_at" db:"completed_at"`
}

type PipelineConfig struct {
	StopOnFailure      bool `json:"stop_on_failure"`
	MaxTargetsPerStage int  `json:"max_targets_per_stage"`
	Timeout            int  `json:"timeout"`
}

type StageDefinition struct {
	StageType ScanType
	ToolName  string
	OutputKey string
}

var (
	PipelineTemplateIP = []StageDefinition{
		{ScanTypePort, "fscan", "open_ports"},
		{ScanTypeFingerprint, "afrog", "http_services"},
		{ScanTypeVuln, "afrog", "vulnerabilities"},
	}
	PipelineTemplateDomain = []StageDefinition{
		{ScanTypeSubdomain, "fscan", "subdomains"},
		{ScanTypePort, "fscan", "open_ports"},
		{ScanTypeFingerprint, "afrog", "http_services"},
		{ScanTypeVuln, "afrog", "vulnerabilities"},
	}
	PipelineTemplateURL = []StageDefinition{
		{ScanTypeFingerprint, "afrog", "http_services"},
		{ScanTypeVuln, "afrog", "vulnerabilities"},
	}
)

func GetPipelineTemplate(assetType AssetType) []StageDefinition {
	switch assetType {
	case AssetTypeIP, AssetTypeSubnet:
		return PipelineTemplateIP
	case AssetTypeURL:
		return PipelineTemplateURL
	default:
		return PipelineTemplateDomain
	}
}

func NewScanPipeline(tenantID uuid.UUID, name string, assetType AssetType, targets []string, cfg PipelineConfig) *ScanPipeline {
	template := GetPipelineTemplate(assetType)
	stages := make([]PipelineStage, len(template))
	for i, def := range template {
		stages[i] = PipelineStage{
			StageIndex: i,
			StageType:  def.StageType,
			ToolName:   def.ToolName,
			Status:     ScanStatusPending,
			OutputKey:  def.OutputKey,
		}
	}
	if len(targets) > 0 {
		stages[0].Targets = targets
	}
	return &ScanPipeline{
		ID:           uuid.New(),
		TenantID:     tenantID,
		Name:         name,
		Status:       PipelinePending,
		InputType:    assetType,
		InputTargets: targets,
		Stages:       stages,
		Config:       cfg,
		CurrentStage: 0,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
}
