package domain

import (
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

type ScanType string

const (
	ScanTypeSubdomain   ScanType = "subdomain"
	ScanTypePort        ScanType = "port"
	ScanTypeFingerprint ScanType = "fingerprint"
	ScanTypeVuln        ScanType = "vuln"
	ScanTypeFull        ScanType = "full"
	ScanTypeDNS         ScanType = "dns"
	ScanTypeHTTP        ScanType = "http"
	ScanTypeTLS         ScanType = "tls"
	ScanTypeCrawl       ScanType = "crawl"
)

type ScanTaskStatus string

const (
	ScanStatusPending   ScanTaskStatus = "pending"
	ScanStatusQueued    ScanTaskStatus = "queued"
	ScanStatusRunning   ScanTaskStatus = "running"
	ScanStatusCompleted ScanTaskStatus = "completed"
	ScanStatusFailed    ScanTaskStatus = "failed"
	ScanStatusCancelled ScanTaskStatus = "cancelled"
)

type ScanTask struct {
	ID              uuid.UUID       `json:"id" db:"id"`
	TenantID        uuid.UUID       `json:"tenant_id" db:"tenant_id"`
	Name            string          `json:"name" db:"name"`
	ScanType        ScanType        `json:"scan_type" db:"scan_type"`
	Status          ScanTaskStatus  `json:"status" db:"status"`
	Priority        int             `json:"priority" db:"priority"`
	Targets         []string        `json:"targets" db:"targets"`
	ToolName        string          `json:"tool_name" db:"tool_name"`
	WorkerNodeID    *uuid.UUID      `json:"worker_node_id" db:"worker_node_id"`
	Config          ScanConfig      `json:"config" db:"config"`
	ResultSummary   *ResultSummary  `json:"result_summary" db:"result_summary"`
	ErrorMessage    string          `json:"error_message" db:"error_message"`
	StartedAt       *time.Time      `json:"started_at" db:"started_at"`
	CompletedAt     *time.Time      `json:"completed_at" db:"completed_at"`
	RetryCount      int             `json:"retry_count" db:"retry_count"`
	PipelineID      *uuid.UUID      `json:"pipeline_id" db:"pipeline_id"`
	PipelineStage   *int            `json:"pipeline_stage" db:"pipeline_stage"`
	TargetSource    string          `json:"target_source" db:"target_source"`
	ProjectID       *uuid.UUID      `json:"project_id" db:"project_id"`
	CreatedAt       time.Time       `json:"created_at" db:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at" db:"updated_at"`
}

type ScanConfig struct {
	Timeout      int                    `json:"timeout" db:"timeout"`
	RateLimit    int                    `json:"rate_limit" db:"rate_limit"`
	Concurrency  int                    `json:"concurrency" db:"concurrency"`
	Tags         []string               `json:"tags" db:"tags"`
	Severity     []VulnerabilitySeverity `json:"severity" db:"severity"`
	Ports        string                 `json:"ports" db:"ports"`
	Headers      map[string]string      `json:"headers" db:"headers"`
	CustomArgs   map[string]interface{} `json:"custom_args" db:"custom_args"`
}

type ResultSummary struct {
	AssetsFound      int                      `json:"assets_found" db:"assets_found"`
	VulnsFound       int                      `json:"vulns_found" db:"vulns_found"`
	CriticalCount    int                      `json:"critical_count" db:"critical_count"`
	HighCount        int                      `json:"high_count" db:"high_count"`
	MediumCount      int                      `json:"medium_count" db:"medium_count"`
	LowCount         int                      `json:"low_count" db:"low_count"`
	InfoCount        int                      `json:"info_count" db:"info_count"`
	ExecutionTime    int64                    `json:"execution_time" db:"execution_time"`
	Vulnerabilities  []VulnerabilitySummary   `json:"vulnerabilities" db:"vulnerabilities"`
}

type VulnerabilitySummary struct {
	ID          uuid.UUID             `json:"id"`
	TemplateID  string                `json:"template_id"`
	Severity    VulnerabilitySeverity  `json:"severity"`
	AssetID     uuid.UUID             `json:"asset_id"`
	AssetValue  string                `json:"asset_value"`
}

type ScanTaskFilter struct {
	TenantID    uuid.UUID
	Status      *ScanTaskStatus
	ScanType    *ScanType
	WorkerNodeID *uuid.UUID
	Search      string
	Limit       int
	Offset      int
	OrderBy     string
	ProjectID   *uuid.UUID
	OrderDir    string
}

func NewScanTask(tenantID uuid.UUID, name string, scanType ScanType, targets []string) *ScanTask {
	toolName := GetToolForTargets(targets, scanType)
	return &ScanTask{
		ID:        uuid.New(),
		TenantID:  tenantID,
		Name:      name,
		ScanType:  scanType,
		Status:    ScanStatusPending,
		Priority:  5,
		Targets:   targets,
		ToolName:  toolName,
		Config: ScanConfig{
			Timeout:     300,
			RateLimit:   150,
			Concurrency: 25,
		},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
}

// GetToolForTargets selects the best tool based on target type and scan type.
//
// Target classification:
//   - CIDR (192.168.1.0/24) → fscan (network/port scanner)
//   - Pure IP (10.0.0.1)     → fscan
//   - URL (http://x.com)     → afrog (web vuln scanner / fingerprint)
//   - Domain (example.com)   → afrog for vuln and fingerprint
func GetToolForTargets(targets []string, scanType ScanType) string {
	isNetworkTarget := false
	hasURL := false

	for _, t := range targets {
		clean := strings.TrimSpace(t)
		if clean == "" {
			continue
		}

		// Has scheme → it's a URL
		if strings.HasPrefix(clean, "http://") || strings.HasPrefix(clean, "https://") {
			hasURL = true
			continue
		}

		// Try parsing as CIDR
		if _, _, err := net.ParseCIDR(clean); err == nil {
			isNetworkTarget = true
			continue
		}

		// Pure IP
		if net.ParseIP(clean) != nil {
			isNetworkTarget = true
			continue
		}

		// Has port (IP:port)
		if strings.Contains(clean, ":") {
			host := strings.SplitN(clean, ":", 2)[0]
			if net.ParseIP(host) != nil {
				isNetworkTarget = true
				continue
			}
		}

		// Otherwise treat as domain/hostname
		hasURL = true
	}

	switch scanType {
	case ScanTypePort:
		if hasURL {
			return "afrog"
		}
		return "fscan"
	case ScanTypeSubdomain, ScanTypeDNS:
		if isNetworkTarget {
			return "fscan"
		}
		return "afrog"
	case ScanTypeFingerprint, ScanTypeHTTP, ScanTypeTLS:
		if isNetworkTarget {
			return "fscan"
		}
		return "afrog"
	case ScanTypeVuln:
		if isNetworkTarget {
			return "fscan"
		}
		if hasURL {
			return "afrog"
		}
		return "afrog"
	case ScanTypeFull:
		if isNetworkTarget {
			return "fscan"
		}
		return "afrog"
	default:
		if isNetworkTarget {
			return "fscan"
		}
		return "afrog"
	}
}

// ClassifyTarget returns the type of a target: "cidr", "ip", "url", "domain"
func ClassifyTarget(target string) string {
	clean := strings.TrimSpace(target)
	if clean == "" {
		return "unknown"
	}
	if strings.HasPrefix(clean, "http://") || strings.HasPrefix(clean, "https://") {
		return "url"
	}
	if _, _, err := net.ParseCIDR(clean); err == nil {
		return "cidr"
	}
	if net.ParseIP(clean) != nil {
		return "ip"
	}
	if u, err := url.Parse("http://" + clean); err == nil && u.Hostname() != "" {
		return "domain"
	}
	return "unknown"
}

func (t *ScanTask) CanTransitionTo(newStatus ScanTaskStatus) bool {
	validTransitions := map[ScanTaskStatus][]ScanTaskStatus{
		ScanStatusPending:   {ScanStatusQueued, ScanStatusCancelled},
		ScanStatusQueued:    {ScanStatusRunning, ScanStatusCancelled},
		ScanStatusRunning:   {ScanStatusCompleted, ScanStatusFailed, ScanStatusCancelled},
		ScanStatusFailed:    {ScanStatusQueued},
	}

	allowed, exists := validTransitions[t.Status]
	if !exists {
		return false
	}

	for _, s := range allowed {
		if s == newStatus {
			return true
		}
	}
	return false
}

func (t *ScanTask) MarkRunning(workerID uuid.UUID) {
	if t.CanTransitionTo(ScanStatusRunning) {
		t.Status = ScanStatusRunning
		t.WorkerNodeID = &workerID
		now := time.Now()
		t.StartedAt = &now
		t.UpdatedAt = now
	}
}

func (t *ScanTask) MarkCompleted(summary *ResultSummary) {
	if t.CanTransitionTo(ScanStatusCompleted) {
		t.Status = ScanStatusCompleted
		t.ResultSummary = summary
		now := time.Now()
		t.CompletedAt = &now
		t.UpdatedAt = now
		if t.StartedAt != nil {
			summary.ExecutionTime = now.Sub(*t.StartedAt).Milliseconds()
		}
	}
}

func (t *ScanTask) MarkFailed(errMsg string) {
	if t.CanTransitionTo(ScanStatusFailed) {
		t.Status = ScanStatusFailed
		t.ErrorMessage = errMsg
		now := time.Now()
		t.CompletedAt = &now
		t.UpdatedAt = now
		if t.StartedAt != nil {
			if t.ResultSummary == nil {
				t.ResultSummary = &ResultSummary{}
			}
			t.ResultSummary.ExecutionTime = now.Sub(*t.StartedAt).Milliseconds()
		}
	}
}

func (t *ScanTask) MarkCancelled() {
	if t.CanTransitionTo(ScanStatusCancelled) {
		t.Status = ScanStatusCancelled
		now := time.Now()
		t.CompletedAt = &now
		t.UpdatedAt = now
	}
}

func (t *ScanTask) MarkRequeued() {
	if t.CanTransitionTo(ScanStatusQueued) {
		t.Status = ScanStatusQueued
		t.WorkerNodeID = nil
		t.StartedAt = nil
		t.CompletedAt = nil
		t.ErrorMessage = ""
		t.RetryCount++
		t.UpdatedAt = time.Now()
	}
}

const MaxRetryCount = 3
