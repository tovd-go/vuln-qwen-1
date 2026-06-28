package domain

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestGetToolForTargets(t *testing.T) {
	tests := []struct {
		name     string
		targets  []string
		scanType ScanType
		want     string
	}{
		{"CIDR + port scan", []string{"192.168.1.0/24"}, ScanTypePort, "fscan"},
		{"IP + vuln scan", []string{"10.0.0.1"}, ScanTypeVuln, "fscan"},
		{"URL + vuln scan", []string{"http://example.com"}, ScanTypeVuln, "afrog"},
		{"domain + fingerprint", []string{"example.com"}, ScanTypeFingerprint, "afrog"},
		{"domain + vuln scan", []string{"example.com"}, ScanTypeVuln, "afrog"},
		{"URL + port scan", []string{"http://example.com"}, ScanTypePort, "afrog"},
		{"CIDR + subdomain", []string{"10.0.0.0/8"}, ScanTypeSubdomain, "fscan"},
		{"domain + subdomain", []string{"example.com"}, ScanTypeSubdomain, "afrog"},
		{"IP + full scan", []string{"8.8.8.8"}, ScanTypeFull, "fscan"},
		{"domain + full scan", []string{"example.com"}, ScanTypeFull, "afrog"},
		{"empty targets + vuln", []string{}, ScanTypeVuln, "afrog"},
		{"empty string target", []string{""}, ScanTypeVuln, "afrog"},
		{"mixed: CIDR + URL", []string{"192.168.1.0/24", "http://example.com"}, ScanTypeVuln, "fscan"},
		{"IP:port target", []string{"10.0.0.1:8080"}, ScanTypePort, "fscan"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GetToolForTargets(tt.targets, tt.scanType)
			if got != tt.want {
				t.Errorf("GetToolForTargets(%v, %s) = %q, want %q", tt.targets, tt.scanType, got, tt.want)
			}
		})
	}
}

func TestClassifyTarget(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"192.168.1.0/24", "cidr"},
		{"10.0.0.1", "ip"},
		{"8.8.8.8", "ip"},
		{"http://example.com", "url"},
		{"https://example.com:8443/path", "url"},
		{"example.com", "domain"},
		{"sub.example.com", "domain"},
		{"", "unknown"},
		{"http://", "url"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := ClassifyTarget(tt.input)
			if got != tt.want {
				t.Errorf("ClassifyTarget(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestCanTransitionTo(t *testing.T) {
	tests := []struct {
		from ScanTaskStatus
		to   ScanTaskStatus
		want bool
	}{
		{ScanStatusPending, ScanStatusQueued, true},
		{ScanStatusPending, ScanStatusCancelled, true},
		{ScanStatusPending, ScanStatusRunning, false},
		{ScanStatusQueued, ScanStatusRunning, true},
		{ScanStatusQueued, ScanStatusCancelled, true},
		{ScanStatusQueued, ScanStatusCompleted, false},
		{ScanStatusRunning, ScanStatusCompleted, true},
		{ScanStatusRunning, ScanStatusFailed, true},
		{ScanStatusRunning, ScanStatusCancelled, true},
		{ScanStatusRunning, ScanStatusPending, false},
		{ScanStatusCompleted, ScanStatusPending, false},
		{ScanStatusCompleted, ScanStatusFailed, false},
		{ScanStatusFailed, ScanStatusQueued, true},
		{ScanStatusFailed, ScanStatusCompleted, false},
		{ScanStatusCancelled, ScanStatusQueued, false},
		{ScanStatusCancelled, ScanStatusRunning, false},
	}

	for _, tt := range tests {
		t.Run(string(tt.from)+"->"+string(tt.to), func(t *testing.T) {
			task := &ScanTask{Status: tt.from}
			got := task.CanTransitionTo(tt.to)
			if got != tt.want {
				t.Errorf("CanTransitionTo(%s -> %s) = %v, want %v", tt.from, tt.to, got, tt.want)
			}
		})
	}
}

func TestMarkRunning(t *testing.T) {
	task := &ScanTask{Status: ScanStatusPending}
	// Must transition pending → queued first
	task.Status = ScanStatusQueued

	workerID := uuid.New()
	task.MarkRunning(workerID)

	if task.Status != ScanStatusRunning {
		t.Errorf("expected status running, got %s", task.Status)
	}
	if task.WorkerNodeID == nil || *task.WorkerNodeID != workerID {
		t.Error("expected WorkerNodeID to be set")
	}
	if task.StartedAt == nil {
		t.Error("expected StartedAt to be set")
	}
}

func TestMarkCompleted(t *testing.T) {
	now := time.Now().Add(-10 * time.Second)
	task := &ScanTask{Status: ScanStatusRunning, StartedAt: &now}
	summary := &ResultSummary{VulnsFound: 3}

	task.MarkCompleted(summary)

	if task.Status != ScanStatusCompleted {
		t.Errorf("expected status completed, got %s", task.Status)
	}
	if task.CompletedAt == nil {
		t.Error("expected CompletedAt to be set")
	}
	if summary.ExecutionTime <= 0 {
		t.Error("expected ExecutionTime to be calculated")
	}
}

func TestMarkFailed(t *testing.T) {
	now := time.Now().Add(-5 * time.Second)
	task := &ScanTask{Status: ScanStatusRunning, StartedAt: &now}

	task.MarkFailed("timeout")

	if task.Status != ScanStatusFailed {
		t.Errorf("expected status failed, got %s", task.Status)
	}
	if task.ErrorMessage != "timeout" {
		t.Errorf("expected error message 'timeout', got %q", task.ErrorMessage)
	}
	if task.CompletedAt == nil {
		t.Error("expected CompletedAt to be set")
	}
	if task.ResultSummary == nil || task.ResultSummary.ExecutionTime <= 0 {
		t.Error("expected ExecutionTime to be set on failure")
	}
}

func TestMarkCancelled(t *testing.T) {
	task := &ScanTask{Status: ScanStatusPending}

	task.MarkCancelled()

	if task.Status != ScanStatusCancelled {
		t.Errorf("expected status cancelled, got %s", task.Status)
	}
	if task.CompletedAt == nil {
		t.Error("expected CompletedAt to be set")
	}
}

func TestMarkRunning_InvalidTransition(t *testing.T) {
	task := &ScanTask{Status: ScanStatusCompleted}
	workerID := uuid.New()
	task.MarkRunning(workerID)

	if task.Status != ScanStatusCompleted {
		t.Error("completed task should not transition to running")
	}
	if task.WorkerNodeID != nil {
		t.Error("WorkerNodeID should not be set on invalid transition")
	}
}
