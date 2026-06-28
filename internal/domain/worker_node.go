package domain

import (
	"time"

	"github.com/google/uuid"
)

type WorkerStatus string

const (
	WorkerStatusOnline       WorkerStatus = "online"
	WorkerStatusOffline      WorkerStatus = "offline"
	WorkerStatusBusy         WorkerStatus = "busy"
	WorkerStatusProvisioning WorkerStatus = "provisioning"
	WorkerStatusTerminating  WorkerStatus = "terminating"
)

type WorkerNode struct {
	ID               uuid.UUID     `json:"id" db:"id"`
	Name             string        `json:"name" db:"name"`
	Status           WorkerStatus  `json:"status" db:"status"`
	AvailableTools   []string      `json:"available_tools" db:"available_tools"`
	MaxConcurrent    int           `json:"max_concurrent" db:"max_concurrent"`
	RunningTasks     int           `json:"running_tasks" db:"running_tasks"`
	CompletedTasks   int64         `json:"completed_tasks" db:"completed_tasks"`
	FailedTasks      int64         `json:"failed_tasks" db:"failed_tasks"`
	IPAddress        string        `json:"ip_address" db:"ip_address"`
	OSVersion        string        `json:"os_version" db:"os_version"`
	CPUUsage         float64       `json:"cpu_usage" db:"cpu_usage"`
	MemoryUsage      float64       `json:"memory_usage" db:"memory_usage"`
	DiskUsage        float64       `json:"disk_usage" db:"disk_usage"`
	InstanceID       string        `json:"instance_id" db:"instance_id"`
	IsSpot           bool          `json:"is_spot" db:"is_spot"`
	LastHeartbeat    time.Time     `json:"last_heartbeat" db:"last_heartbeat"`
	LastSeenAt       time.Time     `json:"last_seen_at" db:"last_seen_at"`
	RegisteredAt     time.Time     `json:"registered_at" db:"registered_at"`
	TerminatedAt     *time.Time    `json:"terminated_at" db:"terminated_at"`
	CreatedAt        time.Time     `json:"created_at" db:"created_at"`
	UpdatedAt        time.Time     `json:"updated_at" db:"updated_at"`
}

type WorkerNodeFilter struct {
	Status    *WorkerStatus
	IsSpot    *bool
	MinUptime *time.Duration
	Search    string
	Limit     int
	Offset    int
}

type WorkerStats struct {
	Total          int64
	Online         int64
	Offline        int64
	Busy           int64
	Provisioning   int64
	Terminating    int64
	TotalRunning   int
	TotalCapacity  int
	IdleCount      int64
}

type WorkerHeartbeat struct {
	NodeID      uuid.UUID
	CPUUsage    float64
	MemoryUsage float64
	DiskUsage   float64
	Running     int
}

func NewWorkerNode(name string, tools []string, maxConcurrent int) *WorkerNode {
	now := time.Now()
	return &WorkerNode{
		ID:             uuid.New(),
		Name:           name,
		Status:         WorkerStatusOnline,
		AvailableTools: tools,
		MaxConcurrent:  maxConcurrent,
		RunningTasks:   0,
		CompletedTasks: 0,
		FailedTasks:    0,
		LastHeartbeat:  now,
		LastSeenAt:     now,
		RegisteredAt:   now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
}

func (w *WorkerNode) CanAcceptTask() bool {
	return w.Status == WorkerStatusOnline && w.RunningTasks < w.MaxConcurrent
}

func (w *WorkerNode) HasTool(toolName string) bool {
	for _, t := range w.AvailableTools {
		if t == toolName {
			return true
		}
	}
	return false
}

func (w *WorkerNode) UpdateHeartbeat(heartbeat WorkerHeartbeat) {
	w.LastHeartbeat = time.Now()
	w.LastSeenAt = time.Now()
	w.CPUUsage = heartbeat.CPUUsage
	w.MemoryUsage = heartbeat.MemoryUsage
	w.DiskUsage = heartbeat.DiskUsage
	w.RunningTasks = heartbeat.Running

	if w.RunningTasks >= w.MaxConcurrent {
		w.Status = WorkerStatusBusy
	} else {
		w.Status = WorkerStatusOnline
	}

	w.UpdatedAt = time.Now()
}

func (w *WorkerNode) IncrementRunning() {
	w.RunningTasks++
	if w.RunningTasks >= w.MaxConcurrent {
		w.Status = WorkerStatusBusy
	}
	w.UpdatedAt = time.Now()
}

func (w *WorkerNode) DecrementRunning(success bool) {
	if w.RunningTasks > 0 {
		w.RunningTasks--
	}
	if success {
		w.CompletedTasks++
	} else {
		w.FailedTasks++
	}
	if w.Status == WorkerStatusBusy && w.RunningTasks < w.MaxConcurrent {
		w.Status = WorkerStatusOnline
	}
	w.UpdatedAt = time.Now()
}

func (w *WorkerNode) MarkTerminating() {
	w.Status = WorkerStatusTerminating
	now := time.Now()
	w.TerminatedAt = &now
	w.UpdatedAt = now
}

func (w *WorkerNode) IsIdleFor(d time.Duration) bool {
	return w.RunningTasks == 0 && time.Since(w.LastHeartbeat) > d
}
