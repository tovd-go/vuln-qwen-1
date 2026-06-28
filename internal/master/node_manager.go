package master

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type NodeManager struct {
	workerRepo domain.WorkerNodeRepository
	nodes      map[uuid.UUID]*domain.WorkerNode
	mu         sync.RWMutex
	stopChan   chan struct{}
	running    bool
}

type RegisterRequest struct {
	Name           string   `json:"name"`
	IP             string   `json:"ip_address"`
	OSVersion      string   `json:"os_version"`
	AvailableTools []string `json:"available_tools"`
	MaxConcurrent  int      `json:"max_concurrent"`
	IsSpot         bool     `json:"is_spot"`
	InstanceID     string   `json:"instance_id"`
}

type HeartbeatRequest struct {
	NodeID      uuid.UUID `json:"node_id"`
	CPUUsage    float64   `json:"cpu_usage"`
	MemoryUsage float64   `json:"memory_usage"`
	DiskUsage   float64   `json:"disk_usage"`
	Running     int       `json:"running"`
}

func NewNodeManager(workerRepo domain.WorkerNodeRepository) *NodeManager {
	return &NodeManager{
		workerRepo: workerRepo,
		nodes:      make(map[uuid.UUID]*domain.WorkerNode),
		stopChan:   make(chan struct{}),
	}
}

func (m *NodeManager) Start(ctx context.Context) {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}
	m.running = true
	m.stopChan = make(chan struct{})
	m.mu.Unlock()

	go m.healthChecker(ctx)
	log.Println("NodeManager started")
}

func (m *NodeManager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.running {
		return
	}

	close(m.stopChan)
	m.running = false
	log.Println("NodeManager stopped")
}

func (m *NodeManager) Register(ctx context.Context, req *RegisterRequest) (*domain.WorkerNode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Find by name; if found AND IP matches → re-registration of same instance.
	// If name matches but IP differs → new instance with same name (e.g. batch create), create new record.
	existing, _ := m.workerRepo.GetByName(ctx, req.Name)
	if existing != nil && existing.IPAddress == req.IP && req.IP != "127.0.0.1" {
		existing.Status = domain.WorkerStatusOnline
		existing.IPAddress = req.IP
		existing.OSVersion = req.OSVersion
		existing.AvailableTools = req.AvailableTools
		existing.MaxConcurrent = req.MaxConcurrent
		existing.IsSpot = req.IsSpot
		existing.InstanceID = req.InstanceID
		existing.LastHeartbeat = time.Now()
		existing.LastSeenAt = time.Now()
		existing.UpdatedAt = time.Now()

		if err := m.workerRepo.Update(ctx, existing); err != nil {
			return nil, err
		}

		m.nodes[existing.ID] = existing
		log.Printf("Worker %s re-registered", existing.Name)
		return existing, nil
	}

	node := domain.NewWorkerNode(req.Name, req.AvailableTools, req.MaxConcurrent)
	node.IPAddress = req.IP
	node.OSVersion = req.OSVersion
	node.IsSpot = req.IsSpot
	node.InstanceID = req.InstanceID

	if err := m.workerRepo.Create(ctx, node); err != nil {
		return nil, err
	}

	m.nodes[node.ID] = node
	log.Printf("New worker %s registered (IP: %s)", node.Name, req.IP)
	return node, nil
}

func (m *NodeManager) Deregister(ctx context.Context, nodeID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if node, ok := m.nodes[nodeID]; ok {
		node.MarkTerminating()
		if err := m.workerRepo.Update(ctx, node); err != nil {
			return err
		}
		delete(m.nodes, nodeID)
		log.Printf("Worker %s deregistered", node.Name)
	}

	return nil
}

func (m *NodeManager) HandleHeartbeat(ctx context.Context, req *HeartbeatRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	node, ok := m.nodes[req.NodeID]
	if !ok {
		var err error
		node, err = m.workerRepo.GetByID(ctx, req.NodeID)
		if err != nil {
			return err
		}
		m.nodes[req.NodeID] = node
	}

	heartbeat := domain.WorkerHeartbeat{
		NodeID:      req.NodeID,
		CPUUsage:    req.CPUUsage,
		MemoryUsage: req.MemoryUsage,
		DiskUsage:   req.DiskUsage,
		Running:     req.Running,
	}

	node.UpdateHeartbeat(heartbeat)

	if err := m.workerRepo.Update(ctx, node); err != nil {
		return err
	}

	return nil
}

func (m *NodeManager) GetOnlineNodes(ctx context.Context) ([]*domain.WorkerNode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var online []*domain.WorkerNode
	for _, node := range m.nodes {
		if node.Status == domain.WorkerStatusOnline || node.Status == domain.WorkerStatusBusy {
			online = append(online, node)
		}
	}

	if len(online) == 0 {
		nodes, _, err := m.workerRepo.List(ctx, domain.WorkerNodeFilter{
			Status: &[]domain.WorkerStatus{domain.WorkerStatusOnline}[0],
			Limit:  100,
		})
		if err == nil {
			// Only load nodes that have recent heartbeats
			now := time.Now()
			for _, node := range nodes {
				if now.Sub(node.LastHeartbeat) < 5*time.Minute {
					m.nodes[node.ID] = node
					online = append(online, node)
				}
			}
			return online, nil
		}
	}

	return online, nil
}

func (m *NodeManager) GetNode(ctx context.Context, nodeID uuid.UUID) (*domain.WorkerNode, error) {
	m.mu.RLock()
	node, ok := m.nodes[nodeID]
	m.mu.RUnlock()

	if ok {
		return node, nil
	}

	return m.workerRepo.GetByID(ctx, nodeID)
}

func (m *NodeManager) healthChecker(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopChan:
			return
		case <-ticker.C:
			m.checkNodeHealth(ctx)
		}
	}
}

func (m *NodeManager) checkNodeHealth(ctx context.Context) {
	now := time.Now()
	offlineThreshold := 2 * time.Minute
	terminatingThreshold := 5 * time.Minute

	var unhealthy []*domain.WorkerNode
	var terminatedIDs []uuid.UUID
	m.mu.Lock()
	for _, node := range m.nodes {
		if node.Status == domain.WorkerStatusTerminating {
			if node.TerminatedAt != nil && now.Sub(*node.TerminatedAt) > terminatingThreshold {
				terminatedIDs = append(terminatedIDs, node.ID)
				delete(m.nodes, node.ID)
			}
			continue
		}
		if now.Sub(node.LastHeartbeat) > offlineThreshold {
			node.Status = domain.WorkerStatusOffline
			unhealthy = append(unhealthy, node)
		}
	}
	// Evict nodes offline for more than 30 minutes
	for id, node := range m.nodes {
		if node.Status == domain.WorkerStatusOffline && now.Sub(node.LastHeartbeat) > 30*time.Minute {
			delete(m.nodes, id)
		}
	}
	m.mu.Unlock()
	for _, node := range unhealthy {
		if err := m.workerRepo.Update(ctx, node); err != nil {
			log.Printf("Failed to update offline status for worker %s: %v", node.Name, err)
		} else {
			log.Printf("Worker %s marked as offline (no heartbeat for %v)", node.Name, now.Sub(node.LastHeartbeat))
		}
	}
	for _, id := range terminatedIDs {
		if err := m.workerRepo.Delete(ctx, id); err != nil {
			log.Printf("Failed to delete terminated worker %s: %v", id, err)
		} else {
			log.Printf("Terminated worker %s cleaned up from database", id)
		}
	}

	// Also scan DB for nodes that are online/busy but haven't heartbeated in a long time
	// This catches nodes that were evicted from memory cache but never marked offline in DB
	m.markStaleDBNodes(ctx, now)
}

func (m *NodeManager) markStaleDBNodes(ctx context.Context, now time.Time) {
	staleBefore := now.Add(-5 * time.Minute)

	affected, err := m.workerRepo.MarkStaleOffline(ctx, staleBefore)
	if err != nil {
		log.Printf("Failed to mark stale nodes offline: %v", err)
		return
	}
	if affected > 0 {
		log.Printf("Marked %d stale nodes offline from DB scan", affected)
		m.mu.Lock()
		for id, node := range m.nodes {
			if (node.Status == domain.WorkerStatusOnline || node.Status == domain.WorkerStatusBusy) && now.Sub(node.LastHeartbeat) > 5*time.Minute {
				delete(m.nodes, id)
			}
		}
		m.mu.Unlock()
	}
}

func (m *NodeManager) GetStats(ctx context.Context) (*domain.WorkerStats, error) {
	return m.workerRepo.GetStats(ctx)
}

func (m *NodeManager) GetNodes() map[uuid.UUID]*domain.WorkerNode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make(map[uuid.UUID]*domain.WorkerNode, len(m.nodes))
	for k, v := range m.nodes {
		cp[k] = v
	}
	return cp
}
