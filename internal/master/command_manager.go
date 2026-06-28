package master

import (
	"sync"
	"time"

	"github.com/google/uuid"
)

type CommandStatus string

const (
	CmdPending   CommandStatus = "pending"
	CmdRunning   CommandStatus = "running"
	CmdCompleted CommandStatus = "completed"
	CmdFailed    CommandStatus = "failed"
	CmdTimedOut  CommandStatus = "timed_out"
)

type NodeCommand struct {
	ID      string    `json:"id"`
	BatchID string    `json:"batch_id"`
	NodeID  uuid.UUID `json:"node_id"`
	Command string    `json:"command"`
	Timeout int       `json:"timeout"`
}

type NodeResult struct {
	NodeName string        `json:"node_name"`
	Status   CommandStatus `json:"status"`
	Output   string        `json:"output"`
	Error    string        `json:"error"`
}

type BatchCommand struct {
	ID        string                 `json:"id"`
	Command   string                 `json:"command"`
	Timeout   int                    `json:"timeout"`
	NodeCount int                    `json:"node_count"`
	DoneCount int                    `json:"done_count"`
	Results   map[string]*NodeResult `json:"results"`
	CreatedAt time.Time              `json:"created_at"`
}

type CommandManager struct {
	batches map[string]*BatchCommand
	pending map[uuid.UUID][]*NodeCommand
	mu      sync.Mutex
}

func NewCommandManager() *CommandManager {
	return &CommandManager{
		batches: make(map[string]*BatchCommand),
		pending: make(map[uuid.UUID][]*NodeCommand),
	}
}

func (cm *CommandManager) SubmitCommand(nodeIDs []uuid.UUID, nodeNames map[uuid.UUID]string, command string, timeout int) *BatchCommand {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	batch := &BatchCommand{
		ID:        uuid.New().String()[:8],
		Command:   command,
		Timeout:   timeout,
		NodeCount: len(nodeIDs),
		Results:   make(map[string]*NodeResult),
		CreatedAt: time.Now(),
	}

	for _, nodeID := range nodeIDs {
		nc := &NodeCommand{
			ID:      uuid.New().String()[:8],
			BatchID: batch.ID,
			NodeID:  nodeID,
			Command: command,
			Timeout: timeout,
		}
		name := nodeNames[nodeID]
		batch.Results[nodeID.String()] = &NodeResult{NodeName: name, Status: CmdPending}
		cm.pending[nodeID] = append(cm.pending[nodeID], nc)
	}

	cm.batches[batch.ID] = batch
	go cm.timeoutBatch(batch.ID, time.Duration(timeout)*time.Second+5*time.Second)
	return batch
}

func (cm *CommandManager) timeoutBatch(batchID string, timeout time.Duration) {
	time.Sleep(timeout)
	cm.mu.Lock()
	defer cm.mu.Unlock()

	batch := cm.batches[batchID]
	if batch == nil {
		return
	}
	for nidStr, result := range batch.Results {
		if result.Status == CmdPending || result.Status == CmdRunning {
			result.Status = CmdTimedOut
			result.Error = "timed out"
			batch.DoneCount++
			nid, _ := uuid.Parse(nidStr)
			cm.cleanPendingLocked(nid, batchID)
		}
	}
}

func (cm *CommandManager) cleanPendingLocked(nodeID uuid.UUID, batchID string) {
	cmds := cm.pending[nodeID]
	for i, nc := range cmds {
		if nc.BatchID == batchID {
			cm.pending[nodeID] = append(cmds[:i], cmds[i+1:]...)
			return
		}
	}
}

func (cm *CommandManager) PollCommand(nodeID uuid.UUID) *NodeCommand {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	cmds := cm.pending[nodeID]
	if len(cmds) == 0 {
		return nil
	}
	nc := cmds[0]
	cm.pending[nodeID] = cmds[1:]

	if batch := cm.batches[nc.BatchID]; batch != nil {
		if r := batch.Results[nodeID.String()]; r != nil {
			r.Status = CmdRunning
		}
	}
	return nc
}

func (cm *CommandManager) SubmitResult(nodeCommandID string, nodeID uuid.UUID, output string, errMsg string) {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	for _, batch := range cm.batches {
		r := batch.Results[nodeID.String()]
		if r == nil {
			continue
		}
		if r.Status != CmdPending && r.Status != CmdRunning {
			continue
		}
		if errMsg != "" {
			r.Status = CmdFailed
			r.Error = errMsg
		} else {
			r.Status = CmdCompleted
		}
		r.Output = output
		batch.DoneCount++
		return
	}
}

func (cm *CommandManager) GetResult(batchID string) *BatchCommand {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.batches[batchID]
}
