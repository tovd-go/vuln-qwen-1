package queue

import (
	"context"
	"sync"

	"github.com/google/uuid"
)

type Message struct {
	ID      string
	Subject string
	Data    []byte
}

type Handler func(ctx context.Context, msg Message) error

type Queue interface {
	Publish(ctx context.Context, subject string, data []byte) error
	Subscribe(subject string, handler Handler) error
	Start(ctx context.Context) error
	Stop()
}

func NewMemoryQueue() Queue {
	return &memoryQueue{
		subscribers: make(map[string][]Handler),
		buffer:      make(chan Message, 10000),
		stopCh:      make(chan struct{}),
	}
}

type memoryQueue struct {
	subscribers map[string][]Handler
	mu          sync.RWMutex
	buffer      chan Message
	stopCh      chan struct{}
	started     bool
}

func (q *memoryQueue) Publish(ctx context.Context, subject string, data []byte) error {
	msg := Message{
		ID:      uuid.New().String(),
		Subject: subject,
		Data:    data,
	}
	select {
	case q.buffer <- msg:
	default:
	}
	return nil
}

func (q *memoryQueue) Subscribe(subject string, handler Handler) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.subscribers[subject] = append(q.subscribers[subject], handler)
	return nil
}

func (q *memoryQueue) Start(ctx context.Context) error {
	q.mu.Lock()
	if q.started {
		q.mu.Unlock()
		return nil
	}
	q.started = true
	q.mu.Unlock()

	go q.dispatchLoop(ctx)
	return nil
}

func (q *memoryQueue) Stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.started {
		close(q.stopCh)
		q.started = false
	}
}

func (q *memoryQueue) dispatchLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-q.stopCh:
			return
		case msg := <-q.buffer:
			q.mu.RLock()
			handlers := q.subscribers[msg.Subject]
			q.mu.RUnlock()
			for _, h := range handlers {
				_ = h(ctx, msg)
			}
		}
	}
}

const (
	SubjectTaskCreated = "task.created"
	SubjectTaskClaimed = "task.claimed"
	SubjectTaskResult  = "task.result"
	SubjectTaskFailed  = "task.failed"
	SubjectVulnFound   = "vuln.found"
	SubjectAssetFound  = "asset.found"
	SubjectWorkerJoin  = "worker.join"
	SubjectWorkerLeave = "worker.leave"
)
