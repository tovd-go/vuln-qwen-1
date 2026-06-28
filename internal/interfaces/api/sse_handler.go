package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// SSEEvent represents a server-sent event.
type SSEEvent struct {
	Type string      `json:"type"` // "task.completed", "task.failed", "vuln.found"
	Data interface{} `json:"data"`
}

// SSEHub manages SSE client connections grouped by tenant.
type SSEHub struct {
	clients map[uuid.UUID]map[chan SSEEvent]struct{}
	mu      sync.RWMutex
}

// NewSSEHub creates a new SSE hub.
func NewSSEHub() *SSEHub {
	return &SSEHub{
		clients: make(map[uuid.UUID]map[chan SSEEvent]struct{}),
	}
}

// Subscribe registers a client channel for the given tenant.
func (h *SSEHub) Subscribe(tenantID uuid.UUID) chan SSEEvent {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.clients[tenantID] == nil {
		h.clients[tenantID] = make(map[chan SSEEvent]struct{})
	}

	ch := make(chan SSEEvent, 100)
	h.clients[tenantID][ch] = struct{}{}
	return ch
}

// Unsubscribe removes a client channel and closes it.
func (h *SSEHub) Unsubscribe(tenantID uuid.UUID, ch chan SSEEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if clients, ok := h.clients[tenantID]; ok {
		delete(clients, ch)
		close(ch)
		if len(clients) == 0 {
			delete(h.clients, tenantID)
		}
	}
}

// Publish sends an event to all subscribed clients of a tenant.
func (h *SSEHub) Publish(tenantID uuid.UUID, event SSEEvent) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if clients, ok := h.clients[tenantID]; ok {
		for ch := range clients {
			select {
			case ch <- event:
			default:
				// Drop if buffer full to avoid blocking
			}
		}
	}
}

// ClientCount returns the number of connected clients for a tenant.
func (h *SSEHub) ClientCount(tenantID uuid.UUID) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients[tenantID])
}

// TotalClients returns the total number of connected clients across all tenants.
func (h *SSEHub) TotalClients() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	total := 0
	for _, clients := range h.clients {
		total += len(clients)
	}
	return total
}

// SSEHandler handles SSE streaming endpoints.
type SSEHandler struct {
	hub *SSEHub
}

// NewSSEHandler creates a new SSE handler.
func NewSSEHandler(hub *SSEHub) *SSEHandler {
	return &SSEHandler{hub: hub}
}

// StreamEvents is the SSE endpoint that streams events to the client.
// Authentication is done via JWT middleware (same as other auth routes).
func (h *SSEHandler) StreamEvents(c *gin.Context) {
	tenantID, ok := parseTenantID(c)
	if !ok {
		return
	}

	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")

	ch := h.hub.Subscribe(tenantID)
	defer h.hub.Unsubscribe(tenantID, ch)

	// Send initial connected event
	c.Writer.WriteString("event: connected\ndata: {\"message\":\"connected\"}\n\n")
	c.Writer.Flush()

	// Keepalive ticker
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	ctx := c.Request.Context()

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-ch:
			if !ok {
				return
			}
			data, err := json.Marshal(event.Data)
			if err != nil {
				continue
			}
			fmt.Fprintf(c.Writer, "event: %s\ndata: %s\n\n", event.Type, data)
			c.Writer.Flush()
		case <-ticker.C:
			c.Writer.WriteString(": keepalive\n\n")
			c.Writer.(http.Flusher).Flush()
		}
	}
}
