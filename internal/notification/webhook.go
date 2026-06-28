package notification

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"time"
)

type Notifier struct {
	client *http.Client
}

func NewNotifier() *Notifier {
	return &Notifier{
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

type Event struct {
	Event     string      `json:"event"`
	TenantID  string      `json:"tenant_id,omitempty"`
	ScanName  string      `json:"scan_name,omitempty"`
	ScanID    string      `json:"scan_id,omitempty"`
	Severity  string      `json:"severity,omitempty"`
	Count     int         `json:"count,omitempty"`
	Message   string      `json:"message"`
	Timestamp time.Time   `json:"timestamp"`
	Data      interface{} `json:"data,omitempty"`
}

func (n *Notifier) Send(webhookURL string, event Event) {
	if webhookURL == "" {
		return
	}

	event.Timestamp = time.Now()
	payload, err := json.Marshal(event)
	if err != nil {
		log.Printf("[Notify] marshal error: %v", err)
		return
	}

	resp, err := n.client.Post(webhookURL, "application/json", bytes.NewReader(payload))
	if err != nil {
		log.Printf("[Notify] webhook send failed: %v", err)
		return
	}
	resp.Body.Close()

	if resp.StatusCode >= 300 {
		log.Printf("[Notify] webhook returned status %d", resp.StatusCode)
	}
}
