package domain

import (
	"time"

	"github.com/google/uuid"
)

type Tenant struct {
	ID          uuid.UUID  `json:"id" db:"id"`
	Name        string     `json:"name" db:"name"`
	Slug        string     `json:"slug" db:"slug"`
	Description string     `json:"description" db:"description"`
	Plan        string     `json:"plan" db:"plan"`
	Status      string     `json:"status" db:"status"`
	MaxAssets   int        `json:"max_assets" db:"max_assets"`
	MaxWorkers  int        `json:"max_workers" db:"max_workers"`
	Settings    TenantSettings `json:"settings" db:"settings"`
	CreatedAt   time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at" db:"updated_at"`
}

type TenantSettings struct {
	EnableAutoScale     bool     `json:"enable_auto_scale" db:"enable_auto_scale"`
	AllowedScanTypes    []ScanType `json:"allowed_scan_types" db:"allowed_scan_types"`
	WebhookURL          string   `json:"webhook_url" db:"webhook_url"`
	NotificationEmails  []string `json:"notification_emails" db:"notification_emails"`
	RetentionDays       int      `json:"retention_days" db:"retention_days"`
}
