package domain

import (
	"time"

	"github.com/google/uuid"
)

type AssetType string

const (
	AssetTypeDomain   AssetType = "domain"
	AssetTypeIP       AssetType = "ip"
	AssetTypeURL      AssetType = "url"
	AssetTypeSubnet   AssetType = "subnet"
	AssetTypeService  AssetType = "service"
)

type AssetStatus string

const (
	AssetStatusActive   AssetStatus = "active"
	AssetStatusInactive AssetStatus = "inactive"
	AssetStatusArchived AssetStatus = "archived"
)

type AssetSource string

const (
	AssetSourceManual    AssetSource = "manual"
	AssetSourceSubfinder AssetSource = "subfinder"
	AssetSourceHTTPX     AssetSource = "httpx"
	AssetSourceNuclei    AssetSource = "nuclei"
	AssetSourceFscan     AssetSource = "fscan"
	AssetSourceNaabu     AssetSource = "naabu"
)

type Asset struct {
	ID            uuid.UUID      `json:"id" db:"id"`
	TenantID      uuid.UUID      `json:"tenant_id" db:"tenant_id"`
	AssetType     AssetType      `json:"asset_type" db:"asset_type"`
	Value         string         `json:"value" db:"value"`
	Host          string         `json:"host" db:"host"`
	IP            string         `json:"ip" db:"ip"`
	Port          *int           `json:"port" db:"port"`
	Protocol      string         `json:"protocol" db:"protocol"`
	StatusCode    *int           `json:"status_code" db:"status_code"`
	Title         string         `json:"title" db:"title"`
	TechStack     []string       `json:"tech_stack" db:"tech_stack"`
	Fingerprints  []Fingerprint  `json:"fingerprints" db:"fingerprints"`
	CDN           string         `json:"cdn" db:"cdn"`
	WAF           string         `json:"waf" db:"waf"`
	TLSInfo       *TLSInfo       `json:"tls_info" db:"tls_info"`
	Status        AssetStatus    `json:"status" db:"status"`
	Source        AssetSource    `json:"source" db:"source"`
	ParentID      *uuid.UUID     `json:"parent_id" db:"parent_id"`
	LastSeenAt    time.Time      `json:"last_seen_at" db:"last_seen_at"`
	CreatedAt     time.Time      `json:"created_at" db:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at" db:"updated_at"`
}

type Fingerprint struct {
	Name    string `json:"name" db:"name"`
	Version string `json:"version" db:"version"`
	CPE     string `json:"cpe" db:"cpe"`
	Source  string `json:"source" db:"source"`
}

type TLSInfo struct {
	Version      string   `json:"version" db:"version"`
	JA3          string   `json:"ja3" db:"ja3"`
	JA3S         string   `json:"ja3s" db:"ja3s"`
	CertIssuer   string   `json:"cert_issuer" db:"cert_issuer"`
	CertSubject  string   `json:"cert_subject" db:"cert_subject"`
	CertNotBefore string  `json:"cert_not_before" db:"cert_not_before"`
	CertNotAfter  string  `json:"cert_not_after" db:"cert_not_after"`
	CipherSuite   string   `json:"cipher_suite" db:"cipher_suite"`
	CertFingerprints []string `json:"cert_fingerprints" db:"cert_fingerprints"`
}

type AssetFilter struct {
	TenantID   uuid.UUID
	Type       *AssetType
	Status     *AssetStatus
	Source     *AssetSource
	Search     string
	ParentID   *uuid.UUID
	Limit      int
	Offset     int
	OrderBy    string
	OrderDir   string
}

type AssetStats struct {
	Total       int64
	Active      int64
	Inactive    int64
	ByType      map[AssetType]int64
	BySource    map[AssetSource]int64
}
