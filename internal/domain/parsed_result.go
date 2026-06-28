package domain

import (
	"encoding/json"
	"net"
	"time"

	"github.com/google/uuid"
)

type ParsedResult struct {
	Host          string                  `json:"host"`
	IP            string                  `json:"ip"`
	Port          int                     `json:"port"`
	Protocol      string                  `json:"protocol"`
	Title         string                  `json:"title"`
	Tech          []string                `json:"tech"`
	CDN           string                  `json:"cdn"`
	WAF           string                  `json:"waf"`
	StatusCode    int                     `json:"status_code"`
	ContentLength int64                   `json:"content_length"`
	WebServer     string                  `json:"webserver"`
	Fingerprints  []Fingerprint           `json:"fingerprints"`
	Vulnerabilities []ParsedVulnerability  `json:"vulnerabilities"`
	TLSInfo       *TLSInfo                `json:"tls_info"`
	Raw           string                  `json:"raw"`
	Source        string                  `json:"source"`
}

type ParsedVulnerability struct {
	ID           uuid.UUID              `json:"id"`
	Name         string                 `json:"name"`
	Severity     VulnerabilitySeverity  `json:"severity"`
	CVSSScore    *float64               `json:"cvss_score"`
	CVEID        string                 `json:"cve_id"`
	TemplateID   string                 `json:"template_id"`
	MatchedAt    string                 `json:"matched_at"`
	Request      string                 `json:"request"`
	Response     string                 `json:"response"`
	CurlCommand  string                 `json:"curl_command"`
	Proof        string                 `json:"proof"`
	Tags         []string               `json:"tags"`
	References   []string               `json:"references"`
	Extracted    map[string]interface{} `json:"extracted"`
	Confidence   string                 `json:"confidence"`
}

type ToolOutputParser interface {
	Parse(raw []byte) ([]ParsedResult, error)
	Name() string
}

type ParserRegistry struct {
	parsers map[string]ToolOutputParser
}

func NewParserRegistry() *ParserRegistry {
	return &ParserRegistry{
		parsers: make(map[string]ToolOutputParser),
	}
}

func (r *ParserRegistry) Register(parser ToolOutputParser) {
	r.parsers[parser.Name()] = parser
}

func (r *ParserRegistry) Get(name string) (ToolOutputParser, bool) {
	parser, ok := r.parsers[name]
	return parser, ok
}

func (r *ParserRegistry) Parse(name string, raw []byte) ([]ParsedResult, error) {
	parser, ok := r.Get(name)
	if !ok {
		return nil, &UnknownParserError{Name: name}
	}
	return parser.Parse(raw)
}

type UnknownParserError struct {
	Name string
}

func (e *UnknownParserError) Error() string {
	return "unknown parser: " + e.Name
}

func (r *ParsedResult) ToAsset(tenantID uuid.UUID, source AssetSource) *Asset {
	assetType := AssetTypeDomain
	if r.IP != "" && net.ParseIP(r.IP) != nil {
		assetType = AssetTypeIP
	}

	asset := &Asset{
		ID:          uuid.New(),
		TenantID:    tenantID,
		AssetType:   assetType,
		Value:       r.Host,
		Host:        r.Host,
		IP:          r.IP,
		Protocol:    r.Protocol,
		Title:       r.Title,
		TechStack:   r.Tech,
		CDN:         r.CDN,
		WAF:         r.WAF,
		TLSInfo:     r.TLSInfo,
		Fingerprints: r.Fingerprints,
		Status:      AssetStatusActive,
		Source:      source,
		LastSeenAt:  time.Now(),
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	if r.Port > 0 {
		asset.Port = &r.Port
	}
	if r.StatusCode > 0 {
		asset.StatusCode = &r.StatusCode
	}
	if r.Protocol == "" && r.Port == 443 {
		asset.Protocol = "https"
	} else if r.Protocol == "" && r.Port == 80 {
		asset.Protocol = "http"
	}

	return asset
}

func (v *ParsedVulnerability) ToVulnerability(tenantID, assetID, taskID uuid.UUID) *Vulnerability {
	vuln := &Vulnerability{
		ID:          uuid.New(),
		TenantID:    tenantID,
		AssetID:     assetID,
		ScanTaskID:  &taskID,
		Name:        v.Name,
		Severity:    v.Severity,
		CVSSScore:   v.CVSSScore,
		CVEID:       v.CVEID,
		TemplateID:  v.TemplateID,
		MatchedAt:   v.MatchedAt,
		Request:     v.Request,
		Response:    v.Response,
		CurlCommand: v.CurlCommand,
		Proof:       v.Proof,
		Tags:        v.Tags,
		References:  v.References,
		Confidence:  v.Confidence,
		Status:      VulnStatusOpen,
		FirstSeenAt: time.Now(),
		LastSeenAt:  time.Now(),
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	vuln.CalculateRiskScore()

	return vuln
}

func (r *ParsedResult) MarshalJSON() ([]byte, error) {
	type Alias ParsedResult
	return json.Marshal(&struct {
		*Alias
	}{
		Alias: (*Alias)(r),
	})
}
