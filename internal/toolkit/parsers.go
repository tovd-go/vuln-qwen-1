package toolkit

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type NucleiParser struct{}

func (p *NucleiParser) Name() string {
	return "nuclei"
}

func (p *NucleiParser) Parse(raw []byte) ([]domain.ParsedResult, error) {
	var results []domain.ParsedResult
	lines := strings.Split(string(raw), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var nuclei struct {
			TemplateID   string                 `json:"template-id"`
			TemplatePath string                 `json:"template-path"`
			Info         struct {
				Name           string            `json:"name"`
				Severity       string            `json:"severity"`
				Tags           []string          `json:"tags"`
				Reference      []string          `json:"reference"`
				CVE            []string          `json:"cve"`
				Classification struct {
					CVEID []string `json:"cve-id"`
				} `json:"classification"`
			} `json:"info"`
			Type         string                 `json:"type"`
			Host         string                 `json:"host"`
			IP           string                 `json:"ip"`
			Port         string                 `json:"port"`
			MatchedAt    string                 `json:"matched-at"`
			Request      string                 `json:"request"`
			Response     string                 `json:"response"`
			CurlCommand  string                 `json:"curl-command"`
			ExtractedResults []string           `json:"extracted-results"`
			Metadata     map[string]interface{} `json:"metadata"`
		}

		if err := json.Unmarshal([]byte(line), &nuclei); err != nil {
			continue
		}

		result := domain.ParsedResult{
			Host:     nuclei.Host,
			IP:       nuclei.IP,
			Source:   "nuclei",
		}

		if u, err := url.Parse(nuclei.Host); err == nil && u.Hostname() != "" {
			result.Host = u.Hostname()
			if u.Port() != "" {
				if port, err := net.LookupPort("tcp", u.Port()); err == nil {
					result.Port = port
				}
			}
			result.Protocol = u.Scheme
		}
		if nuclei.Port != "" {
			if p, err := strconv.Atoi(nuclei.Port); err == nil && p > 0 {
				result.Port = p
			}
		}

		if nuclei.Info.Severity != "" {
			sev := domain.VulnerabilitySeverity(strings.ToLower(nuclei.Info.Severity))
			if sev == domain.SeverityCritical || sev == domain.SeverityHigh ||
				sev == domain.SeverityMedium || sev == domain.SeverityLow || sev == domain.SeverityInfo {
				vuln := domain.ParsedVulnerability{
					ID:          uuid.New(),
					Name:        nuclei.Info.Name,
					Severity:    sev,
					TemplateID:  nuclei.TemplateID,
					MatchedAt:   nuclei.MatchedAt,
					Request:     nuclei.Request,
					Response:    nuclei.Response,
					CurlCommand: nuclei.CurlCommand,
					Tags:        nuclei.Info.Tags,
					References:  nuclei.Info.Reference,
					Confidence:  "certain",
				}

				if len(nuclei.Info.CVE) > 0 {
					vuln.CVEID = nuclei.Info.CVE[0]
				}

				if len(nuclei.Info.Classification.CVEID) > 0 {
					vuln.CVEID = nuclei.Info.Classification.CVEID[0]
				}

				result.Vulnerabilities = []domain.ParsedVulnerability{vuln}
			}
		}

		results = append(results, result)
	}

	return results, nil
}

type HTTPXParser struct{}

func (p *HTTPXParser) Name() string {
	return "httpx"
}

func (p *HTTPXParser) Parse(raw []byte) ([]domain.ParsedResult, error) {
	var results []domain.ParsedResult
	lines := strings.Split(string(raw), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var httpx struct {
			Host           string   `json:"host"`
			URL            string   `json:"url"`
			Input          string   `json:"input"`
			StatusCode     int      `json:"status_code"`
			Title          string   `json:"title"`
			ContentLength  int64    `json:"content_length"`
			WebServer      string   `json:"server"`
			Tech           []string `json:"tech"`
			CDN            string   `json:"cdn_name"`
			WAF            string   `json:"waf"`
			Hash           string   `json:"hash"`
			ResponseTime   string   `json:"time"`
			IP             string   `json:"ip"`
			Port           json.Number `json:"port"`
			Protocol       string   `json:"scheme"`
			CName          []string `json:"cname"`
			A              []string `json:"a"`
			AAAA           []string `json:"aaaa"`
			TLS            struct {
				Version      string   `json:"tls_version"`
				JA3          string   `json:"ja3_hash"`
				CertIssuer   string   `json:"issuer_cn"`
				CertSubject  string   `json:"subject_cn"`
				CertNotAfter string   `json:"not_after"`
			} `json:"tls"`
		}

		if err := json.Unmarshal([]byte(line), &httpx); err != nil {
			continue
		}

		// httpx "host" is IP in newer versions
		host := httpx.Host
		ip := httpx.IP
		if ip == "" && net.ParseIP(host) != nil {
			ip = host
			host = httpx.Input
		}
		if host == "" {
			host = httpx.Input
		}

		var port int
		if httpx.Port.String() != "" {
			p, _ := httpx.Port.Int64()
			port = int(p)
		}

		result := domain.ParsedResult{
			Host:          host,
			IP:            ip,
			Port:          port,
			Protocol:      httpx.Protocol,
			Title:         httpx.Title,
			StatusCode:    httpx.StatusCode,
			ContentLength: httpx.ContentLength,
			WebServer:     httpx.WebServer,
			Tech:          httpx.Tech,
			CDN:           httpx.CDN,
			WAF:           httpx.WAF,
			Source:        "httpx",
		}

		if httpx.TLS.Version != "" {
			result.TLSInfo = &domain.TLSInfo{
				Version:      httpx.TLS.Version,
				JA3:          httpx.TLS.JA3,
				CertIssuer:   httpx.TLS.CertIssuer,
				CertSubject:  httpx.TLS.CertSubject,
				CertNotAfter: httpx.TLS.CertNotAfter,
			}
		}

		for _, t := range httpx.Tech {
			result.Fingerprints = append(result.Fingerprints, domain.Fingerprint{
				Name:   t,
				Source: "httpx",
			})
		}

		results = append(results, result)
	}

	return results, nil
}

type SubfinderParser struct{}

func (p *SubfinderParser) Name() string {
	return "subfinder"
}

func (p *SubfinderParser) Parse(raw []byte) ([]domain.ParsedResult, error) {
	var results []domain.ParsedResult
	lines := strings.Split(string(raw), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var subfinder struct {
			Host string `json:"host"`
		}

		if err := json.Unmarshal([]byte(line), &subfinder); err != nil {
			if strings.Contains(line, ".") && !strings.HasPrefix(line, "#") {
				results = append(results, domain.ParsedResult{
					Host:   line,
					Source: "subfinder",
				})
			}
			continue
		}

		results = append(results, domain.ParsedResult{
			Host:   subfinder.Host,
			Source: "subfinder",
		})
	}

	return results, nil
}

type NaabuParser struct{}

func (p *NaabuParser) Name() string {
	return "naabu"
}

func (p *NaabuParser) Parse(raw []byte) ([]domain.ParsedResult, error) {
	var results []domain.ParsedResult
	lines := strings.Split(string(raw), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var naabu struct {
			Host     string `json:"host"`
			IP       string `json:"ip"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
		}

		if err := json.Unmarshal([]byte(line), &naabu); err != nil {
			if strings.Contains(line, ":") {
				parts := strings.Split(line, ":")
				if len(parts) == 2 {
					port, _ := strconv.Atoi(parts[1])
					if port == 0 {
						port = 80
					}
					results = append(results, domain.ParsedResult{
						Host:   parts[0],
						Port:   port,
						Source: "naabu",
					})
				}
			}
			continue
		}

		results = append(results, domain.ParsedResult{
			Host:     naabu.Host,
			IP:       naabu.IP,
			Port:     naabu.Port,
			Protocol: naabu.Protocol,
			Source:   "naabu",
		})
	}

	return results, nil
}

type FScanParser struct{}

func (p *FScanParser) Name() string {
	return "fscan"
}

func (p *FScanParser) Parse(raw []byte) ([]domain.ParsedResult, error) {
	var results []domain.ParsedResult
	lines := strings.Split(string(raw), "\n")

	portRegex := regexp.MustCompile(`([\w.\-]+):(\d+)\s+open`)

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Skip info/warning lines
		if strings.HasPrefix(line, "[*]") || strings.HasPrefix(line, "[+]") ||
			strings.HasPrefix(line, "[INF]") || strings.HasPrefix(line, "[WRN]") ||
			strings.HasPrefix(line, "[ERR]") || strings.HasPrefix(line, "[->]") {
			continue
		}

		if matches := portRegex.FindStringSubmatch(line); len(matches) == 3 {
			port, _ := strconv.Atoi(matches[2])
			if port == 0 {
				port = 80
			}
			results = append(results, domain.ParsedResult{
				Host:   matches[1],
				Port:   port,
				Source: "fscan",
			})
		}
	}

	return results, nil
}

type XrayParser struct{}

func (p *XrayParser) Name() string {
	return "xray"
}

func (p *XrayParser) Parse(raw []byte) ([]domain.ParsedResult, error) {
	var results []domain.ParsedResult
	lines := strings.Split(string(raw), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "[") {
			continue
		}

		var xray struct {
			URL     string `json:"url"`
			Plugin  string `json:"plugin"`
			Detail  struct {
				Param struct {
					Key   string `json:"key"`
					Value string `json:"value"`
				} `json:"param"`
				Evidence string `json:"evidence"`
			} `json:"detail"`
			Severity string `json:"severity"`
		}

		if err := json.Unmarshal([]byte(line), &xray); err != nil {
			continue
		}

		result := domain.ParsedResult{
			Host:   xray.URL,
			Source: "xray",
		}

		if u, err := url.Parse(xray.URL); err == nil {
			result.Host = u.Hostname()
			if u.Port() != "" {
				if port, err := net.LookupPort("tcp", u.Port()); err == nil {
					result.Port = port
				}
			}
			result.Protocol = u.Scheme
		}

		sev := domain.VulnerabilitySeverity(strings.ToLower(xray.Severity))
		if sev == domain.SeverityCritical || sev == domain.SeverityHigh ||
			sev == domain.SeverityMedium || sev == domain.SeverityLow || sev == domain.SeverityInfo {

			vuln := domain.ParsedVulnerability{
				ID:         uuid.New(),
				Name:       fmt.Sprintf("%s in %s", xray.Plugin, xray.URL),
				Severity:   sev,
				MatchedAt:  xray.URL,
				Proof:      xray.Detail.Evidence,
				Confidence: "certain",
			}

			result.Vulnerabilities = []domain.ParsedVulnerability{vuln}
		}

		results = append(results, result)
	}

	return results, nil
}

type AfrogParser struct{}

func (p *AfrogParser) Name() string {
	return "afrog"
}

func (p *AfrogParser) Parse(raw []byte) ([]domain.ParsedResult, error) {
	var results []domain.ParsedResult

	// afrog outputs a JSON array, but also handle JSONL fallback
	var entries []map[string]interface{}

	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("afrog parse: %w", err)
		}
	} else {
		for _, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "[INF]") || strings.HasPrefix(line, "[WRN]") || strings.HasPrefix(line, "[ERR]") {
				continue
			}
			var entry map[string]interface{}
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				continue
			}
			entries = append(entries, entry)
		}
	}

	for _, entry := range entries {
		result := domain.ParsedResult{Source: "afrog"}

		target, _ := entry["target"].(string)
		fulltarget, _ := entry["fulltarget"].(string)
		matchedURL := fulltarget
		if matchedURL == "" {
			matchedURL = target
		}

		if matchedURL != "" {
			if u, err := url.Parse(matchedURL); err == nil {
				result.Host = u.Hostname()
				result.Port, _ = strconv.Atoi(u.Port())
				result.Protocol = u.Scheme
			}
		}
		if result.Host == "" && target != "" {
			if u, err := url.Parse(target); err == nil {
				result.Host = u.Hostname()
				result.Port, _ = strconv.Atoi(u.Port())
				result.Protocol = u.Scheme
			}
		}

		rawBytes, _ := json.Marshal(entry)
		result.Raw = string(rawBytes)

		if pocinfo, ok := entry["pocinfo"].(map[string]interface{}); ok {
			vuln := domain.ParsedVulnerability{}
			if name, ok := pocinfo["infoname"].(string); ok {
				vuln.Name = name
			}
			if tid, ok := pocinfo["id"].(string); ok {
				vuln.TemplateID = tid
			}
			if sev, ok := pocinfo["infoseg"].(string); ok {
				s := strings.ToLower(sev)
				switch s {
				case "critical", "high", "medium", "low", "info":
					vuln.Severity = domain.VulnerabilitySeverity(s)
				case "unknown":
					vuln.Severity = domain.SeverityLow
				default:
					vuln.Severity = domain.SeverityMedium
				}
			}

			vuln.MatchedAt = matchedURL
			if vuln.MatchedAt == "" {
				vuln.MatchedAt = result.Host
			}

			// Extract request/response from pocresult
			if pocresults, ok := entry["pocresult"].([]interface{}); ok && len(pocresults) > 0 {
				if first, ok := pocresults[0].(map[string]interface{}); ok {
					if req, ok := first["request"].(string); ok {
						vuln.Request = req
					}
					if resp, ok := first["response"].(string); ok {
						vuln.Response = resp
					}
				}
			}

			vuln.Confidence = "certain"
			result.Vulnerabilities = append(result.Vulnerabilities, vuln)
		}

		if len(result.Host) > 0 {
			results = append(results, result)
		}
	}

	return results, nil
}

type LinePerResultParser struct{}

func (p *LinePerResultParser) Name() string {
	return "line_per_result"
}

func (p *LinePerResultParser) Parse(raw []byte) ([]domain.ParsedResult, error) {
	var results []domain.ParsedResult
	lines := strings.Split(string(raw), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		host := line
		if strings.Contains(line, "://") {
			if u, err := url.Parse(line); err == nil {
				host = u.Hostname()
			}
		}

		results = append(results, domain.ParsedResult{
			Host:   host,
			Source: "line_per_result",
		})
	}

	return results, nil
}
