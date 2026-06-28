package toolkit

import (
	"testing"
)

func TestNucleiParser_ValidJSON(t *testing.T) {
	parser := &NucleiParser{}
	input := `{"template-id":"CVE-2021-44228","info":{"name":"Log4Shell","severity":"critical","tags":["cve","log4j"],"cve":["CVE-2021-44228"]},"host":"https://example.com","matched-at":"https://example.com/api","request":"GET /api","response":"200 OK","curl-command":"curl ...","ip":"93.184.216.34","port":"443"}`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	r := results[0]
	if r.IP != "93.184.216.34" {
		t.Errorf("expected IP 93.184.216.34, got %s", r.IP)
	}
	if r.Port != 443 {
		t.Errorf("expected port 443, got %d", r.Port)
	}
	if len(r.Vulnerabilities) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(r.Vulnerabilities))
	}

	vuln := r.Vulnerabilities[0]
	if vuln.Name != "Log4Shell" {
		t.Errorf("expected name Log4Shell, got %s", vuln.Name)
	}
	if vuln.Severity != "critical" {
		t.Errorf("expected severity critical, got %s", vuln.Severity)
	}
	if vuln.CVEID != "CVE-2021-44228" {
		t.Errorf("expected CVE CVE-2021-44228, got %s", vuln.CVEID)
	}
	if vuln.TemplateID != "CVE-2021-44228" {
		t.Errorf("expected template ID CVE-2021-44228, got %s", vuln.TemplateID)
	}
}

func TestNucleiParser_InfoSeverity(t *testing.T) {
	parser := &NucleiParser{}
	input := `{"template-id":"tech-detect","info":{"name":"Technology Detection","severity":"info"},"host":"https://example.com","matched-at":"https://example.com/"}`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if len(results[0].Vulnerabilities) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(results[0].Vulnerabilities))
	}
	if results[0].Vulnerabilities[0].Severity != "info" {
		t.Errorf("expected severity info, got %s", results[0].Vulnerabilities[0].Severity)
	}
}

func TestNucleiParser_MalformedJSON(t *testing.T) {
	parser := &NucleiParser{}
	input := `not valid json
{"template-id":"test","info":{"severity":"high"},"host":"https://example.com"}`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should skip malformed line and parse the valid one
	if len(results) != 1 {
		t.Errorf("expected 1 result (skipping malformed), got %d", len(results))
	}
}

func TestNucleiParser_EmptyInput(t *testing.T) {
	parser := &NucleiParser{}
	results, err := parser.Parse([]byte(""))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestHTTPXParser_StandardOutput(t *testing.T) {
	parser := &HTTPXParser{}
	input := `{"host":"93.184.216.34","url":"https://example.com","input":"example.com","status_code":200,"title":"Example Domain","content_length":1256,"server":"ECS","tech":["React","Node.js"],"ip":"93.184.216.34","port":443,"scheme":"https"}`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	r := results[0]
	if r.Title != "Example Domain" {
		t.Errorf("expected title 'Example Domain', got %s", r.Title)
	}
	if r.StatusCode != 200 {
		t.Errorf("expected status 200, got %d", r.StatusCode)
	}
	if len(r.Tech) != 2 {
		t.Errorf("expected 2 tech entries, got %d", len(r.Tech))
	}
	if r.Port != 443 {
		t.Errorf("expected port 443, got %d", r.Port)
	}
}

func TestHTTPXParser_TLSInfo(t *testing.T) {
	parser := &HTTPXParser{}
	input := `{"host":"example.com","url":"https://example.com","status_code":200,"tls":{"tls_version":"TLS1.3","issuer_cn":"Let's Encrypt","subject_cn":"example.com","not_after":"2025-12-31"}}`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].TLSInfo == nil {
		t.Fatal("expected TLS info to be present")
	}
	if results[0].TLSInfo.Version != "TLS1.3" {
		t.Errorf("expected TLS version TLS1.3, got %s", results[0].TLSInfo.Version)
	}
}

func TestSubfinderParser_JSONFormat(t *testing.T) {
	parser := &SubfinderParser{}
	input := `{"host":"sub1.example.com","input":"example.com","source":"crtsh"}
{"host":"sub2.example.com","input":"example.com","source":"virustotal"}`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results[0].Host != "sub1.example.com" {
		t.Errorf("expected host sub1.example.com, got %s", results[0].Host)
	}
}

func TestSubfinderParser_TextFormat(t *testing.T) {
	parser := &SubfinderParser{}
	input := `sub1.example.com
sub2.example.com
# comment line
sub3.example.com`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 3 {
		t.Errorf("expected 3 results (skipping comment), got %d", len(results))
	}
}

func TestNaabuParser_JSONFormat(t *testing.T) {
	parser := &NaabuParser{}
	input := `{"host":"example.com","ip":"93.184.216.34","port":80}
{"host":"example.com","ip":"93.184.216.34","port":443}`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results[0].Port != 80 {
		t.Errorf("expected port 80, got %d", results[0].Port)
	}
	if results[1].Port != 443 {
		t.Errorf("expected port 443, got %d", results[1].Port)
	}
}

func TestFScanParser_PortScan(t *testing.T) {
	parser := &FScanParser{}
	input := `192.168.1.1:80 open
192.168.1.1:443 open
[*] scanning complete
[+] found vulnerability`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should parse port lines, skip [*] and [+] lines
	if len(results) < 2 {
		t.Errorf("expected at least 2 results, got %d", len(results))
	}
}

func TestXrayParser_ValidJSON(t *testing.T) {
	parser := &XrayParser{}
	input := `{"url":"https://example.com/api","plugin":"xss","severity":"high","detail":{"evidence":"<script>alert(1)</script>"}}`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if len(results[0].Vulnerabilities) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(results[0].Vulnerabilities))
	}
	vuln := results[0].Vulnerabilities[0]
	if vuln.Severity != "high" {
		t.Errorf("expected severity high, got %s", vuln.Severity)
	}
}

func TestAfrogParser_JSONArray(t *testing.T) {
	parser := &AfrogParser{}
	input := `[{"target":"https://example.com","fulltarget":"https://example.com/api","pocinfo":{"id":"CVE-2021-12345","infoname":"Test Vuln","infoseg":"high"}}]`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if len(results[0].Vulnerabilities) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(results[0].Vulnerabilities))
	}
	vuln := results[0].Vulnerabilities[0]
	if vuln.Severity != "high" {
		t.Errorf("expected severity high, got %s", vuln.Severity)
	}
	if vuln.Name != "Test Vuln" {
		t.Errorf("expected name 'Test Vuln', got %s", vuln.Name)
	}
}

func TestLinePerResultParser_SimpleText(t *testing.T) {
	parser := &LinePerResultParser{}
	input := `https://example.com
https://test.org
http://demo.net`

	results, err := parser.Parse([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 3 {
		t.Errorf("expected 3 results, got %d", len(results))
	}
}
