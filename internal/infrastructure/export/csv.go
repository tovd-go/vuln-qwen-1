package export

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"

	"vuln-glm-1/internal/domain"
)

func AssetsToCSV(assets []*domain.Asset) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	headers := []string{"ID", "Type", "Value", "Host", "IP", "Port", "Protocol", "Status Code", "Title", "CDN", "WAF", "Status", "Source", "Tech Stack", "Last Seen"}
	w.Write(headers)

	for _, a := range assets {
		port := ""
		if a.Port != nil {
			port = fmt.Sprintf("%d", *a.Port)
		}
		statusCode := ""
		if a.StatusCode != nil {
			statusCode = fmt.Sprintf("%d", *a.StatusCode)
		}
		w.Write([]string{
			a.ID.String(),
			string(a.AssetType),
			a.Value,
			a.Host,
			a.IP,
			port,
			a.Protocol,
			statusCode,
			a.Title,
			a.CDN,
			a.WAF,
			string(a.Status),
			string(a.Source),
			strings.Join(a.TechStack, ", "),
			a.LastSeenAt.Format("2006-01-02 15:04:05"),
		})
	}

	w.Flush()
	return buf.Bytes(), w.Error()
}

func VulnerabilitiesToCSV(vulns []*domain.Vulnerability) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	headers := []string{"ID", "Name", "Severity", "CVSS", "CVE ID", "Template ID", "Matched At", "Status", "Risk Score", "First Seen", "Last Seen"}
	w.Write(headers)

	for _, v := range vulns {
		cvss := ""
		if v.CVSSScore != nil {
			cvss = fmt.Sprintf("%.1f", *v.CVSSScore)
		}
		w.Write([]string{
			v.ID.String(),
			v.Name,
			string(v.Severity),
			cvss,
			v.CVEID,
			v.TemplateID,
			v.MatchedAt,
			string(v.Status),
			fmt.Sprintf("%d", v.RiskScore),
			v.FirstSeenAt.Format("2006-01-02 15:04:05"),
			v.LastSeenAt.Format("2006-01-02 15:04:05"),
		})
	}

	w.Flush()
	return buf.Bytes(), w.Error()
}

func ScanTasksToCSV(tasks interface{}) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"ID", "Name", "Scan Type", "Tool", "Status", "Targets", "Worker", "Created", "Started", "Completed", "Duration(ms)", "Assets", "Vulns", "Error"})

	type scanRow interface {
		GetID() string
	}
	switch v := tasks.(type) {
	case []map[string]interface{}:
		for _, t := range v {
			w.Write([]string{
				fmt.Sprint(t["id"]),
				fmt.Sprint(t["name"]),
				fmt.Sprint(t["scan_type"]),
				fmt.Sprint(t["tool_name"]),
				fmt.Sprint(t["status"]),
				strings.Join(stringSlice(t["targets"]), ", "),
				fmt.Sprint(t["worker_name"]),
				fmt.Sprint(t["created_at"]),
				fmt.Sprint(t["started_at"]),
				fmt.Sprint(t["completed_at"]),
				fmt.Sprint(t["duration_ms"]),
				fmt.Sprint(t["assets_found"]),
				fmt.Sprint(t["vulns_found"]),
				fmt.Sprint(t["error_message"]),
			})
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func stringSlice(v interface{}) []string {
	switch val := v.(type) {
	case []string:
		return val
	case []interface{}:
		var result []string
		for _, item := range val {
			result = append(result, fmt.Sprint(item))
		}
		return result
	default:
		return nil
	}
}
