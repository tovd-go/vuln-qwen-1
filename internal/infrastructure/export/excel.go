package export

import (
	"fmt"
	"strings"

	"github.com/xuri/excelize/v2"

	"vuln-glm-1/internal/domain"
)

func AssetsToExcel(assets []*domain.Asset) (*excelize.File, error) {
	f := excelize.NewFile()
	sheet := "Assets"
	f.SetSheetName("Sheet1", sheet)

	headers := []string{"ID", "Type", "Value", "Host", "IP", "Port", "Protocol", "Status Code", "Title", "CDN", "WAF", "Status", "Source", "Tech Stack", "Last Seen", "Created At"}
	for i, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		f.SetCellValue(sheet, cell, h)
	}
	style, _ := f.NewStyle(&excelize.Style{Font: &excelize.Font{Bold: true}})
	f.SetCellStyle(sheet, "A1", "P1", style)

	for i, a := range assets {
		row := i + 2
		f.SetCellValue(sheet, fmt.Sprintf("A%d", row), a.ID.String())
		f.SetCellValue(sheet, fmt.Sprintf("B%d", row), string(a.AssetType))
		f.SetCellValue(sheet, fmt.Sprintf("C%d", row), a.Value)
		f.SetCellValue(sheet, fmt.Sprintf("D%d", row), a.Host)
		f.SetCellValue(sheet, fmt.Sprintf("E%d", row), a.IP)
		if a.Port != nil {
			f.SetCellValue(sheet, fmt.Sprintf("F%d", row), *a.Port)
		}
		f.SetCellValue(sheet, fmt.Sprintf("G%d", row), a.Protocol)
		if a.StatusCode != nil {
			f.SetCellValue(sheet, fmt.Sprintf("H%d", row), *a.StatusCode)
		}
		f.SetCellValue(sheet, fmt.Sprintf("I%d", row), a.Title)
		f.SetCellValue(sheet, fmt.Sprintf("J%d", row), a.CDN)
		f.SetCellValue(sheet, fmt.Sprintf("K%d", row), a.WAF)
		f.SetCellValue(sheet, fmt.Sprintf("L%d", row), string(a.Status))
		f.SetCellValue(sheet, fmt.Sprintf("M%d", row), string(a.Source))
		f.SetCellValue(sheet, fmt.Sprintf("N%d", row), strings.Join(a.TechStack, ", "))
		f.SetCellValue(sheet, fmt.Sprintf("O%d", row), a.LastSeenAt.Format("2006-01-02 15:04:05"))
		f.SetCellValue(sheet, fmt.Sprintf("P%d", row), a.CreatedAt.Format("2006-01-02 15:04:05"))
	}

	f.SetColWidth(sheet, "A", "P", 20)
	return f, nil
}

func VulnerabilitiesToExcel(vulns []*domain.Vulnerability) (*excelize.File, error) {
	f := excelize.NewFile()
	sheet := "Vulnerabilities"
	f.SetSheetName("Sheet1", sheet)

	headers := []string{"ID", "Name", "Severity", "CVSS", "CVE ID", "Template ID", "Matched At", "Status", "Risk Score", "Confidence", "First Seen", "Last Seen"}
	for i, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		f.SetCellValue(sheet, cell, h)
	}
	style, _ := f.NewStyle(&excelize.Style{Font: &excelize.Font{Bold: true}})
	f.SetCellStyle(sheet, "A1", "L1", style)

	for i, v := range vulns {
		row := i + 2
		f.SetCellValue(sheet, fmt.Sprintf("A%d", row), v.ID.String())
		f.SetCellValue(sheet, fmt.Sprintf("B%d", row), v.Name)
		f.SetCellValue(sheet, fmt.Sprintf("C%d", row), string(v.Severity))
		if v.CVSSScore != nil {
			f.SetCellValue(sheet, fmt.Sprintf("D%d", row), *v.CVSSScore)
		}
		f.SetCellValue(sheet, fmt.Sprintf("E%d", row), v.CVEID)
		f.SetCellValue(sheet, fmt.Sprintf("F%d", row), v.TemplateID)
		f.SetCellValue(sheet, fmt.Sprintf("G%d", row), v.MatchedAt)
		f.SetCellValue(sheet, fmt.Sprintf("H%d", row), string(v.Status))
		f.SetCellValue(sheet, fmt.Sprintf("I%d", row), v.RiskScore)
		f.SetCellValue(sheet, fmt.Sprintf("J%d", row), v.Confidence)
		f.SetCellValue(sheet, fmt.Sprintf("K%d", row), v.FirstSeenAt.Format("2006-01-02 15:04:05"))
		f.SetCellValue(sheet, fmt.Sprintf("L%d", row), v.LastSeenAt.Format("2006-01-02 15:04:05"))
	}

	f.SetColWidth(sheet, "A", "L", 20)
	return f, nil
}

func ScanTasksToExcel(tasks []map[string]interface{}) ([]byte, error) {
	f := excelize.NewFile()
	sheet := "ScanTasks"
	f.SetSheetName("Sheet1", sheet)

	headers := []string{"ID", "Name", "Scan Type", "Status", "Tool", "Worker", "Targets", "Priority", "Assets Found", "Vulns Found", "Error", "Created At", "Started At", "Completed At"}
	for i, h := range headers {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		f.SetCellValue(sheet, cell, h)
	}
	style, _ := f.NewStyle(&excelize.Style{Font: &excelize.Font{Bold: true}})
	f.SetCellStyle(sheet, "A1", "N1", style)

	keys := []string{"id", "name", "scan_type", "status", "tool_name", "worker_name", "targets", "priority", "assets_found", "vulns_found", "error_message", "created_at", "started_at", "completed_at"}
	for i, t := range tasks {
		row := i + 2
		for j, k := range keys {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			v, _ := t[k].(string)
			f.SetCellValue(sheet, cell, v)
		}
	}

	f.SetColWidth(sheet, "A", "N", 20)
	buf, err := f.WriteToBuffer()
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
