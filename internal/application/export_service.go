package application

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/infrastructure/export"
)

type ExportService struct {
	assetRepo domain.AssetRepository
	vulnRepo  domain.VulnerabilityRepository
	exportDir string
}

func NewExportService(assetRepo domain.AssetRepository, vulnRepo domain.VulnerabilityRepository, exportDir string) *ExportService {
	os.MkdirAll(exportDir, 0755)
	return &ExportService{
		assetRepo: assetRepo,
		vulnRepo:  vulnRepo,
		exportDir: exportDir,
	}
}

type ExportTask struct {
	ID           uuid.UUID
	TenantID     uuid.UUID
	ResourceType string
	Format       string
	Status       string
	FilePath     string
	FileSize     int64
	Error        string
	CreatedAt    time.Time
	CompletedAt  *time.Time
}

func (s *ExportService) ExportAssets(ctx context.Context, tenantID uuid.UUID, format string) (*ExportTask, error) {
	assets, _, err := s.assetRepo.List(ctx, domain.AssetFilter{
		TenantID: tenantID,
		Limit:    10000,
	})
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	ext := format

	switch format {
	case "csv":
		data, err := export.AssetsToCSV(assets)
		if err != nil {
			return nil, err
		}
		buf = *bytes.NewBuffer(data)
	default:
		f, err := export.AssetsToExcel(assets)
		if err != nil {
			return nil, err
		}
		if err := f.Write(&buf); err != nil {
			return nil, err
		}
		ext = "xlsx"
	}

	filename := fmt.Sprintf("assets_%s_%s.%s", tenantID.String()[:8], time.Now().Format("20060102_150405"), ext)
	filePath := filepath.Join(s.exportDir, filename)

	if err := os.WriteFile(filePath, buf.Bytes(), 0644); err != nil {
		return nil, err
	}

	fi, _ := os.Stat(filePath)
	now := time.Now()
	return &ExportTask{
		ID:           uuid.New(),
		TenantID:     tenantID,
		ResourceType: "assets",
		Format:       ext,
		Status:       "completed",
		FilePath:     filePath,
		FileSize:     fi.Size(),
		CreatedAt:    now,
		CompletedAt:  &now,
	}, nil
}

func (s *ExportService) ExportVulnerabilities(ctx context.Context, tenantID uuid.UUID, format string) (*ExportTask, error) {
	vulns, _, err := s.vulnRepo.List(ctx, domain.VulnerabilityFilter{
		TenantID: tenantID,
		Limit:    10000,
	})
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	ext := format

	switch format {
	case "csv":
		data, err := export.VulnerabilitiesToCSV(vulns)
		if err != nil {
			return nil, err
		}
		buf = *bytes.NewBuffer(data)
	default:
		f, err := export.VulnerabilitiesToExcel(vulns)
		if err != nil {
			return nil, err
		}
		if err := f.Write(&buf); err != nil {
			return nil, err
		}
		ext = "xlsx"
	}

	filename := fmt.Sprintf("vulns_%s_%s.%s", tenantID.String()[:8], time.Now().Format("20060102_150405"), ext)
	filePath := filepath.Join(s.exportDir, filename)

	if err := os.WriteFile(filePath, buf.Bytes(), 0644); err != nil {
		return nil, err
	}

	fi, _ := os.Stat(filePath)
	now := time.Now()
	return &ExportTask{
		ID:           uuid.New(),
		TenantID:     tenantID,
		ResourceType: "vulnerabilities",
		Format:       ext,
		Status:       "completed",
		FilePath:     filePath,
		FileSize:     fi.Size(),
		CreatedAt:    now,
		CompletedAt:  &now,
	}, nil
}

func (s *ExportService) ExportScanTasks(ctx context.Context, tenantID uuid.UUID, format string, taskRepo domain.ScanTaskRepository, workerRepo domain.WorkerNodeRepository) (*ExportTask, error) {
	tasks, _, err := taskRepo.List(ctx, domain.ScanTaskFilter{
		TenantID: tenantID,
		Limit:    10000,
		OrderBy:  "created_at",
		OrderDir: "DESC",
	})
	if err != nil {
		return nil, err
	}

	workerNames := map[string]string{}
	workers, _, _ := workerRepo.List(ctx, domain.WorkerNodeFilter{Limit: 1000})
	for _, w := range workers {
		workerNames[w.ID.String()] = w.Name
	}

	rows := make([]map[string]interface{}, 0, len(tasks))
	for _, t := range tasks {
		workerName := ""
		if t.WorkerNodeID != nil {
			workerName = workerNames[t.WorkerNodeID.String()]
		}
		assetsFound := 0
		vulnsFound := 0
		if t.ResultSummary != nil {
			assetsFound = t.ResultSummary.AssetsFound
			vulnsFound = t.ResultSummary.VulnsFound
		}
		rows = append(rows, map[string]interface{}{
			"id":              t.ID.String(),
			"name":            t.Name,
			"scan_type":       t.ScanType,
			"status":          t.Status,
			"tool_name":       t.ToolName,
			"worker_name":     workerName,
			"targets":         strings.Join(t.Targets, ", "),
			"priority":        t.Priority,
			"assets_found":    assetsFound,
			"vulns_found":     vulnsFound,
			"error_message":   t.ErrorMessage,
			"created_at":      timeToStr(&t.CreatedAt),
			"started_at":      timeToStr(t.StartedAt),
			"completed_at":    timeToStr(t.CompletedAt),
		})
	}

	var data []byte
	var filename string
	ext := format
	if format == "xlsx" {
		data, err = export.ScanTasksToExcel(rows)
		if err != nil {
			return nil, err
		}
		filename = fmt.Sprintf("scans_%s_%s.xlsx", tenantID.String()[:8], time.Now().Format("20060102_150405"))
		ext = "xlsx"
	} else {
		data, err = export.ScanTasksToCSV(rows)
		if err != nil {
			return nil, err
		}
		filename = fmt.Sprintf("scans_%s_%s.csv", tenantID.String()[:8], time.Now().Format("20060102_150405"))
		ext = "csv"
	}

	filePath := filepath.Join(s.exportDir, filename)
	if err := os.WriteFile(filePath, data, 0644); err != nil {
		return nil, err
	}

	fi, _ := os.Stat(filePath)
	now := time.Now()
	return &ExportTask{
		ID:           uuid.New(),
		TenantID:     tenantID,
		ResourceType: "scans",
		Format:       ext,
		Status:       "completed",
		FilePath:     filePath,
		FileSize:     fi.Size(),
		CreatedAt:    now,
		CompletedAt:  &now,
	}, nil
}

func timeToStr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format("2006-01-02 15:04:05")
}

func (s *ExportService) Download(filePath string) ([]byte, string, error) {
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return nil, "", fmt.Errorf("invalid path")
	}
	absDir, err := filepath.Abs(s.exportDir)
	if err != nil {
		return nil, "", fmt.Errorf("invalid export dir")
	}
	if !strings.HasPrefix(absPath, absDir+string(os.PathSeparator)) && absPath != absDir {
		return nil, "", fmt.Errorf("access denied")
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, "", err
	}
	name := filepath.Base(absPath)
	return data, name, nil
}
