package domain

import (
	"testing"

	"github.com/google/uuid"
)

func TestGetPipelineTemplate(t *testing.T) {
	tests := []struct {
		name      string
		assetType AssetType
		wantLen   int
	}{
		{"IP has 3 stages", AssetTypeIP, 3},
		{"Subnet has 3 stages", AssetTypeSubnet, 3},
		{"URL has 2 stages", AssetTypeURL, 2},
		{"Domain has 4 stages", AssetTypeDomain, 4},
		{"Unknown defaults to domain template", "", 4},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpl := GetPipelineTemplate(tt.assetType)
			if len(tmpl) != tt.wantLen {
				t.Errorf("GetPipelineTemplate(%q) has %d stages, want %d", tt.assetType, len(tmpl), tt.wantLen)
			}
		})
	}

	// Verify IP template stages
	ipTmpl := GetPipelineTemplate(AssetTypeIP)
	if ipTmpl[0].StageType != ScanTypePort {
		t.Errorf("IP stage 0: expected port, got %s", ipTmpl[0].StageType)
	}
	if ipTmpl[1].StageType != ScanTypeFingerprint {
		t.Errorf("IP stage 1: expected fingerprint, got %s", ipTmpl[1].StageType)
	}
	if ipTmpl[2].StageType != ScanTypeVuln {
		t.Errorf("IP stage 2: expected vuln, got %s", ipTmpl[2].StageType)
	}

	// Verify URL template starts with fingerprint
	urlTmpl := GetPipelineTemplate(AssetTypeURL)
	if urlTmpl[0].StageType != ScanTypeFingerprint {
		t.Errorf("URL stage 0: expected fingerprint, got %s", urlTmpl[0].StageType)
	}

	// Verify Domain template starts with subdomain
	domainTmpl := GetPipelineTemplate(AssetTypeDomain)
	if domainTmpl[0].StageType != ScanTypeSubdomain {
		t.Errorf("Domain stage 0: expected subdomain, got %s", domainTmpl[0].StageType)
	}
}

func TestNewScanPipeline(t *testing.T) {
	tenantID := uuid.New()
	targets := []string{"example.com"}
	cfg := PipelineConfig{Timeout: 600}

	p := NewScanPipeline(tenantID, "test pipeline", AssetTypeDomain, targets, cfg)

	if p.Status != PipelinePending {
		t.Errorf("expected status pending, got %s", p.Status)
	}
	if p.CurrentStage != 0 {
		t.Errorf("expected CurrentStage 0, got %d", p.CurrentStage)
	}
	if p.TenantID != tenantID {
		t.Error("tenant ID mismatch")
	}
	if p.InputType != AssetTypeDomain {
		t.Errorf("expected input type domain, got %s", p.InputType)
	}
	if len(p.Stages) != 4 {
		t.Errorf("expected 4 stages for domain, got %d", len(p.Stages))
	}
	if len(p.Stages[0].Targets) != 1 || p.Stages[0].Targets[0] != "example.com" {
		t.Error("first stage targets not populated")
	}
	for _, stage := range p.Stages {
		if stage.Status != ScanStatusPending {
			t.Errorf("stage %d: expected status pending, got %s", stage.StageIndex, stage.Status)
		}
	}
	if p.Config.Timeout != 600 {
		t.Errorf("expected timeout 600, got %d", p.Config.Timeout)
	}
}

func TestNewScanPipeline_IP(t *testing.T) {
	tenantID := uuid.New()
	targets := []string{"10.0.0.1"}

	p := NewScanPipeline(tenantID, "ip pipeline", AssetTypeIP, targets, PipelineConfig{})

	if len(p.Stages) != 3 {
		t.Errorf("expected 3 stages for IP, got %d", len(p.Stages))
	}
}

func TestNewScanPipeline_NoTargets(t *testing.T) {
	tenantID := uuid.New()

	p := NewScanPipeline(tenantID, "empty pipeline", AssetTypeURL, nil, PipelineConfig{})

	if len(p.Stages[0].Targets) != 0 {
		t.Error("expected empty targets for first stage")
	}
}
