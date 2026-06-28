package master

import (
	"context"
	"log"
	"time"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/notification"
)

type ResultProcessor struct {
	assetRepo  domain.AssetRepository
	vulnRepo   domain.VulnerabilityRepository
	taskRepo   domain.ScanTaskRepository
	tenantRepo domain.TenantRepository
	notifier   *notification.Notifier
}

func NewResultProcessor(
	assetRepo domain.AssetRepository,
	vulnRepo domain.VulnerabilityRepository,
	taskRepo domain.ScanTaskRepository,
	tenantRepo domain.TenantRepository,
	notifier *notification.Notifier,
) *ResultProcessor {
	return &ResultProcessor{
		assetRepo:  assetRepo,
		vulnRepo:   vulnRepo,
		taskRepo:   taskRepo,
		tenantRepo: tenantRepo,
		notifier:   notifier,
	}
}

func (p *ResultProcessor) ProcessTaskResult(ctx context.Context, taskID, workerID uuid.UUID, results []domain.ParsedResult) error {
	task, err := p.taskRepo.GetByID(ctx, taskID)
	if err != nil {
		return err
	}

	source := domain.AssetSource(task.ToolName)
	if source == "" && len(results) > 0 {
		source = domain.AssetSource(results[0].Source)
	}

	log.Printf("[result-processor] Processing %d results for task %s (source=%s, tenant=%s)", len(results), taskID, source, task.TenantID)

	// Batch convert results to assets
	batchSize := 500
	totalCreated := 0
	for i := 0; i < len(results); i += batchSize {
		end := i + batchSize
		if end > len(results) {
			end = len(results)
		}

		var assets []*domain.Asset
		for j := i; j < end; j++ {
			asset := results[j].ToAsset(task.TenantID, source)
			if asset.Value != "" {
				assets = append(assets, asset)
			}
		}

		log.Printf("[result-processor] Batch %d-%d: %d assets to upsert", i, end, len(assets))

		if len(assets) > 0 {
			if err := p.assetRepo.BatchUpsert(ctx, assets); err != nil {
				log.Printf("[result-processor] Batch upsert failed (%d): %v", len(assets), err)
				for _, asset := range assets {
					if err := p.assetRepo.Upsert(ctx, asset); err != nil {
						log.Printf("Failed to upsert asset %s: %v", asset.Value, err)
					} else {
						totalCreated++
					}
				}
			} else {
				totalCreated += len(assets)
			}
		}
	}

	log.Printf("[result-processor] Total assets created/upserted: %d", totalCreated)

	// Process vulnerabilities from results
	for _, result := range results {
		if len(result.Vulnerabilities) == 0 {
			continue
		}
		// Find the asset for this result
		asset, _ := p.assetRepo.FindByValue(ctx, task.TenantID, result.Host)
		if asset == nil && result.IP != "" {
			asset, _ = p.assetRepo.FindByHostOrIP(ctx, task.TenantID, result.IP)
		}
		if asset == nil {
			continue
		}
		for _, vulnData := range result.Vulnerabilities {
			p.processVulnerability(ctx, task.TenantID, asset.ID, taskID, &vulnData)
		}
	}

	if p.notifier != nil && p.tenantRepo != nil {
		go p.notifyScanResults(task, results)
	}

	return nil
}

func (p *ResultProcessor) notifyScanResults(task *domain.ScanTask, results []domain.ParsedResult) {
	var critical, high int
	for _, r := range results {
		for _, v := range r.Vulnerabilities {
			if v.Severity == domain.SeverityCritical {
				critical++
			} else if v.Severity == domain.SeverityHigh {
				high++
			}
		}
	}

	tenant, err := p.tenantRepo.GetByID(context.Background(), task.TenantID)
	if err != nil || tenant == nil {
		return
	}
	webhookURL := tenant.Settings.WebhookURL
	if webhookURL == "" {
		return
	}

	if critical > 0 || high > 0 {
		p.notifier.Send(webhookURL, notification.Event{
			Event:    "critical_vulnerability",
			TenantID: task.TenantID.String(),
			ScanName: task.Name,
			ScanID:   task.ID.String(),
			Severity: "critical",
			Count:    critical + high,
			Message:  "Critical/high severity vulnerabilities detected",
		})
	}
}

func (p *ResultProcessor) upsertAsset(ctx context.Context, tenantID uuid.UUID, result *domain.ParsedResult, source domain.AssetSource) *domain.Asset {
	var asset *domain.Asset
	var err error

	if result.IP != "" {
		asset, err = p.assetRepo.FindByHostOrIP(ctx, tenantID, result.IP)
	} else {
		asset, err = p.assetRepo.FindByValue(ctx, tenantID, result.Host)
	}

	assetSource := domain.AssetSource(source)
	if assetSource == "" {
		assetSource = domain.AssetSource(result.Source)
	}

	if err != nil || asset == nil {
		asset = result.ToAsset(tenantID, assetSource)
		if err := p.assetRepo.Create(ctx, asset); err != nil {
			log.Printf("Failed to create asset %s: %v", asset.Value, err)
			return nil
		}
	} else {
		p.updateAssetFromResult(asset, result, assetSource)
		if err := p.assetRepo.Update(ctx, asset); err != nil {
			log.Printf("Failed to update asset %s: %v", asset.Value, err)
		}
	}

	return asset
}

func (p *ResultProcessor) updateAssetFromResult(asset *domain.Asset, result *domain.ParsedResult, source domain.AssetSource) {
	if result.Host != "" {
		asset.Host = result.Host
	}
	if result.IP != "" {
		asset.IP = result.IP
	}
	if result.Port > 0 {
		asset.Port = &result.Port
	}
	if result.Protocol != "" {
		asset.Protocol = result.Protocol
	}
	if result.StatusCode > 0 {
		asset.StatusCode = &result.StatusCode
	}
	if result.Title != "" {
		asset.Title = result.Title
	}
	if len(result.Tech) > 0 {
		techMap := make(map[string]bool)
		for _, t := range asset.TechStack {
			techMap[t] = true
		}
		for _, t := range result.Tech {
			if !techMap[t] {
				asset.TechStack = append(asset.TechStack, t)
				techMap[t] = true
			}
		}
	}
	if result.CDN != "" {
		asset.CDN = result.CDN
	}
	if result.WAF != "" {
		asset.WAF = result.WAF
	}
	if result.TLSInfo != nil {
		asset.TLSInfo = result.TLSInfo
	}
	if len(result.Fingerprints) > 0 {
		fpMap := make(map[string]string)
		for _, fp := range asset.Fingerprints {
			fpMap[fp.Name] = fp.Version
		}
		for _, fp := range result.Fingerprints {
			if existingVersion, ok := fpMap[fp.Name]; !ok || (fp.Version != "" && existingVersion == "") {
				asset.Fingerprints = append(asset.Fingerprints, fp)
				fpMap[fp.Name] = fp.Version
			}
		}
	}
	asset.Source = source
}

func (p *ResultProcessor) processVulnerability(ctx context.Context, tenantID, assetID, taskID uuid.UUID, vulnData *domain.ParsedVulnerability) {
	existing, err := p.vulnRepo.CheckDuplicate(ctx, tenantID, assetID, vulnData.TemplateID, vulnData.MatchedAt)
	if err != nil && err != context.Canceled {
		log.Printf("Failed to check duplicate vulnerability: %v", err)
	}

	if existing != nil {
		existing.LastSeenAt = p.timeNow()
		if vulnData.CVSSScore != nil && *vulnData.CVSSScore > 0 {
			existing.CVSSScore = vulnData.CVSSScore
		}
		existing.CalculateRiskScore()
		if err := p.vulnRepo.Update(ctx, existing); err != nil {
			log.Printf("Failed to update existing vulnerability %s: %v", existing.ID, err)
		}
		return
	}

	vuln := vulnData.ToVulnerability(tenantID, assetID, taskID)
	if err := p.vulnRepo.Create(ctx, vuln); err != nil {
		log.Printf("Failed to create vulnerability %s: %v", vuln.ID, err)
		return
	}

	log.Printf("New vulnerability %s found on asset %s", vuln.TemplateID, assetID)
}

func (p *ResultProcessor) timeNow() time.Time {
	return time.Now()
}
