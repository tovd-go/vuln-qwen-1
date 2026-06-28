-- Migration 005: ARCHITECTURE.md (方案二) enhancements

-- 1. Enable pg_trgm extension for fuzzy search
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 2. GIN indexes for asset search
CREATE INDEX IF NOT EXISTS idx_assets_value_trgm ON assets USING gin(value gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_assets_tech_stack ON assets USING gin(tech_stack);
CREATE INDEX IF NOT EXISTS idx_assets_fingerprints ON assets USING gin(fingerprints);

-- 3. Asset relations table (asset relationship graph)
CREATE TABLE IF NOT EXISTS asset_relations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    child_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    relation_type VARCHAR(50) NOT NULL DEFAULT 'contains',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    UNIQUE(parent_id, child_id, relation_type)
);
CREATE INDEX IF NOT EXISTS idx_asset_relations_parent ON asset_relations(parent_id);
CREATE INDEX IF NOT EXISTS idx_asset_relations_child ON asset_relations(child_id);

-- 4. Export tasks table
CREATE TABLE IF NOT EXISTS export_tasks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL REFERENCES users(id),
    export_type VARCHAR(20) NOT NULL,
    resource_type VARCHAR(50) NOT NULL,
    format VARCHAR(10) NOT NULL DEFAULT 'xlsx',
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    file_path TEXT,
    file_size BIGINT DEFAULT 0,
    filters JSONB DEFAULT '{}',
    error_message TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    completed_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_export_tasks_tenant ON export_tasks(tenant_id);
CREATE INDEX IF NOT EXISTS idx_export_tasks_status ON export_tasks(status);

-- 5. Scheduled jobs table
CREATE TABLE IF NOT EXISTS scheduled_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    name VARCHAR(255) NOT NULL,
    scan_type VARCHAR(50) NOT NULL,
    targets TEXT[] NOT NULL,
    config JSONB DEFAULT '{}',
    cron_expression VARCHAR(100),
    interval_seconds INT,
    enabled BOOLEAN DEFAULT true,
    last_run_at TIMESTAMP WITH TIME ZONE,
    next_run_at TIMESTAMP WITH TIME ZONE,
    run_count INT DEFAULT 0,
    status VARCHAR(20) DEFAULT 'active',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_tenant ON scheduled_jobs(tenant_id);
CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_next_run ON scheduled_jobs(next_run_at) WHERE enabled = true;

-- 6. Nuclei templates table
CREATE TABLE IF NOT EXISTS nuclei_templates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    template_id VARCHAR(255) UNIQUE NOT NULL,
    name VARCHAR(500) NOT NULL,
    author VARCHAR(255),
    severity VARCHAR(20),
    description TEXT,
    tags TEXT[],
    reference TEXT[],
    cvss_score DECIMAL(3,1),
    cve_id VARCHAR(50),
    category VARCHAR(100),
    template_type VARCHAR(50),
    path TEXT,
    enabled BOOLEAN DEFAULT true,
    last_synced TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_nuclei_templates_severity ON nuclei_templates(severity);
CREATE INDEX IF NOT EXISTS idx_nuclei_templates_tags ON nuclei_templates USING gin(tags);
CREATE INDEX IF NOT EXISTS idx_nuclei_templates_cve ON nuclei_templates(cve_id);

-- 7. Vulnerability dedup trigger function
CREATE OR REPLACE FUNCTION dedup_vulnerability()
RETURNS TRIGGER AS $$
DECLARE
    existing_id UUID;
BEGIN
    SELECT id INTO existing_id FROM vulnerabilities
    WHERE tenant_id = NEW.tenant_id
      AND asset_id = NEW.asset_id
      AND template_id = NEW.template_id
      AND matched_at = NEW.matched_at
      AND status = 'open'
    LIMIT 1;

    IF existing_id IS NOT NULL THEN
        UPDATE vulnerabilities
        SET last_seen_at = NOW(),
            updated_at = NOW(),
            risk_score = NEW.risk_score
        WHERE id = existing_id;
        RETURN NULL;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_vuln_dedup ON vulnerabilities;
CREATE TRIGGER trg_vuln_dedup
    BEFORE INSERT ON vulnerabilities
    FOR EACH ROW EXECUTE FUNCTION dedup_vulnerability();

-- 8. Audit log monthly partitioning (create for next 3 months)
-- Note: the audit_logs table should already exist; add partitioning
CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant ON audit_logs(tenant_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);

-- 9. Additional indexes for scan_tasks
CREATE INDEX IF NOT EXISTS idx_scan_tasks_tenant_type_status ON scan_tasks(tenant_id, scan_type, status);
CREATE INDEX IF NOT EXISTS idx_scan_tasks_pipeline ON scan_tasks(pipeline_id) WHERE pipeline_id IS NOT NULL;

-- 10. Additional indexes for vulnerabilities
CREATE INDEX IF NOT EXISTS idx_vulns_tenant_severity ON vulnerabilities(tenant_id, severity);
CREATE INDEX IF NOT EXISTS idx_vulns_template ON vulnerabilities(template_id);

-- 11. Worker heartbeat index
CREATE INDEX IF NOT EXISTS idx_workers_heartbeat ON worker_nodes(last_heartbeat);
