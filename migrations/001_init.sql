-- 001_init.sql: Core tables for Vuln Platform
-- Run with: psql -U vuln -d vuln_platform -f migrations/001_init.sql

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";
CREATE EXTENSION IF NOT EXISTS "btree_gin";

-- Tenants
CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    plan VARCHAR(50) DEFAULT 'free',
    status VARCHAR(50) DEFAULT 'active',
    max_assets INTEGER DEFAULT 10000,
    max_workers INTEGER DEFAULT 10,
    settings JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Users
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(50) NOT NULL DEFAULT 'viewer',
    avatar VARCHAR(500),
    status VARCHAR(50) DEFAULT 'active',
    last_login TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    UNIQUE(tenant_id, username),
    UNIQUE(tenant_id, email)
);

-- Assets
CREATE TABLE IF NOT EXISTS assets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    asset_type VARCHAR(50) NOT NULL,
    value TEXT NOT NULL,
    host VARCHAR(500),
    ip INET,
    port INTEGER,
    protocol VARCHAR(20),
    status_code INTEGER,
    title TEXT,
    tech_stack JSONB DEFAULT '[]',
    fingerprints JSONB DEFAULT '[]',
    cdn VARCHAR(100),
    waf VARCHAR(100),
    tls_info JSONB,
    status VARCHAR(50) DEFAULT 'active',
    source VARCHAR(50),
    parent_id UUID REFERENCES assets(id) ON DELETE SET NULL,
    last_seen_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    UNIQUE(tenant_id, value)
);

-- Indexes for assets
CREATE INDEX idx_assets_tenant ON assets(tenant_id);
CREATE INDEX idx_assets_type ON assets(asset_type);
CREATE INDEX idx_assets_status ON assets(status);
CREATE INDEX idx_assets_source ON assets(source);
CREATE INDEX idx_assets_host_ip ON assets(host, ip);
CREATE INDEX idx_assets_value_trgm ON assets USING gin(value gin_trgm_ops);
CREATE INDEX idx_assets_tech_stack ON assets USING gin(tech_stack);
CREATE INDEX idx_assets_parent ON assets(parent_id);

-- Scan Tasks (must be before vulnerabilities which references it)
CREATE TABLE IF NOT EXISTS scan_tasks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    scan_type VARCHAR(50) NOT NULL,
    status VARCHAR(50) DEFAULT 'pending',
    priority INTEGER DEFAULT 5,
    targets TEXT[] NOT NULL,
    tool_name VARCHAR(100),
    worker_node_id UUID,
    config JSONB DEFAULT '{}',
    result_summary JSONB,
    error_message TEXT,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Vulnerabilities
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_task_id UUID REFERENCES scan_tasks(id) ON DELETE SET NULL,
    name VARCHAR(500) NOT NULL,
    severity VARCHAR(50) NOT NULL,
    cvss_score DECIMAL(3,1),
    cve_id VARCHAR(50),
    template_id VARCHAR(255),
    matched_at TEXT,
    request TEXT,
    response TEXT,
    curl_command TEXT,
    proof TEXT,
    status VARCHAR(50) DEFAULT 'open',
    risk_score INTEGER DEFAULT 0,
    tags JSONB DEFAULT '[]',
    "references" JSONB DEFAULT '[]',
    confidence VARCHAR(50),
    first_seen_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    last_seen_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Indexes for vulnerabilities
CREATE INDEX idx_vulns_tenant ON vulnerabilities(tenant_id);
CREATE INDEX idx_vulns_asset ON vulnerabilities(asset_id);
CREATE INDEX idx_vulns_task ON vulnerabilities(scan_task_id);
CREATE INDEX idx_vulns_severity ON vulnerabilities(severity);
CREATE INDEX idx_vulns_status ON vulnerabilities(status);
CREATE INDEX idx_vulns_template ON vulnerabilities(template_id);
CREATE INDEX idx_vulns_cve ON vulnerabilities(cve_id);
CREATE INDEX idx_vulns_risk_score ON vulnerabilities(risk_score);
CREATE INDEX idx_vulns_name_trgm ON vulnerabilities USING gin(name gin_trgm_ops);

-- Indexes for scan tasks
CREATE INDEX idx_tasks_tenant ON scan_tasks(tenant_id);
CREATE INDEX idx_tasks_status ON scan_tasks(status);
CREATE INDEX idx_tasks_type ON scan_tasks(scan_type);
CREATE INDEX idx_tasks_worker ON scan_tasks(worker_node_id);
CREATE INDEX idx_tasks_priority ON scan_tasks(priority);
CREATE INDEX idx_tasks_tenant_type_status ON scan_tasks(tenant_id, scan_type, status);

-- Export Tasks
CREATE TABLE IF NOT EXISTS export_tasks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    type VARCHAR(50) NOT NULL,
    status VARCHAR(50) DEFAULT 'pending',
    file_url TEXT,
    filter JSONB,
    progress INTEGER DEFAULT 0,
    total_count INTEGER DEFAULT 0,
    error TEXT,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    completed_at TIMESTAMP WITH TIME ZONE
);

-- Scheduled Jobs
CREATE TABLE IF NOT EXISTS scheduled_jobs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    type VARCHAR(50) NOT NULL,
    cron_expr VARCHAR(100) NOT NULL,
    targets TEXT[] NOT NULL,
    config JSONB DEFAULT '{}',
    enabled BOOLEAN DEFAULT true,
    last_run_at TIMESTAMP WITH TIME ZONE,
    next_run_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Audit Logs
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(100) NOT NULL,
    resource VARCHAR(100) NOT NULL,
    resource_id VARCHAR(255),
    details JSONB,
    ip_address VARCHAR(50),
    user_agent TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
) PARTITION BY RANGE (created_at);

-- Create audit log partitions (monthly for last 3 months, plus future month)
CREATE TABLE IF NOT EXISTS audit_logs_2025_01 PARTITION OF audit_logs
    FOR VALUES FROM ('2025-01-01') TO ('2025-02-01');
CREATE TABLE IF NOT EXISTS audit_logs_2025_02 PARTITION OF audit_logs
    FOR VALUES FROM ('2025-02-01') TO ('2025-03-01');
CREATE TABLE IF NOT EXISTS audit_logs_2025_03 PARTITION OF audit_logs
    FOR VALUES FROM ('2025-03-01') TO ('2025-04-01');
CREATE TABLE IF NOT EXISTS audit_logs_2025_04 PARTITION OF audit_logs
    FOR VALUES FROM ('2025-04-01') TO ('2025-05-01');
CREATE TABLE IF NOT EXISTS audit_logs_2025_05 PARTITION OF audit_logs
    FOR VALUES FROM ('2025-05-01') TO ('2025-06-01');

-- Indexes for audit logs
CREATE INDEX idx_audit_tenant ON audit_logs(tenant_id);
CREATE INDEX idx_audit_user ON audit_logs(user_id);
CREATE INDEX idx_audit_action ON audit_logs(action);
CREATE INDEX idx_audit_resource ON audit_logs(resource);
CREATE INDEX idx_audit_created ON audit_logs(created_at);
CREATE INDEX idx_audit_details ON audit_logs USING gin(details);

-- Nuclei Templates
CREATE TABLE IF NOT EXISTS nuclei_templates (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    template_id VARCHAR(255) UNIQUE NOT NULL,
    name VARCHAR(500) NOT NULL,
    author VARCHAR(255),
    severity VARCHAR(50),
    tags JSONB DEFAULT '[]',
    description TEXT,
    reference JSONB DEFAULT '[]',
    cve JSONB DEFAULT '[]',
    enabled BOOLEAN DEFAULT true,
    last_updated TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Indexes for nuclei templates
CREATE INDEX idx_templates_id ON nuclei_templates(template_id);
CREATE INDEX idx_templates_severity ON nuclei_templates(severity);
CREATE INDEX idx_templates_enabled ON nuclei_templates(enabled);
CREATE INDEX idx_templates_tags ON nuclei_templates USING gin(tags);
CREATE INDEX idx_templates_name_trgm ON nuclei_templates USING gin(name gin_trgm_ops);

-- Default tenant
INSERT INTO tenants (id, name, slug, description, plan, max_assets, max_workers)
VALUES ('00000000-0000-0000-0000-000000000001', 'Default', 'default', 'Default tenant', 'premium', 100000, 50)
ON CONFLICT (slug) DO NOTHING;

-- Default admin user (password: admin123 - bcrypt hashed)
INSERT INTO users (id, tenant_id, username, email, password, role, status)
VALUES ('00000000-0000-0000-0000-000000000001',
        '00000000-0000-0000-0000-000000000001',
        'admin',
        'admin@vuln.local',
        '$2b$12$zP1fH47a9V8QN2PZt2qG8efEPpoMeOnEw1kDffi.qoo5xWZLElqlO',
        'super_admin',
        'active')
ON CONFLICT (tenant_id, username) DO NOTHING;

-- Function to update updated_at timestamp
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Triggers for updated_at
CREATE TRIGGER update_tenants_updated_at BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_assets_updated_at BEFORE UPDATE ON assets
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_vulnerabilities_updated_at BEFORE UPDATE ON vulnerabilities
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_scan_tasks_updated_at BEFORE UPDATE ON scan_tasks
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_nuclei_templates_updated_at BEFORE UPDATE ON nuclei_templates
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- Function for vulnerability deduplication
CREATE OR REPLACE FUNCTION dedup_vulnerability()
RETURNS TRIGGER AS $$
DECLARE
    existing_vuln_id UUID;
BEGIN
    SELECT id INTO existing_vuln_id
    FROM vulnerabilities
    WHERE tenant_id = NEW.tenant_id
      AND asset_id = NEW.asset_id
      AND template_id = COALESCE(NEW.template_id, '')
      AND matched_at = COALESCE(NEW.matched_at, '')
      AND status = 'open'
    LIMIT 1;

    IF existing_vuln_id IS NOT NULL THEN
        UPDATE vulnerabilities
        SET last_seen_at = NOW(),
            cvss_score = COALESCE(NEW.cvss_score, cvss_score),
            updated_at = NOW()
        WHERE id = existing_vuln_id;
        RETURN NULL;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_vuln_dedup
    BEFORE INSERT ON vulnerabilities
    FOR EACH ROW EXECUTE FUNCTION dedup_vulnerability();
