-- 002_tools_workers.sql: Tools and Worker Nodes tables
-- Run with: psql -U vuln -d vuln_platform -f migrations/002_tools_workers.sql

-- Worker Nodes
CREATE TABLE IF NOT EXISTS worker_nodes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) UNIQUE NOT NULL,
    status VARCHAR(50) DEFAULT 'online',
    available_tools JSONB DEFAULT '[]',
    max_concurrent INTEGER DEFAULT 5,
    running_tasks INTEGER DEFAULT 0,
    completed_tasks BIGINT DEFAULT 0,
    failed_tasks BIGINT DEFAULT 0,
    ip_address VARCHAR(50),
    os_version VARCHAR(100),
    cpu_usage DECIMAL(5,2) DEFAULT 0,
    memory_usage DECIMAL(5,2) DEFAULT 0,
    disk_usage DECIMAL(5,2) DEFAULT 0,
    instance_id VARCHAR(100),
    is_spot BOOLEAN DEFAULT false,
    last_heartbeat TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    last_seen_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    registered_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    terminated_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Indexes for worker nodes
CREATE INDEX idx_workers_status ON worker_nodes(status);
CREATE INDEX idx_workers_heartbeat ON worker_nodes(last_heartbeat);
CREATE INDEX idx_workers_spot ON worker_nodes(is_spot);
CREATE INDEX idx_workers_instance ON worker_nodes(instance_id);
CREATE INDEX idx_workers_available_tools ON worker_nodes USING gin(available_tools);

-- Tools
CREATE TABLE IF NOT EXISTS tools (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) UNIQUE NOT NULL,
    display_name VARCHAR(255) NOT NULL,
    category VARCHAR(50) NOT NULL,
    exec_template TEXT NOT NULL,
    output_type VARCHAR(20) NOT NULL,
    output_parser VARCHAR(50) NOT NULL,
    default_args JSONB DEFAULT '{}',
    description TEXT,
    version VARCHAR(50),
    is_builtin BOOLEAN DEFAULT false,
    enabled BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Indexes for tools
CREATE INDEX idx_tools_name ON tools(name);
CREATE INDEX idx_tools_category ON tools(category);
CREATE INDEX idx_tools_enabled ON tools(enabled);

-- Triggers for updated_at
CREATE TRIGGER update_worker_nodes_updated_at BEFORE UPDATE ON worker_nodes
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_tools_updated_at BEFORE UPDATE ON tools
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- Insert builtin tools
INSERT INTO tools (id, name, display_name, category, exec_template, output_type, output_parser, default_args, description, version, is_builtin, enabled)
VALUES
    ('00000000-0000-0000-0000-000000000001', 'nuclei', 'Nuclei', 'scanner',
     '{{.Binary}} -l {{.TargetsFile}} -json -o {{.OutputFile}} -rate-limit {{.RateLimit}} -c {{.Concurrency}} -timeout {{.Timeout}}s',
     'json', 'nuclei',
     '{"timeout": 300, "rate_limit": 150, "concurrency": 25}',
     'Fast and customizable vulnerability scanner based on templates', '3.0.0', true, true),
    ('00000000-0000-0000-0000-000000000002', 'httpx', 'HTTPX', 'fingerprint',
     '{{.Binary}} -l {{.TargetsFile}} -json -o {{.OutputFile}} -threads {{.Concurrency}} -timeout {{.Timeout}}s -status-code -title -tech-detect -cdn -tls-grab',
     'json', 'httpx',
     '{"timeout": 10, "concurrency": 50}',
     'Fast and multi-purpose HTTP toolkit', '1.3.0', true, true),
    ('00000000-0000-0000-0000-000000000003', 'subfinder', 'Subfinder', 'enumerator',
     '{{.Binary}} -d {{.Domain}} -json -o {{.OutputFile}} -timeout {{.Timeout}}s',
     'json', 'subfinder',
     '{"timeout": 300}',
     'Fast subdomain enumeration tool', '2.6.0', true, true),
    ('00000000-0000-0000-0000-000000000004', 'naabu', 'Naabu', 'enumerator',
     '{{.Binary}} -list {{.TargetsFile}} -json -o {{.OutputFile}} -rate {{.RateLimit}} -c {{.Concurrency}}',
     'json', 'naabu',
     '{"rate_limit": 1000, "concurrency": 25}',
     'Fast port scanner', '2.1.0', true, true),
    ('00000000-0000-0000-0000-000000000005', 'fscan', 'FScan', 'scanner',
     '{{.Binary}} -hf {{.TargetsFile}} -o {{.OutputFile}} -p {{.Ports}}',
     'txt', 'fscan',
     '{"ports": "1-65535"}',
     'Intranet comprehensive scanning tool', '1.8.0', true, true),
    ('00000000-0000-0000-0000-000000000006', 'xray', 'Xray', 'scanner',
     '{{.Binary}} webscan --url {{.Targets}} --html-output {{.OutputFile}}.html --json-output {{.OutputFile}} --max-concurrency 100',
     'json', 'xray',
     '{"timeout": 300}',
     'Security assessment tool by longxinyu', '1.9.0', true, true)
ON CONFLICT (name) DO NOTHING;
