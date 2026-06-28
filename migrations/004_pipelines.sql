-- Scan Pipelines
CREATE TABLE IF NOT EXISTS scan_pipelines (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    status VARCHAR(50) DEFAULT 'pending',
    input_type VARCHAR(50) NOT NULL,
    input_targets TEXT[] NOT NULL,
    stages JSONB DEFAULT '[]',
    config JSONB DEFAULT '{}',
    current_stage INTEGER DEFAULT 0,
    error_message TEXT,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_pipelines_tenant ON scan_pipelines(tenant_id);
CREATE INDEX IF NOT EXISTS idx_pipelines_status ON scan_pipelines(status);

-- Add pipeline columns to scan_tasks
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS pipeline_id UUID REFERENCES scan_pipelines(id) ON DELETE SET NULL;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS pipeline_stage INTEGER;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS target_source VARCHAR(100) DEFAULT 'manual';

CREATE INDEX IF NOT EXISTS idx_tasks_pipeline ON scan_tasks(pipeline_id);
