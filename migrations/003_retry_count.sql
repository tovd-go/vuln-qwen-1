-- 003_retry_count.sql: Add retry_count to scan_tasks
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS retry_count INTEGER DEFAULT 0;
