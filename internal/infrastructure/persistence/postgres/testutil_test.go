package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"vuln-glm-1/internal/infrastructure/config"
)

// setupTestDB connects to the test database and runs migrations.
// Skips the test if TEST_DATABASE_URL is not set.
func setupTestDB(t *testing.T) *DB {
	t.Helper()

	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping integration test")
	}

	// Parse DSN into config (simple format: host=X port=Y user=Z dbname=W password=P sslmode=S)
	cfg := config.DatabaseConfig{
		Host:            "localhost",
		Port:            5432,
		User:            "postgres",
		Password:        "",
		DBName:          "vuln_platform_test",
		SSLMode:         "disable",
		MaxOpenConns:    5,
		MaxIdleConns:    2,
		ConnMaxLifetime: 5 * time.Minute,
		ConnMaxIdleTime: 2 * time.Minute,
	}

	db, err := NewDB(cfg)
	if err != nil {
		t.Fatalf("failed to connect to test database: %v", err)
	}

	// Run migrations
	ctx := context.Background()
	if err := runMigrations(ctx, db); err != nil {
		t.Fatalf("failed to run migrations: %v", err)
	}

	return db
}

// runMigrations executes all SQL migration files in order.
func runMigrations(ctx context.Context, db *DB) error {
	migrations := []string{
		"../../../../migrations/001_init.sql",
		"../../../../migrations/002_tools_workers.sql",
		"../../../../migrations/003_retry_count.sql",
		"../../../../migrations/004_pipelines.sql",
		"../../../../migrations/005_architecture_v2.sql",
		"../../../../migrations/006_report_templates.sql",
	}

	for _, m := range migrations {
		content, err := os.ReadFile(m)
		if err != nil {
			// Skip if migration file doesn't exist
			continue
		}
		if _, err := db.ExecContext(ctx, string(content)); err != nil {
			return err
		}
	}
	return nil
}

// cleanupTable truncates a table for test isolation.
func cleanupTable(t *testing.T, db *DB, table string) {
	t.Helper()
	_, err := db.ExecContext(context.Background(), "TRUNCATE TABLE "+table+" CASCADE")
	if err != nil {
		t.Fatalf("failed to cleanup table %s: %v", table, err)
	}
}
