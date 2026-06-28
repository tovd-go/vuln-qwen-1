package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	"github.com/google/uuid"

	"vuln-glm-1/internal/domain"
)

type toolRepository struct {
	db *DB
}

func NewToolRepository(db *DB) domain.ToolRepository {
	return &toolRepository{db: db}
}

func (r *toolRepository) Create(ctx context.Context, tool *domain.Tool) error {
	argsJSON, err := json.Marshal(tool.DefaultArgs)
	if err != nil {
		return fmt.Errorf("marshal default_args: %w", err)
	}

	query := `
		INSERT INTO tools (id, name, display_name, category, exec_template, output_type,
			output_parser, default_args, description, version, is_builtin, enabled, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (name) DO NOTHING
	`

	_, err = r.db.ExecContext(ctx, query,
		tool.ID, tool.Name, tool.DisplayName, tool.Category, tool.ExecTemplate,
		tool.OutputType, tool.OutputParser, argsJSON, tool.Description, tool.Version,
		tool.IsBuiltin, tool.Enabled, tool.CreatedAt, tool.UpdatedAt)

	return err
}

func (r *toolRepository) Update(ctx context.Context, tool *domain.Tool) error {
	argsJSON, err := json.Marshal(tool.DefaultArgs)
	if err != nil {
		return fmt.Errorf("marshal default_args: %w", err)
	}

	query := `
		UPDATE tools
		SET display_name = $2, category = $3, exec_template = $4, output_type = $5,
			output_parser = $6, default_args = $7, description = $8, version = $9,
			enabled = $10, updated_at = $11
		WHERE id = $1
	`

	_, err = r.db.ExecContext(ctx, query,
		tool.ID, tool.DisplayName, tool.Category, tool.ExecTemplate, tool.OutputType,
		tool.OutputParser, argsJSON, tool.Description, tool.Version,
		tool.Enabled, tool.UpdatedAt)

	return err
}

func (r *toolRepository) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM tools WHERE id = $1", id)
	return err
}

func (r *toolRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.Tool, error) {
	return r.scanToolRow(ctx, r.db.QueryRowxContext(ctx, "SELECT * FROM tools WHERE id = $1", id))
}

func (r *toolRepository) GetByName(ctx context.Context, name string) (*domain.Tool, error) {
	return r.scanToolRow(ctx, r.db.QueryRowxContext(ctx, "SELECT * FROM tools WHERE name = $1", name))
}

func (r *toolRepository) List(ctx context.Context) ([]*domain.Tool, error) {
	rows, err := r.db.QueryxContext(ctx, "SELECT * FROM tools ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tools []*domain.Tool
	for rows.Next() {
		tool, err := r.scanToolRow(ctx, rows)
		if err != nil {
			return nil, err
		}
		tools = append(tools, tool)
	}

	return tools, nil
}

func (r *toolRepository) InitializeBuiltin(ctx context.Context) error {
	for _, tool := range domain.BuiltinTools {
		argsJSON, err := json.Marshal(tool.DefaultArgs)
		if err != nil {
			return fmt.Errorf("marshal default_args for tool %s: %w", tool.Name, err)
		}

		query := `
			INSERT INTO tools (id, name, display_name, category, exec_template, output_type,
				output_parser, default_args, description, version, is_builtin, enabled, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
			ON CONFLICT (name) DO UPDATE SET
				exec_template = EXCLUDED.exec_template,
				output_parser = EXCLUDED.output_parser,
				default_args = EXCLUDED.default_args,
				version = EXCLUDED.version,
				enabled = EXCLUDED.enabled
		`

		_, err = r.db.ExecContext(ctx, query,
			tool.ID, tool.Name, tool.DisplayName, tool.Category, tool.ExecTemplate,
			tool.OutputType, tool.OutputParser, argsJSON, tool.Description, tool.Version,
			tool.IsBuiltin, tool.Enabled, tool.CreatedAt, tool.UpdatedAt)

		if err != nil {
			return err
		}
	}

	// Disable any non-builtin tools that may have been added via API
	_, err := r.db.ExecContext(ctx, `UPDATE tools SET enabled = false WHERE is_builtin = false`)
	if err != nil {
		log.Printf("WARNING: failed to disable non-builtin tools: %v", err)
	}

	return nil
}

func (r *toolRepository) scanToolRow(ctx context.Context, row scanner) (*domain.Tool, error) {
	var tool domain.Tool
	var argsJSON []byte

	err := row.Scan(
		&tool.ID, &tool.Name, &tool.DisplayName, &tool.Category, &tool.ExecTemplate,
		&tool.OutputType, &tool.OutputParser, &argsJSON, &tool.Description, &tool.Version,
		&tool.IsBuiltin, &tool.Enabled, &tool.CreatedAt, &tool.UpdatedAt,
	)

	if err != nil {
		return nil, err
	}

	if len(argsJSON) > 0 {
		if err := json.Unmarshal(argsJSON, &tool.DefaultArgs); err != nil {
			return nil, fmt.Errorf("unmarshal default_args: %w", err)
		}
	}

	return &tool, nil
}

