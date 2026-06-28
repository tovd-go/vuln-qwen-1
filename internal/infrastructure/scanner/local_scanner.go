package scanner

import (
	"context"
	"path/filepath"

	"vuln-glm-1/internal/domain"
	"vuln-glm-1/internal/toolkit"
)

type LocalScanner struct {
	executor *toolkit.Executor
}

func NewLocalScanner(toolsDir, templatesDir string) *LocalScanner {
	exec := toolkit.NewExecutor(templatesDir)

	toolPaths := map[string]string{
		"httpx":     filepath.Join(toolsDir, "httpx"),
		"subfinder": filepath.Join(toolsDir, "subfinder"),
		"naabu":     filepath.Join(toolsDir, "naabu"),
		"fscan":     filepath.Join(toolsDir, "fscan"),
		"xray":      filepath.Join(toolsDir, "xray"),
	}

	for name, path := range toolPaths {
		exec.RegisterToolPath(name, path)
	}

	return &LocalScanner{executor: exec}
}

func (s *LocalScanner) Execute(ctx context.Context, task *domain.ScanTask) (*toolkit.ExecutionResult, error) {
	tool := getTool(task.ToolName)
	if tool == nil {
		return nil, domain.ErrToolNotFound
	}

	execCtx := &domain.ToolExecution{
		TaskID:     task.ID,
		Tool:       tool,
		Targets:    task.Targets,
		WorkDir:    "/tmp/vuln-local-scanner",
		CustomArgs: task.Config.CustomArgs,
	}

	return s.executor.Execute(ctx, execCtx)
}

func getTool(name string) *domain.Tool {
	for _, tool := range domain.BuiltinTools {
		if tool.Name == name {
			return tool
		}
	}
	return nil
}
