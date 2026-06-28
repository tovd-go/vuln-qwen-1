package toolkit

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/template"
	"time"

	"vuln-glm-1/internal/domain"
)

type Executor struct {
	registry       *domain.ParserRegistry
	binaryPaths    map[string]string
	templatesDir   string
	maxExecution   time.Duration
}

type ExecutionResult struct {
	Success        bool
	ExitCode       int
	Output         string
	OutputFilePath string
	ReportFiles    []string // paths to raw report files (HTML, TXT, etc.)
	Results        []domain.ParsedResult
	Duration       time.Duration
	Error          error
}

type ExecutionContext struct {
	Binary       string
	TargetsFile  string
	OutputFile   string
	WorkDir      string
	Timeout      int
	RateLimit    int
	Concurrency  int
	TemplatesDir string
	Domain       string
	Targets      string
	ExtraArgs    map[string]interface{}
	Ports        string
}

func NewExecutor(templatesDir string) *Executor {
	exec := &Executor{
		registry:     domain.NewParserRegistry(),
		binaryPaths:  make(map[string]string),
		templatesDir: templatesDir,
		maxExecution: 30 * time.Minute,
	}

	exec.registerBuiltinParsers()
	return exec
}

func (e *Executor) RegisterToolPath(name, path string) {
	e.binaryPaths[name] = path
}

func (e *Executor) GetToolPath(name string) string {
	if path, ok := e.binaryPaths[name]; ok {
		return path
	}
	return name
}

func (e *Executor) Execute(ctx context.Context, execCtx *domain.ToolExecution) (*ExecutionResult, error) {
	startTime := time.Now()

	workDir := filepath.Join(execCtx.WorkDir, execCtx.TaskID.String())
	if err := os.MkdirAll(workDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create work directory: %w", err)
	}

	targetsFile := filepath.Join(workDir, "targets.txt")
	outputFile := filepath.Join(workDir, "output.json")

	if err := e.writeTargetsFile(targetsFile, execCtx.Targets); err != nil {
		return nil, fmt.Errorf("failed to write targets file: %w", err)
	}

	templateCtx := e.buildTemplateContext(execCtx, workDir, targetsFile, outputFile)

	cmdStr, err := e.renderCommandTemplate(execCtx.Tool.ExecTemplate, templateCtx)
	if err != nil {
		return nil, fmt.Errorf("failed to render command template: %w", err)
	}

	if err := e.applyCustomArgs(&cmdStr, execCtx.CustomArgs); err != nil {
		return nil, fmt.Errorf("failed to apply custom args: %w", err)
	}

	result := &ExecutionResult{
		Duration: time.Since(startTime),
	}

	cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
	cmd.Dir = workDir
	cmd.Env = os.Environ()

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	log.Printf("[executor] Running: %s", cmdStr)
	err = cmd.Run()
	log.Printf("[executor] Exit code=%d stdout=%d bytes stderr=%d bytes", cmd.ProcessState.ExitCode(), stdout.Len(), stderr.Len())

	if output, err := os.ReadFile(outputFile); err == nil {
		result.Output = string(output)
		log.Printf("[executor] Read %d bytes from output file", len(output))
	} else {
		result.Output = stdout.String()
		log.Printf("[executor] Output file not found (%v), using stdout (%d bytes)", err, stdout.Len())
		if stderr.Len() > 0 {
			result.Output += "\n" + stderr.String()
		}
			// Write stdout as report when tool doesn't produce output file
			if stdout.Len() > 0 {
				os.WriteFile(filepath.Join(workDir, "stdout.txt"), stdout.Bytes(), 0644)
			}
	}

	if err != nil {
		result.Success = false
		result.Error = err
		if ctx.Err() == context.DeadlineExceeded || ctx.Err() == context.Canceled {
			result.Error = fmt.Errorf("execution timeout: %w", err)
		}
	} else {
		result.Success = true
	}

	if result.Output != "" {
		results, parseErr := e.ParseOutput(execCtx.Tool.OutputParser, []byte(result.Output))
		if parseErr != nil {
			result.Error = fmt.Errorf("parse error: %w", parseErr)
		} else {
			result.Results = results
		}
	}

	result.Duration = time.Since(startTime)
	result.OutputFilePath = outputFile

	// Collect report files (HTML, TXT, etc.) for upload
	if entries, err := os.ReadDir(workDir); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if name == "targets.txt" {
				continue
			}
			if strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".txt") || strings.HasSuffix(name, ".json") {
				result.ReportFiles = append(result.ReportFiles, filepath.Join(workDir, name))
			}
		}
	}

	return result, nil
}

func (e *Executor) ParseOutput(parserName string, raw []byte) ([]domain.ParsedResult, error) {
	if parserName == "" || parserName == "raw" {
		return []domain.ParsedResult{{Raw: string(raw), Source: "raw"}}, nil
	}

	return e.registry.Parse(parserName, raw)
}

func (e *Executor) RegisterParser(parser domain.ToolOutputParser) {
	e.registry.Register(parser)
}

func (e *Executor) writeTargetsFile(path string, targets []string) error {
	content := strings.Join(targets, "\n")
	return os.WriteFile(path, []byte(content), 0644)
}

func (e *Executor) buildTemplateContext(execCtx *domain.ToolExecution, workDir, targetsFile, outputFile string) *ExecutionContext {
	timeout := 300
	rateLimit := 150
	concurrency := 25

	if t, ok := execCtx.Tool.DefaultArgs["timeout"].(float64); ok {
		timeout = int(t)
	}
	if r, ok := execCtx.Tool.DefaultArgs["rate_limit"].(float64); ok {
		rateLimit = int(r)
	}
	if c, ok := execCtx.Tool.DefaultArgs["concurrency"].(float64); ok {
		concurrency = int(c)
	}

	domain := ""
	if len(execCtx.Targets) == 1 {
		domain = execCtx.Targets[0]
	}

	binaryPath := execCtx.BinaryPath
	if binaryPath == "" {
		binaryPath = e.GetToolPath(execCtx.Tool.Name)
	}

	ports := "1-65535"
	if p, ok := execCtx.Tool.DefaultArgs["ports"].(string); ok {
		ports = p
	}
	if p, ok := execCtx.CustomArgs["ports"].(string); ok {
		ports = p
	}

	return &ExecutionContext{
		Binary:       binaryPath,
		TargetsFile:  targetsFile,
		OutputFile:   outputFile,
		WorkDir:      workDir,
		Timeout:      timeout,
		RateLimit:    rateLimit,
		Concurrency:  concurrency,
		TemplatesDir: e.templatesDir,
		Domain:       domain,
		Targets:      strings.Join(execCtx.Targets, ","),
		ExtraArgs:    execCtx.CustomArgs,
		Ports:        ports,
	}
}

func (e *Executor) renderCommandTemplate(tmpl string, ctx *ExecutionContext) (string, error) {
	t, err := template.New("cmd").Parse(tmpl)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	if err := t.Execute(&buf, ctx); err != nil {
		return "", err
	}

	return buf.String(), nil
}

func (e *Executor) applyCustomArgs(cmdStr *string, customArgs map[string]interface{}) error {
	if len(customArgs) == 0 {
		return nil
	}

	args := []string{}
	for k, v := range customArgs {
		switch val := v.(type) {
		case string:
			args = append(args, fmt.Sprintf("%s=%s", k, val))
		case int, int64, float64:
			args = append(args, fmt.Sprintf("%s=%v", k, val))
		case bool:
			args = append(args, fmt.Sprintf("%s=%v", k, val))
		case []string:
			args = append(args, fmt.Sprintf("%s=%s", k, strings.Join(val, ",")))
		}
	}

	if len(args) > 0 {
		*cmdStr = strings.Replace(*cmdStr, "{{.ExtraArgs}}", strings.Join(args, " "), 1)
	}

	return nil
}

func (e *Executor) registerBuiltinParsers() {
	e.RegisterParser(&NucleiParser{})
	e.RegisterParser(&FScanParser{})
	e.RegisterParser(&XrayParser{})
	e.RegisterParser(&AfrogParser{})
	e.RegisterParser(&HTTPXParser{})
	e.RegisterParser(&SubfinderParser{})
	e.RegisterParser(&NaabuParser{})
	e.RegisterParser(&LinePerResultParser{})
}
