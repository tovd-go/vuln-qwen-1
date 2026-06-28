package domain

import (
	"time"

	"github.com/google/uuid"
)

type ToolCategory string

const (
	ToolCategoryScanner     ToolCategory = "scanner"
	ToolCategoryEnumerator  ToolCategory = "enumerator"
	ToolCategoryFingerprint ToolCategory = "fingerprint"
	ToolCategoryExploit     ToolCategory = "exploit"
	ToolCategoryCustom      ToolCategory = "custom"
)

type ToolOutputType string

const (
	OutputTypeJSON ToolOutputType = "json"
	OutputTypeCSV  ToolOutputType = "csv"
	OutputTypeTXT  ToolOutputType = "txt"
	OutputTypeXML  ToolOutputType = "xml"
)

type Tool struct {
	ID           uuid.UUID             `json:"id" db:"id"`
	Name         string                `json:"name" db:"name"`
	DisplayName  string                `json:"display_name" db:"display_name"`
	Category     ToolCategory          `json:"category" db:"category"`
	ExecTemplate string                `json:"exec_template" db:"exec_template"`
	OutputType   ToolOutputType        `json:"output_type" db:"output_type"`
	OutputParser string                `json:"output_parser" db:"output_parser"`
	DefaultArgs  map[string]interface{} `json:"default_args" db:"default_args"`
	Description  string                `json:"description" db:"description"`
	Version      string                `json:"version" db:"version"`
	IsBuiltin    bool                  `json:"is_builtin" db:"is_builtin"`
	Enabled      bool                  `json:"enabled" db:"enabled"`
	CreatedAt    time.Time             `json:"created_at" db:"created_at"`
	UpdatedAt    time.Time             `json:"updated_at" db:"updated_at"`
}

type ToolExecution struct {
	TaskID      uuid.UUID
	Tool        *Tool
	Targets     []string
	BinaryPath  string
	WorkDir     string
	OutputFile  string
	TargetsFile string
	CustomArgs  map[string]interface{}
}

var BuiltinTools = []*Tool{
	{
		ID:           uuid.MustParse("00000000-0000-0000-0000-000000000001"),
		Name:         "nuclei",
		DisplayName:  "Nuclei",
		Category:     ToolCategoryScanner,
		ExecTemplate: "{{.Binary}} -l {{.TargetsFile}} -jsonl -o {{.OutputFile}} -rl {{.RateLimit}} -c {{.Concurrency}} -timeout {{.Timeout}} -silent",
		OutputType:   OutputTypeJSON,
		OutputParser: "nuclei",
		DefaultArgs: map[string]interface{}{
			"timeout":     300,
			"rate_limit":  150,
			"concurrency": 25,
		},
		Description: "Fast and customizable vulnerability scanner based on templates",
		Version:     "3.0.0",
		IsBuiltin:   true,
		Enabled:     false,
	},
	{
		ID:           uuid.MustParse("00000000-0000-0000-0000-000000000005"),
		Name:         "fscan",
		DisplayName:  "FScan",
		Category:     ToolCategoryScanner,
		ExecTemplate: "{{.Binary}} -hf {{.TargetsFile}} -o {{.OutputFile}} -p {{.Ports}}",
		OutputType:   OutputTypeTXT,
		OutputParser: "fscan",
		DefaultArgs: map[string]interface{}{
			"ports": "21,22,23,80,110,143,443,445,993,995,1433,1521,2049,3306,3389,5432,5900,5985,6379,8080,8443,9200,9300,11211,27017",
		},
		Description: "Intranet comprehensive scanning tool",
		Version:     "1.8.0",
		IsBuiltin:   true,
		Enabled:     true,
	},
	{
		ID:           uuid.MustParse("00000000-0000-0000-0000-000000000006"),
		Name:         "xray",
		DisplayName:  "Xray",
		Category:     ToolCategoryScanner,
		ExecTemplate: "{{.Binary}} webscan --url {{.Targets}} --html-output {{.OutputFile}}.html --json-output {{.OutputFile}} --max-concurrency 100",
		OutputType:   OutputTypeJSON,
		OutputParser: "xray",
		DefaultArgs: map[string]interface{}{
			"timeout": 300,
		},
		Description: "Security assessment tool by chaitin",
		Version:     "1.9.0",
		IsBuiltin:   true,
		Enabled:     false,
	},
	{
		ID:           uuid.MustParse("00000000-0000-0000-0000-000000000007"),
		Name:         "afrog",
		DisplayName:  "Afrog",
		Category:     ToolCategoryExploit,
		ExecTemplate: "{{.Binary}} -T {{.TargetsFile}} -o {{.OutputFile}}.html -ja {{.OutputFile}} -silent",
		OutputType:   OutputTypeJSON,
		OutputParser: "afrog",
		DefaultArgs: map[string]interface{}{
			"timeout": 300,
		},
		Description: "Vulnerability scanning and exploitation tool",
		Version:     "3.5.2",
		IsBuiltin:   true,
		Enabled:     true,
	},
}
