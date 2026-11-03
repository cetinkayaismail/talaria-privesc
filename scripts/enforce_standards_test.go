package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestT3_2_12_CheckGoMod(t *testing.T) {
	t.Run("valid_zero_require", func(t *testing.T) {
		tmpDir := t.TempDir()
		modPath := filepath.Join(tmpDir, "go.mod")
		content := "module talaria\n\ngo 1.22\n"
		if err := os.WriteFile(modPath, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write test go.mod: %v", err)
		}

		if err := checkGoMod(modPath); err != nil {
			t.Fatalf("expected valid go.mod with 0 require to pass, got: %v", err)
		}
	})

	t.Run("invalid_with_require", func(t *testing.T) {
		tmpDir := t.TempDir()
		modPath := filepath.Join(tmpDir, "go.mod")
		content := "module talaria\n\ngo 1.22\n\nrequire github.com/spf13/cobra v1.8.0\n"
		if err := os.WriteFile(modPath, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write test go.mod: %v", err)
		}

		err := checkGoMod(modPath)
		if err == nil {
			t.Fatalf("expected go.mod with require to fail, got nil error")
		}
		if !strings.Contains(err.Error(), "external dependency detected") {
			t.Fatalf("expected error message to contain 'external dependency detected', got: %v", err)
		}
	})

	t.Run("repo_go_mod", func(t *testing.T) {
		repoMod := filepath.Join("..", "go.mod")
		if err := checkGoMod(repoMod); err != nil {
			t.Fatalf("expected repo go.mod to pass checkGoMod, got: %v", err)
		}
	})

	t.Run("missing_file", func(t *testing.T) {
		if err := checkGoMod("nonexistent_go.mod"); err == nil {
			t.Fatalf("expected error for nonexistent file, got nil")
		}
	})
}

func TestT3_2_12_IsAllowedImport(t *testing.T) {
	tests := []struct {
		name       string
		importPath string
		allowed    bool
	}{
		// Standard library root packages
		{"stdlib_fmt", "fmt", true},
		{"stdlib_os", "os", true},
		{"stdlib_io", "io", true},
		{"stdlib_sync", "sync", true},
		{"stdlib_time", "time", true},
		{"stdlib_strings", "strings", true},
		{"stdlib_testing", "testing", true},

		// Standard library subpackages
		{"stdlib_crypto_sha256", "crypto/sha256", true},
		{"stdlib_path_filepath", "path/filepath", true},
		{"stdlib_net_http", "net/http", true},
		{"stdlib_archive_tar", "archive/tar", true},
		{"stdlib_encoding_json", "encoding/json", true},

		// Internal project packages
		{"talaria_core", "talaria/core", true},
		{"talaria_cmd", "talaria/cmd", true},
		{"talaria_models", "talaria/models", true},
		{"talaria_scanners", "talaria/scanners", true},
		{"talaria_internal_walkpool", "talaria/internal/walkpool", true},

		// Prohibited CGO
		{"cgo_prohibited", "C", false},

		// Prohibited third-party dependencies
		{"third_party_github", "github.com/spf13/cobra", false},
		{"third_party_golang_org", "golang.org/x/sys/unix", false},
		{"third_party_gopkg", "gopkg.in/yaml.v3", false},
		{"third_party_random", "evil.corp/payload", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isAllowedImport(tt.importPath)
			if got != tt.allowed {
				t.Errorf("isAllowedImport(%q) = %v; want %v", tt.importPath, got, tt.allowed)
			}
		})
	}
}

func TestCurrentRepositoryGate(t *testing.T) {
	repoRoot := ".."

	// Verify go.mod
	if err := checkGoMod(filepath.Join(repoRoot, "go.mod")); err != nil {
		t.Fatalf("checkGoMod failed on repository root: %v", err)
	}

	// Verify package AST audits
	fileCount, failures := auditPackages(repoRoot, defaultPackages)
	if fileCount == 0 {
		t.Fatalf("expected auditPackages to find files, found 0")
	}
	if len(failures) > 0 {
		t.Fatalf("expected 0 audit failures on repository, got %d: %v", len(failures), failures)
	}

	// Verify test suite presence
	missingSuites := checkTestSuites(repoRoot, defaultTestSuites)
	if len(missingSuites) > 0 {
		t.Fatalf("missing required test suites: %v", missingSuites)
	}
}

func TestAuditFileImports(t *testing.T) {
	fset := token.NewFileSet()

	t.Run("cgo_import_detected", func(t *testing.T) {
		src := `package test
import "C"
`
		node, err := parser.ParseFile(fset, "dummy.go", src, 0)
		if err != nil {
			t.Fatalf("failed to parse: %v", err)
		}
		fails := auditFileImports(node, "scanners", "dummy.go")
		if len(fails) != 1 || !strings.Contains(fails[0], "[CGO-BAN]") {
			t.Fatalf("expected [CGO-BAN] failure, got: %v", fails)
		}
	})

	t.Run("external_dependency_detected", func(t *testing.T) {
		src := `package test
import "github.com/stretchr/testify/assert"
`
		node, err := parser.ParseFile(fset, "dummy.go", src, 0)
		if err != nil {
			t.Fatalf("failed to parse: %v", err)
		}
		fails := auditFileImports(node, "scanners", "dummy.go")
		if len(fails) != 1 || !strings.Contains(fails[0], "[EXTERNAL-DEP]") {
			t.Fatalf("expected [EXTERNAL-DEP] failure, got: %v", fails)
		}
	})

	t.Run("models_exec_leak_detected", func(t *testing.T) {
		src := `package models
import "os/exec"
`
		node, err := parser.ParseFile(fset, "models/model.go", src, 0)
		if err != nil {
			t.Fatalf("failed to parse: %v", err)
		}
		fails := auditFileImports(node, "models", "models/model.go")
		if len(fails) != 1 || !strings.Contains(fails[0], "[EXEC-LEAK]") {
			t.Fatalf("expected [EXEC-LEAK] failure, got: %v", fails)
		}
	})

	t.Run("scanners_exec_allowed_import", func(t *testing.T) {
		src := `package scanners
import "os/exec"
`
		node, err := parser.ParseFile(fset, "scanners/suid.go", src, 0)
		if err != nil {
			t.Fatalf("failed to parse: %v", err)
		}
		fails := auditFileImports(node, "scanners", "scanners/suid.go")
		if len(fails) != 0 {
			t.Fatalf("expected 0 failures for exec import in scanners, got: %v", fails)
		}
	})
}

func TestAuditFileSecurityAST(t *testing.T) {
	fset := token.NewFileSet()

	t.Run("zero_mutation_in_scanners", func(t *testing.T) {
		src := `package scanners
import "os"
func run() {
	os.Create("/tmp/foo")
}
`
		node, err := parser.ParseFile(fset, "scanners/scan.go", src, 0)
		if err != nil {
			t.Fatalf("failed to parse: %v", err)
		}
		fails := auditFileSecurityAST(fset, node, "scanners", "scanners/scan.go")
		if len(fails) != 1 || !strings.Contains(fails[0], "[ZERO-MUTATION]") {
			t.Fatalf("expected [ZERO-MUTATION] failure, got: %v", fails)
		}
	})

	t.Run("uncontexted_exec_in_scanners", func(t *testing.T) {
		src := `package scanners
import "os/exec"
func run() {
	exec.Command("whoami")
}
`
		node, err := parser.ParseFile(fset, "scanners/scan.go", src, 0)
		if err != nil {
			t.Fatalf("failed to parse: %v", err)
		}
		fails := auditFileSecurityAST(fset, node, "scanners", "scanners/scan.go")
		if len(fails) != 1 || !strings.Contains(fails[0], "[SAFE-EXEC]") {
			t.Fatalf("expected [SAFE-EXEC] failure, got: %v", fails)
		}
	})

	t.Run("safe_exec_with_context_allowed", func(t *testing.T) {
		src := `package scanners
import "os/exec"
func run() {
	exec.CommandContext(nil, "whoami")
}
`
		node, err := parser.ParseFile(fset, "scanners/scan.go", src, 0)
		if err != nil {
			t.Fatalf("failed to parse: %v", err)
		}
		fails := auditFileSecurityAST(fset, node, "scanners", "scanners/scan.go")
		if len(fails) != 0 {
			t.Fatalf("expected 0 failures for CommandContext, got: %v", fails)
		}
	})
}

func TestPrintGateReport(t *testing.T) {
	if code := printGateReport(nil); code != 0 {
		t.Fatalf("expected 0 on nil failures, got %d", code)
	}
	if code := printGateReport([]string{"sample failure"}); code != 1 {
		t.Fatalf("expected 1 on failures, got %d", code)
	}
}
