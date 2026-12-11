package main

import (
	"fmt"
	"go/ast"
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

func parseFixtureAST(t *testing.T, relPath string) (*token.FileSet, *ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	node, err := parser.ParseFile(fset, relPath, nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("failed to parse fixture %s: %v", relPath, err)
	}
	return fset, node
}

func TestT3_2_1_FunctionExactly80Lines(t *testing.T) {
	fixture := filepath.Join("testdata", "exact80.go")
	fset, node := parseFixtureAST(t, fixture)
	spans := collectFileFuncSpans(fset, node, fixture)
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Lines != 80 {
		t.Fatalf("expected exactly 80 lines, got %d", spans[0].Lines)
	}
	fails := evaluateFunctionLengths(spans, nil, maxFunctionLines)
	if len(fails) != 0 {
		t.Fatalf("expected 0 failures for exactly 80-line function, got: %v", fails)
	}
}

func TestT3_2_2_Function81Lines(t *testing.T) {
	fixture := filepath.Join("testdata", "over81.go")
	fset, node := parseFixtureAST(t, fixture)
	spans := collectFileFuncSpans(fset, node, fixture)
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Lines != 81 {
		t.Fatalf("expected exactly 81 lines, got %d", spans[0].Lines)
	}
	fails := evaluateFunctionLengths(spans, nil, maxFunctionLines)
	if len(fails) != 1 {
		t.Fatalf("expected 1 failure for 81-line function, got: %v", fails)
	}
	expectedSub := "[FUNC-LENGTH] testdata/over81.go:3 Exactly81Lines is 81 lines (max 80)"
	if !strings.Contains(fails[0], expectedSub) {
		t.Fatalf("expected error containing %q, got %q", expectedSub, fails[0])
	}
}

func TestT3_2_3_MethodWithReceiverOver80Lines(t *testing.T) {
	fixture := filepath.Join("testdata", "method_receiver.go")
	fset, node := parseFixtureAST(t, fixture)
	spans := collectFileFuncSpans(fset, node, fixture)
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Name != "(ReceiverWorker).OversizedMethod" {
		t.Fatalf("expected formatted receiver name '(ReceiverWorker).OversizedMethod', got %q", spans[0].Name)
	}
	if spans[0].Lines <= maxFunctionLines {
		t.Fatalf("expected > 80 lines, got %d", spans[0].Lines)
	}
	fails := evaluateFunctionLengths(spans, nil, maxFunctionLines)
	if len(fails) != 1 || !strings.Contains(fails[0], "(ReceiverWorker).OversizedMethod") {
		t.Fatalf("expected receiver failure for (ReceiverWorker).OversizedMethod, got: %v", fails)
	}
}

func TestT3_2_4_GenericFunctionOver80Lines(t *testing.T) {
	fixture := filepath.Join("testdata", "generic_func.go")
	fset, node := parseFixtureAST(t, fixture)
	spans := collectFileFuncSpans(fset, node, fixture)
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Name != "GenericOversized" {
		t.Fatalf("expected name 'GenericOversized', got %q", spans[0].Name)
	}
	if spans[0].Lines <= maxFunctionLines {
		t.Fatalf("expected > 80 lines, got %d", spans[0].Lines)
	}
	fails := evaluateFunctionLengths(spans, nil, maxFunctionLines)
	if len(fails) != 1 || !strings.Contains(fails[0], "GenericOversized") {
		t.Fatalf("expected generic func failure, got: %v", fails)
	}
}

func TestT3_2_5_Closure90LinesIn100LineParent(t *testing.T) {
	fixture := filepath.Join("testdata", "closure.go")
	fset, node := parseFixtureAST(t, fixture)
	spans := collectFileFuncSpans(fset, node, fixture)
	if len(spans) != 2 {
		t.Fatalf("expected 2 spans (parent + closure), got %d: %+v", len(spans), spans)
	}

	var parent, closure *funcSpan
	for i := range spans {
		if spans[i].IsClosure {
			closure = &spans[i]
		} else {
			parent = &spans[i]
		}
	}
	if parent == nil || closure == nil {
		t.Fatalf("expected both parent and closure spans, got parent=%v closure=%v", parent, closure)
	}
	if parent.Lines != 100 {
		t.Fatalf("expected parent 100 lines, got %d", parent.Lines)
	}
	if closure.Lines != 90 {
		t.Fatalf("expected closure 90 lines, got %d", closure.Lines)
	}
	if !strings.HasPrefix(closure.Name, "ParentWithClosure$func") {
		t.Fatalf("expected closure name to have prefix 'ParentWithClosure$func', got %q", closure.Name)
	}

	fails := evaluateFunctionLengths(spans, nil, maxFunctionLines)
	if len(fails) != 2 {
		t.Fatalf("expected 2 failures (both parent and closure reported), got %d: %v", len(fails), fails)
	}
	if !strings.Contains(fails[0], "ParentWithClosure") || !strings.Contains(fails[1], "ParentWithClosure$func") {
		t.Fatalf("expected failures for both parent and closure, got: %v", fails)
	}
}

func TestT3_2_6_OversizedFunctionInTestFileIgnored(t *testing.T) {
	fixture := filepath.Join("testdata", "ignored_test.go")
	fset, node := parseFixtureAST(t, fixture)
	spans := collectFileFuncSpans(fset, node, fixture)
	if len(spans) != 0 {
		t.Fatalf("expected 0 spans for _test.go file, got %d", len(spans))
	}
	fails := evaluateFunctionLengths(spans, nil, maxFunctionLines)
	if len(fails) != 0 {
		t.Fatalf("expected 0 failures for ignored _test.go file, got: %v", fails)
	}
}

func TestT3_2_7_BaselinedFunctionPassesAndFlaggedWhenFixed(t *testing.T) {
	fixture := filepath.Join("testdata", "baselined.go")
	fset, node := parseFixtureAST(t, fixture)
	spans := collectFileFuncSpans(fset, node, fixture)
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	key := spans[0].Key()
	lines := spans[0].Lines

	// 1. Oversized function listed in baseline passes
	baseline := map[string]int{key: lines}
	fails := evaluateFunctionLengths(spans, baseline, maxFunctionLines)
	if len(fails) != 0 {
		t.Fatalf("expected baselined function to pass with 0 failures, got: %v", fails)
	}

	// 2. Once fixed (<= 80 lines), flagged "baseline entry ... can be removed"
	fixedSpans := []funcSpan{{
		File:      spans[0].File,
		Name:      spans[0].Name,
		StartLine: spans[0].StartLine,
		EndLine:   spans[0].StartLine + 40,
		Lines:     41,
	}}
	fixedFails := evaluateFunctionLengths(fixedSpans, baseline, maxFunctionLines)
	if len(fixedFails) != 1 {
		t.Fatalf("expected 1 failure for stale baseline entry, got %d: %v", len(fixedFails), fixedFails)
	}
	if !strings.Contains(fixedFails[0], "[STALE-BASELINE]") || !strings.Contains(fixedFails[0], "can be removed") {
		t.Fatalf("expected stale baseline error with 'can be removed', got: %v", fixedFails[0])
	}

	// 3. Completely removed function also flagged as stale baseline entry
	emptyFails := evaluateFunctionLengths(nil, baseline, maxFunctionLines)
	if len(emptyFails) != 1 || !strings.Contains(emptyFails[0], "[STALE-BASELINE]") {
		t.Fatalf("expected stale baseline failure when function removed, got: %v", emptyFails)
	}
}

func TestT3_2_8_BaselinedFunctionGrowthFails(t *testing.T) {
	fixture := filepath.Join("testdata", "baselined.go")
	fset, node := parseFixtureAST(t, fixture)
	spans := collectFileFuncSpans(fset, node, fixture)
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	key := spans[0].Key()
	lines := spans[0].Lines

	// Baseline allowed lines - 1 (simulating growth by 1 line)
	baseline := map[string]int{key: lines - 1}
	fails := evaluateFunctionLengths(spans, baseline, maxFunctionLines)
	if len(fails) != 1 {
		t.Fatalf("expected 1 failure on growth, got %d: %v", len(fails), fails)
	}
	if !strings.Contains(fails[0], "[FUNC-GROWTH]") {
		t.Fatalf("expected [FUNC-GROWTH] failure, got: %v", fails[0])
	}
	expectedMsg := fmt.Sprintf("grew from baseline %d lines to %d lines", lines-1, lines)
	if !strings.Contains(fails[0], expectedMsg) {
		t.Fatalf("expected %q in failure message, got %q", expectedMsg, fails[0])
	}
}

func TestT3_2_9_ModelsImportingForbiddenPackagesFails(t *testing.T) {
	fset := token.NewFileSet()

	// 1. Fixture testdata/pkg_models_bad.go audited as package "models"
	badFixture := filepath.Join("testdata", "pkg_models_bad.go")
	fails := auditGoFile(fset, "models", badFixture)
	if len(fails) != 3 {
		t.Fatalf("expected 3 failures for models importing scanners, core, cmd, got %d: %v", len(fails), fails)
	}

	expectedPackages := []string{"talaria/scanners", "talaria/core", "talaria/cmd"}
	for _, expectedPkg := range expectedPackages {
		found := false
		for _, f := range fails {
			if strings.Contains(f, "[PKG-BOUNDARY]") &&
				strings.Contains(f, "(package models)") &&
				strings.Contains(f, "imports forbidden package "+expectedPkg) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected failure for importing %s, got failures: %v", expectedPkg, fails)
		}
	}

	// 2. Subpackages under forbidden trees should also fail
	srcSub := `package models
import (
	_ "talaria/scanners/network"
	_ "talaria/core/engine"
	_ "talaria/cmd/cli"
)
`
	nodeSub, err := parser.ParseFile(fset, "models/sub.go", srcSub, 0)
	if err != nil {
		t.Fatalf("failed to parse subpkg test: %v", err)
	}
	subFails := auditFileImports(nodeSub, "models", "models/sub.go")
	if len(subFails) != 3 {
		t.Fatalf("expected 3 failures for models importing subpackages, got %d: %v", len(subFails), subFails)
	}
	for _, f := range subFails {
		if !strings.Contains(f, "[PKG-BOUNDARY]") {
			t.Errorf("expected [PKG-BOUNDARY] failure, got: %s", f)
		}
	}

	// 3. _test.go file in models is ignored by package boundary check
	testFixture := filepath.Join("testdata", "pkg_models_test.go")
	testFails := auditGoFile(fset, "models", testFixture)
	if len(testFails) != 0 {
		t.Fatalf("expected 0 failures for _test.go file in models (ignored by boundary check), got %d: %v", len(testFails), testFails)
	}
}

func TestT3_2_10_ScannersAndCoreForbiddenImportsFail(t *testing.T) {
	fset := token.NewFileSet()

	// 1. scanners importing core or cmd fails
	scannersFixture := filepath.Join("testdata", "pkg_scanners_bad.go")
	scannersFails := auditGoFile(fset, "scanners", scannersFixture)
	if len(scannersFails) != 2 {
		t.Fatalf("expected 2 failures for scanners importing core and cmd, got %d: %v", len(scannersFails), scannersFails)
	}
	for _, forbidden := range []string{"talaria/core", "talaria/cmd"} {
		found := false
		for _, f := range scannersFails {
			if strings.Contains(f, "[PKG-BOUNDARY]") &&
				strings.Contains(f, "(package scanners)") &&
				strings.Contains(f, "imports forbidden package "+forbidden) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected scanners failure for %s, got: %v", forbidden, scannersFails)
		}
	}

	// 2. core importing cmd fails
	coreFixture := filepath.Join("testdata", "pkg_core_bad.go")
	coreFails := auditGoFile(fset, "core", coreFixture)
	if len(coreFails) != 1 {
		t.Fatalf("expected 1 failure for core importing cmd, got %d: %v", len(coreFails), coreFails)
	}
	if !strings.Contains(coreFails[0], "[PKG-BOUNDARY]") ||
		!strings.Contains(coreFails[0], "(package core)") ||
		!strings.Contains(coreFails[0], "imports forbidden package talaria/cmd") {
		t.Fatalf("unexpected core failure message: %s", coreFails[0])
	}
}

func TestT3_2_11_AllowedPackageImportDirectionsPass(t *testing.T) {
	fset := token.NewFileSet()

	// 1. cmd -> talaria/core, talaria/scanners, talaria/models
	cmdFixture := filepath.Join("testdata", "pkg_allowed_cmd.go")
	cmdFails := auditGoFile(fset, "cmd", cmdFixture)
	if len(cmdFails) != 0 {
		t.Errorf("expected 0 failures for cmd allowed imports, got: %v", cmdFails)
	}

	// 2. scanners -> talaria/models, talaria/internal/walkpool
	scannersFixture := filepath.Join("testdata", "pkg_allowed_scanners.go")
	scannersFails := auditGoFile(fset, "scanners", scannersFixture)
	if len(scannersFails) != 0 {
		t.Errorf("expected 0 failures for scanners allowed imports, got: %v", scannersFails)
	}

	// 3. core -> talaria/scanners, talaria/models
	coreFixture := filepath.Join("testdata", "pkg_allowed_core.go")
	coreFails := auditGoFile(fset, "core", coreFixture)
	if len(coreFails) != 0 {
		t.Errorf("expected 0 failures for core allowed imports, got: %v", coreFails)
	}
}

func TestT3_2_13_SyntaxErrorGoFileFails(t *testing.T) {
	fixture := filepath.Join("testdata", "syntax_error.go.txt")
	fset := token.NewFileSet()
	fails := auditGoFile(fset, "testdata", fixture)
	if len(fails) == 0 {
		t.Fatalf("expected syntax error failures, got 0")
	}
	if !strings.Contains(fails[0], "[PARSE-ERROR]") {
		t.Fatalf("expected [PARSE-ERROR] failure, got: %v", fails[0])
	}
	exitCode := printGateReport(fails)
	if exitCode == 0 {
		t.Fatalf("expected non-zero exit code for syntax error file, got 0")
	}
}

func TestParseLengthBaseline(t *testing.T) {
	baselinePath := "length_baseline.txt"
	entries, err := parseLengthBaseline(baselinePath)
	if err != nil {
		t.Fatalf("failed to parse %s: %v", baselinePath, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected empty baseline after M14 strict gate, got %d entries", len(entries))
	}

	tmpDir := t.TempDir()

	// Test valid baseline entry parsing
	validFile := filepath.Join(tmpDir, "valid.txt")
	if err := os.WriteFile(validFile, []byte("# comment\nscanners/foo.go:Bar 95\n"), 0600); err != nil {
		t.Fatalf("failed to write valid baseline: %v", err)
	}
	parsed, err := parseLengthBaseline(validFile)
	if err != nil {
		t.Fatalf("failed to parse valid baseline: %v", err)
	}
	if got := parsed["scanners/foo.go:Bar"]; got != 95 {
		t.Fatalf("expected entry scanners/foo.go:Bar=95, got %d", got)
	}

	// Test invalid entry format
	badFile := filepath.Join(tmpDir, "bad.txt")
	if err := os.WriteFile(badFile, []byte("invalid_line\n"), 0600); err != nil {
		t.Fatalf("failed to write bad baseline: %v", err)
	}
	if _, err := parseLengthBaseline(badFile); err == nil {
		t.Fatalf("expected error for malformed baseline file, got nil")
	}

	// Test duplicate key
	dupFile := filepath.Join(tmpDir, "dup.txt")
	if err := os.WriteFile(dupFile, []byte("file.go:Func 90\nfile.go:Func 95\n"), 0600); err != nil {
		t.Fatalf("failed to write dup baseline: %v", err)
	}
	if _, err := parseLengthBaseline(dupFile); err == nil {
		t.Fatalf("expected error for duplicate baseline key, got nil")
	}
}

func TestT3_2_14_GateOnCurrentRepoPassesWithBaseline(t *testing.T) {
	repoRoot := ".."

	// 1. Verify go.mod has 0 external dependencies
	if err := checkGoMod(filepath.Join(repoRoot, "go.mod")); err != nil {
		t.Fatalf("checkGoMod failed on repository root: %v", err)
	}

	// 2. AST inspection across packages
	fileCount, astFailures := auditPackages(repoRoot, defaultPackages)
	if fileCount == 0 {
		t.Fatalf("expected auditPackages to find files, found 0")
	}
	if len(astFailures) > 0 {
		t.Fatalf("expected 0 AST audit failures on repository, got %d: %v", len(astFailures), astFailures)
	}

	// 3. Test suites presence check
	missingSuites := checkTestSuites(repoRoot, defaultTestSuites)
	if len(missingSuites) > 0 {
		t.Fatalf("missing required test suites: %v", missingSuites)
	}

	// 4. Function-length gate with shrink-only baseline allowlist
	baselineRelPath := filepath.Join("scripts", "length_baseline.txt")
	funcCount, lenFailures := checkRepoFunctionLengths(repoRoot, defaultPackages, baselineRelPath)
	if funcCount == 0 {
		t.Fatalf("expected checkRepoFunctionLengths to find functions, found 0")
	}
	if len(lenFailures) > 0 {
		t.Fatalf("expected 0 function-length failures on repository with baseline, got %d: %v", len(lenFailures), lenFailures)
	}

	// 5. Verify scripts/enforce_standards.go itself has 0 functions > 80 lines
	standardsScript := filepath.Join(repoRoot, "scripts", "enforce_standards.go")
	fset, node := parseFixtureAST(t, standardsScript)
	spans := collectFileFuncSpans(fset, node, "scripts/enforce_standards.go")
	if len(spans) == 0 {
		t.Fatalf("expected function spans from %s, found 0", standardsScript)
	}
	for _, span := range spans {
		if span.Lines > maxFunctionLines {
			t.Errorf("function %s in %s has %d lines (max allowed: %d)", span.Name, span.File, span.Lines, maxFunctionLines)
		}
	}
}

func TestCheckRepoFunctionLengths_ErrorHandling(t *testing.T) {
	// 1. Missing baseline file error
	_, fails := checkRepoFunctionLengths(".", defaultPackages, "nonexistent_baseline.txt")
	if len(fails) != 1 || !strings.Contains(fails[0], "[BASELINE-ERROR]") {
		t.Fatalf("expected [BASELINE-ERROR], got: %v", fails)
	}

	// 2. Non-existent package is handled gracefully (returns nil, nil)
	spans, err := collectPackageFuncSpans(token.NewFileSet(), ".", "nonexistent_package_dir")
	if err != nil {
		t.Fatalf("expected nil error for missing directory, got: %v", err)
	}
	if len(spans) != 0 {
		t.Fatalf("expected 0 spans for missing directory, got: %d", len(spans))
	}
}
