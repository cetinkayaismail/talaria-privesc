package cmd

import (
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestParseFlagsValid(t *testing.T) {
	cfg, err := ParseFlags([]string{"--scan", "cronjobs,sudo", "--fail-on", "CRITICAL", "--quiet"})
	if err != nil {
		t.Fatalf("ParseFlags failed: %v", err)
	}

	if cfg.ScanModules != "cronjobs,sudo" {
		t.Errorf("Expected ScanModules 'cronjobs,sudo', got %q", cfg.ScanModules)
	}
	if cfg.FailOn != "CRITICAL" {
		t.Errorf("Expected FailOn 'CRITICAL', got %q", cfg.FailOn)
	}
	if !cfg.QuietMode {
		t.Errorf("Expected QuietMode to be true")
	}
}

func TestParseFlagsFailOnCaseInsensitive(t *testing.T) {
	cfg, err := ParseFlags([]string{"--fail-on", "high"})
	if err != nil {
		t.Fatalf("ParseFlags failed: %v", err)
	}
	if cfg.FailOn != "HIGH" {
		t.Errorf("Expected FailOn normalized to 'HIGH', got %q", cfg.FailOn)
	}
}

func TestParseFlagsInvalidFailOn(t *testing.T) {
	_, err := ParseFlags([]string{"--fail-on", "INVALID"})
	if err == nil {
		t.Fatal("Expected error for invalid --fail-on value, got nil")
	}
}

func TestParseFlagsCtfAndAuditConflict(t *testing.T) {
	_, err := ParseFlags([]string{"--ctf", "--audit"})
	if err == nil {
		t.Fatal("Expected error when both --ctf and --audit are provided, got nil")
	}
}

func TestParseFlagsEncryptWithoutOutput(t *testing.T) {
	_, err := ParseFlags([]string{"--encrypt", "secretpass"})
	if err == nil {
		t.Fatal("Expected error when --encrypt is provided without -o, got nil")
	}
}

func TestParseFlagsEncryptWithOutput(t *testing.T) {
	cfg, err := ParseFlags([]string{"--encrypt", "secretpass", "-o", "/tmp/report.json"})
	if err != nil {
		t.Fatalf("Unexpected error for --encrypt with -o: %v", err)
	}
	if cfg.EncryptKey != "secretpass" || cfg.OutputFile != "/tmp/report.json" {
		t.Errorf("Expected EncryptKey 'secretpass' and OutputFile '/tmp/report.json', got %q and %q", cfg.EncryptKey, cfg.OutputFile)
	}
}

func TestParseFlagsFormatSarif(t *testing.T) {
	cfg, err := ParseFlags([]string{"--format", "sarif"})
	if err != nil {
		t.Fatalf("Unexpected error for --format sarif: %v", err)
	}
	if cfg.OutputFormat != "sarif" {
		t.Errorf("Expected OutputFormat 'sarif', got %q", cfg.OutputFormat)
	}
}

func TestParseFlagsInvalidFormat(t *testing.T) {
	_, err := ParseFlags([]string{"--format", "yaml"})
	if err == nil {
		t.Fatal("Expected error for invalid --format value 'yaml', got nil")
	}
}

func TestParseFlagsDeepELFResolution(t *testing.T) {
	// 1. Default mode (neither passed) should default to AuditMode with DeepELF disabled
	cfgDefault, err := ParseFlags([]string{})
	if err != nil {
		t.Fatalf("unexpected error on default flags: %v", err)
	}
	if !cfgDefault.AuditMode {
		t.Errorf("expected AuditMode to be true by default")
	}
	if cfgDefault.CTFMode {
		t.Errorf("expected CTFMode to be false by default")
	}
	if cfgDefault.DeepELF {
		t.Errorf("expected DeepELF to be false by default in Audit mode")
	}

	// 2. CTF mode (--ctf) should enable CTFMode and auto-enable DeepELF
	cfgCTF, err := ParseFlags([]string{"--ctf"})
	if err != nil {
		t.Fatalf("unexpected error on --ctf: %v", err)
	}
	if !cfgCTF.CTFMode {
		t.Errorf("expected CTFMode to be true on --ctf")
	}
	if cfgCTF.AuditMode {
		t.Errorf("expected AuditMode to be false on --ctf")
	}
	if !cfgCTF.DeepELF {
		t.Errorf("expected DeepELF to be true by default in CTF mode")
	}

	// 3. Audit mode (--audit) should keep DeepELF disabled
	cfgAudit, err := ParseFlags([]string{"--audit"})
	if err != nil {
		t.Fatalf("unexpected error on --audit: %v", err)
	}
	if !cfgAudit.AuditMode {
		t.Errorf("expected AuditMode to be true on --audit")
	}
	if cfgAudit.DeepELF {
		t.Errorf("expected DeepELF to be false by default in Audit mode")
	}

	// 4. Shorthand audit (-p) should also keep DeepELF disabled
	cfgP, err := ParseFlags([]string{"-p"})
	if err != nil {
		t.Fatalf("unexpected error on -p: %v", err)
	}
	if !cfgP.AuditMode {
		t.Errorf("expected AuditMode to be true on -p")
	}
	if cfgP.DeepELF {
		t.Errorf("expected DeepELF to be false by default in -p mode")
	}

	// 5. Default/Audit mode with explicit --deep-elf should enable DeepELF
	cfgAuditExplicit, err := ParseFlags([]string{"--deep-elf"})
	if err != nil {
		t.Fatalf("unexpected error on --deep-elf: %v", err)
	}
	if !cfgAuditExplicit.DeepELF {
		t.Errorf("expected DeepELF to be true when explicitly passed with default audit mode")
	}

	// 6. Explicit --deep-elf=false in CTF mode should disable DeepELF
	cfgCTFDisabled, err := ParseFlags([]string{"--ctf", "--deep-elf=false"})
	if err != nil {
		t.Fatalf("unexpected error on --ctf --deep-elf=false: %v", err)
	}
	if cfgCTFDisabled.DeepELF {
		t.Errorf("expected DeepELF to be false when explicitly passed as false")
	}
}

func TestParseFlagsIncludeKernelCVEs(t *testing.T) {
	cfgDefault, err := ParseFlags([]string{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfgDefault.IncludeKernelCVEs {
		t.Errorf("expected IncludeKernelCVEs to be false by default")
	}

	cfgExplicit, err := ParseFlags([]string{"--include-kernel-cves"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfgExplicit.IncludeKernelCVEs {
		t.Errorf("expected IncludeKernelCVEs to be true when explicitly passed")
	}
}

// TestT2_1_13_ExecuteTableDrivenFlagValidation tests CLI flag parsing and validation table (T2.1.13).
func TestT2_1_13_ExecuteTableDrivenFlagValidation(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantError bool
		wantErrIs error
	}{
		{name: "help flag", args: []string{"--help"}, wantError: true, wantErrIs: flag.ErrHelp},
		{name: "conflicting ctf and audit", args: []string{"--ctf", "--audit"}, wantError: true},
		{name: "encrypt without output file", args: []string{"--encrypt", "password123"}, wantError: true},
		{name: "invalid output format", args: []string{"--format", "invalid_fmt"}, wantError: true},
		{name: "invalid fail-on level", args: []string{"--fail-on", "SUPER_CRITICAL"}, wantError: true},
		{name: "unknown flag", args: []string{"--non-existent-flag-xyz"}, wantError: true},
		{name: "missing output flag argument", args: []string{"-o"}, wantError: true},
		{name: "valid minimal flags", args: []string{"--quiet", "--no-color"}, wantError: false},
		{name: "valid scan and exclude modules", args: []string{"--scan", "suid,sgid", "--exclude", "cronjobs"}, wantError: false},
		{name: "valid encrypt with output file", args: []string{"-o", "/tmp/report.json", "--encrypt", "keypass"}, wantError: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseFlags(tt.args)
			if tt.wantError {
				if err == nil {
					t.Fatalf("ParseFlags(%v) expected error, got nil (cfg=%+v)", tt.args, cfg)
				}
				if tt.wantErrIs != nil && err != tt.wantErrIs {
					t.Fatalf("ParseFlags(%v) expected error %v, got %v", tt.args, tt.wantErrIs, err)
				}
			} else {
				if err != nil {
					t.Fatalf("ParseFlags(%v) unexpected error: %v", tt.args, err)
				}
			}
		})
	}
}

// TestT2_1_15_CmdFunctionLengthInventoryAndZeroBaselineEntries validates function length in cmd/ and zero baseline entries (T2.1.15).
func TestT2_1_15_CmdFunctionLengthInventoryAndZeroBaselineEntries(t *testing.T) {
	baselineData, err := os.ReadFile("../scripts/length_baseline.txt")
	if err != nil {
		t.Fatalf("failed to read length_baseline.txt: %v", err)
	}
	for lineNo, line := range strings.Split(string(baselineData), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "cmd/") {
			t.Errorf("scripts/length_baseline.txt:%d contains cmd/ entry: %q", lineNo+1, trimmed)
		}
	}

	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool {
		return strings.HasSuffix(fi.Name(), ".go") && !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatalf("failed to parse cmd package: %v", err)
	}

	for _, pkg := range pkgs {
		for fname, file := range pkg.Files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				start := fset.Position(fn.Pos()).Line
				end := fset.Position(fn.End()).Line
				span := end - start + 1
				name := fn.Name.Name
				if span > 80 {
					t.Errorf("%s:%d %s exceeds 80 lines (%d lines)", fname, start, name, span)
				}
				if name == "Execute" && span > 60 {
					t.Errorf("cmd/cmd.go:Execute exceeds 60 lines (%d lines)", span)
				}
				if name == "BuildModuleRegistry" && span > 60 {
					t.Errorf("cmd/dispatch.go:BuildModuleRegistry exceeds 60 lines (%d lines)", span)
				}
			}
		}
	}
}
