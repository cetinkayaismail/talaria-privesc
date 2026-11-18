package scanners

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractFirstImport(t *testing.T) {
	tmpDir := t.TempDir()
	scriptPath := filepath.Join(tmpDir, "test_job.py")
	content := `#!/usr/bin/env python3
# Some comment
import sys
from requests import get
import yaml

print("running")
`
	if err := os.WriteFile(scriptPath, []byte(content), 0755); err != nil {
		t.Fatalf("Failed to write test script: %v", err)
	}

	mod := extractFirstImport(scriptPath)
	if mod != "requests" {
		t.Errorf("Expected first import 'requests', got %q", mod)
	}
}

func TestDiscoverPythonSearchPaths(t *testing.T) {
	paths := discoverPythonSearchPaths()
	if len(paths) == 0 {
		t.Fatal("Expected non-empty search paths list")
	}

	foundDist := false
	for _, p := range paths {
		if filepath.Base(p) == "dist-packages" || filepath.Base(p) == "site-packages" {
			foundDist = true
			break
		}
	}
	if !foundDist {
		t.Error("Expected dist-packages or site-packages in search paths")
	}
}

func TestScanPythonHijackSafeExecution(t *testing.T) {
	// Must execute safely without panicking, hanging, or crashing
	results, err := ScanPythonHijack()
	if err != nil {
		t.Fatalf("ScanPythonHijack returned unexpected error: %v", err)
	}
	t.Logf("ScanPythonHijack returned %d findings", len(results))
}

// T3.0.1, T3.0.2, T3.0.3, T3.0.4, T3.1.C4: parseFirstImport unit & boundary tests
func TestParseFirstImport_Table(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		isNil    bool
		expected string
	}{
		{
			name:     "nil reader",
			isNil:    true,
			expected: "",
		},
		{
			name:     "empty content",
			input:    "",
			expected: "",
		},
		{
			name:     "comments only",
			input:    "# comment 1\n# comment 2\n",
			expected: "",
		},
		{
			name:     "blank lines and spaces",
			input:    "   \n\t  \n\n",
			expected: "",
		},
		{
			name:     "CRLF line endings",
			input:    "# header\r\nimport requests\r\n",
			expected: "requests",
		},
		{
			name:     "tabs and spaces indentation",
			input:    "\t  from   json   import loads\n",
			expected: "json",
		},
		{
			name:     "UTF-8 BOM",
			input:    "\ufeffimport os\n",
			expected: "os",
		},
		{
			name:     "line exceeding 64 KiB",
			input:    strings.Repeat("# padding ", 8000) + "\nimport subprocess\n",
			expected: "subprocess",
		},
		{
			name:     "non-UTF8 and NUL bytes",
			input:    "\x00\xff\xfe\nimport shutil\n",
			expected: "shutil",
		},
		{
			name:     "skip future and sys",
			input:    "from __future__ import annotations\nimport sys\nimport requests\n",
			expected: "requests",
		},
		{
			name:     "from package import submodule",
			input:    "from urllib.parse import urlparse\n",
			expected: "urllib",
		},
		{
			name:     "no valid imports",
			input:    "x = 1\nprint('hello world')\n",
			expected: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var mod string
			if tc.isNil {
				mod = parseFirstImport(nil)
			} else {
				mod = parseFirstImport(strings.NewReader(tc.input))
			}
			if mod != tc.expected {
				t.Errorf("parseFirstImport() = %q, expected %q", mod, tc.expected)
			}
		})
	}
}

// T3.0.1, T3.0.2, T3.0.3: parseCronPythonScripts generic scenarios
func TestParseCronPythonScripts_GenericScenarios(t *testing.T) {
	t.Run("nil reader", func(t *testing.T) {
		got := parseCronPythonScripts(nil, nil)
		if len(got) != 0 {
			t.Errorf("expected empty slice for nil reader, got %v", got)
		}
	})

	t.Run("empty and comments", func(t *testing.T) {
		input := "   \n# * * * * * root /bin/test.py\n\n"
		got := parseCronPythonScripts(strings.NewReader(input), nil)
		if len(got) != 0 {
			t.Errorf("expected 0 scripts, got %v", got)
		}
	})

	t.Run("CRLF tabs BOM and formatting", func(t *testing.T) {
		input := "\ufeff# cron file\r\n* \t * \t * \t * \t * \t root \t /usr/local/bin/cron_job.py\r\n"
		got := parseCronPythonScripts(strings.NewReader(input), nil)
		if len(got) != 1 || got[0] != "/usr/local/bin/cron_job.py" {
			t.Errorf("unexpected output: %v", got)
		}
	})

	t.Run("line exceeding 64 KiB", func(t *testing.T) {
		input := strings.Repeat("# very long comment line ", 5000) + "\n0 * * * * root /opt/huge.py\n"
		got := parseCronPythonScripts(strings.NewReader(input), nil)
		if len(got) != 1 || got[0] != "/opt/huge.py" {
			t.Errorf("expected /opt/huge.py, got %v", got)
		}
	})

	t.Run("non-UTF8 and NUL bytes", func(t *testing.T) {
		input := "# \x00\xff corrupt\n* * * * * root /opt/clean.py\n"
		got := parseCronPythonScripts(strings.NewReader(input), nil)
		if len(got) != 1 || got[0] != "/opt/clean.py" {
			t.Errorf("expected /opt/clean.py, got %v", got)
		}
	})

	t.Run("deduplication and relative path filtering", func(t *testing.T) {
		input := "* * * * * root /opt/dup.py\n0 1 * * * root /opt/dup.py\n* * * * * root python script.py\n* * * * * root /bin/sh.sh\n"
		seen := make(map[string]bool)
		got := parseCronPythonScripts(strings.NewReader(input), seen)
		if len(got) != 1 || got[0] != "/opt/dup.py" {
			t.Errorf("expected exactly [/opt/dup.py], got %v", got)
		}
		if !seen["/opt/dup.py"] {
			t.Errorf("seen map was not populated for /opt/dup.py")
		}
	})
}

// T3.0.1, T3.0.2, T3.0.3: parseServicePythonScripts generic scenarios
func TestParseServicePythonScripts_GenericScenarios(t *testing.T) {
	t.Run("nil reader", func(t *testing.T) {
		got := parseServicePythonScripts(nil, nil)
		if len(got) != 0 {
			t.Errorf("expected empty slice for nil reader, got %v", got)
		}
	})

	t.Run("comments and blank lines", func(t *testing.T) {
		input := "   \n# ExecStart=/usr/bin/python3 /opt/service.py\n\n"
		got := parseServicePythonScripts(strings.NewReader(input), nil)
		if len(got) != 0 {
			t.Errorf("expected 0 scripts, got %v", got)
		}
	})

	t.Run("CRLF tabs BOM and multiple fields", func(t *testing.T) {
		input := "\ufeff[Service]\r\nExecStart=\t/usr/bin/python3\t/opt/daemon.py\r\n"
		got := parseServicePythonScripts(strings.NewReader(input), nil)
		if len(got) != 1 || got[0] != "/opt/daemon.py" {
			t.Errorf("unexpected output: %v", got)
		}
	})

	t.Run("line exceeding 64 KiB", func(t *testing.T) {
		input := strings.Repeat("# long comment line ", 5000) + "\nExecStart=/usr/bin/python3 /opt/large.py\n"
		got := parseServicePythonScripts(strings.NewReader(input), nil)
		if len(got) != 1 || got[0] != "/opt/large.py" {
			t.Errorf("expected /opt/large.py, got %v", got)
		}
	})

	t.Run("non-UTF8 and NUL bytes", func(t *testing.T) {
		input := "Description=foo\x00\xff\nExecStart=/usr/bin/python3 /opt/binary.py\n"
		got := parseServicePythonScripts(strings.NewReader(input), nil)
		if len(got) != 1 || got[0] != "/opt/binary.py" {
			t.Errorf("expected /opt/binary.py, got %v", got)
		}
	})

	t.Run("deduplication and non-ExecStart ignore", func(t *testing.T) {
		input := "ExecStart=/usr/bin/python3 /opt/srv.py\nExecStart=/usr/bin/python3 /opt/srv.py\nWorkingDirectory=/opt/ignore.py\n"
		seen := make(map[string]bool)
		got := parseServicePythonScripts(strings.NewReader(input), seen)
		if len(got) != 1 || got[0] != "/opt/srv.py" {
			t.Errorf("expected exactly [/opt/srv.py], got %v", got)
		}
	})
}

// T3.0.4, T3.1.C4: auditPythonSearchPaths DAC writability, deduplication, and benign negatives
func TestAuditPythonSearchPaths_DACAndDeduplication(t *testing.T) {
	tmpDir := t.TempDir()
	writableDir := filepath.Join(tmpDir, "writable_dist")
	readonlyDir := filepath.Join(tmpDir, "readonly_dist")
	nonExistentDir := filepath.Join(tmpDir, "missing_dist")
	regularFile := filepath.Join(tmpDir, "file_not_dir")

	if err := os.MkdirAll(writableDir, 0777); err != nil {
		t.Fatalf("failed to mkdir writableDir: %v", err)
	}
	_ = os.Chmod(writableDir, 0777)

	if err := os.MkdirAll(readonlyDir, 0755); err != nil {
		t.Fatalf("failed to mkdir readonlyDir: %v", err)
	}
	_ = os.Chmod(readonlyDir, 0755)

	if err := os.WriteFile(regularFile, []byte("test"), 0644); err != nil {
		t.Fatalf("failed to write regularFile: %v", err)
	}

	// Use userCtx that does not own the directories (other permissions apply)
	userCtx := &UserContext{UID: 99999, GID: 99999, GIDs: map[int]bool{}}

	// Nil context test
	if res := auditPythonSearchPaths([]string{writableDir}, nil, nil); res != nil {
		t.Errorf("expected nil for nil userCtx, got %v", res)
	}

	seen := make(map[string]bool)
	candidates := []string{writableDir, readonlyDir, nonExistentDir, regularFile}
	results := auditPythonSearchPaths(candidates, userCtx, seen)

	if len(results) != 1 {
		t.Fatalf("expected 1 finding for writableDir, got %d", len(results))
	}
	res := results[0]
	if res.Type != "Writable Search Path" {
		t.Errorf("expected Type 'Writable Search Path', got %q", res.Type)
	}
	if res.Path != writableDir {
		t.Errorf("expected Path %q, got %q", writableDir, res.Path)
	}
	if res.RiskLevel != "HIGH" {
		t.Errorf("expected RiskLevel 'HIGH', got %q", res.RiskLevel)
	}
	if !res.IsDangerous {
		t.Errorf("expected IsDangerous = true")
	}
	if res.ComplianceTag != "CIS-Linux-6.2.8 / NIST-AC-6" {
		t.Errorf("unexpected ComplianceTag: %q", res.ComplianceTag)
	}

	// Deduplication: second run with same seen map should yield 0 findings
	dupResults := auditPythonSearchPaths(candidates, userCtx, seen)
	if len(dupResults) != 0 {
		t.Errorf("expected 0 findings on second pass with seen map, got %d", len(dupResults))
	}
}

// T3.0.4, T3.1.C4: auditPythonScriptDirs DAC writability, module shadowing, and deduplication
func TestAuditPythonScriptDirs_DACAndModuleShadowing(t *testing.T) {
	tmpDir := t.TempDir()
	writableDir := filepath.Join(tmpDir, "writable_scripts")
	readonlyDir := filepath.Join(tmpDir, "readonly_scripts")

	if err := os.MkdirAll(writableDir, 0777); err != nil {
		t.Fatalf("failed to mkdir writableDir: %v", err)
	}
	_ = os.Chmod(writableDir, 0777)

	if err := os.MkdirAll(readonlyDir, 0755); err != nil {
		t.Fatalf("failed to mkdir readonlyDir: %v", err)
	}
	_ = os.Chmod(readonlyDir, 0755)

	scriptYaml := filepath.Join(writableDir, "service_yaml.py")
	contentYaml := `#!/usr/bin/env python3
from __future__ import annotations
import sys
import yaml

print("running")
`
	if err := os.WriteFile(scriptYaml, []byte(contentYaml), 0755); err != nil {
		t.Fatalf("failed to write scriptYaml: %v", err)
	}

	scriptNoImport := filepath.Join(writableDir, "service_no_import.py")
	contentNoImport := `#!/usr/bin/env python3
# No imported modules here
x = 42
`
	if err := os.WriteFile(scriptNoImport, []byte(contentNoImport), 0755); err != nil {
		t.Fatalf("failed to write scriptNoImport: %v", err)
	}

	scriptBenign := filepath.Join(readonlyDir, "benign.py")
	contentBenign := `import yaml`
	if err := os.WriteFile(scriptBenign, []byte(contentBenign), 0755); err != nil {
		t.Fatalf("failed to write scriptBenign: %v", err)
	}

	userCtx := &UserContext{UID: 99999, GID: 99999, GIDs: map[int]bool{}}

	// Nil context check
	if res := auditPythonScriptDirs([]string{scriptYaml}, nil, nil); res != nil {
		t.Errorf("expected nil for nil userCtx, got %v", res)
	}

	// 1. Audit writable dir with yaml import + benign readonly dir
	seen := make(map[string]bool)
	results := auditPythonScriptDirs([]string{scriptYaml, scriptBenign}, userCtx, seen)
	if len(results) != 1 {
		t.Fatalf("expected 1 finding for writable dir, got %d", len(results))
	}
	r := results[0]
	if r.Type != "Writable Script Directory" {
		t.Errorf("expected Type 'Writable Script Directory', got %q", r.Type)
	}
	if r.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel 'CRITICAL', got %q", r.RiskLevel)
	}
	if r.Path != writableDir {
		t.Errorf("expected Path %q, got %q", writableDir, r.Path)
	}
	if r.ScriptName != scriptYaml {
		t.Errorf("expected ScriptName %q, got %q", scriptYaml, r.ScriptName)
	}
	if !strings.Contains(r.ExploitHint, "yaml.py") {
		t.Errorf("expected ExploitHint to target yaml.py, got %q", r.ExploitHint)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous = true")
	}

	// 2. Directory deduplication: second script in the same directory should be skipped
	dupResults := auditPythonScriptDirs([]string{scriptNoImport}, userCtx, seen)
	if len(dupResults) != 0 {
		t.Errorf("expected 0 findings for second script in seen directory, got %d", len(dupResults))
	}

	// 3. Fallback to "os" when script has no valid imports
	seenFresh := make(map[string]bool)
	resultsFallback := auditPythonScriptDirs([]string{scriptNoImport}, userCtx, seenFresh)
	if len(resultsFallback) != 1 {
		t.Fatalf("expected 1 finding for fallback test, got %d", len(resultsFallback))
	}
	if !strings.Contains(resultsFallback[0].ExploitHint, "os.py") {
		t.Errorf("expected ExploitHint to fall back to os.py, got %q", resultsFallback[0].ExploitHint)
	}
}
