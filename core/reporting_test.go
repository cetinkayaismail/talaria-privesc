package core

import (
	"bytes"
	"io"
	"os"
	"strings"
	"talaria/models"
	"talaria/scanners"
	"testing"
)

func captureOutput(f func()) string {
	r, w, _ := os.Pipe()
	oldStdout := os.Stdout
	os.Stdout = w

	f()

	_ = w.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	return buf.String()
}

func TestPrintFindingCTFMode(t *testing.T) {
	Config.Mode = ModeCTF
	Config.NoColor = true
	Config.EnableUI = false

	out := captureOutput(func() {
		PrintFinding("CRITICAL", "SUID Binary", map[string]string{
			"Path":        "/usr/local/bin/backup",
			"Remediation": "chmod u-s /usr/local/bin/backup",
			"Compliance":  "CIS-6.1.13",
		}, "/usr/local/bin/backup -exec /bin/sh \\;")
	})

	// CTF mode MUST show Exploit payload
	if !strings.Contains(out, "Exploit") || !strings.Contains(out, "-exec /bin/sh") {
		t.Errorf("Expected exploit payload in CTF mode, got:\n%s", out)
	}

	// CTF mode MUST suppress Remediation and Compliance noise
	if strings.Contains(out, "Remediation") {
		t.Errorf("Expected Remediation to be suppressed in CTF mode, got:\n%s", out)
	}
	if strings.Contains(out, "CIS-6.1.13") {
		t.Errorf("Expected Compliance tag to be suppressed in CTF mode, got:\n%s", out)
	}
}

func TestPrintFindingAuditMode(t *testing.T) {
	Config.Mode = ModeAudit
	Config.NoColor = true
	Config.EnableUI = false

	out := captureOutput(func() {
		PrintFinding("CRITICAL", "SUID Binary", map[string]string{
			"Path":        "/usr/local/bin/backup",
			"Remediation": "chmod u-s /usr/local/bin/backup",
			"Compliance":  "CIS-6.1.13",
		}, "/usr/local/bin/backup -exec /bin/sh \\;")
	})

	// Audit mode MUST show Compliance tag and Remediation command
	if !strings.Contains(out, "[CIS-6.1.13]") {
		t.Errorf("Expected compliance tag [CIS-6.1.13] in Audit mode, got:\n%s", out)
	}
	if !strings.Contains(out, "Remediation") || !strings.Contains(out, "chmod u-s") {
		t.Errorf("Expected remediation command in Audit mode, got:\n%s", out)
	}

	// Audit mode MUST suppress offensive exploit payloads
	if strings.Contains(out, "Exploit") || strings.Contains(out, "-exec /bin/sh") {
		t.Errorf("Expected Exploit payload to be suppressed in Audit mode, got:\n%s", out)
	}
}

func TestPrintSummaryModes(t *testing.T) {
	report := &models.ScanReport{
		SUID: []scanners.SUIDResult{
			{Path: "/usr/bin/vuln", IsDangerous: true},
		},
	}

	// Test CTF Summary
	Config.Mode = ModeCTF
	Config.NoColor = true
	Config.EnableUI = false
	outCTF := captureOutput(func() {
		PrintSummary(report, "12ms")
	})
	if !strings.Contains(outCTF, "CTF / OFFENSIVE") || !strings.Contains(outCTF, "1 Critical") {
		t.Errorf("Unexpected CTF summary output:\n%s", outCTF)
	}

	// Test Audit Summary
	Config.Mode = ModeAudit
	Config.NoColor = true
	Config.EnableUI = false
	outAudit := captureOutput(func() {
		PrintSummary(report, "12ms")
	})
	if !strings.Contains(outAudit, "ENTERPRISE AUDIT") || !strings.Contains(outAudit, "Non-compliant") {
		t.Errorf("Unexpected Audit summary output:\n%s", outAudit)
	}
}

func TestPrintSummaryComprehensiveCounters(t *testing.T) {
	report := &models.ScanReport{
		PAMResults: []scanners.PAMResult{
			{Path: "/etc/pam.d/su", RiskLevel: "CRITICAL", IsDangerous: true},
		},
		PolkitRules: []scanners.PolkitRuleResult{
			{FilePath: "/etc/polkit-1/rules.d/test.rules", IsDangerous: true},
		},
		Processes: []scanners.ProcessResult{
			{PID: 100, Command: "nc -l 4444", User: "root"},
		},
		PythonHijack: []scanners.PythonHijackResult{
			{Path: "/opt/script.py", RiskLevel: "HIGH", IsDangerous: true},
		},
		Wildcards: []scanners.WildcardResult{
			{Command: "tar *", RiskLevel: "MEDIUM", IsDangerous: true},
		},
	}

	Config.Mode = ModeCTF
	Config.NoColor = true
	Config.EnableUI = false

	out := captureOutput(func() {
		PrintSummary(report, "10ms")
	})

	if !strings.Contains(out, "2 Critical") || !strings.Contains(out, "1 High") || !strings.Contains(out, "1 Medium") {
		t.Errorf("Expected 2 Critical, 1 High, 1 Medium in summary, got:\n%s", out)
	}
}

func TestSectionBufferingAndFlush(t *testing.T) {
	Config.Mode = ModeCTF
	Config.NoColor = true
	Config.EnableUI = false

	// Empty section should output nothing
	emptyOut := captureOutput(func() {
		sec := NewSection("Empty Test Section")
		sec.Flush()
	})
	if emptyOut != "" {
		t.Errorf("Expected empty section to output nothing, got:\n%s", emptyOut)
	}

	// Populated section should output header and finding
	populatedOut := captureOutput(func() {
		sec := NewSection("Test Active Section")
		sec.AddFinding("CRITICAL", "Test Vulnerability", map[string]string{
			"Target": "/var/test",
		}, "")
		sec.Flush()
	})
	if !strings.Contains(populatedOut, "=== TEST ACTIVE SECTION ===") || !strings.Contains(populatedOut, "Test Vulnerability") {
		t.Errorf("Expected header and finding in section output, got:\n%s", populatedOut)
	}
}

func captureStderr(f func()) string {
	r, w, _ := os.Pipe()
	oldStderr := os.Stderr
	os.Stderr = w

	f()

	_ = w.Close()
	os.Stderr = oldStderr

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	return buf.String()
}

func TestModuleOutputBufferingAndFlush(t *testing.T) {
	Config.Mode = ModeCTF
	Config.NoColor = true
	Config.EnableUI = false

	out := captureOutput(func() {
		modOut := NewModuleOutput()
		modOut.PrintSectionHeader("Buffered Header")
		modOut.PrintFinding("HIGH", "Buffered Finding", map[string]string{"Key": "Value"}, "")

		sec := NewSection("Sub Section")
		sec.AddFinding("LOW", "Sub Finding", map[string]string{"Info": "Test"}, "")
		modOut.FlushSection(sec)

		modOut.Flush()
	})

	if !strings.Contains(out, "=== BUFFERED HEADER ===") || !strings.Contains(out, "Buffered Finding") {
		t.Errorf("Expected buffered header and finding in output, got:\n%s", out)
	}
	if !strings.Contains(out, "=== SUB SECTION ===") || !strings.Contains(out, "Sub Finding") {
		t.Errorf("Expected section header and finding from FlushSection, got:\n%s", out)
	}
}

func TestModuleOutputNilSafety(t *testing.T) {
	Config.Mode = ModeCTF
	Config.NoColor = true
	Config.EnableUI = false

	out := captureOutput(func() {
		var modOut *ModuleOutput
		modOut.PrintSectionHeader("Nil Header")
		modOut.PrintFinding("MEDIUM", "Nil Finding", map[string]string{"Key": "Value"}, "")
		modOut.Flush()
	})

	if !strings.Contains(out, "=== NIL HEADER ===") || !strings.Contains(out, "Nil Finding") {
		t.Errorf("Expected fallback direct printing for nil *ModuleOutput, got:\n%s", out)
	}
}

func TestPrintModuleError(t *testing.T) {
	// 1. fs.ErrNotExist and fs.ErrPermission should be filtered (expected degradation)
	errFiltered := captureStderr(func() {
		PrintModuleError("test_mod", os.ErrNotExist)
		PrintModuleError("test_mod", os.ErrPermission)
	})
	if errFiltered != "" {
		t.Errorf("Expected fs.ErrNotExist and fs.ErrPermission to be filtered, got: %q", errFiltered)
	}

	// 2. Real error should be printed with sanitized control characters
	errReported := captureStderr(func() {
		PrintModuleError("test\x1b[31m_mod", os.ErrClosed)
	})
	if !strings.Contains(errReported, "[-] Module \"test?[31m_mod\" failed") {
		t.Errorf("Expected sanitized module error on stderr, got: %q", errReported)
	}
}
