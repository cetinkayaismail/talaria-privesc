package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUdev executes characterization tests for scanners/udev.go (M11 Wave 2).
func TestUdev(t *testing.T) {
	t.Run("T0.5.1_Positive", testUdevPositive)
	t.Run("T0.5.2_NegativeBoundary", testUdevNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testUdevEmptyMissing)
	t.Run("T0.5.4_Malformed", testUdevMalformed)
	t.Run("T0.5.5_LongLine", testUdevLongLine)
	t.Run("T0.5.6_PermissionDenied", testUdevPermissionDenied)
	t.Run("T0.5.7_InvariantsAndSymlinks", testUdevInvariantsAndSymlinks)
	t.Run("T0.5.8_HostExecution", testUdevHostExecution)
	t.Run("T0.5.9_DACModes", testUdevDACModes)
	t.Run("T0.5.10_GoldenJSON", testUdevGoldenJSON)
}

func setupUdevTestEnv(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	origDirs := udevDirs
	udevDirs = []string{tmpDir}
	t.Cleanup(func() {
		udevDirs = origDirs
	})

	setTestUserContext(t, &UserContext{
		UID:      99999,
		GID:      99999,
		Username: "talariatest",
		GIDs:     map[int]bool{99999: true},
	})
	return tmpDir
}

func createUdevTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("failed to create parent dir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("failed to write file %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("failed to chmod file %s: %v", path, err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0644)
	})
}

func normalizeUdevResult(r UdevResult, tmpDir string) UdevResult {
	norm := r
	cleanTmp := filepath.Clean(tmpDir)
	for _, td := range []string{tmpDir, cleanTmp} {
		norm.Path = strings.ReplaceAll(norm.Path, td, "<TMPDIR>")
		norm.RuleFile = strings.ReplaceAll(norm.RuleFile, td, "<TMPDIR>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TMPDIR>")
		norm.ExploitHint = strings.ReplaceAll(norm.ExploitHint, td, "<TMPDIR>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TMPDIR>")
	}
	return norm
}

func testUdevPositive(t *testing.T) {
	t.Run("WritableRuleFile", testUdevPositiveWritableRule)
	t.Run("RunDirectives", testUdevPositiveRunDirectives)
	t.Run("ProgramDirectives", testUdevPositiveProgramDirectives)
	t.Run("MultiDirectiveLine", testUdevPositiveMultiDirectiveLine)
	t.Run("RuleAndTargetWritable", testUdevPositiveRuleAndTarget)
}

func testUdevPositiveWritableRule(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	rulePath := filepath.Join(tmpDir, "99-writable.rules")
	createUdevTestFile(t, rulePath, "# comment line\n", 0666)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor returned error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(results), results)
	}

	r := results[0]
	if r.Directive != "file_permissions" || r.Path != rulePath || r.RuleFile != rulePath {
		t.Errorf("unexpected finding fields: %+v", r)
	}
	if r.RiskLevel != "CRITICAL" || !r.IsDangerous {
		t.Errorf("expected CRITICAL risk and IsDangerous=true: %+v", r)
	}
	if r.ComplianceTag != "CIS-Linux-1.1.23 / NIST-CM-6" {
		t.Errorf("unexpected compliance tag: %q", r.ComplianceTag)
	}
}

func testUdevPositiveRunDirectives(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	bin1 := filepath.Join(tmpDir, "bin", "target1.sh")
	bin2 := filepath.Join(tmpDir, "bin", "target2.sh")
	createUdevTestFile(t, bin1, "#!/bin/sh\n", 0777)
	createUdevTestFile(t, bin2, "#!/bin/sh\n", 0777)

	rulePath := filepath.Join(tmpDir, "10-run.rules")
	content := fmt.Sprintf(`ACTION=="add", SUBSYSTEM=="net", RUN+="%s --flag %%k"
ACTION=="add", SUBSYSTEM=="block", RUN="%s"
`, bin1, bin2)
	createUdevTestFile(t, rulePath, content, 0644)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(results), results)
	}

	for i, expPath := range []string{bin1, bin2} {
		r := results[i]
		if r.Directive != "RUN+=" || r.Path != expPath || r.RuleFile != rulePath {
			t.Errorf("[%d] unexpected finding: %+v", i, r)
		}
		if r.RiskLevel != "CRITICAL" || !r.IsDangerous {
			t.Errorf("[%d] expected CRITICAL & dangerous: %+v", i, r)
		}
		if r.ComplianceTag != "CIS-Linux-1.1.23 / NIST-SI-7" {
			t.Errorf("[%d] unexpected compliance tag: %q", i, r.ComplianceTag)
		}
	}
}

func testUdevPositiveProgramDirectives(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	bin1 := filepath.Join(tmpDir, "bin", "prog1.sh")
	bin2 := filepath.Join(tmpDir, "bin", "prog2.sh")
	bin3 := filepath.Join(tmpDir, "bin", "import1.sh")
	bin4 := filepath.Join(tmpDir, "bin", "import2.sh")
	for _, b := range []string{bin1, bin2, bin3, bin4} {
		createUdevTestFile(t, b, "#!/bin/sh\n", 0777)
	}

	rulePath := filepath.Join(tmpDir, "20-program.rules")
	content := fmt.Sprintf(`PROGRAM="%s"
PROGRAM+="%s"
IMPORT{program}="%s"
IMPORT{program}+="%s"
`, bin1, bin2, bin3, bin4)
	createUdevTestFile(t, rulePath, content, 0644)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor error: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("expected 4 findings, got %d: %+v", len(results), results)
	}

	for i, expPath := range []string{bin1, bin2, bin3, bin4} {
		r := results[i]
		if r.Directive != "PROGRAM=" || r.Path != expPath || r.RiskLevel != "CRITICAL" {
			t.Errorf("[%d] unexpected program finding: %+v", i, r)
		}
	}
}

func testUdevPositiveMultiDirectiveLine(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	prog := filepath.Join(tmpDir, "bin", "prog.sh")
	run1 := filepath.Join(tmpDir, "bin", "run1.sh")
	run2 := filepath.Join(tmpDir, "bin", "run2.sh")
	for _, b := range []string{prog, run1, run2} {
		createUdevTestFile(t, b, "#!/bin/sh\n", 0777)
	}

	rulePath := filepath.Join(tmpDir, "30-multi.rules")
	content := fmt.Sprintf(`ACTION=="add", PROGRAM="%s", RUN+="%s", RUN+="%s"`+"\n", prog, run1, run2)
	createUdevTestFile(t, rulePath, content, 0644)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor error: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(results), results)
	}

	// RUN+= directives are matched first, followed by PROGRAM=
	if results[0].Path != run1 || results[0].Directive != "RUN+=" {
		t.Errorf("[0] expected run1, got %+v", results[0])
	}
	if results[1].Path != run2 || results[1].Directive != "RUN+=" {
		t.Errorf("[1] expected run2, got %+v", results[1])
	}
	if results[2].Path != prog || results[2].Directive != "PROGRAM=" {
		t.Errorf("[2] expected prog, got %+v", results[2])
	}
}

func testUdevPositiveRuleAndTarget(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	bin := filepath.Join(tmpDir, "bin", "payload.sh")
	createUdevTestFile(t, bin, "#!/bin/sh\n", 0777)

	rulePath := filepath.Join(tmpDir, "40-both.rules")
	content := fmt.Sprintf(`RUN+="%s"`+"\n", bin)
	createUdevTestFile(t, rulePath, content, 0666)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(results), results)
	}

	if results[0].Directive != "file_permissions" || results[0].Path != rulePath {
		t.Errorf("[0] expected file_permissions finding, got %+v", results[0])
	}
	if results[1].Directive != "RUN+=" || results[1].Path != bin {
		t.Errorf("[1] expected RUN+= finding, got %+v", results[1])
	}
}

func testUdevNegativeBoundary(t *testing.T) {
	t.Run("NonWritable", testUdevNegativeNonWritable)
	t.Run("BuiltinsAndComments", testUdevNegativeBuiltinsAndComments)
	t.Run("NonRulesAndDirs", testUdevNegativeNonRulesAndDirs)
}

func testUdevNegativeNonWritable(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	bin := filepath.Join(tmpDir, "bin", "safe.sh")
	createUdevTestFile(t, bin, "#!/bin/sh\n", 0755)

	rulePath := filepath.Join(tmpDir, "10-safe.rules")
	content := fmt.Sprintf(`RUN+="%s"
PROGRAM="%s"
`, bin, bin)
	createUdevTestFile(t, rulePath, content, 0644)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings, got %d: %+v", len(results), results)
	}
}

func testUdevNegativeBuiltinsAndComments(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	rulePath := filepath.Join(tmpDir, "20-builtins.rules")
	content := `# ACTION=="add", RUN+="/tmp/writable_bin"
RUN+="socket:/org/kernel/udev/monitor"
RUN+="kmod load $env{MODALIAS}"
PROGRAM="kmod dummy"
`
	createUdevTestFile(t, rulePath, content, 0644)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for builtins/comments, got %d: %+v", len(results), results)
	}
}

func testUdevNegativeNonRulesAndDirs(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	bin := filepath.Join(tmpDir, "bin", "target.sh")
	createUdevTestFile(t, bin, "#!/bin/sh\n", 0777)

	createUdevTestFile(t, filepath.Join(tmpDir, "99-test.conf"), fmt.Sprintf(`RUN+="%s"`, bin), 0666)
	createUdevTestFile(t, filepath.Join(tmpDir, "99-test.rules.bak"), fmt.Sprintf(`RUN+="%s"`, bin), 0666)
	createUdevTestFile(t, filepath.Join(tmpDir, "README"), "Udev docs\n", 0666)

	nestedDir := filepath.Join(tmpDir, "nested.rules")
	if err := os.MkdirAll(nestedDir, 0777); err != nil {
		t.Fatalf("failed to create nested dir: %v", err)
	}

	validRule := filepath.Join(tmpDir, "30-imports.rules")
	content := fmt.Sprintf(`IMPORT{file}="%s"
IMPORT{builtin}="kmod"
`, bin)
	createUdevTestFile(t, validRule, content, 0644)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for non-rules files and directories, got %d: %+v", len(results), results)
	}
}

func testUdevEmptyMissing(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)

	// Non-existent directory
	origDirs := udevDirs
	udevDirs = []string{filepath.Join(tmpDir, "missing_udev_dir")}
	t.Cleanup(func() { udevDirs = origDirs })

	res1, err1 := ScanUdevAuditor()
	if err1 != nil || len(res1) != 0 {
		t.Fatalf("expected nil err and 0 findings for missing dir: %v, %d", err1, len(res1))
	}

	// Empty directory
	emptyDir := filepath.Join(tmpDir, "empty_udev_dir")
	if err := os.MkdirAll(emptyDir, 0755); err != nil {
		t.Fatalf("failed to create empty dir: %v", err)
	}
	udevDirs = []string{emptyDir}

	res2, err2 := ScanUdevAuditor()
	if err2 != nil || len(res2) != 0 {
		t.Fatalf("expected nil err and 0 findings for empty dir: %v, %d", err2, len(res2))
	}

	// Empty and whitespace-only .rules files
	createUdevTestFile(t, filepath.Join(emptyDir, "00-empty.rules"), "", 0644)
	createUdevTestFile(t, filepath.Join(emptyDir, "01-space.rules"), "   \n\t\n  \n", 0644)

	res3, err3 := ScanUdevAuditor()
	if err3 != nil || len(res3) != 0 {
		t.Fatalf("expected nil err and 0 findings for empty/whitespace rules: %v, %d", err3, len(res3))
	}
}

func testUdevMalformed(t *testing.T) {
	t.Run("Syntax", testUdevMalformedSyntax)
	t.Run("Deduplication", testUdevMalformedDeduplication)
	t.Run("NilContext", testUdevMalformedNilContext)
}

func testUdevMalformedSyntax(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	bin := filepath.Join(tmpDir, "bin", "valid.sh")
	createUdevTestFile(t, bin, "#!/bin/sh\n", 0777)

	rulePath := filepath.Join(tmpDir, "malformed.rules")
	content := fmt.Sprintf(`RUN+=""
RUN+="   "
RUN+="/unclosed/quote
RUN+='/single/quoted'
RUN+="nonexistent_relative_helper"
RUN+="%s"`+"\r\n", bin)
	createUdevTestFile(t, rulePath, content, 0644)

	// Append binary garbage bytes
	f, err := os.OpenFile(rulePath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatalf("failed to open file for append: %v", err)
	}
	_, _ = f.Write([]byte{0x00, 0xFF, 0xFE, 0x01, 0x0A})
	_ = f.Close()

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor returned error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected exactly 1 finding (CRLF valid line), got %d: %+v", len(results), results)
	}
	if results[0].Path != bin || results[0].Directive != "RUN+=" {
		t.Errorf("unexpected finding: %+v", results[0])
	}
}

func testUdevMalformedDeduplication(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	rulePath := filepath.Join(tmpDir, "dup.rules")
	createUdevTestFile(t, rulePath, "# dup test\n", 0666)

	origDirs := udevDirs
	udevDirs = []string{tmpDir, tmpDir}
	t.Cleanup(func() { udevDirs = origDirs })

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding due to seenFiles deduplication, got %d: %+v", len(results), results)
	}
}

func testUdevMalformedNilContext(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	setTestUserContext(t, nil)

	bin := filepath.Join(tmpDir, "bin", "target.sh")
	createUdevTestFile(t, bin, "#!/bin/sh\n", 0777)
	rulePath := filepath.Join(tmpDir, "nil_ctx.rules")
	createUdevTestFile(t, rulePath, fmt.Sprintf(`RUN+="%s"`+"\n", bin), 0666)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor error with nil context: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings when context is nil, got %d", len(results))
	}
}

func testUdevLongLine(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)
	bin := filepath.Join(tmpDir, "bin", "long_target.sh")
	createUdevTestFile(t, bin, "#!/bin/sh\n", 0777)

	rulePath := filepath.Join(tmpDir, "long_line.rules")
	commentLine := "# " + strings.Repeat("A", 70000) + "\n"
	attrPrefix := strings.Repeat(`ATTR{subsystem}=="pci", `, 2500)
	ruleLine := attrPrefix + fmt.Sprintf(`RUN+="%s"`+"\n", bin)

	createUdevTestFile(t, rulePath, commentLine+ruleLine, 0644)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor failed on >64KiB line: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding on long line, got %d: %+v", len(results), results)
	}
	if results[0].Path != bin || results[0].Directive != "RUN+=" {
		t.Errorf("unexpected finding from long line: %+v", results[0])
	}
}

func testUdevPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping 0000 permission test when running as root")
	}

	tmpDir := setupUdevTestEnv(t)
	rulePath := filepath.Join(tmpDir, "unreadable.rules")
	createUdevTestFile(t, rulePath, `RUN+="/bin/sh"`+"\n", 0000)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor failed on unreadable rule file: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for unreadable 0000 rule file, got %d: %+v", len(results), results)
	}
}

func testUdevInvariantsAndSymlinks(t *testing.T) {
	t.Run("Invariants", testUdevInvariants)
	t.Run("Symlinks", testUdevSymlinks)
}

func testUdevInvariants(t *testing.T) {
	expectedDirs := []string{
		"/etc/udev/rules.d",
		"/run/udev/rules.d",
		"/lib/udev/rules.d",
		"/usr/lib/udev/rules.d",
	}

	if len(udevDirs) != len(expectedDirs) {
		t.Fatalf("expected %d default udevDirs, got %d", len(expectedDirs), len(udevDirs))
	}
	for i, d := range expectedDirs {
		if udevDirs[i] != d {
			t.Errorf("udevDirs[%d] = %q, want %q", i, udevDirs[i], d)
		}
	}
}

func testUdevSymlinks(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)

	// Dangling symlink as target binary
	danglingBin := filepath.Join(tmpDir, "dangling_bin")
	_ = os.Symlink(filepath.Join(tmpDir, "nonexistent.bin"), danglingBin)

	// Circular symlinks as target binary
	symA := filepath.Join(tmpDir, "circular_a")
	symB := filepath.Join(tmpDir, "circular_b")
	_ = os.Symlink(symB, symA)
	_ = os.Symlink(symA, symB)

	rulePath := filepath.Join(tmpDir, "symlinks.rules")
	content := fmt.Sprintf(`ACTION=="add", RUN+="%s"
ACTION=="add", RUN+="%s"
`, danglingBin, symA)
	createUdevTestFile(t, rulePath, content, 0644)

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor failed on symlink targets: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for dangling/circular symlinks, got %d: %+v", len(results), results)
	}
}

func testUdevHostExecution(t *testing.T) {
	// Execute against real host udev directories
	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor failed on host execution: %v", err)
	}

	for i, r := range results {
		if r.Path == "" || r.RuleFile == "" || r.Directive == "" {
			t.Errorf("[%d] empty path/rule_file/directive: %+v", i, r)
		}
		if r.RiskLevel != "CRITICAL" || !r.IsDangerous {
			t.Errorf("[%d] expected CRITICAL and dangerous: %+v", i, r)
		}
		if r.ComplianceTag == "" {
			t.Errorf("[%d] empty compliance tag: %+v", i, r)
		}
	}
}

func testUdevDACModes(t *testing.T) {
	t.Run("CanWritePOSIX", testUdevDACCanWrite)
	t.Run("FilesystemScan", testUdevDACScan)
}

func testUdevDACCanWrite(t *testing.T) {
	ctx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "dacuser",
		GIDs:     map[int]bool{1000: true, 2000: true},
	}

	// Owner checks: UID matches -> only owner write bit matters
	if !ctx.CanWrite(1000, 9999, 0600) || !ctx.CanWrite(1000, 9999, 0200) {
		t.Errorf("expected CanWrite=true for owner write")
	}
	if ctx.CanWrite(1000, 9999, 0477) {
		t.Errorf("expected CanWrite=false for owner 0477 (owner stop check)")
	}
	if ctx.CanWrite(1000, 9999, 0555) {
		t.Errorf("expected CanWrite=false for owner 0555")
	}

	// Group checks: UID differs, GID matches -> only group write bit matters
	if !ctx.CanWrite(9999, 1000, 0060) || !ctx.CanWrite(9999, 2000, 0020) {
		t.Errorf("expected CanWrite=true for group write")
	}
	if ctx.CanWrite(9999, 2000, 0057) {
		t.Errorf("expected CanWrite=false for group 0057 (group stop check)")
	}

	// World checks: neither UID nor GID matches -> other write bit matters
	if !ctx.CanWrite(9999, 8888, 0002) || !ctx.CanWrite(9999, 8888, 0666) {
		t.Errorf("expected CanWrite=true for world write")
	}
	if ctx.CanWrite(9999, 8888, 0644) {
		t.Errorf("expected CanWrite=false for world 0644")
	}
}

func testUdevDACScan(t *testing.T) {
	tmpDir := setupUdevTestEnv(t)

	ruleOwnerWritable := filepath.Join(tmpDir, "owner_writable.rules")
	createUdevTestFile(t, ruleOwnerWritable, "# owner writable\n", 0600)

	ruleOwnerNonWritable := filepath.Join(tmpDir, "owner_non_writable.rules")
	createUdevTestFile(t, ruleOwnerNonWritable, "# owner non writable\n", 0477)

	ruleGroupWritable := filepath.Join(tmpDir, "group_writable.rules")
	createUdevTestFile(t, ruleGroupWritable, "# group writable\n", 0660)

	// User owns file -> 0600 is writable, 0477 stops at owner bit
	setTestUserContext(t, &UserContext{
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Username: "runner",
		GIDs:     map[int]bool{os.Getgid(): true},
	})

	results, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor failed: %v", err)
	}

	foundOwnerWritable, foundOwnerNonWritable := false, false
	for _, r := range results {
		if r.Path == ruleOwnerWritable && r.Directive == "file_permissions" {
			foundOwnerWritable = true
		}
		if r.Path == ruleOwnerNonWritable {
			foundOwnerNonWritable = true
		}
	}

	if !foundOwnerWritable {
		t.Errorf("expected finding for owner-writable rule %s", ruleOwnerWritable)
	}
	if foundOwnerNonWritable {
		t.Errorf("unexpected finding for owner-non-writable rule %s (mode 0477)", ruleOwnerNonWritable)
	}

	// Group check: synthetic UID 99999, but primary GID matches runner
	setTestUserContext(t, &UserContext{
		UID:      99999,
		GID:      os.Getgid(),
		Username: "groupmember",
		GIDs:     map[int]bool{os.Getgid(): true},
	})

	resultsGroup, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor failed on group check: %v", err)
	}

	foundGroupWritable := false
	for _, r := range resultsGroup {
		if r.Path == ruleGroupWritable && r.Directive == "file_permissions" {
			foundGroupWritable = true
		}
	}
	if !foundGroupWritable {
		t.Errorf("expected finding for group-writable rule %s", ruleGroupWritable)
	}
}

func buildGoldenUdevRecords(t *testing.T, tmpDir string) []UdevResult {
	setupUdevTestEnv(t)
	origDirs := udevDirs
	udevDirs = []string{tmpDir}
	t.Cleanup(func() { udevDirs = origDirs })

	binDir := filepath.Join(tmpDir, "bin")
	runBin := filepath.Join(binDir, "udev_run.sh")
	progBin := filepath.Join(binDir, "udev_prog.sh")
	importBin := filepath.Join(binDir, "udev_import.sh")

	createUdevTestFile(t, runBin, "#!/bin/sh\nexit 0\n", 0777)
	createUdevTestFile(t, progBin, "#!/bin/sh\nexit 0\n", 0777)
	createUdevTestFile(t, importBin, "#!/bin/sh\nexit 0\n", 0777)

	rule1 := filepath.Join(tmpDir, "10-writable.rules")
	createUdevTestFile(t, rule1, "# Writable rule file\n", 0666)

	rule2 := filepath.Join(tmpDir, "20-triggers.rules")
	rule2Content := fmt.Sprintf(`ACTION=="add", SUBSYSTEM=="net", RUN+="%s --reload"
ACTION=="add", SUBSYSTEM=="block", PROGRAM="%s"
ACTION=="change", SUBSYSTEM=="usb", IMPORT{program}+="%s"
`, runBin, progBin, importBin)
	createUdevTestFile(t, rule2, rule2Content, 0644)

	rawResults, err := ScanUdevAuditor()
	if err != nil {
		t.Fatalf("ScanUdevAuditor failed in golden builder: %v", err)
	}

	var records []UdevResult
	for _, r := range rawResults {
		records = append(records, normalizeUdevResult(r, tmpDir))
	}
	return records
}

func testUdevGoldenJSON(t *testing.T) {
	tmpDir := t.TempDir()
	records := buildGoldenUdevRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_udev.json")
	wantBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("failed to read golden file %s: %v", goldenPath, err)
	}

	gotStr := strings.TrimSpace(buf.String())
	wantStr := strings.TrimSpace(string(wantBytes))
	if gotStr != wantStr {
		t.Fatalf("golden mismatch for %s:\n--- GOT ---\n%s\n--- WANT ---\n%s", goldenPath, gotStr, wantStr)
	}
}
