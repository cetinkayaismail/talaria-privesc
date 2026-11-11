package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSysctl executes characterization tests for scanners/sysctl.go (M11 Wave 2).
func TestSysctl(t *testing.T) {
	t.Run("T0.5.1_Positive", testSysctlPositive)
	t.Run("T0.5.2_NegativeBoundary", testSysctlNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testSysctlEmptyMissing)
	t.Run("T0.5.4_Malformed", testSysctlMalformed)
	t.Run("T0.5.5_LargePayload", testSysctlLargePayload)
	t.Run("T0.5.6_PermissionDenied", testSysctlPermissionDenied)
	t.Run("T0.5.7_InvariantsAndSymlinks", testSysctlInvariantsAndSymlinks)
	t.Run("T0.5.8_HostExecution", testSysctlHostExecution)
	t.Run("T0.5.9_IsStatReadableAndDAC", testSysctlIsStatReadableAndDAC)
	t.Run("T0.5.10_GoldenJSON", testSysctlGoldenJSON)
}

type sysctlMockFileInfo struct {
	name    string
	size    int64
	mode    os.FileMode
	modTime time.Time
	isDir   bool
	sys     interface{}
}

func (m sysctlMockFileInfo) Name() string       { return m.name }
func (m sysctlMockFileInfo) Size() int64        { return m.size }
func (m sysctlMockFileInfo) Mode() os.FileMode  { return m.mode }
func (m sysctlMockFileInfo) ModTime() time.Time { return m.modTime }
func (m sysctlMockFileInfo) IsDir() bool        { return m.isDir }
func (m sysctlMockFileInfo) Sys() interface{}   { return m.sys }

func backupAndRestoreSysctlChecks(t *testing.T) {
	t.Helper()
	orig := make([]sysctlCheck, len(sysctlChecks))
	copy(orig, sysctlChecks)
	t.Cleanup(func() {
		sysctlChecks = orig
	})
}


func redirectSysctlChecks(t *testing.T, values map[string]string) string {
	t.Helper()
	backupAndRestoreSysctlChecks(t)
	setTestUserContext(t, nil)

	tmpDir := t.TempDir()
	newChecks := make([]sysctlCheck, len(sysctlChecks))
	for i, c := range sysctlChecks {
		filePath := filepath.Join(tmpDir, c.KeyName)
		if val, ok := values[c.KeyName]; ok {
			if err := os.WriteFile(filePath, []byte(val), 0644); err != nil {
				t.Fatalf("failed to write %s: %v", filePath, err)
			}
		}
		c.ProcPath = filePath
		newChecks[i] = c
	}
	sysctlChecks = newChecks
	return tmpDir
}

func assertSysctlFindingInvariants(t *testing.T, r SysctlResult, expKey, expVal, expExp string) {
	t.Helper()
	if r.Key != expKey {
		t.Errorf("got Key %q, want %q", r.Key, expKey)
	}
	if r.CurrentValue != expVal {
		t.Errorf("got CurrentValue %q, want %q", r.CurrentValue, expVal)
	}
	if r.ExpectedVal != expExp {
		t.Errorf("got ExpectedVal %q, want %q", r.ExpectedVal, expExp)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous=true for key %s", r.Key)
	}
}

func testSysctlPositive(t *testing.T) {
	values := map[string]string{
		"fs.protected_symlinks":            "0",
		"fs.protected_hardlinks":           "0",
		"fs.suid_dumpable":                 "2",
		"kernel.unprivileged_bpf_disabled": "0",
		"kernel.kptr_restrict":             "0",
		"kernel.dmesg_restrict":            "0",
		"kernel.yama.ptrace_scope":         "0",
		"kernel.perf_event_paranoid":       "1",
	}
	redirectSysctlChecks(t, values)

	results, err := ScanSysctlHardening()
	if err != nil {
		t.Fatalf("ScanSysctlHardening failed: %v", err)
	}
	if len(results) != 8 {
		t.Fatalf("expected 8 findings, got %d", len(results))
	}

	for i, res := range results {
		chk := sysctlChecks[i]
		expectedJoin := strings.Join(chk.Expected, " or ")
		assertSysctlFindingInvariants(t, res, chk.KeyName, values[chk.KeyName], expectedJoin)
		if res.RiskLevel != chk.RiskLevel {
			t.Errorf("key %s: got RiskLevel %q, want %q", res.Key, res.RiskLevel, chk.RiskLevel)
		}
		if res.Reason != chk.Reason {
			t.Errorf("key %s: got Reason %q, want %q", res.Key, res.Reason, chk.Reason)
		}
		wantRem := fmt.Sprintf("sysctl -w %s=%s", chk.KeyName, chk.Expected[0])
		if res.Remediation != wantRem {
			t.Errorf("key %s: got Remediation %q, want %q", res.Key, res.Remediation, wantRem)
		}
		wantExploit := fmt.Sprintf("Recommended baseline: %s (current: %s). Fix: %s", expectedJoin, values[chk.KeyName], chk.ExploitHint)
		if res.ExploitHint != wantExploit {
			t.Errorf("key %s: got ExploitHint %q, want %q", res.Key, res.ExploitHint, wantExploit)
		}
		if res.ComplianceTag != "CIS-Linux-1.5.2 / NIST-SI-16" {
			t.Errorf("key %s: unexpected tag %q", res.Key, res.ComplianceTag)
		}
	}
}

func testSysctlNegativeBoundary(t *testing.T) {
	t.Run("AllCompliant", testSysctlNegativeAllCompliant)
	t.Run("MultiChoiceExpected", testSysctlMultiChoiceExpected)
	t.Run("WhitespaceTrimming", testSysctlWhitespaceTrimming)
}

func testSysctlNegativeAllCompliant(t *testing.T) {
	values := map[string]string{
		"fs.protected_symlinks":            "1",
		"fs.protected_hardlinks":           "1",
		"fs.suid_dumpable":                 "0",
		"kernel.unprivileged_bpf_disabled": "1",
		"kernel.kptr_restrict":             "1",
		"kernel.dmesg_restrict":            "1",
		"kernel.yama.ptrace_scope":         "1",
		"kernel.perf_event_paranoid":       "2",
	}
	redirectSysctlChecks(t, values)

	results, err := ScanSysctlHardening()
	if err != nil {
		t.Fatalf("ScanSysctlHardening returned error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for fully compliant config, got %d: %+v", len(results), results)
	}
}

func testSysctlMultiChoiceExpected(t *testing.T) {
	validCases := []struct {
		key string
		val string
	}{
		{"kernel.unprivileged_bpf_disabled", "1"},
		{"kernel.unprivileged_bpf_disabled", "2"},
		{"kernel.kptr_restrict", "1"},
		{"kernel.kptr_restrict", "2"},
		{"kernel.yama.ptrace_scope", "1"},
		{"kernel.yama.ptrace_scope", "2"},
		{"kernel.yama.ptrace_scope", "3"},
		{"kernel.perf_event_paranoid", "2"},
		{"kernel.perf_event_paranoid", "3"},
	}

	for _, tc := range validCases {
		redirectSysctlChecks(t, map[string]string{tc.key: tc.val})
		res, err := ScanSysctlHardening()
		if err != nil || len(res) != 0 {
			t.Errorf("key %s with compliant val %q produced findings: %+v, err: %v", tc.key, tc.val, res, err)
		}
	}

	for _, invalid := range []string{"-1", "0", "1", "4"} {
		redirectSysctlChecks(t, map[string]string{"kernel.perf_event_paranoid": invalid})
		res, err := ScanSysctlHardening()
		if err != nil || len(res) != 1 || res[0].CurrentValue != invalid {
			t.Errorf("perf_event_paranoid with invalid val %q: expected 1 finding, got %+v, err: %v", invalid, res, err)
		}
	}
}

func testSysctlWhitespaceTrimming(t *testing.T) {
	redirectSysctlChecks(t, map[string]string{
		"fs.protected_symlinks": "  1 \n\t\r\n",
		"fs.suid_dumpable":      " 0\n",
	})
	results, err := ScanSysctlHardening()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings after whitespace trimming, got %+v", results)
	}
}

func testSysctlEmptyMissing(t *testing.T) {
	t.Run("MissingProcfs", testSysctlMissingProcfs)
	t.Run("EmptyProcfs", testSysctlEmptyProcfs)
}

func testSysctlMissingProcfs(t *testing.T) {
	redirectSysctlChecks(t, map[string]string{})
	results, err := ScanSysctlHardening()
	if err != nil {
		t.Fatalf("expected nil error on missing procfs files, got: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings on missing procfs files, got: %+v", results)
	}
}

func testSysctlEmptyProcfs(t *testing.T) {
	redirectSysctlChecks(t, map[string]string{
		"fs.protected_symlinks":  "",
		"fs.protected_hardlinks": "   \n\t",
	})
	results, err := ScanSysctlHardening()
	if err != nil {
		t.Fatalf("expected nil error on empty procfs files, got: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 findings for empty/whitespace procfs files, got: %d", len(results))
	}
	for _, r := range results {
		if r.CurrentValue != "" {
			t.Errorf("expected empty CurrentValue for %s, got %q", r.Key, r.CurrentValue)
		}
	}
}

func testSysctlMalformed(t *testing.T) {
	cases := []struct {
		raw      string
		expected string
		flagged  bool
	}{
		{"1 0", "1 0", true},
		{"01", "01", true},
		{"true", "true", true},
		{"# 1", "# 1", true},
		{"-1", "-1", true},
		{"1\r\n", "1", false},
		{"0\r\n", "0", true},
	}

	for _, tc := range cases {
		redirectSysctlChecks(t, map[string]string{"fs.protected_symlinks": tc.raw})
		results, err := ScanSysctlHardening()
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", tc.raw, err)
		}
		if tc.flagged {
			if len(results) != 1 || results[0].CurrentValue != tc.expected {
				t.Errorf("val %q: expected 1 finding with val %q, got: %+v", tc.raw, tc.expected, results)
			}
		} else {
			if len(results) != 0 {
				t.Errorf("val %q: expected compliant (0 findings), got: %+v", tc.raw, results)
			}
		}
	}
}

func testSysctlLargePayload(t *testing.T) {
	largeWhitespace := strings.Repeat(" ", 70000) + "1\n"
	redirectSysctlChecks(t, map[string]string{"fs.protected_symlinks": largeWhitespace})
	results, err := ScanSysctlHardening()
	if err != nil {
		t.Fatalf("large whitespace read failed: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for trimmed large payload, got %+v", results)
	}

	largeNonCompliant := strings.Repeat("0", 70000)
	redirectSysctlChecks(t, map[string]string{"fs.protected_symlinks": largeNonCompliant})
	results, err = ScanSysctlHardening()
	if err != nil {
		t.Fatalf("large payload read failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding for large payload, got %d", len(results))
	}
	if len(results[0].CurrentValue) != 70000 {
		t.Errorf("expected CurrentValue length 70000, got %d", len(results[0].CurrentValue))
	}
}

func testSysctlPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping permission denied test under root")
	}

	backupAndRestoreSysctlChecks(t)
	setTestUserContext(t, nil)

	tmpDir := t.TempDir()
	unreadableFile := filepath.Join(tmpDir, "unreadable_sysctl")
	if err := os.WriteFile(unreadableFile, []byte("0"), 0000); err != nil {
		t.Fatalf("failed to create unreadable file: %v", err)
	}

	sysctlChecks = []sysctlCheck{
		{
			ProcPath:  unreadableFile,
			KeyName:   "fs.protected_symlinks",
			Expected:  []string{"1"},
			RiskLevel: "HIGH",
		},
	}

	results, err := ScanSysctlHardening()
	if err != nil {
		t.Fatalf("expected nil error on unreadable sysctl, got %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings on unreadable sysctl file, got %+v", results)
	}
}

func testSysctlInvariantsAndSymlinks(t *testing.T) {
	t.Run("TableInvariants", testSysctlTableInvariants)
	t.Run("Symlinks", testSysctlSymlinks)
}

func testSysctlTableInvariants(t *testing.T) {
	expectedKeys := []string{
		"fs.protected_symlinks",
		"fs.protected_hardlinks",
		"fs.suid_dumpable",
		"kernel.unprivileged_bpf_disabled",
		"kernel.kptr_restrict",
		"kernel.dmesg_restrict",
		"kernel.yama.ptrace_scope",
		"kernel.perf_event_paranoid",
	}

	if len(sysctlChecks) != 8 {
		t.Fatalf("expected exactly 8 default sysctlChecks, got %d", len(sysctlChecks))
	}

	for i, chk := range sysctlChecks {
		if chk.KeyName != expectedKeys[i] {
			t.Errorf("index %d: got key %q, want %q", i, chk.KeyName, expectedKeys[i])
		}
		if !strings.HasPrefix(chk.ProcPath, "/proc/sys/") {
			t.Errorf("key %s: invalid procfs path: %q", chk.KeyName, chk.ProcPath)
		}
		if len(chk.Expected) == 0 {
			t.Errorf("key %s: Expected slice is empty", chk.KeyName)
		}
		switch chk.RiskLevel {
		case "HIGH", "CRITICAL", "MEDIUM":
		default:
			t.Errorf("key %s: unexpected RiskLevel %q", chk.KeyName, chk.RiskLevel)
		}
		if chk.Reason == "" || chk.ExploitHint == "" {
			t.Errorf("key %s: empty Reason or ExploitHint", chk.KeyName)
		}
	}
}

func testSysctlSymlinks(t *testing.T) {
	backupAndRestoreSysctlChecks(t)
	setTestUserContext(t, nil)
	tmpDir := t.TempDir()

	realFile := filepath.Join(tmpDir, "real_symlinks")
	if err := os.WriteFile(realFile, []byte("0"), 0644); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	validSymlink := filepath.Join(tmpDir, "valid_symlink")
	_ = os.Symlink(realFile, validSymlink)

	danglingSymlink := filepath.Join(tmpDir, "dangling_symlink")
	_ = os.Symlink(filepath.Join(tmpDir, "nonexistent"), danglingSymlink)

	circA := filepath.Join(tmpDir, "circ_a")
	circB := filepath.Join(tmpDir, "circ_b")
	_ = os.Symlink(circB, circA)
	_ = os.Symlink(circA, circB)

	sysctlChecks = []sysctlCheck{
		{ProcPath: validSymlink, KeyName: "fs.protected_symlinks", Expected: []string{"1"}, RiskLevel: "HIGH"},
		{ProcPath: danglingSymlink, KeyName: "fs.protected_hardlinks", Expected: []string{"1"}, RiskLevel: "HIGH"},
		{ProcPath: circA, KeyName: "fs.suid_dumpable", Expected: []string{"0"}, RiskLevel: "HIGH"},
	}

	results, err := ScanSysctlHardening()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 || results[0].Key != "fs.protected_symlinks" {
		t.Fatalf("expected exactly 1 finding for valid symlink, got %+v", results)
	}
}

func testSysctlHostExecution(t *testing.T) {
	results, err := ScanSysctlHardening()
	if err != nil {
		t.Fatalf("ScanSysctlHardening on host returned error: %v", err)
	}

	foundKeys := make(map[string]bool)
	for _, r := range results {
		foundKeys[r.Key] = true
		if !r.IsDangerous {
			t.Errorf("host finding %s is not marked IsDangerous", r.Key)
		}
		if r.ExpectedVal == "" || r.RiskLevel == "" {
			t.Errorf("host finding %s has missing metadata: %+v", r.Key, r)
		}
	}

	for _, chk := range sysctlChecks {
		data, readErr := os.ReadFile(chk.ProcPath)
		if readErr != nil {
			continue
		}
		val := strings.TrimSpace(string(data))
		isCompliant := false
		for _, exp := range chk.Expected {
			if val == exp {
				isCompliant = true
				break
			}
		}
		if !isCompliant && !foundKeys[chk.KeyName] {
			t.Errorf("host sysctl %s is non-compliant (%q), but was not reported", chk.KeyName, val)
		}
		if isCompliant && foundKeys[chk.KeyName] {
			t.Errorf("host sysctl %s is compliant (%q), but was falsely reported", chk.KeyName, val)
		}
	}
}

func testSysctlIsStatReadableAndDAC(t *testing.T) {
	t.Run("IsStatReadableModes", testSysctlIsStatReadableModes)
	t.Run("DACWritable", testSysctlDACWritable)
}

func testSysctlIsStatReadableModes(t *testing.T) {
	cases := []struct {
		mode os.FileMode
		want bool
	}{
		{0600, false},
		{0640, false},
		{0644, true},
		{0004, true},
		{0000, false},
		{0755, true},
		{0750, false},
	}

	contexts := []*UserContext{
		nil,
		{UID: 0, GID: 0},
		{UID: 1000, GID: 1000},
	}

	for _, ctx := range contexts {
		for _, tc := range cases {
			fi := sysctlMockFileInfo{mode: tc.mode}
			got := isStatReadable(fi, ctx)
			if got != tc.want {
				t.Errorf("mode %04o with ctx %+v: got %v, want %v", tc.mode, ctx, got, tc.want)
			}
		}
	}
}

func testSysctlDACWritable(t *testing.T) {
	ctx := &UserContext{UID: 1000, GID: 1000, GIDs: map[int]bool{1000: true}}

	if isStatWritable(sysctlMockFileInfo{sys: nil}, ctx) {
		t.Errorf("expected isStatWritable=false when Sys is nil")
	}

	if isStatWritable(sysctlMockFileInfo{sys: "not_stat"}, ctx) {
		t.Errorf("expected isStatWritable=false when Sys is not stat_t")
	}

	ownerStat := &syscall.Stat_t{Uid: 1000, Gid: 1000}
	if !isStatWritable(sysctlMockFileInfo{mode: 0600, sys: ownerStat}, ctx) {
		t.Errorf("expected isStatWritable=true for owner writable")
	}

	otherStat := &syscall.Stat_t{Uid: 0, Gid: 0}
	if isStatWritable(sysctlMockFileInfo{mode: 0600, sys: otherStat}, ctx) {
		t.Errorf("expected isStatWritable=false for root-only file")
	}
}

func testSysctlGoldenJSON(t *testing.T) {
	fixtureValues := map[string]string{
		"fs.protected_symlinks":            "0",
		"fs.protected_hardlinks":           "1",
		"fs.suid_dumpable":                 "2",
		"kernel.unprivileged_bpf_disabled": "1",
		"kernel.kptr_restrict":             "0",
		"kernel.dmesg_restrict":            "0",
		"kernel.yama.ptrace_scope":         "0",
		"kernel.perf_event_paranoid":       "2",
	}
	redirectSysctlChecks(t, fixtureValues)

	results, err := ScanSysctlHardening()
	if err != nil {
		t.Fatalf("ScanSysctlHardening returned error: %v", err)
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_sysctl.json")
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
