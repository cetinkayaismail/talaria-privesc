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

// TestCronDirsAuditor executes characterization tests for scanners/cron_dirs.go (M11 Wave 2).
func TestCronDirsAuditor(t *testing.T) {
	t.Run("T0.5.1_Positive", testCronDirsPositive)
	t.Run("T0.5.2_NegativeBoundary", testCronDirsNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testCronDirsEmptyMissing)
	t.Run("T0.5.4_Malformed", testCronDirsMalformed)
	t.Run("T0.5.5_LongPath", testCronDirsLongPath)
	t.Run("T0.5.6_PermissionDenied", testCronDirsPermissionDenied)
	t.Run("T0.5.7_Symlinks", testCronDirsSymlinks)
	t.Run("T0.5.8_HostExecution", testCronDirsHostExecution)
	t.Run("T0.5.9_DACAndRemediationBranches", testCronDirsDACAndRemediationBranches)
	t.Run("T0.5.10_GoldenJSON", testCronDirsGoldenJSON)
}

// setupCronDirsTestEnv saves package globals, overrides cachedUserCtx, and registers cleanups.
func setupCronDirsTestEnv(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	origDirs := make([]string, len(targetCronDirs))
	copy(origDirs, targetCronDirs)
	t.Cleanup(func() {
		targetCronDirs = origDirs
	})

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Username: "talariatest",
		GIDs:     map[int]bool{os.Getgid(): true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	return tmpDir
}

// createCronDir creates a directory with requested mode and registers cleanup.
func createCronDir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatalf("failed to create dir %s: %v", path, err)
	}
	if mode != 0755 {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("failed to chmod dir %s: %v", path, err)
		}
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0755)
	})
}

// createCronFile writes content to a file with requested mode and registers cleanup.
func createCronFile(t *testing.T, path string, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("failed to create parent dir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("failed to write file %s: %v", path, err)
	}
	if mode != 0644 {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("failed to chmod file %s: %v", path, err)
		}
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0644)
	})
}

// testCronDirsPositive validates T0.5.1 detection of all 9 writable cron drop-in locations.
func testCronDirsPositive(t *testing.T) {
	tmpDir := setupCronDirsTestEnv(t)

	paths := []string{
		filepath.Join(tmpDir, "cron.d"),
		filepath.Join(tmpDir, "cron.daily"),
		filepath.Join(tmpDir, "cron.hourly"),
		filepath.Join(tmpDir, "cron.weekly"),
		filepath.Join(tmpDir, "cron.monthly"),
		filepath.Join(tmpDir, "crontab"),
		filepath.Join(tmpDir, "var_spool_cron"),
		filepath.Join(tmpDir, "var_spool_cron_crontabs"),
		filepath.Join(tmpDir, "systemd_system"),
	}

	for i, p := range paths {
		if i == 5 {
			createCronFile(t, p, "# test crontab\n", 0644)
		} else {
			createCronDir(t, p, 0755)
		}
	}

	targetCronDirs = paths
	results, err := ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("ScanCronDirsAuditor returned unexpected error: %v", err)
	}
	if len(results) != len(paths) {
		t.Fatalf("expected %d results, got %d", len(paths), len(results))
	}

	for i, res := range results {
		wantPath := paths[i]
		if res.Path != wantPath {
			t.Errorf("[%d] Path mismatch: got %s, want %s", i, res.Path, wantPath)
		}
		if res.RiskLevel != "CRITICAL" {
			t.Errorf("[%d] RiskLevel mismatch: got %s, want CRITICAL", i, res.RiskLevel)
		}
		if res.ComplianceTag != "CIS-Linux-5.1.7 / DISA-STIG-V-230380" {
			t.Errorf("[%d] ComplianceTag mismatch: got %s", i, res.ComplianceTag)
		}
		if !res.IsDangerous {
			t.Errorf("[%d] expected IsDangerous=true", i)
		}
		wantReason := fmt.Sprintf("Directory '%s' is writable by current user — unprivileged user can drop new crontab or systemd unit files to execute arbitrary commands as root", wantPath)
		if res.Reason != wantReason {
			t.Errorf("[%d] Reason mismatch: got %q, want %q", i, res.Reason, wantReason)
		}
		wantExploit := fmt.Sprintf("echo '* * * * * root /tmp/rootshell' > %s/evil_cron", wantPath)
		if res.ExploitHint != wantExploit {
			t.Errorf("[%d] ExploitHint mismatch: got %q, want %q", i, res.ExploitHint, wantExploit)
		}
		wantRem := fmt.Sprintf("chown root:root %s && chmod 0700 %s", wantPath, wantPath)
		if res.Remediation != wantRem {
			t.Errorf("[%d] Remediation mismatch: got %q, want %q", i, res.Remediation, wantRem)
		}
	}
}

// testCronDirsNegativeBoundary validates T0.5.2 boundary conditions (0 false positives).
func testCronDirsNegativeBoundary(t *testing.T) {
	tmpDir := setupCronDirsTestEnv(t)

	dirRO := filepath.Join(tmpDir, "cron.d")
	fileRO := filepath.Join(tmpDir, "crontab")
	createCronDir(t, dirRO, 0555)
	createCronFile(t, fileRO, "# ro crontab\n", 0444)

	targetCronDirs = []string{dirRO, fileRO}

	// Boundary 1: Owner matches, but read-only modes (0555, 0444) prevent write.
	results, err := ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("unexpected error in boundary 1: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results for owner read-only, got %d", len(results))
	}

	// Boundary 2: Standard permissions (0755, 0644), foreign user (neither UID nor GID match).
	dirStd := filepath.Join(tmpDir, "cron.daily")
	fileStd := filepath.Join(tmpDir, "crontab.std")
	createCronDir(t, dirStd, 0755)
	createCronFile(t, fileStd, "# std\n", 0644)

	cachedUserCtx = &UserContext{
		UID:      os.Getuid() + 5000,
		GID:      os.Getgid() + 5000,
		Username: "foreignuser",
		GIDs:     map[int]bool{},
	}
	targetCronDirs = []string{dirStd, fileStd}

	results, err = ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("unexpected error in boundary 2: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results for foreign user, got %d", len(results))
	}
}

// testCronDirsEmptyMissing validates T0.5.3 resilience to non-existent paths and nil contexts.
func testCronDirsEmptyMissing(t *testing.T) {
	tmpDir := setupCronDirsTestEnv(t)

	// Case 1: Non-existent paths
	targetCronDirs = []string{
		filepath.Join(tmpDir, "nonexistent1"),
		filepath.Join(tmpDir, "missing", "cron.d"),
	}
	results, err := ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("unexpected error for missing paths: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings for non-existent paths, got %d", len(results))
	}

	// Case 2: Empty slice
	targetCronDirs = []string{}
	results, err = ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("unexpected error for empty targetCronDirs: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings for empty targetCronDirs, got %d", len(results))
	}

	// Case 3: Nil UserContext
	origCtx := cachedUserCtx
	cachedUserCtx = nil
	t.Cleanup(func() { cachedUserCtx = origCtx })

	results, err = ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("unexpected error for nil UserContext: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings for nil UserContext, got %d", len(results))
	}
}

// testCronDirsMalformed validates T0.5.4 handling of spaces, special chars, and type mismatches.
func testCronDirsMalformed(t *testing.T) {
	tmpDir := setupCronDirsTestEnv(t)

	pSpaces := filepath.Join(tmpDir, "cron dir with spaces")
	pSpecial := filepath.Join(tmpDir, "cron!@#$%^&*()_+{}[]")
	pFileAsDir := filepath.Join(tmpDir, "file_as_dir.d")
	pDirAsFile := filepath.Join(tmpDir, "dir_as_file")

	createCronDir(t, pSpaces, 0755)
	createCronDir(t, pSpecial, 0755)
	createCronFile(t, pFileAsDir, "plain text\n", 0644)
	createCronDir(t, pDirAsFile, 0755)

	targetCronDirs = []string{pSpaces, pSpecial, pFileAsDir, pDirAsFile}
	results, err := ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("unexpected error for malformed paths: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("expected 4 findings for malformed paths, got %d", len(results))
	}
	for i, r := range results {
		if r.RiskLevel != "CRITICAL" {
			t.Errorf("[%d] expected CRITICAL risk, got %s", i, r.RiskLevel)
		}
	}
}

// testCronDirsLongPath validates T0.5.5 detection on deeply nested paths (> 200 chars).
func testCronDirsLongPath(t *testing.T) {
	tmpDir := setupCronDirsTestEnv(t)

	sub := strings.Repeat("long_cron_segment_", 5)
	longPath := filepath.Join(tmpDir, sub, sub, "cron.d")
	if len(longPath) < 200 {
		t.Fatalf("constructed path length %d is less than 200 chars", len(longPath))
	}

	createCronDir(t, longPath, 0755)
	targetCronDirs = []string{longPath}

	results, err := ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("unexpected error on long path: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding on long path, got %d", len(results))
	}
	if results[0].Path != longPath {
		t.Errorf("Path mismatch on long path: got %s, want %s", results[0].Path, longPath)
	}
}

// testCronDirsPermissionDenied validates T0.5.6 graceful degradation under unreadable parents.
func testCronDirsPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping permission denied test under root")
	}

	tmpDir := setupCronDirsTestEnv(t)
	parent := filepath.Join(tmpDir, "restricted_dir")
	child := filepath.Join(parent, "cron.d")

	createCronDir(t, child, 0755)
	if err := os.Chmod(parent, 0000); err != nil {
		t.Fatalf("failed to chmod parent 0000: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(parent, 0755)
	})

	targetCronDirs = []string{child}
	results, err := ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("unexpected error on permission denied: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings on unreadable parent, got %d", len(results))
	}
}

// testCronDirsSymlinks validates T0.5.7 symlink traversal and loop handling.
func testCronDirsSymlinks(t *testing.T) {
	tmpDir := setupCronDirsTestEnv(t)

	targetWritable := filepath.Join(tmpDir, "target_writable")
	createCronDir(t, targetWritable, 0755)
	symWritable := filepath.Join(tmpDir, "sym_writable")
	if err := os.Symlink(targetWritable, symWritable); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}

	targetRO := filepath.Join(tmpDir, "target_ro")
	createCronDir(t, targetRO, 0555)
	symRO := filepath.Join(tmpDir, "sym_ro")
	if err := os.Symlink(targetRO, symRO); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}

	dangling := filepath.Join(tmpDir, "sym_dangling")
	if err := os.Symlink(filepath.Join(tmpDir, "does_not_exist"), dangling); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}

	circA := filepath.Join(tmpDir, "circ_a")
	circB := filepath.Join(tmpDir, "circ_b")
	if err := os.Symlink(circB, circA); err != nil {
		t.Fatalf("failed to create circular symlink A: %v", err)
	}
	if err := os.Symlink(circA, circB); err != nil {
		t.Fatalf("failed to create circular symlink B: %v", err)
	}

	targetCronDirs = []string{symWritable, symRO, dangling, circA}
	results, err := ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("unexpected error on symlinks: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected exactly 1 finding for symlinks, got %d", len(results))
	}
	if results[0].Path != symWritable {
		t.Errorf("expected finding path %s, got %s", symWritable, results[0].Path)
	}
}

// testCronDirsHostExecution runs a live smoke audit across host drop-in directories (T0.5.8).
func testCronDirsHostExecution(t *testing.T) {
	tmpDir := setupCronDirsTestEnv(t)
	_ = tmpDir

	if len(targetCronDirs) != 9 {
		t.Fatalf("expected 9 default targetCronDirs, got %d", len(targetCronDirs))
	}

	expectedPrefixes := []string{"/etc/cron", "/var/spool/cron", "/etc/systemd/system"}
	for _, p := range targetCronDirs {
		matched := false
		for _, prefix := range expectedPrefixes {
			if strings.HasPrefix(p, prefix) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("default targetCronDir %s did not match expected prefixes", p)
		}
	}

	if os.Geteuid() == 0 {
		cachedUserCtx = &UserContext{
			UID:      12345,
			GID:      12345,
			Username: "unprivileged_smoke",
			GIDs:     map[int]bool{12345: true},
		}
	}

	results, err := ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("ScanCronDirsAuditor returned error on host execution: %v", err)
	}
	for i, r := range results {
		if r.Path == "" || r.RiskLevel != "CRITICAL" || !r.IsDangerous {
			t.Errorf("[%d] invalid host finding fields: %+v", i, r)
		}
		if !strings.Contains(r.Reason, "writable") || !strings.Contains(r.Remediation, "chmod") {
			t.Errorf("[%d] incomplete text fields in host finding: %+v", i, r)
		}
	}
}

// testCronDirsDACAndRemediationBranches delegates T0.5.9 tests across truth table and remediation branches.
func testCronDirsDACAndRemediationBranches(t *testing.T) {
	tmpDir := setupCronDirsTestEnv(t)
	testCronDirsDACTruthTable(t, tmpDir)
	testCronDirsRemediationBranches(t, tmpDir)
}

// testCronDirsDACTruthTable validates POSIX DAC evaluation order (owner > group > other).
func testCronDirsDACTruthTable(t *testing.T, tmpDir string) {
	t.Helper()

	pOwnerRW := filepath.Join(tmpDir, "owner_rw")
	pOwnerRO := filepath.Join(tmpDir, "owner_ro")
	createCronDir(t, pOwnerRW, 0700)
	createCronDir(t, pOwnerRO, 0577)

	pGroupRW := filepath.Join(tmpDir, "group_rw")
	pGroupRO := filepath.Join(tmpDir, "group_ro")
	createCronDir(t, pGroupRW, 0570)
	createCronDir(t, pGroupRO, 0557)

	pWorldRW := filepath.Join(tmpDir, "world_rw")
	pWorldRO := filepath.Join(tmpDir, "world_ro")
	createCronDir(t, pWorldRW, 0507)
	createCronDir(t, pWorldRO, 0550)

	// Owner check
	targetCronDirs = []string{pOwnerRW, pOwnerRO}
	cachedUserCtx = &UserContext{UID: os.Getuid(), GID: os.Getgid() + 999}
	res, _ := ScanCronDirsAuditor()
	if len(res) != 1 || res[0].Path != pOwnerRW {
		t.Fatalf("owner DAC check failed: expected [%s], got %+v", pOwnerRW, res)
	}

	// Group check
	targetCronDirs = []string{pGroupRW, pGroupRO}
	cachedUserCtx = &UserContext{UID: os.Getuid() + 999, GID: os.Getgid(), GIDs: map[int]bool{os.Getgid(): true}}
	res, _ = ScanCronDirsAuditor()
	if len(res) != 1 || res[0].Path != pGroupRW {
		t.Fatalf("group DAC check failed: expected [%s], got %+v", pGroupRW, res)
	}

	// World check
	targetCronDirs = []string{pWorldRW, pWorldRO}
	cachedUserCtx = &UserContext{UID: os.Getuid() + 999, GID: os.Getgid() + 999, GIDs: map[int]bool{}}
	res, _ = ScanCronDirsAuditor()
	if len(res) != 1 || res[0].Path != pWorldRW {
		t.Fatalf("world DAC check failed: expected [%s], got %+v", pWorldRW, res)
	}
}

// testCronDirsRemediationBranches characterizes the path-specific remediation command quirks.
func testCronDirsRemediationBranches(t *testing.T, tmpDir string) {
	t.Helper()

	// Default fallback: any temp path (even ending in /crontab) receives chmod 0700
	tmpCrontab := filepath.Join(tmpDir, "etc", "crontab")
	createCronFile(t, tmpCrontab, "# temp crontab\n", 0666)
	targetCronDirs = []string{tmpCrontab}
	cachedUserCtx = &UserContext{UID: os.Getuid(), GID: os.Getgid()}

	res, err := ScanCronDirsAuditor()
	if err != nil || len(res) != 1 {
		t.Fatalf("unexpected result for default remediation branch: err=%v, len=%d", err, len(res))
	}
	wantDefaultRem := fmt.Sprintf("chown root:root %s && chmod 0700 %s", tmpCrontab, tmpCrontab)
	if res[0].Remediation != wantDefaultRem {
		t.Errorf("default remediation mismatch: got %q, want %q", res[0].Remediation, wantDefaultRem)
	}

	// Exact host path: /etc/crontab (chmod 0600)
	if _, err := os.Stat("/etc/crontab"); err == nil {
		targetCronDirs = []string{"/etc/crontab"}
		cachedUserCtx = &UserContext{UID: 0, GID: 0}
		hostRes, _ := ScanCronDirsAuditor()
		if len(hostRes) == 1 {
			wantCrontabRem := "chown root:root /etc/crontab && chmod 0600 /etc/crontab"
			if hostRes[0].Remediation != wantCrontabRem {
				t.Errorf("/etc/crontab remediation mismatch: got %q, want %q", hostRes[0].Remediation, wantCrontabRem)
			}
		}
	}

	// Exact host path: /etc/systemd/system (chmod 0755)
	if _, err := os.Stat("/etc/systemd/system"); err == nil {
		targetCronDirs = []string{"/etc/systemd/system"}
		cachedUserCtx = &UserContext{UID: 0, GID: 0}
		hostRes, _ := ScanCronDirsAuditor()
		if len(hostRes) == 1 {
			wantSystemdRem := "chown root:root /etc/systemd/system && chmod 0755 /etc/systemd/system"
			if hostRes[0].Remediation != wantSystemdRem {
				t.Errorf("/etc/systemd/system remediation mismatch: got %q, want %q", hostRes[0].Remediation, wantSystemdRem)
			}
		}
	}
}

// buildGoldenCronDirRecords creates deterministic fixtures and normalizes results for T0.5.10.
func buildGoldenCronDirRecords(t *testing.T, tmpDir string) []CronDirResult {
	t.Helper()

	p1 := filepath.Join(tmpDir, "etc", "cron.d")
	p2 := filepath.Join(tmpDir, "etc", "cron.daily")
	p3 := filepath.Join(tmpDir, "etc", "cron.hourly")
	p4 := filepath.Join(tmpDir, "etc", "crontab")
	p5 := filepath.Join(tmpDir, "var", "spool", "cron", "crontabs")
	p6 := filepath.Join(tmpDir, "etc", "systemd", "system")

	createCronDir(t, p1, 0777)
	createCronDir(t, p2, 0777)
	createCronDir(t, p3, 0555) // read-only: should NOT appear in results
	createCronFile(t, p4, "# golden crontab\n", 0666)
	createCronDir(t, p5, 0777)
	createCronDir(t, p6, 0777)

	targetCronDirs = []string{p1, p2, p3, p4, p5, p6}
	cachedUserCtx = &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "goldenuser",
		GIDs:     map[int]bool{9999: true},
	}

	rawResults, err := ScanCronDirsAuditor()
	if err != nil {
		t.Fatalf("ScanCronDirsAuditor failed in golden builder: %v", err)
	}

	records := make([]CronDirResult, len(rawResults))
	for i, r := range rawResults {
		records[i] = normalizeCronDirResult(r, tmpDir)
	}
	return records
}

// normalizeCronDirResult replaces dynamic temporary directory paths with <TMPDIR>.
func normalizeCronDirResult(r CronDirResult, tmpDir string) CronDirResult {
	norm := r
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.Path = strings.ReplaceAll(norm.Path, td, "<TMPDIR>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TMPDIR>")
		norm.ExploitHint = strings.ReplaceAll(norm.ExploitHint, td, "<TMPDIR>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TMPDIR>")
	}
	return norm
}

// testCronDirsGoldenJSON validates normalized results against char_cron_dirs.json (T0.5.10).
func testCronDirsGoldenJSON(t *testing.T) {
	tmpDir := setupCronDirsTestEnv(t)
	records := buildGoldenCronDirRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_cron_dirs.json")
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
