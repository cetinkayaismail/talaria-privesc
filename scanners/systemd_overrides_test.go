package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// systemdMockFileInfo implements os.FileInfo for synthetic syscall ownership testing.
type systemdMockFileInfo struct {
	sys any
}

func (m systemdMockFileInfo) Name() string       { return "mock" }
func (m systemdMockFileInfo) Size() int64        { return 0 }
func (m systemdMockFileInfo) Mode() os.FileMode  { return 0644 }
func (m systemdMockFileInfo) ModTime() time.Time { return time.Time{} }
func (m systemdMockFileInfo) IsDir() bool        { return false }
func (m systemdMockFileInfo) Sys() any           { return m.sys }

func TestSystemdOverrides(t *testing.T) {
	t.Run("T0.5.1_Positive_WritableOverrideDir", testSystemdOverridesPositiveWritableOverrideDir)
	t.Run("T0.5.1_Positive_WritableConfFile", testSystemdOverridesPositiveWritableConfFile)
	t.Run("T0.5.1_Positive_WritableExecutables", testSystemdOverridesPositiveWritableExecutables)
	t.Run("T0.5.2_NegativeBoundary", testSystemdOverridesNegativeBoundary)
	t.Run("T0.5.3_EmptyAndMissingPath", testSystemdOverridesEmptyAndMissingPath)
	t.Run("T0.5.4_MalformedAndCRLF", testSystemdOverridesMalformedAndCRLF)
	t.Run("T0.5.5_LineLongerThan64KiB", testSystemdOverridesLineLongerThan64KiB)
	t.Run("T0.5.6_PermissionDenied", testSystemdOverridesPermissionDenied)
	t.Run("T0.5.7_SymlinkHandling", testSystemdOverridesSymlinkHandling)
	t.Run("T0.5.8_HostSmokeTest", testSystemdOverridesHostSmokeTest)
	t.Run("T0.5.9_DACOwnershipAndModes", testSystemdOverridesDACOwnershipAndModes)
	t.Run("T0.5.10_ResultLevelGolden", testSystemdOverridesResultLevelGolden)
}

// setupTestEnvironment creates a temp directory, redirects systemdSearchPaths to it,
// and sets a deterministic cachedUserCtx (UID 9999, GID 9999) so permission evaluation
// is strictly based on file permission bits regardless of ambient host credentials.
func setupTestEnvironment(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	origPaths := systemdSearchPaths
	systemdSearchPaths = []string{tmpDir}
	t.Cleanup(func() {
		systemdSearchPaths = origPaths
	})

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "talariatest",
		GIDs:     map[int]bool{9999: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	return tmpDir
}

// createTestDir creates a directory with requested mode and ensures clean teardown.
func createTestDir(t *testing.T, path string, mode os.FileMode) {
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

// chmodPath updates permissions on a path and registers restoration upon test cleanup.
func chmodPath(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("failed to chmod %s to %o: %v", path, mode, err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0755)
	})
}

// createTestFile writes content to a file with requested mode and creates parent directories.
func createTestFile(t *testing.T, path string, content string, mode os.FileMode) {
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

// normalizeSystemdOverrideResult replaces temp directory prefix with <TEMP>.
func normalizeSystemdOverrideResult(r SystemdOverrideResult, tmpDir string) SystemdOverrideResult {
	norm := r
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.Path = strings.ReplaceAll(norm.Path, td, "<TEMP>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TEMP>")
		norm.ExploitHint = strings.ReplaceAll(norm.ExploitHint, td, "<TEMP>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TEMP>")
	}
	return norm
}

// testSystemdOverridesPositiveWritableOverrideDir tests T0.5.1 detection of writable drop-in directories.
func testSystemdOverridesPositiveWritableOverrideDir(t *testing.T) {
	tmpDir := setupTestEnvironment(t)

	// Create writable .service.d, .target.d, and .socket.d directories
	dirService := filepath.Join(tmpDir, "web.service.d")
	dirTarget := filepath.Join(tmpDir, "network.target.d")
	dirSocket := filepath.Join(tmpDir, "api.socket.d")

	createTestDir(t, dirService, 0777)
	createTestDir(t, dirTarget, 0777)
	createTestDir(t, dirSocket, 0777)

	results, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("ScanSystemdOverrides failed: %v", err)
	}

	if len(results) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(results), results)
	}

	expectedServices := map[string]string{
		dirService: "web",
		dirTarget:  "network",
		dirSocket:  "api",
	}

	for _, r := range results {
		if r.Type != "systemd_override_dir_writable" {
			t.Errorf("expected Type == 'systemd_override_dir_writable', got %q", r.Type)
		}
		expectedSvc, ok := expectedServices[r.Path]
		if !ok {
			t.Errorf("unexpected finding Path: %q", r.Path)
			continue
		}
		if r.ServiceName != expectedSvc {
			t.Errorf("expected ServiceName == %q for %s, got %q", expectedSvc, r.Path, r.ServiceName)
		}
		if r.RiskLevel != "CRITICAL" {
			t.Errorf("expected RiskLevel == 'CRITICAL', got %q", r.RiskLevel)
		}
		if !r.IsDangerous {
			t.Errorf("expected IsDangerous == true, got %v", r.IsDangerous)
		}
		if r.ComplianceTag != "CIS-Linux-5.1.9 / NIST-CM-6" {
			t.Errorf("expected ComplianceTag == 'CIS-Linux-5.1.9 / NIST-CM-6', got %q", r.ComplianceTag)
		}
		if !strings.Contains(r.ExploitHint, "evil.conf && systemctl daemon-reload") {
			t.Errorf("ExploitHint missing expected daemon-reload string: %q", r.ExploitHint)
		}
		if !strings.Contains(r.Remediation, "chmod 0755") {
			t.Errorf("Remediation missing chmod 0755: %q", r.Remediation)
		}
	}
}

// testSystemdOverridesPositiveWritableConfFile tests T0.5.1 detection of writable .conf files.
func testSystemdOverridesPositiveWritableConfFile(t *testing.T) {
	tmpDir := setupTestEnvironment(t)

	// Directory created 0755 so we can create files inside it, then chmod'd to 0555
	dirPath := filepath.Join(tmpDir, "custom.service.d")
	createTestDir(t, dirPath, 0755)

	confPath := filepath.Join(dirPath, "50-override.conf")
	createTestFile(t, confPath, "[Service]\nRestart=always\n", 0666)
	chmodPath(t, dirPath, 0555)

	results, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("ScanSystemdOverrides failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(results), results)
	}

	r := results[0]
	if r.Type != "systemd_override_conf_writable" {
		t.Errorf("expected Type == 'systemd_override_conf_writable', got %q", r.Type)
	}
	if r.Path != confPath {
		t.Errorf("expected Path == %q, got %q", confPath, r.Path)
	}
	if r.ServiceName != "custom" {
		t.Errorf("expected ServiceName == 'custom', got %q", r.ServiceName)
	}
	if r.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel == 'CRITICAL', got %q", r.RiskLevel)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", r.IsDangerous)
	}
	if r.ComplianceTag != "CIS-Linux-5.1.9 / NIST-CM-6" {
		t.Errorf("expected ComplianceTag == 'CIS-Linux-5.1.9 / NIST-CM-6', got %q", r.ComplianceTag)
	}
	if !strings.Contains(r.ExploitHint, "echo -e '[Service]\\nExecStart=/tmp/rootshell\\n' >>") {
		t.Errorf("ExploitHint missing expected rootshell command: %q", r.ExploitHint)
	}
	if !strings.Contains(r.Remediation, "chmod 0644") {
		t.Errorf("Remediation missing chmod 0644: %q", r.Remediation)
	}
}

// testSystemdOverridesPositiveWritableExecutables tests T0.5.1 detection of writable executables referenced by ExecStart*.
func testSystemdOverridesPositiveWritableExecutables(t *testing.T) {
	tmpDir := setupTestEnvironment(t)

	dirPath := filepath.Join(tmpDir, "daemon.service.d")
	createTestDir(t, dirPath, 0755)

	bin1 := filepath.Join(tmpDir, "bin", "main_daemon")
	bin2 := filepath.Join(tmpDir, "bin", "pre_check")
	bin3 := filepath.Join(tmpDir, "bin", "post_cleanup")

	createTestFile(t, bin1, "#!/bin/sh\nexit 0\n", 0777)
	createTestFile(t, bin2, "#!/bin/sh\nexit 0\n", 0777)
	createTestFile(t, bin3, "#!/bin/sh\nexit 0\n", 0777)

	confContent := fmt.Sprintf(
		"[Service]\nExecStart=%s --daemon\nExecStartPre=-%s --check\nExecStartPost= %s\n",
		bin1, bin2, bin3,
	)
	confPath := filepath.Join(dirPath, "override.conf")
	createTestFile(t, confPath, confContent, 0444)
	chmodPath(t, dirPath, 0555)

	results, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("ScanSystemdOverrides failed: %v", err)
	}

	if len(results) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(results), results)
	}

	expectedBins := map[string]bool{
		bin1: true,
		bin2: true,
		bin3: true,
	}

	for _, r := range results {
		if r.Type != "systemd_override_exec_writable" {
			t.Errorf("expected Type == 'systemd_override_exec_writable', got %q", r.Type)
		}
		if !expectedBins[r.Path] {
			t.Errorf("unexpected executable Path in finding: %q", r.Path)
		}
		if r.ServiceName != "daemon" {
			t.Errorf("expected ServiceName == 'daemon', got %q", r.ServiceName)
		}
		if r.RiskLevel != "CRITICAL" {
			t.Errorf("expected RiskLevel == 'CRITICAL', got %q", r.RiskLevel)
		}
		if !r.IsDangerous {
			t.Errorf("expected IsDangerous == true, got %v", r.IsDangerous)
		}
		if r.ComplianceTag != "CIS-Linux-5.1.9 / NIST-SI-7" {
			t.Errorf("expected ComplianceTag == 'CIS-Linux-5.1.9 / NIST-SI-7', got %q", r.ComplianceTag)
		}
		if !strings.Contains(r.ExploitHint, "Overwrite '"+r.Path+"' with payload") {
			t.Errorf("ExploitHint missing overwrite directive: %q", r.ExploitHint)
		}
	}
}

// testSystemdOverridesNegativeBoundary tests T0.5.2 negative edge cases and boundary controls.
func testSystemdOverridesNegativeBoundary(t *testing.T) {
	tmpDir := setupTestEnvironment(t)

	// 1. Fully read-only structure: read-only dir, read-only conf, read-only binary -> 0 findings
	roDir := filepath.Join(tmpDir, "safe.service.d")
	createTestDir(t, roDir, 0755)

	roBin := filepath.Join(tmpDir, "bin", "safebin")
	createTestFile(t, roBin, "#!/bin/sh\nexit 0\n", 0555)

	roConf := filepath.Join(roDir, "override.conf")
	createTestFile(t, roConf, "[Service]\nExecStart="+roBin+"\n", 0444)
	chmodPath(t, roDir, 0555)

	// 2. Commented-out lines and blank lines -> 0 findings
	commentDir := filepath.Join(tmpDir, "commented.service.d")
	createTestDir(t, commentDir, 0755)

	writableBin := filepath.Join(tmpDir, "bin", "writable_bin")
	createTestFile(t, writableBin, "#!/bin/sh\nexit 0\n", 0777)

	commentConf := filepath.Join(commentDir, "override.conf")
	commentContent := fmt.Sprintf(
		"# ExecStart=%s\n#ExecStartPre=%s\n   # ExecStartPost=%s\n\n   \n; ExecStart=%s\n",
		writableBin, writableBin, writableBin, writableBin,
	)
	createTestFile(t, commentConf, commentContent, 0444)
	chmodPath(t, commentDir, 0555)

	// 3. Non-matching directory suffixes -> skipped
	createTestDir(t, filepath.Join(tmpDir, "app.service"), 0777)
	createTestDir(t, filepath.Join(tmpDir, "app.service.bak"), 0777)
	createTestDir(t, filepath.Join(tmpDir, "app.conf.d"), 0777)
	createTestDir(t, filepath.Join(tmpDir, "app.slice.d"), 0777)
	createTestDir(t, filepath.Join(tmpDir, "app.mount.d"), 0777)
	createTestDir(t, filepath.Join(tmpDir, "app.timer.d"), 0777)

	// 4. Non-conf files inside valid .service.d directory -> skipped
	miscDir := filepath.Join(tmpDir, "misc.service.d")
	createTestDir(t, miscDir, 0755)
	createTestFile(t, filepath.Join(miscDir, "override.txt"), "[Service]\nExecStart="+writableBin+"\n", 0666)
	createTestFile(t, filepath.Join(miscDir, "README.md"), "# notes", 0666)
	createTestFile(t, filepath.Join(miscDir, "backup.conf.bak"), "[Service]\nExecStart="+writableBin+"\n", 0666)
	createTestFile(t, filepath.Join(miscDir, "script.sh"), "#!/bin/sh\n", 0777)
	chmodPath(t, miscDir, 0555)

	// 5. Relative binary paths -> skipped (must start with /)
	relDir := filepath.Join(tmpDir, "relative.service.d")
	createTestDir(t, relDir, 0755)
	relConf := filepath.Join(relDir, "override.conf")
	createTestFile(t, relConf, "[Service]\nExecStart=bin/foo\nExecStartPre=mycmd\nExecStartPost=./local\n", 0444)
	chmodPath(t, relDir, 0555)

	// 6. Non-existent target binaries -> skipped (os.Stat fails)
	missingDir := filepath.Join(tmpDir, "missingbin.service.d")
	createTestDir(t, missingDir, 0755)
	missingConf := filepath.Join(missingDir, "override.conf")
	createTestFile(t, missingConf, "[Service]\nExecStart=/opt/missing/never_existed_binary_99999\n", 0444)
	chmodPath(t, missingDir, 0555)

	results, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("ScanSystemdOverrides failed: %v", err)
	}

	if len(results) != 0 {
		t.Fatalf("expected 0 findings for negative boundaries, got %d: %+v", len(results), results)
	}
}

// testSystemdOverridesEmptyAndMissingPath tests T0.5.3 empty directories and missing files.
func testSystemdOverridesEmptyAndMissingPath(t *testing.T) {
	tmpDir := setupTestEnvironment(t)

	// Case 1: Non-existent search path in systemdSearchPaths
	systemdSearchPaths = []string{filepath.Join(tmpDir, "non_existent_path")}
	results, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("unexpected error for missing search path: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for missing search path, got %d", len(results))
	}

	// Case 2: Empty search path directory
	systemdSearchPaths = []string{tmpDir}
	results, err = ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("unexpected error for empty search path: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for empty search path, got %d", len(results))
	}

	// Case 3: Empty read-only override directory
	emptyDir := filepath.Join(tmpDir, "empty.service.d")
	createTestDir(t, emptyDir, 0555)
	results, err = ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("unexpected error for empty override directory: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for empty override directory, got %d", len(results))
	}

	// Case 4: Read-only override directory containing an empty .conf file
	emptyWithConfDir := filepath.Join(tmpDir, "emptyconf.service.d")
	createTestDir(t, emptyWithConfDir, 0755)
	emptyConf := filepath.Join(emptyWithConfDir, "empty.conf")
	createTestFile(t, emptyConf, "", 0444)
	chmodPath(t, emptyWithConfDir, 0555)

	results, err = ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("unexpected error for empty conf file: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for empty conf file, got %d", len(results))
	}

	// Case 5: GetUserContext() returns nil
	origCtx := cachedUserCtx
	cachedUserCtx = nil
	t.Cleanup(func() { cachedUserCtx = origCtx })

	results, err = ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("unexpected error when UserContext is nil: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings when UserContext is nil, got %d", len(results))
	}
}

// testSystemdOverridesMalformedAndCRLF tests T0.5.4 malformed files, binary garbage, and CRLF endings.
func testSystemdOverridesMalformedAndCRLF(t *testing.T) {
	tmpDir := setupTestEnvironment(t)

	dirPath := filepath.Join(tmpDir, "malformed.service.d")
	createTestDir(t, dirPath, 0755)

	targetBin := filepath.Join(tmpDir, "bin", "valid_target")
	createTestFile(t, targetBin, "#!/bin/sh\nexit 0\n", 0777)

	// Subcase 1: Binary garbage in .conf file
	garbageConf := filepath.Join(dirPath, "garbage.conf")
	garbageBytes := []byte{0x00, 0xff, 0xfe, 0x01, 0x7f, 0x45, 0x4c, 0x46, 0x00}
	createTestFile(t, garbageConf, string(garbageBytes), 0444)

	// Subcase 2: CRLF line endings
	crlfConf := filepath.Join(dirPath, "crlf.conf")
	crlfContent := "[Service]\r\nExecStart=" + targetBin + " --opt\r\n"
	createTestFile(t, crlfConf, crlfContent, 0444)

	// Subcase 3: Unterminated line (no newline at EOF)
	unterminatedConf := filepath.Join(dirPath, "unterminated.conf")
	unterminatedContent := "ExecStart=" + targetBin
	createTestFile(t, unterminatedConf, unterminatedContent, 0444)

	// Subcase 4: Empty directives and spaces
	emptyDirectivesConf := filepath.Join(dirPath, "empty_directives.conf")
	emptyDirectivesContent := "ExecStart=\nExecStart=   \nExecStart=-\nExecStart=  -  \nExecStartPre=\nExecStartPost=\n"
	createTestFile(t, emptyDirectivesConf, emptyDirectivesContent, 0444)

	// Subcase 5: Extra equals signs in directive arguments
	extraEqualsConf := filepath.Join(dirPath, "extra_equals.conf")
	extraEqualsContent := "ExecStart=" + targetBin + " ENV_VAR=value --flag\n"
	createTestFile(t, extraEqualsConf, extraEqualsContent, 0444)

	chmodPath(t, dirPath, 0555)

	results, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("ScanSystemdOverrides failed: %v", err)
	}

	// CRLF, unterminated, and extra_equals should all successfully resolve targetBin
	if len(results) != 3 {
		t.Fatalf("expected 3 findings for malformed test, got %d: %+v", len(results), results)
	}

	for _, r := range results {
		if r.Type != "systemd_override_exec_writable" {
			t.Errorf("expected Type == 'systemd_override_exec_writable', got %q", r.Type)
		}
		if r.Path != targetBin {
			t.Errorf("expected Path == %q, got %q", targetBin, r.Path)
		}
	}
}

// testSystemdOverridesLineLongerThan64KiB tests T0.5.5 regression against bufio.Scanner 64 KiB buffer limits.
func testSystemdOverridesLineLongerThan64KiB(t *testing.T) {
	tmpDir := setupTestEnvironment(t)

	dirPath := filepath.Join(tmpDir, "longline.service.d")
	createTestDir(t, dirPath, 0755)

	targetBin := filepath.Join(tmpDir, "bin", "long_target")
	createTestFile(t, targetBin, "#!/bin/sh\nexit 0\n", 0777)

	// Line 1: Comment with 70,000 characters (> 64 KiB)
	// Line 2: Valid ExecStart directive
	longComment := "# " + strings.Repeat("A", 70000)
	confContent := longComment + "\nExecStart=" + targetBin + "\n"

	confPath := filepath.Join(dirPath, "oversized_comment.conf")
	createTestFile(t, confPath, confContent, 0444)

	// Also test oversized ExecStart line (> 64 KiB)
	longExecStart := "ExecStart=" + targetBin + " " + strings.Repeat("--arg=val ", 7000) + "\n"
	confPath2 := filepath.Join(dirPath, "oversized_exec.conf")
	createTestFile(t, confPath2, longExecStart, 0444)

	chmodPath(t, dirPath, 0555)

	results, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("ScanSystemdOverrides failed on long lines: %v", err)
	}

	if len(results) != 2 {
		t.Fatalf("expected 2 findings after scanning >64 KiB lines, got %d: %+v", len(results), results)
	}

	for _, r := range results {
		if r.Path != targetBin {
			t.Errorf("expected target bin %q, got %q", targetBin, r.Path)
		}
		if r.Type != "systemd_override_exec_writable" {
			t.Errorf("expected Type 'systemd_override_exec_writable', got %q", r.Type)
		}
	}
}

// testSystemdOverridesPermissionDenied tests T0.5.6 graceful degradation on unreadable files and directories.
func testSystemdOverridesPermissionDenied(t *testing.T) {
	tmpDir := setupTestEnvironment(t)

	// Unreadable override directory (chmod 0000)
	unreadableDir := filepath.Join(tmpDir, "denied.service.d")
	createTestDir(t, unreadableDir, 0000)

	// Override directory containing an unreadable .conf file (chmod 0000)
	permDir := filepath.Join(tmpDir, "readable.service.d")
	createTestDir(t, permDir, 0755)

	unreadableConf := filepath.Join(permDir, "denied.conf")
	createTestFile(t, unreadableConf, "[Service]\nExecStart=/bin/sh\n", 0000)
	chmodPath(t, permDir, 0555)

	// Unreadable base search path
	deniedBasePath := filepath.Join(tmpDir, "denied_base")
	createTestDir(t, deniedBasePath, 0000)
	systemdSearchPaths = []string{deniedBasePath, tmpDir}

	results, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("ScanSystemdOverrides returned unexpected error on permission denied: %v", err)
	}

	// Should safely continue and return 0 findings without panic
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for unreadable paths, got %d: %+v", len(results), results)
	}
}

// testSystemdOverridesSymlinkHandling tests T0.5.7 handling of valid, dangling, and circular symlinks.
func testSystemdOverridesSymlinkHandling(t *testing.T) {
	tmpDir := setupTestEnvironment(t)

	realBin := filepath.Join(tmpDir, "bin", "real_binary")
	createTestFile(t, realBin, "#!/bin/sh\nexit 0\n", 0777)

	// 1. Valid symlink to executable in ExecStart
	symlinkBin := filepath.Join(tmpDir, "bin", "symlink_bin")
	if err := os.Symlink(realBin, symlinkBin); err != nil {
		t.Fatalf("failed to create symlink to bin: %v", err)
	}

	validDir := filepath.Join(tmpDir, "valid_sym.service.d")
	createTestDir(t, validDir, 0755)
	createTestFile(t, filepath.Join(validDir, "override.conf"), "[Service]\nExecStart="+symlinkBin+"\n", 0444)
	chmodPath(t, validDir, 0555)

	// 2. Dangling symlink referenced in ExecStart (target binary does not exist)
	danglingBin := filepath.Join(tmpDir, "bin", "dangling_bin")
	_ = os.Symlink(filepath.Join(tmpDir, "non_existent_binary"), danglingBin)

	danglingDir := filepath.Join(tmpDir, "dangling_exec.service.d")
	createTestDir(t, danglingDir, 0755)
	createTestFile(t, filepath.Join(danglingDir, "override.conf"), "[Service]\nExecStart="+danglingBin+"\n", 0444)
	chmodPath(t, danglingDir, 0555)

	// 3. Circular symlink referenced in ExecStart (loop_a -> loop_b -> loop_a)
	loopA := filepath.Join(tmpDir, "bin", "loop_a")
	loopB := filepath.Join(tmpDir, "bin", "loop_b")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)

	loopDir := filepath.Join(tmpDir, "loop_exec.service.d")
	createTestDir(t, loopDir, 0755)
	createTestFile(t, filepath.Join(loopDir, "override.conf"), "[Service]\nExecStart="+loopA+"\n", 0444)
	chmodPath(t, loopDir, 0555)

	// 4. Dangling symlink .conf file inside .service.d (open fails gracefully without panic)
	danglingConfDir := filepath.Join(tmpDir, "dangling_conf.service.d")
	createTestDir(t, danglingConfDir, 0755)
	_ = os.Symlink(filepath.Join(tmpDir, "non_existent_conf"), filepath.Join(danglingConfDir, "broken.conf"))
	chmodPath(t, danglingConfDir, 0555)

	results, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("ScanSystemdOverrides failed on symlinks: %v", err)
	}

	// Filter findings by type
	var execFindings []SystemdOverrideResult
	for _, r := range results {
		if r.Type == "systemd_override_exec_writable" {
			execFindings = append(execFindings, r)
		}
	}

	// Only the valid symlink path (symlinkBin) should produce an executable finding
	if len(execFindings) != 1 {
		t.Fatalf("expected 1 exec finding for valid symlink, got %d: %+v", len(execFindings), execFindings)
	}
	if execFindings[0].Path != symlinkBin {
		t.Errorf("expected finding Path == %q, got %q", symlinkBin, execFindings[0].Path)
	}
}

// testSystemdOverridesHostSmokeTest tests T0.5.8 host execution without crashes or panics.
func testSystemdOverridesHostSmokeTest(t *testing.T) {
	// Restore host search paths for smoke test
	origPaths := systemdSearchPaths
	systemdSearchPaths = []string{
		"/etc/systemd/system",
		"/lib/systemd/system",
		"/usr/lib/systemd/system",
	}
	t.Cleanup(func() {
		systemdSearchPaths = origPaths
	})

	results, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("ScanSystemdOverrides returned error on host: %v", err)
	}

	t.Logf("ScanSystemdOverrides returned %d findings on host", len(results))
	for _, r := range results {
		if r.Type == "" || r.RiskLevel == "" || r.Path == "" {
			t.Errorf("incomplete host finding: %+v", r)
		}
	}
}

// testSystemdOverridesDACOwnershipAndModes tests T0.5.9 POSIX DAC logic across UserContext.CanWrite and getSyscallOwnership.
func testSystemdOverridesDACOwnershipAndModes(t *testing.T) {
	// 1. getSyscallOwnership with mock FileInfo objects
	if uid, gid := getSyscallOwnership(systemdMockFileInfo{sys: nil}); uid != 0 || gid != 0 {
		t.Errorf("expected (0, 0) for nil sys, got (%d, %d)", uid, gid)
	}

	if uid, gid := getSyscallOwnership(systemdMockFileInfo{sys: "not-a-stat"}); uid != 0 || gid != 0 {
		t.Errorf("expected (0, 0) for non-stat sys, got (%d, %d)", uid, gid)
	}

	stat := &syscall.Stat_t{Uid: 1001, Gid: 1002}
	if uid, gid := getSyscallOwnership(systemdMockFileInfo{sys: stat}); uid != 1001 || gid != 1002 {
		t.Errorf("expected (1001, 1002), got (%d, %d)", uid, gid)
	}

	// 2. Posix DAC CanWrite truth table tests
	// Test UserContext: UID 1000, primary GID 1000, secondary GID 2000
	ctx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "testuser",
		GIDs:     map[int]bool{1000: true, 2000: true},
	}

	// Owner checks (fileUID == 1000): ONLY owner write bit (0200) matters
	if !ctx.CanWrite(1000, 9999, 0700) {
		t.Errorf("expected CanWrite=true for owner 0700")
	}
	if !ctx.CanWrite(1000, 9999, 0200) {
		t.Errorf("expected CanWrite=true for owner 0200")
	}
	if ctx.CanWrite(1000, 9999, 0500) {
		t.Errorf("expected CanWrite=false for owner 0500")
	}
	if ctx.CanWrite(1000, 9999, 0077) {
		t.Errorf("expected CanWrite=false when owner write is 0 despite group/other write")
	}

	// Group checks (fileUID != 1000, fileGID == 1000 or 2000): ONLY group write bit (0020) matters
	if !ctx.CanWrite(9999, 1000, 0020) {
		t.Errorf("expected CanWrite=true for primary group 0020")
	}
	if !ctx.CanWrite(9999, 2000, 0070) {
		t.Errorf("expected CanWrite=true for secondary group 0070")
	}
	if ctx.CanWrite(9999, 2000, 0050) {
		t.Errorf("expected CanWrite=false for group 0050")
	}
	if ctx.CanWrite(9999, 2000, 0707) {
		t.Errorf("expected CanWrite=false when group write is 0 despite other write")
	}

	// Other checks (fileUID != 1000, fileGID not in user groups): ONLY other write bit (0002) matters
	if !ctx.CanWrite(9999, 9999, 0002) {
		t.Errorf("expected CanWrite=true for other 0002")
	}
	if !ctx.CanWrite(9999, 9999, 0777) {
		t.Errorf("expected CanWrite=true for world 0777")
	}
	if ctx.CanWrite(9999, 9999, 0755) {
		t.Errorf("expected CanWrite=false for other 0755")
	}
	if ctx.CanWrite(9999, 9999, 0644) {
		t.Errorf("expected CanWrite=false for other 0644")
	}

	// Root override (UID 0): can write any file mode
	rootCtx := &UserContext{UID: 0, GID: 0}
	if !rootCtx.CanWrite(9999, 9999, 0000) {
		t.Errorf("expected root CanWrite=true for mode 0000")
	}
}

// buildGoldenSystemdOverrideRecords constructs deterministic fixtures and runs ScanSystemdOverrides for T0.5.10.
func buildGoldenSystemdOverrideRecords(t *testing.T, tmpDir string) []SystemdOverrideResult {
	t.Helper()

	origPaths := systemdSearchPaths
	systemdSearchPaths = []string{tmpDir}
	t.Cleanup(func() {
		systemdSearchPaths = origPaths
	})

	InitUserContext()
	origCtx := cachedUserCtx
	// Mock non-root user (UID 9999, GID 9999) so writability matches world permissions
	cachedUserCtx = &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "goldenuser",
		GIDs:     map[int]bool{9999: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	// 1. Writable service.d override directory
	createTestDir(t, filepath.Join(tmpDir, "01-vuln-service.service.d"), 0777)

	// 2. Writable target.d override directory
	createTestDir(t, filepath.Join(tmpDir, "02-vuln-target.target.d"), 0777)

	// 3. Writable socket.d override directory
	createTestDir(t, filepath.Join(tmpDir, "03-vuln-socket.socket.d"), 0777)

	// 4. Read-only directory containing a writable .conf file
	confDir := filepath.Join(tmpDir, "04-conf-writable.service.d")
	createTestDir(t, confDir, 0755)
	createTestFile(t, filepath.Join(confDir, "override.conf"), "[Service]\n# Writable conf test\n", 0666)
	chmodPath(t, confDir, 0555)

	// 5. Read-only directory containing a read-only .conf file referencing writable executables
	execDir := filepath.Join(tmpDir, "05-exec-writable.service.d")
	createTestDir(t, execDir, 0755)

	bin1 := filepath.Join(tmpDir, "bin", "start_svc.sh")
	bin2 := filepath.Join(tmpDir, "bin", "pre_start.sh")
	bin3 := filepath.Join(tmpDir, "bin", "post_start.sh")

	createTestFile(t, bin1, "#!/bin/sh\nexit 0\n", 0777)
	createTestFile(t, bin2, "#!/bin/sh\nexit 0\n", 0777)
	createTestFile(t, bin3, "#!/bin/sh\nexit 0\n", 0777)

	execConfContent := fmt.Sprintf(
		"[Service]\nExecStart=%s\nExecStartPre=-%s --flag\nExecStartPost=%s\n",
		bin1, bin2, bin3,
	)
	createTestFile(t, filepath.Join(execDir, "execs.conf"), execConfContent, 0444)
	chmodPath(t, execDir, 0555)

	rawResults, err := ScanSystemdOverrides()
	if err != nil {
		t.Fatalf("ScanSystemdOverrides failed in golden builder: %v", err)
	}

	var records []SystemdOverrideResult
	for _, r := range rawResults {
		records = append(records, normalizeSystemdOverrideResult(r, tmpDir))
	}
	return records
}

// testSystemdOverridesResultLevelGolden validates normalized results against char_systemd_overrides.json (T0.5.10).
func testSystemdOverridesResultLevelGolden(t *testing.T) {
	tmpDir := t.TempDir()
	records := buildGoldenSystemdOverrideRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_systemd_overrides.json")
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

// TestSystemdOverridesParseExecTargets covers T3.0.1, T3.0.2, T3.0.3, and T3.0.4 for parseSystemdExecTargets.
func TestSystemdOverridesParseExecTargets(t *testing.T) {
	t.Run("T3.0.1_ParserFormatsAndEdgeInputs", func(t *testing.T) {
		cases := []struct {
			name  string
			input string
			want  []string
		}{
			{
				name:  "empty",
				input: "",
				want:  nil,
			},
			{
				name:  "comment_and_blank_lines_only",
				input: "# comment\n   # indented comment\n\n\t\n",
				want:  nil,
			},
			{
				name:  "crlf_and_tabs_vs_spaces",
				input: "[Service]\r\n\tExecStart=\t/usr/bin/app\t--flag\r\n  ExecStartPre = /bin/false\r\nExecStartPost=/sbin/post  arg1\r\n",
				want:  []string{"/usr/bin/app", "/sbin/post"},
			},
			{
				name:  "leading_utf8_bom",
				input: "\uFEFFExecStart=/usr/local/bin/bomsvc --daemon\n",
				want:  []string{"/usr/local/bin/bomsvc"},
			},
			{
				name:  "leading_utf8_bom_before_comment_and_exec",
				input: "\uFEFF# header\nExecStartPre=-/opt/pre/check --quiet\n",
				want:  []string{"/opt/pre/check"},
			},
			{
				name:  "ignore_error_prefix_and_relative_paths",
				input: "ExecStart=-/usr/bin/daemon\nExecStartPre=relative/bin\nExecStartPost=-localcmd\nExecStart=/bin/sh -c 'echo hi'\n",
				want:  []string{"/usr/bin/daemon", "/bin/sh"},
			},
			{
				name:  "empty_directive_values",
				input: "ExecStart=\nExecStart=   \nExecStart=-\nExecStart= - \n",
				want:  nil,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := parseSystemdExecTargets(strings.NewReader(tc.input))
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("parseSystemdExecTargets(%q) = %#v, want %#v", tc.input, got, tc.want)
				}
			})
		}
	})

	t.Run("T3.0.2_LineLongerThan64KiB", func(t *testing.T) {
		longComment := "# " + strings.Repeat("A", 70*1024)
		longExec := "ExecStart=/usr/bin/oversized " + strings.Repeat("--opt=1 ", 9000)
		input := longComment + "\n" + longExec + "\nExecStartPost=/usr/bin/after_long\n"
		got := parseSystemdExecTargets(strings.NewReader(input))
		want := []string{"/usr/bin/oversized", "/usr/bin/after_long"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("T3.0.3_NonUTF8AndNULBytes", func(t *testing.T) {
		raw := append([]byte{0x00, 0xff, 0xfe, 0x01, '\n'}, []byte("ExecStart=/usr/bin/after_nul\x00arg\n")...)
		got := parseSystemdExecTargets(bytes.NewReader(raw))
		want := []string{"/usr/bin/after_nul\x00arg"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("nil_reader", func(t *testing.T) {
		if got := parseSystemdExecTargets(nil); got != nil {
			t.Fatalf("parseSystemdExecTargets(nil) = %#v, want nil", got)
		}
	})

	t.Run("T3.0.5_QuotedPathsAndModifiers", func(t *testing.T) {
		cases := []struct {
			name  string
			input string
			want  []string
		}{
			{
				name:  "double_quoted_path_with_spaces",
				input: "ExecStart=\"/opt/my app/server\" --daemon\n",
				want:  []string{"/opt/my app/server"},
			},
			{
				name:  "single_quoted_path_with_spaces",
				input: "ExecStart='/opt/my app/bin' --arg\n",
				want:  []string{"/opt/my app/bin"},
			},
			{
				name:  "modifiers_with_quoted_and_unquoted_paths",
				input: "ExecStart=-\"/opt/my app/bin\" --arg\nExecStartPre=@/usr/bin/arg0svc myarg0\nExecStartPost=+/usr/bin/priv --flag\nExecStart=!/usr/bin/noauth\nExecStartPost=!!'/opt/two bangs/run' --fast\n",
				want:  []string{"/opt/my app/bin", "/usr/bin/arg0svc", "/usr/bin/priv", "/usr/bin/noauth", "/opt/two bangs/run"},
			},
			{
				name:  "unquoted_backslash_escaped_spaces",
				input: "ExecStart=/opt/my\\ app/escaped\\ bin --arg\n",
				want:  []string{"/opt/my app/escaped bin"},
			},
			{
				name:  "negative_relative_and_malformed_quotes",
				input: "ExecStart=\"my app/bin\" --arg\nExecStartPre='my app/bin' --arg\nExecStartPost=my\\ app/bin --arg\nExecStart=\"/opt/unclosed path\nExecStart=''/opt/after_empty\nExecStart=\"\"\nExecStart=\"-/opt/quoted_modifier\"\n",
				want:  nil,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := parseSystemdExecTargets(strings.NewReader(tc.input))
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("parseSystemdExecTargets(%q) = %#v, want %#v", tc.input, got, tc.want)
				}
			})
		}
	})
}

// TestSystemdOverridesExtractServiceName covers T3.0.4 boundary table for extractOverrideServiceName.
func TestSystemdOverridesExtractServiceName(t *testing.T) {
	cases := []struct {
		dirName string
		wantSvc string
		wantOK  bool
	}{
		{dirName: "nginx.service.d", wantSvc: "nginx", wantOK: true},
		{dirName: "multi-user.target.d", wantSvc: "multi-user", wantOK: true},
		{dirName: "docker.socket.d", wantSvc: "docker", wantOK: true},
		{dirName: ".service.d", wantSvc: "", wantOK: true},
		{dirName: "nginx.service", wantSvc: "", wantOK: false},
		{dirName: "nginx.service.d.bak", wantSvc: "", wantOK: false},
		{dirName: "nginx.timer.d", wantSvc: "", wantOK: false},
		{dirName: "nginx.mount.d", wantSvc: "", wantOK: false},
		{dirName: "nginx.conf.d", wantSvc: "", wantOK: false},
		{dirName: "", wantSvc: "", wantOK: false},
	}

	for _, tc := range cases {
		svc, ok := extractOverrideServiceName(tc.dirName)
		if svc != tc.wantSvc || ok != tc.wantOK {
			t.Errorf("extractOverrideServiceName(%q) = (%q, %v), want (%q, %v)", tc.dirName, svc, ok, tc.wantSvc, tc.wantOK)
		}
	}
}

// TestSystemdOverridesBuilders covers pure result builders for dir, conf, and exec findings.
func TestSystemdOverridesBuilders(t *testing.T) {
	dirRes := buildWritableOverrideDirResult("/etc/systemd/system/app.service.d", "app")
	if dirRes.Type != "systemd_override_dir_writable" || dirRes.Path != "/etc/systemd/system/app.service.d" ||
		dirRes.ServiceName != "app" || dirRes.RiskLevel != "CRITICAL" || !dirRes.IsDangerous ||
		dirRes.ComplianceTag != "CIS-Linux-5.1.9 / NIST-CM-6" {
		t.Errorf("unexpected dir builder result: %+v", dirRes)
	}

	confRes := buildWritableOverrideConfResult("/etc/systemd/system/app.service.d/10.conf", "app")
	if confRes.Type != "systemd_override_conf_writable" || confRes.Path != "/etc/systemd/system/app.service.d/10.conf" ||
		confRes.ServiceName != "app" || confRes.RiskLevel != "CRITICAL" || !confRes.IsDangerous ||
		confRes.ComplianceTag != "CIS-Linux-5.1.9 / NIST-CM-6" {
		t.Errorf("unexpected conf builder result: %+v", confRes)
	}

	execRes := buildWritableOverrideExecResult("/opt/app/run.sh", "/etc/systemd/system/app.service.d/10.conf", "app")
	if execRes.Type != "systemd_override_exec_writable" || execRes.Path != "/opt/app/run.sh" ||
		execRes.ServiceName != "app" || execRes.RiskLevel != "CRITICAL" || !execRes.IsDangerous ||
		execRes.ComplianceTag != "CIS-Linux-5.1.9 / NIST-SI-7" ||
		!strings.Contains(execRes.Reason, "/etc/systemd/system/app.service.d/10.conf") {
		t.Errorf("unexpected exec builder result: %+v", execRes)
	}
}

// TestSystemdOverridesDropInMatrix covers T3.1.C3 positive and benign negative controls.
func TestSystemdOverridesDropInMatrix(t *testing.T) {
	cases := []struct {
		name      string
		dirMode   os.FileMode
		confMode  os.FileMode
		binMode   os.FileMode
		wantTypes []string
	}{
		{
			name:      "writable_dropin_dir_only",
			dirMode:   0777,
			confMode:  0444,
			binMode:   0555,
			wantTypes: []string{"systemd_override_dir_writable"},
		},
		{
			name:      "writable_conf_only",
			dirMode:   0555,
			confMode:  0666,
			binMode:   0555,
			wantTypes: []string{"systemd_override_conf_writable"},
		},
		{
			name:      "writable_exec_only",
			dirMode:   0555,
			confMode:  0444,
			binMode:   0777,
			wantTypes: []string{"systemd_override_exec_writable"},
		},
		{
			name:      "benign_readonly_negative_control",
			dirMode:   0555,
			confMode:  0444,
			binMode:   0555,
			wantTypes: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := setupTestEnvironment(t)
			dirPath := filepath.Join(tmpDir, "svc.service.d")
			createTestDir(t, dirPath, 0755)

			binPath := filepath.Join(tmpDir, "bin", "worker")
			createTestFile(t, binPath, "#!/bin/sh\nexit 0\n", tc.binMode)

			confPath := filepath.Join(dirPath, "10-override.conf")
			createTestFile(t, confPath, "[Service]\nExecStart="+binPath+"\n", tc.confMode)
			chmodPath(t, dirPath, tc.dirMode)

			results, err := ScanSystemdOverrides()
			if err != nil {
				t.Fatalf("ScanSystemdOverrides failed: %v", err)
			}

			var gotTypes []string
			for _, r := range results {
				gotTypes = append(gotTypes, r.Type)
			}
			if !reflect.DeepEqual(gotTypes, tc.wantTypes) {
				t.Errorf("got finding types %#v, want %#v (results=%+v)", gotTypes, tc.wantTypes, results)
			}
		})
	}
}

// TestSystemdOverridesScanInternalE2E verifies scanSystemdOverridesInternal end-to-end
// on a temporary directory containing quoted ExecStart paths with spaces.
func TestSystemdOverridesScanInternalE2E(t *testing.T) {
	tmpDir := t.TempDir()

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "talariatest",
		GIDs:     map[int]bool{9999: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	dirPath := filepath.Join(tmpDir, "spaced.service.d")
	createTestDir(t, dirPath, 0755)

	writableSpacedBin := filepath.Join(tmpDir, "my app", "server")
	readonlySpacedBin := filepath.Join(tmpDir, "my app", "safe_helper")
	createTestFile(t, writableSpacedBin, "#!/bin/sh\nexit 0\n", 0777)
	createTestFile(t, readonlySpacedBin, "#!/bin/sh\nexit 0\n", 0555)

	confContent := fmt.Sprintf(
		"[Service]\nExecStart=\"%s\" --daemon\nExecStartPre=-'%s' --check\nExecStartPost=\"my app/relative_bin\"\n",
		writableSpacedBin, readonlySpacedBin,
	)
	createTestFile(t, filepath.Join(dirPath, "10-spaced.conf"), confContent, 0444)
	chmodPath(t, dirPath, 0555)

	results, err := scanSystemdOverridesInternal([]string{tmpDir, filepath.Join(tmpDir, "missing_dir")})
	if err != nil {
		t.Fatalf("scanSystemdOverridesInternal failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(results), results)
	}
	if results[0].Type != "systemd_override_exec_writable" {
		t.Errorf("expected Type == 'systemd_override_exec_writable', got %q", results[0].Type)
	}
	if results[0].Path != writableSpacedBin {
		t.Errorf("expected Path == %q, got %q", writableSpacedBin, results[0].Path)
	}
	if results[0].ServiceName != "spaced" {
		t.Errorf("expected ServiceName == 'spaced', got %q", results[0].ServiceName)
	}
}
