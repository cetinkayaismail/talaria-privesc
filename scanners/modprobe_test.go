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

// modprobeMockFileInfo implements os.FileInfo for synthetic syscall ownership testing.
type modprobeMockFileInfo struct {
	sys any
}

func (m modprobeMockFileInfo) Name() string       { return "mock" }
func (m modprobeMockFileInfo) Size() int64        { return 0 }
func (m modprobeMockFileInfo) Mode() os.FileMode  { return 0644 }
func (m modprobeMockFileInfo) ModTime() time.Time { return time.Time{} }
func (m modprobeMockFileInfo) IsDir() bool        { return false }
func (m modprobeMockFileInfo) Sys() any           { return m.sys }

// TestModprobeRules executes characterization tests for scanners/modprobe.go (M11 Wave 1).
func TestModprobeRules(t *testing.T) {
	t.Run("T0.5.1_Positive_WritableDir", testModprobePositiveWritableDir)
	t.Run("T0.5.1_Positive_WritableConf", testModprobePositiveWritableConf)
	t.Run("T0.5.1_Positive_WritableInstallTarget", testModprobePositiveWritableInstallTarget)
	t.Run("T0.5.2_NegativeBoundary", testModprobeNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testModprobeEmptyMissing)
	t.Run("T0.5.4_Malformed", testModprobeMalformed)
	t.Run("T0.5.5_LongLine", testModprobeLongLine)
	t.Run("T0.5.6_PermissionDenied", testModprobePermissionDenied)
	t.Run("T0.5.7_Symlinks", testModprobeSymlinks)
	t.Run("T0.5.8_HostExecution", testModprobeHostExecution)
	t.Run("T0.5.9_DACModes", testModprobeDACModes)
	t.Run("T0.5.10_GoldenJSON", testModprobeGoldenJSON)
	t.Run("T0.5.11_WrapperAndChainedCommands", testModprobeWrapperAndChainedCommands)
	t.Run("T0.5.12_ScanModprobeRulesInternal_E2E", testModprobeRulesInternalE2E)
}

// setupModprobeTestEnvironment creates a temp directory, overrides modprobeDirs,
// and sets a synthetic cachedUserCtx (UID 9999, GID 9999) for deterministic DAC checks.
func setupModprobeTestEnvironment(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	origDirs := modprobeDirs
	modprobeDirs = []string{tmpDir}
	t.Cleanup(func() {
		modprobeDirs = origDirs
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

// createModprobeDir creates a directory with requested mode and registers cleanup.
func createModprobeDir(t *testing.T, path string, mode os.FileMode) {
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

// createModprobeFile writes content to a file with requested mode and registers cleanup.
func createModprobeFile(t *testing.T, path string, content string, mode os.FileMode) {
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

// chmodModprobePath updates permissions on a path and registers restoration upon test cleanup.
func chmodModprobePath(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("failed to chmod %s to %o: %v", path, mode, err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0755)
	})
}

// normalizeModprobeResult replaces dynamic temp directory paths with <TMPDIR>.
func normalizeModprobeResult(r ModprobeResult, tmpDir string) ModprobeResult {
	norm := r
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.Path = strings.ReplaceAll(norm.Path, td, "<TMPDIR>")
		norm.Directive = strings.ReplaceAll(norm.Directive, td, "<TMPDIR>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TMPDIR>")
		norm.ExploitHint = strings.ReplaceAll(norm.ExploitHint, td, "<TMPDIR>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TMPDIR>")
	}
	return norm
}

// testModprobePositiveWritableDir tests T0.5.1 detection of writable modprobe directory.
func testModprobePositiveWritableDir(t *testing.T) {
	tmpDir := setupModprobeTestEnvironment(t)

	vulnDir := filepath.Join(tmpDir, "writable.d")
	createModprobeDir(t, vulnDir, 0777)
	modprobeDirs = []string{vulnDir}

	results, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("ScanModprobeRules failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 finding for writable directory, got %d: %+v", len(results), results)
	}

	r := results[0]
	if r.Path != vulnDir {
		t.Errorf("expected Path == %q, got %q", vulnDir, r.Path)
	}
	if r.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel == 'CRITICAL', got %q", r.RiskLevel)
	}
	if !strings.Contains(r.Reason, "Modprobe directory") {
		t.Errorf("expected Reason to contain 'Modprobe directory', got %q", r.Reason)
	}
	if r.ComplianceTag != "CIS-Linux-1.1.1 / NIST-CM-7" {
		t.Errorf("expected ComplianceTag == 'CIS-Linux-1.1.1 / NIST-CM-7', got %q", r.ComplianceTag)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", r.IsDangerous)
	}
	if !strings.Contains(r.ExploitHint, "install bluetooth") {
		t.Errorf("expected ExploitHint containing 'install bluetooth', got %q", r.ExploitHint)
	}
	if !strings.Contains(r.Remediation, "chmod 0755") {
		t.Errorf("expected Remediation containing 'chmod 0755', got %q", r.Remediation)
	}
}

// testModprobePositiveWritableConf tests T0.5.1 detection of writable .conf file in non-writable dir.
func testModprobePositiveWritableConf(t *testing.T) {
	tmpDir := setupModprobeTestEnvironment(t)

	roDir := filepath.Join(tmpDir, "ro.d")
	createModprobeDir(t, roDir, 0755)

	confPath := filepath.Join(roDir, "custom.conf")
	createModprobeFile(t, confPath, "# Custom config\n", 0666)
	chmodModprobePath(t, roDir, 0555)
	modprobeDirs = []string{roDir}

	results, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("ScanModprobeRules failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 finding for writable .conf, got %d: %+v", len(results), results)
	}

	r := results[0]
	if r.Path != confPath {
		t.Errorf("expected Path == %q, got %q", confPath, r.Path)
	}
	if r.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel == 'CRITICAL', got %q", r.RiskLevel)
	}
	if !strings.Contains(r.Reason, "Modprobe configuration file") {
		t.Errorf("expected Reason to contain 'Modprobe configuration file', got %q", r.Reason)
	}
	if r.ComplianceTag != "CIS-Linux-1.1.1 / NIST-CM-7" {
		t.Errorf("expected ComplianceTag == 'CIS-Linux-1.1.1 / NIST-CM-7', got %q", r.ComplianceTag)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", r.IsDangerous)
	}
	if !strings.Contains(r.ExploitHint, "install dccp") {
		t.Errorf("expected ExploitHint containing 'install dccp', got %q", r.ExploitHint)
	}
	if !strings.Contains(r.Remediation, "chmod 0644") {
		t.Errorf("expected Remediation containing 'chmod 0644', got %q", r.Remediation)
	}
}

// testModprobePositiveWritableInstallTarget tests T0.5.1 detection of writable install command targets.
func testModprobePositiveWritableInstallTarget(t *testing.T) {
	tmpDir := setupModprobeTestEnvironment(t)

	roDir := filepath.Join(tmpDir, "target_audit.d")
	createModprobeDir(t, roDir, 0755)

	scriptTarget := filepath.Join(tmpDir, "bin", "install_target.sh")
	createModprobeFile(t, scriptTarget, "#!/bin/sh\nexit 0\n", 0777)

	confContent := fmt.Sprintf("install dummy_mod %s --opt\n", scriptTarget)
	confPath := filepath.Join(roDir, "audit.conf")
	createModprobeFile(t, confPath, confContent, 0644)
	chmodModprobePath(t, roDir, 0555)
	modprobeDirs = []string{roDir}

	results, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("ScanModprobeRules failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 finding for writable install target, got %d: %+v", len(results), results)
	}

	r := results[0]
	if r.Path != scriptTarget {
		t.Errorf("expected Path == %q, got %q", scriptTarget, r.Path)
	}
	expectedDirective := fmt.Sprintf("install dummy_mod %s --opt", scriptTarget)
	if r.Directive != expectedDirective {
		t.Errorf("expected Directive == %q, got %q", expectedDirective, r.Directive)
	}
	if r.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel == 'CRITICAL', got %q", r.RiskLevel)
	}
	if !strings.Contains(r.Reason, "Modprobe install command target") {
		t.Errorf("expected Reason to contain 'Modprobe install command target', got %q", r.Reason)
	}
	if r.ComplianceTag != "CIS-Linux-1.1.1 / NIST-SI-7" {
		t.Errorf("expected ComplianceTag == 'CIS-Linux-1.1.1 / NIST-SI-7', got %q", r.ComplianceTag)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", r.IsDangerous)
	}
	if !strings.Contains(r.ExploitHint, "Modify") {
		t.Errorf("expected ExploitHint containing 'Modify', got %q", r.ExploitHint)
	}
	if !strings.Contains(r.Remediation, "chmod 0755") {
		t.Errorf("expected Remediation containing 'chmod 0755', got %q", r.Remediation)
	}
}

// testModprobeNegativeBoundary tests T0.5.2 negative edge cases and verifies fixed remove/tab behavior.
func testModprobeNegativeBoundary(t *testing.T) {
	tmpDir := setupModprobeTestEnvironment(t)

	roDir := filepath.Join(tmpDir, "negative.d")
	createModprobeDir(t, roDir, 0755)

	writableBin := filepath.Join(tmpDir, "bin", "writable_payload.sh")
	createModprobeFile(t, writableBin, "#!/bin/sh\nexit 0\n", 0777)

	roBin := filepath.Join(tmpDir, "bin", "safe_bin")
	createModprobeFile(t, roBin, "#!/bin/sh\nexit 0\n", 0555)

	// 1. Valid read-only configuration with read-only target binary (install & remove)
	createModprobeFile(t, filepath.Join(roDir, "01-safe.conf"), "install bluetooth "+roBin+"\nremove bluetooth "+roBin+"\n", 0444)

	// 2. Commented out lines
	createModprobeFile(t, filepath.Join(roDir, "02-commented.conf"), "# install bluetooth "+writableBin+"\n# remove bluetooth "+writableBin+"\n", 0444)

	// 3. Other modprobe directives (blacklist, options, alias, softdep)
	optionsContent := "blacklist bluetooth\noptions dummy numdummies=2\nalias eth0 e1000\nsoftdep foo pre: bar\n"
	createModprobeFile(t, filepath.Join(roDir, "03-options.conf"), optionsContent, 0444)

	// 4. Fixed gap: "remove" directive with writable target is now detected
	removeDirective := "remove bluetooth " + writableBin
	createModprobeFile(t, filepath.Join(roDir, "04-remove.conf"), removeDirective+"\n", 0444)

	// 5. Fixed gap: tab separator after "install" with writable target is now detected
	tabDirective := "install\tbluetooth " + writableBin
	createModprobeFile(t, filepath.Join(roDir, "05-tab.conf"), tabDirective+"\n", 0444)

	// 6. Relative command target (ignored because absolute path is required)
	createModprobeFile(t, filepath.Join(roDir, "06-rel.conf"), "install bluetooth relative/payload.sh\n", 0444)

	// 7. Non-existent target binary (os.Stat fails)
	createModprobeFile(t, filepath.Join(roDir, "07-missing.conf"), "install bluetooth /nonexistent/payload.sh\n", 0444)

	// 8. Safe system /bin/false and non-regular /dev/null redirection
	createModprobeFile(t, filepath.Join(roDir, "08-false.conf"), "install dccp /bin/false\ninstall sctp /bin/true > /dev/null 2>&1\n", 0444)

	// 9. Non-.conf files inside modprobe directory (even if writable)
	createModprobeFile(t, filepath.Join(roDir, "evil.txt"), "install bluetooth "+writableBin+"\n", 0777)
	createModprobeFile(t, filepath.Join(roDir, "evil.conf.bak"), "install bluetooth "+writableBin+"\n", 0777)

	// 10. Subdirectory ending in .conf (skipped because entry.IsDir() is true)
	createModprobeDir(t, filepath.Join(roDir, "subdir.conf"), 0777)

	chmodModprobePath(t, roDir, 0555)
	modprobeDirs = []string{roDir}

	results, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("ScanModprobeRules failed: %v", err)
	}

	if len(results) != 2 {
		t.Fatalf("expected exactly 2 findings (04-remove.conf and 05-tab.conf) and 0 for negative boundaries, got %d: %+v", len(results), results)
	}

	seen := make(map[string]bool)
	for _, r := range results {
		if r.Path != writableBin {
			t.Errorf("unexpected Path %q, want %q", r.Path, writableBin)
		}
		seen[r.Directive] = true
	}
	if !seen[removeDirective] || !seen[tabDirective] {
		t.Fatalf("expected directives %q and %q, got %+v", removeDirective, tabDirective, seen)
	}
}

// testModprobeEmptyMissing tests T0.5.3 handling of empty dirs, missing dirs, and nil UserContext.
func testModprobeEmptyMissing(t *testing.T) {
	tmpDir := setupModprobeTestEnvironment(t)

	// Case 1: Non-existent search path in modprobeDirs
	modprobeDirs = []string{filepath.Join(tmpDir, "non_existent_dir")}
	results, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("unexpected error for missing modprobe dir: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for missing modprobe dir, got %d", len(results))
	}

	// Case 2: Empty read-only search directory
	emptyDir := filepath.Join(tmpDir, "empty.d")
	createModprobeDir(t, emptyDir, 0555)
	modprobeDirs = []string{emptyDir}
	results, err = ScanModprobeRules()
	if err != nil {
		t.Fatalf("unexpected error for empty modprobe dir: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for empty modprobe dir, got %d", len(results))
	}

	// Case 3: Empty read-only .conf file
	emptyConfDir := filepath.Join(tmpDir, "empty_conf.d")
	createModprobeDir(t, emptyConfDir, 0755)
	createModprobeFile(t, filepath.Join(emptyConfDir, "empty.conf"), "", 0444)
	chmodModprobePath(t, emptyConfDir, 0555)
	modprobeDirs = []string{emptyConfDir}
	results, err = ScanModprobeRules()
	if err != nil {
		t.Fatalf("unexpected error for empty .conf file: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for empty .conf file, got %d", len(results))
	}

	// Case 4: GetUserContext returns nil
	origCtx := cachedUserCtx
	cachedUserCtx = nil
	t.Cleanup(func() { cachedUserCtx = origCtx })

	results, err = ScanModprobeRules()
	if err != nil {
		t.Fatalf("unexpected error when UserContext is nil: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings when UserContext is nil, got %d", len(results))
	}
}

// testModprobeMalformed tests T0.5.4 malformed files, binary garbage, and CRLF line endings.
func testModprobeMalformed(t *testing.T) {
	tmpDir := setupModprobeTestEnvironment(t)

	dirPath := filepath.Join(tmpDir, "malformed.d")
	createModprobeDir(t, dirPath, 0755)

	targetBin := filepath.Join(tmpDir, "bin", "valid_target.sh")
	createModprobeFile(t, targetBin, "#!/bin/sh\nexit 0\n", 0777)

	// Binary garbage in .conf
	garbageBytes := []byte{0x00, 0xff, 0xfe, 0x01, 0x7f, 'E', 'L', 'F', 0x00}
	createModprobeFile(t, filepath.Join(dirPath, "garbage.conf"), string(garbageBytes), 0444)

	// Incomplete install directives
	incompleteContent := "install\ninstall module_only\ninstall \n"
	createModprobeFile(t, filepath.Join(dirPath, "incomplete.conf"), incompleteContent, 0444)

	// CRLF line endings
	crlfContent := "install dummy " + targetBin + "\r\n"
	createModprobeFile(t, filepath.Join(dirPath, "crlf.conf"), crlfContent, 0444)

	// Extra whitespace and trailing arguments
	extraContent := "   install   dummy   " + targetBin + "   --flag1 --flag2\r\n"
	createModprobeFile(t, filepath.Join(dirPath, "extra.conf"), extraContent, 0444)

	chmodModprobePath(t, dirPath, 0555)
	modprobeDirs = []string{dirPath}

	results, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("ScanModprobeRules failed on malformed inputs: %v", err)
	}

	// Both crlf.conf and extra.conf should identify targetBin
	if len(results) != 2 {
		t.Fatalf("expected 2 findings for malformed test, got %d: %+v", len(results), results)
	}

	for _, r := range results {
		if r.Path != targetBin {
			t.Errorf("expected Path == %q, got %q", targetBin, r.Path)
		}
		if r.RiskLevel != "CRITICAL" {
			t.Errorf("expected RiskLevel == 'CRITICAL', got %q", r.RiskLevel)
		}
	}
}

// testModprobeLongLine tests T0.5.5 regression against bufio.Scanner 64 KiB buffer limits.
func testModprobeLongLine(t *testing.T) {
	tmpDir := setupModprobeTestEnvironment(t)

	dirPath := filepath.Join(tmpDir, "longline.d")
	createModprobeDir(t, dirPath, 0755)

	targetBin := filepath.Join(tmpDir, "bin", "long_target.sh")
	createModprobeFile(t, targetBin, "#!/bin/sh\nexit 0\n", 0777)

	// Case 1: Long comment > 64 KiB (70,000 bytes) followed by valid install line
	longComment := "# " + strings.Repeat("A", 70000)
	conf1 := longComment + "\ninstall dummy_mod " + targetBin + "\n"
	createModprobeFile(t, filepath.Join(dirPath, "long_comment.conf"), conf1, 0444)

	// Case 2: Long install directive > 64 KiB with 70,000-byte module name
	longModName := strings.Repeat("B", 70000)
	conf2 := "install " + longModName + " " + targetBin + " --arg\n"
	createModprobeFile(t, filepath.Join(dirPath, "long_install.conf"), conf2, 0444)

	chmodModprobePath(t, dirPath, 0555)
	modprobeDirs = []string{dirPath}

	results, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("ScanModprobeRules failed on >64 KiB lines: %v", err)
	}

	if len(results) != 2 {
		t.Fatalf("expected 2 findings after scanning >64 KiB lines, got %d: %+v", len(results), results)
	}

	for _, r := range results {
		if r.Path != targetBin {
			t.Errorf("expected finding Path == %q, got %q", targetBin, r.Path)
		}
	}
}

// testModprobePermissionDenied tests T0.5.6 graceful handling of unreadable directories and files.
func testModprobePermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping DAC 0000 permission-denied tests when executing as root")
	}

	tmpDir := setupModprobeTestEnvironment(t)

	// Unreadable search path (mode 0000)
	unreadableDir := filepath.Join(tmpDir, "unreadable.d")
	createModprobeDir(t, unreadableDir, 0000)

	// Readable directory with unreadable .conf file (mode 0000)
	readableDir := filepath.Join(tmpDir, "readable.d")
	createModprobeDir(t, readableDir, 0755)
	createModprobeFile(t, filepath.Join(readableDir, "denied.conf"), "install dummy /bin/sh\n", 0000)
	chmodModprobePath(t, readableDir, 0555)

	modprobeDirs = []string{unreadableDir, readableDir}

	results, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("ScanModprobeRules failed unexpectedly on permission denied: %v", err)
	}

	if len(results) != 0 {
		t.Fatalf("expected 0 findings for permission denied paths, got %d: %+v", len(results), results)
	}
}

// testModprobeSymlinks tests T0.5.7 handling of valid, dangling, and circular symlinks.
func testModprobeSymlinks(t *testing.T) {
	tmpDir := setupModprobeTestEnvironment(t)

	dirPath := filepath.Join(tmpDir, "symlinks.d")
	createModprobeDir(t, dirPath, 0755)

	realBin := filepath.Join(tmpDir, "bin", "real_binary.sh")
	createModprobeFile(t, realBin, "#!/bin/sh\nexit 0\n", 0777)

	// 1. Valid symlink to writable target
	symlinkBin := filepath.Join(tmpDir, "bin", "symlink_binary.sh")
	if err := os.Symlink(realBin, symlinkBin); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}
	createModprobeFile(t, filepath.Join(dirPath, "valid_sym.conf"), "install dummy "+symlinkBin+"\n", 0444)

	// 2. Dangling symlink target
	danglingBin := filepath.Join(tmpDir, "bin", "dangling_binary.sh")
	_ = os.Symlink(filepath.Join(tmpDir, "non_existent"), danglingBin)
	createModprobeFile(t, filepath.Join(dirPath, "dangling.conf"), "install dummy "+danglingBin+"\n", 0444)

	// 3. Circular symlink .conf file inside modprobe.d (verifies termination and no hang on ELOOP)
	loopConf := filepath.Join(dirPath, "loop.conf")
	_ = os.Symlink(loopConf, loopConf)

	chmodModprobePath(t, dirPath, 0555)
	modprobeDirs = []string{dirPath}

	results, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("ScanModprobeRules failed on symlinks: %v", err)
	}

	var targetFindings []ModprobeResult
	var confFindings []ModprobeResult
	for _, r := range results {
		if strings.Contains(r.Reason, "Modprobe install command target") {
			targetFindings = append(targetFindings, r)
		} else if strings.Contains(r.Reason, "Modprobe configuration file") {
			confFindings = append(confFindings, r)
		}
	}

	// Only valid symlink should produce a command target finding (dangling target is skipped)
	if len(targetFindings) != 1 || targetFindings[0].Path != symlinkBin {
		t.Fatalf("expected 1 target finding for %q, got: %+v", symlinkBin, targetFindings)
	}

	// Circular symlink .conf terminates safely without hang (reported as conf due to symlink mode)
	if len(confFindings) != 1 || confFindings[0].Path != loopConf {
		t.Fatalf("expected 1 conf finding for %q, got: %+v", loopConf, confFindings)
	}
}

// testModprobeHostExecution tests T0.5.8 host smoke test against default modprobe paths.
func testModprobeHostExecution(t *testing.T) {
	origDirs := modprobeDirs
	modprobeDirs = []string{
		"/etc/modprobe.d",
		"/lib/modprobe.d",
		"/usr/lib/modprobe.d",
	}
	t.Cleanup(func() {
		modprobeDirs = origDirs
	})

	results, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("ScanModprobeRules returned error on host: %v", err)
	}

	t.Logf("ScanModprobeRules returned %d findings on host", len(results))
	for _, r := range results {
		if r.Path == "" || r.RiskLevel == "" || r.Reason == "" {
			t.Errorf("incomplete host finding: %+v", r)
		}
	}
}

// testModprobeDACModes tests T0.5.9 POSIX DAC logic across UserContext.CanWrite and isStatWritable.
func testModprobeDACModes(t *testing.T) {
	// 1. isStatWritable with synthetic modprobeMockFileInfo
	ctx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "testuser",
		GIDs:     map[int]bool{1000: true, 2000: true},
	}

	if isStatWritable(modprobeMockFileInfo{sys: nil}, ctx) {
		t.Errorf("expected isStatWritable=false for nil sys")
	}
	if isStatWritable(modprobeMockFileInfo{sys: "invalid"}, ctx) {
		t.Errorf("expected isStatWritable=false for non-stat sys")
	}
	stat := &syscall.Stat_t{Uid: 1000, Gid: 1000}
	if !isStatWritable(modprobeMockFileInfo{sys: stat}, ctx) {
		t.Errorf("expected isStatWritable=true for owner 0644")
	}

	// 2. Owner checks: fileUID == ctx.UID (1000) -> only owner write bit (0200) matters
	if !ctx.CanWrite(1000, 9999, 0700) || !ctx.CanWrite(1000, 9999, 0200) {
		t.Errorf("expected CanWrite=true for owner write")
	}
	if ctx.CanWrite(1000, 9999, 0500) {
		t.Errorf("expected CanWrite=false for owner 0500")
	}
	if ctx.CanWrite(1000, 9999, 0466) {
		t.Errorf("expected CanWrite=false when owner write is 0 despite group/other write")
	}

	// 3. Group checks: fileUID != ctx.UID, fileGID matches ctx.GID or ctx.GIDs
	if !ctx.CanWrite(9999, 1000, 0020) || !ctx.CanWrite(9999, 2000, 0070) {
		t.Errorf("expected CanWrite=true for group write")
	}
	if ctx.CanWrite(9999, 2000, 0050) {
		t.Errorf("expected CanWrite=false for group 0050")
	}
	if ctx.CanWrite(9999, 2000, 0407) {
		t.Errorf("expected CanWrite=false when group write is 0 despite other write")
	}

	// 4. Other checks: fileUID != ctx.UID, fileGID not in user groups
	if !ctx.CanWrite(9999, 9999, 0002) || !ctx.CanWrite(9999, 9999, 0777) {
		t.Errorf("expected CanWrite=true for other write")
	}
	if ctx.CanWrite(9999, 9999, 0755) || ctx.CanWrite(9999, 9999, 0644) {
		t.Errorf("expected CanWrite=false for other 0755/0644")
	}

	// 5. Root override (UID 0) can write any file
	rootCtx := &UserContext{UID: 0, GID: 0}
	if !rootCtx.CanWrite(9999, 9999, 0000) {
		t.Errorf("expected root CanWrite=true for mode 0000")
	}
}

// buildGoldenModprobeRecords constructs deterministic fixtures and runs ScanModprobeRules for T0.5.10.
func buildGoldenModprobeRecords(t *testing.T, tmpDir string) []ModprobeResult {
	t.Helper()

	origDirs := modprobeDirs
	dir1 := filepath.Join(tmpDir, "01-writable-dir.d")
	dir2 := filepath.Join(tmpDir, "02-conf-writable.d")
	dir3 := filepath.Join(tmpDir, "03-exec-target.d")
	modprobeDirs = []string{dir1, dir2, dir3}
	t.Cleanup(func() {
		modprobeDirs = origDirs
	})

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "goldenuser",
		GIDs:     map[int]bool{9999: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	// 1. Writable modprobe directory (mode 0777)
	createModprobeDir(t, dir1, 0777)

	// 2. Read-only directory (0755) with writable .conf file (0666)
	createModprobeDir(t, dir2, 0755)
	createModprobeFile(t, filepath.Join(dir2, "custom.conf"), "# Custom config\n", 0666)
	chmodModprobePath(t, dir2, 0555)

	// 3. Read-only directory (0755) with read-only .conf (0644) referencing writable binary
	createModprobeDir(t, dir3, 0755)
	binPath := filepath.Join(tmpDir, "bin", "install_hook.sh")
	createModprobeFile(t, binPath, "#!/bin/sh\nexit 0\n", 0777)

	confContent := fmt.Sprintf("install dummy_module %s --arg\n", binPath)
	createModprobeFile(t, filepath.Join(dir3, "hook.conf"), confContent, 0644)
	chmodModprobePath(t, dir3, 0555)

	rawResults, err := ScanModprobeRules()
	if err != nil {
		t.Fatalf("ScanModprobeRules failed in golden builder: %v", err)
	}

	var records []ModprobeResult
	for _, r := range rawResults {
		records = append(records, normalizeModprobeResult(r, tmpDir))
	}
	return records
}

// testModprobeGoldenJSON validates normalized results against char_modprobe.json (T0.5.10).
func testModprobeGoldenJSON(t *testing.T) {
	tmpDir := t.TempDir()
	records := buildGoldenModprobeRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_modprobe.json")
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

// TestModprobeDecomposedHelpers verifies the decomposed pure helpers and entry scanners (M12.7).
func TestModprobeDecomposedHelpers(t *testing.T) {
	t.Run("T3.0.1_Parser_EmptyAndComments", testModprobeParserEmptyAndComments)
	t.Run("T3.0.1_Parser_WhitespaceAndBOM", testModprobeParserWhitespaceAndBOM)
	t.Run("T3.0.2_Parser_LongLine64KiB", testModprobeParserLongLine64KiB)
	t.Run("T3.0.3_Parser_NonUTF8AndNUL", testModprobeParserNonUTF8AndNUL)
	t.Run("T3.0.4_Directive_BoundaryTable", testModprobeDirectiveBoundaryTable)
	t.Run("T3.1.C3_ScanModprobeConfEntry_WritableAndNegative", testModprobeConfEntryWritableAndNegative)
	t.Run("T3.1.C3_ScanModprobeInstallTargets_TargetChecks", testModprobeInstallTargetsTargetChecks)
}

func testModprobeParserEmptyAndComments(t *testing.T) {
	if res := parseModprobeInstallTargets(nil); res != nil {
		t.Fatalf("expected nil for nil reader, got %+v", res)
	}
	if res := parseModprobeInstallTargets(strings.NewReader("")); len(res) != 0 {
		t.Fatalf("expected 0 directives for empty reader, got %d", len(res))
	}

	content := `# comment 1
# install dccp /bin/true
   # indented comment
// not a shell comment but not install
; semicolon comment

  
`
	if res := parseModprobeInstallTargets(strings.NewReader(content)); len(res) != 0 {
		t.Fatalf("expected 0 directives for comments and blank lines, got %d", len(res))
	}

	crlf := "install dccp /bin/true\r\ninstall sctp /bin/false\r\n"
	res := parseModprobeInstallTargets(strings.NewReader(crlf))
	if len(res) != 2 {
		t.Fatalf("expected 2 directives for CRLF, got %d", len(res))
	}
	if res[0].Directive != "install dccp /bin/true" || res[0].Target != "/bin/true" {
		t.Errorf("unexpected first CRLF directive: %+v", res[0])
	}
	if res[1].Directive != "install sctp /bin/false" || res[1].Target != "/bin/false" {
		t.Errorf("unexpected second CRLF directive: %+v", res[1])
	}

	backslash := "install dccp /bin/true \\\n"
	resBackslash := parseModprobeInstallTargets(strings.NewReader(backslash))
	if len(resBackslash) != 1 || resBackslash[0].Target != "/bin/true" {
		t.Fatalf("expected 1 directive for line with trailing backslash, got %+v", resBackslash)
	}
}

func testModprobeParserWhitespaceAndBOM(t *testing.T) {
	wsContent := `  install   dccp 	 /bin/true 	 extra_arg1 extra_arg2   
install	sctp /bin/false
remove	usb-storage	/tmp/cleanup.sh
`
	res := parseModprobeInstallTargets(strings.NewReader(wsContent))
	if len(res) != 3 {
		t.Fatalf("expected 3 directives (spaces and tabs for install and remove), got %d: %+v", len(res), res)
	}
	if res[0].Target != "/bin/true" {
		t.Errorf("expected target /bin/true, got %s", res[0].Target)
	}
	if res[1].Target != "/bin/false" {
		t.Errorf("expected target /bin/false, got %s", res[1].Target)
	}
	if res[2].Target != "/tmp/cleanup.sh" {
		t.Errorf("expected target /tmp/cleanup.sh, got %s", res[2].Target)
	}

	bomContent := "\xef\xbb\xbf# UTF-8 BOM comment\n\xef\xbb\xbfinstall net-pf-10 /bin/true\n"
	bomRes := parseModprobeInstallTargets(strings.NewReader(bomContent))
	if len(bomRes) != 1 || bomRes[0].Target != "/bin/true" {
		t.Fatalf("expected 1 directive after BOM comment, got %+v", bomRes)
	}
}

func testModprobeParserLongLine64KiB(t *testing.T) {
	longComment := "# " + strings.Repeat("A", 70000) + "\n"
	validInstall := "install dummy /bin/true\n"
	reader1 := strings.NewReader(longComment + validInstall)
	res1 := parseModprobeInstallTargets(reader1)
	if len(res1) != 1 || res1[0].Target != "/bin/true" {
		t.Fatalf("expected 1 directive after 70KiB comment line, got %+v", res1)
	}

	longArgs := strings.Repeat(" arg", 18000)
	longInstall := "install huge_mod /bin/echo" + longArgs + "\n"
	reader2 := strings.NewReader(longInstall)
	res2 := parseModprobeInstallTargets(reader2)
	if len(res2) != 1 || res2[0].Target != "/bin/echo" {
		t.Fatalf("expected 1 directive from 70KiB install line, got %+v", res2)
	}
}

func testModprobeParserNonUTF8AndNUL(t *testing.T) {
	nonUTF8 := "install mod_\xff\xfe /bin/true\n\x00\x00\x00\ninstall mod2\x00extra /bin/false\n"
	res := parseModprobeInstallTargets(strings.NewReader(nonUTF8))
	if len(res) < 1 {
		t.Fatalf("expected at least 1 directive for non-UTF8 input, got %d", len(res))
	}
	if res[0].Target != "/bin/true" {
		t.Errorf("expected target /bin/true, got %s", res[0].Target)
	}
}

func testModprobeDirectiveBoundaryTable(t *testing.T) {
	cases := []struct {
		name       string
		input      string
		wantCount  int
		wantTarget string
	}{
		{
			name:       "standard valid install /bin/true",
			input:      "install dccp /bin/true\n",
			wantCount:  1,
			wantTarget: "/bin/true",
		},
		{
			name:       "valid install custom script",
			input:      "install usb-storage /tmp/payload.sh\n",
			wantCount:  1,
			wantTarget: "/tmp/payload.sh",
		},
		{
			name:      "relative target skipped",
			input:     "install foo bar.sh\n",
			wantCount: 0,
		},
		{
			name:      "relative dot-slash target skipped",
			input:     "install foo ./bar.sh\n",
			wantCount: 0,
		},
		{
			name:      "2-token install skipped",
			input:     "install foo\n",
			wantCount: 0,
		},
		{
			name:      "1-token install skipped",
			input:     "install\n",
			wantCount: 0,
		},
		{
			name:      "blacklist directive skipped",
			input:     "blacklist foo\n",
			wantCount: 0,
		},
		{
			name:      "options directive skipped",
			input:     "options snd-hda-intel model=auto\n",
			wantCount: 0,
		},
		{
			name:      "alias directive skipped",
			input:     "alias eth0 e1000\n",
			wantCount: 0,
		},
		{
			name:      "softdep directive skipped",
			input:     "softdep foo pre: bar\n",
			wantCount: 0,
		},
		{
			name:       "remove directive parsed",
			input:      "remove dccp /tmp/cleanup.sh\n",
			wantCount:  1,
			wantTarget: "/tmp/cleanup.sh",
		},
		{
			name:       "tab-separated remove directive parsed",
			input:      "remove\tdccp\t/tmp/cleanup.sh\n",
			wantCount:  1,
			wantTarget: "/tmp/cleanup.sh",
		},
		{
			name:       "wrapper sh with script parsed",
			input:      "install mod sh /tmp/payload.sh\n",
			wantCount:  1,
			wantTarget: "/tmp/payload.sh",
		},
		{
			name:      "bare root slash skipped",
			input:     "install mod /\n",
			wantCount: 0,
		},
		{
			name:      "flag with path value skipped",
			input:     "install mod sh --arg=/tmp/not_a_target\n",
			wantCount: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseModprobeInstallTargets(strings.NewReader(tc.input))
			if len(got) != tc.wantCount {
				t.Fatalf("parseModprobeInstallTargets(%q) returned %d items, want %d", tc.input, len(got), tc.wantCount)
			}
			if tc.wantCount > 0 && got[0].Target != tc.wantTarget {
				t.Fatalf("got target %q, want %q", got[0].Target, tc.wantTarget)
			}
		})
	}
}

func testModprobeConfEntryWritableAndNegative(t *testing.T) {
	tmpDir := t.TempDir()
	userCtx := &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "modprobetest",
		GIDs:     map[int]bool{9999: true},
	}

	// 1. Non-.conf file is skipped
	nonConf := filepath.Join(tmpDir, "readme.txt")
	createModprobeFile(t, nonConf, "install dccp /bin/true\n", 0666)

	// 2. Directory named something.conf is skipped
	subDirConf := filepath.Join(tmpDir, "nested.conf")
	createModprobeDir(t, subDirConf, 0777)

	// 3. Writable .conf file with benign content -> 1 finding for writable conf
	writableConf := filepath.Join(tmpDir, "writable.conf")
	createModprobeFile(t, writableConf, "blacklist testmod\n", 0666)

	// 4. Benign read-only .conf file with benign blacklist -> 0 findings
	benignConf := filepath.Join(tmpDir, "benign.conf")
	createModprobeFile(t, benignConf, "blacklist floppy\n", 0644)

	// 5. Read-only .conf referencing a writable target binary -> 1 finding for target binary
	targetBin := filepath.Join(tmpDir, "payload.sh")
	createModprobeFile(t, targetBin, "#!/bin/sh\n", 0777)
	vulnTargetConf := filepath.Join(tmpDir, "target.conf")
	createModprobeFile(t, vulnTargetConf, fmt.Sprintf("install exploitmod %s\n", targetBin), 0644)

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("failed to read dir: %v", err)
	}

	entryMap := make(map[string]os.DirEntry)
	for _, e := range entries {
		entryMap[e.Name()] = e
	}

	// Test 1: readme.txt
	if res := scanModprobeConfEntry(tmpDir, entryMap["readme.txt"], userCtx); len(res) != 0 {
		t.Errorf("expected 0 results for non-.conf file, got %d", len(res))
	}

	// Test 2: nested.conf (dir)
	if res := scanModprobeConfEntry(tmpDir, entryMap["nested.conf"], userCtx); len(res) != 0 {
		t.Errorf("expected 0 results for directory with .conf suffix, got %d", len(res))
	}

	// Test 3: writable.conf
	res3 := scanModprobeConfEntry(tmpDir, entryMap["writable.conf"], userCtx)
	if len(res3) != 1 || res3[0].Path != writableConf {
		t.Fatalf("expected 1 finding for writable .conf, got %+v", res3)
	}

	// Test 4: benign.conf
	if res := scanModprobeConfEntry(tmpDir, entryMap["benign.conf"], userCtx); len(res) != 0 {
		t.Errorf("expected 0 results for benign read-only .conf, got %+v", res)
	}

	// Test 5: target.conf
	res5 := scanModprobeConfEntry(tmpDir, entryMap["target.conf"], userCtx)
	if len(res5) != 1 || res5[0].Path != targetBin {
		t.Fatalf("expected 1 finding for target binary, got %+v", res5)
	}
}

func testModprobeInstallTargetsTargetChecks(t *testing.T) {
	tmpDir := t.TempDir()
	userCtx := &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "modprobetest",
		GIDs:     map[int]bool{9999: true},
	}

	// 1. Non-existent conf file -> returns nil
	if res := scanModprobeInstallTargets(filepath.Join(tmpDir, "missing.conf"), userCtx); res != nil {
		t.Fatalf("expected nil for missing conf file, got %+v", res)
	}

	// 2. Conf referencing non-existent binary target -> skipped
	confMissingTarget := filepath.Join(tmpDir, "missing_target.conf")
	createModprobeFile(t, confMissingTarget, "install mod /nonexistent/target/bin\n", 0644)
	if res := scanModprobeInstallTargets(confMissingTarget, userCtx); len(res) != 0 {
		t.Fatalf("expected 0 results for non-existent target, got %+v", res)
	}

	// 3. Conf referencing read-only binary target (0644/0755) -> skipped
	roTarget := filepath.Join(tmpDir, "ro_binary")
	createModprobeFile(t, roTarget, "#!/bin/sh\nexit 0\n", 0755)
	confRoTarget := filepath.Join(tmpDir, "ro_target.conf")
	createModprobeFile(t, confRoTarget, fmt.Sprintf("install mod %s\n", roTarget), 0644)
	if res := scanModprobeInstallTargets(confRoTarget, userCtx); len(res) != 0 {
		t.Fatalf("expected 0 results for read-only target, got %+v", res)
	}

	// 4. Conf referencing writable binary target (0777) -> 1 finding
	writableTarget := filepath.Join(tmpDir, "writable_binary")
	createModprobeFile(t, writableTarget, "#!/bin/sh\nexit 0\n", 0777)
	confWritableTarget := filepath.Join(tmpDir, "writable_target.conf")
	directiveLine := fmt.Sprintf("install exploitmod %s --opt", writableTarget)
	createModprobeFile(t, confWritableTarget, directiveLine+"\n", 0644)

	res := scanModprobeInstallTargets(confWritableTarget, userCtx)
	if len(res) != 1 {
		t.Fatalf("expected 1 finding for writable install target, got %d", len(res))
	}
	f := res[0]
	if f.Path != writableTarget {
		t.Errorf("expected Path=%s, got %s", writableTarget, f.Path)
	}
	if f.Directive != directiveLine {
		t.Errorf("expected Directive=%s, got %s", directiveLine, f.Directive)
	}
	if f.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel=CRITICAL, got %s", f.RiskLevel)
	}
	if !f.IsDangerous {
		t.Errorf("expected IsDangerous=true")
	}
	if f.ComplianceTag != "CIS-Linux-1.1.1 / NIST-SI-7" {
		t.Errorf("expected ComplianceTag CIS-Linux-1.1.1 / NIST-SI-7, got %s", f.ComplianceTag)
	}
}

// testModprobeWrapperAndChainedCommands verifies wrapper commands and chained shell expressions in install/remove directives.
func testModprobeWrapperAndChainedCommands(t *testing.T) {
	cases := []struct {
		name        string
		input       string
		wantTargets []string
	}{
		{
			name:        "sh wrapper",
			input:       "install mod sh /tmp/payload.sh\n",
			wantTargets: []string{"/tmp/payload.sh"},
		},
		{
			name:        "/bin/sh -c wrapper",
			input:       "install mod /bin/sh -c /tmp/payload.sh\n",
			wantTargets: []string{"/bin/sh", "/tmp/payload.sh"},
		},
		{
			name:        "quoted /bin/sh -c command with args",
			input:       "install mod /bin/sh -c \"/tmp/payload.sh --flag\"\n",
			wantTargets: []string{"/bin/sh", "/tmp/payload.sh"},
		},
		{
			name:        "/usr/bin/env wrapper",
			input:       "install mod /usr/bin/env /tmp/payload.sh\n",
			wantTargets: []string{"/usr/bin/env", "/tmp/payload.sh"},
		},
		{
			name:        "semicolon chained with space",
			input:       "install mod /bin/true; /tmp/payload.sh\n",
			wantTargets: []string{"/bin/true", "/tmp/payload.sh"},
		},
		{
			name:        "semicolon chained without space",
			input:       "remove mod /bin/true;/tmp/payload.sh\n",
			wantTargets: []string{"/bin/true", "/tmp/payload.sh"},
		},
		{
			name:        "logical AND chained",
			input:       "install mod /bin/true && /tmp/payload.sh\n",
			wantTargets: []string{"/bin/true", "/tmp/payload.sh"},
		},
		{
			name:        "duplicate target on same line deduplicated",
			input:       "install mod /tmp/payload.sh /tmp/payload.sh\n",
			wantTargets: []string{"/tmp/payload.sh"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseModprobeInstallTargets(strings.NewReader(tc.input))
			if len(got) != len(tc.wantTargets) {
				t.Fatalf("parseModprobeInstallTargets(%q) got %d targets (%+v), want %d (%v)", tc.input, len(got), got, len(tc.wantTargets), tc.wantTargets)
			}
			for i, want := range tc.wantTargets {
				if got[i].Target != want {
					t.Errorf("target[%d] = %q, want %q", i, got[i].Target, want)
				}
			}
		})
	}
}

// testModprobeRulesInternalE2E verifies scanModprobeRulesInternal end-to-end across positive and negative fixtures.
func testModprobeRulesInternalE2E(t *testing.T) {
	tmpDir := setupModprobeTestEnvironment(t)

	roDir := filepath.Join(tmpDir, "e2e.d")
	createModprobeDir(t, roDir, 0755)

	roWrapper := filepath.Join(tmpDir, "bin", "wrapper_sh")
	createModprobeFile(t, roWrapper, "#!/bin/sh\nexit 0\n", 0555)

	payload1 := filepath.Join(tmpDir, "bin", "p1.sh")
	payload2 := filepath.Join(tmpDir, "bin", "p2.sh")
	payload3 := filepath.Join(tmpDir, "bin", "p3.sh")
	roScript := filepath.Join(tmpDir, "bin", "safe.sh")
	createModprobeFile(t, payload1, "#!/bin/sh\n", 0777)
	createModprobeFile(t, payload2, "#!/bin/sh\n", 0777)
	createModprobeFile(t, payload3, "#!/bin/sh\n", 0777)
	createModprobeFile(t, roScript, "#!/bin/sh\n", 0555)

	conf := strings.Join([]string{
		"# comment",
		"options dummy numdummies=1",
		"blacklist dccp",
		"alias net-pf-10 off",
		"install safe_mod /bin/false",
		"install safe_ro " + roScript,
		"install wrap_mod " + roWrapper + " -c " + payload1,
		"remove\trem_mod\t" + roWrapper + "; " + payload2,
		"install env_mod env " + payload3 + " --arg",
	}, "\n") + "\n"

	createModprobeFile(t, filepath.Join(roDir, "e2e.conf"), conf, 0444)
	chmodModprobePath(t, roDir, 0555)

	results, err := scanModprobeRulesInternal([]string{roDir, filepath.Join(tmpDir, "nonexistent.d")})
	if err != nil {
		t.Fatalf("scanModprobeRulesInternal returned error: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 findings from scanModprobeRulesInternal, got %d: %+v", len(results), results)
	}

	gotPaths := map[string]bool{}
	for _, r := range results {
		gotPaths[r.Path] = true
	}
	for _, want := range []string{payload1, payload2, payload3} {
		if !gotPaths[want] {
			t.Errorf("expected finding for %q in %+v", want, results)
		}
	}
}
