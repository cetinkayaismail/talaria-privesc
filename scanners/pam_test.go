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

// pamMockFileInfo implements os.FileInfo for synthetic DAC permission testing in getFileOwnership.
type pamMockFileInfo struct {
	sys any
}

func (m pamMockFileInfo) Name() string       { return "mock" }
func (m pamMockFileInfo) Size() int64        { return 0 }
func (m pamMockFileInfo) Mode() os.FileMode  { return 0644 }
func (m pamMockFileInfo) ModTime() time.Time { return time.Time{} }
func (m pamMockFileInfo) IsDir() bool        { return false }
func (m pamMockFileInfo) Sys() any           { return m.sys }

func TestPAM(t *testing.T) {
	t.Run("T0.5.1_Positive_WritableModule", testPAMPositiveWritableModule)
	t.Run("T0.5.2_NegativeBoundary", testPAMNegativeBoundary)
	t.Run("T0.5.3_EmptyAndMissingPath", testPAMEmptyAndMissingPath)
	t.Run("T0.5.6_PermissionDenied", testPAMPermissionDenied)
	t.Run("T0.5.7_SymlinkLoopAndDangling", testPAMSymlinkLoopAndDangling)
	t.Run("T0.5.9_DACCombinations", testPAMDACCombinations)
	t.Run("T0.5.10_ResultLevelGolden", testPAMResultLevelGolden)
}

// findFirstPAMModule inspects /etc/pam.d to locate the first relative .so module
// referenced by a non-comment line, along with the PAM service entry name.
func findFirstPAMModule(t *testing.T) (string, string) {
	t.Helper()
	const pamDir = "/etc/pam.d"
	entries, err := os.ReadDir(pamDir)
	if err != nil {
		t.Skipf("skipping PAM test: cannot read %s: %v", pamDir, err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		content, err := os.ReadFile(filepath.Join(pamDir, entry.Name()))
		if err != nil {
			continue
		}
		lines := strings.Split(string(content), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			for _, field := range strings.Fields(line) {
				if strings.HasSuffix(field, ".so") && !strings.HasPrefix(field, "/") {
					return field, entry.Name()
				}
			}
		}
	}
	t.Skip("skipping PAM test: no relative .so module found in /etc/pam.d")
	return "", ""
}

// testPAMPositiveWritableModule verifies detection of a writable PAM module (T0.5.1).
func testPAMPositiveWritableModule(t *testing.T) {
	modName, entryName := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{tmpSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	writableModule := filepath.Join(tmpSecDir, modName)
	if err := os.WriteFile(writableModule, []byte(""), 0755); err != nil {
		t.Fatalf("failed to create writable PAM module: %v", err)
	}

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error: %v", err)
	}

	var matched []PAMResult
	for _, r := range results {
		if strings.HasPrefix(r.Path, tmpSecDir) {
			matched = append(matched, r)
		}
	}

	if len(matched) == 0 {
		t.Fatalf("expected at least 1 finding in %s, got 0", tmpSecDir)
	}

	res := matched[0]
	if res.Type != "pam_module_writable" {
		t.Errorf("expected Type == 'pam_module_writable', got %q", res.Type)
	}
	if res.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel == 'CRITICAL', got %q", res.RiskLevel)
	}
	if !res.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", res.IsDangerous)
	}

	wantReason := fmt.Sprintf("PAM module %s referenced in %s is writable", modName, entryName)
	if res.Reason != wantReason {
		t.Errorf("expected Reason == %q, got %q", wantReason, res.Reason)
	}

	wantExploit := "Overwrite " + writableModule + " with a custom malicious shared library"
	if res.ExploitHint != wantExploit {
		t.Errorf("expected ExploitHint == %q, got %q", wantExploit, res.ExploitHint)
	}

	wantRemediation := "chown root:root " + writableModule + " && chmod 0755 " + writableModule
	if res.Remediation != wantRemediation {
		t.Errorf("expected Remediation == %q, got %q", wantRemediation, res.Remediation)
	}

	wantTag := "CIS-Linux-5.3.3 / NIST-SI-7"
	if res.ComplianceTag != wantTag {
		t.Errorf("expected ComplianceTag == %q, got %q", wantTag, res.ComplianceTag)
	}
}

// testPAMNegativeBoundary verifies that read-only modules are not flagged (T0.5.2).
func testPAMNegativeBoundary(t *testing.T) {
	modName, _ := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{tmpSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	roModule := filepath.Join(tmpSecDir, modName)
	if err := os.WriteFile(roModule, []byte(""), 0444); err != nil {
		t.Fatalf("failed to create read-only PAM module: %v", err)
	}

	fi, err := os.Stat(roModule)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	fileUID, fileGID := getFileOwnership(fi)

	// Ensure cachedUserCtx is non-root and matches fileUID so CanWrite checks owner bits (0444 -> false).
	InitUserContext()
	origCtx := cachedUserCtx
	testUID := fileUID
	if testUID == 0 {
		testUID = 1000
	}
	cachedUserCtx = &UserContext{
		UID:  testUID,
		GID:  fileGID,
		GIDs: map[int]bool{fileGID: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error: %v", err)
	}

	for _, r := range results {
		if strings.HasPrefix(r.Path, tmpSecDir) {
			t.Errorf("unexpected finding in %s for read-only module: %+v", tmpSecDir, r)
		}
	}
}

// testPAMEmptyAndMissingPath verifies graceful handling of empty and nonexistent search dirs (T0.5.3).
func testPAMEmptyAndMissingPath(t *testing.T) {
	emptyDir := t.TempDir()
	missingDir := filepath.Join(t.TempDir(), "nonexistent_sec_dir")

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{emptyDir, missingDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error: %v", err)
	}

	for _, r := range results {
		if strings.HasPrefix(r.Path, emptyDir) || strings.HasPrefix(r.Path, missingDir) {
			t.Errorf("unexpected finding in empty/missing security dir: %+v", r)
		}
	}
}

// testPAMPermissionDenied verifies graceful degradation on an unreadable security dir (T0.5.6).
func testPAMPermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping chmod 0000 permission test when running as root")
	}

	modName, _ := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	unreadableDir := filepath.Join(tmpSecDir, "unreadable")
	if err := os.Mkdir(unreadableDir, 0755); err != nil {
		t.Fatalf("failed to create dir: %v", err)
	}
	dummyPath := filepath.Join(unreadableDir, modName)
	if err := os.WriteFile(dummyPath, []byte(""), 0755); err != nil {
		t.Fatalf("failed to write dummy: %v", err)
	}
	if err := os.Chmod(unreadableDir, 0000); err != nil {
		t.Fatalf("chmod 0000 failed: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(unreadableDir, 0755)
	})

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{unreadableDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error on unreadable dir: %v", err)
	}

	for _, r := range results {
		if strings.HasPrefix(r.Path, unreadableDir) {
			t.Errorf("unexpected finding in unreadable security dir: %+v", r)
		}
	}
}

// testPAMSymlinkLoopAndDangling verifies handling of dangling symlinks and loops (T0.5.7).
func testPAMSymlinkLoopAndDangling(t *testing.T) {
	modName, _ := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{tmpSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	// 1. Dangling symlink
	danglingSym := filepath.Join(tmpSecDir, modName)
	targetNonexistent := filepath.Join(tmpSecDir, "target_that_does_not_exist.so")
	if err := os.Symlink(targetNonexistent, danglingSym); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned error for dangling symlink: %v", err)
	}
	for _, r := range results {
		if strings.HasPrefix(r.Path, tmpSecDir) {
			t.Errorf("unexpected finding for dangling symlink: %+v", r)
		}
	}

	// 2. Symlink loop
	if err := os.Remove(danglingSym); err != nil {
		t.Fatalf("failed to remove dangling symlink: %v", err)
	}
	loopA := filepath.Join(tmpSecDir, "loop_a.so")
	loopB := filepath.Join(tmpSecDir, modName)
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatalf("failed to create symlink loop A: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatalf("failed to create symlink loop B: %v", err)
	}

	done := make(chan struct{})
	go func() {
		results, err = ScanPAM()
		close(done)
	}()

	select {
	case <-done:
		if err != nil {
			t.Fatalf("ScanPAM returned unexpected error for symlink loop: %v", err)
		}
		for _, r := range results {
			if strings.HasPrefix(r.Path, tmpSecDir) {
				t.Errorf("unexpected finding for symlink loop: %+v", r)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ScanPAM hung on symlink loop")
	}
}

// testPAMDACCombinations tests getFileOwnership extraction and POSIX DAC evaluation (T0.5.9).
func testPAMDACCombinations(t *testing.T) {
	// 1. Test getFileOwnership on real file
	tmpDir := t.TempDir()
	realFile := filepath.Join(tmpDir, "owner_test.txt")
	if err := os.WriteFile(realFile, []byte("x"), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}
	fi, err := os.Stat(realFile)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	uid, gid := getFileOwnership(fi)
	if uid != os.Getuid() || gid != os.Getgid() {
		t.Errorf("expected real file ownership (%d, %d), got (%d, %d)", os.Getuid(), os.Getgid(), uid, gid)
	}

	// 2. Synthetic Stat_t
	synthFI := pamMockFileInfo{sys: &syscall.Stat_t{Uid: 1001, Gid: 2002}}
	uid, gid = getFileOwnership(synthFI)
	if uid != 1001 || gid != 2002 {
		t.Errorf("expected synthetic ownership (1001, 2002), got (%d, %d)", uid, gid)
	}

	// 3. Fallback: nil Sys()
	nilSysFI := pamMockFileInfo{sys: nil}
	uid, gid = getFileOwnership(nilSysFI)
	if uid != 0 || gid != 0 {
		t.Errorf("expected fallback (0, 0) for nil Sys(), got (%d, %d)", uid, gid)
	}

	// 4. Fallback: non-syscall.Stat_t Sys()
	otherSysFI := pamMockFileInfo{sys: "not-a-syscall-stat"}
	uid, gid = getFileOwnership(otherSysFI)
	if uid != 0 || gid != 0 {
		t.Errorf("expected fallback (0, 0) for non-stat Sys(), got (%d, %d)", uid, gid)
	}

	// 5. ScanPAM with mode 0002 (owner has no write bit, other has write bit)
	if os.Getuid() == 0 {
		t.Skip("skipping DAC owner precedence test with ScanPAM when running as root (root bypasses DAC)")
	}

	modName, _ := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{tmpSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	modulePath := filepath.Join(tmpSecDir, modName)
	if err := os.WriteFile(modulePath, []byte(""), 0002); err != nil {
		t.Fatalf("failed to create 0002 PAM module: %v", err)
	}

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:  os.Getuid(),
		GID:  os.Getgid(),
		GIDs: map[int]bool{os.Getgid(): true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error: %v", err)
	}

	for _, r := range results {
		if strings.HasPrefix(r.Path, tmpSecDir) {
			t.Errorf("unexpected finding in %s for mode 0002 (POSIX DAC owner precedence violation): %+v", tmpSecDir, r)
		}
	}
}

// testPAMResultLevelGolden compares normalized ScanPAM results against char_pam.json (T0.5.10).
func testPAMResultLevelGolden(t *testing.T) {
	modName, _ := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{tmpSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	fullPath := filepath.Join(tmpSecDir, modName)
	if err := os.WriteFile(fullPath, []byte(""), 0755); err != nil {
		t.Fatalf("failed to write PAM module: %v", err)
	}

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error: %v", err)
	}

	var matched []PAMResult
	for _, r := range results {
		if strings.HasPrefix(r.Path, tmpSecDir) {
			norm := r
			norm.Path = "<TEMP_SEC>/pam_test.so"
			norm.Reason = "PAM module pam_test.so referenced in <PAM_SERVICE> is writable"
			norm.ExploitHint = "Overwrite <TEMP_SEC>/pam_test.so with a custom malicious shared library"
			norm.Remediation = "chown root:root <TEMP_SEC>/pam_test.so && chmod 0755 <TEMP_SEC>/pam_test.so"
			matched = append(matched, norm)
		}
	}

	if len(matched) == 0 {
		t.Fatalf("expected at least 1 finding in %s, got 0", tmpSecDir)
	}

	// Compare only the first normalized finding per requirement
	goldenSlice := []PAMResult{matched[0]}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(goldenSlice); err != nil {
		t.Fatalf("failed to json-encode normalized results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_pam.json")
	wantBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("failed to read golden file %s: %v", goldenPath, err)
	}

	gotStr := strings.TrimSpace(buf.String())
	wantStr := strings.TrimSpace(string(wantBytes))
	if gotStr != wantStr {
		t.Fatalf("result golden mismatch for %s:\n--- GOT ---\n%s\n--- WANT ---\n%s", goldenPath, gotStr, wantStr)
	}
}
