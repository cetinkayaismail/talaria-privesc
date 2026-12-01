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

func TestFilePermissions(t *testing.T) {
	t.Run("T0.5.1_Positive_WorldWritableEtc", testFilePermPositiveWorldWritableEtc)
	t.Run("T0.5.1_Positive_WorldReadableShadow", testFilePermPositiveWorldReadableShadow)
	t.Run("T0.5.1_Positive_WorldReadableSudoers", testFilePermPositiveWorldReadableSudoers)
	t.Run("T0.5.1_Positive_UserCanWrite", testFilePermPositiveUserCanWrite)
	t.Run("T0.5.1_Positive_GroupWritable", testFilePermPositiveGroupWritable)
	t.Run("T0.5.1_Positive_CriticalFiles_ScanFilePermissions", testFilePermPositiveCriticalFilesScan)
	t.Run("T0.5.2_NegativeBoundary_MatchingPerms", testFilePermNegativeBoundaryMatchingPerms)
	t.Run("T0.5.2_NegativeBoundary_StickyDirectory", testFilePermNegativeBoundaryStickyDir)
	t.Run("T0.5.2_NegativeBoundary_UnreadableShadow", testFilePermNegativeBoundaryUnreadableShadow)
	t.Run("T0.5.2_NegativeBoundary_SafeSudoers", testFilePermNegativeBoundarySafeSudoers)
	t.Run("T0.5.3_EmptyAndMissingFile", testFilePermEmptyAndMissingFile)
	t.Run("T0.5.4_SpecialFilesAndPaths", testFilePermSpecialFilesAndPaths)
	t.Run("T0.5.5_LongPathRegression", testFilePermLongPathRegression)
	t.Run("T0.5.6_PermissionDenied", testFilePermPermissionDenied)
	t.Run("T0.5.7_SymlinkHandling", testFilePermSymlinkHandling)
	t.Run("T0.5.8_HostSmokeTest", testFilePermHostSmokeTest)
	t.Run("T0.5.9_DACCombinations", testFilePermDACCombinations)
	t.Run("T0.5.10_ResultLevelGolden", testFilePermResultLevelGolden)
	t.Run("T3.0.1_EvaluateFileMode_EmptyPath", testEvaluateFileModeEmptyPath)
	t.Run("T3.0.2_EvaluateFileMode_LongPathRegression", testEvaluateFileModeLongPath)
	t.Run("T3.0.3_EvaluateFileMode_SpecialBytes", testEvaluateFileModeSpecialBytes)
	t.Run("T3.0.4_T3.1.C7_EvaluateFileMode_BoundaryModeBits", testEvaluateFileModeBoundaryTable)
	t.Run("T3.1.C3_ScanWritableConfigDir", testScanWritableConfigDir)
	t.Run("T3.1.C7_ScanWorldWritableDirs", testScanWorldWritableDirs)
	t.Run("T3.1.C7_CheckShadowReadable", testCheckShadowReadable)
	t.Run("T3.1.C7_LdSoPreloadCriticalFile", testLdSoPreloadCriticalFile)
	t.Run("T3.1.C7_EtcBackupFiles", testEtcBackupFiles)
}

func createPermFile(t *testing.T, dir, name string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("talaria test payload\n"), mode); err != nil {
		t.Fatalf("failed to create perm file %s: %v", p, err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("failed to chmod perm file %s: %v", p, err)
	}
	return p
}

func normalizeFilePermResult(r FilePermissionResult, tmpDir string) FilePermissionResult {
	norm := r
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.Path = strings.ReplaceAll(norm.Path, td, "<TEMP>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TEMP>")
		norm.Issue = strings.ReplaceAll(norm.Issue, td, "<TEMP>")
	}
	norm.OwnerUID = 1000
	norm.Owner = "testuser"
	return norm
}

func testFilePermPositiveWorldWritableEtc(t *testing.T) {
	tmpDir := t.TempDir()
	realPath := createPermFile(t, tmpDir, "etc_world_writable.conf", 0666)
	etcPrefixedPath := "/etc/.." + realPath

	ctx := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	res := checkSingleFile(etcPrefixedPath, 0644, ctx)
	if res == nil {
		t.Fatalf("expected non-nil result for world-writable /etc path %s", etcPrefixedPath)
	}
	if !res.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", res.IsDangerous)
	}
	if !res.IsWorldWritable {
		t.Errorf("expected IsWorldWritable == true, got %v", res.IsWorldWritable)
	}
	if res.Issue != "Critical system file is world-writable!" {
		t.Errorf("unexpected Issue: %q", res.Issue)
	}
	expectedRem := fmt.Sprintf("chmod o-w %s && chown root:root %s", etcPrefixedPath, etcPrefixedPath)
	if res.Remediation != expectedRem {
		t.Errorf("unexpected Remediation: %q, want %q", res.Remediation, expectedRem)
	}
}

func testFilePermPositiveWorldReadableShadow(t *testing.T) {
	tmpDir := t.TempDir()
	shadowPath := createPermFile(t, tmpDir, "shadow", 0644)

	ctx := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	res := checkSingleFile(shadowPath, 0600, ctx)
	if res == nil {
		t.Fatalf("expected non-nil result for world-readable shadow file %s", shadowPath)
	}
	if !res.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", res.IsDangerous)
	}
	if !res.IsWorldReadable {
		t.Errorf("expected IsWorldReadable == true, got %v", res.IsWorldReadable)
	}
	if res.Issue != "Sensitive file is world-readable!" {
		t.Errorf("unexpected Issue: %q", res.Issue)
	}
	if res.Remediation != "chmod 0640 /etc/shadow && chown root:shadow /etc/shadow" {
		t.Errorf("unexpected Remediation: %q", res.Remediation)
	}
	if res.ComplianceTag != "CIS-Linux-6.2.2 / DISA-STIG-V-230280" {
		t.Errorf("unexpected ComplianceTag: %q", res.ComplianceTag)
	}
}

func testFilePermPositiveWorldReadableSudoers(t *testing.T) {
	tmpDir := t.TempDir()
	sudoersPath := createPermFile(t, tmpDir, "sudoers", 0644)

	ctx := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	res := checkSingleFile(sudoersPath, 0440, ctx)
	if res == nil {
		t.Fatalf("expected non-nil result for world-readable sudoers file %s", sudoersPath)
	}
	if !res.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", res.IsDangerous)
	}
	if !res.IsWorldReadable {
		t.Errorf("expected IsWorldReadable == true, got %v", res.IsWorldReadable)
	}
	if res.Issue != "Sensitive file is world-readable!" {
		t.Errorf("unexpected Issue: %q", res.Issue)
	}
	if res.Remediation != "chmod 0440 /etc/sudoers && chown root:root /etc/sudoers" {
		t.Errorf("unexpected Remediation: %q", res.Remediation)
	}
	if res.ComplianceTag != "CIS-Linux-5.3.4 / DISA-STIG-V-230534" {
		t.Errorf("unexpected ComplianceTag: %q", res.ComplianceTag)
	}
}

func testFilePermPositiveUserCanWrite(t *testing.T) {
	tmpDir := t.TempDir()
	userFilePath := createPermFile(t, tmpDir, "user_writable.sh", 0755)

	ctx := &UserContext{UID: os.Getuid(), GID: os.Getgid()}
	res := checkSingleFile(userFilePath, 0644, ctx)
	if res == nil {
		t.Fatalf("expected non-nil result for user-writable file %s", userFilePath)
	}
	if !res.CanWrite {
		t.Errorf("expected CanWrite == true for owner ctx")
	}
	if res.Permissions != "0755" {
		t.Errorf("expected Permissions == '0755', got %q", res.Permissions)
	}
	expectedRem := fmt.Sprintf("chmod 0644 %s && chown root:root %s", userFilePath, userFilePath)
	if res.Remediation != expectedRem {
		t.Errorf("unexpected Remediation: %q, want %q", res.Remediation, expectedRem)
	}
}

func testFilePermPositiveGroupWritable(t *testing.T) {
	tmpDir := t.TempDir()
	grpFilePath := createPermFile(t, tmpDir, "group_writable.cfg", 0664)

	ctx := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	res := checkSingleFile(grpFilePath, 0644, ctx)
	if res == nil {
		t.Fatalf("expected non-nil result for group-writable file %s", grpFilePath)
	}
	if !res.IsGroupWritable {
		t.Errorf("expected IsGroupWritable == true")
	}
	if res.CanWrite {
		t.Errorf("expected CanWrite == false for unprivileged non-group ctx")
	}
	expectedRem := fmt.Sprintf("chmod 0644 %s && chown root:root %s", grpFilePath, grpFilePath)
	if res.Remediation != expectedRem {
		t.Errorf("unexpected Remediation: %q, want %q", res.Remediation, expectedRem)
	}
}

func testFilePermPositiveCriticalFilesScan(t *testing.T) {
	tmpDir := t.TempDir()
	f1 := createPermFile(t, tmpDir, "mock_crontab", 0664)
	f2 := createPermFile(t, tmpDir, "mock_secure_file", 0600)

	origCriticalFiles := CriticalFiles
	CriticalFiles = []struct {
		Path          string
		ExpectedPerms os.FileMode
		Description   string
	}{
		{Path: f1, ExpectedPerms: 0644, Description: "Mock Crontab"},
		{Path: f2, ExpectedPerms: 0600, Description: "Mock Secure File"},
	}
	t.Cleanup(func() {
		CriticalFiles = origCriticalFiles
	})

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{UID: os.Getuid() + 8888, GID: os.Getgid() + 8888}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	results, err := ScanFilePermissions()
	if err != nil {
		t.Fatalf("ScanFilePermissions returned unexpected error: %v", err)
	}

	var foundF1, foundF2 bool
	for _, r := range results {
		if r.Path == f1 {
			foundF1 = true
			wantIssue := "Mock Crontab — permissions match expected (0644), no immediate write access detected"
			if r.Issue != wantIssue {
				t.Errorf("f1 Issue == %q, want %q", r.Issue, wantIssue)
			}
		}
		if r.Path == f2 {
			foundF2 = true
		}
	}
	if !foundF1 {
		t.Errorf("expected f1 in results, but was omitted")
	}
	if foundF2 {
		t.Errorf("expected f2 to be omitted from results (permissions 0600, non-owner ctx)")
	}
}

func testFilePermNegativeBoundaryMatchingPerms(t *testing.T) {
	tmpDir := t.TempDir()
	safeFile := createPermFile(t, tmpDir, "safe_normal.conf", 0644)

	ctx := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	res := checkSingleFile(safeFile, 0644, ctx)
	if res != nil {
		t.Errorf("expected nil result for safe 0644 unowned file, got %+v", res)
	}
}

func testFilePermNegativeBoundaryStickyDir(t *testing.T) {
	tmpDir := t.TempDir()
	stickyDir := filepath.Join(tmpDir, "sticky_tmp")
	if err := os.Mkdir(stickyDir, 0777); err != nil {
		t.Fatalf("failed to create sticky dir: %v", err)
	}
	if err := os.Chmod(stickyDir, os.ModeSticky|0777); err != nil {
		t.Fatalf("failed to chmod sticky dir: %v", err)
	}

	ctx := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	res := checkSingleFile(stickyDir, 0755, ctx)
	if res == nil {
		t.Fatalf("expected non-nil result for sticky dir due to group-write bit")
	}
	if res.IsWorldWritable {
		t.Errorf("expected IsWorldWritable == false for directory with ModeSticky bit set")
	}
}

func testFilePermNegativeBoundaryUnreadableShadow(t *testing.T) {
	tmpDir := t.TempDir()
	shadowSafe := createPermFile(t, tmpDir, "shadow_safe", 0600)

	ctx := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	res := checkSingleFile(shadowSafe, 0600, ctx)
	if res != nil {
		t.Errorf("expected nil result for 0600 shadow file unowned by user, got %+v", res)
	}
}

func testFilePermNegativeBoundarySafeSudoers(t *testing.T) {
	tmpDir := t.TempDir()
	sudoersSafe := createPermFile(t, tmpDir, "sudoers_safe", 0440)

	ctx := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	res := checkSingleFile(sudoersSafe, 0440, ctx)
	if res != nil {
		t.Errorf("expected nil result for 0440 sudoers file unowned by user, got %+v", res)
	}
}

func testFilePermEmptyAndMissingFile(t *testing.T) {
	tmpDir := t.TempDir()
	missingPath := filepath.Join(tmpDir, "missing_config.conf")

	ctx := &UserContext{UID: os.Getuid(), GID: os.Getgid()}
	if res := checkSingleFile(missingPath, 0644, ctx); res != nil {
		t.Errorf("expected nil result for missing file, got %+v", res)
	}

	emptyFile := createPermFile(t, tmpDir, "empty_writable.conf", 0666)
	resEmpty := checkSingleFile(emptyFile, 0644, ctx)
	if resEmpty == nil {
		t.Fatalf("expected non-nil result for empty 0666 file")
	}
	if !resEmpty.IsWorldWritable {
		t.Errorf("expected IsWorldWritable == true for empty 0666 file")
	}

	emptyDir := filepath.Join(tmpDir, "empty_dir")
	if err := os.Mkdir(emptyDir, 0755); err != nil {
		t.Fatalf("failed to create empty dir: %v", err)
	}
	ctxNonOwner := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	if resDir := checkSingleFile(emptyDir, 0755, ctxNonOwner); resDir != nil {
		t.Errorf("expected nil result for 0755 unowned empty dir, got %+v", resDir)
	}
}

func testFilePermSpecialFilesAndPaths(t *testing.T) {
	tmpDir := t.TempDir()
	spacePath := createPermFile(t, tmpDir, "space in path name.conf", 0666)

	ctx := &UserContext{UID: os.Getuid(), GID: os.Getgid()}
	resSpace := checkSingleFile(spacePath, 0644, ctx)
	if resSpace == nil || resSpace.Path != spacePath {
		t.Errorf("unexpected result for path with spaces: %+v", resSpace)
	}

	crlfPath := createPermFile(t, tmpDir, "crlf\r\ntest.conf", 0666)
	resCRLF := checkSingleFile(crlfPath, 0644, ctx)
	if resCRLF == nil || resCRLF.Path != crlfPath {
		t.Errorf("unexpected result for path with CRLF: %+v", resCRLF)
	}

	zeroPerm := createPermFile(t, tmpDir, "zero_perms.conf", 0000)
	ctxNonOwner := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	if resZero := checkSingleFile(zeroPerm, 0644, ctxNonOwner); resZero != nil {
		t.Errorf("expected nil for 0000 mode file, got %+v", resZero)
	}
}

func testFilePermLongPathRegression(t *testing.T) {
	tmpDir := t.TempDir()
	nested := filepath.Join(tmpDir, "nested", "level1", "level2", strings.Repeat("longdir_", 8))
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatalf("failed to create nested long directory: %v", err)
	}
	longFileName := strings.Repeat("a", 120) + ".conf"
	longFilePath := createPermFile(t, nested, longFileName, 0666)

	ctx := &UserContext{UID: os.Getuid(), GID: os.Getgid()}
	res := checkSingleFile(longFilePath, 0644, ctx)
	if res == nil {
		t.Fatalf("expected non-nil result for long file path %s", longFilePath)
	}
	if res.Path != longFilePath {
		t.Errorf("expected Path == %q, got %q", longFilePath, res.Path)
	}
}

func testFilePermPermissionDenied(t *testing.T) {
	tmpDir := t.TempDir()
	privDir := filepath.Join(tmpDir, "denied_dir")
	if err := os.Mkdir(privDir, 0700); err != nil {
		t.Fatalf("failed to create privDir: %v", err)
	}
	target := createPermFile(t, privDir, "target.conf", 0666)

	if err := os.Chmod(privDir, 0000); err != nil {
		t.Fatalf("failed to chmod privDir to 0000: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(privDir, 0755)
	})

	if os.Getuid() == 0 {
		t.Skip("skipping permission-denied test when running as root")
	}

	ctx := &UserContext{UID: os.Getuid(), GID: os.Getgid()}
	res := checkSingleFile(target, 0644, ctx)
	if res != nil {
		t.Errorf("expected nil result on permission denied stat, got %+v", res)
	}
}

func testFilePermSymlinkHandling(t *testing.T) {
	tmpDir := t.TempDir()
	targetPath := createPermFile(t, tmpDir, "symlink_target.conf", 0666)

	validLink := filepath.Join(tmpDir, "valid.link")
	if err := os.Symlink(targetPath, validLink); err != nil {
		t.Fatalf("failed to create valid symlink: %v", err)
	}

	ctx := &UserContext{UID: os.Getuid(), GID: os.Getgid()}
	resValid := checkSingleFile(validLink, 0644, ctx)
	if resValid == nil || !resValid.IsWorldWritable {
		t.Errorf("valid symlink did not resolve to target permissions: %+v", resValid)
	}

	danglingLink := filepath.Join(tmpDir, "dangling.link")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent"), danglingLink); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	if res := checkSingleFile(danglingLink, 0644, ctx); res != nil {
		t.Errorf("expected nil for dangling symlink, got %+v", res)
	}

	loopA := filepath.Join(tmpDir, "loopA.link")
	loopB := filepath.Join(tmpDir, "loopB.link")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatalf("failed to create loopA: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatalf("failed to create loopB: %v", err)
	}
	if res := checkSingleFile(loopA, 0644, ctx); res != nil {
		t.Errorf("expected nil for symlink loop, got %+v", res)
	}
}

func testFilePermHostSmokeTest(t *testing.T) {
	results, err := ScanFilePermissions()
	if err != nil {
		t.Fatalf("ScanFilePermissions host run returned error: %v", err)
	}
	for i, r := range results {
		if r.Path == "" {
			t.Errorf("finding %d has empty Path", i)
		}
		if r.Permissions == "" {
			t.Errorf("finding %d (%s) has empty Permissions", i, r.Path)
		}
		if r.ComplianceTag == "" {
			t.Errorf("finding %d (%s) has empty ComplianceTag", i, r.Path)
		}
	}
}

func testFilePermDACCombinations(t *testing.T) {
	tmpDir := t.TempDir()
	runDACOwnerTests(t, tmpDir)
	runDACGroupTests(t, tmpDir)
	runDACOtherAndRootTests(t, tmpDir)
}

func runDACOwnerTests(t *testing.T, tmpDir string) {
	ownerFile := createPermFile(t, tmpDir, "owner_test.conf", 0600)
	ctxOwner := &UserContext{UID: os.Getuid(), GID: os.Getgid()}
	resOwner := checkSingleFile(ownerFile, 0600, ctxOwner)
	if resOwner == nil || !resOwner.CanWrite {
		t.Errorf("expected CanWrite == true for owner on 0600 file: %+v", resOwner)
	}

	ownerTrapFile := createPermFile(t, tmpDir, "owner_trap.conf", 0077)
	resOwnerTrap := checkSingleFile(ownerTrapFile, 0644, ctxOwner)
	if resOwnerTrap == nil {
		t.Fatalf("expected non-nil result for owner trap file")
	}
	if resOwnerTrap.CanWrite {
		t.Errorf("POSIX owner trap failed: expected CanWrite == false when S_IWUSR is unset")
	}
}

func runDACGroupTests(t *testing.T, tmpDir string) {
	grpFile := createPermFile(t, tmpDir, "group_test.conf", 0060)
	ctxGroup := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid()}
	resGroup := checkSingleFile(grpFile, 0644, ctxGroup)
	if resGroup == nil || !resGroup.CanWrite {
		t.Errorf("expected CanWrite == true for group member on 0060 file: %+v", resGroup)
	}

	grpTrapFile := createPermFile(t, tmpDir, "group_trap.conf", 0007)
	resGroupTrap := checkSingleFile(grpTrapFile, 0644, ctxGroup)
	if resGroupTrap == nil {
		t.Fatalf("expected non-nil result for group trap file")
	}
	if resGroupTrap.CanWrite {
		t.Errorf("POSIX group trap failed: expected CanWrite == false when S_IWGRP is unset for member")
	}
}

func runDACOtherAndRootTests(t *testing.T, tmpDir string) {
	otherFile := createPermFile(t, tmpDir, "other_test.conf", 0006)
	ctxOther := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	resOther := checkSingleFile(otherFile, 0644, ctxOther)
	if resOther == nil || !resOther.CanWrite {
		t.Errorf("expected CanWrite == true for other on 0006 file: %+v", resOther)
	}

	zeroFile := createPermFile(t, tmpDir, "root_zero.conf", 0000)
	ctxRoot := &UserContext{UID: 0}
	resRoot := checkSingleFile(zeroFile, 0644, ctxRoot)
	if resRoot == nil || !resRoot.CanWrite {
		t.Errorf("expected CanWrite == true for root UID 0 override: %+v", resRoot)
	}
}

func buildGoldenPermRecords(t *testing.T, tmpDir string) []FilePermissionResult {
	t.Helper()
	shadowFile := createPermFile(t, tmpDir, "shadow", 0644)
	sudoersFile := createPermFile(t, tmpDir, "sudoers", 0644)
	wwFile := createPermFile(t, tmpDir, "etc_ww.conf", 0666)
	grpFile := createPermFile(t, tmpDir, "group_shared.cfg", 0664)
	userFile := createPermFile(t, tmpDir, "user_owned.sh", 0755)

	openDir := filepath.Join(tmpDir, "open_dir")
	if err := os.Mkdir(openDir, 0777); err != nil {
		t.Fatalf("failed to create open_dir: %v", err)
	}
	if err := os.Chmod(openDir, 0777); err != nil {
		t.Fatalf("failed to chmod open_dir: %v", err)
	}

	etcWWPath := "/etc/.." + wwFile
	ctxUnpriv := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	ctxOwner := &UserContext{UID: os.Getuid(), GID: os.Getgid()}

	cases := []struct {
		path     string
		expected os.FileMode
		ctx      *UserContext
	}{
		{shadowFile, 0600, ctxUnpriv},
		{sudoersFile, 0440, ctxUnpriv},
		{etcWWPath, 0644, ctxUnpriv},
		{grpFile, 0644, ctxUnpriv},
		{userFile, 0644, ctxOwner},
		{openDir, 0755, ctxUnpriv},
	}

	var records []FilePermissionResult
	for _, c := range cases {
		r := checkSingleFile(c.path, c.expected, c.ctx)
		if r != nil {
			records = append(records, normalizeFilePermResult(*r, tmpDir))
		}
	}
	return records
}

func testFilePermResultLevelGolden(t *testing.T) {
	tmpDir := t.TempDir()
	records := buildGoldenPermRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_filepermissions.json")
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

func testEvaluateFileModeEmptyPath(t *testing.T) {
	ctx := &UserContext{UID: 1000, GID: 1000}
	resSafe := evaluateFileMode("", 0600, 0, 0, 0644, ctx, nil)
	if resSafe != nil {
		t.Errorf("expected nil for 0600 empty path, got %+v", resSafe)
	}

	resWW := evaluateFileMode("", 0666, 0, 0, 0644, ctx, func(int) string { return "custom_root" })
	if resWW == nil {
		t.Fatalf("expected non-nil for 0666 empty path")
	}
	if !resWW.IsWorldWritable {
		t.Errorf("expected IsWorldWritable == true")
	}
	if resWW.Owner != "custom_root" {
		t.Errorf("expected Owner == 'custom_root', got %q", resWW.Owner)
	}
}

func testEvaluateFileModeLongPath(t *testing.T) {
	ctx := &UserContext{UID: 1000, GID: 1000}
	longPath := "/etc/" + strings.Repeat("a", 70000)
	res := evaluateFileMode(longPath, 0666, 0, 0, 0644, ctx, func(int) string { return "root" })
	if res == nil {
		t.Fatalf("expected non-nil for long path")
	}
	if res.Path != longPath {
		t.Errorf("path was corrupted or truncated: length %d, want %d", len(res.Path), len(longPath))
	}
	if !res.IsDangerous {
		t.Errorf("expected IsDangerous == true for /etc/ prefixed path")
	}
	if res.Issue != "Critical system file is world-writable!" {
		t.Errorf("unexpected Issue: %q", res.Issue)
	}
}

func testEvaluateFileModeSpecialBytes(t *testing.T) {
	ctx := &UserContext{UID: 1000, GID: 1000}
	specialPath := "/etc/foo\x00\xff\xfe\x01bar.conf"
	res := evaluateFileMode(specialPath, 0666, 0, 0, 0644, ctx, func(int) string { return "custom" })
	if res == nil {
		t.Fatalf("expected non-nil for special bytes path")
	}
	if res.Path != specialPath {
		t.Errorf("expected Path == %q, got %q", specialPath, res.Path)
	}
	if res.Owner != "custom" {
		t.Errorf("expected Owner == 'custom', got %q", res.Owner)
	}
}

func testEvaluateFileModeBoundaryTable(t *testing.T) {
	ctxNonRoot := &UserContext{
		UID:  1000,
		GID:  1000,
		GIDs: map[int]bool{1000: true, 1002: true},
	}
	ctxNonGroup := &UserContext{
		UID:  2000,
		GID:  2000,
		GIDs: map[int]bool{2000: true},
	}

	tests := []struct {
		name            string
		path            string
		mode            os.FileMode
		uid             int
		gid             int
		expected        os.FileMode
		ctx             *UserContext
		wantNil         bool
		wantDangerous   bool
		wantWorldWrite  bool
		wantGroupWrite  bool
		wantWorldRead   bool
		wantCanWrite    bool
		wantIssue       string
		wantRemediation string
		wantCompliance  string
	}{
		{
			name:            "0777 world-writable critical /etc/passwd",
			path:            "/etc/passwd",
			mode:            0777,
			uid:             0,
			gid:             0,
			expected:        0644,
			ctx:             ctxNonRoot,
			wantDangerous:   true,
			wantWorldWrite:  true,
			wantGroupWrite:  true,
			wantWorldRead:   true,
			wantCanWrite:    true,
			wantIssue:       "Critical system file is world-writable!",
			wantRemediation: "chmod o-w /etc/passwd && chown root:root /etc/passwd",
			wantCompliance:  "CIS-Linux-6.2.1 / NIST-CM-6",
		},
		{
			name:            "0777 world-writable non-/etc path /tmp/test",
			path:            "/tmp/test",
			mode:            0777,
			uid:             0,
			gid:             0,
			expected:        0755,
			ctx:             ctxNonRoot,
			wantDangerous:   false,
			wantWorldWrite:  true,
			wantGroupWrite:  true,
			wantWorldRead:   true,
			wantCanWrite:    true,
			wantIssue:       "",
			wantRemediation: "chmod 0755 /tmp/test && chown root:root /tmp/test",
			wantCompliance:  "CIS-Linux-6.2.1 / NIST-CM-6",
		},
		{
			name:            "1777 sticky bit clears IsWorldWritable",
			path:            "/tmp",
			mode:            os.ModeSticky | 0777,
			uid:             0,
			gid:             0,
			expected:        0755,
			ctx:             ctxNonRoot,
			wantDangerous:   false,
			wantWorldWrite:  false,
			wantGroupWrite:  true,
			wantWorldRead:   true,
			wantCanWrite:    true,
			wantIssue:       "",
			wantRemediation: "chmod 0755 /tmp && chown root:root /tmp",
			wantCompliance:  "CIS-Linux-6.2.1 / NIST-CM-6",
		},
		{
			name:            "0660 group-writable with group membership",
			path:            "/var/data.conf",
			mode:            0660,
			uid:             0,
			gid:             1002,
			expected:        0640,
			ctx:             ctxNonRoot,
			wantDangerous:   false,
			wantWorldWrite:  false,
			wantGroupWrite:  true,
			wantWorldRead:   false,
			wantCanWrite:    true,
			wantRemediation: "chmod 0640 /var/data.conf && chown root:root /var/data.conf",
			wantCompliance:  "CIS-Linux-6.2.1 / NIST-CM-6",
		},
		{
			name:            "0660 group-writable without group membership",
			path:            "/var/data.conf",
			mode:            0660,
			uid:             0,
			gid:             1002,
			expected:        0640,
			ctx:             ctxNonGroup,
			wantDangerous:   false,
			wantWorldWrite:  false,
			wantGroupWrite:  true,
			wantWorldRead:   false,
			wantCanWrite:    false,
			wantRemediation: "chmod 0640 /var/data.conf && chown root:root /var/data.conf",
			wantCompliance:  "CIS-Linux-6.2.1 / NIST-CM-6",
		},
		{
			name:            "/etc/shadow 0644 world-readable",
			path:            "/etc/shadow",
			mode:            0644,
			uid:             0,
			gid:             0,
			expected:        0600,
			ctx:             ctxNonRoot,
			wantDangerous:   true,
			wantWorldWrite:  false,
			wantGroupWrite:  false,
			wantWorldRead:   true,
			wantCanWrite:    false,
			wantIssue:       "Sensitive file is world-readable!",
			wantRemediation: "chmod 0640 /etc/shadow && chown root:shadow /etc/shadow",
			wantCompliance:  "CIS-Linux-6.2.2 / DISA-STIG-V-230280",
		},
		{
			name:            "/etc/sudoers 0444 world-readable",
			path:            "/etc/sudoers",
			mode:            0444,
			uid:             0,
			gid:             0,
			expected:        0440,
			ctx:             ctxNonRoot,
			wantDangerous:   true,
			wantWorldWrite:  false,
			wantGroupWrite:  false,
			wantWorldRead:   true,
			wantCanWrite:    false,
			wantIssue:       "Sensitive file is world-readable!",
			wantRemediation: "chmod 0440 /etc/sudoers && chown root:root /etc/sudoers",
			wantCompliance:  "CIS-Linux-5.3.4 / DISA-STIG-V-230534",
		},
		{
			name:     "safe 0600 root-owned file returns nil for non-root user",
			path:     "/root/safe.txt",
			mode:     0600,
			uid:      0,
			gid:      0,
			expected: 0600,
			ctx:      ctxNonRoot,
			wantNil:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := evaluateFileMode(tc.path, tc.mode, tc.uid, tc.gid, tc.expected, tc.ctx, nil)
			if tc.wantNil {
				if res != nil {
					t.Fatalf("expected nil result, got %+v", res)
				}
				return
			}
			if res == nil {
				t.Fatalf("expected non-nil result")
			}
			if res.IsDangerous != tc.wantDangerous {
				t.Errorf("IsDangerous: got %v, want %v", res.IsDangerous, tc.wantDangerous)
			}
			if res.IsWorldWritable != tc.wantWorldWrite {
				t.Errorf("IsWorldWritable: got %v, want %v", res.IsWorldWritable, tc.wantWorldWrite)
			}
			if res.IsGroupWritable != tc.wantGroupWrite {
				t.Errorf("IsGroupWritable: got %v, want %v", res.IsGroupWritable, tc.wantGroupWrite)
			}
			if res.IsWorldReadable != tc.wantWorldRead {
				t.Errorf("IsWorldReadable: got %v, want %v", res.IsWorldReadable, tc.wantWorldRead)
			}
			if res.CanWrite != tc.wantCanWrite {
				t.Errorf("CanWrite: got %v, want %v", res.CanWrite, tc.wantCanWrite)
			}
			if tc.wantIssue != "" && res.Issue != tc.wantIssue {
				t.Errorf("Issue: got %q, want %q", res.Issue, tc.wantIssue)
			}
			if tc.wantRemediation != "" && res.Remediation != tc.wantRemediation {
				t.Errorf("Remediation: got %q, want %q", res.Remediation, tc.wantRemediation)
			}
			if tc.wantCompliance != "" && res.ComplianceTag != tc.wantCompliance {
				t.Errorf("ComplianceTag: got %q, want %q", res.ComplianceTag, tc.wantCompliance)
			}
		})
	}
}

func testScanWritableConfigDir(t *testing.T) {
	tmpDir := t.TempDir()
	wFile := filepath.Join(tmpDir, "writable.conf")
	if err := os.WriteFile(wFile, []byte("data"), 0666); err != nil {
		t.Fatalf("failed to write writable.conf: %v", err)
	}
	if err := os.Chmod(wFile, 0666); err != nil {
		t.Fatalf("failed to chmod writable.conf: %v", err)
	}

	roFile := filepath.Join(tmpDir, "readonly.conf")
	if err := os.WriteFile(roFile, []byte("data"), 0444); err != nil {
		t.Fatalf("failed to write readonly.conf: %v", err)
	}
	if err := os.Chmod(roFile, 0444); err != nil {
		t.Fatalf("failed to chmod readonly.conf: %v", err)
	}

	ctx := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}

	results := scanWritableConfigDir(
		tmpDir, 0644, ctx,
		func(p string) string { return "Writable drop-in: " + p },
		"0644", "CIS-Linux-5.4.2 / NIST-SI-7",
	)

	if len(results) != 1 {
		t.Fatalf("expected 1 result for writable file, got %d", len(results))
	}
	r := results[0]
	if r.Path != wFile {
		t.Errorf("expected Path == %q, got %q", wFile, r.Path)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous == true")
	}
	wantIssue := "Writable drop-in: " + wFile
	if r.Issue != wantIssue {
		t.Errorf("Issue == %q, want %q", r.Issue, wantIssue)
	}
	wantRem := "chown root:root " + wFile + " && chmod 0644 " + wFile
	if r.Remediation != wantRem {
		t.Errorf("Remediation == %q, want %q", r.Remediation, wantRem)
	}
	if r.ComplianceTag != "CIS-Linux-5.4.2 / NIST-SI-7" {
		t.Errorf("ComplianceTag == %q", r.ComplianceTag)
	}

	// Non-existent directory returns empty slice
	nonExistent := filepath.Join(tmpDir, "does_not_exist")
	emptyResults := scanWritableConfigDir(nonExistent, 0644, ctx, nil, "0644", "TAG")
	if len(emptyResults) != 0 {
		t.Errorf("expected 0 results for non-existent directory, got %d", len(emptyResults))
	}
}

func testScanWorldWritableDirs(t *testing.T) {
	ctx := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	results := scanWorldWritableDirs(ctx)
	for _, r := range results {
		if !r.IsWorldWritable {
			t.Errorf("scanWorldWritableDirs returned non-world-writable entry: %+v", r)
		}
		if r.Issue != "World-writable directory detected" {
			t.Errorf("unexpected Issue: %q", r.Issue)
		}
		if r.ComplianceTag != "CIS-Linux-1.1.2 / NIST-CM-6" {
			t.Errorf("unexpected ComplianceTag: %q", r.ComplianceTag)
		}
	}
}

func testCheckShadowReadable(t *testing.T) {
	res := checkShadowReadable()
	if res != nil {
		if res.Path != "/etc/shadow" {
			t.Errorf("expected Path == '/etc/shadow', got %q", res.Path)
		}
		if !res.IsWorldReadable || !res.IsDangerous {
			t.Errorf("expected readable and dangerous shadow result: %+v", res)
		}
	}
}

func TestFilePermissionsDefaultLookupOwnerUsesCache(t *testing.T) {
	const syntheticUID = 999888777
	origVal, loaded := uidNameCache.Load(syntheticUID)
	uidNameCache.Store(syntheticUID, "cached_owner_name")
	t.Cleanup(func() {
		if loaded {
			uidNameCache.Store(syntheticUID, origVal)
		} else {
			uidNameCache.Delete(syntheticUID)
		}
	})

	if got := defaultLookupOwner(syntheticUID); got != "cached_owner_name" {
		t.Errorf("defaultLookupOwner(%d) = %q, want %q", syntheticUID, got, "cached_owner_name")
	}
}

func TestFilePermissionsInternalTempDir(t *testing.T) {
	ownUID := os.Getuid()
	ownGID := os.Getgid()

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      ownUID + 8888,
		GID:      ownGID + 8888,
		Username: "scanneruser",
		GIDs:     map[int]bool{ownGID: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	origVal, loaded := uidNameCache.Load(ownUID)
	uidNameCache.Store(ownUID, "mockowner")
	t.Cleanup(func() {
		if loaded {
			uidNameCache.Store(ownUID, origVal)
		} else {
			uidNameCache.Delete(ownUID)
		}
	})

	t.Run("Positive_AllVectors", func(t *testing.T) {
		root := t.TempDir()
		critFile := createPermFile(t, root, "mock_crontab", 0664)

		wwDir := filepath.Join(root, "ww_dir")
		if err := os.Mkdir(wwDir, 0777); err != nil {
			t.Fatalf("mkdir wwDir: %v", err)
		}
		if err := os.Chmod(wwDir, 0777); err != nil {
			t.Fatalf("chmod wwDir: %v", err)
		}

		shadowFile := createPermFile(t, root, "mock_shadow", 0644)
		shadowCrit := createPermFile(t, root, "shadow", 0644)
		shadowBak := createPermFile(t, root, "shadow.bak", 0644)
		shadowDash := createPermFile(t, root, "shadow-", 0644)
		sudoersBak := createPermFile(t, root, "sudoers.bak", 0666)
		ldPreload := createPermFile(t, root, "ld.so.preload", 0666)

		confDir := filepath.Join(root, "sudoers.d")
		if err := os.Mkdir(confDir, 0755); err != nil {
			t.Fatalf("mkdir confDir: %v", err)
		}
		writableDropin := createPermFile(t, confDir, "custom", 0666)

		cfg := filePermissionsConfig{
			CriticalFiles: []criticalFileSpec{
				{Path: critFile, ExpectedPerms: 0644, Description: "Mock Crontab"},
				{Path: shadowCrit, ExpectedPerms: 0600, Description: "Mock Shadow"},
				{Path: ldPreload, ExpectedPerms: 0644, Description: "Mock ld.so.preload"},
			},
			EtcDir:     root,
			WWPaths:    []string{wwDir},
			ShadowPath: shadowFile,
			ConfigDirs: []writableConfigDirSpec{
				{
					Dir:           confDir,
					Expected:      0440,
					FormatIssue:   func(p string) string { return "Writable drop-in: " + p },
					ChmodStr:      "0440",
					ComplianceTag: "CIS-Linux-5.3.4 / DISA-STIG-V-230534",
				},
			},
		}

		results, err := scanFilePermissionsInternal(cfg)
		if err != nil {
			t.Fatalf("scanFilePermissionsInternal error: %v", err)
		}
		if len(results) != 9 {
			t.Fatalf("expected 9 findings, got %d: %+v", len(results), results)
		}

		byPath := make(map[string]FilePermissionResult, len(results))
		for _, r := range results {
			byPath[r.Path] = r
		}

		if r, ok := byPath[critFile]; !ok || r.Owner != "mockowner" || !r.IsGroupWritable {
			t.Errorf("unexpected critical file finding: %+v (ok=%v)", r, ok)
		}
		if r, ok := byPath[shadowCrit]; !ok || !r.IsWorldReadable || !r.IsDangerous {
			t.Errorf("unexpected shadow finding: %+v (ok=%v)", r, ok)
		}
		if r, ok := byPath[shadowBak]; !ok || !r.IsWorldReadable || !r.IsDangerous {
			t.Errorf("unexpected shadow.bak finding: %+v (ok=%v)", r, ok)
		}
		if r, ok := byPath[shadowDash]; !ok || !r.IsWorldReadable || !r.IsDangerous {
			t.Errorf("unexpected shadow- finding: %+v (ok=%v)", r, ok)
		}
		if r, ok := byPath[sudoersBak]; !ok || !r.IsWorldWritable || !r.IsWorldReadable || !r.IsDangerous {
			t.Errorf("unexpected sudoers.bak finding: %+v (ok=%v)", r, ok)
		}
		if r, ok := byPath[ldPreload]; !ok || !r.IsWorldWritable || !r.IsDangerous {
			t.Errorf("unexpected ld.so.preload finding: %+v (ok=%v)", r, ok)
		}
		if r, ok := byPath[wwDir]; !ok || !r.IsWorldWritable || r.Issue != "World-writable directory detected" {
			t.Errorf("unexpected world-writable dir finding: %+v (ok=%v)", r, ok)
		}
		if r, ok := byPath[shadowFile]; !ok || !r.IsWorldReadable || !r.IsDangerous {
			t.Errorf("unexpected shadow finding: %+v (ok=%v)", r, ok)
		}
		if r, ok := byPath[writableDropin]; !ok || !r.IsDangerous || !r.CanWrite || r.Issue != "Writable drop-in: "+writableDropin {
			t.Errorf("unexpected config dir finding: %+v (ok=%v)", r, ok)
		}
	})

	t.Run("NegativeBoundary_SafeAndSticky", func(t *testing.T) {
		root := t.TempDir()
		safeFile := createPermFile(t, root, "safe.conf", 0600)
		safePreload := createPermFile(t, root, "ld.so.preload", 0644)
		_ = createPermFile(t, root, "shadow.bak", 0640)
		_ = createPermFile(t, root, "shadow-", 0000)
		_ = createPermFile(t, root, "sudoers.bak", 0440)

		sudoersDir := filepath.Join(root, "sudoers.d")
		if err := os.Mkdir(sudoersDir, 0750); err != nil {
			t.Fatalf("mkdir sudoers.d: %v", err)
		}

		stickyDir := filepath.Join(root, "sticky_dir")
		if err := os.Mkdir(stickyDir, 0755); err != nil {
			t.Fatalf("mkdir stickyDir: %v", err)
		}
		if err := os.Chmod(stickyDir, os.ModeSticky|0755); err != nil {
			t.Fatalf("chmod stickyDir: %v", err)
		}

		confDir := filepath.Join(root, "conf.d")
		if err := os.Mkdir(confDir, 0755); err != nil {
			t.Fatalf("mkdir confDir: %v", err)
		}
		_ = createPermFile(t, confDir, "readonly.conf", 0444)

		missingShadow := filepath.Join(root, "missing_shadow")

		cfg := filePermissionsConfig{
			CriticalFiles: []criticalFileSpec{
				{Path: safeFile, ExpectedPerms: 0600, Description: "Safe Config"},
				{Path: safePreload, ExpectedPerms: 0644, Description: "Safe ld.so.preload"},
			},
			EtcDir:     root,
			WWPaths:    []string{stickyDir},
			ShadowPath: missingShadow,
			ConfigDirs: []writableConfigDirSpec{
				{
					Dir:           confDir,
					Expected:      0644,
					FormatIssue:   func(p string) string { return "Writable: " + p },
					ChmodStr:      "0644",
					ComplianceTag: "CIS-Linux-5.4.2",
				},
			},
		}

		results, err := scanFilePermissionsInternal(cfg)
		if err != nil {
			t.Fatalf("scanFilePermissionsInternal error: %v", err)
		}
		if len(results) != 0 {
			t.Errorf("expected 0 findings for safe temp setup, got %d: %+v", len(results), results)
		}
	})
}

func testLdSoPreloadCriticalFile(t *testing.T) {
	found := false
	for _, cf := range CriticalFiles {
		if cf.Path == "/etc/ld.so.preload" {
			found = true
			if cf.ExpectedPerms != 0644 {
				t.Errorf("CriticalFiles /etc/ld.so.preload ExpectedPerms = %04o, want 0644", cf.ExpectedPerms)
			}
			break
		}
	}
	if !found {
		t.Fatalf("/etc/ld.so.preload missing from CriticalFiles")
	}

	ctxNonRoot := &UserContext{UID: 1000, GID: 1000, GIDs: map[int]bool{1000: true}}
	resWW := evaluateFileMode("/etc/ld.so.preload", 0666, 0, 0, 0644, ctxNonRoot, nil)
	if resWW == nil || !resWW.IsDangerous || !resWW.IsWorldWritable {
		t.Fatalf("expected dangerous world-writable finding for /etc/ld.so.preload 0666, got %+v", resWW)
	}

	resOwned := evaluateFileMode("/etc/ld.so.preload", 0644, 1000, 1000, 0644, ctxNonRoot, nil)
	if resOwned == nil || !resOwned.IsDangerous || !resOwned.CanWrite {
		t.Fatalf("expected dangerous writable finding for user-owned /etc/ld.so.preload 0644, got %+v", resOwned)
	}

	resSafe := evaluateFileMode("/etc/ld.so.preload", 0644, 0, 0, 0644, ctxNonRoot, nil)
	if resSafe != nil {
		t.Errorf("expected nil for root-owned 0644 /etc/ld.so.preload, got %+v", resSafe)
	}
}

func testEtcBackupFiles(t *testing.T) {
	if got := collectEtcBackupFiles("", nil); len(got) != 0 {
		t.Fatalf("expected nil/empty for empty etcDir, got %+v", got)
	}

	tmpDir := t.TempDir()
	shadowMain := createPermFile(t, tmpDir, "shadow", 0600)
	sudoersMain := createPermFile(t, tmpDir, "sudoers", 0440)
	shadowBak := createPermFile(t, tmpDir, "shadow.bak", 0666)
	shadowDash := createPermFile(t, tmpDir, "shadow-", 0644)
	sudoersBak := createPermFile(t, tmpDir, "sudoers.bak", 0666)
	safeShadowBak := createPermFile(t, tmpDir, "shadow.safe", 0640)
	safeSudoersBak := createPermFile(t, tmpDir, "sudoers.safe", 0440)

	sudoersDir := filepath.Join(tmpDir, "sudoers.d")
	if err := os.Mkdir(sudoersDir, 0755); err != nil {
		t.Fatalf("mkdir sudoers.d: %v", err)
	}

	existing := []criticalFileSpec{
		{Path: shadowMain, ExpectedPerms: 0600, Description: "Shadow"},
		{Path: sudoersMain, ExpectedPerms: 0440, Description: "Sudoers"},
	}
	backups := collectEtcBackupFiles(tmpDir, existing)

	gotPaths := make(map[string]bool, len(backups))
	for _, b := range backups {
		gotPaths[b.Path] = true
	}
	if gotPaths[shadowMain] || gotPaths[sudoersMain] || gotPaths[sudoersDir] {
		t.Errorf("unexpected existing file or directory in backups: %+v", backups)
	}
	for _, want := range []string{shadowBak, shadowDash, sudoersBak, safeShadowBak, safeSudoersBak} {
		if !gotPaths[want] {
			t.Errorf("missing expected backup file %s in %+v", want, backups)
		}
	}

	ctxUnpriv := &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999}
	for _, pos := range []string{shadowBak, shadowDash, sudoersBak} {
		res := checkSingleFile(pos, 0600, ctxUnpriv)
		if res == nil || !res.IsDangerous {
			t.Errorf("expected IsDangerous == true for %s, got %+v", pos, res)
		}
	}
	for _, neg := range []string{safeShadowBak, safeSudoersBak} {
		if res := checkSingleFile(neg, 0600, ctxUnpriv); res != nil {
			t.Errorf("expected nil for hardened backup %s, got %+v", neg, res)
		}
	}
}

