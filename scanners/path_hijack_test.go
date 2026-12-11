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

// TestPathHijack executes characterization tests for scanners/path_hijack.go (M11 Wave 2).
func TestPathHijack(t *testing.T) {
	t.Run("T0.5.1_Positive", testPathHijackPositive)
	t.Run("T0.5.2_NegativeBoundary", testPathHijackNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testPathHijackEmptyMissing)
	t.Run("T0.5.4_Malformed", testPathHijackMalformed)
	t.Run("T0.5.5_LongLine", testPathHijackLongLine)
	t.Run("T0.5.6_PermissionDenied", testPathHijackPermissionDenied)
	t.Run("T0.5.7_Symlinks", testPathHijackSymlinks)
	t.Run("T0.5.8_HostExecution", testPathHijackHostExecution)
	t.Run("T0.5.9_DACAndCanWrite", testPathHijackDACAndCanWrite)
	t.Run("T0.5.10_GoldenJSON", testPathHijackGoldenJSON)
}

func setupPathHijackTestEnv(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      99999,
		GID:      99999,
		Username: "talariatest",
		GIDs:     map[int]bool{99999: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	return tmpDir
}

func createWritableDir(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(path, 0777); err != nil {
		t.Fatalf("failed to create dir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0777); err != nil {
		t.Fatalf("failed to chmod dir %s: %v", path, err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0755)
	})
	return path
}

func createNonWritableDir(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatalf("failed to create dir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatalf("failed to chmod dir %s: %v", path, err)
	}
	return path
}

func normalizePathHijackResult(r PATHHijackResult, tmpDir string) PATHHijackResult {
	norm := r
	cleanTmp := filepath.Clean(tmpDir)
	for _, td := range []string{tmpDir, cleanTmp} {
		norm.Directory = strings.ReplaceAll(norm.Directory, td, "<TMPDIR>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TMPDIR>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TMPDIR>")
	}
	return norm
}

func testPathHijackPositive(t *testing.T) {
	t.Run("PrecedingWritable", testPathHijackPositivePrecedingWritable)
	t.Run("FollowingWritable", testPathHijackPositiveFollowingWritable)
	t.Run("ExplicitDot", testPathHijackPositiveExplicitDot)
	t.Run("EmptyEntries", testPathHijackPositiveEmptyEntries)
	t.Run("SecureSentinels", testPathHijackPositiveSecureSentinels)
}

func testPathHijackPositivePrecedingWritable(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	preDir := createWritableDir(t, filepath.Join(tmpDir, "pre"))
	t.Setenv("PATH", preDir+":/usr/bin")

	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d: %+v", len(results), results)
	}

	r := results[0]
	if r.Directory != preDir || !r.IsWriteable || !r.IsDangerous || r.IsEmpty || r.IsDot {
		t.Errorf("unexpected finding flags: %+v", r)
	}
	expReason := "Directory in $PATH is writeable and takes precedence over secure system directories (HIGH risk of binary hijacking)"
	if r.Reason != expReason {
		t.Errorf("expected Reason %q, got %q", expReason, r.Reason)
	}
	if r.Remediation != "Sanitize PATH variable in /etc/environment, /etc/profile, or user shell dotfiles" {
		t.Errorf("unexpected Remediation: %q", r.Remediation)
	}
	if r.ComplianceTag != "CIS-Linux-5.4.4 / DISA-STIG-V-230520" {
		t.Errorf("unexpected ComplianceTag: %q", r.ComplianceTag)
	}
}

func testPathHijackPositiveFollowingWritable(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	postDir := createWritableDir(t, filepath.Join(tmpDir, "post"))
	t.Setenv("PATH", "/usr/bin:"+postDir)

	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d: %+v", len(results), results)
	}

	r := results[0]
	if r.Directory != postDir || !r.IsWriteable || r.IsDangerous || r.IsEmpty || r.IsDot {
		t.Errorf("unexpected finding flags: %+v", r)
	}
	expReason := "Directory in $PATH is writeable, but positioned after secure system paths (low risk of hijacking standard commands)"
	if r.Reason != expReason {
		t.Errorf("expected Reason %q, got %q", expReason, r.Reason)
	}
}

func testPathHijackPositiveExplicitDot(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	_ = tmpDir

	cases := []string{".:/usr/bin", "/usr/bin:."}
	for _, pathEnv := range cases {
		t.Setenv("PATH", pathEnv)
		results, err := ScanPATH()
		if err != nil {
			t.Fatalf("unexpected ScanPATH error for %q: %v", pathEnv, err)
		}
		if len(results) != 1 {
			t.Fatalf("expected 1 result for %q, got %d: %+v", pathEnv, len(results), results)
		}
		r := results[0]
		if r.Directory != "." || !r.IsDot || !r.IsDangerous || r.IsEmpty || r.IsWriteable {
			t.Errorf("unexpected dot finding for %q: %+v", pathEnv, r)
		}
		expReason := "'.' is in $PATH (Current directory hijacking)"
		if r.Reason != expReason {
			t.Errorf("expected Reason %q, got %q", expReason, r.Reason)
		}
	}
}

func testPathHijackPositiveEmptyEntries(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	_ = tmpDir

	cases := []string{":/usr/bin", "/usr/bin:", "/usr/bin::/bin"}
	for _, pathEnv := range cases {
		t.Setenv("PATH", pathEnv)
		results, err := ScanPATH()
		if err != nil {
			t.Fatalf("unexpected ScanPATH error for %q: %v", pathEnv, err)
		}
		if len(results) != 1 {
			t.Fatalf("expected 1 result for %q, got %d: %+v", pathEnv, len(results), results)
		}
		r := results[0]
		if r.Directory != "." || !r.IsEmpty || !r.IsDangerous || r.IsDot || r.IsWriteable {
			t.Errorf("unexpected empty entry finding for %q: %+v", pathEnv, r)
		}
		expReason := "Empty entry in $PATH (Equivalent to '.')"
		if r.Reason != expReason {
			t.Errorf("expected Reason %q, got %q", expReason, r.Reason)
		}
	}
}

func testPathHijackPositiveSecureSentinels(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	sentinels := []string{"/bin", "/usr/bin", "/sbin", "/usr/sbin"}

	for _, s := range sentinels {
		wDir := createWritableDir(t, filepath.Join(tmpDir, "w_"+strings.TrimPrefix(s, "/")))
		t.Setenv("PATH", s+":"+wDir)

		results, err := ScanPATH()
		if err != nil {
			t.Fatalf("unexpected ScanPATH error for sentinel %s: %v", s, err)
		}
		if len(results) != 1 {
			t.Fatalf("expected 1 result for sentinel %s, got %d: %+v", s, len(results), results)
		}
		if results[0].Directory != wDir || results[0].IsDangerous {
			t.Errorf("sentinel %s failed to mark following dir safe: %+v", s, results[0])
		}
	}
}

func testPathHijackNegativeBoundary(t *testing.T) {
	t.Run("NonWritableDirs", testPathHijackNegativeNonWritableDirs)
	t.Run("LookalikeDirs", testPathHijackNegativeLookalikeDirs)
}

func testPathHijackNegativeNonWritableDirs(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	safe1 := createNonWritableDir(t, filepath.Join(tmpDir, "safe1"))
	safe2 := createNonWritableDir(t, filepath.Join(tmpDir, "safe2"))
	t.Setenv("PATH", safe1+":/usr/bin:"+safe2)

	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results for non-writable dirs, got %d: %+v", len(results), results)
	}
}

func testPathHijackNegativeLookalikeDirs(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	wDir := createWritableDir(t, filepath.Join(tmpDir, "w_after_local"))

	// /usr/local/bin must NOT flip seenSecurePath; wDir must remain IsDangerous: true
	// (host /usr/local/bin may itself be writable on CI runners, so locate wDir specifically).
	t.Setenv("PATH", "/usr/local/bin:"+wDir)
	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}
	var foundW, wDangerous bool
	for i := range results {
		if results[i].Directory == wDir {
			foundW = true
			wDangerous = results[i].IsDangerous
			break
		}
	}
	if !foundW || !wDangerous {
		t.Fatalf("expected /usr/local/bin NOT to be treated as secure sentinel for %s: %+v", wDir, results)
	}

	// Subdirectory named 'bin' and parent '..' are not '.' or empty
	subBin := createNonWritableDir(t, filepath.Join(tmpDir, "bin"))
	t.Setenv("PATH", "..:"+subBin)
	results2, err2 := ScanPATH()
	if err2 != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err2)
	}
	if len(results2) != 0 {
		t.Fatalf("expected 0 results for lookalike dirs, got %d: %+v", len(results2), results2)
	}
}

func testPathHijackEmptyMissing(t *testing.T) {
	t.Run("EmptyPathEnv", func(t *testing.T) {
		setupPathHijackTestEnv(t)
		t.Setenv("PATH", "")
		results, err := ScanPATH()
		if err != nil || len(results) != 0 {
			t.Fatalf("expected 0 results and nil err, got %d results, err=%v", len(results), err)
		}
	})
	t.Run("NonExistentDirs", func(t *testing.T) {
		setupPathHijackTestEnv(t)
		t.Setenv("PATH", "/nonexistent/talaria_p1:/nonexistent/talaria_p2")
		results, err := ScanPATH()
		if err != nil || len(results) != 0 {
			t.Fatalf("expected 0 results and nil err, got %d results, err=%v", len(results), err)
		}
	})
}

func testPathHijackMalformed(t *testing.T) {
	t.Run("ColonOnly", testPathHijackMalformedColonOnly)
	t.Run("Duplicates", testPathHijackMalformedDuplicates)
	t.Run("SpecialChars", testPathHijackMalformedSpecialChars)
}

func testPathHijackMalformedColonOnly(t *testing.T) {
	setupPathHijackTestEnv(t)

	t.Setenv("PATH", ":")
	res1, err := ScanPATH()
	if err != nil || len(res1) != 2 {
		t.Fatalf("expected 2 results for ':', got %d (err: %v)", len(res1), err)
	}
	for i, r := range res1 {
		if r.Directory != "." || !r.IsEmpty || !r.IsDangerous {
			t.Errorf("res1[%d] unexpected: %+v", i, r)
		}
	}

	t.Setenv("PATH", "::")
	res2, err := ScanPATH()
	if err != nil || len(res2) != 3 {
		t.Fatalf("expected 3 results for '::', got %d (err: %v)", len(res2), err)
	}
}

func testPathHijackMalformedDuplicates(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	wDir := createWritableDir(t, filepath.Join(tmpDir, "dup_dir"))
	t.Setenv("PATH", wDir+":/usr/bin:"+wDir)

	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results for duplicate path, got %d: %+v", len(results), results)
	}
	if results[0].Directory != wDir || !results[0].IsDangerous {
		t.Errorf("expected first occurrence to be dangerous: %+v", results[0])
	}
	if results[1].Directory != wDir || results[1].IsDangerous {
		t.Errorf("expected second occurrence after /usr/bin to be non-dangerous: %+v", results[1])
	}
}

func testPathHijackMalformedSpecialChars(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	specDir := createWritableDir(t, filepath.Join(tmpDir, "path with spaces and #!@"))
	t.Setenv("PATH", specDir)

	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}
	if len(results) != 1 || results[0].Directory != specDir || !results[0].IsWriteable {
		t.Fatalf("expected 1 result for special chars dir, got: %+v", results)
	}
}

func testPathHijackLongLine(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	wDir := createWritableDir(t, filepath.Join(tmpDir, "deep_writable"))

	var entries []string
	for i := 0; i < 2000; i++ {
		entries = append(entries, fmt.Sprintf("/nonexistent/very/deep/and/long/path/element_%05d", i))
	}
	entries = append(entries, wDir)
	bigPath := strings.Join(entries, ":")
	if len(bigPath) < 65536 {
		t.Fatalf("expected path length > 64 KiB, got %d", len(bigPath))
	}

	t.Setenv("PATH", bigPath)
	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}
	if len(results) != 1 || results[0].Directory != wDir {
		t.Fatalf("expected 1 result matching %s, got: %+v", wDir, results)
	}
}

func testPathHijackPermissionDenied(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	parentDir := filepath.Join(tmpDir, "no_access_parent")
	childDir := filepath.Join(parentDir, "child")

	if err := os.MkdirAll(childDir, 0777); err != nil {
		t.Fatalf("failed to create child dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(parentDir, 0755)
	})
	if err := os.Chmod(parentDir, 0000); err != nil {
		t.Fatalf("failed to chmod parent dir: %v", err)
	}

	t.Setenv("PATH", childDir)
	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results due to EACCES on parent, got %d: %+v", len(results), results)
	}
}

func testPathHijackSymlinks(t *testing.T) {
	t.Run("ValidSymlink", testPathHijackSymlinkValid)
	t.Run("DanglingAndCircular", testPathHijackSymlinkDanglingAndCircular)
}

func testPathHijackSymlinkValid(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	realDir := createWritableDir(t, filepath.Join(tmpDir, "real_dir"))
	symDir := filepath.Join(tmpDir, "link_to_real")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}

	t.Setenv("PATH", symDir)
	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}
	if len(results) != 1 || results[0].Directory != symDir || !results[0].IsWriteable {
		t.Fatalf("expected 1 result for symlink to writable dir, got: %+v", results)
	}
}

func testPathHijackSymlinkDanglingAndCircular(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	dangling := filepath.Join(tmpDir, "dangling")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent"), dangling); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}

	loopA := filepath.Join(tmpDir, "loopA")
	loopB := filepath.Join(tmpDir, "loopB")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatalf("failed to create loopA symlink: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatalf("failed to create loopB symlink: %v", err)
	}

	t.Setenv("PATH", dangling+":"+loopA)
	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results for broken symlinks, got %d: %+v", len(results), results)
	}
}

func testPathHijackHostExecution(t *testing.T) {
	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("ScanPATH host run failed: %v", err)
	}
	for i, r := range results {
		if r.Directory == "" {
			t.Errorf("result[%d] Directory is empty: %+v", i, r)
		}
		if r.Reason == "" {
			t.Errorf("result[%d] Reason is empty: %+v", i, r)
		}
		if r.Remediation == "" {
			t.Errorf("result[%d] Remediation is empty: %+v", i, r)
		}
		if r.ComplianceTag != "CIS-Linux-5.4.4 / DISA-STIG-V-230520" {
			t.Errorf("result[%d] unexpected compliance tag: %q", i, r.ComplianceTag)
		}
		if r.IsEmpty && r.Directory != "." {
			t.Errorf("result[%d] IsEmpty true but Directory is %q", i, r.Directory)
		}
		if r.IsDot && r.Directory != "." {
			t.Errorf("result[%d] IsDot true but Directory is %q", i, r.Directory)
		}
	}
}

func testPathHijackDACAndCanWrite(t *testing.T) {
	t.Run("OwnerWritableAndNonWritable", testPathHijackDACOwner)
	t.Run("GroupWritable", testPathHijackDACGroup)
	t.Run("WorldWritableAndNonWritable", testPathHijackDACWorld)
}

func testPathHijackDACOwner(t *testing.T) {
	tmpDir := t.TempDir()
	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })

	ownerUID := os.Getuid()

	// Case 1: Owner-writable (0700)
	dir1 := filepath.Join(tmpDir, "owner_write")
	if err := os.MkdirAll(dir1, 0700); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}
	cachedUserCtx = &UserContext{UID: ownerUID, GID: 99999}
	t.Setenv("PATH", dir1)
	res1, err := ScanPATH()
	if err != nil || len(res1) != 1 || !res1[0].IsWriteable {
		t.Fatalf("expected owner-writable dir flagged, got len=%d, err=%v", len(res1), err)
	}

	// Case 2: Owner non-writable (0577) — POSIX check stops at owner mismatch with write bit
	dir2 := filepath.Join(tmpDir, "owner_nowrite")
	if err := os.MkdirAll(dir2, 0755); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}
	if err := os.Chmod(dir2, 0577); err != nil {
		t.Fatalf("failed to chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir2, 0755) })
	t.Setenv("PATH", dir2)
	res2, err := ScanPATH()
	if err != nil || len(res2) != 0 {
		t.Fatalf("expected owner-non-writable dir not flagged, got len=%d, err=%v", len(res2), err)
	}
}

func testPathHijackDACGroup(t *testing.T) {
	tmpDir := t.TempDir()
	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })

	groupGID := os.Getgid()
	dir := filepath.Join(tmpDir, "grp_write")
	if err := os.MkdirAll(dir, 0770); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatalf("failed to chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0755) })

	// Primary group match
	cachedUserCtx = &UserContext{UID: 99999, GID: groupGID, GIDs: map[int]bool{groupGID: true}}
	t.Setenv("PATH", dir)
	res1, err := ScanPATH()
	if err != nil || len(res1) != 1 || !res1[0].IsWriteable {
		t.Fatalf("expected group-writable dir flagged for primary GID, got len=%d, err=%v", len(res1), err)
	}

	// Supplementary group match
	cachedUserCtx = &UserContext{UID: 99999, GID: 88888, GIDs: map[int]bool{groupGID: true}}
	res2, err := ScanPATH()
	if err != nil || len(res2) != 1 || !res2[0].IsWriteable {
		t.Fatalf("expected group-writable dir flagged for supplementary GID, got len=%d, err=%v", len(res2), err)
	}
}

func testPathHijackDACWorld(t *testing.T) {
	tmpDir := t.TempDir()
	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })

	cachedUserCtx = &UserContext{UID: 99999, GID: 99999, GIDs: map[int]bool{99999: true}}

	// World writable (0777)
	dir1 := filepath.Join(tmpDir, "world_write")
	if err := os.MkdirAll(dir1, 0777); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}
	if err := os.Chmod(dir1, 0777); err != nil {
		t.Fatalf("failed to chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir1, 0755) })
	t.Setenv("PATH", dir1)
	res1, err := ScanPATH()
	if err != nil || len(res1) != 1 || !res1[0].IsWriteable {
		t.Fatalf("expected world-writable dir flagged, got len=%d, err=%v", len(res1), err)
	}

	// World non-writable (0755)
	dir2 := filepath.Join(tmpDir, "world_nowrite")
	if err := os.MkdirAll(dir2, 0755); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}
	t.Setenv("PATH", dir2)
	res2, err := ScanPATH()
	if err != nil || len(res2) != 0 {
		t.Fatalf("expected world non-writable dir not flagged, got len=%d, err=%v", len(res2), err)
	}
}

func testPathHijackGoldenJSON(t *testing.T) {
	tmpDir := setupPathHijackTestEnv(t)
	preDir := createWritableDir(t, filepath.Join(tmpDir, "pre_writable"))
	postDir := createWritableDir(t, filepath.Join(tmpDir, "post_writable"))
	safeDir := createNonWritableDir(t, filepath.Join(tmpDir, "safe_dir"))

	pathEnv := strings.Join([]string{
		preDir,
		".",
		"/usr/bin",
		"",
		postDir,
		"/nonexistent/path",
		safeDir,
	}, ":")

	t.Setenv("PATH", pathEnv)
	results, err := ScanPATH()
	if err != nil {
		t.Fatalf("unexpected ScanPATH error: %v", err)
	}

	var normResults []PATHHijackResult
	for _, r := range results {
		normResults = append(normResults, normalizePathHijackResult(r, tmpDir))
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(normResults); err != nil {
		t.Fatalf("failed to encode normalized results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_path_hijack.json")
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
