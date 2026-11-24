package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSessions(t *testing.T) {
	t.Run("T0.5.1_Positive_TmuxSocket", testSessionsPositiveTmuxSocket)
	t.Run("T0.5.2_NegativeBoundary", testSessionsNegativeBoundary)
	t.Run("T0.5.3_EmptyDirectory", testSessionsEmptyDirectory)
	t.Run("T0.5.6_PermissionDenied", testSessionsPermissionDenied)
	t.Run("T0.5.7_SymlinkLoopAndDangling", testSessionsSymlinkLoopAndDangling)
	t.Run("T0.5.9_DACCombinations", testSessionsDACCombinations)
	t.Run("T0.5.10_ResultLevelGolden", testSessionsResultLevelGolden)
}

// setupTmuxTest prepares an isolated /tmp/tmux-* directory and overrides
// cachedUserCtx and uidNameCache so scanner behavior is fully deterministic.
func setupTmuxTest(t *testing.T) string {
	t.Helper()

	tmuxDir, err := os.MkdirTemp("/tmp", "tmux-talariatest-*")
	if err != nil {
		t.Fatalf("failed to create temp tmux dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(tmuxDir)
	})

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      os.Getuid() + 7777,
		GID:      os.Getgid() + 7777,
		Username: "scanneruser",
		GIDs:     map[int]bool{os.Getgid(): true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	origVal, loaded := uidNameCache.Load(os.Getuid())
	uidNameCache.Store(os.Getuid(), "victimuser")
	t.Cleanup(func() {
		if loaded {
			uidNameCache.Store(os.Getuid(), origVal)
		} else {
			uidNameCache.Delete(os.Getuid())
		}
	})

	return tmuxDir
}

// filterTmuxResults filters findings that originate from the specified prefix.
func filterTmuxResults(results []SessionHijackResult, prefix string) []SessionHijackResult {
	var filtered []SessionHijackResult
	for _, r := range results {
		if strings.HasPrefix(r.Path, prefix) {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

// testSessionsPositiveTmuxSocket tests detection of a writable tmux socket (T0.5.1).
func testSessionsPositiveTmuxSocket(t *testing.T) {
	tmuxDir := setupTmuxTest(t)
	sockPath := filepath.Join(tmuxDir, "default")
	if err := os.WriteFile(sockPath, []byte(""), 0660); err != nil {
		t.Fatalf("failed to create socket: %v", err)
	}
	_ = os.Chmod(sockPath, 0660)

	results, err := ScanSessionHijack()
	if err != nil {
		t.Fatalf("ScanSessionHijack returned unexpected error: %v", err)
	}

	matched := filterTmuxResults(results, tmuxDir)
	if len(matched) != 1 {
		t.Fatalf("expected 1 finding for %s, got %d", tmuxDir, len(matched))
	}

	r := matched[0]
	if r.Path != sockPath {
		t.Errorf("expected Path == %q, got %q", sockPath, r.Path)
	}
	if r.TargetUser != "victimuser" {
		t.Errorf("expected TargetUser == 'victimuser', got %q", r.TargetUser)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", r.IsDangerous)
	}
	wantReason := "Tmux socket writable — can hijack session of user victimuser"
	if r.Reason != wantReason {
		t.Errorf("expected Reason == %q, got %q", wantReason, r.Reason)
	}
	wantRemediation := fmt.Sprintf("chmod 0700 $(dirname %s) && chmod 0600 %s", sockPath, sockPath)
	if r.Remediation != wantRemediation {
		t.Errorf("expected Remediation == %q, got %q", wantRemediation, r.Remediation)
	}
	wantTag := "CIS-Linux-5.4.1 / NIST-AC-3"
	if r.ComplianceTag != wantTag {
		t.Errorf("expected ComplianceTag == %q, got %q", wantTag, r.ComplianceTag)
	}
}

// testSessionsNegativeBoundary verifies FP guards on read-only sockets and own sessions (T0.5.2).
func testSessionsNegativeBoundary(t *testing.T) {
	t.Run("ReadOnlySockets", func(t *testing.T) {
		tmuxDir := setupTmuxTest(t)
		ro0400 := filepath.Join(tmuxDir, "ro_user")
		if err := os.WriteFile(ro0400, []byte(""), 0400); err != nil {
			t.Fatalf("failed to write ro_user: %v", err)
		}
		_ = os.Chmod(ro0400, 0400)

		ro0440 := filepath.Join(tmuxDir, "ro_group")
		if err := os.WriteFile(ro0440, []byte(""), 0440); err != nil {
			t.Fatalf("failed to write ro_group: %v", err)
		}
		_ = os.Chmod(ro0440, 0440)

		ro0444 := filepath.Join(tmuxDir, "ro_world")
		if err := os.WriteFile(ro0444, []byte(""), 0444); err != nil {
			t.Fatalf("failed to write ro_world: %v", err)
		}
		_ = os.Chmod(ro0444, 0444)

		results, err := ScanSessionHijack()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		matched := filterTmuxResults(results, tmuxDir)
		if len(matched) != 0 {
			t.Errorf("expected 0 findings for read-only sockets, got %d: %+v", len(matched), matched)
		}
	})

	t.Run("OwnSessionSkipByUID", func(t *testing.T) {
		tmuxDir := setupTmuxTest(t)
		sockPath := filepath.Join(tmuxDir, "own_sock")
		if err := os.WriteFile(sockPath, []byte(""), 0660); err != nil {
			t.Fatalf("failed to write own_sock: %v", err)
		}
		_ = os.Chmod(sockPath, 0660)

		// Set cachedUserCtx.UID to the file's owner UID (os.Getuid())
		cachedUserCtx.UID = os.Getuid()

		results, err := ScanSessionHijack()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		matched := filterTmuxResults(results, tmuxDir)
		if len(matched) != 0 {
			t.Errorf("expected 0 findings when file is owned by current user, got %d", len(matched))
		}
	})

	t.Run("OwnSessionSkipByDirName", func(t *testing.T) {
		InitUserContext()
		origCtx := cachedUserCtx
		ownUID := os.Getuid() + 8888
		cachedUserCtx = &UserContext{
			UID:      ownUID,
			GID:      os.Getgid() + 8888,
			Username: "scanneruser",
			GIDs:     map[int]bool{os.Getgid(): true},
		}
		t.Cleanup(func() {
			cachedUserCtx = origCtx
		})

		ownDir := fmt.Sprintf("/tmp/tmux-%d", ownUID)
		if err := os.Mkdir(ownDir, 0700); err != nil {
			t.Fatalf("failed to create own tmux dir: %v", err)
		}
		t.Cleanup(func() {
			_ = os.RemoveAll(ownDir)
		})

		sockPath := filepath.Join(ownDir, "default")
		if err := os.WriteFile(sockPath, []byte(""), 0666); err != nil {
			t.Fatalf("failed to create own socket: %v", err)
		}
		_ = os.Chmod(sockPath, 0666)

		results, err := ScanSessionHijack()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		matched := filterTmuxResults(results, ownDir)
		if len(matched) != 0 {
			t.Errorf("expected 0 findings for own tmux directory name, got %d", len(matched))
		}
	})
}

// testSessionsEmptyDirectory verifies graceful behavior on empty directory (T0.5.3).
func testSessionsEmptyDirectory(t *testing.T) {
	tmuxDir := setupTmuxTest(t)
	subDir := filepath.Join(tmuxDir, "emptysub")
	if err := os.Mkdir(subDir, 0700); err != nil {
		t.Fatalf("failed to create emptysub: %v", err)
	}

	results, err := ScanSessionHijack()
	if err != nil {
		t.Fatalf("ScanSessionHijack returned unexpected error: %v", err)
	}

	matched := filterTmuxResults(results, tmuxDir)
	if len(matched) != 0 {
		t.Errorf("expected 0 findings in empty tmux dir, got %d", len(matched))
	}
}

// testSessionsPermissionDenied verifies graceful handling of unreadable directory (T0.5.6).
func testSessionsPermissionDenied(t *testing.T) {
	tmuxDir := setupTmuxTest(t)
	restricted := filepath.Join(tmuxDir, "unreadable")
	if err := os.Mkdir(restricted, 0700); err != nil {
		t.Fatalf("failed to create unreadable dir: %v", err)
	}

	sockPath := filepath.Join(restricted, "hidden_sock")
	if err := os.WriteFile(sockPath, []byte(""), 0660); err != nil {
		t.Fatalf("failed to create socket in restricted dir: %v", err)
	}
	_ = os.Chmod(sockPath, 0660)

	if os.Getuid() != 0 {
		t.Cleanup(func() {
			_ = os.Chmod(restricted, 0700)
		})
		if err := os.Chmod(restricted, 0000); err != nil {
			t.Fatalf("failed to chmod 0000: %v", err)
		}
	}

	results, err := ScanSessionHijack()
	if err != nil {
		t.Fatalf("ScanSessionHijack returned error on restricted directory: %v", err)
	}

	matched := filterTmuxResults(results, tmuxDir)
	if os.Getuid() != 0 && len(matched) != 0 {
		t.Errorf("expected 0 findings from unreadable directory, got %d", len(matched))
	}
}

// testSessionsSymlinkLoopAndDangling verifies scanner termination on loops and dangling links (T0.5.7).
func testSessionsSymlinkLoopAndDangling(t *testing.T) {
	tmuxDir := setupTmuxTest(t)

	dangling := filepath.Join(tmuxDir, "dangling_link")
	if err := os.Symlink(filepath.Join(tmuxDir, "nonexistent"), dangling); err != nil {
		t.Skipf("symlinks not supported on filesystem: %v", err)
	}

	loopA := filepath.Join(tmuxDir, "loopA")
	loopB := filepath.Join(tmuxDir, "loopB")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Skipf("symlink failed: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Skipf("symlink failed: %v", err)
	}

	// Symlink pointing back to parent directory (potential infinite recursion)
	dirLoop := filepath.Join(tmuxDir, "dir_loop")
	_ = os.Symlink(tmuxDir, dirLoop)

	// Must terminate cleanly without hang or panic.
	results, err := ScanSessionHijack()
	if err != nil {
		t.Fatalf("ScanSessionHijack returned unexpected error on symlink edge cases: %v", err)
	}

	// Verify ScanSessionHijack completed execution without infinite loop
	_ = filterTmuxResults(results, tmuxDir)
}

// testSessionsDACCombinations verifies POSIX DAC evaluation order (T0.5.9).
func testSessionsDACCombinations(t *testing.T) {
	t.Run("GroupWritable_Member", func(t *testing.T) {
		tmuxDir := setupTmuxTest(t)
		sockPath := filepath.Join(tmuxDir, "grp_member")
		if err := os.WriteFile(sockPath, []byte(""), 0660); err != nil {
			t.Fatalf("failed to write grp_member: %v", err)
		}
		_ = os.Chmod(sockPath, 0660)

		cachedUserCtx.GIDs = map[int]bool{os.Getgid(): true}

		results, err := ScanSessionHijack()
		if err != nil {
			t.Fatalf("ScanSessionHijack error: %v", err)
		}
		matched := filterTmuxResults(results, tmuxDir)
		if len(matched) != 1 {
			t.Errorf("expected 1 finding for group-writable socket with membership, got %d", len(matched))
		}
	})

	t.Run("GroupWritable_NonMember", func(t *testing.T) {
		tmuxDir := setupTmuxTest(t)
		sockPath := filepath.Join(tmuxDir, "grp_nonmember")
		if err := os.WriteFile(sockPath, []byte(""), 0660); err != nil {
			t.Fatalf("failed to write grp_nonmember: %v", err)
		}
		_ = os.Chmod(sockPath, 0660)

		cachedUserCtx.GID = os.Getgid() + 8888
		cachedUserCtx.GIDs = map[int]bool{}

		results, err := ScanSessionHijack()
		if err != nil {
			t.Fatalf("ScanSessionHijack error: %v", err)
		}
		matched := filterTmuxResults(results, tmuxDir)
		if len(matched) != 0 {
			t.Errorf("expected 0 findings for group-writable socket without membership, got %d", len(matched))
		}
	})

	t.Run("WorldWritable_NonMember", func(t *testing.T) {
		tmuxDir := setupTmuxTest(t)
		sockPath := filepath.Join(tmuxDir, "world_writable")
		if err := os.WriteFile(sockPath, []byte(""), 0606); err != nil {
			t.Fatalf("failed to write world_writable: %v", err)
		}
		_ = os.Chmod(sockPath, 0606)

		cachedUserCtx.GID = os.Getgid() + 8888
		cachedUserCtx.GIDs = map[int]bool{}

		results, err := ScanSessionHijack()
		if err != nil {
			t.Fatalf("ScanSessionHijack error: %v", err)
		}
		matched := filterTmuxResults(results, tmuxDir)
		if len(matched) != 1 {
			t.Errorf("expected 1 finding for world-writable socket without membership, got %d", len(matched))
		}
	})
}

// testSessionsResultLevelGolden compares normalized results to testdata/char_sessions.json (T0.5.10).
func testSessionsResultLevelGolden(t *testing.T) {
	tmuxDir := setupTmuxTest(t)
	sockPath := filepath.Join(tmuxDir, "default")
	if err := os.WriteFile(sockPath, []byte(""), 0660); err != nil {
		t.Fatalf("failed to create default socket: %v", err)
	}
	_ = os.Chmod(sockPath, 0660)

	results, err := ScanSessionHijack()
	if err != nil {
		t.Fatalf("ScanSessionHijack returned error: %v", err)
	}

	matched := filterTmuxResults(results, tmuxDir)
	if len(matched) != 1 {
		t.Fatalf("expected 1 finding for %s, got %d", tmuxDir, len(matched))
	}

	var normalized []SessionHijackResult
	for _, r := range matched {
		norm := r
		norm.Path = strings.Replace(r.Path, tmuxDir, "/tmp/tmux-9999", 1)
		norm.Remediation = strings.ReplaceAll(r.Remediation, tmuxDir, "/tmp/tmux-9999")
		normalized = append(normalized, norm)
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(normalized); err != nil {
		t.Fatalf("failed to encode normalized results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_sessions.json")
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

// Ensure strconv import is referenced even if unused directly in subtests.
var _ = strconv.Itoa

type nonStatFileInfo struct{}

func (nonStatFileInfo) Name() string       { return "mock" }
func (nonStatFileInfo) Size() int64        { return 0 }
func (nonStatFileInfo) Mode() os.FileMode  { return 0666 }
func (nonStatFileInfo) ModTime() time.Time { return time.Time{} }
func (nonStatFileInfo) IsDir() bool        { return false }
func (nonStatFileInfo) Sys() any           { return nil }

func TestSessionsShouldSkipTmuxDir(t *testing.T) {
	tests := []struct {
		name string
		dir  string
		uid  int
		want bool
	}{
		{name: "OwnUID", dir: "/tmp/tmux-1000", uid: 1000, want: true},
		{name: "OtherUID", dir: "/tmp/tmux-1000", uid: 1001, want: false},
		{name: "MultiHyphenOtherUID", dir: "/tmp/tmux-talariatest-123", uid: 1000, want: false},
		{name: "MultiHyphenOwnUID", dir: "/tmp/tmux-talariatest-1000", uid: 1000, want: true},
		{name: "MissingHyphen", dir: "/tmp/tmux", uid: 1000, want: true},
		{name: "EmptyDir", dir: "", uid: 1000, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldSkipTmuxDir(tc.dir, tc.uid); got != tc.want {
				t.Errorf("shouldSkipTmuxDir(%q, %d) = %v, want %v", tc.dir, tc.uid, got, tc.want)
			}
		})
	}
}

func TestSessionsIsOwnScreenDir(t *testing.T) {
	tests := []struct {
		name     string
		dirName  string
		username string
		uid      int
		want     bool
	}{
		{name: "UsernameExact", dirName: "alice", username: "alice", uid: 1000, want: true},
		{name: "UsernamePrefixed", dirName: "S-alice", username: "alice", uid: 1000, want: true},
		{name: "UIDExact", dirName: "1000", username: "alice", uid: 1000, want: true},
		{name: "UIDPrefixed", dirName: "S-1000", username: "alice", uid: 1000, want: true},
		{name: "OtherUsername", dirName: "bob", username: "alice", uid: 1000, want: false},
		{name: "OtherUsernamePrefixed", dirName: "S-bob", username: "alice", uid: 1000, want: false},
		{name: "OtherUID", dirName: "1001", username: "alice", uid: 1000, want: false},
		{name: "OtherUIDPrefixed", dirName: "S-1001", username: "alice", uid: 1000, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isOwnScreenDir(tc.dirName, tc.username, tc.uid); got != tc.want {
				t.Errorf("isOwnScreenDir(%q, %q, %d) = %v, want %v", tc.dirName, tc.username, tc.uid, got, tc.want)
			}
		})
	}
}

func TestSessionsCheckSessionSocket(t *testing.T) {
	tmpDir := t.TempDir()
	ownUID := os.Getuid()
	ownGID := os.Getgid()

	origVal, loaded := uidNameCache.Load(ownUID)
	uidNameCache.Store(ownUID, "victimuser")
	t.Cleanup(func() {
		if loaded {
			uidNameCache.Store(ownUID, origVal)
		} else {
			uidNameCache.Delete(ownUID)
		}
	})

	makeSock := func(name string, mode os.FileMode) (string, os.FileInfo) {
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, []byte(""), mode); err != nil {
			t.Fatalf("failed to create %s: %v", p, err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatalf("failed to chmod %s: %v", p, err)
		}
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("failed to stat %s: %v", p, err)
		}
		return p, info
	}

	path0600, info0600 := makeSock("sock0600", 0600)
	path0660, info0660 := makeSock("sock0660", 0660)
	path0666, info0666 := makeSock("sock0666", 0666)

	otherCtx := &UserContext{
		UID:      ownUID + 7777,
		GID:      ownGID + 7777,
		Username: "scanneruser",
		GIDs:     map[int]bool{ownGID: true},
	}
	otherNoGroupCtx := &UserContext{
		UID:      ownUID + 7777,
		GID:      ownGID + 7777,
		Username: "scanneruser",
		GIDs:     map[int]bool{},
	}
	sameUserCtx := &UserContext{
		UID:      ownUID,
		GID:      ownGID,
		Username: "victimuser",
		GIDs:     map[int]bool{ownGID: true},
	}

	tests := []struct {
		name        string
		path        string
		info        os.FileInfo
		userCtx     *UserContext
		sessionType string
		wantOK      bool
		wantPrefix  string
	}{
		{name: "NilInfo", path: path0666, info: nil, userCtx: otherCtx, sessionType: "Tmux", wantOK: false},
		{name: "NilUserCtx", path: path0666, info: info0666, userCtx: nil, sessionType: "Tmux", wantOK: false},
		{name: "NonStatSys", path: path0666, info: nonStatFileInfo{}, userCtx: otherCtx, sessionType: "Tmux", wantOK: false},
		{name: "OwnUIDSkipped", path: path0666, info: info0666, userCtx: sameUserCtx, sessionType: "Tmux", wantOK: false},
		{name: "NonWritable0600", path: path0600, info: info0600, userCtx: otherCtx, sessionType: "Tmux", wantOK: false},
		{name: "GroupWritableTmux", path: path0660, info: info0660, userCtx: otherCtx, sessionType: "Tmux", wantOK: true, wantPrefix: "Tmux socket writable — "},
		{name: "WorldWritableScreen", path: path0666, info: info0666, userCtx: otherNoGroupCtx, sessionType: "Screen", wantOK: true, wantPrefix: "Screen socket writable — "},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, ok := checkSessionSocket(tc.path, tc.info, tc.userCtx, tc.sessionType)
			if ok != tc.wantOK {
				t.Fatalf("checkSessionSocket() ok = %v, want %v (res=%+v)", ok, tc.wantOK, res)
			}
			if !tc.wantOK {
				return
			}
			if res.Path != tc.path || res.TargetUser != "victimuser" || !res.IsDangerous {
				t.Errorf("unexpected result fields: %+v", res)
			}
			if !strings.HasPrefix(res.Reason, tc.wantPrefix) {
				t.Errorf("Reason %q missing prefix %q", res.Reason, tc.wantPrefix)
			}
			wantRem := fmt.Sprintf("chmod 0700 $(dirname %s) && chmod 0600 %s", tc.path, tc.path)
			if res.Remediation != wantRem {
				t.Errorf("Remediation = %q, want %q", res.Remediation, wantRem)
			}
			if res.ComplianceTag != "CIS-Linux-5.4.1 / NIST-AC-3" {
				t.Errorf("ComplianceTag = %q", res.ComplianceTag)
			}
		})
	}
}

func TestSessionsAuditScreenDir(t *testing.T) {
	ownUID := os.Getuid()
	ownGID := os.Getgid()

	origVal, loaded := uidNameCache.Load(ownUID)
	uidNameCache.Store(ownUID, "victimuser")
	t.Cleanup(func() {
		if loaded {
			uidNameCache.Store(ownUID, origVal)
		} else {
			uidNameCache.Delete(ownUID)
		}
	})

	scannerCtx := &UserContext{
		UID:      ownUID + 7777,
		GID:      ownGID + 7777,
		Username: "scanneruser",
		GIDs:     map[int]bool{ownGID: true},
	}

	t.Run("NonExistentScreenDir", func(t *testing.T) {
		got := auditScreenDir(filepath.Join(t.TempDir(), "does-not-exist"), scannerCtx)
		if len(got) != 0 {
			t.Errorf("expected 0 findings for non-existent screenDir, got %d", len(got))
		}
	})

	t.Run("WritableOtherUserAndGuards", func(t *testing.T) {
		screenRoot := t.TempDir()

		// Own user directories that must be skipped even with 0666 sockets
		for _, ownDirName := range []string{"S-scanneruser", fmt.Sprintf("S-%d", scannerCtx.UID)} {
			ownDir := filepath.Join(screenRoot, ownDirName)
			if err := os.Mkdir(ownDir, 0755); err != nil {
				t.Fatalf("mkdir %s: %v", ownDir, err)
			}
			ownSock := filepath.Join(ownDir, "123.pts-0.host")
			if err := os.WriteFile(ownSock, []byte(""), 0666); err != nil {
				t.Fatalf("write %s: %v", ownSock, err)
			}
			_ = os.Chmod(ownSock, 0666)
		}

		// Top-level non-directory file should be ignored
		if err := os.WriteFile(filepath.Join(screenRoot, "not-a-dir"), []byte(""), 0666); err != nil {
			t.Fatalf("write top-level file: %v", err)
		}

		// Victim user directory with writable socket, read-only socket, and dangling symlink
		victimDir := filepath.Join(screenRoot, "S-victimuser")
		if err := os.Mkdir(victimDir, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", victimDir, err)
		}
		writableSock := filepath.Join(victimDir, "999.pts-1.host")
		if err := os.WriteFile(writableSock, []byte(""), 0660); err != nil {
			t.Fatalf("write writableSock: %v", err)
		}
		_ = os.Chmod(writableSock, 0660)

		roSock := filepath.Join(victimDir, "888.pts-2.host")
		if err := os.WriteFile(roSock, []byte(""), 0600); err != nil {
			t.Fatalf("write roSock: %v", err)
		}
		_ = os.Chmod(roSock, 0600)

		danglingSock := filepath.Join(victimDir, "777.dangling")
		if err := os.Symlink(filepath.Join(victimDir, "missing-target"), danglingSock); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		got := auditScreenDir(screenRoot, scannerCtx)
		if len(got) != 1 {
			t.Fatalf("expected 1 finding from auditScreenDir, got %d: %+v", len(got), got)
		}
		if got[0].Path != writableSock {
			t.Errorf("Path = %q, want %q", got[0].Path, writableSock)
		}
		if got[0].TargetUser != "victimuser" {
			t.Errorf("TargetUser = %q, want victimuser", got[0].TargetUser)
		}
		if !strings.HasPrefix(got[0].Reason, "Screen socket writable — ") {
			t.Errorf("unexpected Reason: %q", got[0].Reason)
		}
	})
}

func TestSessionsShouldSkipTmuxSubdir(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "TmpRoot", path: "/tmp", want: false},
		{name: "TmpTmuxDir", path: "/tmp/tmux-1000", want: false},
		{name: "TmpTmuxNested", path: "/tmp/tmux-1000/sockets", want: false},
		{name: "GitDir", path: "/tmp/tmux-1000/.git", want: true},
		{name: "NodeModules", path: "/tmp/tmux-1000/node_modules", want: true},
		{name: "PyCache", path: "/tmp/tmux-1000/__pycache__", want: true},
		{name: "ProcIgnore", path: "/proc/1", want: true},
		{name: "RunIgnore", path: "/run/user/1000", want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldSkipTmuxSubdir(tc.path); got != tc.want {
				t.Errorf("shouldSkipTmuxSubdir(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestSessionHijackInternalTempDir(t *testing.T) {
	ownUID := os.Getuid()
	ownGID := os.Getgid()

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      ownUID + 7777,
		GID:      ownGID + 7777,
		Username: "scanneruser",
		GIDs:     map[int]bool{ownGID: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	origVal, loaded := uidNameCache.Load(ownUID)
	uidNameCache.Store(ownUID, "victimuser")
	t.Cleanup(func() {
		if loaded {
			uidNameCache.Store(ownUID, origVal)
		} else {
			uidNameCache.Delete(ownUID)
		}
	})

	t.Run("Positive_TmuxAndScreenTempDir", func(t *testing.T) {
		root := t.TempDir()
		tmuxDir := filepath.Join(root, "tmux-9999")
		if err := os.MkdirAll(filepath.Join(tmuxDir, ".git"), 0755); err != nil {
			t.Fatalf("mkdir .git: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(tmuxDir, "node_modules"), 0755); err != nil {
			t.Fatalf("mkdir node_modules: %v", err)
		}

		tmuxSock := filepath.Join(tmuxDir, "default")
		if err := os.WriteFile(tmuxSock, []byte(""), 0660); err != nil {
			t.Fatalf("write tmuxSock: %v", err)
		}
		_ = os.Chmod(tmuxSock, 0660)

		// Sockets inside pruned heavy directories must be skipped.
		for _, ignored := range []string{
			filepath.Join(tmuxDir, ".git", "ignored_sock"),
			filepath.Join(tmuxDir, "node_modules", "ignored_sock"),
		} {
			if err := os.WriteFile(ignored, []byte(""), 0666); err != nil {
				t.Fatalf("write ignored sock %s: %v", ignored, err)
			}
			_ = os.Chmod(ignored, 0666)
		}

		screenRoot := filepath.Join(root, "screen")
		victimScreenDir := filepath.Join(screenRoot, "S-victimuser")
		if err := os.MkdirAll(victimScreenDir, 0755); err != nil {
			t.Fatalf("mkdir victimScreenDir: %v", err)
		}
		screenSock := filepath.Join(victimScreenDir, "123.pts-0.host")
		if err := os.WriteFile(screenSock, []byte(""), 0660); err != nil {
			t.Fatalf("write screenSock: %v", err)
		}
		_ = os.Chmod(screenSock, 0660)

		results, err := scanSessionHijackInternal(filepath.Join(root, "tmux-*"), screenRoot)
		if err != nil {
			t.Fatalf("scanSessionHijackInternal error: %v", err)
		}
		if len(results) != 2 {
			t.Fatalf("expected 2 findings (1 tmux + 1 screen), got %d: %+v", len(results), results)
		}

		seen := make(map[string]SessionHijackResult, len(results))
		for _, r := range results {
			seen[r.Path] = r
			if !r.IsDangerous || r.TargetUser != "victimuser" {
				t.Errorf("unexpected result metadata: %+v", r)
			}
		}
		if _, ok := seen[tmuxSock]; !ok {
			t.Errorf("missing expected tmux socket %s in %+v", tmuxSock, results)
		}
		if _, ok := seen[screenSock]; !ok {
			t.Errorf("missing expected screen socket %s in %+v", screenSock, results)
		}
	})

	t.Run("NegativeBoundary_SafeAndOwnTempDir", func(t *testing.T) {
		root := t.TempDir()

		// Non-writable socket in another user's tmux dir
		otherTmux := filepath.Join(root, "tmux-9999")
		if err := os.MkdirAll(otherTmux, 0755); err != nil {
			t.Fatalf("mkdir otherTmux: %v", err)
		}
		roTmux := filepath.Join(otherTmux, "ro_sock")
		if err := os.WriteFile(roTmux, []byte(""), 0400); err != nil {
			t.Fatalf("write roTmux: %v", err)
		}
		_ = os.Chmod(roTmux, 0400)

		// Own tmux dir (should be skipped by UID suffix even if 0666)
		ownTmux := filepath.Join(root, fmt.Sprintf("tmux-%d", cachedUserCtx.UID))
		if err := os.MkdirAll(ownTmux, 0755); err != nil {
			t.Fatalf("mkdir ownTmux: %v", err)
		}
		ownTmuxSock := filepath.Join(ownTmux, "own_sock")
		if err := os.WriteFile(ownTmuxSock, []byte(""), 0666); err != nil {
			t.Fatalf("write ownTmuxSock: %v", err)
		}
		_ = os.Chmod(ownTmuxSock, 0666)

		// Screen root with own user dir and victim read-only socket
		screenRoot := filepath.Join(root, "screen")
		ownScreenDir := filepath.Join(screenRoot, "S-scanneruser")
		victimScreenDir := filepath.Join(screenRoot, "S-victimuser")
		if err := os.MkdirAll(ownScreenDir, 0755); err != nil {
			t.Fatalf("mkdir ownScreenDir: %v", err)
		}
		if err := os.MkdirAll(victimScreenDir, 0755); err != nil {
			t.Fatalf("mkdir victimScreenDir: %v", err)
		}
		ownScreenSock := filepath.Join(ownScreenDir, "own_screen")
		if err := os.WriteFile(ownScreenSock, []byte(""), 0666); err != nil {
			t.Fatalf("write ownScreenSock: %v", err)
		}
		_ = os.Chmod(ownScreenSock, 0666)

		roScreenSock := filepath.Join(victimScreenDir, "ro_screen")
		if err := os.WriteFile(roScreenSock, []byte(""), 0400); err != nil {
			t.Fatalf("write roScreenSock: %v", err)
		}
		_ = os.Chmod(roScreenSock, 0400)

		results, err := scanSessionHijackInternal(filepath.Join(root, "tmux-*"), screenRoot)
		if err != nil {
			t.Fatalf("scanSessionHijackInternal error: %v", err)
		}
		if len(results) != 0 {
			t.Errorf("expected 0 findings for safe/own temp sessions, got %d: %+v", len(results), results)
		}
	})
}
