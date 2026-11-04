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
