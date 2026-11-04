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

// mockStatFileInfo implements os.FileInfo for synthetic DAC permission testing.
type mockStatFileInfo struct {
	name    string
	size    int64
	mode    os.FileMode
	modTime time.Time
	isDir   bool
	sys     any
}

func (m mockStatFileInfo) Name() string       { return m.name }
func (m mockStatFileInfo) Size() int64        { return m.size }
func (m mockStatFileInfo) Mode() os.FileMode  { return m.mode }
func (m mockStatFileInfo) ModTime() time.Time { return m.modTime }
func (m mockStatFileInfo) IsDir() bool        { return m.isDir }
func (m mockStatFileInfo) Sys() any           { return m.sys }

func TestSSHKeys(t *testing.T) {
	t.Run("T0.5.1_Positive_AgentSocket", testSSHKeysPositiveAgentSocket)
	t.Run("T0.5.2_NegativeBoundary", testSSHKeysNegativeBoundary)
	t.Run("T0.5.3_EmptyAndMissingPath", testSSHKeysEmptyAndMissingPath)
	t.Run("T0.5.6_PermissionDenied", testSSHKeysPermissionDenied)
	t.Run("T0.5.7_SymlinkLoopAndDangling", testSSHKeysSymlinkLoopAndDangling)
	t.Run("T0.5.9_DACCombinations", testSSHKeysDACCombinations)
	t.Run("T0.5.10_ResultLevelGolden", testSSHKeysResultLevelGolden)
}

// testSSHKeysPositiveAgentSocket verifies detection of a writable SSH agent socket (T0.5.1).
func testSSHKeysPositiveAgentSocket(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "agent.sock")
	if err := os.WriteFile(sockPath, []byte(""), 0600); err != nil {
		t.Fatalf("failed to create dummy socket file: %v", err)
	}
	t.Setenv("SSH_AUTH_SOCK", sockPath)

	results, err := ScanSSHKeys()
	if err != nil {
		t.Fatalf("ScanSSHKeys returned unexpected error: %v", err)
	}

	var matched []SSHKeyResult
	for _, r := range results {
		if r.Path == sockPath {
			matched = append(matched, r)
		}
	}

	if len(matched) != 1 {
		t.Fatalf("expected 1 finding for %s, got %d", sockPath, len(matched))
	}

	res := matched[0]
	if res.Type != "ssh_agent_socket" {
		t.Errorf("expected Type == 'ssh_agent_socket', got %q", res.Type)
	}
	if res.TargetUser != "active_session" {
		t.Errorf("expected TargetUser == 'active_session', got %q", res.TargetUser)
	}
	if !res.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", res.IsDangerous)
	}
	wantReason := "Active SSH Agent socket found and writable → hijack via: ssh-add -l"
	if res.Reason != wantReason {
		t.Errorf("expected Reason == %q, got %q", wantReason, res.Reason)
	}
	wantRemediation := fmt.Sprintf("chmod 0700 $(dirname %s)", sockPath)
	if res.Remediation != wantRemediation {
		t.Errorf("expected Remediation == %q, got %q", wantRemediation, res.Remediation)
	}
	wantTag := "CIS-Linux-5.2.20 / NIST-AC-17"
	if res.ComplianceTag != wantTag {
		t.Errorf("expected ComplianceTag == %q, got %q", wantTag, res.ComplianceTag)
	}
}

// testSSHKeysNegativeBoundary verifies FP guard on read-only socket and non-writable modes (T0.5.2).
func testSSHKeysNegativeBoundary(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "readonly.sock")
	if err := os.WriteFile(sockPath, []byte(""), 0400); err != nil {
		t.Fatalf("failed to create read-only socket: %v", err)
	}
	t.Setenv("SSH_AUTH_SOCK", sockPath)

	results, err := ScanSSHKeys()
	if err != nil {
		t.Fatalf("ScanSSHKeys returned unexpected error: %v", err)
	}

	for _, r := range results {
		if r.Path == sockPath {
			t.Errorf("expected 0 findings for read-only socket, got %+v", r)
		}
	}

	// Verify isWritableBy with synthetic non-writable modes
	testCases := []struct {
		name string
		stat *syscall.Stat_t
		uid  int
		gids map[int]bool
	}{
		{
			name: "owner-readonly-0400",
			stat: &syscall.Stat_t{Uid: 1000, Gid: 2000, Mode: syscall.S_IRUSR},
			uid:  1000,
			gids: map[int]bool{2000: true},
		},
		{
			name: "owner-group-readonly-0440",
			stat: &syscall.Stat_t{Uid: 1000, Gid: 2000, Mode: syscall.S_IRUSR | syscall.S_IRGRP},
			uid:  1000,
			gids: map[int]bool{2000: true},
		},
		{
			name: "world-readonly-0444",
			stat: &syscall.Stat_t{Uid: 1000, Gid: 2000, Mode: syscall.S_IRUSR | syscall.S_IRGRP | syscall.S_IROTH},
			uid:  1000,
			gids: map[int]bool{2000: true},
		},
		{
			name: "owner-mismatch-no-write-0755",
			stat: &syscall.Stat_t{Uid: 5000, Gid: 5000, Mode: syscall.S_IRWXU | syscall.S_IRGRP | syscall.S_IXGRP | syscall.S_IROTH | syscall.S_IXOTH},
			uid:  1000,
			gids: map[int]bool{5000: false},
		},
	}

	for _, tc := range testCases {
		fi := mockStatFileInfo{sys: tc.stat}
		if isWritableBy(fi, tc.uid, tc.gids) {
			t.Errorf("expected isWritableBy == false for %s", tc.name)
		}
	}
}

// testSSHKeysEmptyAndMissingPath verifies graceful handling of empty or nonexistent paths (T0.5.3).
func testSSHKeysEmptyAndMissingPath(t *testing.T) {
	// 1. Empty SSH_AUTH_SOCK
	t.Setenv("SSH_AUTH_SOCK", "")
	results, err := ScanSSHKeys()
	if err != nil {
		t.Fatalf("unexpected error with empty SSH_AUTH_SOCK: %v", err)
	}
	for _, r := range results {
		if r.Type == "ssh_agent_socket" && r.Path == "" {
			t.Errorf("unexpected finding with empty path: %+v", r)
		}
	}

	// 2. Nonexistent path inside t.TempDir()
	missingPath := filepath.Join(t.TempDir(), "nonexistent.sock")
	t.Setenv("SSH_AUTH_SOCK", missingPath)
	results, err = ScanSSHKeys()
	if err != nil {
		t.Fatalf("unexpected error with nonexistent SSH_AUTH_SOCK: %v", err)
	}
	for _, r := range results {
		if r.Path == missingPath {
			t.Errorf("expected no finding for nonexistent socket, got: %+v", r)
		}
	}
}

// testSSHKeysPermissionDenied verifies graceful degradation when path is unreadable (T0.5.6).
func testSSHKeysPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping unreadable directory test when running as root")
	}

	unreadableDir := filepath.Join(t.TempDir(), "unreadable")
	if err := os.Mkdir(unreadableDir, 0700); err != nil {
		t.Fatalf("failed to create directory: %v", err)
	}

	sockPath := filepath.Join(unreadableDir, "agent.sock")
	if err := os.WriteFile(sockPath, []byte(""), 0600); err != nil {
		t.Fatalf("failed to create file: %v", err)
	}

	if err := os.Chmod(unreadableDir, 0000); err != nil {
		t.Fatalf("failed to chmod directory: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(unreadableDir, 0700)
	})

	t.Setenv("SSH_AUTH_SOCK", sockPath)
	results, err := ScanSSHKeys()
	if err != nil {
		t.Fatalf("unexpected error scanning unreadable path: %v", err)
	}

	for _, r := range results {
		if r.Path == sockPath {
			t.Errorf("expected no findings for unreadable directory, got: %+v", r)
		}
	}
}

// testSSHKeysSymlinkLoopAndDangling verifies symlink loop and dangling symlinks terminate cleanly (T0.5.7).
func testSSHKeysSymlinkLoopAndDangling(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Dangling symlink
	dangling := filepath.Join(tmpDir, "dangling.sock")
	if err := os.Symlink(filepath.Join(tmpDir, "missing.target"), dangling); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	t.Setenv("SSH_AUTH_SOCK", dangling)
	results, err := ScanSSHKeys()
	if err != nil {
		t.Fatalf("unexpected error with dangling symlink: %v", err)
	}
	for _, r := range results {
		if r.Path == dangling {
			t.Errorf("expected no finding for dangling symlink, got %+v", r)
		}
	}

	// 2. Self-referential symlink loop
	loop := filepath.Join(tmpDir, "loop.sock")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatalf("failed to create symlink loop: %v", err)
	}
	t.Setenv("SSH_AUTH_SOCK", loop)
	results, err = ScanSSHKeys()
	if err != nil {
		t.Fatalf("unexpected error with symlink loop: %v", err)
	}
	for _, r := range results {
		if r.Path == loop {
			t.Errorf("expected no finding for symlink loop, got %+v", r)
		}
	}
}

// testSSHKeysDACCombinations characterizes isWritableBy DAC evaluation (T0.5.9).
func testSSHKeysDACCombinations(t *testing.T) {
	// Guard verification: non-*syscall.Stat_t Sys() returns false
	fiNil := mockStatFileInfo{sys: nil}
	if isWritableBy(fiNil, 1000, map[int]bool{1000: true}) {
		t.Errorf("expected isWritableBy == false when Sys() is nil")
	}

	fiString := mockStatFileInfo{sys: "not-a-stat"}
	if isWritableBy(fiString, 1000, map[int]bool{1000: true}) {
		t.Errorf("expected isWritableBy == false when Sys() is not *syscall.Stat_t")
	}

	// Owner match with S_IWUSR
	fiOwnerWrite := mockStatFileInfo{
		sys: &syscall.Stat_t{Uid: 1000, Gid: 2000, Mode: syscall.S_IWUSR},
	}
	if !isWritableBy(fiOwnerWrite, 1000, map[int]bool{2000: false}) {
		t.Errorf("expected isWritableBy == true for owner match with S_IWUSR")
	}

	// Group match with S_IWGRP
	fiGroupWrite := mockStatFileInfo{
		sys: &syscall.Stat_t{Uid: 5000, Gid: 2000, Mode: syscall.S_IWGRP},
	}
	if !isWritableBy(fiGroupWrite, 1000, map[int]bool{2000: true}) {
		t.Errorf("expected isWritableBy == true for group match with S_IWGRP")
	}

	// Group non-match with S_IWGRP
	if isWritableBy(fiGroupWrite, 1000, map[int]bool{2000: false}) {
		t.Errorf("expected isWritableBy == false for group non-match with S_IWGRP")
	}

	// World-writable S_IWOTH
	fiWorldWrite := mockStatFileInfo{
		sys: &syscall.Stat_t{Uid: 5000, Gid: 5000, Mode: syscall.S_IWOTH},
	}
	if !isWritableBy(fiWorldWrite, 1000, map[int]bool{2000: false}) {
		t.Errorf("expected isWritableBy == true for world-writable S_IWOTH")
	}

	// Pre-M12 Characterization Gap:
	// Under POSIX DAC precedence, if uid == stat.Uid, only owner permission bits apply;
	// if S_IWUSR is not set, write access must be denied even if S_IWOTH is set.
	// However, scanners/ssh_keys.go isWritableBy falls through to check S_IWOTH,
	// returning true. This test pins this legacy behavior for M11 characterization
	// before migration to UserContext.CanWrite in M12.
	fiOwnerWorldOnly := mockStatFileInfo{
		sys: &syscall.Stat_t{Uid: 1000, Gid: 5000, Mode: syscall.S_IWOTH},
	}
	if !isWritableBy(fiOwnerWorldOnly, 1000, map[int]bool{}) {
		t.Errorf("expected isWritableBy == true for owner with 0002 due to legacy S_IWOTH fallthrough")
	}
}

// testSSHKeysResultLevelGolden compares normalized ScanSSHKeys results to JSON golden (T0.5.10).
func testSSHKeysResultLevelGolden(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "agent.sock")
	if err := os.WriteFile(sockPath, []byte(""), 0600); err != nil {
		t.Fatalf("failed to create dummy socket file: %v", err)
	}
	t.Setenv("SSH_AUTH_SOCK", sockPath)

	results, err := ScanSSHKeys()
	if err != nil {
		t.Fatalf("ScanSSHKeys returned unexpected error: %v", err)
	}

	var matched []SSHKeyResult
	for _, r := range results {
		if r.Path == sockPath {
			norm := r
			norm.Path = "<TEMP>/agent.sock"
			norm.Remediation = strings.ReplaceAll(norm.Remediation, sockPath, "<TEMP>/agent.sock")
			matched = append(matched, norm)
		}
	}

	if len(matched) != 1 {
		t.Fatalf("expected 1 finding to normalize, got %d", len(matched))
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(matched); err != nil {
		t.Fatalf("failed to json-encode normalized results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_ssh_keys.json")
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
