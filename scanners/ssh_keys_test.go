package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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
		ctx := &UserContext{UID: tc.uid, GID: -1, GIDs: tc.gids}
		if isWritableBy(fi, ctx) {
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

// testSSHKeysDACCombinations verifies isWritableBy POSIX DAC evaluation via UserContext.CanWrite (T0.5.9).
func testSSHKeysDACCombinations(t *testing.T) {
	ctx1000 := &UserContext{UID: 1000, GID: -1, GIDs: map[int]bool{1000: true}}
	if isWritableBy(nil, ctx1000) {
		t.Errorf("expected isWritableBy == false when FileInfo is nil")
	}

	fiOwnerWrite := mockStatFileInfo{
		sys: &syscall.Stat_t{Uid: 1000, Gid: 2000, Mode: syscall.S_IWUSR},
	}
	if isWritableBy(fiOwnerWrite, nil) {
		t.Errorf("expected isWritableBy == false when UserContext is nil")
	}

	// Guard verification: non-*syscall.Stat_t Sys() returns false
	fiNil := mockStatFileInfo{sys: nil}
	if isWritableBy(fiNil, ctx1000) {
		t.Errorf("expected isWritableBy == false when Sys() is nil")
	}

	fiString := mockStatFileInfo{sys: "not-a-stat"}
	if isWritableBy(fiString, ctx1000) {
		t.Errorf("expected isWritableBy == false when Sys() is not *syscall.Stat_t")
	}

	// Owner match with S_IWUSR
	if !isWritableBy(fiOwnerWrite, &UserContext{UID: 1000, GID: -1, GIDs: map[int]bool{2000: false}}) {
		t.Errorf("expected isWritableBy == true for owner match with S_IWUSR")
	}

	// Group match via GIDs and primary GID with S_IWGRP
	fiGroupWrite := mockStatFileInfo{
		sys: &syscall.Stat_t{Uid: 5000, Gid: 2000, Mode: syscall.S_IWGRP},
	}
	if !isWritableBy(fiGroupWrite, &UserContext{UID: 1000, GID: -1, GIDs: map[int]bool{2000: true}}) {
		t.Errorf("expected isWritableBy == true for supplementary group match with S_IWGRP")
	}
	if !isWritableBy(fiGroupWrite, &UserContext{UID: 1000, GID: 2000, GIDs: map[int]bool{}}) {
		t.Errorf("expected isWritableBy == true for primary GID match with S_IWGRP")
	}

	// Group non-match with S_IWGRP
	if isWritableBy(fiGroupWrite, &UserContext{UID: 1000, GID: -1, GIDs: map[int]bool{2000: false}}) {
		t.Errorf("expected isWritableBy == false for group non-match with S_IWGRP")
	}

	// Group match without S_IWGRP must deny even if S_IWOTH is set (POSIX DAC precedence)
	fiGroupWorldOnly := mockStatFileInfo{
		sys: &syscall.Stat_t{Uid: 5000, Gid: 2000, Mode: syscall.S_IWOTH},
	}
	if isWritableBy(fiGroupWorldOnly, &UserContext{UID: 1000, GID: -1, GIDs: map[int]bool{2000: true}}) {
		t.Errorf("expected isWritableBy == false for group match with 0002 (POSIX DAC group short-circuit)")
	}

	// World-writable S_IWOTH when neither owner nor group matches
	fiWorldWrite := mockStatFileInfo{
		sys: &syscall.Stat_t{Uid: 5000, Gid: 5000, Mode: syscall.S_IWOTH},
	}
	if !isWritableBy(fiWorldWrite, &UserContext{UID: 1000, GID: -1, GIDs: map[int]bool{2000: false}}) {
		t.Errorf("expected isWritableBy == true for world-writable S_IWOTH")
	}

	// Strict POSIX DAC precedence: owner-owned 0002 must return false (S_IWUSR unset)
	fiOwnerWorldOnly := mockStatFileInfo{
		sys: &syscall.Stat_t{Uid: 1000, Gid: 5000, Mode: syscall.S_IWOTH},
	}
	if isWritableBy(fiOwnerWorldOnly, &UserContext{UID: 1000, GID: -1, GIDs: map[int]bool{}}) {
		t.Errorf("expected isWritableBy == false for owner with 0002 under strict POSIX DAC precedence")
	}

	// Root (UID == 0) override on 0000 file
	fiNoPerms := mockStatFileInfo{
		sys: &syscall.Stat_t{Uid: 5000, Gid: 5000, Mode: 0},
	}
	if !isWritableBy(fiNoPerms, &UserContext{UID: 0, GID: 0, GIDs: map[int]bool{0: true}}) {
		t.Errorf("expected isWritableBy == true for UID 0 root override")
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

// TestParsePrivateKeyHeader covers PEM/OpenSSH header extraction across edge inputs.
func TestParsePrivateKeyHeader(t *testing.T) {
	longHeader := "-----BEGIN " + strings.Repeat("A", 70*1024) + "-----"
	cases := []struct {
		name  string
		input io.Reader
		want  string
	}{
		{name: "nil_reader", input: nil, want: ""},
		{name: "empty", input: strings.NewReader(""), want: ""},
		{name: "pem_rsa", input: strings.NewReader("-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n"), want: "-----BEGIN RSA PRIVATE KEY-----"},
		{name: "openssh", input: strings.NewReader("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl...\n"), want: "-----BEGIN OPENSSH PRIVATE KEY-----"},
		{name: "encrypted_pem", input: strings.NewReader("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIC...\n"), want: "-----BEGIN ENCRYPTED PRIVATE KEY-----"},
		{name: "over_64k_line", input: strings.NewReader(longHeader + "\nbody\n"), want: longHeader},
		{name: "crlf", input: strings.NewReader("-----BEGIN EC PRIVATE KEY-----\r\nMHQC...\r\n"), want: "-----BEGIN EC PRIVATE KEY-----"},
		{name: "non_utf8_and_nul", input: strings.NewReader("-----BEGIN \xff\x00KEY-----\nbody\n"), want: "-----BEGIN \xff\x00KEY-----"},
		{name: "non_header_text", input: strings.NewReader("ssh-rsa AAAAB3NzaC1yc2E user@host\n"), want: ""},
		{name: "leading_blank_line", input: strings.NewReader("\n-----BEGIN RSA PRIVATE KEY-----\n"), want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parsePrivateKeyHeader(tc.input); got != tc.want {
				t.Errorf("parsePrivateKeyHeader() = %q (len %d), want %q (len %d)", got, len(got), tc.want, len(tc.want))
			}
		})
	}
}

// TestCountAuthorizedKeys covers authorized_keys line counting across formats and edge inputs.
func TestCountAuthorizedKeys(t *testing.T) {
	longComment := "# " + strings.Repeat("x", 70*1024) + "\n"
	cases := []struct {
		name  string
		input io.Reader
		want  int
	}{
		{name: "nil_reader", input: nil, want: 0},
		{name: "empty", input: strings.NewReader(""), want: 0},
		{name: "comments_and_blanks", input: strings.NewReader("# comment\n\n   \n# ssh-rsa fake\n"), want: 0},
		{name: "crlf_mixed_keys", input: strings.NewReader("ssh-rsa AAAAB3 user1\r\necdsa-sha2-nistp256 BBBB user2\r\n"), want: 2},
		{name: "rsa_ed25519_ecdsa", input: strings.NewReader("ssh-rsa A\nssh-ed25519 B\necdsa-sha2-nistp256 C\n"), want: 3},
		{name: "command_option_prefix", input: strings.NewReader("command=\"/bin/false\" ssh-rsa AAAA user\n"), want: 1},
		{name: "command_option_quoted_spaces", input: strings.NewReader("command=\"/bin/echo hello world\",no-pty,restrict ssh-ed25519 AAAA user\n"), want: 1},
		{name: "command_option_escaped_quotes", input: strings.NewReader("from=\"10.0.0.1\",command=\"echo \\\"hi there\\\"\" ssh-rsa AAAA user\n"), want: 1},
		{name: "sk_security_keys", input: strings.NewReader("sk-ssh-ed25519@openssh.com AAAA user\nsk-ecdsa-sha2-nistp256@openssh.com BBBB user\n"), want: 2},
		{name: "invalid_negative_boundaries", input: strings.NewReader("# command=\"/bin/false\" ssh-rsa AAAA\ncommand=\"/bin/false\"\ncommand=\"unterminated ssh-rsa AAAA\ncommand=\"/bin/false\" invalid-algo AAAA\nssh-rsa\ncommand=\"/bin/false\" ssh-ed25519   \n"), want: 0},
		{name: "over_64k_line_before_key", input: strings.NewReader(longComment + "ssh-ed25519 CCC user\n"), want: 1},
		{name: "non_utf8_and_nul", input: strings.NewReader("ssh-ed25519 \xff\x00BBB user\n"), want: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := countAuthorizedKeys(tc.input); got != tc.want {
				t.Errorf("countAuthorizedKeys() = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestScanSSHKeysInternalVectors exercises all 5 SSH scan vectors on synthetic directories.
func TestScanSSHKeysInternalVectors(t *testing.T) {
	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })

	rootDir := t.TempDir()
	rootSSH := filepath.Join(rootDir, "root_ssh")
	homeRoot := filepath.Join(rootDir, "home")
	aliceSSH := filepath.Join(homeRoot, "alice", ".ssh")
	hostDir := filepath.Join(rootDir, "etc_ssh")
	for _, d := range []string{rootSSH, aliceSSH, hostDir} {
		if err := os.MkdirAll(d, 0777); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
		_ = os.Chmod(d, 0777)
	}

	writeTestFile(t, filepath.Join(aliceSSH, "id_rsa"), "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n", 0644)
	writeTestFile(t, filepath.Join(aliceSSH, "id_ed25519"), "", 0644)
	writeTestFile(t, filepath.Join(aliceSSH, "authorized_keys"), "ssh-rsa AAAA a\n# c\nssh-ed25519 BBBB b\n", 0666)
	writeTestFile(t, filepath.Join(hostDir, "ssh_host_rsa_key"), "secret", 0644)
	writeTestFile(t, filepath.Join(hostDir, "ssh_host_rsa_key.pub"), "ssh-rsa PUB", 0644)
	writeTestFile(t, filepath.Join(hostDir, "ssh_host_ed25519_key"), "secret", 0600)
	sock := filepath.Join(rootDir, "agent.sock")
	writeTestFile(t, sock, "", 0666)

	cachedUserCtx = &UserContext{UID: os.Getuid() + 9999, GID: os.Getgid() + 9999, GIDs: map[int]bool{}}
	results, err := scanSSHKeysInternal(rootSSH, homeRoot, hostDir, sock)
	if err != nil {
		t.Fatalf("scanSSHKeysInternal failed: %v", err)
	}

	assertSSHFindings(t, results, rootSSH, aliceSSH, hostDir, sock)

	// Self-owned .ssh must be skipped even when 0777, and nil UserContext must not panic.
	cachedUserCtx = &UserContext{UID: os.Getuid(), GID: os.Getgid(), GIDs: map[int]bool{os.Getgid(): true}}
	selfResults, err := scanSSHKeysInternal(rootSSH, homeRoot, "", "")
	if err != nil || len(selfResults) != 0 {
		t.Fatalf("expected 0 findings for self-owned .ssh dirs, got %d (err=%v): %+v", len(selfResults), err, selfResults)
	}

	cachedUserCtx = nil
	if nilRes, err := scanSSHKeysInternal(rootSSH, homeRoot, hostDir, sock); err != nil || len(nilRes) != 0 {
		t.Fatalf("expected nil/empty findings when cachedUserCtx is nil, got %+v (err=%v)", nilRes, err)
	}
}

func writeTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("Chmod(%s): %v", path, err)
	}
}

func assertSSHFindings(t *testing.T, results []SSHKeyResult, rootSSH, aliceSSH, hostDir, sock string) {
	t.Helper()
	byPath := make(map[string]SSHKeyResult, len(results))
	for _, r := range results {
		byPath[r.Path] = r
	}
	if r, ok := byPath[rootSSH]; !ok || r.Type != ".ssh directory" || !r.IsDangerous {
		t.Errorf("missing/invalid writable root .ssh finding: %+v (ok=%v)", r, ok)
	}
	if r, ok := byPath[aliceSSH]; !ok || r.Type != ".ssh directory" || !r.IsDangerous {
		t.Errorf("missing/invalid writable alice .ssh finding: %+v (ok=%v)", r, ok)
	}
	if r, ok := byPath[filepath.Join(aliceSSH, "id_rsa")]; !ok || !r.IsDangerous || r.Preview != "-----BEGIN RSA PRIVATE KEY-----" {
		t.Errorf("missing/invalid readable id_rsa finding: %+v (ok=%v)", r, ok)
	}
	if r, ok := byPath[filepath.Join(aliceSSH, "id_ed25519")]; !ok || r.IsDangerous || !strings.Contains(r.Reason, "not readable") {
		t.Errorf("missing/invalid empty/unreadable id_ed25519 finding: %+v (ok=%v)", r, ok)
	}
	if r, ok := byPath[filepath.Join(aliceSSH, "authorized_keys")]; !ok || !r.IsDangerous || r.Preview != "2 existing key(s)" {
		t.Errorf("missing/invalid writable authorized_keys finding: %+v (ok=%v)", r, ok)
	}
	if r, ok := byPath[filepath.Join(hostDir, "ssh_host_rsa_key")]; !ok || r.Type != "host_key" || !r.IsDangerous {
		t.Errorf("missing/invalid world-readable host key finding: %+v (ok=%v)", r, ok)
	}
	if _, ok := byPath[filepath.Join(hostDir, "ssh_host_rsa_key.pub")]; ok {
		t.Errorf("unexpected finding for .pub host key")
	}
	if _, ok := byPath[filepath.Join(hostDir, "ssh_host_ed25519_key")]; ok {
		t.Errorf("unexpected finding for 0600 host key")
	}
	if r, ok := byPath[sock]; !ok || r.Type != "ssh_agent_socket" || !r.IsDangerous {
		t.Errorf("missing/invalid ssh_agent_socket finding: %+v (ok=%v)", r, ok)
	}
}
