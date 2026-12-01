package scanners

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestXAuthority executes characterization tests for scanners/xauthority.go (M11 Wave 2).
func TestXAuthority(t *testing.T) {
	t.Run("T0.5.1_Positive", testXAuthorityPositive)
	t.Run("T0.5.2_NegativeBoundary", testXAuthorityNegativeBoundary)
	t.Run("T0.5.3_MissingEmpty", testXAuthorityMissingEmpty)
	t.Run("T0.5.4_MalformedQuirks", testXAuthorityMalformedQuirks)
	t.Run("T0.5.5_LongLine", testXAuthorityLongLine)
	t.Run("T0.5.6_PermissionDenied", testXAuthorityPermissionDenied)
	t.Run("T0.5.7_SymlinkVariants", testXAuthoritySymlinkVariants)
	t.Run("T0.5.8_HostExecutionParity", testXAuthorityHostExecutionParity)
	t.Run("T0.5.9_POSIXDAC", testXAuthorityPOSIXDAC)
	t.Run("T0.5.10_GoldenJSON", testXAuthorityGoldenJSON)
}

func mirrorScanXAuthority(rootDir string, ctx *UserContext) ([]XAuthorityResult, error) {
	xauthEnv := ""
	if rootDir == "/" {
		xauthEnv = os.Getenv("XAUTHORITY")
	}
	return scanXAuthorityInternal(rootDir, ctx, xauthEnv)
}

func setupXAuthEnv(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmpDir, "tmp/.X11-unix"), 0755); err != nil {
		t.Fatalf("failed to create fake X11 socket dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "etc"), 0755); err != nil {
		t.Fatalf("failed to create fake etc dir: %v", err)
	}
	return tmpDir
}

func createXAuthPasswd(t *testing.T, tmpDir string, content string) {
	t.Helper()
	path := filepath.Join(tmpDir, "etc/passwd")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", path, err)
	}
}

func createXAuthFile(t *testing.T, tmpDir, homeDir string, mode os.FileMode) string {
	t.Helper()
	fullHome := filepath.Join(tmpDir, homeDir)
	if err := os.MkdirAll(fullHome, 0755); err != nil {
		t.Fatalf("failed to create home dir %s: %v", fullHome, err)
	}
	xauthPath := filepath.Join(fullHome, ".Xauthority")
	if err := os.WriteFile(xauthPath, []byte("xauth-secret-cookie-bytes"), mode); err != nil {
		t.Fatalf("failed to write %s: %v", xauthPath, err)
	}
	return xauthPath
}

func testXAuthorityPositive(t *testing.T) {
	t.Run("MultiUser", testXAuthorityPositiveMultiUser)
	t.Run("NoSocketForeignReadable", testXAuthorityPositiveNoSocketForeign)
	t.Run("XAuthEnvForeignReadable", testXAuthorityPositiveXAuthEnv)
}

func testXAuthorityPositiveMultiUser(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/alice", 0644)
	createXAuthFile(t, tmpDir, "/home/bob", 0640)
	createXAuthFile(t, tmpDir, "/root", 0644)

	passwd := "alice:x:1001:1001::/home/alice:/bin/bash\n" +
		"bob:x:1002:1002::/home/bob:/bin/sh\n" +
		"root:x:0:0::/root:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{
		UID:      os.Getuid() + 5000,
		GID:      os.Getgid(),
		Username: "attacker",
		GIDs:     map[int]bool{os.Getgid(): true},
	}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("mirrorScanXAuthority unexpected error: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(results), results)
	}

	expectedUsers := []string{"alice", "bob", "root"}
	expectedPaths := []string{"/home/alice/.Xauthority", "/home/bob/.Xauthority", "/root/.Xauthority"}

	for i, r := range results {
		if r.TargetUser != expectedUsers[i] {
			t.Errorf("[%d] expected TargetUser %s, got %s", i, expectedUsers[i], r.TargetUser)
		}
		if r.Path != expectedPaths[i] {
			t.Errorf("[%d] expected Path %s, got %s", i, expectedPaths[i], r.Path)
		}
		if !r.IsDangerous {
			t.Errorf("[%d] expected IsDangerous true", i)
		}
		wantReason := fmt.Sprintf("X11 authority file readable for user '%s'. Enables session hijacking (keylogging, screenshot capture via xwd/xdpyinfo).", expectedUsers[i])
		if r.Reason != wantReason {
			t.Errorf("[%d] got Reason %q, want %q", i, r.Reason, wantReason)
		}
		wantRemediation := fmt.Sprintf("chmod 0600 %s", expectedPaths[i])
		if r.Remediation != wantRemediation {
			t.Errorf("[%d] got Remediation %q, want %q", i, r.Remediation, wantRemediation)
		}
		if r.ComplianceTag != "NIST-AC-3 / NIST-SC-28" {
			t.Errorf("[%d] unexpected ComplianceTag %s", i, r.ComplianceTag)
		}
	}
}

func testXAuthorityPositiveNoSocketForeign(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmpDir, "etc"), 0755); err != nil {
		t.Fatalf("failed to create etc dir: %v", err)
	}
	createXAuthFile(t, tmpDir, "/home/victim", 0644)
	createXAuthPasswd(t, tmpDir, "victim:x:1001:1001::/home/victim:/bin/bash\n")

	ctx := &UserContext{
		UID:      os.Getuid() + 5000,
		GID:      os.Getgid(),
		Username: "attacker",
	}

	results, err := scanXAuthorityInternal(tmpDir, ctx, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding when socket absent and foreign .Xauthority is 0644, got %d: %+v", len(results), results)
	}
	r := results[0]
	if !r.IsDangerous || r.TargetUser != "victim" || r.Path != "/home/victim/.Xauthority" {
		t.Errorf("unexpected finding: %+v", r)
	}
	if !strings.Contains(r.Reason, "/tmp/.X11-unix not present") {
		t.Errorf("expected socket-absent note in Reason, got: %q", r.Reason)
	}
}

func testXAuthorityPositiveXAuthEnv(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmpDir, "etc"), 0755); err != nil {
		t.Fatalf("failed to create etc dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "tmp"), 0755); err != nil {
		t.Fatalf("failed to create tmp dir: %v", err)
	}
	envPath := filepath.Join(tmpDir, "tmp/victim_xauth")
	if err := os.WriteFile(envPath, []byte("cookie"), 0644); err != nil {
		t.Fatalf("failed to write env xauth: %v", err)
	}
	passwd := fmt.Sprintf("victim:x:%d:%d::/home/victim:/bin/bash\n", os.Getuid(), os.Getgid())
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{
		UID:      os.Getuid() + 5000,
		GID:      os.Getgid() + 5000,
		Username: "attacker",
	}

	results, err := scanXAuthorityInternal(tmpDir, ctx, "/tmp/victim_xauth")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding for foreign $XAUTHORITY, got %d: %+v", len(results), results)
	}
	if results[0].Path != "/tmp/victim_xauth" || results[0].TargetUser != "victim" || !results[0].IsDangerous {
		t.Errorf("unexpected $XAUTHORITY finding: %+v", results[0])
	}
}

func testXAuthorityNegativeBoundary(t *testing.T) {
	t.Run("CurrentUserSkipped", testXAuthorityNegativeCurrentUser)
	t.Run("OwnUIDSkipped", testXAuthorityNegativeOwnUID)
	t.Run("NonStandardHomesSkipped", testXAuthorityNegativeNonStandardHomes)
	t.Run("UnreadablePermissions", testXAuthorityNegativeUnreadable)
	t.Run("CommentedPasswdLine", testXAuthorityNegativeCommentedPasswd)
}

func testXAuthorityNegativeOwnUID(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/selfuser", 0600)
	passwd := fmt.Sprintf("selfuser:x:%d:%d::/home/selfuser:/bin/bash\n", os.Getuid(), os.Getgid())
	createXAuthPasswd(t, tmpDir, passwd)

	// Even if Username differs (e.g. fallback "uid:1000"), own UID .Xauthority (including $XAUTHORITY) must be skipped.
	ctx := &UserContext{
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Username: "different_alias",
	}

	results, err := scanXAuthorityInternal(tmpDir, ctx, "/home/selfuser/.Xauthority")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings for own UID 0600 .Xauthority, got %d: %+v", len(results), results)
	}
}

func testXAuthorityNegativeCurrentUser(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/alice", 0644)
	passwd := "alice:x:1001:1001::/home/alice:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Username: "alice",
	}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings when user is current user, got %d", len(results))
	}
}

func testXAuthorityNegativeNonStandardHomes(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	nonStandardDirs := []string{"/var/www", "/nonexistent", "/opt/user", "/home", "/root2"}
	for _, dir := range nonStandardDirs {
		createXAuthFile(t, tmpDir, dir, 0644)
	}

	passwd := "www:x:33:33::/var/www:/bin/sh\n" +
		"nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n" +
		"optuser:x:1005:1005::/opt/user:/bin/bash\n" +
		"homeuser:x:1006:1006::/home:/bin/bash\n" +
		"root2user:x:1007:1007::/root2:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{
		UID:      os.Getuid() + 5000,
		GID:      os.Getgid(),
		Username: "attacker",
	}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings for non-standard homes, got %d: %+v", len(results), results)
	}
}

func testXAuthorityNegativeUnreadable(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/victim", 0600)
	passwd := "victim:x:1001:1001::/home/victim:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{
		UID:      os.Getuid() + 99999,
		GID:      os.Getgid() + 99999,
		Username: "attacker",
		GIDs:     map[int]bool{},
	}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings for unreadable 0600 file, got %d", len(results))
	}
}

func testXAuthorityNegativeCommentedPasswd(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/victim", 0644)
	passwd := "#victim:x:1001:1001::/home/victim:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{
		UID:      os.Getuid() + 5000,
		GID:      os.Getgid(),
		Username: "attacker",
	}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings for commented passwd line, got %d", len(results))
	}
}

func testXAuthorityMissingEmpty(t *testing.T) {
	t.Run("MissingSocket", testXAuthorityMissingSocket)
	t.Run("MissingPasswd", testXAuthorityMissingPasswd)
	t.Run("EmptyPasswd", testXAuthorityEmptyPasswd)
	t.Run("MissingXAuthFile", testXAuthorityMissingXAuthFile)
}

func testXAuthorityMissingSocket(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmpDir, "etc"), 0755); err != nil {
		t.Fatalf("failed to create etc dir: %v", err)
	}
	createXAuthFile(t, tmpDir, "/home/victim", 0644)
	createXAuthPasswd(t, tmpDir, "victim:x:1001:1001::/home/victim:/bin/bash\n")

	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}
	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 || !results[0].IsDangerous {
		t.Fatalf("expected 1 dangerous result when socket dir missing, got %d: %+v", len(results), results)
	}
	if !strings.Contains(results[0].Reason, "/tmp/.X11-unix not present") {
		t.Errorf("expected socket-absent note in Reason, got %q", results[0].Reason)
	}
}

func testXAuthorityMissingPasswd(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}
	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results when passwd missing, got %d", len(results))
	}
}

func testXAuthorityEmptyPasswd(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthPasswd(t, tmpDir, "   \n\n  \t \n")
	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}
	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results for empty passwd, got %d", len(results))
	}
}

func testXAuthorityMissingXAuthFile(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	if err := os.MkdirAll(filepath.Join(tmpDir, "home/victim"), 0755); err != nil {
		t.Fatalf("failed to create home: %v", err)
	}
	createXAuthPasswd(t, tmpDir, "victim:x:1001:1001::/home/victim:/bin/bash\n")
	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}
	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results when .Xauthority is missing, got %d", len(results))
	}
}

func testXAuthorityMalformedQuirks(t *testing.T) {
	t.Run("MalformedFieldCount", testXAuthorityMalformedFieldCount)
	t.Run("LeadingWhitespaceQuirk", testXAuthorityLeadingWhitespaceQuirk)
	t.Run("DuplicatePasswdLines", testXAuthorityDuplicatePasswdLines)
	t.Run("CRLFLineEndings", testXAuthorityCRLF)
}

func testXAuthorityMalformedFieldCount(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/valid", 0644)

	passwd := "toofew:x:1001\n" +
		"colononly::::::\n" +
		"valid:x:1001:1001::/home/valid:/bin/bash:extra_field\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}
	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].TargetUser != "valid" {
		t.Errorf("expected TargetUser 'valid', got %s", results[0].TargetUser)
	}
}

func testXAuthorityLeadingWhitespaceQuirk(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/victim", 0644)

	// HasPrefix(line, "#") is FALSE because line has leading whitespace
	passwd := "   #victim:x:1001:1001::/home/victim:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}
	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result due to untrimmed HasPrefix check quirk, got %d", len(results))
	}
	if results[0].TargetUser != "#victim" {
		t.Errorf("expected TargetUser '#victim', got %q", results[0].TargetUser)
	}
}

func testXAuthorityDuplicatePasswdLines(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/victim", 0644)

	passwd := "victim:x:1001:1001::/home/victim:/bin/bash\n" +
		"victim:x:1001:1001::/home/victim:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}
	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 duplicate findings, got %d", len(results))
	}
	if results[0].Path != results[1].Path || results[0].TargetUser != "victim" {
		t.Errorf("unexpected duplicate findings: %+v", results)
	}
}

func testXAuthorityCRLF(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/victim", 0644)

	passwd := "victim:x:1001:1001::/home/victim:/bin/bash\r\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}
	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding for CRLF line endings, got %d", len(results))
	}
	if results[0].TargetUser != "victim" || results[0].Path != "/home/victim/.Xauthority" {
		t.Errorf("unexpected finding: %+v", results[0])
	}
}

func testXAuthorityLongLine(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/longuser", 0644)

	gecos := strings.Repeat("A", 70000)
	passwd := fmt.Sprintf("longuser:x:1001:1001:%s:/home/longuser:/bin/bash\n", gecos)
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}
	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding for >64KiB passwd line, got %d", len(results))
	}
	if results[0].TargetUser != "longuser" {
		t.Errorf("expected TargetUser 'longuser', got %s", results[0].TargetUser)
	}
}

func testXAuthorityPermissionDenied(t *testing.T) {
	t.Run("UnreadableHomeDir", testXAuthorityUnreadableHomeDir)
	t.Run("WriteOnlyFile", testXAuthorityWriteOnlyFile)
}

func testXAuthorityUnreadableHomeDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping unreadable dir test when running as root")
	}
	tmpDir := setupXAuthEnv(t)
	homeDir := filepath.Join(tmpDir, "home/noperm")
	if err := os.MkdirAll(homeDir, 0755); err != nil {
		t.Fatalf("failed to create home: %v", err)
	}
	xauthPath := filepath.Join(homeDir, ".Xauthority")
	if err := os.WriteFile(xauthPath, []byte("xauth"), 0644); err != nil {
		t.Fatalf("failed to write .Xauthority: %v", err)
	}
	if err := os.Chmod(homeDir, 0000); err != nil {
		t.Fatalf("failed to chmod 0000: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(homeDir, 0755)
	})

	createXAuthPasswd(t, tmpDir, "noperm:x:1001:1001::/home/noperm:/bin/bash\n")
	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results when home dir is unreadable, got %d", len(results))
	}
}

func testXAuthorityWriteOnlyFile(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/writeonly", 0222)
	createXAuthPasswd(t, tmpDir, "writeonly:x:1001:1001::/home/writeonly:/bin/bash\n")

	ctx := &UserContext{
		UID:      os.Getuid() + 99999,
		GID:      os.Getgid() + 99999,
		Username: "attacker",
		GIDs:     map[int]bool{},
	}
	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results for write-only (0222) .Xauthority, got %d", len(results))
	}
}

func testXAuthoritySymlinkVariants(t *testing.T) {
	t.Run("ValidSymlink", testXAuthorityValidSymlink)
	t.Run("DanglingSymlink", testXAuthorityDanglingSymlink)
	t.Run("CircularSymlink", testXAuthorityCircularSymlink)
	t.Run("SocketSymlink", testXAuthoritySocketSymlink)
}

func testXAuthorityValidSymlink(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	homeDir := filepath.Join(tmpDir, "home/symuser")
	if err := os.MkdirAll(homeDir, 0755); err != nil {
		t.Fatalf("failed to create home: %v", err)
	}
	target := filepath.Join(tmpDir, "real_xauth_cookie")
	if err := os.WriteFile(target, []byte("cookie"), 0644); err != nil {
		t.Fatalf("failed to write target: %v", err)
	}
	symlinkPath := filepath.Join(homeDir, ".Xauthority")
	if err := os.Symlink(target, symlinkPath); err != nil {
		t.Fatalf("failed to symlink: %v", err)
	}

	createXAuthPasswd(t, tmpDir, "symuser:x:1001:1001::/home/symuser:/bin/bash\n")
	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result for valid symlink, got %d", len(results))
	}
	if results[0].TargetUser != "symuser" || results[0].Path != "/home/symuser/.Xauthority" {
		t.Errorf("unexpected finding: %+v", results[0])
	}
}

func testXAuthorityDanglingSymlink(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	homeDir := filepath.Join(tmpDir, "home/dangle")
	if err := os.MkdirAll(homeDir, 0755); err != nil {
		t.Fatalf("failed to create home: %v", err)
	}
	symlinkPath := filepath.Join(homeDir, ".Xauthority")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent"), symlinkPath); err != nil {
		t.Fatalf("failed to symlink: %v", err)
	}

	createXAuthPasswd(t, tmpDir, "dangle:x:1001:1001::/home/dangle:/bin/bash\n")
	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results for dangling symlink, got %d", len(results))
	}
}

func testXAuthorityCircularSymlink(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	homeDir := filepath.Join(tmpDir, "home/circular")
	if err := os.MkdirAll(homeDir, 0755); err != nil {
		t.Fatalf("failed to create home: %v", err)
	}
	symlinkPath := filepath.Join(homeDir, ".Xauthority")
	if err := os.Symlink(symlinkPath, symlinkPath); err != nil {
		t.Fatalf("failed to symlink: %v", err)
	}

	createXAuthPasswd(t, tmpDir, "circular:x:1001:1001::/home/circular:/bin/bash\n")
	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results for circular symlink, got %d", len(results))
	}
}

func testXAuthoritySocketSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmpDir, "etc"), 0755); err != nil {
		t.Fatalf("failed to create etc: %v", err)
	}
	createXAuthFile(t, tmpDir, "/home/alice", 0644)
	createXAuthPasswd(t, tmpDir, "alice:x:1001:1001::/home/alice:/bin/bash\n")
	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}

	realSocketDir := filepath.Join(tmpDir, "real_socket_dir")
	if err := os.MkdirAll(realSocketDir, 0755); err != nil {
		t.Fatalf("failed to create real socket dir: %v", err)
	}
	socketSymlink := filepath.Join(tmpDir, "tmp/.X11-unix")
	if err := os.MkdirAll(filepath.Dir(socketSymlink), 0755); err != nil {
		t.Fatalf("failed to create tmp: %v", err)
	}
	if err := os.Symlink(realSocketDir, socketSymlink); err != nil {
		t.Fatalf("failed to create socket symlink: %v", err)
	}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 || strings.Contains(results[0].Reason, "/tmp/.X11-unix not present") {
		t.Fatalf("expected 1 socket-present result with valid socket symlink, got %+v", results)
	}

	_ = os.Remove(socketSymlink)
	_ = os.Symlink(filepath.Join(tmpDir, "nonexistent_socket"), socketSymlink)
	resultsDangling, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resultsDangling) != 1 || !strings.Contains(resultsDangling[0].Reason, "/tmp/.X11-unix not present") {
		t.Errorf("expected 1 socket-absent result with dangling socket symlink, got %+v", resultsDangling)
	}
}

func testXAuthorityHostExecutionParity(t *testing.T) {
	t.Run("DefaultContextParity", testXAuthorityHostParityDefault)
	t.Run("MutatedContextParity", testXAuthorityHostParityMutatedCtx)
}

func testXAuthorityHostParityDefault(t *testing.T) {
	liveResults, liveErr := ScanXAuthority()
	mirrorResults, mirrorErr := mirrorScanXAuthority("/", GetUserContext())

	if liveErr != nil {
		t.Fatalf("ScanXAuthority returned error on live host: %v", liveErr)
	}
	if mirrorErr != nil {
		t.Fatalf("mirrorScanXAuthority returned error on live host: %v", mirrorErr)
	}
	if !reflect.DeepEqual(liveResults, mirrorResults) {
		t.Fatalf("parity mismatch on live host:\nLive:   %+v\nMirror: %+v", liveResults, mirrorResults)
	}
}

func testXAuthorityHostParityMutatedCtx(t *testing.T) {
	testContexts := []*UserContext{
		{
			UID:      0,
			GID:      0,
			Username: "synthetic_root",
			GIDs:     map[int]bool{0: true},
		},
		{
			UID:      99999,
			GID:      99999,
			Username: "synthetic_nobody",
			GIDs:     map[int]bool{99999: true},
		},
		{
			UID:      os.Getuid(),
			GID:      os.Getgid(),
			Username: "synthetic_attacker_nonmatching",
			GIDs:     map[int]bool{os.Getgid(): true},
		},
	}

	for i, ctx := range testContexts {
		setTestUserContext(t, ctx)
		live, err := ScanXAuthority()
		if err != nil {
			t.Fatalf("[%d] live error: %v", i, err)
		}
		mirror, mErr := mirrorScanXAuthority("/", GetUserContext())
		if mErr != nil {
			t.Fatalf("[%d] mirror error: %v", i, mErr)
		}
		if !reflect.DeepEqual(live, mirror) {
			t.Errorf("[%d] mismatch for ctx %+v:\nLive:   %+v\nMirror: %+v", i, ctx, live, mirror)
		}
	}
}

func testXAuthorityPOSIXDAC(t *testing.T) {
	t.Run("UnitDAC", testXAuthorityDACUnit)
	t.Run("IntegrationDAC", testXAuthorityDACIntegration)
}

func testXAuthorityDACUnit(t *testing.T) {
	rootCtx := &UserContext{UID: 0, GID: 0, Username: "root"}
	if !rootCtx.CanRead(1001, 1001, 0000) {
		t.Errorf("root UID 0 must be able to read mode 0000")
	}

	var nilCtx *UserContext
	if nilCtx.CanRead(1001, 1001, 0777) {
		t.Errorf("nil context must not be able to read")
	}

	userCtx := &UserContext{UID: 1000, GID: 1000, Username: "user", GIDs: map[int]bool{1000: true}}
	if !userCtx.CanRead(1000, 1001, 0400) {
		t.Errorf("owner must be able to read with mode 0400")
	}
	if userCtx.CanRead(1000, 1001, 0077) {
		t.Errorf("owner with mode 0077 must NOT be able to read")
	}

	if !userCtx.CanRead(2000, 1000, 0040) {
		t.Errorf("matching primary GID must be able to read with mode 0040")
	}
	suppCtx := &UserContext{UID: 1000, GID: 1000, Username: "user", GIDs: map[int]bool{2000: true}}
	if !suppCtx.CanRead(3000, 2000, 0040) {
		t.Errorf("matching supplementary GID must be able to read with mode 0040")
	}
	if userCtx.CanRead(2000, 1000, 0007) {
		t.Errorf("matching GID with mode 0007 must NOT be able to read")
	}

	if !userCtx.CanRead(3000, 3000, 0004) {
		t.Errorf("unrelated user must be able to read with mode 0004")
	}
	if userCtx.CanRead(3000, 3000, 0000) {
		t.Errorf("unrelated user with mode 0000 must NOT be able to read")
	}
}

func testXAuthorityDACIntegration(t *testing.T) {
	t.Run("OwnerCheckStops", testXAuthorityDACOwnerCheck)
	t.Run("GroupCheckStops", testXAuthorityDACGroupCheck)
	t.Run("WorldCheckFallback", testXAuthorityDACWorldCheck)
}

func testXAuthorityDACOwnerCheck(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/owner_ok", 0400)
	createXAuthFile(t, tmpDir, "/home/owner_blocked", 0077)
	passwd := "owner_ok:x:1001:1001::/home/owner_ok:/bin/bash\n" +
		"owner_blocked:x:1002:1002::/home/owner_blocked:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	// Files owned by ctx.UID belong to the current user and must be skipped (CanRead owner DAC is covered in UnitDAC).
	ctx := &UserContext{UID: os.Getuid(), GID: os.Getgid() + 5000, Username: "attacker"}
	res, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res) != 0 {
		t.Fatalf("expected 0 findings for own UID files, got: %+v", res)
	}
}

func testXAuthorityDACGroupCheck(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/group_ok", 0040)
	createXAuthFile(t, tmpDir, "/home/group_blocked", 0007)
	passwd := "group_ok:x:1001:1001::/home/group_ok:/bin/bash\n" +
		"group_blocked:x:1002:1002::/home/group_blocked:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid(), Username: "attacker"}
	res, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res) != 1 || res[0].TargetUser != "group_ok" {
		t.Fatalf("expected only group_ok, got: %+v", res)
	}
}

func testXAuthorityDACWorldCheck(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/world_ok", 0004)
	createXAuthFile(t, tmpDir, "/home/world_blocked", 0000)
	passwd := "world_ok:x:1001:1001::/home/world_ok:/bin/bash\n" +
		"world_blocked:x:1002:1002::/home/world_blocked:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{UID: os.Getuid() + 5000, GID: os.Getgid() + 5000, Username: "attacker"}
	res, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res) != 1 || res[0].TargetUser != "world_ok" {
		t.Fatalf("expected only world_ok, got: %+v", res)
	}
}

func testXAuthorityGoldenJSON(t *testing.T) {
	tmpDir := setupXAuthEnv(t)
	createXAuthFile(t, tmpDir, "/home/alice", 0644)
	createXAuthFile(t, tmpDir, "/home/bob", 0640)
	createXAuthFile(t, tmpDir, "/root", 0644)
	createXAuthFile(t, tmpDir, "/home/charlie", 0644)
	createXAuthFile(t, tmpDir, "/sbin", 0644)
	createXAuthFile(t, tmpDir, "/var/www", 0644)
	createXAuthFile(t, tmpDir, "/home/george", 0000)

	passwd := "alice:x:1001:1001::/home/alice:/bin/bash\n" +
		"bob:x:1002:1002::/home/bob:/bin/bash\n" +
		"root:x:0:0::/root:/bin/bash\n" +
		"charlie:x:1003:1003::/home/charlie:/bin/bash\n" +
		"daemon:x:2:2::/sbin:/bin/sh\n" +
		"eve:x:1005:1005::/var/www:/bin/sh\n" +
		"frank:x:1006:1006::/home/frank:/bin/bash\n" +
		"george:x:1007:1007::/home/george:/bin/bash\n"
	createXAuthPasswd(t, tmpDir, passwd)

	ctx := &UserContext{
		UID:      os.Getuid() + 5000,
		GID:      os.Getgid(),
		Username: "charlie",
		GIDs:     map[int]bool{os.Getgid(): true},
	}

	results, err := mirrorScanXAuthority(tmpDir, ctx)
	if err != nil {
		t.Fatalf("mirrorScanXAuthority failed: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 results for golden test, got %d: %+v", len(results), results)
	}

	actualJSON, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent failed: %v", err)
	}
	actualJSON = append(actualJSON, '\n')

	goldenPath := filepath.Join("testdata", "char_xauthority.json")
	expectedJSON, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("failed to read golden file %s: %v", goldenPath, err)
	}

	if string(actualJSON) != string(expectedJSON) {
		t.Errorf("golden JSON mismatch:\nGot:\n%s\nWant:\n%s", string(actualJSON), string(expectedJSON))
	}
}
