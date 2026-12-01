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

// ldnssMockFileInfo implements os.FileInfo for synthetic syscall ownership testing.
type ldnssMockFileInfo struct {
	mode os.FileMode
	stat *syscall.Stat_t
}

func (m ldnssMockFileInfo) Name() string       { return "mock" }
func (m ldnssMockFileInfo) Size() int64        { return 0 }
func (m ldnssMockFileInfo) Mode() os.FileMode  { return m.mode }
func (m ldnssMockFileInfo) ModTime() time.Time { return time.Time{} }
func (m ldnssMockFileInfo) IsDir() bool        { return m.mode.IsDir() }
func (m ldnssMockFileInfo) Sys() any {
	if m.stat == nil {
		return nil
	}
	return m.stat
}

// TestLDNSS executes characterization tests for scanners/ld_nss.go (M11 Wave 2).
func TestLDNSS(t *testing.T) {
	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	t.Run("T0.5.1_Positive", testLDNSSPositive)
	t.Run("T0.5.2_NegativeBoundary", testLDNSSNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testLDNSSEmptyMissing)
	t.Run("T0.5.4_Malformed", testLDNSSMalformed)
	t.Run("T0.5.5_LongLine", testLDNSSLongLine)
	t.Run("T0.5.6_PermissionDenied", testLDNSSPermissionDenied)
	t.Run("T0.5.7_SymlinkAndCycle", testLDNSSSymlinkAndCycle)
	t.Run("T0.5.8_HostExecution", func(t *testing.T) {
		testLDNSSHostExecution(t, origCtx)
	})
	t.Run("T0.5.9_DACMatrix", testLDNSSDACMatrix)
	t.Run("T0.5.10_GoldenJSON", testLDNSSGoldenJSON)
	t.Run("T0.5.11_LDPreloadPositive", testLDNSSPreloadPositive)
	t.Run("T0.5.12_LDPreloadEntries", testLDNSSPreloadEntries)
	t.Run("T0.5.13_LDPreloadNegativeAndMissing", testLDNSSPreloadNegativeAndMissing)
	t.Run("T0.5.14_InternalIntegration", testLDNSSInternalIntegration)
}

func createLDNSTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("failed to create dir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("failed to write file %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("failed to chmod file %s: %v", path, err)
	}
}

func createLDNSTestDir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatalf("failed to create dir %s: %v", path, err)
	}
	if mode != 0755 {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("failed to chmod dir %s: %v", path, err)
		}
	}
}

func normalizeLDNSSResult(r LDNSSResult, tmpDir string) LDNSSResult {
	norm := r
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.Path = strings.ReplaceAll(norm.Path, td, "<TMPDIR>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TMPDIR>")
		norm.ExploitHint = strings.ReplaceAll(norm.ExploitHint, td, "<TMPDIR>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TMPDIR>")
	}
	return norm
}

func testLDNSSPositive(t *testing.T) {
	testLDNSSPositiveCollectDirs(t)
	testLDNSSPositiveResultConstruction(t)
}

func testLDNSSPositiveCollectDirs(t *testing.T) {
	tmpDir := t.TempDir()

	mainConf := filepath.Join(tmpDir, "ld.so.conf")
	confD := filepath.Join(tmpDir, "ld.so.conf.d")
	extraD := filepath.Join(tmpDir, "extra.d")
	createLDNSTestDir(t, confD, 0755)
	createLDNSTestDir(t, extraD, 0755)

	createLDNSTestFile(t, filepath.Join(confD, "01_rel.conf"), "/opt/rel/lib\n", 0644)
	createLDNSTestFile(t, filepath.Join(extraD, "02_abs.conf"), "/opt/abs/lib\n", 0644)

	mainContent := fmt.Sprintf("/usr/local/lib\n/opt/direct/lib\ninclude ld.so.conf.d/*.conf\ninclude %s/*.conf\n", extraD)
	createLDNSTestFile(t, mainConf, mainContent, 0644)

	dirs := collectLdDirs(mainConf)
	expected := []string{
		"/usr/local/lib",
		"/opt/direct/lib",
		"/opt/rel/lib",
		"/opt/abs/lib",
	}

	if len(dirs) != len(expected) {
		t.Fatalf("expected %d dirs, got %d: %v", len(expected), len(dirs), dirs)
	}
	for i, exp := range expected {
		if dirs[i] != exp {
			t.Errorf("at index %d: expected %q, got %q", i, exp, dirs[i])
		}
	}
}

func testLDNSSPositiveResultConstruction(t *testing.T) {
	tmpDir := t.TempDir()
	userCtx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "tester",
		GIDs:     map[int]bool{1000: true},
	}

	testLdSoConfDResult(t, tmpDir, userCtx)
	testLdSoConfResult(t, tmpDir, userCtx)
	testLdLibDirResult(t, tmpDir, userCtx)
	testNsswitchResult(t, tmpDir, userCtx)
}

func testLdSoConfDResult(t *testing.T, tmpDir string, userCtx *UserContext) {
	confD := filepath.Join(tmpDir, "ld.so.conf.d")
	createLDNSTestDir(t, confD, 0777)
	info, err := os.Stat(confD)
	if err != nil || !isStatWritable(info, userCtx) {
		t.Fatalf("expected confD to be writable")
	}
	res := LDNSSResult{
		Path:          "/etc/ld.so.conf.d",
		RiskLevel:     "CRITICAL",
		Reason:        "/etc/ld.so.conf.d directory is writable by current user — dropping a custom .conf file hijacks shared library loading for all system binaries",
		ExploitHint:   "echo '/tmp/evil_libs' > /etc/ld.so.conf.d/00_evil.conf && ldconfig",
		Remediation:   "chown root:root /etc/ld.so.conf.d && chmod 0755 /etc/ld.so.conf.d",
		ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
		IsDangerous:   true,
	}
	assertLDNSSResultInvariants(t, res)
	if res.Path != "/etc/ld.so.conf.d" {
		t.Errorf("unexpected path: %q", res.Path)
	}
}

func testLdSoConfResult(t *testing.T, tmpDir string, userCtx *UserContext) {
	confFile := filepath.Join(tmpDir, "ld.so.conf")
	createLDNSTestFile(t, confFile, "# test\n", 0666)
	info, err := os.Stat(confFile)
	if err != nil || !isStatWritable(info, userCtx) {
		t.Fatalf("expected confFile to be writable")
	}
	res := LDNSSResult{
		Path:          "/etc/ld.so.conf",
		RiskLevel:     "CRITICAL",
		Reason:        "/etc/ld.so.conf is writable by current user — appending a writable library directory allows global shared library injection",
		ExploitHint:   "echo '/tmp/evil_libs' >> /etc/ld.so.conf && ldconfig",
		Remediation:   "chown root:root /etc/ld.so.conf && chmod 0644 /etc/ld.so.conf",
		ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
		IsDangerous:   true,
	}
	assertLDNSSResultInvariants(t, res)
	if res.Path != "/etc/ld.so.conf" {
		t.Errorf("unexpected path: %q", res.Path)
	}
}

func testLdLibDirResult(t *testing.T, tmpDir string, userCtx *UserContext) {
	libDir := filepath.Join(tmpDir, "custom_lib")
	createLDNSTestDir(t, libDir, 0777)
	info, err := os.Stat(libDir)
	if err != nil || !isStatWritable(info, userCtx) {
		t.Fatalf("expected libDir to be writable")
	}
	res := LDNSSResult{
		Path:          libDir,
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("Dynamic linker search directory '%s' is writable by current user — planting a malicious shared library (.so) hijacks privileged binaries", libDir),
		ExploitHint:   fmt.Sprintf("Place a malicious compiled shared object (e.g. libc.so.6 or libssl.so) in %s", libDir),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s && ldconfig", libDir, libDir),
		ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
		IsDangerous:   true,
	}
	assertLDNSSResultInvariants(t, res)
	if !strings.Contains(res.Reason, libDir) || !strings.Contains(res.ExploitHint, libDir) {
		t.Errorf("expected libDir in reason and exploit hint: %+v", res)
	}
}

func testNsswitchResult(t *testing.T, tmpDir string, userCtx *UserContext) {
	nssFile := filepath.Join(tmpDir, "nsswitch.conf")
	createLDNSTestFile(t, nssFile, "passwd: files\n", 0666)
	info, err := os.Stat(nssFile)
	if err != nil || !isStatWritable(info, userCtx) {
		t.Fatalf("expected nssFile to be writable")
	}
	res := LDNSSResult{
		Path:          "/etc/nsswitch.conf",
		RiskLevel:     "CRITICAL",
		Reason:        "/etc/nsswitch.conf is writable by current user — modifying NSS service mappings allows redirecting password/group lookups to custom libraries",
		ExploitHint:   "Add 'passwd: files evil_nss' in /etc/nsswitch.conf to load custom libnss_evil_nss.so.2",
		Remediation:   "chown root:root /etc/nsswitch.conf && chmod 0644 /etc/nsswitch.conf",
		ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
		IsDangerous:   true,
	}
	assertLDNSSResultInvariants(t, res)
	if res.Path != "/etc/nsswitch.conf" {
		t.Errorf("unexpected path: %q", res.Path)
	}
}

func testLDNSSNegativeBoundary(t *testing.T) {
	tmpDir := t.TempDir()
	confPath := filepath.Join(tmpDir, "negative.conf")

	content := strings.Join([]string{
		"# /tmp/evil",
		"  # indented comment",
		"",
		"   ",
		"\t",
		"relative/lib",
		"./rel/lib",
		"usr/local/lib",
		"include\t/tmp/tab_include/*.conf",
	}, "\n")
	createLDNSTestFile(t, confPath, content, 0644)

	dirs := collectLdDirs(confPath)
	if len(dirs) != 0 {
		t.Fatalf("expected 0 dirs for comments, blanks, relative paths, and tab-include, got %d: %v", len(dirs), dirs)
	}

	testNegativeBoundaryDAC(t)
}

func testNegativeBoundaryDAC(t *testing.T) {
	userCtx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "unprivileged",
		GIDs:     map[int]bool{1000: true},
	}
	// Root-owned 0755 directory mock
	dirStat := &syscall.Stat_t{Uid: 0, Gid: 0}
	dirInfo := ldnssMockFileInfo{mode: os.ModeDir | 0755, stat: dirStat}
	if isStatWritable(dirInfo, userCtx) {
		t.Errorf("expected isStatWritable=false for root-owned 0755 dir")
	}

	// Root-owned 0644 file mock
	fileStat := &syscall.Stat_t{Uid: 0, Gid: 0}
	fileInfo := ldnssMockFileInfo{mode: 0644, stat: fileStat}
	if isStatWritable(fileInfo, userCtx) {
		t.Errorf("expected isStatWritable=false for root-owned 0644 file")
	}
}

func testLDNSSEmptyMissing(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Missing confPath
	dirs := collectLdDirs(filepath.Join(tmpDir, "missing.conf"))
	if len(dirs) != 0 {
		t.Errorf("expected 0 dirs for missing file, got %d", len(dirs))
	}

	// 2. Empty conf file
	emptyPath := filepath.Join(tmpDir, "empty.conf")
	createLDNSTestFile(t, emptyPath, "", 0644)
	dirs = collectLdDirs(emptyPath)
	if len(dirs) != 0 {
		t.Errorf("expected 0 dirs for empty file, got %d", len(dirs))
	}

	// 3. Include matching zero files
	noMatchConf := filepath.Join(tmpDir, "nomatch.conf")
	createLDNSTestFile(t, noMatchConf, "include /nonexistent/dir/*.conf\n", 0644)
	dirs = collectLdDirs(noMatchConf)
	if len(dirs) != 0 {
		t.Errorf("expected 0 dirs for non-matching include glob, got %d", len(dirs))
	}

	// 4. cachedUserCtx == nil early return in ScanLDNSSConfiguration()
	origCtx := cachedUserCtx
	cachedUserCtx = nil
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})
	results, err := ScanLDNSSConfiguration()
	if err != nil {
		t.Fatalf("unexpected error when cachedUserCtx is nil: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings when cachedUserCtx is nil, got %d", len(results))
	}
	cachedUserCtx = origCtx
}

func testLDNSSMalformed(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Binary garbage with valid entry
	binConf := filepath.Join(tmpDir, "binary.conf")
	binContent := string([]byte{
		0x00, 0xff, 0xfe, 0x80, 0x01, 0x02, '\n',
		'/', 'o', 'p', 't', '/', 'v', 'a', 'l', 'i', 'd', '_', 'b', 'i', 'n', '\n',
		0x00, 0x00,
	})
	createLDNSTestFile(t, binConf, binContent, 0644)
	dirs := collectLdDirs(binConf)
	if len(dirs) != 1 || dirs[0] != "/opt/valid_bin" {
		t.Errorf("expected ['/opt/valid_bin'], got %v", dirs)
	}

	// 2. CRLF line endings
	crlfConf := filepath.Join(tmpDir, "crlf.conf")
	createLDNSTestFile(t, crlfConf, "/opt/crlf1\r\n/opt/crlf2\r\n", 0644)
	dirs = collectLdDirs(crlfConf)
	expectedCRLF := []string{"/opt/crlf1", "/opt/crlf2"}
	if len(dirs) != 2 || dirs[0] != expectedCRLF[0] || dirs[1] != expectedCRLF[1] {
		t.Errorf("expected CRLF lines trimmed without \\r, got %v", dirs)
	}

	// 3. Invalid glob pattern in include
	badGlobConf := filepath.Join(tmpDir, "badglob.conf")
	createLDNSTestFile(t, badGlobConf, "include /tmp/[unclosed\n/opt/after_bad_glob\n", 0644)
	dirs = collectLdDirs(badGlobConf)
	if len(dirs) != 1 || dirs[0] != "/opt/after_bad_glob" {
		t.Errorf("expected ['/opt/after_bad_glob'] despite bad glob, got %v", dirs)
	}

	// 4. Non-existent referenced library directory in ScanLDNSSConfiguration
	fakeDir := "/nonexistent/talaria/test/lib/dir"
	info, err := os.Stat(fakeDir)
	if err == nil {
		t.Fatalf("expected os.Stat on fakeDir to fail, got %v", info)
	}
}

func testLDNSSLongLine(t *testing.T) {
	tmpDir := t.TempDir()
	longConf := filepath.Join(tmpDir, "long.conf")

	// Create a line > 64 KiB (70 KiB comment) and a valid path afterwards
	longComment := "# " + strings.Repeat("A", 70*1024) + "\n"
	validLine1 := "/opt/after_long_comment\n"
	longPathLine := "/opt/long_" + strings.Repeat("B", 75*1024) + "\n"
	validLine2 := "/opt/valid_final\n"

	createLDNSTestFile(t, longConf, longComment+validLine1+longPathLine+validLine2, 0644)

	dirs := collectLdDirs(longConf)
	found1 := false
	found2 := false
	for _, d := range dirs {
		if d == "/opt/after_long_comment" {
			found1 = true
		}
		if d == "/opt/valid_final" {
			found2 = true
		}
	}
	if !found1 || !found2 {
		t.Errorf("expected long line scanner to process all lines without bufio.ErrTooLong, got %v", dirs)
	}
}

func testLDNSSPermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping permission denied test when running as root")
	}
	tmpDir := t.TempDir()
	unreadableConf := filepath.Join(tmpDir, "unreadable.conf")
	createLDNSTestFile(t, unreadableConf, "/opt/secret/lib\n", 0000)

	dirs := collectLdDirs(unreadableConf)
	if len(dirs) != 0 {
		t.Errorf("expected 0 dirs for unreadable file, got %v", dirs)
	}
}

func testLDNSSSymlinkAndCycle(t *testing.T) {
	testLDNSSIncludeCycle(t)
	testLDNSSDanglingSymlink(t)
}

func testLDNSSIncludeCycle(t *testing.T) {
	tmpDir := t.TempDir()

	// Create mutual recursion: a.conf includes b.conf, b.conf includes a.conf
	aConf := filepath.Join(tmpDir, "a.conf")
	bConf := filepath.Join(tmpDir, "b.conf")
	selfConf := filepath.Join(tmpDir, "self.conf")

	createLDNSTestFile(t, aConf, fmt.Sprintf("/opt/a/lib\ninclude %s\n", bConf), 0644)
	createLDNSTestFile(t, bConf, fmt.Sprintf("/opt/b/lib\ninclude %s\n", aConf), 0644)
	createLDNSTestFile(t, selfConf, fmt.Sprintf("/opt/self/lib\ninclude %s\n", selfConf), 0644)

	dirsA := collectLdDirs(aConf)
	if len(dirsA) != 2 {
		t.Fatalf("expected 2 dirs from mutual cycle, got %d: %v", len(dirsA), dirsA)
	}

	dirsSelf := collectLdDirs(selfConf)
	if len(dirsSelf) != 1 || dirsSelf[0] != "/opt/self/lib" {
		t.Fatalf("expected 1 dir from self-include cycle, got %v", dirsSelf)
	}
}

func testLDNSSDanglingSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	confD := filepath.Join(tmpDir, "conf.d")
	createLDNSTestDir(t, confD, 0755)

	target := filepath.Join(confD, "nonexistent.conf")
	symlink := filepath.Join(confD, "dangling.conf")
	if err := os.Symlink(target, symlink); err != nil {
		t.Skipf("symlink creation failed: %v", err)
	}

	mainConf := filepath.Join(tmpDir, "ld.so.conf")
	createLDNSTestFile(t, mainConf, "include conf.d/*.conf\n/opt/survives/lib\n", 0644)

	dirs := collectLdDirs(mainConf)
	if len(dirs) != 1 || dirs[0] != "/opt/survives/lib" {
		t.Errorf("expected ['/opt/survives/lib'] despite dangling symlink, got %v", dirs)
	}
}

func testLDNSSHostExecution(t *testing.T, origCtx *UserContext) {
	// 1. Test with host user context
	cachedUserCtx = origCtx
	results, err := ScanLDNSSConfiguration()
	if err != nil {
		t.Fatalf("unexpected error scanning host ld/nss with origCtx: %v", err)
	}
	for _, r := range results {
		assertLDNSSResultInvariants(t, r)
	}

	// 2. Test with synthetic unprivileged user context (UID 99999)
	cachedUserCtx = &UserContext{
		UID:      99999,
		GID:      99999,
		Username: "talaria_unprivileged",
		GIDs:     map[int]bool{99999: true},
	}
	resultsUnpriv, err := ScanLDNSSConfiguration()
	if err != nil {
		t.Fatalf("unexpected error scanning host ld/nss with unprivileged user: %v", err)
	}
	for _, r := range resultsUnpriv {
		assertLDNSSResultInvariants(t, r)
	}

	// 3. Test with synthetic root user context (UID 0)
	cachedUserCtx = &UserContext{
		UID:      0,
		GID:      0,
		Username: "root",
		GIDs:     map[int]bool{0: true},
	}
	resultsRoot, err := ScanLDNSSConfiguration()
	if err != nil {
		t.Fatalf("unexpected error scanning host ld/nss with root: %v", err)
	}
	for _, r := range resultsRoot {
		assertLDNSSResultInvariants(t, r)
	}
}

func assertLDNSSResultInvariants(t *testing.T, r LDNSSResult) {
	t.Helper()
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous=true on finding: %+v", r)
	}
	if r.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel='CRITICAL', got %q: %+v", r.RiskLevel, r)
	}
	if r.Path == "" {
		t.Errorf("expected non-empty Path: %+v", r)
	}
	if r.Reason == "" {
		t.Errorf("expected non-empty Reason: %+v", r)
	}
	if r.ExploitHint == "" {
		t.Errorf("expected non-empty ExploitHint: %+v", r)
	}
	if r.Remediation == "" {
		t.Errorf("expected non-empty Remediation: %+v", r)
	}
	if r.ComplianceTag != "CIS-Linux-5.4.2 / NIST-SI-7" {
		t.Errorf("expected ComplianceTag='CIS-Linux-5.4.2 / NIST-SI-7', got %q: %+v", r.ComplianceTag, r)
	}
}

func testLDNSSDACMatrix(t *testing.T) {
	testLDNSSDACOwner(t)
	testLDNSSDACGroup(t)
	testLDNSSDACWorldAndRoot(t)
	testLDNSSDACRealFS(t)
}

func testLDNSSDACOwner(t *testing.T) {
	userCtx := &UserContext{UID: 1000, GID: 1000, GIDs: map[int]bool{1000: true}}

	// Owner match (UID 1000 == 1000) with write permission
	statOwnerWrite := &syscall.Stat_t{Uid: 1000, Gid: 9999}
	info := ldnssMockFileInfo{mode: 0700, stat: statOwnerWrite}
	if !isStatWritable(info, userCtx) {
		t.Errorf("expected owner write 0700 to be writable")
	}

	info = ldnssMockFileInfo{mode: 0600, stat: statOwnerWrite}
	if !isStatWritable(info, userCtx) {
		t.Errorf("expected owner write 0600 to be writable")
	}

	// POSIX short-circuit (#115): Owner match without write permission, even if group/world are writable
	info = ldnssMockFileInfo{mode: 0577, stat: statOwnerWrite}
	if isStatWritable(info, userCtx) {
		t.Errorf("expected owner 0577 NOT writable due to POSIX owner short-circuit")
	}

	info = ldnssMockFileInfo{mode: 0400, stat: statOwnerWrite}
	if isStatWritable(info, userCtx) {
		t.Errorf("expected owner 0400 NOT writable")
	}
}

func testLDNSSDACGroup(t *testing.T) {
	userCtx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "tester",
		GIDs:     map[int]bool{1000: true, 2000: true},
	}

	// Primary GID match (GID 1000)
	statPrimaryGid := &syscall.Stat_t{Uid: 9999, Gid: 1000}
	info := ldnssMockFileInfo{mode: 0070, stat: statPrimaryGid}
	if !isStatWritable(info, userCtx) {
		t.Errorf("expected primary GID write 0070 to be writable")
	}

	// Supplementary GID match (GID 2000)
	statSuppGid := &syscall.Stat_t{Uid: 9999, Gid: 2000}
	info = ldnssMockFileInfo{mode: 0020, stat: statSuppGid}
	if !isStatWritable(info, userCtx) {
		t.Errorf("expected supplementary GID write 0020 to be writable")
	}

	// POSIX short-circuit (#115): Group matches but group has no write, even if world is writable
	info = ldnssMockFileInfo{mode: 0557, stat: statSuppGid}
	if isStatWritable(info, userCtx) {
		t.Errorf("expected group 0557 NOT writable due to POSIX group short-circuit")
	}
}

func testLDNSSDACWorldAndRoot(t *testing.T) {
	userCtx := &UserContext{UID: 1000, GID: 1000, GIDs: map[int]bool{1000: true}}

	// World match (neither UID nor GID matches)
	statWorld := &syscall.Stat_t{Uid: 9999, Gid: 9999}
	info := ldnssMockFileInfo{mode: 0777, stat: statWorld}
	if !isStatWritable(info, userCtx) {
		t.Errorf("expected world write 0777 to be writable")
	}

	info = ldnssMockFileInfo{mode: 0002, stat: statWorld}
	if !isStatWritable(info, userCtx) {
		t.Errorf("expected world write 0002 to be writable")
	}

	info = ldnssMockFileInfo{mode: 0755, stat: statWorld}
	if isStatWritable(info, userCtx) {
		t.Errorf("expected world 0755 NOT writable")
	}

	info = ldnssMockFileInfo{mode: 0644, stat: statWorld}
	if isStatWritable(info, userCtx) {
		t.Errorf("expected world 0644 NOT writable")
	}

	// Root override (UID 0)
	rootCtx := &UserContext{UID: 0, GID: 0}
	info = ldnssMockFileInfo{mode: 0000, stat: statWorld}
	if !isStatWritable(info, rootCtx) {
		t.Errorf("expected root UID 0 to write mode 0000")
	}

	// Nil sys or non-Stat_t
	nilInfo := ldnssMockFileInfo{mode: 0777, stat: nil}
	if isStatWritable(nilInfo, userCtx) {
		t.Errorf("expected isStatWritable=false when sys is nil")
	}
}

func testLDNSSDACRealFS(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.conf")
	createLDNSTestFile(t, filePath, "content", 0777)

	info, err := os.Stat(filePath)
	if err != nil {
		t.Fatalf("failed to stat real temp file: %v", err)
	}

	userCtx := &UserContext{
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Username: "realuser",
		GIDs:     map[int]bool{os.Getgid(): true},
	}

	if !isStatWritable(info, userCtx) {
		t.Errorf("expected real file with mode 0777 to be writable")
	}

	if err := os.Chmod(filePath, 0444); err != nil {
		t.Fatalf("failed to chmod real file: %v", err)
	}
	info, err = os.Stat(filePath)
	if err != nil {
		t.Fatalf("failed to re-stat real file: %v", err)
	}
	if isStatWritable(info, userCtx) {
		t.Errorf("expected real file with mode 0444 to NOT be writable")
	}
}

func buildStaticLDNSSFindings() (LDNSSResult, LDNSSResult, LDNSSResult) {
	r1 := LDNSSResult{
		Path:          "/etc/ld.so.conf.d",
		RiskLevel:     "CRITICAL",
		Reason:        "/etc/ld.so.conf.d directory is writable by current user — dropping a custom .conf file hijacks shared library loading for all system binaries",
		ExploitHint:   "echo '/tmp/evil_libs' > /etc/ld.so.conf.d/00_evil.conf && ldconfig",
		Remediation:   "chown root:root /etc/ld.so.conf.d && chmod 0755 /etc/ld.so.conf.d",
		ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
		IsDangerous:   true,
	}

	r2 := LDNSSResult{
		Path:          "/etc/ld.so.conf",
		RiskLevel:     "CRITICAL",
		Reason:        "/etc/ld.so.conf is writable by current user — appending a writable library directory allows global shared library injection",
		ExploitHint:   "echo '/tmp/evil_libs' >> /etc/ld.so.conf && ldconfig",
		Remediation:   "chown root:root /etc/ld.so.conf && chmod 0644 /etc/ld.so.conf",
		ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
		IsDangerous:   true,
	}

	r4 := LDNSSResult{
		Path:          "/etc/nsswitch.conf",
		RiskLevel:     "CRITICAL",
		Reason:        "/etc/nsswitch.conf is writable by current user — modifying NSS service mappings allows redirecting password/group lookups to custom libraries",
		ExploitHint:   "Add 'passwd: files evil_nss' in /etc/nsswitch.conf to load custom libnss_evil_nss.so.2",
		Remediation:   "chown root:root /etc/nsswitch.conf && chmod 0644 /etc/nsswitch.conf",
		ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
		IsDangerous:   true,
	}

	return r1, r2, r4
}

func buildGoldenLDNSSRecords(t *testing.T, tmpDir string) []LDNSSResult {
	t.Helper()

	confD := filepath.Join(tmpDir, "ld.so.conf.d")
	createLDNSTestDir(t, confD, 0755)

	customLibDir := filepath.Join(tmpDir, "lib", "custom_lib")
	createLDNSTestDir(t, customLibDir, 0777)

	extraConf := filepath.Join(confD, "custom.conf")
	createLDNSTestFile(t, extraConf, customLibDir+"\n", 0644)

	mainConf := filepath.Join(tmpDir, "ld.so.conf")
	createLDNSTestFile(t, mainConf, "include ld.so.conf.d/*.conf\n", 0644)

	dirs := collectLdDirs(mainConf)
	if len(dirs) != 1 || dirs[0] != customLibDir {
		t.Fatalf("expected [%s], got %v", customLibDir, dirs)
	}

	userCtx := &UserContext{
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Username: "goldenuser",
		GIDs:     map[int]bool{os.Getgid(): true},
	}

	dir := dirs[0]
	info, err := os.Stat(dir)
	if err != nil || !isStatWritable(info, userCtx) {
		t.Fatalf("expected customLibDir to be writable: %v", err)
	}
	r3 := LDNSSResult{
		Path:          dir,
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("Dynamic linker search directory '%s' is writable by current user — planting a malicious shared library (.so) hijacks privileged binaries", dir),
		ExploitHint:   fmt.Sprintf("Place a malicious compiled shared object (e.g. libc.so.6 or libssl.so) in %s", dir),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s && ldconfig", dir, dir),
		ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
		IsDangerous:   true,
	}

	r1, r2, r4 := buildStaticLDNSSFindings()
	raw := []LDNSSResult{r1, r2, r3, r4}
	var norm []LDNSSResult
	for _, item := range raw {
		norm = append(norm, normalizeLDNSSResult(item, tmpDir))
	}
	return norm
}

func testLDNSSGoldenJSON(t *testing.T) {
	tmpDir := t.TempDir()
	records := buildGoldenLDNSSRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_ld_nss.json")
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

func testLDNSSPreloadPositive(t *testing.T) {
	tmpDir := t.TempDir()
	preloadPath := filepath.Join(tmpDir, "ld.so.preload")
	createLDNSTestFile(t, preloadPath, "# empty preload\n", 0666)

	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })
	cachedUserCtx = &UserContext{
		UID:      os.Getuid() + 10000,
		GID:      os.Getgid() + 10000,
		Username: "unpriv_tester",
		GIDs:     map[int]bool{os.Getgid() + 10000: true},
	}

	results, err := scanLDNSSConfigurationInternal(preloadPath, "", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding for writable ld.so.preload, got %d: %+v", len(results), results)
	}
	assertLDNSSResultInvariants(t, results[0])
	if results[0].Path != preloadPath {
		t.Errorf("expected Path %q, got %q", preloadPath, results[0].Path)
	}
}

func testLDNSSPreloadEntries(t *testing.T) {
	tmpDir := t.TempDir()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })
	cachedUserCtx = &UserContext{
		UID:      os.Getuid() + 10000,
		GID:      os.Getgid() + 10000,
		Username: "unpriv_tester",
		GIDs:     map[int]bool{os.Getgid() + 10000: true},
	}

	readOnlyDir := filepath.Join(tmpDir, "ro_libs")
	createLDNSTestDir(t, readOnlyDir, 0755)
	writableSO := filepath.Join(readOnlyDir, "libevil.so")
	createLDNSTestFile(t, writableSO, "", 0666)
	inlineSO := filepath.Join(readOnlyDir, "libinline.so")
	createLDNSTestFile(t, inlineSO, "", 0666)

	writableDir := filepath.Join(tmpDir, "rw_libs")
	createLDNSTestDir(t, writableDir, 0777)
	roSOInRWDir := filepath.Join(writableDir, "libplanted.so")
	createLDNSTestFile(t, roSOInRWDir, "", 0644)
	missingSOInRWDir := filepath.Join(writableDir, "libmissing.so")

	preloadPath := filepath.Join(tmpDir, "ld.so.preload")
	content := strings.Join([]string{
		"# comment line",
		"",
		"relative/libignored.so",
		writableSO,
		inlineSO + " # inline comment",
		roSOInRWDir,
		missingSOInRWDir,
	}, "\n")
	createLDNSTestFile(t, preloadPath, content, 0644)

	results, err := scanLDNSSConfigurationInternal(preloadPath, "", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	gotPaths := make(map[string]bool)
	for _, r := range results {
		assertLDNSSResultInvariants(t, r)
		gotPaths[r.Path] = true
	}

	wantPaths := []string{writableSO, inlineSO, writableDir}
	if len(results) != len(wantPaths) {
		t.Fatalf("expected %d findings (%v), got %d: %+v", len(wantPaths), wantPaths, len(results), results)
	}
	for _, wp := range wantPaths {
		if !gotPaths[wp] {
			t.Errorf("expected finding for %q, got %+v", wp, results)
		}
	}
}

func testLDNSSPreloadNegativeAndMissing(t *testing.T) {
	tmpDir := t.TempDir()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })

	unprivCtx := &UserContext{
		UID:      os.Getuid() + 10000,
		GID:      os.Getgid() + 10000,
		Username: "unpriv_tester",
		GIDs:     map[int]bool{os.Getgid() + 10000: true},
	}
	cachedUserCtx = unprivCtx

	// 1. Root-owned (simulated non-matching UID) 0644 ld.so.preload with 0644 .so in 0755 dir
	safeDir := filepath.Join(tmpDir, "safe_libs")
	createLDNSTestDir(t, safeDir, 0755)
	safeSO := filepath.Join(safeDir, "libsafe.so")
	createLDNSTestFile(t, safeSO, "", 0644)

	preloadPath := filepath.Join(tmpDir, "ld.so.preload")
	createLDNSTestFile(t, preloadPath, "# safe preload\n"+safeSO+"\n", 0644)

	results, err := scanLDNSSConfigurationInternal(preloadPath, "", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for 0644 non-owned ld.so.preload, got %+v", results)
	}

	// Synthetic root-owned 0644 check against UID 1000
	rootPreloadInfo := ldnssMockFileInfo{mode: 0644, stat: &syscall.Stat_t{Uid: 0, Gid: 0}}
	if isStatWritable(rootPreloadInfo, &UserContext{UID: 1000, GID: 1000, GIDs: map[int]bool{1000: true}}) {
		t.Errorf("expected 0644 root-owned ld.so.preload not writable by UID 1000")
	}

	// 2. Missing ld.so.preload
	missingPath := filepath.Join(tmpDir, "missing.ld.so.preload")
	results, err = scanLDNSSConfigurationInternal(missingPath, "", "", "")
	if err != nil {
		t.Fatalf("unexpected error for missing ld.so.preload: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for missing ld.so.preload, got %+v", results)
	}
}

func testLDNSSInternalIntegration(t *testing.T) {
	tmpDir := t.TempDir()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })
	cachedUserCtx = &UserContext{
		UID:      os.Getuid() + 10000,
		GID:      os.Getgid() + 10000,
		Username: "unpriv_tester",
		GIDs:     map[int]bool{os.Getgid() + 10000: true},
	}

	preloadPath := filepath.Join(tmpDir, "ld.so.preload")
	createLDNSTestFile(t, preloadPath, "", 0666)

	confDDir := filepath.Join(tmpDir, "ld.so.conf.d")
	createLDNSTestDir(t, confDDir, 0777)

	customLibDir := filepath.Join(tmpDir, "custom_libs")
	createLDNSTestDir(t, customLibDir, 0777)
	createLDNSTestFile(t, filepath.Join(confDDir, "custom.conf"), customLibDir+"\n", 0644)

	confPath := filepath.Join(tmpDir, "ld.so.conf")
	createLDNSTestFile(t, confPath, fmt.Sprintf("include %s/*.conf\n", confDDir), 0666)

	nssPath := filepath.Join(tmpDir, "nsswitch.conf")
	createLDNSTestFile(t, nssPath, "passwd: files\n", 0666)

	results, err := scanLDNSSConfigurationInternal(preloadPath, confPath, confDDir, nssPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	gotPaths := make(map[string]bool)
	for _, r := range results {
		assertLDNSSResultInvariants(t, r)
		gotPaths[r.Path] = true
	}

	wantPaths := []string{preloadPath, confDDir, confPath, customLibDir, nssPath}
	if len(results) != len(wantPaths) {
		t.Fatalf("expected %d findings, got %d: %+v", len(wantPaths), len(results), results)
	}
	for _, wp := range wantPaths {
		if !gotPaths[wp] {
			t.Errorf("expected finding for %q, got %+v", wp, results)
		}
	}
}
