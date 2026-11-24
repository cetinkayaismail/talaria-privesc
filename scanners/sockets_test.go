package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// TestUnixDomainSockets executes characterization tests for scanners/sockets.go (M11 Wave 1).
func TestUnixDomainSockets(t *testing.T) {
	tmpDir, err := os.MkdirTemp("/tmp", "talaria-sock-suite-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(tmpDir)
	})

	setupSocketFixtures(t, tmpDir)

	foreignRes := runScanWithForeignUser(t, tmpDir)
	currentRes := runScanWithCurrentUser(t, tmpDir)

	t.Run("T0.5.1_Positive", func(t *testing.T) {
		testSocketsPositive(t, foreignRes, tmpDir)
	})
	t.Run("T0.5.2_NegativeBoundary", func(t *testing.T) {
		testSocketsNegativeBoundary(t, foreignRes, currentRes, tmpDir)
	})
	t.Run("T0.5.3_EmptyMissing", testSocketsEmptyMissing)
	t.Run("T0.5.4_Malformed", func(t *testing.T) {
		testSocketsMalformed(t, foreignRes, tmpDir)
	})
	t.Run("T0.5.5_LongSocketPath", func(t *testing.T) {
		testSocketsLongPath(t, foreignRes, tmpDir)
	})
	t.Run("T0.5.6_PermissionDenied", testSocketsPermissionDenied)
	t.Run("T0.5.7_SymlinksAndDeduplication", func(t *testing.T) {
		testSocketsSymlinks(t, foreignRes, tmpDir)
	})
	t.Run("T0.5.8_HostExecution", testSocketsHostExecution)
	t.Run("T0.5.9_DACModes", testSocketsDACModes)
	t.Run("T0.5.10_GoldenJSON", func(t *testing.T) {
		testSocketsGoldenJSON(t, foreignRes, tmpDir)
	})
}

// setupSocketFixtures creates all test sockets and mock file structures under tmpDir.
func setupSocketFixtures(t *testing.T, baseDir string) {
	t.Helper()
	setupPositiveFixtures(t, baseDir)
	setupNegativeFixtures(t, baseDir)
	setupSpecialFixtures(t, baseDir)
}

func setupPositiveFixtures(t *testing.T, baseDir string) {
	t.Helper()
	posDir := filepath.Join(baseDir, "positive")
	targets := []string{
		"docker.sock", "Docker-Engine.sock", "podman.sock", "containerd.sock",
		"k8s-api.sock", "mysql.sock", "postgres.sock", "redis.sock",
		"mongodb.sock", "lxd.sock", "snapd.sock", "custom-ipc.sock",
	}
	for _, target := range targets {
		createSockTestSocket(t, filepath.Join(posDir, target), 0666)
	}
}

func setupNegativeFixtures(t *testing.T, baseDir string) {
	t.Helper()
	negDir := filepath.Join(baseDir, "negative")
	safeDir := filepath.Join(negDir, "safe")
	for name := range safeSystemSockets {
		createSockTestSocket(t, filepath.Join(safeDir, name), 0666)
	}

	createSockTestRegularFile(t, filepath.Join(negDir, "reg", "docker.sock"), 0666)
	createSockTestDir(t, filepath.Join(negDir, "dir", "docker.sock"), 0777)
	createSockTestFIFO(t, filepath.Join(negDir, "fifo", "docker.sock"), 0666)
	createSockTestSocket(t, filepath.Join(negDir, "ro", "docker.sock"), 0444)

	ownDir := filepath.Join(baseDir, "own")
	createSockTestSocket(t, filepath.Join(ownDir, "my-local.sock"), 0666)
	createSockTestSocket(t, filepath.Join(ownDir, "docker.sock"), 0666)
}

func setupSpecialFixtures(t *testing.T, baseDir string) {
	t.Helper()
	malDir := filepath.Join(baseDir, "malformed")
	createSockTestSocket(t, filepath.Join(malDir, "my..docker.sock..test"), 0666)
	createSockTestSocket(t, filepath.Join(malDir, "space docker.sock"), 0666)

	longSub := filepath.Join(baseDir, "longpath", strings.Repeat("sub_", 45))
	createSockTestSocket(t, filepath.Join(longSub, "deep_nested_kubernetes_audit.sock"), 0666)

	symDir := filepath.Join(baseDir, "symlinks")
	realDir := filepath.Join(symDir, "real_target")
	realSock := filepath.Join(realDir, "docker.sock")
	createSockTestSocket(t, realSock, 0666)
	_ = os.Symlink(realDir, filepath.Join(symDir, "sym_dir"))
	_ = os.Symlink(realSock, filepath.Join(symDir, "link_to_sock.sock"))
	_ = os.Symlink(filepath.Join(symDir, "nonexistent.sock"), filepath.Join(symDir, "dangling.sock"))
	_ = os.Symlink(".", filepath.Join(symDir, "circular"))

	permDir := filepath.Join(baseDir, "permission_denied", "locked")
	createSockTestSocket(t, filepath.Join(permDir, "hidden.sock"), 0666)
	if os.Geteuid() != 0 {
		_ = os.Chmod(permDir, 0000)
		t.Cleanup(func() { _ = os.Chmod(permDir, 0755) })
	}
}

func createSockTestSocket(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("MkdirAll failed for %s: %v", path, err)
	}
	err := syscall.Mknod(path, syscall.S_IFSOCK|uint32(mode), 0)
	if err != nil {
		l, listenErr := net.Listen("unix", path)
		if listenErr != nil {
			t.Fatalf("Failed to create socket at %s (mknod: %v, listen: %v)", path, err, listenErr)
		}
		_ = l.Close()
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("Chmod socket failed for %s: %v", path, err)
	}
}

func createSockTestRegularFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("MkdirAll failed for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte("socket-lookalike"), mode); err != nil {
		t.Fatalf("WriteFile failed for %s: %v", path, err)
	}
	_ = os.Chmod(path, mode)
}

func createSockTestDir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatalf("MkdirAll failed for %s: %v", path, err)
	}
	_ = os.Chmod(path, mode)
}

func createSockTestFIFO(t *testing.T, path string, mode uint32) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("MkdirAll failed for %s: %v", path, err)
	}
	if err := syscall.Mkfifo(path, mode); err != nil {
		t.Fatalf("Mkfifo failed for %s: %v", path, err)
	}
	_ = os.Chmod(path, os.FileMode(mode))
}

func runScanWithForeignUser(t *testing.T, tmpDir string) []SocketResult {
	t.Helper()
	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      os.Getuid() + 4242,
		GID:      os.Getgid() + 4242,
		Username: "foreignuser",
		GIDs:     map[int]bool{},
	}
	defer func() {
		cachedUserCtx = origCtx
	}()

	results, err := ScanUnixDomainSockets()
	if err != nil {
		t.Fatalf("ScanUnixDomainSockets failed: %v", err)
	}
	filtered := filterSocketResults(results, tmpDir)
	sortSocketResults(filtered)
	return filtered
}

func runScanWithCurrentUser(t *testing.T, tmpDir string) []SocketResult {
	t.Helper()
	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Username: "currentuser",
		GIDs:     map[int]bool{os.Getgid(): true},
	}
	defer func() {
		cachedUserCtx = origCtx
	}()

	results, err := ScanUnixDomainSockets()
	if err != nil {
		t.Fatalf("ScanUnixDomainSockets failed: %v", err)
	}
	filtered := filterSocketResults(results, tmpDir)
	sortSocketResults(filtered)
	return filtered
}

func filterSocketResults(results []SocketResult, prefix string) []SocketResult {
	var filtered []SocketResult
	for _, r := range results {
		if strings.HasPrefix(r.Path, prefix) {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

func sortSocketResults(results []SocketResult) {
	sort.Slice(results, func(i, j int) bool {
		return results[i].Path < results[j].Path
	})
}

func testSocketsPositive(t *testing.T, res []SocketResult, tmpDir string) {
	posPrefix := filepath.Join(tmpDir, "positive")
	posRes := filterSocketResults(res, posPrefix)

	expectedServices := map[string]string{
		"docker.sock":        "docker.sock",
		"Docker-Engine.sock": "docker",
		"podman.sock":        "podman.sock",
		"containerd.sock":    "containerd.sock",
		"k8s-api.sock":       "k8s",
		"mysql.sock":         "mysql",
		"postgres.sock":      "postgres",
		"redis.sock":         "redis",
		"mongodb.sock":       "mongodb",
		"lxd.sock":           "lxd",
		"snapd.sock":         "snapd",
		"custom-ipc.sock":    "Unknown",
	}

	if len(posRes) != len(expectedServices) {
		t.Fatalf("expected %d positive results, got %d", len(expectedServices), len(posRes))
	}

	for _, r := range posRes {
		base := filepath.Base(r.Path)
		wantService, ok := expectedServices[base]
		if !ok {
			t.Errorf("unexpected positive socket result: %s", r.Path)
			continue
		}
		if r.Service != wantService {
			t.Errorf("[%s] Service: want %q, got %q", base, wantService, r.Service)
		}
		if !r.IsWritable {
			t.Errorf("[%s] IsWritable: want true, got false", base)
		}
		wantDangerous := (wantService != "Unknown")
		if r.IsDangerous != wantDangerous {
			t.Errorf("[%s] IsDangerous: want %v, got %v", base, wantDangerous, r.IsDangerous)
		}
		wantRem := fmt.Sprintf("chmod 0660 %s", r.Path)
		if r.Remediation != wantRem {
			t.Errorf("[%s] Remediation: want %q, got %q", base, wantRem, r.Remediation)
		}
		if r.ComplianceTag != "CIS-Linux-5.4.1 / NIST-AC-3" {
			t.Errorf("[%s] ComplianceTag: want CIS-Linux-5.4.1 / NIST-AC-3, got %q", base, r.ComplianceTag)
		}
	}
}

func testSocketsNegativeBoundary(t *testing.T, foreignRes, currentRes []SocketResult, tmpDir string) {
	safePrefix := filepath.Join(tmpDir, "negative", "safe")
	safeFindings := filterSocketResults(foreignRes, safePrefix)
	if len(safeFindings) != 0 {
		t.Errorf("expected 0 findings for safeSystemSockets, got %d (%+v)", len(safeFindings), safeFindings)
	}

	for _, kind := range []string{"reg", "dir", "fifo"} {
		prefix := filepath.Join(tmpDir, "negative", kind)
		findings := filterSocketResults(foreignRes, prefix)
		if len(findings) != 0 {
			t.Errorf("expected 0 findings for non-socket %s/docker.sock, got %d", kind, len(findings))
		}
	}

	roPrefix := filepath.Join(tmpDir, "negative", "ro")
	roFindings := filterSocketResults(foreignRes, roPrefix)
	if len(roFindings) != 0 {
		t.Errorf("expected 0 findings for readonly socket, got %d", len(roFindings))
	}

	ownPrefix := filepath.Join(tmpDir, "own")
	ownFindings := filterSocketResults(currentRes, ownPrefix)
	foundMyLocal := false
	foundDocker := false
	for _, r := range ownFindings {
		if filepath.Base(r.Path) == "my-local.sock" {
			foundMyLocal = true
		}
		if filepath.Base(r.Path) == "docker.sock" {
			foundDocker = true
		}
	}
	if foundMyLocal {
		t.Errorf("expected current user's own non-critical socket to be filtered out, but got finding")
	}
	if !foundDocker {
		t.Errorf("expected current user's own critical socket to be reported, but was omitted")
	}
}

func testSocketsEmptyMissing(t *testing.T) {
	origCtx := cachedUserCtx
	cachedUserCtx = nil
	defer func() { cachedUserCtx = origCtx }()

	res, err := ScanUnixDomainSockets()
	if err != nil {
		t.Fatalf("expected nil err with nil userCtx, got %v", err)
	}
	if len(res) != 0 {
		t.Fatalf("expected empty slice with nil userCtx, got %d", len(res))
	}

	if len(safeSystemSockets) != 11 {
		t.Errorf("expected 11 safeSystemSockets, got %d", len(safeSystemSockets))
	}
	if len(dangerousSockets) != 16 {
		t.Errorf("expected 16 dangerousSockets, got %d", len(dangerousSockets))
	}
	for _, pattern := range dangerousSockets {
		if pattern != strings.ToLower(pattern) {
			t.Errorf("expected dangerous socket pattern %q to be lowercase", pattern)
		}
	}
}

func testSocketsMalformed(t *testing.T, res []SocketResult, tmpDir string) {
	malPrefix := filepath.Join(tmpDir, "malformed")
	findings := filterSocketResults(res, malPrefix)

	if len(findings) != 2 {
		t.Fatalf("expected 2 malformed findings, got %d (%+v)", len(findings), findings)
	}
	for _, r := range findings {
		base := filepath.Base(r.Path)
		if !strings.Contains(base, "docker.sock") {
			t.Errorf("unexpected finding in malformed: %s", base)
		}
		if r.Service != "docker.sock" {
			t.Errorf("expected service 'docker.sock' for %s, got %s", base, r.Service)
		}
		if !r.IsDangerous {
			t.Errorf("expected IsDangerous=true for %s", base)
		}
	}
}

func testSocketsLongPath(t *testing.T, res []SocketResult, tmpDir string) {
	longPrefix := filepath.Join(tmpDir, "longpath")
	findings := filterSocketResults(res, longPrefix)

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding under deep path, got %d", len(findings))
	}
	r := findings[0]
	if len(r.Path) < 200 {
		t.Errorf("expected path length >= 200, got %d: %s", len(r.Path), r.Path)
	}
	if r.Service != "kubernetes" && r.Service != "k8s" {
		t.Errorf("expected Service kubernetes or k8s, got %s", r.Service)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous=true, got %v", r.IsDangerous)
	}
}

func testSocketsPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping 0000 permission-denied check as root")
	}
}

func testSocketsSymlinks(t *testing.T, res []SocketResult, tmpDir string) {
	symPrefix := filepath.Join(tmpDir, "symlinks")
	findings := filterSocketResults(res, symPrefix)

	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding in symlinks directory due to deduplication/mode filter, got %d (%+v)", len(findings), findings)
	}
	if filepath.Base(findings[0].Path) != "docker.sock" {
		t.Errorf("expected docker.sock, got %s", findings[0].Path)
	}
}

func testSocketsHostExecution(t *testing.T) {
	InitUserContext()
	res, err := ScanUnixDomainSockets()
	if err != nil {
		t.Fatalf("ScanUnixDomainSockets host run returned error: %v", err)
	}
	for _, r := range res {
		if r.Path == "" {
			t.Errorf("empty Path in host finding: %+v", r)
		}
		if r.Service == "" {
			t.Errorf("empty Service in host finding: %+v", r)
		}
		if r.ComplianceTag == "" {
			t.Errorf("empty ComplianceTag in host finding: %+v", r)
		}
		if r.Remediation == "" {
			t.Errorf("empty Remediation in host finding: %+v", r)
		}
	}
}

func testSocketsDACModes(t *testing.T) {
	ctx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "dacuser",
		GIDs:     map[int]bool{1000: true, 2000: true},
	}

	rootCtx := &UserContext{UID: 0, GID: 0, Username: "root", GIDs: map[int]bool{0: true}}
	if !rootCtx.CanWrite(9999, 9999, 0000) || !rootCtx.CanWrite(1000, 1000, 0400) {
		t.Errorf("expected root CanWrite=true unconditionally")
	}

	if !ctx.CanWrite(1000, 9999, 0600) || !ctx.CanWrite(1000, 9999, 0700) || !ctx.CanWrite(1000, 9999, 0200) {
		t.Errorf("expected CanWrite=true for owner write")
	}
	if ctx.CanWrite(1000, 9999, 0400) || ctx.CanWrite(1000, 9999, 0500) {
		t.Errorf("expected CanWrite=false for owner without write bit")
	}
	if ctx.CanWrite(1000, 9999, 0466) {
		t.Errorf("expected CanWrite=false when owner write is unset despite group/other write")
	}

	if !ctx.CanWrite(9999, 1000, 0060) || !ctx.CanWrite(9999, 2000, 0020) {
		t.Errorf("expected CanWrite=true for group write")
	}
	if ctx.CanWrite(9999, 1000, 0040) || ctx.CanWrite(9999, 2000, 0050) {
		t.Errorf("expected CanWrite=false for group without write bit")
	}
	if ctx.CanWrite(9999, 2000, 0407) {
		t.Errorf("expected CanWrite=false when group write is unset despite other write")
	}

	if !ctx.CanWrite(9999, 9999, 0006) || !ctx.CanWrite(9999, 9999, 0002) || !ctx.CanWrite(9999, 9999, 0666) {
		t.Errorf("expected CanWrite=true for other write")
	}
	if ctx.CanWrite(9999, 9999, 0644) || ctx.CanWrite(9999, 9999, 0755) || ctx.CanWrite(9999, 9999, 0000) {
		t.Errorf("expected CanWrite=false for other without write bit")
	}
}

func testSocketsGoldenJSON(t *testing.T, res []SocketResult, tmpDir string) {
	posPrefix := filepath.Join(tmpDir, "positive")
	posRes := filterSocketResults(res, posPrefix)
	sortSocketResults(posRes)

	normalized := normalizeSocketResults(posRes, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(normalized); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_sockets.json")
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

func normalizeSocketResults(results []SocketResult, tmpDir string) []SocketResult {
	normalized := make([]SocketResult, len(results))
	for i, r := range results {
		normalized[i] = SocketResult{
			Path:          strings.ReplaceAll(r.Path, tmpDir, "<TMPDIR>"),
			Owner:         "<OWNER>",
			OwnerUID:      1000,
			Permissions:   r.Permissions,
			IsWritable:    r.IsWritable,
			IsDangerous:   r.IsDangerous,
			Service:       r.Service,
			Remediation:   strings.ReplaceAll(r.Remediation, tmpDir, "<TMPDIR>"),
			ComplianceTag: r.ComplianceTag,
		}
	}
	return normalized
}

func TestClassifySocketName(t *testing.T) {
	t.Run("T3.0.1_EmptyAndWhitespace", func(t *testing.T) {
		cases := []string{"", " ", "   ", "\t", "\n", "\r\n"}
		for _, name := range cases {
			service, isCritical, isSafe := classifySocketName(name)
			if isSafe {
				t.Errorf("[%q] expected isSafe=false, got true", name)
			}
			if isCritical {
				t.Errorf("[%q] expected isCritical=false, got true", name)
			}
			if service != "Unknown" {
				t.Errorf("[%q] expected service 'Unknown', got %q", name, service)
			}
		}
	})

	t.Run("T3.0.2_LongSocketName", func(t *testing.T) {
		longName := strings.Repeat("a", 70000)
		service, isCritical, isSafe := classifySocketName(longName)
		if isSafe || isCritical || service != "Unknown" {
			t.Errorf("longName without pattern: got service=%s, critical=%v, safe=%v", service, isCritical, isSafe)
		}

		longMatch := strings.Repeat("x", 70000) + "docker.sock" + strings.Repeat("y", 1000)
		serviceMatch, isCritMatch, isSafeMatch := classifySocketName(longMatch)
		if !isCritMatch || isSafeMatch || serviceMatch != "docker.sock" {
			t.Errorf("longMatch: got service=%s, critical=%v, safe=%v", serviceMatch, isCritMatch, isSafeMatch)
		}
	})

	t.Run("T3.0.3_NonUTF8AndNUL", func(t *testing.T) {
		nulName := string([]byte{0x00, 'd', 'o', 'c', 'k', 'e', 'r', '.', 's', 'o', 'c', 'k', 0xff, 0xfe})
		service, isCrit, isSafe := classifySocketName(nulName)
		if !isCrit || isSafe || service != "docker.sock" {
			t.Errorf("nulName: got service=%s, critical=%v, safe=%v", service, isCrit, isSafe)
		}

		invalidUTF8 := string([]byte{0xff, 0xfe, 0xfd, 0x00})
		service2, isCrit2, isSafe2 := classifySocketName(invalidUTF8)
		if isCrit2 || isSafe2 || service2 != "Unknown" {
			t.Errorf("invalidUTF8: got service=%s, critical=%v, safe=%v", service2, isCrit2, isSafe2)
		}
	})

	t.Run("T3.0.4_MixedCase", func(t *testing.T) {
		tests := []struct {
			input       string
			wantService string
			wantCrit    bool
		}{
			{"DOCKER.SOCK", "docker.sock", true},
			{"MySqL.sock", "mysql", true},
			{"POSTGRES.sock", "postgres", true},
			{"KUBERNETES.sock", "kubernetes", true},
			{"PoDmAn.SOCK", "podman.sock", true},
			{"REDIS.sock", "redis", true},
		}
		for _, tc := range tests {
			service, isCrit, isSafe := classifySocketName(tc.input)
			if isSafe {
				t.Errorf("[%s] expected isSafe=false", tc.input)
			}
			if isCrit != tc.wantCrit {
				t.Errorf("[%s] isCrit: want %v, got %v", tc.input, tc.wantCrit, isCrit)
			}
			if service != tc.wantService {
				t.Errorf("[%s] service: want %s, got %s", tc.input, tc.wantService, service)
			}
		}
	})

	t.Run("T3.0.4_SafeSystemSockets", func(t *testing.T) {
		safeNames := []string{
			"dev-log", "socket", "stdout", "syslog", "notify",
			"private", "io.systemd.Resolve", "io.systemd.DynamicUser",
			"io.system.ManagedOOM", "system_bus_socket", "request",
		}
		for _, name := range safeNames {
			service, isCrit, isSafe := classifySocketName(name)
			if !isSafe {
				t.Errorf("[%s] expected isSafe=true, got false", name)
			}
			if isCrit {
				t.Errorf("[%s] expected isCrit=false, got true", name)
			}
			if service != "Unknown" {
				t.Errorf("[%s] expected service 'Unknown', got %q", name, service)
			}
		}
	})

	t.Run("T3.0.4_UnknownSockets", func(t *testing.T) {
		unknowns := []string{"mysocket.sock", "app.socket", "custom-ipc", "worker.pipe"}
		for _, name := range unknowns {
			service, isCrit, isSafe := classifySocketName(name)
			if isSafe || isCrit || service != "Unknown" {
				t.Errorf("[%s] expected Unknown socket, got service=%s, crit=%v, safe=%v", name, service, isCrit, isSafe)
			}
		}
	})
}

func TestShouldReportSocket(t *testing.T) {
	currentUserCtx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "testuser",
		GIDs:     map[int]bool{1000: true, 2000: true},
	}

	tests := []struct {
		name          string
		path          string
		uid           int
		gid           int
		mode          uint32
		permStr       string
		userCtx       *UserContext
		wantReport    bool
		wantService   string
		wantDangerous bool
	}{
		{
			name:       "nil_userCtx",
			path:       "/var/run/docker.sock",
			uid:        0,
			gid:        0,
			mode:       0777,
			permStr:    "srwxrwxrwx",
			userCtx:    nil,
			wantReport: false,
		},
		{
			name:          "world_writable_0777_dangerous",
			path:          "/run/docker.sock",
			uid:           0,
			gid:           0,
			mode:          0777,
			permStr:       "srwxrwxrwx",
			userCtx:       currentUserCtx,
			wantReport:    true,
			wantService:   "docker.sock",
			wantDangerous: true,
		},
		{
			name:          "world_writable_0777_unknown",
			path:          "/tmp/app.sock",
			uid:           0,
			gid:           0,
			mode:          0777,
			permStr:       "srwxrwxrwx",
			userCtx:       currentUserCtx,
			wantReport:    true,
			wantService:   "Unknown",
			wantDangerous: false,
		},
		{
			name:          "group_writable_0775_user_in_group",
			path:          "/var/run/podman.sock",
			uid:           0,
			gid:           2000,
			mode:          0775,
			permStr:       "srwxrwxr-x",
			userCtx:       currentUserCtx,
			wantReport:    true,
			wantService:   "podman.sock",
			wantDangerous: true,
		},
		{
			name:       "group_writable_0770_user_not_in_group",
			path:       "/var/run/podman.sock",
			uid:        0,
			gid:        9999,
			mode:       0770,
			permStr:    "srwxrwx---",
			userCtx:    currentUserCtx,
			wantReport: false,
		},
		{
			name:       "read_only_0755_foreign_owner",
			path:       "/var/run/docker.sock",
			uid:        0,
			gid:        0,
			mode:       0755,
			permStr:    "srwxr-xr-x",
			userCtx:    currentUserCtx,
			wantReport: false,
		},
		{
			name:       "user_own_non_critical_socket_skipped",
			path:       "/home/testuser/custom.sock",
			uid:        1000,
			gid:        1000,
			mode:       0700,
			permStr:    "srwx------",
			userCtx:    currentUserCtx,
			wantReport: false,
		},
		{
			name:          "user_own_critical_docker_socket_reported",
			path:          "/home/testuser/docker.sock",
			uid:           1000,
			gid:           1000,
			mode:          0700,
			permStr:       "srwx------",
			userCtx:       currentUserCtx,
			wantReport:    true,
			wantService:   "docker.sock",
			wantDangerous: true,
		},
		{
			name:       "safe_system_socket_skipped_even_when_writable",
			path:       "/run/systemd/notify",
			uid:        0,
			gid:        0,
			mode:       0777,
			permStr:    "srwxrwxrwx",
			userCtx:    currentUserCtx,
			wantReport: false,
		},
		{
			name:       "safe_system_socket_system_bus_socket_skipped",
			path:       "/var/run/dbus/system_bus_socket",
			uid:        0,
			gid:        0,
			mode:       0777,
			permStr:    "srwxrwxrwx",
			userCtx:    currentUserCtx,
			wantReport: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, ok := shouldReportSocket(tc.path, tc.uid, tc.gid, tc.mode, tc.permStr, tc.userCtx)
			if ok != tc.wantReport {
				t.Fatalf("reported: want %v, got %v", tc.wantReport, ok)
			}
			if !tc.wantReport {
				return
			}
			if res.Path != tc.path {
				t.Errorf("Path: want %s, got %s", tc.path, res.Path)
			}
			if res.OwnerUID != tc.uid {
				t.Errorf("OwnerUID: want %d, got %d", tc.uid, res.OwnerUID)
			}
			if res.Permissions != tc.permStr {
				t.Errorf("Permissions: want %s, got %s", tc.permStr, res.Permissions)
			}
			if !res.IsWritable {
				t.Errorf("IsWritable: want true, got %v", res.IsWritable)
			}
			if res.IsDangerous != tc.wantDangerous {
				t.Errorf("IsDangerous: want %v, got %v", tc.wantDangerous, res.IsDangerous)
			}
			if res.Service != tc.wantService {
				t.Errorf("Service: want %s, got %s", tc.wantService, res.Service)
			}
			wantRem := fmt.Sprintf("chmod 0660 %s", tc.path)
			if res.Remediation != wantRem {
				t.Errorf("Remediation: want %s, got %s", wantRem, res.Remediation)
			}
			if res.ComplianceTag != "CIS-Linux-5.4.1 / NIST-AC-3" {
				t.Errorf("ComplianceTag: want 'CIS-Linux-5.4.1 / NIST-AC-3', got %s", res.ComplianceTag)
			}
		})
	}
}

func TestMarkSocketSeen(t *testing.T) {
	tempDir := t.TempDir()
	realSock := filepath.Join(tempDir, "real.sock")
	if err := os.WriteFile(realSock, []byte("sock"), 0666); err != nil {
		t.Fatalf("failed to create real file: %v", err)
	}

	symlink1 := filepath.Join(tempDir, "symlink1.sock")
	symlink2 := filepath.Join(tempDir, "symlink2.sock")
	if err := os.Symlink(realSock, symlink1); err != nil {
		t.Fatalf("failed to symlink1: %v", err)
	}
	if err := os.Symlink(realSock, symlink2); err != nil {
		t.Fatalf("failed to symlink2: %v", err)
	}

	seen := make(map[string]bool)

	// First time seeing real path -> false (not seen before, marked now)
	if markSocketSeen(realSock, seen) {
		t.Errorf("expected markSocketSeen(realSock) to return false on first access")
	}

	// Second time seeing real path -> true (already seen)
	if !markSocketSeen(realSock, seen) {
		t.Errorf("expected markSocketSeen(realSock) to return true on second access")
	}

	// Symlink pointing to realSock -> true (already seen via EvalSymlinks)
	if !markSocketSeen(symlink1, seen) {
		t.Errorf("expected markSocketSeen(symlink1) to return true as it points to seen realSock")
	}
	if !markSocketSeen(symlink2, seen) {
		t.Errorf("expected markSocketSeen(symlink2) to return true as it points to seen realSock")
	}

	// Non-existent path where EvalSymlinks fails
	nonExistent := filepath.Join(tempDir, "does-not-exist.sock")
	if markSocketSeen(nonExistent, seen) {
		t.Errorf("expected markSocketSeen(nonExistent) to return false on first access")
	}
	if !markSocketSeen(nonExistent, seen) {
		t.Errorf("expected markSocketSeen(nonExistent) to return true on second access")
	}
}

func TestSocketsShouldSkipDir(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{path: "/run", want: false},
		{path: "/run/foo", want: false},
		{path: "/run/systemd/system", want: false},
		{path: "/var/run", want: false},
		{path: "/var/run/docker", want: false},
		{path: "/var/lib/lxd", want: false},
		{path: "/tmp/app", want: false},
		{path: "/home/alice/app", want: false},
		{path: "/var/lib/dpkg", want: true},
		{path: "/var/lib/dpkg/info", want: true},
		{path: "/var/lib/apt", want: true},
		{path: "/var/lib/rpm", want: true},
		{path: "/var/lib/mysql", want: true},
		{path: "/var/lib/docker", want: true},
		{path: "/var/lib/docker/overlay2", want: true},
		{path: "/var/lib/systemd", want: true},
		{path: "/var/lib/flatpak", want: true},
		{path: "/var/cache", want: true},
		{path: "/proc", want: true},
		{path: "/home/alice/.git", want: true},
		{path: "/run/foo/.git", want: true},
		{path: "/home/alice/proj/node_modules", want: true},
		{path: "/tmp/node_modules", want: true},
		{path: "/home/alice/__pycache__", want: true},
		{path: "/home/alice/.cache", want: true},
		{path: "/home/alice/proj/vendor", want: true},
		{path: "/home/alice/.local/share/Trash", want: true},
		{path: "/home/alice/.local/share/Trash/files", want: true},
		{path: ".local/share/Trash", want: true},
	}

	for _, tc := range tests {
		if got := shouldSkipSocketDir(tc.path); got != tc.want {
			t.Errorf("shouldSkipSocketDir(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestSocketsScanInternal(t *testing.T) {
	tmpDir := t.TempDir()
	rootA := filepath.Join(tmpDir, "rootA")
	rootB := filepath.Join(tmpDir, "rootB")
	missingRoot := filepath.Join(tmpDir, "missing")

	dockerSockA := filepath.Join(rootA, "docker.sock")
	appSockA := filepath.Join(rootA, "app.sock")
	redisSockB := filepath.Join(rootB, "redis.sock")

	createSockTestSocket(t, dockerSockA, 0666)
	createSockTestSocket(t, appSockA, 0666)
	createSockTestSocket(t, filepath.Join(rootA, "dev-log"), 0666)
	createSockTestSocket(t, filepath.Join(rootA, "readonly.sock"), 0444)
	createSockTestSocket(t, redisSockB, 0666)

	prunedSubdirs := []string{
		filepath.Join(rootA, ".git"),
		filepath.Join(rootA, "node_modules", "pkg"),
		filepath.Join(rootA, "__pycache__"),
		filepath.Join(rootA, ".cache"),
		filepath.Join(rootA, "vendor"),
		filepath.Join(rootA, ".local", "share", "Trash"),
	}
	for _, dir := range prunedSubdirs {
		createSockTestSocket(t, filepath.Join(dir, "docker.sock"), 0666)
	}

	if err := os.Symlink(dockerSockA, filepath.Join(rootB, "docker-link.sock")); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}

	InitUserContext()
	origCtx := cachedUserCtx
	defer func() { cachedUserCtx = origCtx }()

	cachedUserCtx = nil
	nilRes, err := scanUnixDomainSocketsInternal([]string{rootA})
	if err != nil {
		t.Fatalf("scanUnixDomainSocketsInternal with nil ctx failed: %v", err)
	}
	if len(nilRes) != 0 {
		t.Fatalf("expected 0 results with nil ctx, got %d", len(nilRes))
	}

	cachedUserCtx = &UserContext{
		UID:      os.Getuid() + 4242,
		GID:      os.Getgid() + 4242,
		Username: "foreignuser",
		GIDs:     map[int]bool{},
	}

	results, err := scanUnixDomainSocketsInternal([]string{rootA, rootB, missingRoot})
	if err != nil {
		t.Fatalf("scanUnixDomainSocketsInternal failed: %v", err)
	}
	sortSocketResults(results)

	wantPaths := []string{appSockA, dockerSockA, redisSockB}
	sort.Strings(wantPaths)
	if len(results) != len(wantPaths) {
		t.Fatalf("expected %d results, got %d (%+v)", len(wantPaths), len(results), results)
	}
	for i, wantPath := range wantPaths {
		if results[i].Path != wantPath {
			t.Errorf("result[%d].Path = %q, want %q", i, results[i].Path, wantPath)
		}
	}
}
