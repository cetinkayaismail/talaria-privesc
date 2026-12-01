package scanners

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetwork(t *testing.T) {
	t.Run("T0.5.1_Positive_VulnerableInput", testNetworkPositive)
	t.Run("T0.5.1_Positive_ScanNetworkEnvironment", testNetworkEnvironment)
	t.Run("T0.5.1_Positive_ParseAddrAndConnectionState", testNetworkHelpers)
	t.Run("T0.5.2_NegativeBoundary", testNetworkNegativeBoundary)
	t.Run("T0.5.3_EmptyAndMissingFile", testNetworkEmptyAndMissingFile)
	t.Run("T0.5.4_MalformedLines", testNetworkMalformedLines)
	t.Run("T0.5.5_LongLineRegression", testNetworkLongLineRegression)
	t.Run("T0.5.6_PermissionDenied", testNetworkPermissionDenied)
	t.Run("T0.5.7_SymlinkLoopAndDangling", testNetworkSymlinkLoopAndDangling)
	t.Run("T0.5.10_ResultLevelGolden", testNetworkResultLevelGolden)
	t.Run("T3.0.1_ParsersGenericBoundary", testNetworkParsersT301)
	t.Run("T3.0.2_ParsersLongLine", testNetworkParsersT302)
	t.Run("T3.0.3_ParsersNonUTF8AndNUL", testNetworkParsersT303)
	t.Run("T3.0.4_ClassifierBoundaryTable", testNetworkClassifierT304)
	t.Run("T3.1.C7_NetworkEnvProxyCredentials", testNetworkEnvT31C7)
}

// samplePositiveTCPContent returns a synthetic /proc/net/tcp fixture with 5 vulnerable services.
func samplePositiveTCPContent() string {
	return strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		// Localhost MySQL: 0100007F:0CEA (127.0.0.1:3306), LISTEN (0A), uid 0, inode 1001
		"   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0",
		// All-interfaces Redis: 00000000:18EB (0.0.0.0:6379), LISTEN (0A), uid 0, unknown inode 9999
		"   1: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9999 1 0000000000000000 100 0 0 10 0",
		// All-interfaces NFS: 00000000:0801 (0.0.0.0:2049), LISTEN (0A), uid 0, inode 1002
		"   2: 00000000:0801 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0000000000000000 100 0 0 10 0",
		// All-interfaces root HTTP Proxy/App: 00000000:1F90 (0.0.0.0:8080), LISTEN (0A), uid 0, inode 1003
		"   3: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1003 1 0000000000000000 100 0 0 10 0",
		// Localhost unknown root service: 0100007F:115C (127.0.0.1:4444), LISTEN (0A), uid 0, inode 1004
		"   4: 0100007F:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004 1 0000000000000000 100 0 0 10 0",
		"",
	}, "\n")
}

// samplePositiveInodeMap returns an inode map resolving socket 1001 to mysqld.
func samplePositiveInodeMap() map[string]socketProcessInfo {
	return map[string]socketProcessInfo{
		"1001": {Name: "mysqld", PID: 4242},
	}
}

// testNetworkPositive verifies detection and grading of positive vulnerable listeners (T0.5.1).
func testNetworkPositive(t *testing.T) {
	tmpDir := t.TempDir()
	tcpFile := filepath.Join(tmpDir, "tcp")
	if err := os.WriteFile(tcpFile, []byte(samplePositiveTCPContent()), 0644); err != nil {
		t.Fatalf("failed to write test tcp file: %v", err)
	}

	results := scanNetFile(tcpFile, "tcp", samplePositiveInodeMap())
	if len(results) != 5 {
		t.Fatalf("expected 5 results, got %d: %+v", len(results), results)
	}

	// 1. Localhost MySQL (3306)
	r0 := results[0]
	if r0.LocalAddr != "127.0.0.1" || r0.LocalPort != 3306 {
		t.Errorf("r0 address mismatch: %s:%d", r0.LocalAddr, r0.LocalPort)
	}
	if r0.ProcessName != "mysqld" || r0.PID != 4242 {
		t.Errorf("r0 process mismatch: %s (PID %d)", r0.ProcessName, r0.PID)
	}
	if r0.RiskLevel != "CRITICAL" || !r0.IsDangerous {
		t.Errorf("r0 risk mismatch: %s, isDangerous=%v", r0.RiskLevel, r0.IsDangerous)
	}
	wantR0Reason := "LPE Gold Mine: MySQL on localhost contains credentials or exploitable logic."
	if r0.Reason != wantR0Reason {
		t.Errorf("r0 reason mismatch: got %q, want %q", r0.Reason, wantR0Reason)
	}

	// 2. All-interfaces Redis (6379)
	r1 := results[1]
	if r1.LocalAddr != "0.0.0.0" || r1.LocalPort != 6379 {
		t.Errorf("r1 address mismatch: %s:%d", r1.LocalAddr, r1.LocalPort)
	}
	if r1.ProcessName != "unknown (likely: Redis)" || r1.PID != 0 {
		t.Errorf("r1 process mismatch: %s (PID %d)", r1.ProcessName, r1.PID)
	}
	if r1.RiskLevel != "CRITICAL" || !r1.IsDangerous {
		t.Errorf("r1 risk mismatch: %s, isDangerous=%v", r1.RiskLevel, r1.IsDangerous)
	}
	wantR1Reason := "EXPOSED LPE Gold Mine: Redis exposed on all interfaces — credentials or exploitable logic accessible from network."
	if r1.Reason != wantR1Reason {
		t.Errorf("r1 reason mismatch: got %q, want %q", r1.Reason, wantR1Reason)
	}

	// 3. All-interfaces NFS (2049) -> HIGH promoted to CRITICAL
	r2 := results[2]
	if r2.LocalAddr != "0.0.0.0" || r2.LocalPort != 2049 {
		t.Errorf("r2 address mismatch: %s:%d", r2.LocalAddr, r2.LocalPort)
	}
	if r2.ProcessName != "unknown (likely: NFS)" {
		t.Errorf("r2 process mismatch: %s", r2.ProcessName)
	}
	if r2.RiskLevel != "CRITICAL" || !r2.IsDangerous {
		t.Errorf("r2 risk mismatch: %s, isDangerous=%v", r2.RiskLevel, r2.IsDangerous)
	}
	wantR2Reason := "High-risk service (NFS) exposed on all interfaces — direct attack surface from network."
	if r2.Reason != wantR2Reason {
		t.Errorf("r2 reason mismatch: got %q, want %q", r2.Reason, wantR2Reason)
	}

	// 4. All-interfaces root HTTP Proxy/App (8080) -> MEDIUM promoted to HIGH
	r3 := results[3]
	if r3.LocalAddr != "0.0.0.0" || r3.LocalPort != 8080 {
		t.Errorf("r3 address mismatch: %s:%d", r3.LocalAddr, r3.LocalPort)
	}
	if r3.ProcessName != "unknown (likely: HTTP Proxy/App)" {
		t.Errorf("r3 process mismatch: %s", r3.ProcessName)
	}
	if r3.RiskLevel != "HIGH" || !r3.IsDangerous {
		t.Errorf("r3 risk mismatch: %s, isDangerous=%v", r3.RiskLevel, r3.IsDangerous)
	}
	wantR3Reason := "Root-owned service (HTTP Proxy/App) exposed on all interfaces — misconfig may enable lateral movement."
	if r3.Reason != wantR3Reason {
		t.Errorf("r3 reason mismatch: got %q, want %q", r3.Reason, wantR3Reason)
	}

	// 5. Localhost unknown root service (4444) -> MEDIUM, not dangerous
	r4 := results[4]
	if r4.LocalAddr != "127.0.0.1" || r4.LocalPort != 4444 {
		t.Errorf("r4 address mismatch: %s:%d", r4.LocalAddr, r4.LocalPort)
	}
	if r4.ProcessName != "unknown" {
		t.Errorf("r4 process mismatch: %s", r4.ProcessName)
	}
	if r4.RiskLevel != "MEDIUM" || r4.IsDangerous {
		t.Errorf("r4 risk mismatch: %s, isDangerous=%v", r4.RiskLevel, r4.IsDangerous)
	}
	wantR4Reason := "Root-owned  on localhost — check for local exploitation or credential exposure."
	if r4.Reason != wantR4Reason {
		t.Errorf("r4 reason mismatch: got %q, want %q", r4.Reason, wantR4Reason)
	}
}

// testNetworkEnvironment verifies outbound proxy detection and deduplication (T0.5.1).
func testNetworkEnvironment(t *testing.T) {
	// Clean proxy variables to avoid host environment noise
	allProxyVars := []string{
		"http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
	}
	for _, v := range allProxyVars {
		t.Setenv(v, "")
	}

	t.Setenv("http_proxy", "http://10.10.0.1:8080")
	t.Setenv("HTTP_PROXY", "http://10.10.0.1:8080")

	results := ScanNetworkEnvironment()

	// Filter strictly for proxy protocol results to avoid flakiness from host /etc/hosts or resolv.conf
	var proxyResults []NetworkConnectionResult
	for _, r := range results {
		if r.Protocol == "proxy" {
			proxyResults = append(proxyResults, r)
		}
	}

	if len(proxyResults) != 1 {
		t.Fatalf("expected 1 deduplicated proxy result, got %d: %+v", len(proxyResults), proxyResults)
	}

	res := proxyResults[0]
	if res.LocalAddr != "http_proxy" {
		t.Errorf("expected LocalAddr 'http_proxy', got %q", res.LocalAddr)
	}
	if res.ProcessName != "http://10.10.0.1:8080" {
		t.Errorf("expected ProcessName 'http://10.10.0.1:8080', got %q", res.ProcessName)
	}
	if res.State != "CONFIGURED" {
		t.Errorf("expected State 'CONFIGURED', got %q", res.State)
	}
	if res.RiskLevel != "INFO" || res.IsDangerous {
		t.Errorf("expected RiskLevel INFO / IsDangerous false, got %s / %v", res.RiskLevel, res.IsDangerous)
	}
	if !strings.Contains(res.Reason, "Outbound proxy environment variable 'http_proxy=http://10.10.0.1:8080' is active.") {
		t.Errorf("unexpected Reason: %q", res.Reason)
	}
}

// testNetworkHelpers verifies parseAddr and getConnectionState pure functions (T0.5.1).
func testNetworkHelpers(t *testing.T) {
	// 1. IPv4 little-endian conversion
	ip, port := parseAddr("0100007F:0CEA", "tcp")
	if ip != "127.0.0.1" || port != 3306 {
		t.Errorf("parseAddr IPv4 tcp failed: got %s:%d, want 127.0.0.1:3306", ip, port)
	}

	// 2. IPv6 tcp6 conversion
	ip6, port6 := parseAddr("00000000000000000000000000000000:0050", "tcp6")
	if ip6 != "::" || port6 != 80 {
		t.Errorf("parseAddr IPv6 tcp6 failed: got %s:%d, want :::80", ip6, port6)
	}

	// 3. Malformed address
	ipBad, portBad := parseAddr("invalid_format", "tcp")
	if ipBad != "unknown" || portBad != 0 {
		t.Errorf("parseAddr bad address failed: got %s:%d, want unknown:0", ipBad, portBad)
	}

	// 4. getConnectionState mapping
	if st := getConnectionState("0A"); st != "LISTEN" {
		t.Errorf("getConnectionState 0A failed: got %s, want LISTEN", st)
	}
	if st := getConnectionState("01"); st != "ESTABLISHED" {
		t.Errorf("getConnectionState 01 failed: got %s, want ESTABLISHED", st)
	}
	if st := getConnectionState("99"); st != "UNKNOWN" {
		t.Errorf("getConnectionState unknown 99 failed: got %s, want UNKNOWN", st)
	}

	// 5. buildInodeMap with empty target set
	emptyMap := buildInodeMap(nil)
	if len(emptyMap) != 0 {
		t.Errorf("buildInodeMap(nil) expected empty map, got %d entries", len(emptyMap))
	}
}

// testNetworkNegativeBoundary verifies FP guard filters out benign/ephemeral/non-root ports (T0.5.2).
func testNetworkNegativeBoundary(t *testing.T) {
	negativeContent := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		// Benign port 22 (SSH)
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0000000000000000 100 0 0 10 0",
		// Benign port 80 (HTTP)
		"   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1 0000000000000000 100 0 0 10 0",
		// Benign port 443 (HTTPS)
		"   2: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2003 1 0000000000000000 100 0 0 10 0",
		// Non-LISTEN/ESTABLISHED: state 06 (TIME_WAIT)
		"   3: 0100007F:0CEA 0100007F:1234 06 00000000:00000000 00:00000000 00000000     0        0 2004 1 0000000000000000 100 0 0 10 0",
		// Non-LISTEN/ESTABLISHED: state 02 (SYN_SENT)
		"   4: 0100007F:0CEA 0100007F:1234 02 00000000:00000000 00:00000000 00000000     0        0 2005 1 0000000000000000 100 0 0 10 0",
		// Outbound ephemeral client connection: state 01 (ESTABLISHED), localPort 40000 (0x9C40 >= 32768)
		"   5: 0100007F:9C40 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 2006 1 0000000000000000 100 0 0 10 0",
		// Ephemeral listener on 0.0.0.0: state 0A (LISTEN), localPort 32768 (0x8000 >= 32768)
		"   6: 00000000:8000 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2007 1 0000000000000000 100 0 0 10 0",
		// Non-root unknown service on 10.0.0.1:4444 (0100000A:115C), uid 1000
		"   7: 0100000A:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2008 1 0000000000000000 100 0 0 10 0",
		"",
	}, "\n")

	tmpDir := t.TempDir()
	tcpFile := filepath.Join(tmpDir, "tcp_neg")
	if err := os.WriteFile(tcpFile, []byte(negativeContent), 0644); err != nil {
		t.Fatalf("failed to write negative tcp file: %v", err)
	}

	results := scanNetFile(tcpFile, "tcp", map[string]socketProcessInfo{})
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for negative boundary fixture, got %d: %+v", len(results), results)
	}
}

// testNetworkEmptyAndMissingFile verifies empty file, header-only, and nonexistent path handling (T0.5.3).
func testNetworkEmptyAndMissingFile(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Completely empty file
	emptyFile := filepath.Join(tmpDir, "empty")
	if err := os.WriteFile(emptyFile, []byte(""), 0644); err != nil {
		t.Fatalf("failed to create empty file: %v", err)
	}
	if res := scanNetFile(emptyFile, "tcp", nil); len(res) != 0 {
		t.Errorf("expected 0 results on empty file, got %d", len(res))
	}

	// 2. Header-only file
	headerFile := filepath.Join(tmpDir, "header_only")
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	if err := os.WriteFile(headerFile, []byte(header), 0644); err != nil {
		t.Fatalf("failed to create header-only file: %v", err)
	}
	if res := scanNetFile(headerFile, "tcp", nil); len(res) != 0 {
		t.Errorf("expected 0 results on header-only file, got %d", len(res))
	}

	// 3. Nonexistent file
	missingFile := filepath.Join(tmpDir, "nonexistent")
	if res := scanNetFile(missingFile, "tcp", nil); len(res) != 0 {
		t.Errorf("expected 0 results on nonexistent file, got %d", len(res))
	}
}

// testNetworkMalformedLines verifies robustness against garbage, short lines, and invalid hex (T0.5.4).
func testNetworkMalformedLines(t *testing.T) {
	malformedContent := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		// Fewer than 10 fields
		"   0: 0100007F:0CEA 00000000:0000",
		// Binary garbage
		"\x00\xff\xfe\x01\x02\x03\x04\x05\x06\x07",
		// Invalid hex in address and state
		"   1: ZZZZZZZZ:GGGG 00000000:0000 ZZ 00000000:00000000 00:00000000 00000000     0        0 3001 1",
		// CRLF line ending on valid MySQL line
		"   2: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3002 1\r\n",
	}, "\n")

	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "malformed_tcp")
	if err := os.WriteFile(testFile, []byte(malformedContent), 0644); err != nil {
		t.Fatalf("failed to write malformed test file: %v", err)
	}

	results := scanNetFile(testFile, "tcp", map[string]socketProcessInfo{
		"3002": {Name: "mysqld", PID: 1234},
	})

	// CRLF line with MySQL should be correctly parsed without crashing
	if len(results) != 1 {
		t.Fatalf("expected 1 result from CRLF line, got %d: %+v", len(results), results)
	}
	if results[0].LocalPort != 3306 || results[0].ProcessName != "mysqld" {
		t.Errorf("unexpected finding from malformed test: %+v", results[0])
	}
}

// testNetworkLongLineRegression tests scanner behavior on lines > 64 KiB (#113 regression) (T0.5.5).
func testNetworkLongLineRegression(t *testing.T) {
	tmpDir := t.TempDir()
	longLineFile := filepath.Join(tmpDir, "long_line_tcp")

	// Create header, oversized 75 KiB line, followed by valid MySQL listener line
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	longLine := strings.Repeat("A", 75*1024) + "\n"
	validLine := "   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0\n"

	content := header + longLine + validLine
	if err := os.WriteFile(longLineFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write long line test file: %v", err)
	}

	results := scanNetFile(longLineFile, "tcp", map[string]socketProcessInfo{
		"1001": {Name: "mysqld", PID: 4242},
	})

	if len(results) != 1 {
		t.Fatalf("expected 1 result despite >64 KiB preceding line, got %d: %+v", len(results), results)
	}
	if results[0].LocalPort != 3306 || results[0].RiskLevel != "CRITICAL" {
		t.Errorf("unexpected result: %+v", results[0])
	}
}

// testNetworkPermissionDenied tests unreadable file behavior (T0.5.6).
func testNetworkPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping permission-denied test when running as root")
	}

	tmpDir := t.TempDir()
	unreadableFile := filepath.Join(tmpDir, "unreadable")
	if err := os.WriteFile(unreadableFile, []byte("data"), 0000); err != nil {
		t.Fatalf("failed to write unreadable file: %v", err)
	}

	results := scanNetFile(unreadableFile, "tcp", nil)
	if len(results) != 0 {
		t.Errorf("expected 0 results on unreadable file, got %d", len(results))
	}
}

// testNetworkSymlinkLoopAndDangling tests symlink loop and dangling symlink resilience (T0.5.7).
func testNetworkSymlinkLoopAndDangling(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Dangling symlink
	danglingLink := filepath.Join(tmpDir, "dangling.link")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent.target"), danglingLink); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	if res := scanNetFile(danglingLink, "tcp", nil); len(res) != 0 {
		t.Errorf("expected 0 results on dangling symlink, got %d", len(res))
	}

	// 2. Self-referential symlink loop
	loopLink := filepath.Join(tmpDir, "loop.link")
	if err := os.Symlink(loopLink, loopLink); err != nil {
		t.Fatalf("failed to create symlink loop: %v", err)
	}
	if res := scanNetFile(loopLink, "tcp", nil); len(res) != 0 {
		t.Errorf("expected 0 results on symlink loop, got %d", len(res))
	}
}

// testNetworkResultLevelGolden compares normalized results to JSON golden (T0.5.10).
func testNetworkResultLevelGolden(t *testing.T) {
	tmpDir := t.TempDir()
	tcpFile := filepath.Join(tmpDir, "tcp")
	if err := os.WriteFile(tcpFile, []byte(samplePositiveTCPContent()), 0644); err != nil {
		t.Fatalf("failed to write test tcp file: %v", err)
	}

	results := scanNetFile(tcpFile, "tcp", samplePositiveInodeMap())
	if len(results) != 5 {
		t.Fatalf("expected 5 results, got %d", len(results))
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		t.Fatalf("failed to json-encode results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_network.json")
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

// testNetworkParsersT301 tests pure parsers on empty, comment-only, blank lines, CRLF, trailing backslash, tabs vs spaces, and UTF-8 BOM (T3.0.1).
func testNetworkParsersT301(t *testing.T) {
	// 1. parseHostAliases boundaries
	hostsCases := []struct {
		name     string
		input    string
		wantLen  int
		wantIP   string
		wantHost string
	}{
		{"empty", "", 0, "", ""},
		{"comments_only", "# comment line\n# 1.2.3.4 foo.lan\n", 0, "", ""},
		{"blank_lines", "\n   \n\t\n\r\n", 0, "", ""},
		{"crlf_valid", "10.1.2.3\tserver.corp\r\n", 1, "10.1.2.3", "server.corp"},
		{"tabs_and_spaces", "10.1.2.4 \t \t host1.corp \t host2.corp \n", 1, "10.1.2.4", "host1.corp, host2.corp"},
		{"trailing_backslash", "10.1.2.5\thost3.corp\\\n", 1, "10.1.2.5", "host3.corp\\"},
		{"utf8_bom", "\xef\xbb\xbf10.1.2.6\thost4.corp\n", 1, "\xef\xbb\xbf10.1.2.6", "host4.corp"},
	}

	for _, tc := range hostsCases {
		t.Run("hosts_"+tc.name, func(t *testing.T) {
			got := parseHostAliases(strings.NewReader(tc.input))
			if len(got) != tc.wantLen {
				t.Fatalf("expected %d results, got %d", tc.wantLen, len(got))
			}
			if tc.wantLen > 0 {
				if got[0].LocalAddr != tc.wantIP {
					t.Errorf("LocalAddr mismatch: got %q, want %q", got[0].LocalAddr, tc.wantIP)
				}
				if got[0].ProcessName != tc.wantHost {
					t.Errorf("ProcessName mismatch: got %q, want %q", got[0].ProcessName, tc.wantHost)
				}
			}
		})
	}

	// 2. parseResolvSearchDomains boundaries
	resolvCases := []struct {
		name       string
		input      string
		wantLen    int
		wantDomain string
	}{
		{"empty", "", 0, ""},
		{"comments_only", "# search corp.lan\n; domain corp.lan\n", 0, ""},
		{"blank_lines", "\n   \n\r\n", 0, ""},
		{"crlf_search", "search corp.internal\r\n", 1, "corp.internal"},
		{"tabs_domain", "domain \t \t corp.lan \n", 1, "corp.lan"},
		{"trailing_backslash", "search corp.internal\\\n", 1, "corp.internal\\"},
		{"utf8_bom", "\xef\xbb\xbfsearch corp.internal\n", 0, ""},
	}

	for _, tc := range resolvCases {
		t.Run("resolv_"+tc.name, func(t *testing.T) {
			got := parseResolvSearchDomains(strings.NewReader(tc.input))
			if len(got) != tc.wantLen {
				t.Fatalf("expected %d results, got %d", tc.wantLen, len(got))
			}
			if tc.wantLen > 0 && got[0].ProcessName != tc.wantDomain {
				t.Errorf("ProcessName mismatch: got %q, want %q", got[0].ProcessName, tc.wantDomain)
			}
		})
	}
}

// testNetworkParsersT302 verifies parser resilience against oversized lines > 64 KiB (#113 regression) (T3.0.2).
func testNetworkParsersT302(t *testing.T) {
	// 1. parseHostAliases with 70 KiB line followed by valid entry
	hugeHostLine := "10.10.10.1 " + strings.Repeat("hostalias.lan ", 5000) + "\n"
	validHostLine := "10.20.20.2 normal.internal\n"
	hostsContent := hugeHostLine + validHostLine

	gotHosts := parseHostAliases(strings.NewReader(hostsContent))
	if len(gotHosts) < 1 {
		t.Fatalf("expected at least 1 host result with >64 KiB line, got %d", len(gotHosts))
	}
	foundValid := false
	for _, h := range gotHosts {
		if h.LocalAddr == "10.20.20.2" && h.ProcessName == "normal.internal" {
			foundValid = true
			break
		}
	}
	if !foundValid {
		t.Errorf("subsequent line 10.20.20.2 was lost due to >64 KiB preceding line")
	}

	// 2. parseResolvSearchDomains with 70 KiB line followed by valid search domain
	hugeResolvLine := "search " + strings.Repeat("subdomain.corp.internal ", 3000) + "\n"
	validResolvLine := "search target.corp.internal\n"
	resolvContent := hugeResolvLine + validResolvLine

	gotResolv := parseResolvSearchDomains(strings.NewReader(resolvContent))
	if len(gotResolv) < 1 {
		t.Fatalf("expected at least 1 resolv result with >64 KiB line, got %d", len(gotResolv))
	}
	foundValidResolv := false
	for _, r := range gotResolv {
		if r.ProcessName == "target.corp.internal" {
			foundValidResolv = true
			break
		}
	}
	if !foundValidResolv {
		t.Errorf("subsequent search domain was lost due to >64 KiB preceding line")
	}
}

// testNetworkParsersT303 tests non-UTF-8 and NUL byte resilience across parsers (T3.0.3).
func testNetworkParsersT303(t *testing.T) {
	// 1. parseHostAliases with binary garbage & NUL bytes
	badHosts := "\x00\xff\xfe\xfd\x00\n10.30.30.3 valid.host\x00\xff\n\x00\x00\n"
	gotHosts := parseHostAliases(strings.NewReader(badHosts))
	if len(gotHosts) != 1 {
		t.Fatalf("expected 1 parsed host from dirty stream, got %d", len(gotHosts))
	}
	if gotHosts[0].LocalAddr != "10.30.30.3" {
		t.Errorf("unexpected LocalAddr: %q", gotHosts[0].LocalAddr)
	}

	// 2. parseResolvSearchDomains with binary garbage & NUL bytes
	badResolv := "\x00\xff\xfe\nsearch valid.internal\x00\xff\n"
	gotResolv := parseResolvSearchDomains(strings.NewReader(badResolv))
	if len(gotResolv) != 1 {
		t.Fatalf("expected 1 parsed resolv domain from dirty stream, got %d", len(gotResolv))
	}

	// 3. parseProxyEnvironment with binary garbage in environment value
	mockEnv := map[string]string{
		"http_proxy": "http://\x00\xff\xfe:8080",
	}
	gotProxy := parseProxyEnvironment(func(k string) string { return mockEnv[k] })
	if len(gotProxy) != 1 {
		t.Fatalf("expected 1 proxy from non-UTF8 env, got %d", len(gotProxy))
	}
	if gotProxy[0].ProcessName != "http://\x00\xff\xfe:8080" {
		t.Errorf("unexpected ProcessName: %q", gotProxy[0].ProcessName)
	}
}

// testNetworkClassifierT304 tests classifier boundary tables and benign lookalikes (T3.0.4).
func testNetworkClassifierT304(t *testing.T) {
	// 1. isLoopbackOrMulticastIP boundary table
	ipTests := []struct {
		ip       string
		expected bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"fe00::0", true},
		{"fe00::1", true},
		{"ff00::1", true},
		{"ff02::1", false}, // Existing threshold checks ff00::, not general ff02::
		// Benign / internal hosts to NOT filter out
		{"127.0.0.2", false},
		{"127.1.1.1", false},
		{"10.0.0.1", false},
		{"192.168.1.1", false},
		{"172.16.0.1", false},
		{"fe80::1", false},
		{"", false},
		{"random-string", false},
	}

	for _, tt := range ipTests {
		t.Run("ip_"+tt.ip, func(t *testing.T) {
			if got := isLoopbackOrMulticastIP(tt.ip); got != tt.expected {
				t.Errorf("isLoopbackOrMulticastIP(%q) = %v, want %v", tt.ip, got, tt.expected)
			}
		})
	}

	// 2. parseResolvSearchDomains classifier boundaries
	resolvTests := []struct {
		name    string
		input   string
		wantLen int
	}{
		{"exact_search_local", "search local\n", 0},
		{"exact_domain_local", "domain local\n", 0},
		{"padded_local", "search   local  \n", 0},
		{"empty_search", "search \n", 0},
		{"empty_domain", "domain \n", 0},
		{"nameserver_ignored", "nameserver 1.1.1.1\n", 0},
		{"options_ignored", "options ndots:5\n", 0},
		{"valid_search", "search corp.internal\n", 1},
		{"valid_domain", "domain corp.internal\n", 1},
		{"local_subdomain", "search local.corp\n", 1},
		{"domain_with_local_prefix", "domain localnet.internal\n", 1},
	}

	for _, tt := range resolvTests {
		t.Run("resolv_boundary_"+tt.name, func(t *testing.T) {
			got := parseResolvSearchDomains(strings.NewReader(tt.input))
			if len(got) != tt.wantLen {
				t.Errorf("parseResolvSearchDomains(%q) len = %d, want %d", tt.input, len(got), tt.wantLen)
			}
		})
	}

	// 3. parseHostAliases field count boundaries
	hostsFieldTests := []struct {
		name    string
		input   string
		wantLen int
	}{
		{"zero_fields", "\n", 0},
		{"one_field_only", "10.0.0.1\n", 0},
		{"two_fields", "10.0.0.1 host1.lan\n", 1},
		{"three_fields", "10.0.0.1 host1.lan host2.lan\n", 1},
	}

	for _, tt := range hostsFieldTests {
		t.Run("hosts_fields_"+tt.name, func(t *testing.T) {
			got := parseHostAliases(strings.NewReader(tt.input))
			if len(got) != tt.wantLen {
				t.Errorf("parseHostAliases(%q) len = %d, want %d", tt.input, len(got), tt.wantLen)
			}
		})
	}
}

// testNetworkEnvT31C7 tests network environment with proxy/credentials in env and negative boundary cases (T3.1.C7).
func testNetworkEnvT31C7(t *testing.T) {
	// 1. Positive: proxy with credentials in env
	credEnv := map[string]string{
		"http_proxy": "http://admin:SecretPass123!@proxy.corp.internal:8080",
		"ALL_PROXY":  "socks5://svc_user:Tok#456@socks.corp.lan:1080",
	}
	results := parseProxyEnvironment(func(k string) string { return credEnv[k] })
	if len(results) != 2 {
		t.Fatalf("expected 2 proxy results with credentials, got %d: %+v", len(results), results)
	}

	r0 := results[0]
	if r0.Protocol != "proxy" || r0.LocalAddr != "http_proxy" {
		t.Errorf("r0 unexpected: %+v", r0)
	}
	if r0.ProcessName != "http://admin:SecretPass123!@proxy.corp.internal:8080" {
		t.Errorf("r0 credential URL mismatch: %q", r0.ProcessName)
	}
	if r0.State != "CONFIGURED" || r0.RiskLevel != "INFO" || r0.IsDangerous {
		t.Errorf("r0 risk fields unexpected: %+v", r0)
	}

	r1 := results[1]
	if r1.Protocol != "proxy" || r1.LocalAddr != "ALL_PROXY" {
		t.Errorf("r1 unexpected: %+v", r1)
	}
	if r1.ProcessName != "socks5://svc_user:Tok#456@socks.corp.lan:1080" {
		t.Errorf("r1 credential URL mismatch: %q", r1.ProcessName)
	}

	// 2. Negative Boundary: deduplication when lower and uppercase have identical value
	dupEnv := map[string]string{
		"http_proxy": "http://10.10.0.1:8080",
		"HTTP_PROXY": "http://10.10.0.1:8080",
		"all_proxy":  "socks5://10.10.0.2:1080",
		"ALL_PROXY":  "socks5://10.10.0.2:1080",
	}
	dupResults := parseProxyEnvironment(func(k string) string { return dupEnv[k] })
	if len(dupResults) != 2 {
		t.Fatalf("expected 2 deduplicated results, got %d: %+v", len(dupResults), dupResults)
	}

	// 3. Negative Boundary: empty values and non-proxy variables
	emptyAndNoiseEnv := map[string]string{
		"http_proxy":   "",
		"https_proxy":  "",
		"PROXY":        "http://noise.lan:8080",
		"CUSTOM_PROXY": "http://noise2.lan:8080",
		"USER":         "root",
		"TOKEN":        "secret",
	}
	noiseResults := parseProxyEnvironment(func(k string) string { return emptyAndNoiseEnv[k] })
	if len(noiseResults) != 0 {
		t.Fatalf("expected 0 results for empty/noise env, got %d: %+v", len(noiseResults), noiseResults)
	}

	// 4. Negative Boundary: nil safety
	if got := parseProxyEnvironment(nil); len(got) != 0 {
		t.Errorf("parseProxyEnvironment(nil) expected empty, got %d", len(got))
	}
	if got := parseHostAliases(nil); len(got) != 0 {
		t.Errorf("parseHostAliases(nil) expected empty, got %d", len(got))
	}
	if got := parseResolvSearchDomains(nil); len(got) != 0 {
		t.Errorf("parseResolvSearchDomains(nil) expected empty, got %d", len(got))
	}

	// 5. Missing / non-existent file path handling
	if got := scanHostsFile("/path/does/not/exist/hosts"); len(got) != 0 {
		t.Errorf("scanHostsFile(missing) expected empty, got %d", len(got))
	}
	if got := scanResolvConf("/path/does/not/exist/resolv.conf"); len(got) != 0 {
		t.Errorf("scanResolvConf(missing) expected empty, got %d", len(got))
	}
}

// TestParseProcNetLine verifies /proc/net line parsing across IPv4, IPv6, states, malformed, and truncated inputs (T3.0.1, T3.0.3, T3.1.A2).
func TestParseProcNetLine(t *testing.T) {
	tests := []struct {
		name       string
		line       string
		protocol   string
		wantOK     bool
		wantLocal  string
		wantPort   int
		wantRemote string
		wantRPort  int
		wantState  string
		wantUID    int
		wantInode  string
	}{
		{
			name:       "ipv4_localhost_mysql",
			line:       "   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1",
			protocol:   "tcp",
			wantOK:     true,
			wantLocal:  "127.0.0.1",
			wantPort:   3306,
			wantRemote: "0.0.0.0",
			wantRPort:  0,
			wantState:  "LISTEN",
			wantUID:    0,
			wantInode:  "1001",
		},
		{
			name:       "ipv4_all_interfaces_redis",
			line:       "   1: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 9999 1",
			protocol:   "tcp",
			wantOK:     true,
			wantLocal:  "0.0.0.0",
			wantPort:   6379,
			wantRemote: "0.0.0.0",
			wantRPort:  0,
			wantState:  "LISTEN",
			wantUID:    1000,
			wantInode:  "9999",
		},
		{
			name:       "ipv6_all_interfaces",
			line:       "   2: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1",
			protocol:   "tcp6",
			wantOK:     true,
			wantLocal:  "::",
			wantPort:   8080,
			wantRemote: "::",
			wantRPort:  0,
			wantState:  "LISTEN",
			wantUID:    0,
			wantInode:  "2001",
		},
		{
			name:       "ipv6_localhost",
			line:       "   3: 00000000000000000000000000000001:0CEA 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1",
			protocol:   "tcp6",
			wantOK:     true,
			wantLocal:  "::1",
			wantPort:   3306,
			wantRemote: "::",
			wantRPort:  0,
			wantState:  "LISTEN",
			wantUID:    0,
			wantInode:  "2002",
		},
		{
			name:       "time_wait_state_06",
			line:       "   4: 0100007F:0CEA 0100007F:1234 06 00000000:00000000 00:00000000 00000000     0        0 2004 1",
			protocol:   "tcp",
			wantOK:     true,
			wantLocal:  "127.0.0.1",
			wantPort:   3306,
			wantRemote: "127.0.0.1",
			wantRPort:  4660,
			wantState:  "TIME_WAIT",
			wantUID:    0,
			wantInode:  "2004",
		},
		{
			name:       "malformed_hex",
			line:       "   5: ZZZZZZZZ:GGGG 00000000:0000 ZZ 00000000:00000000 00:00000000 00000000   abc        0 3001 1",
			protocol:   "tcp",
			wantOK:     true,
			wantLocal:  "<nil>",
			wantPort:   0,
			wantRemote: "0.0.0.0",
			wantRPort:  0,
			wantState:  "UNKNOWN",
			wantUID:    0,
			wantInode:  "3001",
		},
		{
			name:     "truncated_under_10_fields",
			line:     "   6: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0",
			protocol: "tcp",
			wantOK:   false,
		},
		{
			name:     "empty_line",
			line:     "",
			protocol: "tcp",
			wantOK:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseProcNetLine(tc.line, tc.protocol)
			if ok != tc.wantOK {
				t.Fatalf("parseProcNetLine ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if got.localIP != tc.wantLocal || got.localPort != tc.wantPort {
				t.Errorf("local = %s:%d, want %s:%d", got.localIP, got.localPort, tc.wantLocal, tc.wantPort)
			}
			if got.remoteIP != tc.wantRemote || got.remotePort != tc.wantRPort {
				t.Errorf("remote = %s:%d, want %s:%d", got.remoteIP, got.remotePort, tc.wantRemote, tc.wantRPort)
			}
			if got.state != tc.wantState || got.uid != tc.wantUID || got.inode != tc.wantInode {
				t.Errorf("state/uid/inode = %q/%d/%q, want %q/%d/%q", got.state, got.uid, got.inode, tc.wantState, tc.wantUID, tc.wantInode)
			}
		})
	}
}

// TestGradeNetConnectionRisk verifies all branches of the three-layer risk grading matrix (T3.0.4, T3.1.A2).
func TestGradeNetConnectionRisk(t *testing.T) {
	tests := []struct {
		name         string
		baseRisk     string
		svcName      string
		uid          int
		isExposedAll bool
		isLocalhost  bool
		wantRisk     string
		wantReason   string
		wantOK       bool
	}{
		{
			name:        "critical_localhost",
			baseRisk:    "CRITICAL",
			svcName:     "MySQL",
			uid:         0,
			isLocalhost: true,
			wantRisk:    "CRITICAL",
			wantReason:  "LPE Gold Mine: MySQL on localhost contains credentials or exploitable logic.",
			wantOK:      true,
		},
		{
			name:         "critical_exposed",
			baseRisk:     "CRITICAL",
			svcName:      "Redis",
			uid:          0,
			isExposedAll: true,
			wantRisk:     "CRITICAL",
			wantReason:   "EXPOSED LPE Gold Mine: Redis exposed on all interfaces — credentials or exploitable logic accessible from network.",
			wantOK:       true,
		},
		{
			name:         "high_exposed_promotes_to_critical",
			baseRisk:     "HIGH",
			svcName:      "NFS",
			uid:          0,
			isExposedAll: true,
			wantRisk:     "CRITICAL",
			wantReason:   "High-risk service (NFS) exposed on all interfaces — direct attack surface from network.",
			wantOK:       true,
		},
		{
			name:        "high_local",
			baseRisk:    "HIGH",
			svcName:     "FTP",
			uid:         0,
			isLocalhost: true,
			wantRisk:    "HIGH",
			wantReason:  "High-risk service (FTP) listening locally.",
			wantOK:      true,
		},
		{
			name:         "medium_root_exposed_promotes_to_high",
			baseRisk:     "MEDIUM",
			svcName:      "HTTP Proxy/App",
			uid:          0,
			isExposedAll: true,
			wantRisk:     "HIGH",
			wantReason:   "Root-owned service (HTTP Proxy/App) exposed on all interfaces — misconfig may enable lateral movement.",
			wantOK:       true,
		},
		{
			name:        "medium_root_localhost",
			baseRisk:    "MEDIUM",
			svcName:     "",
			uid:         0,
			isLocalhost: true,
			wantRisk:    "MEDIUM",
			wantReason:  "Root-owned  on localhost — check for local exploitation or credential exposure.",
			wantOK:      true,
		},
		{
			name:         "medium_non_root",
			baseRisk:     "MEDIUM",
			svcName:      "Web App",
			uid:          1000,
			isExposedAll: true,
			wantRisk:     "MEDIUM",
			wantReason:   "Service (Web App) listening — review configuration.",
			wantOK:       true,
		},
		{
			name:         "info_unknown_root_exposed",
			baseRisk:     "INFO",
			svcName:      "",
			uid:          0,
			isExposedAll: true,
			wantRisk:     "MEDIUM",
			wantReason:   "Unknown root service exposed on all interfaces — review manually.",
			wantOK:       true,
		},
		{
			name:        "info_unknown_root_localhost",
			baseRisk:    "INFO",
			svcName:     "",
			uid:         0,
			isLocalhost: true,
			wantRisk:    "MEDIUM",
			wantReason:  "Unknown root service on localhost — review manually.",
			wantOK:      true,
		},
		{
			name:         "info_unknown_non_root_skipped",
			baseRisk:     "INFO",
			svcName:      "",
			uid:          1000,
			isExposedAll: true,
			wantOK:       false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotRisk, gotReason, gotOK := gradeNetConnectionRisk(tc.baseRisk, tc.svcName, tc.uid, tc.isExposedAll, tc.isLocalhost)
			if gotOK != tc.wantOK {
				t.Fatalf("ok = %v, want %v", gotOK, tc.wantOK)
			}
			if !gotOK {
				return
			}
			if gotRisk != tc.wantRisk {
				t.Errorf("finalRisk = %q, want %q", gotRisk, tc.wantRisk)
			}
			if gotReason != tc.wantReason {
				t.Errorf("reason = %q, want %q", gotReason, tc.wantReason)
			}
		})
	}
}

// TestParseProcNetReader verifies streaming reader boundaries, filtering, and IPv6 handling (T3.0.1-T3.0.4, T3.1.A2).
func TestParseProcNetReader(t *testing.T) {
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

	t.Run("nil_reader", func(t *testing.T) {
		if got := parseProcNetReader(nil, "tcp", nil); len(got) != 0 {
			t.Fatalf("expected 0 results for nil reader, got %d", len(got))
		}
	})

	t.Run("empty_and_header_only", func(t *testing.T) {
		if got := parseProcNetReader(strings.NewReader(""), "tcp", nil); len(got) != 0 {
			t.Errorf("expected 0 results for empty reader, got %d", len(got))
		}
		if got := parseProcNetReader(strings.NewReader(header), "tcp", nil); len(got) != 0 {
			t.Errorf("expected 0 results for header-only reader, got %d", len(got))
		}
	})

	t.Run("crlf_oversized_and_non_utf8", func(t *testing.T) {
		hugeLine := strings.Repeat("A", 75*1024) + "\n"
		dirtyLine := "\x00\xff\xfe\x01\x02\x03\n"
		mysqlCRLF := "   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1\r\n"
		got := parseProcNetReader(strings.NewReader(header+hugeLine+dirtyLine+mysqlCRLF), "tcp", map[string]socketProcessInfo{
			"1001": {Name: "mysqld", PID: 4242},
		})
		if len(got) != 1 {
			t.Fatalf("expected 1 result, got %d: %+v", len(got), got)
		}
		if got[0].LocalPort != 3306 || got[0].ProcessName != "mysqld" || got[0].RiskLevel != "CRITICAL" {
			t.Errorf("unexpected result: %+v", got[0])
		}
	})

	t.Run("filtered_ports_and_ephemeral", func(t *testing.T) {
		body := strings.Join([]string{
			// ESTABLISHED ephemeral port 40000 (0x9C40) -> skipped
			"   0: 0100007F:9C40 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 2001 1",
			// Benign ports 22, 80, 443 -> skipped
			"   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1",
			"   2: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2003 1",
			"   3: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2004 1",
			// Exposed 0.0.0.0 on port >= 32768 (0x8000) -> skipped
			"   4: 00000000:8000 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2005 1",
			"",
		}, "\n")
		if got := parseProcNetReader(strings.NewReader(header+body), "tcp", nil); len(got) != 0 {
			t.Fatalf("expected 0 results for filtered ports, got %d: %+v", len(got), got)
		}
	})

	t.Run("ipv6_listener", func(t *testing.T) {
		line := "   0: 00000000000000000000000000000000:18EB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3001 1\n"
		got := parseProcNetReader(strings.NewReader(header+line), "tcp6", nil)
		if len(got) != 1 {
			t.Fatalf("expected 1 ipv6 result, got %d: %+v", len(got), got)
		}
		if got[0].Protocol != "tcp6" || got[0].LocalAddr != "::" || got[0].LocalPort != 6379 {
			t.Errorf("unexpected ipv6 address/port: %+v", got[0])
		}
		if got[0].RiskLevel != "CRITICAL" || !got[0].IsDangerous || got[0].ProcessName != "unknown (likely: Redis)" {
			t.Errorf("unexpected ipv6 grading: %+v", got[0])
		}
	})

	t.Run("loopback_dns_stub_negative_and_listeners_positive", func(t *testing.T) {
		// Negative boundary: loopback DNS stub resolvers (127.0.0.53:53, 127.0.0.1:53, ::1:53) must be skipped
		negV4 := strings.Join([]string{
			// 127.0.0.53:53 (3500007F:0035), LISTEN, uid 0
			"   0: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4001 1",
			// 127.0.0.1:53 (0100007F:0035), LISTEN, uid 0
			"   1: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4002 1",
			"",
		}, "\n")
		if got := parseProcNetReader(strings.NewReader(header+negV4), "tcp", nil); len(got) != 0 {
			t.Fatalf("expected 0 results for IPv4 loopback DNS stub listeners, got %d: %+v", len(got), got)
		}

		negV6 := "   0: 00000000000000000000000000000001:0035 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4003 1\n"
		if got := parseProcNetReader(strings.NewReader(header+negV6), "tcp6", nil); len(got) != 0 {
			t.Fatalf("expected 0 results for IPv6 ::1:53 DNS stub listener, got %d: %+v", len(got), got)
		}

		// Positive boundary: 127.0.0.1:8080, 0.0.0.0:4444, 0.0.0.0:53, and 127.0.0.53:3306 remain flagged
		posV4 := strings.Join([]string{
			// 127.0.0.1:8080 (0100007F:1F90), LISTEN, uid 0 -> MEDIUM
			"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4004 1",
			// 0.0.0.0:4444 (00000000:115C), LISTEN, uid 0 -> HIGH
			"   1: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4005 1",
			// 0.0.0.0:53 (00000000:0035), LISTEN, uid 0 -> HIGH (exposed DNS is still flagged)
			"   2: 00000000:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4006 1",
			// 127.0.0.53:3306 (3500007F:0CEA), LISTEN, uid 0 -> CRITICAL with localhost reason
			"   3: 3500007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4007 1",
			"",
		}, "\n")
		got := parseProcNetReader(strings.NewReader(header+posV4), "tcp", nil)
		if len(got) != 4 {
			t.Fatalf("expected 4 positive listener findings, got %d: %+v", len(got), got)
		}
		if got[0].LocalAddr != "127.0.0.1" || got[0].LocalPort != 8080 || got[0].RiskLevel != "MEDIUM" {
			t.Errorf("unexpected 127.0.0.1:8080 finding: %+v", got[0])
		}
		if got[1].LocalAddr != "0.0.0.0" || got[1].LocalPort != 4444 || got[1].RiskLevel != "HIGH" || !got[1].IsDangerous {
			t.Errorf("unexpected 0.0.0.0:4444 finding: %+v", got[1])
		}
		if got[2].LocalAddr != "0.0.0.0" || got[2].LocalPort != 53 || got[2].RiskLevel != "HIGH" || !got[2].IsDangerous {
			t.Errorf("unexpected 0.0.0.0:53 finding: %+v", got[2])
		}
		if got[3].LocalAddr != "127.0.0.53" || got[3].LocalPort != 3306 || got[3].RiskLevel != "CRITICAL" || !strings.Contains(got[3].Reason, "on localhost") {
			t.Errorf("unexpected 127.0.0.53:3306 finding: %+v", got[3])
		}
	})
}

// TestNetworkInternalE2E verifies scanNetworkEnvironmentInternal and scanNetworkConnectionsInternal
// end-to-end using pure temp-dir fixtures without touching host /proc or /etc.
func TestNetworkInternalE2E(t *testing.T) {
	t.Run("scanNetworkEnvironmentInternal_positive_and_negative", func(t *testing.T) {
		tmpDir := t.TempDir()
		hostsPath := filepath.Join(tmpDir, "hosts")
		resolvPath := filepath.Join(tmpDir, "resolv.conf")

		hostsContent := "127.0.0.1 localhost\n::1 localhost\n10.10.10.5 db.internal\n"
		if err := os.WriteFile(hostsPath, []byte(hostsContent), 0644); err != nil {
			t.Fatalf("write hosts: %v", err)
		}
		resolvContent := "nameserver 8.8.8.8\ndomain local\nsearch corp.internal\n"
		if err := os.WriteFile(resolvPath, []byte(resolvContent), 0644); err != nil {
			t.Fatalf("write resolv.conf: %v", err)
		}

		getenv := func(k string) string {
			switch k {
			case "http_proxy", "HTTP_PROXY":
				return "http://10.0.0.1:3128"
			default:
				return ""
			}
		}

		got := scanNetworkEnvironmentInternal(getenv, hostsPath, resolvPath)
		if len(got) != 3 {
			t.Fatalf("expected 3 env findings (1 deduped proxy, 1 hosts, 1 dns-search), got %d: %+v", len(got), got)
		}
		if got[0].Protocol != "proxy" || got[0].ProcessName != "http://10.0.0.1:3128" {
			t.Errorf("unexpected proxy finding: %+v", got[0])
		}
		if got[1].Protocol != "hosts" || got[1].LocalAddr != "10.10.10.5" || got[1].ProcessName != "db.internal" {
			t.Errorf("unexpected hosts finding: %+v", got[1])
		}
		if got[2].Protocol != "dns-search" || got[2].ProcessName != "corp.internal" {
			t.Errorf("unexpected dns-search finding: %+v", got[2])
		}

		// Negative boundary: benign/loopback/missing
		benignHosts := filepath.Join(tmpDir, "hosts_benign")
		benignResolv := filepath.Join(tmpDir, "resolv_benign")
		if err := os.WriteFile(benignHosts, []byte("# comment\n127.0.0.1 localhost\n::1 ip6-localhost\n"), 0644); err != nil {
			t.Fatalf("write benign hosts: %v", err)
		}
		if err := os.WriteFile(benignResolv, []byte("nameserver 1.1.1.1\ndomain local\n"), 0644); err != nil {
			t.Fatalf("write benign resolv: %v", err)
		}
		neg := scanNetworkEnvironmentInternal(func(string) string { return "" }, benignHosts, benignResolv)
		if len(neg) != 0 {
			t.Errorf("expected 0 findings for benign env/hosts/resolv, got %d: %+v", len(neg), neg)
		}
	})

	t.Run("scanNetworkConnectionsInternal_e2e_procRoot", func(t *testing.T) {
		tmpDir := t.TempDir()
		procRoot := filepath.Join(tmpDir, "proc")
		fdDir := filepath.Join(procRoot, "4242", "fd")
		if err := os.MkdirAll(fdDir, 0755); err != nil {
			t.Fatalf("mkdir fdDir: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(procRoot, "notapid", "fd"), 0755); err != nil {
			t.Fatalf("mkdir notapid: %v", err)
		}
		if err := os.WriteFile(filepath.Join(procRoot, "4242", "comm"), []byte("mysqld\n"), 0644); err != nil {
			t.Fatalf("write comm: %v", err)
		}
		if err := os.Symlink("socket:[1001]", filepath.Join(fdDir, "3")); err != nil {
			t.Fatalf("symlink socket inode: %v", err)
		}

		tcpFile := filepath.Join(tmpDir, "tcp")
		if err := os.WriteFile(tcpFile, []byte(samplePositiveTCPContent()), 0644); err != nil {
			t.Fatalf("write tcpFile: %v", err)
		}
		hostsPath := filepath.Join(tmpDir, "hosts")
		if err := os.WriteFile(hostsPath, []byte("10.0.0.9 vault.internal\n"), 0644); err != nil {
			t.Fatalf("write hostsPath: %v", err)
		}
		resolvPath := filepath.Join(tmpDir, "resolv.conf")
		if err := os.WriteFile(resolvPath, []byte("search prod.internal\n"), 0644); err != nil {
			t.Fatalf("write resolvPath: %v", err)
		}
		getenv := func(k string) string {
			if k == "https_proxy" {
				return "http://proxy.internal:8080"
			}
			return ""
		}

		got, err := scanNetworkConnectionsInternal(
			[]netFileTarget{{path: tcpFile, protocol: "tcp"}},
			procRoot,
			getenv,
			hostsPath,
			resolvPath,
		)
		if err != nil {
			t.Fatalf("scanNetworkConnectionsInternal returned error: %v", err)
		}
		if len(got) != 8 {
			t.Fatalf("expected 8 results (5 tcp + 3 env), got %d: %+v", len(got), got)
		}
		if got[0].LocalPort != 3306 || got[0].ProcessName != "mysqld" || got[0].PID != 4242 || got[0].RiskLevel != "CRITICAL" {
			t.Errorf("expected inode 1001 resolved from procRoot to mysqld (PID 4242), got %+v", got[0])
		}

		// Negative boundary: missing files, empty procRoot, nil getenv
		neg, err := scanNetworkConnectionsInternal(
			[]netFileTarget{{path: filepath.Join(tmpDir, "missing_tcp"), protocol: "tcp"}},
			filepath.Join(tmpDir, "missing_proc"),
			nil,
			filepath.Join(tmpDir, "missing_hosts"),
			filepath.Join(tmpDir, "missing_resolv"),
		)
		if err != nil {
			t.Fatalf("unexpected error on missing inputs: %v", err)
		}
		if len(neg) != 0 {
			t.Errorf("expected 0 results for missing inputs, got %d: %+v", len(neg), neg)
		}
	})
}
