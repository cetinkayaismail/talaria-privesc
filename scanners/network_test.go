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
