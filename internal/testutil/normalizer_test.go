package testutil_test

import (
	"encoding/json"
	"strings"
	"testing"

	"talaria/internal/testutil"
	"talaria/scanners"
)

// TestNormalizeTextAndBytes verifies that nondeterministic timestamps, durations,
// hostnames, ephemeral temp roots, and PIDs are scrubbed identically across runs.
func TestNormalizeTextAndBytes(t *testing.T) {
	rawRun1 := strings.Join([]string{
		"Talaria Scan Report",
		"===================",
		"Scan Time: 2026-10-17T15:25:17+03:00",
		"Target: root @ prod-node-01 (/tmp/TestScan12345/001/etc/shadow)",
		"Materialized: /workspace/talaria/.git/talaria-fixture-root-987654/usr/local/bin/find",
		"[HIGH] Process PID: 41892 reading /proc/41892/environ",
		`{"scan_time":"2026-10-17T15:25:17Z","pid":41892}`,
		"=== SCAN SUMMARY [CTF / OFFENSIVE] ===",
		"[✓] Scan completed in 412.89123ms",
		"|   Execution Time    : 412.89123ms                             |",
	}, "\n")

	rawRun2 := strings.Join([]string{
		"Talaria Scan Report",
		"===================",
		"Scan Time: 2026-11-20T09:11:04Z",
		"Target: root @ prod-node-01 (/tmp/TestScan99999/002/etc/shadow)",
		"Materialized: /workspace/talaria/.git/talaria-fixture-root-111222/usr/local/bin/find",
		"[HIGH] Process PID: 7712 reading /proc/7712/environ",
		`{"scan_time":"2026-11-20T09:11:04Z","pid":7712}`,
		"=== SCAN SUMMARY [CTF / OFFENSIVE] ===",
		"[✓] Scan completed in 1.8923411s",
		"|   Execution Time    : 1.8923411s                              |",
	}, "\n")

	opts := testutil.NormalizeOptions{
		Hostnames:     []string{"prod-node-01"},
		NormalizePIDs: true,
	}

	norm1 := testutil.NormalizeText(rawRun1, opts)
	norm2 := testutil.NormalizeText(rawRun2, opts)
	if norm1 != norm2 {
		t.Fatalf("NormalizeText mismatch between runs:\n--- run1 ---\n%s\n--- run2 ---\n%s", norm1, norm2)
	}

	if !strings.Contains(norm1, testutil.NormalizedScanTime) {
		t.Errorf("missing NormalizedScanTime in:\n%s", norm1)
	}
	if !strings.Contains(norm1, testutil.NormalizedHostname) {
		t.Errorf("missing NormalizedHostname in:\n%s", norm1)
	}
	if !strings.Contains(norm1, testutil.NormalizedDuration) {
		t.Errorf("missing NormalizedDuration in:\n%s", norm1)
	}
	if !strings.Contains(norm1, testutil.NormalizedTempRoot+"/etc/shadow") {
		t.Errorf("temp root not normalized in:\n%s", norm1)
	}
	if !strings.Contains(norm1, testutil.NormalizedTempRoot+"/usr/local/bin/find") {
		t.Errorf("materialized root not normalized in:\n%s", norm1)
	}
	if !strings.Contains(norm1, "PID: 0") || !strings.Contains(norm1, "/proc/<PID>/environ") {
		t.Errorf("PID tokens not normalized in:\n%s", norm1)
	}

	bNorm := testutil.NormalizeBytes([]byte(rawRun1), opts)
	if string(bNorm) != norm1 {
		t.Errorf("NormalizeBytes != NormalizeText")
	}
}

// TestNormalizeReport verifies deep-cloning, nil-vs-empty slice preservation,
// custom TempRoots replacement, and PID normalization/sorting on ScanReport.
func TestNormalizeReport(t *testing.T) {
	orig := testutil.NewDeterministicReport()
	orig.ScanTime = "2026-10-17T15:30:00+03:00"
	orig.TargetScanPath = "/custom/temp/root-abc"
	orig.SUID[0].Path = "/custom/temp/root-abc/usr/local/bin/find"
	orig.Processes = []scanners.ProcessResult{
		{PID: 9912, User: "www-data", Command: "/usr/sbin/apache2"},
		{PID: 1402, User: "root", Command: "/custom/temp/root-abc/bin/daemon"},
	}

	opts := testutil.NormalizeOptions{
		TempRoots:     []string{"/custom/temp/root-abc"},
		NormalizePIDs: true,
	}
	norm := testutil.NormalizeReport(orig, opts)

	if orig.ScanTime == testutil.NormalizedScanTime {
		t.Fatal("NormalizeReport mutated input report in place")
	}
	if norm.ScanTime != testutil.NormalizedScanTime {
		t.Errorf("ScanTime = %q; want %q", norm.ScanTime, testutil.NormalizedScanTime)
	}
	if norm.TargetScanPath != testutil.NormalizedTempRoot {
		t.Errorf("TargetScanPath = %q; want %q", norm.TargetScanPath, testutil.NormalizedTempRoot)
	}
	if norm.SUID[0].Path != testutil.NormalizedTempRoot+"/usr/local/bin/find" {
		t.Errorf("SUID[0].Path = %q", norm.SUID[0].Path)
	}
	if norm.Processes[0].User != "root" || norm.Processes[0].PID != 0 {
		t.Errorf("Processes not sorted/normalized: %+v", norm.Processes)
	}

	// Verify nil-slice vs empty-slice semantics and JSON parity are preserved by NormalizeReport.
	nilRep := testutil.NormalizeReport(testutil.NewNilSlicesReport())
	emptyRep := testutil.NormalizeReport(testutil.NewEmptySlicesReport())
	if nilRep.SUID != nil {
		t.Errorf("NormalizeReport turned nil slice into non-nil slice")
	}
	if emptyRep.SUID == nil || len(emptyRep.SUID) != 0 {
		t.Errorf("NormalizeReport lost allocated empty slice")
	}
	nilJSON, _ := json.Marshal(nilRep)
	emptyJSON, _ := json.Marshal(emptyRep)
	if string(nilJSON) != string(emptyJSON) {
		t.Errorf("NormalizeReport broke JSON parity between nil and empty slices:\n%s\nvs\n%s", string(nilJSON), string(emptyJSON))
	}
}
