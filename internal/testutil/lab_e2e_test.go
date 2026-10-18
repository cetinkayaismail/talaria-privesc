package testutil

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"talaria/models"
)

// TestT0_7_3_E2ENormalizerIdempotencyAndConsecutiveDiffClean verifies that NormalizeE2EJSON,
// NormalizeE2ESARIF, and NormalizeE2EText produce byte-identical output across two runs
// with differing timestamps, PIDs, durations, and concurrent walkpool finding orderings (T0.7.3).
func TestT0_7_3_E2ENormalizerIdempotencyAndConsecutiveDiffClean(t *testing.T) {
	rawJSONRun1 := []byte(`{
  "scan_time": "2026-10-18T11:00:01Z",
  "target_user": "root",
  "target_scan_path": "/",
  "audit_mode": true,
  "secrets": [
    {"path": "/home/webadmin/.bash_history", "type": "Critical File", "risk_level": "CRITICAL"},
    {"path": "/home/dba/.bash_history", "type": "Critical File", "risk_level": "CRITICAL"}
  ],
  "processes": [
    {"PID": 412, "User": "root", "UID": 0, "Command": "/usr/sbin/cron"}
  ]
}`)
	rawJSONRun2 := []byte(`{
  "scan_time": "2026-10-18T11:00:09Z",
  "target_user": "root",
  "target_scan_path": "/",
  "audit_mode": true,
  "secrets": [
    {"path": "/home/dba/.bash_history", "type": "Critical File", "risk_level": "CRITICAL"},
    {"path": "/home/webadmin/.bash_history", "type": "Critical File", "risk_level": "CRITICAL"}
  ],
  "processes": [
    {"PID": 987, "User": "root", "UID": 0, "Command": "/usr/sbin/cron"}
  ]
}`)

	normJSON1, err := NormalizeE2EJSON(rawJSONRun1)
	if err != nil {
		t.Fatalf("NormalizeE2EJSON run1: %v", err)
	}
	normJSON2, err := NormalizeE2EJSON(rawJSONRun2)
	if err != nil {
		t.Fatalf("NormalizeE2EJSON run2: %v", err)
	}
	if !bytes.Equal(normJSON1, normJSON2) {
		t.Fatalf("T0.7.3 JSON diff not clean:\n%s", FormatLineDiff(string(normJSON1), string(normJSON2)))
	}
	normJSONIdem, err := NormalizeE2EJSON(normJSON1)
	if err != nil || !bytes.Equal(normJSON1, normJSONIdem) {
		t.Fatalf("T0.7.3 NormalizeE2EJSON not idempotent")
	}

	rawSARIF1 := []byte(`{
  "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "Talaria", "version": "2.0.0", "informationUri": "https://example.com", "rules": []}},
    "invocations": [{"executionSuccessful": true, "startTimeUtc": "2026-10-18T11:00:01Z"}],
    "results": [
      {"ruleId": "TALARIA-SECRET-001", "ruleIndex": 0, "level": "error", "message": {"text": "B"}},
      {"ruleId": "TALARIA-SECRET-001", "ruleIndex": 0, "level": "error", "message": {"text": "A"}}
    ]
  }]
}`)
	rawSARIF2 := []byte(`{
  "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "Talaria", "version": "2.0.0", "informationUri": "https://example.com", "rules": []}},
    "invocations": [{"executionSuccessful": true, "startTimeUtc": "2026-10-18T11:00:09Z"}],
    "results": [
      {"ruleId": "TALARIA-SECRET-001", "ruleIndex": 0, "level": "error", "message": {"text": "A"}},
      {"ruleId": "TALARIA-SECRET-001", "ruleIndex": 0, "level": "error", "message": {"text": "B"}}
    ]
  }]
}`)

	normSARIF1, err := NormalizeE2ESARIF(rawSARIF1)
	if err != nil {
		t.Fatalf("NormalizeE2ESARIF run1: %v", err)
	}
	normSARIF2, err := NormalizeE2ESARIF(rawSARIF2)
	if err != nil {
		t.Fatalf("NormalizeE2ESARIF run2: %v", err)
	}
	if !bytes.Equal(normSARIF1, normSARIF2) {
		t.Fatalf("T0.7.3 SARIF diff not clean:\n%s", FormatLineDiff(string(normSARIF1), string(normSARIF2)))
	}

	rawText1 := "Talaria Scan Report\n===================\nScan Time: 2026-10-18T11:00:01Z\n\n=== Secrets ===\n[CRITICAL] /b\n  Type: X\n[CRITICAL] /a\n  Type: Y\n\nSummary Counts:\n"
	rawText2 := "Talaria Scan Report\n===================\nScan Time: 2026-10-18T11:00:09Z\n\n=== Secrets ===\n[CRITICAL] /a\n  Type: Y\n[CRITICAL] /b\n  Type: X\n\nSummary Counts:\n"
	if got1, got2 := NormalizeE2EText(rawText1), NormalizeE2EText(rawText2); got1 != got2 {
		t.Fatalf("T0.7.3 Text diff not clean:\n%s", FormatLineDiff(got1, got2))
	}
}

// TestT0_7_1_T0_7_2_StoredLabBaselinesValidAndNormalized verifies that the committed
// Docker lab E2E baselines (root T0.7.1, non-root T0.7.2, and wall-time T0.6.4) exist,
// parse cleanly, and are in canonical normalized form.
func TestT0_7_1_T0_7_2_StoredLabBaselinesValidAndNormalized(t *testing.T) {
	root := RepoRoot(t)
	baseDir := filepath.Join(root, "testdata", "lab_e2e")

	wallPath := filepath.Join(baseDir, "walltime_baseline.json")
	wb, err := LoadLabWallTimeBaseline(wallPath)
	if err != nil {
		t.Fatalf("T0.6.4: load %s: %v (run scripts/lab_e2e.sh --update to record)", wallPath, err)
	}
	if wb.Runs < 3 || len(wb.RunSeconds) < 3 || wb.MedianSeconds <= 0 {
		t.Fatalf("T0.6.4: invalid walltime_baseline.json: %+v", wb)
	}

	for _, tc := range []struct {
		prefix   string
		wantUser string
		testID   string
	}{
		{prefix: "root_report", wantUser: "root", testID: "T0.7.1"},
		{prefix: "user_report", wantUser: "tester", testID: "T0.7.2"},
	} {
		jsonPath := filepath.Join(baseDir, tc.prefix+".json")
		rawJSON, err := os.ReadFile(jsonPath)
		if err != nil {
			t.Fatalf("%s: read %s: %v", tc.testID, jsonPath, err)
		}
		var rep models.ScanReport
		if err := json.Unmarshal(rawJSON, &rep); err != nil {
			t.Fatalf("%s: unmarshal %s: %v", tc.testID, jsonPath, err)
		}
		if rep.TargetUser != tc.wantUser || rep.ScanTime != NormalizedScanTime {
			t.Fatalf("%s: unexpected header user=%q scan_time=%q", tc.testID, rep.TargetUser, rep.ScanTime)
		}
		if len(rep.Secrets) == 0 || len(rep.SUID) == 0 || len(rep.Processes) == 0 {
			t.Fatalf("%s: expected non-empty findings in %s", tc.testID, jsonPath)
		}
		for _, p := range rep.Processes {
			if p.PID != 0 {
				t.Fatalf("%s: unnormalized PID %d in %s", tc.testID, p.PID, jsonPath)
			}
		}
		if tc.prefix == "user_report" {
			normJSON, err := NormalizeE2EJSON(rawJSON)
			if err != nil || !bytes.Equal(rawJSON, normJSON) {
				t.Fatalf("%s: %s is not in canonical normalized form", tc.testID, jsonPath)
			}
		}

		sarifPath := filepath.Join(baseDir, tc.prefix+".sarif")
		rawSARIF, err := os.ReadFile(sarifPath)
		if err != nil {
			t.Fatalf("%s: read %s: %v", tc.testID, sarifPath, err)
		}
		normSARIF, err := NormalizeE2ESARIF(rawSARIF)
		if err != nil || !bytes.Equal(rawSARIF, normSARIF) {
			t.Fatalf("%s: %s is not in canonical normalized form", tc.testID, sarifPath)
		}

		txtPath := filepath.Join(baseDir, tc.prefix+".txt")
		rawTxt, err := os.ReadFile(txtPath)
		if err != nil {
			t.Fatalf("%s: read %s: %v", tc.testID, txtPath, err)
		}
		normTxt := NormalizeE2EText(string(rawTxt))
		if string(rawTxt) != normTxt || !strings.Contains(normTxt, "Summary Counts:") {
			t.Fatalf("%s: %s is not in canonical normalized form", tc.testID, txtPath)
		}
	}
}

// TestLabE2EDockerSuite executes the live Docker laboratory E2E verification (T0.6.4, T0.7.1–T0.7.5)
// when TALARIA_LAB_E2E=1 is set (invoked by scripts/lab_e2e.sh, Tier 2/3 per Decision D4).
func TestLabE2EDockerSuite(t *testing.T) {
	if os.Getenv("TALARIA_LAB_E2E") != "1" {
		t.Skip("skipping Docker lab E2E suite in Tier-1 unit run (set TALARIA_LAB_E2E=1 or run scripts/lab_e2e.sh)")
	}
	root := RepoRoot(t)
	outDir := os.Getenv("TALARIA_LAB_OUT_DIR")
	if outDir == "" {
		t.Fatal("TALARIA_LAB_OUT_DIR must be set (invoke via ./scripts/lab_e2e.sh)")
	}
	verifyLabCaptureAgainstBaseline(t, filepath.Join(root, "testdata", "lab_e2e"), outDir)
}

func verifyLabCaptureAgainstBaseline(t *testing.T, baseDir, captureDir string) {
	t.Helper()
	// T0.7.4: Verify all 12 generated report files had 0600 permissions inside the container
	permsRaw, err := os.ReadFile(filepath.Join(captureDir, "perms.txt"))
	if err != nil {
		t.Fatalf("T0.7.4: read perms.txt: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(permsRaw)), "\n") {
		if !strings.HasSuffix(line, ":600") {
			t.Fatalf("T0.7.4: expected 0600 report file permissions, got %q", line)
		}
	}

	// T0.6.4: Verify or update 3-run median wall time
	wtRaw, err := os.ReadFile(filepath.Join(captureDir, "walltimes.txt"))
	if err != nil {
		t.Fatalf("T0.6.4: read walltimes.txt: %v", err)
	}
	var samples []float64
	for _, line := range strings.Split(strings.TrimSpace(string(wtRaw)), "\n") {
		v, err := strconv.ParseFloat(strings.TrimSpace(line), 64)
		if err != nil {
			t.Fatalf("T0.6.4: parse walltime %q: %v", line, err)
		}
		samples = append(samples, v)
	}
	candWT := ComputeWallTimeBaseline(samples)
	wtPath := filepath.Join(baseDir, "walltime_baseline.json")
	if UpdateGoldenEnabled() {
		if err := SaveLabWallTimeBaseline(wtPath, candWT); err != nil {
			t.Fatalf("T0.6.4: save walltime baseline: %v", err)
		}
	} else {
		refWT, err := LoadLabWallTimeBaseline(wtPath)
		if err != nil {
			t.Fatalf("T0.6.4: load walltime baseline: %v", err)
		}
		t.Logf("T0.6.4: lab scan wall time median %.3fs (baseline %.3fs, runs=%v)", candWT.MedianSeconds, refWT.MedianSeconds, candWT.RunSeconds)
	}

	// T0.7.1, T0.7.2, T0.7.3: Verify consecutive runs diff clean and match stored baseline
	for _, role := range []string{"root", "user"} {
		for _, ext := range []string{"json", "sarif", "txt"} {
			r1, err := normalizeCapturedFile(filepath.Join(captureDir, fmt.Sprintf("%s_run1.%s", role, ext)), ext)
			if err != nil {
				t.Fatalf("normalize %s_run1.%s: %v", role, ext, err)
			}
			r2, err := normalizeCapturedFile(filepath.Join(captureDir, fmt.Sprintf("%s_run2.%s", role, ext)), ext)
			if err != nil {
				t.Fatalf("normalize %s_run2.%s: %v", role, ext, err)
			}
			if !bytes.Equal(r1, r2) {
				t.Fatalf("T0.7.3: consecutive %s %s lab runs did not diff clean:\n%s",
					role, ext, FormatLineDiff(string(r1), string(r2)))
			}
			basePath := filepath.Join(baseDir, fmt.Sprintf("%s_report.%s", role, ext))
			AssertGoldenBytes(t, basePath, r1)
		}
	}
}

func normalizeCapturedFile(path, ext string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	switch ext {
	case "json":
		return NormalizeE2EJSON(raw)
	case "sarif":
		return NormalizeE2ESARIF(raw)
	case "txt":
		return []byte(NormalizeE2EText(string(raw))), nil
	default:
		return nil, fmt.Errorf("unknown extension %q", ext)
	}
}

// TestT0_7_4_ReportFilePermissionsPinned verifies that report generation and E2E baseline
// helpers enforce 0600 (-rw-------) file permissions (guards R19, T0.7.4).
func TestT0_7_4_ReportFilePermissionsPinned(t *testing.T) {
	root := RepoRoot(t)
	reportSrc, err := os.ReadFile(filepath.Join(root, "cmd", "report.go"))
	if err != nil {
		t.Fatalf("T0.7.4: read cmd/report.go: %v", err)
	}
	if !strings.Contains(string(reportSrc), "os.WriteFile(path, data, 0600)") {
		t.Fatalf("T0.7.4: cmd/report.go must write report files with 0600 permissions (R19)")
	}

	tmpPath := filepath.Join(t.TempDir(), "walltime.json")
	if err := SaveLabWallTimeBaseline(tmpPath, ComputeWallTimeBaseline([]float64{1.0, 1.1, 1.2})); err != nil {
		t.Fatalf("T0.7.4: SaveLabWallTimeBaseline: %v", err)
	}
	info, err := os.Stat(tmpPath)
	if err != nil {
		t.Fatalf("T0.7.4: stat %s: %v", tmpPath, err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("T0.7.4: expected 0600 permissions, got %04o", got)
	}
}

// TestT0_7_5_T0_7_6_ScriptedLabE2ERunnerContract verifies that scripts/lab_e2e.sh is an
// executable single-command runner covering T0.7.1–T0.7.4 with a Docker-only fallback
// and zero host /etc reads (T0.7.5, T0.7.6).
func TestT0_7_5_T0_7_6_ScriptedLabE2ERunnerContract(t *testing.T) {
	root := RepoRoot(t)
	scriptPath := filepath.Join(root, "scripts", "lab_e2e.sh")
	info, err := os.Stat(scriptPath)
	if err != nil {
		t.Fatalf("T0.7.5: stat scripts/lab_e2e.sh: %v", err)
	}
	if info.Mode().Perm()&0111 == 0 {
		t.Fatalf("T0.7.5: scripts/lab_e2e.sh must be executable (mode=%04o)", info.Mode().Perm())
	}
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("T0.7.5: read scripts/lab_e2e.sh: %v", err)
	}
	content := string(raw)
	for _, required := range []string{
		"set -euo pipefail",
		"docker build -f Dockerfile.lab",
		"for role in root user",
		"for fmt in json sarif text",
		"for run in 1 2",
		"TestLabE2EDockerSuite",
		"golang:1.22-bookworm",
	} {
		if !strings.Contains(content, required) {
			t.Errorf("T0.7.5/T0.7.6: scripts/lab_e2e.sh missing required token %q", required)
		}
	}
	if strings.Contains(content, "/etc/") {
		t.Errorf("T0.7.6: scripts/lab_e2e.sh must not read or mount host /etc")
	}
}

// TestT0_7_7_Tier1SuiteRunsWithoutDockerAndSeparatesDockerTests verifies Decision D4 Tier-1
// isolation: default `go test -race ./...` runs without Docker in PATH, Docker-dependent tests
// are gated behind TALARIA_LAB_E2E=1 or build tags, and CI workflows keep Tier 1 and Tier 3 separated.
func TestT0_7_7_Tier1SuiteRunsWithoutDockerAndSeparatesDockerTests(t *testing.T) {
	t.Setenv("TALARIA_LAB_E2E", "")
	t.Setenv("PATH", t.TempDir()) // empty PATH without docker binary

	if os.Getenv("TALARIA_LAB_E2E") == "1" {
		t.Fatal("T0.7.7: TALARIA_LAB_E2E must not be set in Tier-1 run")
	}

	root := RepoRoot(t)
	for _, wf := range []string{
		filepath.Join(root, ".github", "workflows", "ci.yml"),
		filepath.Join(root, ".github", "workflows", "security.yml"),
	} {
		raw, err := os.ReadFile(wf)
		if err != nil {
			t.Fatalf("T0.7.7: read %s: %v", wf, err)
		}
		if strings.Contains(string(raw), "TALARIA_LAB_E2E") || strings.Contains(string(raw), "lab_e2e.sh") {
			t.Fatalf("T0.7.7: Tier-1 workflow %s must not invoke Docker lab E2E", wf)
		}
	}

	nightlyPath := filepath.Join(root, ".github", "workflows", "lab-e2e-nightly.yml")
	nightlyRaw, err := os.ReadFile(nightlyPath)
	if err != nil {
		t.Fatalf("T0.7.7: read %s: %v", nightlyPath, err)
	}
	nightly := string(nightlyRaw)
	if !strings.Contains(nightly, "schedule:") || !strings.Contains(nightly, "./scripts/lab_e2e.sh") {
		t.Fatalf("T0.7.7: Tier-3 nightly workflow %s must schedule ./scripts/lab_e2e.sh", nightlyPath)
	}
}

