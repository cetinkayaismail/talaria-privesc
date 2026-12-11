package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// withMockProcSnapshot deterministically injects synthetic process snapshot entries for testing.
func withMockProcSnapshot(t *testing.T, entries []ProcProcessEntry) {
	t.Helper()
	procSnapMu.Lock()
	origSnap := cachedSnapshot
	origTTL := snapshotTTL
	snapshotTTL = time.Hour
	byPID := make(map[int]*ProcProcessEntry, len(entries))
	for i := range entries {
		byPID[entries[i].PID] = &entries[i]
	}
	cachedSnapshot = &ProcSnapshot{
		CapturedAt: time.Now(),
		Processes:  entries,
		ByPID:      byPID,
		InodeMap:   make(map[string]socketProcessInfo),
	}
	procSnapMu.Unlock()
	t.Cleanup(func() {
		procSnapMu.Lock()
		cachedSnapshot = origSnap
		snapshotTTL = origTTL
		procSnapMu.Unlock()
	})
}

// withMaskSecrets temporarily overrides AuditCfg.MaskSecrets and restores it on test cleanup.
func withMaskSecrets(t *testing.T, mask bool) {
	t.Helper()
	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = mask
	t.Cleanup(func() {
		AuditCfg.MaskSecrets = origMask
	})
}

// TestProcEnvAuditor executes characterization tests for proc_env.go and proc_snapshot.go (M11 Wave 1).
func TestProcEnvAuditor(t *testing.T) {
	t.Run("T0.5.1_Positive_ExactKeys", testProcEnvPositiveExactKeys)
	t.Run("T0.5.1_Positive_SubstringKeys", testProcEnvPositiveSubstringKeys)
	t.Run("T0.5.1_Positive_NameFallbacks", testProcEnvPositiveNameFallbacks)
	t.Run("T0.5.1_Positive_MetadataAndFields", testProcEnvPositiveMetadataAndFields)
	t.Run("T0.5.2_NegativeBoundary_BenignVars", testProcEnvNegativeBenignVars)
	t.Run("T0.5.2_NegativeBoundary_NoiseValues", testProcEnvNegativeNoiseValues)
	t.Run("T0.5.3_EmptyMissing", testProcEnvEmptyMissing)
	t.Run("T0.5.4_Malformed", testProcEnvMalformed)
	t.Run("T0.5.5_LongLine", testProcEnvLongLine)
	t.Run("T0.5.6_PermissionDenied_Helpers", testProcEnvPermissionDeniedHelpers)
	t.Run("T0.5.6_SyntheticProcDirectory", testProcEnvSyntheticProcDirectory)
	t.Run("T0.5.7_Symlinks_SocketInodeMap", testProcEnvSymlinksSocketInodeMap)
	t.Run("T0.5.8_HostExecution", testProcEnvHostExecution)
	t.Run("T0.5.9_SecretMaskingModes", testProcEnvSecretMaskingModes)
	t.Run("T0.5.10_GoldenJSON", testProcEnvGoldenJSON)
}

// testProcEnvPositiveExactKeys tests all 16 exact keys in sensitiveEnvKeys and case insensitivity.
func testProcEnvPositiveExactKeys(t *testing.T) {
	withMaskSecrets(t, false)
	var raw strings.Builder
	for _, k := range sensitiveEnvKeys {
		raw.WriteString(k + "=validval12345\x00")
	}
	raw.WriteString("aws_secret_access_key=" + "AKIA" + "IOSFODNN7EXAMPLE\x00")

	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 101, Cmdline: "worker-proc", EnvironRaw: []byte(raw.String())},
	})

	results, err := ScanProcEnvAuditor(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	expectedCount := len(sensitiveEnvKeys) + 1
	if len(results) != expectedCount {
		t.Fatalf("expected %d results, got %d", expectedCount, len(results))
	}

	foundKeys := make(map[string]bool)
	for _, r := range results {
		foundKeys[r.Key] = true
	}
	for _, k := range sensitiveEnvKeys {
		if !foundKeys[k] {
			t.Errorf("expected sensitive key %s in results", k)
		}
	}
	if !foundKeys["aws_secret_access_key"] {
		t.Errorf("expected lowercase key aws_secret_access_key in results")
	}
}

// testProcEnvPositiveSubstringKeys verifies PASSWORD, SECRET, and AUTH_TOKEN substring matching.
func testProcEnvPositiveSubstringKeys(t *testing.T) {
	withMaskSecrets(t, false)
	env := "MY_CUSTOM_PASSWORD=pass12345\x00APP_SECRET_VAL=sec12345\x00SERVICE_AUTH_TOKEN_V2=tok12345\x00"
	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 102, Comm: "daemon", EnvironRaw: []byte(env)},
	})

	results, err := ScanProcEnvAuditor(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 results for substring matches, got %d", len(results))
	}

	matchedKeys := make(map[string]string)
	for _, r := range results {
		matchedKeys[r.Key] = r.ValueSample
	}
	for _, expectedKey := range []string{"MY_CUSTOM_PASSWORD", "APP_SECRET_VAL", "SERVICE_AUTH_TOKEN_V2"} {
		if _, ok := matchedKeys[expectedKey]; !ok {
			t.Errorf("expected substring key %s not found in results", expectedKey)
		}
	}
}

// testProcEnvPositiveNameFallbacks verifies the 4-level process name resolution priority.
func testProcEnvPositiveNameFallbacks(t *testing.T) {
	withMaskSecrets(t, false)
	payload := []byte("API_KEY=testkey12345\x00")
	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 201, Cmdline: "cmd201", Comm: "comm201", EnvironRaw: payload},
		{PID: 202, Cmdline: "/usr/bin/daemon --port 80", Comm: "daemon", EnvironRaw: payload},
		{PID: 203, Cmdline: "", Comm: "custom-worker", EnvironRaw: payload},
		{PID: 204, Cmdline: "", Comm: "", EnvironRaw: payload},
	})

	procResults := []ProcessResult{
		{PID: 201, Command: "override-from-procmap"},
	}

	results, err := ScanProcEnvAuditor(procResults)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(results))
	}

	expectedNames := map[int]string{
		201: "override-from-procmap",
		202: "/usr/bin/daemon --port 80",
		203: "custom-worker",
		204: "PID 204",
	}
	for _, r := range results {
		want, ok := expectedNames[r.PID]
		if !ok {
			t.Errorf("unexpected PID in results: %d", r.PID)
			continue
		}
		if r.ProcessName != want {
			t.Errorf("PID %d expected process name %q, got %q", r.PID, want, r.ProcessName)
		}
	}
}

// testProcEnvPositiveMetadataAndFields verifies risk level, compliance tag, and text templates.
func testProcEnvPositiveMetadataAndFields(t *testing.T) {
	withMaskSecrets(t, false)
	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 301, Comm: "db-proxy", EnvironRaw: []byte("DB_PASSWORD=mysecretpwd\x00")},
	})

	results, err := ScanProcEnvAuditor(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	r := results[0]
	if r.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel CRITICAL, got %s", r.RiskLevel)
	}
	if r.ComplianceTag != "NIST-SC-28 / DISA-STIG-V-230420" {
		t.Errorf("expected ComplianceTag NIST-SC-28 / DISA-STIG-V-230420, got %s", r.ComplianceTag)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous true, got false")
	}
	wantReason := "Process 'db-proxy' (PID 301) exposes sensitive environment variable 'DB_PASSWORD' in /proc/301/environ"
	if r.Reason != wantReason {
		t.Errorf("reason mismatch:\nwant: %s\ngot:  %s", wantReason, r.Reason)
	}
	wantHint := "cat /proc/301/environ | tr '\\0' '\\n' | grep DB_PASSWORD"
	if r.ExploitHint != wantHint {
		t.Errorf("exploit hint mismatch:\nwant: %s\ngot:  %s", wantHint, r.ExploitHint)
	}
	wantRemediation := "mount -o remount,hidepid=2 /proc (and avoid passing credentials in env variables)"
	if r.Remediation != wantRemediation {
		t.Errorf("remediation mismatch:\nwant: %s\ngot:  %s", wantRemediation, r.Remediation)
	}
}

// testProcEnvNegativeBenignVars verifies benign system environment variables produce no findings.
func testProcEnvNegativeBenignVars(t *testing.T) {
	withMaskSecrets(t, false)
	benign := "PATH=/usr/bin:/bin\x00HOME=/root\x00USER=root\x00LANG=en_US.UTF-8\x00" +
		"CUSTOM_TOKEN=mytokenvalue\x00SHELL=/bin/bash\x00EDITOR=vim\x00TERM=xterm-256color\x00" +
		"SECRETARY=alice\x00UNSECRET=visible\x00NO_SECRETS=required\x00SECRETS_ENABLED=always\x00" +
		"SECRET_ENABLED=always\x00SECRET_FILE=/run/secrets/app\x00SECRETS_DIR=/run/secrets\x00" +
		"SECRET_PATH=/etc/secret\x00SECRET_DISABLE=always\x00HIDE_SECRET_BANNER=true\x00"
	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 401, Comm: "benign-app", EnvironRaw: []byte(benign)},
	})

	results, err := ScanProcEnvAuditor(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for benign variables, got %d: %+v", len(results), results)
	}
}

// testProcEnvNegativeNoiseValues verifies noise and false-positive filter behavior.
func testProcEnvNegativeNoiseValues(t *testing.T) {
	withMaskSecrets(t, false)
	noiseValues := []string{
		"", "a", "ab", "null", "NULL", "none", "NONE", "false", "FALSE",
		"true", "TRUE", "0", "1", "undefined", "UNDEFINED", "dummy", "DUMMY",
		"placeholder", "PLACEHOLDER", "xxx", "XXX", "your_secret", "YOUR_SECRET",
	}

	for _, nv := range noiseValues {
		if !isFalsePositiveEnvValue(nv) {
			t.Errorf("expected isFalsePositiveEnvValue(%q) == true, got false", nv)
		}
	}

	validValues := []string{"real-secret-12345", "adminpass", "prod-token"}
	for _, vv := range validValues {
		if isFalsePositiveEnvValue(vv) {
			t.Errorf("expected isFalsePositiveEnvValue(%q) == false, got true", vv)
		}
	}

	var raw strings.Builder
	for _, nv := range noiseValues {
		raw.WriteString("API_KEY=" + nv + "\x00")
	}
	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 402, Comm: "noisy-proc", EnvironRaw: []byte(raw.String())},
	})

	results, err := ScanProcEnvAuditor(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for noise values, got %d", len(results))
	}
}

// testProcEnvEmptyMissing verifies empty process slices and nil/empty EnvironRaw handling.
func testProcEnvEmptyMissing(t *testing.T) {
	withMaskSecrets(t, false)
	withMockProcSnapshot(t, []ProcProcessEntry{})
	res1, err1 := ScanProcEnvAuditor(nil)
	if err1 != nil || len(res1) != 0 {
		t.Fatalf("empty processes failed: err=%v, len=%d", err1, len(res1))
	}

	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 501, Comm: "proc-nil-env", EnvironRaw: nil},
	})
	res2, err2 := ScanProcEnvAuditor(nil)
	if err2 != nil || len(res2) != 0 {
		t.Fatalf("nil EnvironRaw failed: err=%v, len=%d", err2, len(res2))
	}

	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 502, Comm: "proc-empty-env", EnvironRaw: []byte("")},
	})
	res3, err3 := ScanProcEnvAuditor(nil)
	if err3 != nil || len(res3) != 0 {
		t.Fatalf("empty byte slice failed: err=%v, len=%d", err3, len(res3))
	}
}

// testProcEnvMalformed verifies malformed entries without equals, multiple equals, and binary bytes.
func testProcEnvMalformed(t *testing.T) {
	withMaskSecrets(t, false)
	raw := "\x00\x00\x00" +
		"MALFORMED_NO_EQUALS\x00" +
		"DATABASE_URL=postgres://user:pass@host:5432/db?sslmode=disable&opt=1\x00" +
		"API_KEY=foo\xff\xfe\xca\xfe\x00" +
		"PRIVATE_KEY=-----BEGIN RSA-----\r\nMIICX...\r\n-----END RSA-----\x00"

	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 601, Comm: "malformed-test", EnvironRaw: []byte(raw)},
	})

	results, err := ScanProcEnvAuditor(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 valid results from malformed stream, got %d", len(results))
	}

	resMap := make(map[string]ProcEnvResult)
	for _, r := range results {
		resMap[r.Key] = r
	}

	dbRes, ok := resMap["DATABASE_URL"]
	if !ok {
		t.Fatal("missing DATABASE_URL finding")
	}
	if dbRes.ValueSample != "postgres://user:..." {
		t.Errorf("expected multiple '=' preserved in preview, got %q", dbRes.ValueSample)
	}
	if _, ok := resMap["API_KEY"]; !ok {
		t.Error("missing API_KEY with binary bytes")
	}
	if _, ok := resMap["PRIVATE_KEY"]; !ok {
		t.Error("missing PRIVATE_KEY with CRLF")
	}
}

// testProcEnvLongLine verifies values > 64 KiB without truncation of the environ stream.
func testProcEnvLongLine(t *testing.T) {
	withMaskSecrets(t, false)
	longBenignVal := strings.Repeat("X", 70000)
	longSecretVal := strings.Repeat("K", 70000)
	raw := "BENIGN_LONG=" + longBenignVal + "\x00" +
		"AWS_SECRET_ACCESS_KEY=" + longSecretVal + "\x00"

	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 701, Comm: "long-proc", EnvironRaw: []byte(raw)},
	})

	results, err := ScanProcEnvAuditor(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	r := results[0]
	if r.Key != "AWS_SECRET_ACCESS_KEY" {
		t.Errorf("expected key AWS_SECRET_ACCESS_KEY, got %s", r.Key)
	}
	wantSample := strings.Repeat("K", 16) + "..."
	if r.ValueSample != wantSample {
		t.Errorf("expected truncated preview %q, got %q", wantSample, r.ValueSample)
	}
}

// testProcEnvPermissionDeniedHelpers tests extractProcessUID/Cmdline/Comm on missing and malformed paths.
func testProcEnvPermissionDeniedHelpers(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "nonexistent_pid_dir")
	if uid := extractProcessUID(missingDir); uid != -1 {
		t.Errorf("expected -1 for missing dir status, got %d", uid)
	}
	if cmd := extractProcessCmdline(missingDir); cmd != "" {
		t.Errorf("expected empty string for missing dir cmdline, got %q", cmd)
	}
	if comm := extractProcessComm(missingDir); comm != "" {
		t.Errorf("expected empty string for missing dir comm, got %q", comm)
	}

	tmpDir := t.TempDir()
	emptyStatus := filepath.Join(tmpDir, "status")
	_ = os.WriteFile(emptyStatus, []byte(""), 0644)
	if uid := extractProcessUID(tmpDir); uid != -1 {
		t.Errorf("expected -1 for empty status, got %d", uid)
	}

	_ = os.WriteFile(emptyStatus, []byte("Name: test\nState: S\n"), 0644)
	if uid := extractProcessUID(tmpDir); uid != -1 {
		t.Errorf("expected -1 for status without Uid line, got %d", uid)
	}

	_ = os.WriteFile(emptyStatus, []byte("Uid: notanumber\n"), 0644)
	if uid := extractProcessUID(tmpDir); uid != -1 {
		t.Errorf("expected -1 for status with non-numeric Uid, got %d", uid)
	}

	_ = os.WriteFile(emptyStatus, []byte("Uid:\n"), 0644)
	if uid := extractProcessUID(tmpDir); uid != -1 {
		t.Errorf("expected -1 for status with single token Uid:, got %d", uid)
	}
}

// testProcEnvSyntheticProcDirectory tests proc extraction helpers on synthetic proc files.
func testProcEnvSyntheticProcDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	statusContent := "Name:\tmydaemon\nState:\tS\nUid:\t1007\t1007\t1007\t1007\nGid:\t1007\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "status"), []byte(statusContent), 0644); err != nil {
		t.Fatalf("failed to write status: %v", err)
	}
	cmdlineContent := "/usr/bin/mydaemon\x00--port=9090\x00--config=/etc/cfg.json\x00"
	if err := os.WriteFile(filepath.Join(tmpDir, "cmdline"), []byte(cmdlineContent), 0644); err != nil {
		t.Fatalf("failed to write cmdline: %v", err)
	}
	commContent := "mydaemon\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "comm"), []byte(commContent), 0644); err != nil {
		t.Fatalf("failed to write comm: %v", err)
	}

	if uid := extractProcessUID(tmpDir); uid != 1007 {
		t.Errorf("expected UID 1007, got %d", uid)
	}
	wantCmd := "/usr/bin/mydaemon --port=9090 --config=/etc/cfg.json"
	if cmd := extractProcessCmdline(tmpDir); cmd != wantCmd {
		t.Errorf("expected cmdline %q, got %q", wantCmd, cmd)
	}
	if comm := extractProcessComm(tmpDir); comm != "mydaemon" {
		t.Errorf("expected comm %q, got %q", "mydaemon", comm)
	}

	if os.Geteuid() != 0 {
		_ = os.Chmod(filepath.Join(tmpDir, "status"), 0000)
		_ = os.Chmod(filepath.Join(tmpDir, "cmdline"), 0000)
		_ = os.Chmod(filepath.Join(tmpDir, "comm"), 0000)
		if uid := extractProcessUID(tmpDir); uid != -1 {
			t.Errorf("expected -1 for unreadable status, got %d", uid)
		}
		if cmd := extractProcessCmdline(tmpDir); cmd != "" {
			t.Errorf("expected empty cmdline for unreadable file, got %q", cmd)
		}
		if comm := extractProcessComm(tmpDir); comm != "" {
			t.Errorf("expected empty comm for unreadable file, got %q", comm)
		}
	}
}

// testProcEnvSymlinksSocketInodeMap tests ProcSnapshot.GetSocketProcessInfo on nil, empty, and populated maps.
func testProcEnvSymlinksSocketInodeMap(t *testing.T) {
	var nilSnap *ProcSnapshot
	if info, ok := nilSnap.GetSocketProcessInfo("12345"); ok || info.PID != 0 {
		t.Errorf("expected false and empty info from nil snapshot, got ok=%v, info=%+v", ok, info)
	}

	emptySnap := &ProcSnapshot{InodeMap: nil}
	if info, ok := emptySnap.GetSocketProcessInfo("12345"); ok || info.PID != 0 {
		t.Errorf("expected false and empty info from nil InodeMap, got ok=%v, info=%+v", ok, info)
	}

	snap := &ProcSnapshot{
		InodeMap: map[string]socketProcessInfo{
			"55555": {Name: "redis-server", PID: 6379},
		},
	}
	info, ok := snap.GetSocketProcessInfo("55555")
	if !ok || info.Name != "redis-server" || info.PID != 6379 {
		t.Errorf("unexpected socket lookup for 55555: ok=%v, info=%+v", ok, info)
	}

	if _, missingOk := snap.GetSocketProcessInfo("99999"); missingOk {
		t.Errorf("expected false for missing inode 99999, got true")
	}
}

// testProcEnvHostExecution verifies ScanProcEnvAuditor and GetProcSnapshot against the live system /proc.
func testProcEnvHostExecution(t *testing.T) {
	withMaskSecrets(t, false)
	InvalidateProcSnapshot()

	snap, err := GetProcSnapshot()
	if err != nil {
		t.Logf("GetProcSnapshot returned err in host execution (sandbox/container): %v", err)
		return
	}
	if snap == nil || len(snap.Processes) == 0 {
		t.Fatalf("expected non-empty snapshot from live /proc")
	}

	findings, err := ScanProcEnvAuditor(nil)
	if err != nil {
		t.Fatalf("unexpected error scanning live proc: %v", err)
	}
	for _, f := range findings {
		if f.PID <= 0 {
			t.Errorf("invalid PID in finding: %d", f.PID)
		}
		if f.ProcessName == "" {
			t.Errorf("empty ProcessName for PID %d", f.PID)
		}
		if f.Key == "" {
			t.Errorf("empty Key for PID %d", f.PID)
		}
		if f.RiskLevel != "CRITICAL" && f.RiskLevel != "MEDIUM" {
			t.Errorf("expected CRITICAL or MEDIUM risk level, got %s", f.RiskLevel)
		}
		if f.ComplianceTag != "NIST-SC-28 / DISA-STIG-V-230420" {
			t.Errorf("expected compliance tag, got %s", f.ComplianceTag)
		}
		if !f.IsDangerous {
			t.Errorf("expected IsDangerous == true for finding")
		}
	}
}

// testProcEnvSecretMaskingModes tests unmasked preview truncation vs masked secret generation.
func testProcEnvSecretMaskingModes(t *testing.T) {
	withMaskSecrets(t, false)
	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 801, Comm: "p1", EnvironRaw: []byte("API_KEY=short123\x00")},
		{PID: 802, Comm: "p2", EnvironRaw: []byte("API_KEY=1234567890abcdefextra\x00")},
	})
	unmasked, err := ScanProcEnvAuditor(nil)
	if err != nil || len(unmasked) != 2 {
		t.Fatalf("unmasked scan failed: err=%v, len=%d", err, len(unmasked))
	}
	if unmasked[0].ValueSample != "short123" {
		t.Errorf("expected unmasked short sample 'short123', got %q", unmasked[0].ValueSample)
	}
	if unmasked[1].ValueSample != "1234567890abcdef..." {
		t.Errorf("expected truncated sample '1234567890abcdef...', got %q", unmasked[1].ValueSample)
	}

	withMaskSecrets(t, true)
	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 803, Comm: "p3", EnvironRaw: []byte("API_KEY=abc\x00")},
		{PID: 804, Comm: "p4", EnvironRaw: []byte("API_KEY=abcd\x00")},
		{PID: 805, Comm: "p5", EnvironRaw: []byte("API_KEY=12345678\x00")},
		{PID: 806, Comm: "p6", EnvironRaw: []byte("API_KEY=1234567890abcdefextra\x00")},
	})
	masked, err := ScanProcEnvAuditor(nil)
	if err != nil || len(masked) != 4 {
		t.Fatalf("masked scan failed: err=%v, len=%d", err, len(masked))
	}
	if masked[0].ValueSample != "****" {
		t.Errorf("expected 3-char masked '****', got %q", masked[0].ValueSample)
	}
	if masked[1].ValueSample != "****" {
		t.Errorf("expected 4-char masked '****', got %q", masked[1].ValueSample)
	}
	if masked[2].ValueSample != "1234********" {
		t.Errorf("expected 8-char masked '1234********', got %q", masked[2].ValueSample)
	}
	if masked[3].ValueSample != "1234********" {
		t.Errorf("expected long masked '1234********', got %q", masked[3].ValueSample)
	}
}

// buildGoldenProcEnvResults builds the deterministic scenario results for golden comparison.
func buildGoldenProcEnvResults(t *testing.T) []ProcEnvResult {
	t.Helper()
	withMaskSecrets(t, false)
	entries := []ProcProcessEntry{
		{
			PID:        1001,
			Cmdline:    "ignored-cmd",
			Comm:       "ignored-comm",
			EnvironRaw: []byte("AWS_SECRET_ACCESS_KEY=" + "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY\x00"),
		},
		{
			PID:        1002,
			Cmdline:    "/usr/bin/vault-agent --config=/etc/vault.hcl",
			Comm:       "vault-agent",
			EnvironRaw: []byte("VAULT_TOKEN=s.mYt0k3n12345\x00"),
		},
		{
			PID:        1003,
			Cmdline:    "",
			Comm:       "db-sync",
			EnvironRaw: []byte("MY_CUSTOM_PASSWORD=supersecretpass\x00"),
		},
		{
			PID:        1004,
			Cmdline:    "",
			Comm:       "",
			EnvironRaw: []byte("DATABASE_URL=postgres://user:pass@db.local:5432/app?ssl=off\x00"),
		},
	}
	withMockProcSnapshot(t, entries)

	procResults := []ProcessResult{
		{PID: 1001, Command: "app-service"},
	}

	results, err := ScanProcEnvAuditor(procResults)
	if err != nil {
		t.Fatalf("failed to scan proc env for golden: %v", err)
	}
	return results
}

// testProcEnvGoldenJSON validates normalized results against char_proc_env.json (T0.5.10).
func testProcEnvGoldenJSON(t *testing.T) {
	records := buildGoldenProcEnvResults(t)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_proc_env.json")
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

// TestProcEnvDecomposedHelpers covers unit tests for pure extracted helpers (M12.4).
func TestProcEnvDecomposedHelpers(t *testing.T) {
	t.Run("T3.0.1_Parser_EmptyAndMalformed", testProcEnvParserEmptyAndMalformed)
	t.Run("T3.0.2_Parser_HugeEnv", testProcEnvParserHugeEnv)
	t.Run("T3.0.3_Parser_NonUTF8", testProcEnvParserNonUTF8)
	t.Run("T3.0.4_Classifier_BoundaryTable", testProcEnvClassifierBoundaryTable)
	t.Run("T3.0.4_Formatter_BoundaryTable", testProcEnvFormatterBoundaryTable)
	t.Run("T3.1.C6_ResolveProcDisplayName_Precedence", testProcEnvResolveProcDisplayNamePrecedence)
}

func testProcEnvParserEmptyAndMalformed(t *testing.T) {
	if res := parseProcEnviron(1, "p", nil, false); len(res) != 0 {
		t.Errorf("expected 0 results for nil raw, got %d", len(res))
	}
	if res := parseProcEnviron(1, "p", []byte(""), false); len(res) != 0 {
		t.Errorf("expected 0 results for empty raw, got %d", len(res))
	}
	if res := parseProcEnviron(1, "p", []byte("\x00\x00\x00"), false); len(res) != 0 {
		t.Errorf("expected 0 results for null bytes, got %d", len(res))
	}
	malformed := []byte("NOEQUALS\x00ANOTHER_NO_EQUALS\x00DB_PASSWORD\x00")
	if res := parseProcEnviron(1, "p", malformed, false); len(res) != 0 {
		t.Errorf("expected 0 results for entries without equals, got %d", len(res))
	}

	crlfRaw := []byte("AWS_SECRET_ACCESS_KEY=val1\r\nval2\x00SPACED KEY=secret12345\x00")
	res := parseProcEnviron(42, "crlf-proc", crlfRaw, false)
	if len(res) != 1 || res[0].Key != "AWS_SECRET_ACCESS_KEY" {
		t.Errorf("expected 1 finding for CRLF value, got %d", len(res))
	}

	bomRaw := []byte("\xef\xbb\xbfAWS_SECRET_ACCESS_KEY=myaccesskey1234\x00")
	bomRes := parseProcEnviron(43, "bom-proc", bomRaw, false)
	if len(bomRes) != 1 {
		t.Errorf("expected 1 finding for BOM-prefixed secret key, got %d", len(bomRes))
	}
}

func testProcEnvParserHugeEnv(t *testing.T) {
	hugeVal := strings.Repeat("S", 70000)
	var raw strings.Builder
	for i := 0; i < 1000; i++ {
		raw.WriteString(fmt.Sprintf("BENIGN_VAR_%d=someval_%d\x00", i, i))
	}
	raw.WriteString("AWS_SECRET_ACCESS_KEY=" + hugeVal + "\x00")
	raw.WriteString("DB_PASSWORD=productionpass123\x00")

	res := parseProcEnviron(100, "huge-proc", []byte(raw.String()), false)
	if len(res) != 2 {
		t.Fatalf("expected 2 sensitive findings in huge env stream, got %d", len(res))
	}
	if res[0].Key != "AWS_SECRET_ACCESS_KEY" || len(res[0].ValueSample) != 19 {
		t.Errorf("unexpected preview for huge variable: key=%s, sample=%s", res[0].Key, res[0].ValueSample)
	}
	if res[1].Key != "DB_PASSWORD" {
		t.Errorf("expected DB_PASSWORD, got %s", res[1].Key)
	}
}

func testProcEnvParserNonUTF8(t *testing.T) {
	nonUTF8Key := []byte("KEY_\xff\xfe_SECRET=validsecret123\x00")
	resKey := parseProcEnviron(201, "bin-key", nonUTF8Key, false)
	if len(resKey) != 1 {
		t.Fatalf("expected 1 finding for non-UTF8 key with SECRET substring, got %d", len(resKey))
	}

	nonUTF8Val := []byte("API_KEY=key_\xff\xfe\xca\xfe_token\x00")
	resVal := parseProcEnviron(202, "bin-val", nonUTF8Val, false)
	if len(resVal) != 1 {
		t.Fatalf("expected 1 finding for non-UTF8 value, got %d", len(resVal))
	}
	if !strings.HasPrefix(resVal[0].ValueSample, "key_") {
		t.Errorf("unexpected ValueSample for non-UTF8 val: %q", resVal[0].ValueSample)
	}
}

func testProcEnvClassifierBoundaryTable(t *testing.T) {
	for _, k := range sensitiveEnvKeys {
		if !isSensitiveEnvKey(k) {
			t.Errorf("expected isSensitiveEnvKey(%q) == true", k)
		}
		if !isSensitiveEnvKey(strings.ToUpper(strings.ToLower(k))) {
			t.Errorf("expected uppercase form of %q to match", k)
		}
	}

	substringPass := []string{
		"MY_APP_PASSWORD", "DB_SECRET_KEY", "USER_AUTH_TOKEN_HASH", "APP_SECRET", "SVC_PASSWORD",
		"SECRET", "SECRET_VAL", "APP_SECRET_VAL", "KEY_\xff\xfe_SECRET",
	}
	for _, k := range substringPass {
		if !isSensitiveEnvKey(k) {
			t.Errorf("expected substring sensitive key %q to match", k)
		}
	}

	benignKeys := []string{
		"PATH", "HOME", "USER", "SHELL", "LANG", "TERM", "DISPLAY", "EDITOR", "HOSTNAME", "LD_LIBRARY_PATH",
		"SECRETARY", "UNSECRET", "NO_SECRETS", "SECRETS_ENABLED",
		"SECRET_ENABLED", "SECRET_FILE", "SECRET_PATH", "SECRET_DIR", "SECRETS_DIR",
		"SECRET_DISABLE", "SECRET_DISABLED", "HIDE_SECRET_BANNER", "DB_PASSWORD_FILE",
	}
	for _, k := range benignKeys {
		if isSensitiveEnvKey(k) {
			t.Errorf("expected benign key %q to NOT match sensitive classifier", k)
		}
	}

	noiseVals := []string{"", "a", "ab", "null", "none", "false", "true", "0", "1", "undefined", "dummy", "placeholder", "xxx", "your_secret"}
	for _, nv := range noiseVals {
		if !isFalsePositiveEnvValue(nv) {
			t.Errorf("expected isFalsePositiveEnvValue(%q) == true", nv)
		}
	}

	realVals := []string{"secret", "mypassword123", "token-xyz", "production-key", "true-value", "none-of-the-above"}
	for _, rv := range realVals {
		if isFalsePositiveEnvValue(rv) {
			t.Errorf("expected isFalsePositiveEnvValue(%q) == false", rv)
		}
	}
}

func testProcEnvFormatterBoundaryTable(t *testing.T) {
	cases := []struct {
		val        string
		mask       bool
		wantSample string
	}{
		{"123456789012345", false, "123456789012345"},
		{"1234567890123456", false, "1234567890123456"},
		{"12345678901234567", false, "1234567890123456..."},
		{"ab", true, "****"},
		{"abc", true, "****"},
		{"abcd", true, "****"},
		{"12345678", true, "1234********"},
		{"1234567890abcdefextra", true, "1234********"},
	}

	for _, c := range cases {
		got := formatEnvValueSample(c.val, c.mask)
		if got != c.wantSample {
			t.Errorf("formatEnvValueSample(%q, %v) = %q, want %q", c.val, c.mask, got, c.wantSample)
		}
	}
}

func testProcEnvResolveProcDisplayNamePrecedence(t *testing.T) {
	procMap := map[int]string{10: "cmd-from-map"}

	// 1. procMap has highest priority
	p1 := ProcProcessEntry{PID: 10, Cmdline: "cmdline10", Comm: "comm10"}
	if name := resolveProcDisplayName(p1, procMap); name != "cmd-from-map" {
		t.Errorf("expected procMap precedence 'cmd-from-map', got %q", name)
	}

	// 2. Cmdline has second priority
	p2 := ProcProcessEntry{PID: 20, Cmdline: "cmdline20", Comm: "comm20"}
	if name := resolveProcDisplayName(p2, procMap); name != "cmdline20" {
		t.Errorf("expected Cmdline precedence 'cmdline20', got %q", name)
	}

	// 3. Comm has third priority
	p3 := ProcProcessEntry{PID: 30, Cmdline: "", Comm: "comm30"}
	if name := resolveProcDisplayName(p3, procMap); name != "comm30" {
		t.Errorf("expected Comm precedence 'comm30', got %q", name)
	}

	// 4. Fallback to PID
	p4 := ProcProcessEntry{PID: 40, Cmdline: "", Comm: ""}
	if name := resolveProcDisplayName(p4, procMap); name != "PID 40" {
		t.Errorf("expected fallback 'PID 40', got %q", name)
	}

	// 5. Empty/nil procMap fallback
	if name := resolveProcDisplayName(p1, nil); name != "cmdline10" {
		t.Errorf("expected nil procMap fallback to Cmdline, got %q", name)
	}
}

// TestProcEnvUIDFiltering verifies same-UID MEDIUM risk grading for unprivileged users and CRITICAL cross-UID/root detection.
func TestProcEnvUIDFiltering(t *testing.T) {
	withMaskSecrets(t, false)
	env := []byte("API_KEY=supersecretvalue123\x00")
	withMockProcSnapshot(t, []ProcProcessEntry{
		{PID: 901, UID: 1000, Comm: "own-proc", EnvironRaw: env},
		{PID: 902, UID: 0, Comm: "root-proc", EnvironRaw: env},
		{PID: 903, UID: 2000, Comm: "other-proc", EnvironRaw: env},
		{PID: 904, UID: -1, Comm: "unknown-uid-proc", EnvironRaw: env},
	})

	t.Run("unprivileged_downgrades_own_uid_to_medium_and_keeps_others_critical", func(t *testing.T) {
		res, err := scanProcEnvWithContext(nil, &UserContext{UID: 1000})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res) != 4 {
			t.Fatalf("expected 4 findings (own, root, other, unknown UID), got %d: %+v", len(res), res)
		}
		byPID := make(map[int]ProcEnvResult, len(res))
		for _, r := range res {
			byPID[r.PID] = r
		}
		own, ok := byPID[901]
		if !ok {
			t.Fatalf("expected own-UID PID 901 to be reported, got %+v", res)
		}
		if own.RiskLevel != "MEDIUM" || !own.IsDangerous {
			t.Errorf("expected own-UID PID 901 RiskLevel=MEDIUM, IsDangerous=true; got RiskLevel=%q, IsDangerous=%v", own.RiskLevel, own.IsDangerous)
		}
		if !strings.Contains(own.Reason, "current-UID") {
			t.Errorf("expected own-UID Reason to note current-UID process environment, got %q", own.Reason)
		}
		for _, pid := range []int{902, 903, 904} {
			r, exists := byPID[pid]
			if !exists {
				t.Errorf("expected PID %d to be reported", pid)
				continue
			}
			if r.RiskLevel != "CRITICAL" || !r.IsDangerous {
				t.Errorf("expected PID %d RiskLevel=CRITICAL, IsDangerous=true; got RiskLevel=%q, IsDangerous=%v", pid, r.RiskLevel, r.IsDangerous)
			}
		}
	})

	t.Run("benign_same_uid_vars_produce_zero_findings", func(t *testing.T) {
		benignEnv := []byte("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus\x00COLORTERM=truecolor\x00")
		withMockProcSnapshot(t, []ProcProcessEntry{
			{PID: 905, UID: 1000, Comm: "gnome-session", EnvironRaw: benignEnv},
		})
		res, err := scanProcEnvWithContext(nil, &UserContext{UID: 1000})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res) != 0 {
			t.Fatalf("expected 0 findings for benign same-UID env vars, got %d: %+v", len(res), res)
		}
	})

	t.Run("root_reports_all_processes_critical", func(t *testing.T) {
		withMockProcSnapshot(t, []ProcProcessEntry{
			{PID: 901, UID: 1000, Comm: "own-proc", EnvironRaw: env},
			{PID: 902, UID: 0, Comm: "root-proc", EnvironRaw: env},
			{PID: 903, UID: 2000, Comm: "other-proc", EnvironRaw: env},
			{PID: 904, UID: -1, Comm: "unknown-uid-proc", EnvironRaw: env},
		})
		res, err := scanProcEnvWithContext(nil, &UserContext{UID: 0})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res) != 4 {
			t.Fatalf("expected 4 findings when running as root, got %d", len(res))
		}
		for _, r := range res {
			if r.RiskLevel != "CRITICAL" {
				t.Errorf("expected CRITICAL as root for PID %d, got %q", r.PID, r.RiskLevel)
			}
		}
	})

	t.Run("nil_user_context_reports_all_processes_critical", func(t *testing.T) {
		withMockProcSnapshot(t, []ProcProcessEntry{
			{PID: 901, UID: 1000, Comm: "own-proc", EnvironRaw: env},
			{PID: 902, UID: 0, Comm: "root-proc", EnvironRaw: env},
			{PID: 903, UID: 2000, Comm: "other-proc", EnvironRaw: env},
			{PID: 904, UID: -1, Comm: "unknown-uid-proc", EnvironRaw: env},
		})
		res, err := scanProcEnvWithContext(nil, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res) != 4 {
			t.Fatalf("expected 4 findings when UserContext is nil, got %d", len(res))
		}
		for _, r := range res {
			if r.RiskLevel != "CRITICAL" {
				t.Errorf("expected CRITICAL with nil UserContext for PID %d, got %q", r.PID, r.RiskLevel)
			}
		}
	})

	t.Run("live_user_context_integration", func(t *testing.T) {
		userCtx := GetUserContext()
		otherUID := userCtx.UID + 1
		withMockProcSnapshot(t, []ProcProcessEntry{
			{PID: 910, UID: userCtx.UID, Comm: "current-user-proc", EnvironRaw: env},
			{PID: 911, UID: otherUID, Comm: "different-user-proc", EnvironRaw: env},
		})
		res, err := ScanProcEnvAuditor(nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res) != 2 {
			t.Fatalf("expected 2 findings, got %d: %+v", len(res), res)
		}
		byPID := make(map[int]ProcEnvResult, len(res))
		for _, r := range res {
			byPID[r.PID] = r
		}
		wantOwnRisk := "MEDIUM"
		if userCtx.UID == 0 {
			wantOwnRisk = "CRITICAL"
		}
		if byPID[910].RiskLevel != wantOwnRisk {
			t.Errorf("expected PID 910 RiskLevel=%q, got %q", wantOwnRisk, byPID[910].RiskLevel)
		}
		if byPID[911].RiskLevel != "CRITICAL" {
			t.Errorf("expected cross-UID PID 911 RiskLevel=CRITICAL, got %q", byPID[911].RiskLevel)
		}
	})
}
