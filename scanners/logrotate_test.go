package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

// TestLogrotate executes the characterization test suite for scanners/logrotate.go (M11 Wave 1).
func TestLogrotate(t *testing.T) {
	t.Run("T0.5.1_Positive_WritableConfig", testLogrotatePositiveWritableConfig)
	t.Run("T0.5.1_Positive_WritablePostrotateScript", testLogrotatePositiveWritablePostrotateScript)
	t.Run("T0.5.1_Positive_ActionBlockVariants", testLogrotatePositiveActionBlockVariants)
	t.Run("T0.5.2_NegativeBoundary_NonWritableAndComments", testLogrotateNegativeBoundaryNonWritableAndComments)
	t.Run("T0.5.2_NegativeBoundary_ShellOperatorsAndRelative", testLogrotateNegativeBoundaryShellOperatorsAndRelative)
	t.Run("T0.5.3_EmptyAndMissingFile", testLogrotateEmptyAndMissingFile)
	t.Run("T0.5.4_MalformedAndBinaryGarbage", testLogrotateMalformedAndBinaryGarbage)
	t.Run("T0.5.5_LongLine64KiBRegression", testLogrotateLongLine64KiBRegression)
	t.Run("T0.5.6_PermissionDenied", testLogrotatePermissionDenied)
	t.Run("T0.5.7_SymlinkHandling", testLogrotateSymlinkHandling)
	t.Run("T0.5.8_HostSmokeTest", testLogrotateHostSmokeTest)
	t.Run("T0.5.9_DACAndFileModes", testLogrotateDACAndFileModes)
	t.Run("T0.5.10_ResultLevelGolden", testLogrotateResultLevelGolden)
}

// auditLogrotateConfigFile models the per-config evaluation logic in ScanLogrotate.
func auditLogrotateConfigFile(cfgPath string, ctx *UserContext) *LogrotateResult {
	info, err := os.Stat(cfgPath)
	if err != nil {
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}

	isWritable := ctx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode)
	postrotatePaths := extractPostrotateScripts(cfgPath)

	if !isWritable && len(postrotatePaths) == 0 {
		return nil
	}

	if isWritable {
		reason := fmt.Sprintf(
			"Logrotate config '%s' is writable. Injecting 'postrotate' commands causes them to execute as root during the next log rotation.",
			cfgPath,
		)
		if len(postrotatePaths) > 0 {
			reason += fmt.Sprintf(" Existing postrotate scripts: %s", strings.Join(postrotatePaths, ", "))
		}
		return &LogrotateResult{
			ConfigPath:      cfgPath,
			IsWritable:      true,
			PostrotatePaths: postrotatePaths,
			RiskLevel:       "CRITICAL",
			Reason:          reason,
			Remediation:     fmt.Sprintf("chown root:root %s && chmod 0644 %s", cfgPath, cfgPath),
			ComplianceTag:   "CIS-Linux-4.2.1 / NIST-AU-9",
		}
	}

	var writableScripts []string
	for _, scriptPath := range postrotatePaths {
		si, err := os.Stat(scriptPath)
		if err != nil {
			continue
		}
		ss, ok := si.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if ctx.CanWrite(int(ss.Uid), int(ss.Gid), ss.Mode) {
			writableScripts = append(writableScripts, scriptPath)
		}
	}
	if len(writableScripts) == 0 {
		return nil
	}
	return &LogrotateResult{
		ConfigPath:      cfgPath,
		IsWritable:      false,
		PostrotatePaths: postrotatePaths,
		RiskLevel:       "HIGH",
		Reason: fmt.Sprintf(
			"Logrotate config '%s' references writable postrotate script(s): %s — modifying them causes code execution as root during log rotation.",
			cfgPath, strings.Join(writableScripts, ", "),
		),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", strings.Join(writableScripts, " "), strings.Join(writableScripts, " ")),
		ComplianceTag: "CIS-Linux-4.2.1 / NIST-SI-7",
	}
}

// createGoldenFile writes content to path with requested mode and creates parents.
func createGoldenFile(t *testing.T, path string, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("failed to create dir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("failed to write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("failed to chmod %s: %v", path, err)
	}
}

// normalizeLogrotateResult replaces dynamic temp directory paths with <TEMP>.
func normalizeLogrotateResult(r LogrotateResult, tmpDir string) LogrotateResult {
	norm := r
	if len(r.PostrotatePaths) > 0 {
		norm.PostrotatePaths = make([]string, len(r.PostrotatePaths))
		copy(norm.PostrotatePaths, r.PostrotatePaths)
	}
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.ConfigPath = strings.ReplaceAll(norm.ConfigPath, td, "<TEMP>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TEMP>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TEMP>")
		for i, p := range norm.PostrotatePaths {
			norm.PostrotatePaths[i] = strings.ReplaceAll(p, td, "<TEMP>")
		}
	}
	return norm
}

// testLogrotatePositiveWritableConfig tests T0.5.1 detection of writable config files.
func testLogrotatePositiveWritableConfig(t *testing.T) {
	tmpDir := t.TempDir()
	mockCtx := &UserContext{UID: 9999, GID: 9999, GIDs: map[int]bool{9999: true}}

	// Subtest 1: Writable config with no postrotate script (CRITICAL)
	confPath1 := filepath.Join(tmpDir, "writable_simple.conf")
	createGoldenFile(t, confPath1, "/var/log/app.log {\n  daily\n  rotate 5\n}\n", 0666)

	res1 := auditLogrotateConfigFile(confPath1, mockCtx)
	if res1 == nil {
		t.Fatalf("expected finding for writable config, got nil")
	}
	if !res1.IsWritable {
		t.Errorf("expected IsWritable true, got false")
	}
	if res1.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel CRITICAL, got %q", res1.RiskLevel)
	}
	if len(res1.PostrotatePaths) != 0 {
		t.Errorf("expected 0 postrotate paths, got %v", res1.PostrotatePaths)
	}
	if !strings.Contains(res1.Reason, "Logrotate config") || !strings.Contains(res1.Reason, "is writable") {
		t.Errorf("unexpected Reason: %q", res1.Reason)
	}
	if res1.ComplianceTag != "CIS-Linux-4.2.1 / NIST-AU-9" {
		t.Errorf("expected compliance tag CIS-Linux-4.2.1 / NIST-AU-9, got %q", res1.ComplianceTag)
	}

	// Subtest 2: Writable config with postrotate script
	scriptPath := filepath.Join(tmpDir, "dummy_script.sh")
	createGoldenFile(t, scriptPath, "#!/bin/sh\nexit 0\n", 0755)

	confPath2 := filepath.Join(tmpDir, "writable_with_script.conf")
	confContent2 := fmt.Sprintf("/var/log/srv.log {\n  postrotate\n    %s\n  endscript\n}\n", scriptPath)
	createGoldenFile(t, confPath2, confContent2, 0666)

	res2 := auditLogrotateConfigFile(confPath2, mockCtx)
	if res2 == nil {
		t.Fatalf("expected finding for writable config with script, got nil")
	}
	if len(res2.PostrotatePaths) != 1 || res2.PostrotatePaths[0] != scriptPath {
		t.Errorf("expected postrotate path %q, got %v", scriptPath, res2.PostrotatePaths)
	}
	if !strings.Contains(res2.Reason, "Existing postrotate scripts: "+scriptPath) {
		t.Errorf("expected Reason to include existing scripts, got %q", res2.Reason)
	}
}

// testLogrotatePositiveWritablePostrotateScript tests T0.5.1 detection of writable scripts in read-only configs.
func testLogrotatePositiveWritablePostrotateScript(t *testing.T) {
	tmpDir := t.TempDir()
	mockCtx := &UserContext{UID: 9999, GID: 9999, GIDs: map[int]bool{9999: true}}

	scriptPath := filepath.Join(tmpDir, "writable_hook.sh")
	createGoldenFile(t, scriptPath, "#!/bin/sh\n", 0777)

	confPath := filepath.Join(tmpDir, "readonly_conf.conf")
	confContent := fmt.Sprintf("/var/log/svc.log {\n  postrotate\n    %s\n  endscript\n}\n", scriptPath)
	createGoldenFile(t, confPath, confContent, 0644)

	res := auditLogrotateConfigFile(confPath, mockCtx)
	if res == nil {
		t.Fatalf("expected finding for writable postrotate script, got nil")
	}
	if res.IsWritable {
		t.Errorf("expected IsWritable false for 0644 config, got true")
	}
	if res.RiskLevel != "HIGH" {
		t.Errorf("expected RiskLevel HIGH, got %q", res.RiskLevel)
	}
	if len(res.PostrotatePaths) != 1 || res.PostrotatePaths[0] != scriptPath {
		t.Errorf("expected postrotate path %q, got %v", scriptPath, res.PostrotatePaths)
	}
	wantReason := fmt.Sprintf("Logrotate config '%s' references writable postrotate script(s): %s — modifying them causes code execution as root during log rotation.", confPath, scriptPath)
	if res.Reason != wantReason {
		t.Errorf("expected Reason %q, got %q", wantReason, res.Reason)
	}
	wantRem := fmt.Sprintf("chown root:root %s && chmod 0755 %s", scriptPath, scriptPath)
	if res.Remediation != wantRem {
		t.Errorf("expected Remediation %q, got %q", wantRem, res.Remediation)
	}
	if res.ComplianceTag != "CIS-Linux-4.2.1 / NIST-SI-7" {
		t.Errorf("expected ComplianceTag CIS-Linux-4.2.1 / NIST-SI-7, got %q", res.ComplianceTag)
	}
}

// testLogrotatePositiveActionBlockVariants tests T0.5.1 parsing across all action block types.
func testLogrotatePositiveActionBlockVariants(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := filepath.Join(tmpDir, "variants.conf")
	content := `/var/log/app.log {
  postrotate
    /usr/local/bin/post.sh
  endscript
  prerotate
    /usr/local/bin/pre.sh
  endscript
  firstaction
    /usr/local/bin/first.sh
  endscript
  lastaction
    /usr/local/bin/last.sh
  endscript
  POSTROTATE
    /usr/local/bin/caps_post.sh
  ENDSCRIPT
  PrERoTaTe
    /usr/local/bin/mixed_pre.sh
  EndScript
}
`
	createGoldenFile(t, cfg, content, 0644)
	got := extractPostrotateScripts(cfg)
	want := []string{
		"/usr/local/bin/post.sh",
		"/usr/local/bin/pre.sh",
		"/usr/local/bin/first.sh",
		"/usr/local/bin/last.sh",
		"/usr/local/bin/caps_post.sh",
		"/usr/local/bin/mixed_pre.sh",
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d scripts, got %d (%v)", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

// testLogrotateNegativeBoundaryNonWritableAndComments tests T0.5.2 benign config and comment handling.
func testLogrotateNegativeBoundaryNonWritableAndComments(t *testing.T) {
	tmpDir := t.TempDir()
	mockCtx := &UserContext{UID: 9999, GID: 9999, GIDs: map[int]bool{9999: true}}

	safeScript := filepath.Join(tmpDir, "safe_script.sh")
	createGoldenFile(t, safeScript, "#!/bin/sh\nexit 0\n", 0755)

	// Subtest 1: 0644 config with 0755 script -> no finding
	conf1 := filepath.Join(tmpDir, "safe.conf")
	createGoldenFile(t, conf1, fmt.Sprintf("/var/log/safe.log {\n  postrotate\n    %s\n  endscript\n}\n", safeScript), 0644)
	if res := auditLogrotateConfigFile(conf1, mockCtx); res != nil {
		t.Errorf("expected nil finding for non-writable config and script, got %+v", res)
	}

	// Subtest 2: Commented out action blocks
	conf2 := filepath.Join(tmpDir, "commented.conf")
	createGoldenFile(t, conf2, "# postrotate\n# /usr/local/bin/malicious.sh\n# endscript\n", 0644)
	if got := extractPostrotateScripts(conf2); len(got) != 0 {
		t.Errorf("expected 0 scripts for commented block, got %v", got)
	}

	// Subtest 3: Commented script inside active block
	conf3 := filepath.Join(tmpDir, "comment_in_block.conf")
	createGoldenFile(t, conf3, "postrotate\n  # /usr/local/bin/danger.sh\nendscript\n", 0644)
	if got := extractPostrotateScripts(conf3); len(got) != 0 {
		t.Errorf("expected 0 scripts for commented line in block, got %v", got)
	}

	// Subtest 4: Path outside of action blocks
	conf4 := filepath.Join(tmpDir, "outside_block.conf")
	createGoldenFile(t, conf4, "/var/log/syslog\n/var/log/auth.log {\n  daily\n}\n", 0644)
	if got := extractPostrotateScripts(conf4); len(got) != 0 {
		t.Errorf("expected 0 scripts outside block, got %v", got)
	}
}

// testLogrotateNegativeBoundaryShellOperatorsAndRelative tests T0.5.2 exclusion of non-file shell snippets.
func testLogrotateNegativeBoundaryShellOperatorsAndRelative(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := filepath.Join(tmpDir, "commands.conf")
	content := `/var/log/nginx/*.log {
  postrotate
    service nginx reload
    systemctl reload nginx
    killall -HUP nginx
    /usr/bin/kill -HUP $(cat /var/run/nginx.pid)
    /bin/echo "done" | /usr/bin/tee -a /tmp/rotate.log
    /bin/echo "status" > /tmp/status.txt
    /bin/echo "append" >> /tmp/status.txt
    /bin/touch /tmp/marker; /bin/echo "ok"
    /usr/local/bin/daemon.sh &
    /bin/echo ` + "`date`" + `
    /bin/cat < /dev/null
  endscript
}
`
	createGoldenFile(t, cfg, content, 0644)
	got := extractPostrotateScripts(cfg)
	if len(got) != 0 {
		t.Errorf("expected 0 extracted scripts for shell operators and relative commands, got %v", got)
	}
}

// testLogrotateEmptyAndMissingFile tests T0.5.3 empty input and missing paths.
func testLogrotateEmptyAndMissingFile(t *testing.T) {
	tmpDir := t.TempDir()
	mockCtx := &UserContext{UID: 9999, GID: 9999, GIDs: map[int]bool{9999: true}}

	// Subtest 1: Empty file
	emptyFile := filepath.Join(tmpDir, "empty.conf")
	createGoldenFile(t, emptyFile, "", 0644)
	if got := extractPostrotateScripts(emptyFile); len(got) != 0 {
		t.Errorf("expected nil for empty file, got %v", got)
	}
	if res := auditLogrotateConfigFile(emptyFile, mockCtx); res != nil {
		t.Errorf("expected nil result for empty 0644 file, got %+v", res)
	}

	// Subtest 2: Whitespace only
	wsFile := filepath.Join(tmpDir, "whitespace.conf")
	createGoldenFile(t, wsFile, "  \n\t\n  \r\n", 0644)
	if got := extractPostrotateScripts(wsFile); len(got) != 0 {
		t.Errorf("expected nil for whitespace file, got %v", got)
	}

	// Subtest 3: Nonexistent config path
	missingFile := filepath.Join(tmpDir, "nonexistent.conf")
	if got := extractPostrotateScripts(missingFile); got != nil {
		t.Errorf("expected nil for missing file, got %v", got)
	}
	if res := auditLogrotateConfigFile(missingFile, mockCtx); res != nil {
		t.Errorf("expected nil result for missing file, got %+v", res)
	}

	// Subtest 4: Nonexistent referenced script
	confWithMissingScript := filepath.Join(tmpDir, "missing_script.conf")
	missingScript := filepath.Join(tmpDir, "ghost.sh")
	createGoldenFile(t, confWithMissingScript, fmt.Sprintf("postrotate\n  %s\nendscript\n", missingScript), 0644)
	if res := auditLogrotateConfigFile(confWithMissingScript, mockCtx); res != nil {
		t.Errorf("expected nil finding when referenced script does not exist, got %+v", res)
	}
}

// testLogrotateMalformedAndBinaryGarbage tests T0.5.4 malformed syntax and binary input.
func testLogrotateMalformedAndBinaryGarbage(t *testing.T) {
	tmpDir := t.TempDir()

	// Subtest 1: Unclosed block (reaches EOF without endscript)
	unclosed := filepath.Join(tmpDir, "unclosed.conf")
	createGoldenFile(t, unclosed, "postrotate\n  /usr/local/bin/unclosed.sh\n", 0644)
	if got := extractPostrotateScripts(unclosed); len(got) != 1 || got[0] != "/usr/local/bin/unclosed.sh" {
		t.Errorf("expected unclosed block to extract script, got %v", got)
	}

	// Subtest 2: Empty block (postrotate immediately followed by endscript)
	emptyBlock := filepath.Join(tmpDir, "empty_block.conf")
	createGoldenFile(t, emptyBlock, "postrotate\nendscript\n", 0644)
	if got := extractPostrotateScripts(emptyBlock); len(got) != 0 {
		t.Errorf("expected 0 scripts for empty block, got %v", got)
	}

	// Subtest 3: CRLF line endings
	crlfFile := filepath.Join(tmpDir, "crlf.conf")
	createGoldenFile(t, crlfFile, "postrotate\r\n  /usr/local/bin/crlf.sh\r\nendscript\r\n", 0644)
	if got := extractPostrotateScripts(crlfFile); len(got) != 1 || got[0] != "/usr/local/bin/crlf.sh" {
		t.Errorf("expected script from CRLF file, got %v", got)
	}

	// Subtest 4: Binary data and null bytes
	binFile := filepath.Join(tmpDir, "binary.conf")
	createGoldenFile(t, binFile, "\x00\xff\xfe\x00postrotate\n/bin/valid.sh\nendscript\x00", 0644)
	_ = extractPostrotateScripts(binFile)

	// Subtest 5: Multiple scripts within single block
	multiInBlock := filepath.Join(tmpDir, "multi_in_block.conf")
	createGoldenFile(t, multiInBlock, "postrotate\n  /bin/s1.sh\n  /bin/s2.sh\nendscript\n", 0644)
	if got := extractPostrotateScripts(multiInBlock); len(got) != 2 {
		t.Errorf("expected 2 scripts in single block, got %d (%v)", len(got), got)
	}
}

// testLogrotateLongLine64KiBRegression tests T0.5.5 regression on lines > 64 KiB.
func testLogrotateLongLine64KiBRegression(t *testing.T) {
	tmpDir := t.TempDir()
	bigLine := strings.Repeat("B", 70000)

	cfg := filepath.Join(tmpDir, "longline.conf")
	content := fmt.Sprintf("# %s\npostrotate\n  /usr/local/bin/survivor.sh\nendscript\n# %s\n", bigLine, bigLine)
	createGoldenFile(t, cfg, content, 0644)

	got := extractPostrotateScripts(cfg)
	if len(got) != 1 || got[0] != "/usr/local/bin/survivor.sh" {
		t.Fatalf("expected 1 script despite >64KiB lines, got %v", got)
	}
}

// testLogrotatePermissionDenied tests T0.5.6 unreadable file error degradation.
func testLogrotatePermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping chmod 0000 test when running as root")
	}

	tmpDir := t.TempDir()
	mockCtx := &UserContext{UID: 9999, GID: 9999, GIDs: map[int]bool{9999: true}}

	unreadable := filepath.Join(tmpDir, "unreadable.conf")
	createGoldenFile(t, unreadable, "postrotate\n  /usr/local/bin/secret.sh\nendscript\n", 0000)
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0644) })

	got := extractPostrotateScripts(unreadable)
	if len(got) != 0 {
		t.Errorf("expected nil for unreadable file, got %v", got)
	}

	res := auditLogrotateConfigFile(unreadable, mockCtx)
	if res != nil {
		t.Errorf("expected nil result for unreadable config, got %+v", res)
	}
}

// testLogrotateSymlinkHandling tests T0.5.7 symlink parsing, dangling links, and loops.
func testLogrotateSymlinkHandling(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Valid symlink to config
	realConf := filepath.Join(tmpDir, "real.conf")
	createGoldenFile(t, realConf, "postrotate\n  /usr/local/bin/target.sh\nendscript\n", 0644)
	symConf := filepath.Join(tmpDir, "sym.conf")
	if err := os.Symlink(realConf, symConf); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}
	got := extractPostrotateScripts(symConf)
	if len(got) != 1 || got[0] != "/usr/local/bin/target.sh" {
		t.Errorf("expected 1 script from valid symlink, got %v", got)
	}

	// 2. Dangling symlink
	danglingSym := filepath.Join(tmpDir, "dangling.conf")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent.conf"), danglingSym); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	if dGot := extractPostrotateScripts(danglingSym); len(dGot) != 0 {
		t.Errorf("expected nil for dangling symlink, got %v", dGot)
	}

	// 3. Symlink loop
	loopA := filepath.Join(tmpDir, "loopA.conf")
	loopB := filepath.Join(tmpDir, "loopB.conf")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)
	if lGot := extractPostrotateScripts(loopA); len(lGot) != 0 {
		t.Errorf("expected nil for symlink loop, got %v", lGot)
	}
}

// testLogrotateHostSmokeTest tests T0.5.8 live execution safety on the host system.
func testLogrotateHostSmokeTest(t *testing.T) {
	results, err := ScanLogrotate()
	if err != nil {
		t.Logf("ScanLogrotate returned error on host (allowed if non-root/restricted): %v", err)
		return
	}
	t.Logf("ScanLogrotate host scan completed successfully: %d findings", len(results))
	for _, r := range results {
		if r.ConfigPath == "" || r.RiskLevel == "" || r.Reason == "" {
			t.Errorf("invalid LogrotateResult structure: %+v", r)
		}
	}
}

// testLogrotateDACAndFileModes tests T0.5.9 DAC file permission expectations.
func testLogrotateDACAndFileModes(t *testing.T) {
	tmpDir := t.TempDir()

	ctxOwner := &UserContext{UID: 1000, GID: 1000, GIDs: map[int]bool{1000: true}}
	ctxOther := &UserContext{UID: 2000, GID: 2000, GIDs: map[int]bool{2000: true}}

	cfgPath := filepath.Join(tmpDir, "dac_test.conf")
	createGoldenFile(t, cfgPath, "/var/log/test.log {}\n", 0644)

	if !ctxOwner.CanWrite(1000, 1000, 0644) {
		t.Errorf("expected CanWrite true for owner on 0644")
	}
	if ctxOther.CanWrite(1000, 1000, 0644) {
		t.Errorf("expected CanWrite false for other on 0644")
	}

	if !ctxOther.CanWrite(1000, 1000, 0666) {
		t.Errorf("expected CanWrite true for other on 0666")
	}

	ctxGroup := &UserContext{UID: 3000, GID: 3000, GIDs: map[int]bool{1000: true}}
	if !ctxGroup.CanWrite(1000, 1000, 0664) {
		t.Errorf("expected CanWrite true for group member on 0664")
	}
}

// buildGoldenLogrotateRecords generates normalized test findings for T0.5.10.
func buildGoldenLogrotateRecords(t *testing.T, tmpDir string) []LogrotateResult {
	t.Helper()
	mockCtx := &UserContext{UID: 9999, GID: 9999, GIDs: map[int]bool{9999: true}}

	script1 := filepath.Join(tmpDir, "scripts", "restart.sh")
	createGoldenFile(t, script1, "#!/bin/sh\nexit 0\n", 0755)

	script2 := filepath.Join(tmpDir, "scripts", "vuln_hook.sh")
	createGoldenFile(t, script2, "#!/bin/sh\nexit 0\n", 0777)

	script3 := filepath.Join(tmpDir, "scripts", "firstaction_vuln.sh")
	createGoldenFile(t, script3, "#!/bin/sh\nexit 0\n", 0777)

	fixtures := []struct {
		name    string
		content string
		mode    os.FileMode
	}{
		{
			name:    "01-writable-basic.conf",
			content: "/var/log/app/*.log {\n  daily\n  rotate 7\n  compress\n}\n",
			mode:    0666,
		},
		{
			name:    "02-writable-with-postrotate.conf",
			content: fmt.Sprintf("/var/log/nginx/*.log {\n  daily\n  postrotate\n    %s\n  endscript\n}\n", script1),
			mode:    0666,
		},
		{
			name:    "03-readonly-writable-postrotate.conf",
			content: fmt.Sprintf("/var/log/custom.log {\n  weekly\n  postrotate\n    %s\n  endscript\n}\n", script2),
			mode:    0644,
		},
		{
			name:    "04-readonly-prerotate-multi.conf",
			content: fmt.Sprintf("/var/log/service.log {\n  monthly\n  firstaction\n    %s\n  endscript\n  prerotate\n    %s\n    %s\n  endscript\n}\n", script3, script2, script1),
			mode:    0644,
		},
	}

	var allResults []LogrotateResult
	for _, fix := range fixtures {
		p := filepath.Join(tmpDir, fix.name)
		createGoldenFile(t, p, fix.content, fix.mode)
		if res := auditLogrotateConfigFile(p, mockCtx); res != nil {
			allResults = append(allResults, normalizeLogrotateResult(*res, tmpDir))
		}
	}
	return allResults
}

// testLogrotateResultLevelGolden validates normalized T0.5.1 results against char_logrotate.json (T0.5.10).
func testLogrotateResultLevelGolden(t *testing.T) {
	tmpDir := t.TempDir()
	records := buildGoldenLogrotateRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode normalized results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_logrotate.json")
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

// TestLogrotateDecomposedHelpers verifies the decomposed pure parsers, classifiers, and audit helpers (M12.9).
func TestLogrotateDecomposedHelpers(t *testing.T) {
	t.Run("T3.0.1_ParsePostrotateScripts_EmptyCommentsCRLFWhitespaceBOM", testLogrotateParserT301)
	t.Run("T3.0.2_ParsePostrotateScripts_LongLine64KiB", testLogrotateParserLongLineT302)
	t.Run("T3.0.3_ParsePostrotateScripts_NonUTF8AndNUL", testLogrotateParserNonUTF8T303)
	t.Run("T3.0.4_BuildResultClassifiers_Table", testLogrotateResultBuildersT304)
	t.Run("T3.0.4_T3.1.C3_FileWritableAndFindScripts_Table", testLogrotateWritableHelpersT304)
	t.Run("T3.0.4_T3.1.C3_AuditLogrotateConfig_Table", testLogrotateAuditConfigT31C3)
	t.Run("T3.1.C3_ParsePostrotateScripts_WrappersAndMultiLine", testLogrotateWrappersAndMultiLine)
	t.Run("T3.1.C3_ScanLogrotateInternal_E2E", testLogrotateInternalE2E)
}

func testLogrotateParserT301(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "empty input",
			input: "",
			want:  nil,
		},
		{
			name:  "comments and blank lines only",
			input: "# comment\n   \n\t\n# postrotate\n# /usr/bin/ignored.sh\n",
			want:  nil,
		},
		{
			name:  "CRLF line endings",
			input: "postrotate\r\n  /usr/local/bin/rotate-crlf.sh\r\nendscript\r\n",
			want:  []string{"/usr/local/bin/rotate-crlf.sh"},
		},
		{
			name:  "tabs vs spaces and args",
			input: "\tpostrotate\n\t\t/usr/local/bin/tabbed.sh --reload\n    /usr/local/bin/spaced.sh\n\tendscript\n",
			want:  []string{"/usr/local/bin/tabbed.sh", "/usr/local/bin/spaced.sh"},
		},
		{
			name:  "UTF-8 BOM before comment then action block",
			input: "\xef\xbb\xbf# UTF-8 BOM header\npostrotate\n  /usr/local/bin/after-bom.sh\nendscript\n",
			want:  []string{"/usr/local/bin/after-bom.sh"},
		},
		{
			name:  "UTF-8 BOM directly on first keyword does not panic",
			input: "\xef\xbb\xbfpostrotate\n  /usr/local/bin/bom-keyword.sh\nendscript\n",
			want:  nil,
		},
		{
			name:  "trailing backslash line continuation",
			input: "postrotate\n  /usr/local/bin/continued.sh \\\n    --reload\nendscript\n",
			want:  []string{"/usr/local/bin/continued.sh"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parsePostrotateScripts(strings.NewReader(tc.input))
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parsePostrotateScripts() = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("nil reader", func(t *testing.T) {
		if got := parsePostrotateScripts(nil); got != nil {
			t.Errorf("parsePostrotateScripts(nil) = %v, want nil", got)
		}
	})
}

func testLogrotateParserLongLineT302(t *testing.T) {
	longComment := "# " + strings.Repeat("A", 70000) + "\n"
	longInside := "  /usr/local/bin/huge.sh " + strings.Repeat("arg ", 18000) + "\n"
	input := longComment + "postrotate\n" + longInside + "  /usr/local/bin/after-huge.sh\nendscript\n"

	got := parsePostrotateScripts(strings.NewReader(input))
	want := []string{"/usr/local/bin/huge.sh", "/usr/local/bin/after-huge.sh"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsePostrotateScripts(>64KiB) = %v, want %v", got, want)
	}
}

func testLogrotateParserNonUTF8T303(t *testing.T) {
	input := "\xff\xfe\x00\x00\npostrotate\n  /usr/local/bin/valid\x00arg.sh\n  /usr/local/bin/clean.sh\nendscript\n\xff\x00"
	got := parsePostrotateScripts(strings.NewReader(input))
	want := []string{"/usr/local/bin/valid\x00arg.sh", "/usr/local/bin/clean.sh"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsePostrotateScripts(non-UTF8/NUL) = %v, want %v", got, want)
	}
}

func testLogrotateResultBuildersT304(t *testing.T) {
	writableCases := []struct {
		name            string
		cfgPath         string
		postrotatePaths []string
		want            LogrotateResult
	}{
		{
			name:            "writable config without scripts",
			cfgPath:         "/etc/logrotate.d/app",
			postrotatePaths: nil,
			want: LogrotateResult{
				ConfigPath:      "/etc/logrotate.d/app",
				IsWritable:      true,
				PostrotatePaths: nil,
				RiskLevel:       "CRITICAL",
				Reason:          "Logrotate config '/etc/logrotate.d/app' is writable. Injecting 'postrotate' commands causes them to execute as root during the next log rotation.",
				Remediation:     "chown root:root /etc/logrotate.d/app && chmod 0644 /etc/logrotate.d/app",
				ComplianceTag:   "CIS-Linux-4.2.1 / NIST-AU-9",
			},
		},
		{
			name:            "writable config with scripts",
			cfgPath:         "/etc/logrotate.d/web",
			postrotatePaths: []string{"/usr/local/bin/a.sh", "/usr/local/bin/b.sh"},
			want: LogrotateResult{
				ConfigPath:      "/etc/logrotate.d/web",
				IsWritable:      true,
				PostrotatePaths: []string{"/usr/local/bin/a.sh", "/usr/local/bin/b.sh"},
				RiskLevel:       "CRITICAL",
				Reason:          "Logrotate config '/etc/logrotate.d/web' is writable. Injecting 'postrotate' commands causes them to execute as root during the next log rotation. Existing postrotate scripts: /usr/local/bin/a.sh, /usr/local/bin/b.sh",
				Remediation:     "chown root:root /etc/logrotate.d/web && chmod 0644 /etc/logrotate.d/web",
				ComplianceTag:   "CIS-Linux-4.2.1 / NIST-AU-9",
			},
		},
	}

	for _, tc := range writableCases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildWritableConfigResult(tc.cfgPath, tc.postrotatePaths)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("buildWritableConfigResult() = %+v, want %+v", got, tc.want)
			}
		})
	}

	scriptCases := []struct {
		name            string
		cfgPath         string
		postrotatePaths []string
		writableScripts []string
		want            LogrotateResult
	}{
		{
			name:            "single writable script",
			cfgPath:         "/etc/logrotate.d/svc",
			postrotatePaths: []string{"/usr/local/bin/hook.sh", "/usr/local/bin/safe.sh"},
			writableScripts: []string{"/usr/local/bin/hook.sh"},
			want: LogrotateResult{
				ConfigPath:      "/etc/logrotate.d/svc",
				IsWritable:      false,
				PostrotatePaths: []string{"/usr/local/bin/hook.sh", "/usr/local/bin/safe.sh"},
				RiskLevel:       "HIGH",
				Reason:          "Logrotate config '/etc/logrotate.d/svc' references writable postrotate script(s): /usr/local/bin/hook.sh — modifying them causes code execution as root during log rotation.",
				Remediation:     "chown root:root /usr/local/bin/hook.sh && chmod 0755 /usr/local/bin/hook.sh",
				ComplianceTag:   "CIS-Linux-4.2.1 / NIST-SI-7",
			},
		},
		{
			name:            "multiple writable scripts",
			cfgPath:         "/etc/logrotate.d/multi",
			postrotatePaths: []string{"/tmp/s1.sh", "/tmp/s2.sh"},
			writableScripts: []string{"/tmp/s1.sh", "/tmp/s2.sh"},
			want: LogrotateResult{
				ConfigPath:      "/etc/logrotate.d/multi",
				IsWritable:      false,
				PostrotatePaths: []string{"/tmp/s1.sh", "/tmp/s2.sh"},
				RiskLevel:       "HIGH",
				Reason:          "Logrotate config '/etc/logrotate.d/multi' references writable postrotate script(s): /tmp/s1.sh, /tmp/s2.sh — modifying them causes code execution as root during log rotation.",
				Remediation:     "chown root:root /tmp/s1.sh /tmp/s2.sh && chmod 0755 /tmp/s1.sh /tmp/s2.sh",
				ComplianceTag:   "CIS-Linux-4.2.1 / NIST-SI-7",
			},
		},
	}

	for _, tc := range scriptCases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildWritableScriptResult(tc.cfgPath, tc.postrotatePaths, tc.writableScripts)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("buildWritableScriptResult() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func testLogrotateWritableHelpersT304(t *testing.T) {
	tmpDir := t.TempDir()
	mockCtx := &UserContext{UID: 9999, GID: 9999, GIDs: map[int]bool{9999: true}}

	writablePath := filepath.Join(tmpDir, "writable.sh")
	readOnlyPath := filepath.Join(tmpDir, "readonly.sh")
	missingPath := filepath.Join(tmpDir, "missing.sh")
	createGoldenFile(t, writablePath, "#!/bin/sh\n", 0777)
	createGoldenFile(t, readOnlyPath, "#!/bin/sh\n", 0755)

	writableCases := []struct {
		name string
		ctx  *UserContext
		path string
		want bool
	}{
		{name: "nil context", ctx: nil, path: writablePath, want: false},
		{name: "missing file", ctx: mockCtx, path: missingPath, want: false},
		{name: "world writable", ctx: mockCtx, path: writablePath, want: true},
		{name: "read only for non-owner", ctx: mockCtx, path: readOnlyPath, want: false},
	}

	for _, tc := range writableCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isFileWritable(tc.ctx, tc.path); got != tc.want {
				t.Errorf("isFileWritable(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}

	gotWritable := findWritableScripts(mockCtx, []string{readOnlyPath, missingPath, writablePath})
	wantWritable := []string{writablePath}
	if !reflect.DeepEqual(gotWritable, wantWritable) {
		t.Errorf("findWritableScripts() = %v, want %v", gotWritable, wantWritable)
	}

	if gotNone := findWritableScripts(mockCtx, []string{readOnlyPath, missingPath}); len(gotNone) != 0 {
		t.Errorf("expected empty slice when no scripts are writable, got %v", gotNone)
	}
}

func testLogrotateAuditConfigT31C3(t *testing.T) {
	tmpDir := t.TempDir()
	mockCtx := &UserContext{UID: 9999, GID: 9999, GIDs: map[int]bool{9999: true}}

	writableScript := filepath.Join(tmpDir, "vuln.sh")
	safeScript := filepath.Join(tmpDir, "safe.sh")
	missingScript := filepath.Join(tmpDir, "missing.sh")
	createGoldenFile(t, writableScript, "#!/bin/sh\n", 0777)
	createGoldenFile(t, safeScript, "#!/bin/sh\n", 0755)

	writableCfg := filepath.Join(tmpDir, "writable.conf")
	createGoldenFile(t, writableCfg, "/var/log/a.log {\n  daily\n}\n", 0666)

	writableCfgWithScript := filepath.Join(tmpDir, "writable_with_script.conf")
	createGoldenFile(t, writableCfgWithScript, fmt.Sprintf("postrotate\n  %s\nendscript\n", safeScript), 0666)

	roWithWritableScript := filepath.Join(tmpDir, "ro_vuln_script.conf")
	createGoldenFile(t, roWithWritableScript, fmt.Sprintf("postrotate\n  %s\nendscript\n", writableScript), 0644)

	roWithSafeScript := filepath.Join(tmpDir, "ro_safe_script.conf")
	createGoldenFile(t, roWithSafeScript, fmt.Sprintf("postrotate\n  %s\nendscript\n", safeScript), 0644)

	roWithMissingScript := filepath.Join(tmpDir, "ro_missing_script.conf")
	createGoldenFile(t, roWithMissingScript, fmt.Sprintf("postrotate\n  %s\nendscript\n", missingScript), 0644)

	roWithInlineSnippet := filepath.Join(tmpDir, "ro_inline_snippet.conf")
	createGoldenFile(t, roWithInlineSnippet, "postrotate\n  /usr/bin/kill -HUP $(cat /run/app.pid)\n  systemctl reload app\nendscript\n", 0644)

	cases := []struct {
		name      string
		cfgPath   string
		wantOK    bool
		wantRisk  string
		wantWrite bool
	}{
		{name: "writable config without script -> CRITICAL", cfgPath: writableCfg, wantOK: true, wantRisk: "CRITICAL", wantWrite: true},
		{name: "writable config with safe script -> CRITICAL", cfgPath: writableCfgWithScript, wantOK: true, wantRisk: "CRITICAL", wantWrite: true},
		{name: "read-only config with writable script -> HIGH", cfgPath: roWithWritableScript, wantOK: true, wantRisk: "HIGH", wantWrite: false},
		{name: "read-only config with safe script -> benign negative", cfgPath: roWithSafeScript, wantOK: false},
		{name: "read-only config with missing script -> benign negative", cfgPath: roWithMissingScript, wantOK: false},
		{name: "read-only config with inline snippet -> skipped", cfgPath: roWithInlineSnippet, wantOK: false},
		{name: "missing config -> benign negative", cfgPath: filepath.Join(tmpDir, "absent.conf"), wantOK: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := auditLogrotateConfig(mockCtx, tc.cfgPath)
			if ok != tc.wantOK {
				t.Fatalf("auditLogrotateConfig(%q) ok = %v, want %v (res=%+v)", tc.cfgPath, ok, tc.wantOK, got)
			}
			if !ok {
				return
			}
			if got.RiskLevel != tc.wantRisk {
				t.Errorf("RiskLevel = %q, want %q", got.RiskLevel, tc.wantRisk)
			}
			if got.IsWritable != tc.wantWrite {
				t.Errorf("IsWritable = %v, want %v", got.IsWritable, tc.wantWrite)
			}
		})
	}
}

func testLogrotateWrappersAndMultiLine(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "sh wrapper with absolute script",
			input: "postrotate\n  sh /tmp/hook.sh\nendscript\n",
			want:  []string{"/tmp/hook.sh"},
		},
		{
			name:  "bash wrapper with flags and script args",
			input: "prerotate\n  /bin/bash -e /tmp/pre_hook.sh --reload /var/log/app.log\nendscript\n",
			want:  []string{"/tmp/pre_hook.sh"},
		},
		{
			name:  "bash -c quoted script with args",
			input: "postrotate\n  /bin/bash -c \"/tmp/quoted_hook.sh --flag\"\nendscript\n",
			want:  []string{"/tmp/quoted_hook.sh"},
		},
		{
			name:  "bash -c chained && commands",
			input: "firstaction\n  /bin/bash -c '/tmp/first.sh && sh /tmp/second.sh'\nendscript\n",
			want:  []string{"/tmp/first.sh", "/tmp/second.sh"},
		},
		{
			name:  "env wrapper direct and nested interpreter",
			input: "lastaction\n  /usr/bin/env -i PATH=/usr/bin /tmp/env_direct.sh\n  env python3 -u /tmp/cleanup.py /var/log/a.log\nendscript\n",
			want:  []string{"/tmp/env_direct.sh", "/tmp/cleanup.py"},
		},
		{
			name:  "env -C chdir flag does not treat dir as script",
			input: "postrotate\n  /usr/bin/env -C /tmp /usr/local/bin/worker.sh\nendscript\n",
			want:  []string{"/usr/local/bin/worker.sh"},
		},
		{
			name:  "multiline backslash continuation with wrapper",
			input: "postrotate\n  /bin/bash \\\n    -e \\\n    /tmp/continued_hook.sh \\\n    --verbose\nendscript\n",
			want:  []string{"/tmp/continued_hook.sh"},
		},
		{
			name:  "logical && chaining across multiple commands",
			input: "postrotate\n  sh /tmp/a.sh && /usr/local/bin/b.sh --ok\nendscript\n",
			want:  []string{"/tmp/a.sh", "/usr/local/bin/b.sh"},
		},
		{
			name:  "negative boundaries: relative wrapper arg, python -c, bash -c with shell ops",
			input: "postrotate\n  sh relative.sh /var/log/app.log\n  python3 -c \"import os\"\n  /bin/bash -c \"kill -HUP $(cat /run/app.pid)\"\n  /bin/bash -c \"echo hi > /tmp/out\"\n  /tmp/bg.sh &\nendscript\n",
			want:  nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parsePostrotateScripts(strings.NewReader(tc.input))
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parsePostrotateScripts() = %v, want %v", got, tc.want)
			}
		})
	}
}

func testLogrotateInternalE2E(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping DAC read-only vs writable temp-dir E2E test when running as root")
	}

	tmpDir := t.TempDir()
	mainConf := filepath.Join(tmpDir, "logrotate.conf")
	dropDir := filepath.Join(tmpDir, "logrotate.d")
	if err := os.MkdirAll(filepath.Join(dropDir, "subdir"), 0755); err != nil {
		t.Fatalf("failed to create drop-in subdir: %v", err)
	}

	// Main config is writable (CRITICAL)
	createGoldenFile(t, mainConf, "/var/log/main.log {\n  daily\n}\n", 0666)

	// Scripts
	vulnSh := filepath.Join(tmpDir, "scripts", "hook_sh.sh")
	vulnBash := filepath.Join(tmpDir, "scripts", "hook_bash.sh")
	safeSh := filepath.Join(tmpDir, "scripts", "safe.sh")
	createGoldenFile(t, vulnSh, "#!/bin/sh\n", 0777)
	createGoldenFile(t, vulnBash, "#!/bin/bash\n", 0777)
	createGoldenFile(t, safeSh, "#!/bin/sh\n", 0555)

	// Read-only drop-in config invoking writable script via `sh <path>` (HIGH)
	cfgSh := filepath.Join(dropDir, "01-sh-wrapper")
	createGoldenFile(t, cfgSh, fmt.Sprintf("/var/log/sh.log {\n  postrotate\n    sh %s\n  endscript\n}\n", vulnSh), 0444)

	// Read-only drop-in config invoking writable script via multiline `/bin/bash \` (HIGH)
	cfgBash := filepath.Join(dropDir, "02-bash-multiline")
	createGoldenFile(t, cfgBash, fmt.Sprintf("/var/log/bash.log {\n  prerotate\n    /bin/bash \\\n      %s \\\n      --reload\n  endscript\n}\n", vulnBash), 0444)

	// Read-only drop-in config invoking non-writable script via env (not reported)
	cfgSafe := filepath.Join(dropDir, "03-safe-env")
	createGoldenFile(t, cfgSafe, fmt.Sprintf("/var/log/safe.log {\n  postrotate\n    /usr/bin/env %s\n  endscript\n}\n", safeSh), 0444)

	// Verify collectLogrotateConfigsFrom ignores subdirectories and includes mainConf + drop-in files
	collected := collectLogrotateConfigsFrom(mainConf, dropDir)
	wantCollected := []string{mainConf, cfgSh, cfgBash, cfgSafe}
	if !reflect.DeepEqual(collected, wantCollected) {
		t.Fatalf("collectLogrotateConfigsFrom() = %v, want %v", collected, wantCollected)
	}

	// Verify missing paths return empty slice cleanly
	if empty := collectLogrotateConfigsFrom(filepath.Join(tmpDir, "missing.conf"), filepath.Join(tmpDir, "missing.d")); len(empty) != 0 {
		t.Errorf("expected 0 configs for missing paths, got %v", empty)
	}

	results, err := scanLogrotateInternal(mainConf, dropDir)
	if err != nil {
		t.Fatalf("scanLogrotateInternal returned error: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(results), results)
	}

	if results[0].ConfigPath != mainConf || results[0].RiskLevel != "CRITICAL" || !results[0].IsWritable {
		t.Errorf("unexpected finding[0]: %+v", results[0])
	}
	if results[1].ConfigPath != cfgSh || results[1].RiskLevel != "HIGH" || !reflect.DeepEqual(results[1].PostrotatePaths, []string{vulnSh}) {
		t.Errorf("unexpected finding[1]: %+v", results[1])
	}
	if results[2].ConfigPath != cfgBash || results[2].RiskLevel != "HIGH" || !reflect.DeepEqual(results[2].PostrotatePaths, []string{vulnBash}) {
		t.Errorf("unexpected finding[2]: %+v", results[2])
	}
}
