package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCronJobs(t *testing.T) {
	t.Run("T0.5.1_Positive_VulnerableInputs", testCronJobsPositiveVulnerableInputs)
	t.Run("T0.5.1_ExtractCronTargets", testCronJobsExtractTargets)
	t.Run("T0.5.2_NegativeBoundary", testCronJobsNegativeBoundary)
	t.Run("T0.5.3_EmptyAndMissingPath", testCronJobsEmptyAndMissingPath)
	t.Run("T0.5.4_MalformedLine", testCronJobsMalformedLine)
	t.Run("T0.5.5_LineLongerThan64KiB", testCronJobsLineLongerThan64KiB)
	t.Run("T0.5.6_PermissionDenied", testCronJobsPermissionDenied)
	t.Run("T0.5.7_SymlinkLoopAndDangling", testCronJobsSymlinkLoopAndDangling)
	t.Run("T0.5.9_DACCombinations", testCronJobsDACCombinations)
	t.Run("T0.5.10_ResultLevelGolden", testCronJobsResultLevelGolden)
	t.Run("HostScanners_NoPanic", testCronJobsHostScannersNoPanic)
}

// normalizeCronJobResult replaces dynamic temp directory paths with <TEMP> for stable golden comparison.
func normalizeCronJobResult(r CronJobResult, tmpDir string) CronJobResult {
	norm := r
	realTmpDir, err := filepath.EvalSymlinks(tmpDir)
	if err != nil {
		realTmpDir = tmpDir
	}
	for _, td := range []string{tmpDir, realTmpDir} {
		norm.Command = strings.ReplaceAll(norm.Command, td, "<TEMP>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TEMP>")
		norm.CronFile = strings.ReplaceAll(norm.CronFile, td, "<TEMP>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TEMP>")
	}
	return norm
}

// buildPositiveCronFixture creates the canonical 5-vector vulnerable crontab fixture in tmpDir.
func buildPositiveCronFixture(t *testing.T, tmpDir string) (string, string, string) {
	t.Helper()

	writableJob := filepath.Join(tmpDir, "writable_job.sh")
	if err := os.WriteFile(writableJob, []byte("#!/bin/sh\necho pwn\n"), 0777); err != nil {
		t.Fatalf("failed to create writable job: %v", err)
	}

	wdir := filepath.Join(tmpDir, "wdir")
	if err := os.Mkdir(wdir, 0777); err != nil {
		t.Fatalf("failed to create writable target dir: %v", err)
	}
	missingJob := filepath.Join(wdir, "missing_job.sh")

	cronContent := fmt.Sprintf(
		"LD_PRELOAD=/tmp/evil.so\n"+
			"* * * * * root %s\n"+
			"* * * * * root %s\n"+
			"0 * * * * root cd /var/www/html && sudo -u root python3 .hidden_backdoor.py\n"+
			"15 2 * * * root /bin/tar czf /opt/backup.tgz *\n",
		writableJob, missingJob,
	)

	cronPath := filepath.Join(tmpDir, "crontab")
	if err := os.WriteFile(cronPath, []byte(cronContent), 0666); err != nil {
		t.Fatalf("failed to create crontab file: %v", err)
	}

	return cronPath, writableJob, wdir
}

// testCronJobsPositiveVulnerableInputs tests parseFile with all 5 canonical attack vectors (T0.5.1).
func testCronJobsPositiveVulnerableInputs(t *testing.T) {
	tmpDir := t.TempDir()

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:  1000,
		GID:  1000,
		GIDs: map[int]bool{1000: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	cronPath, writableJob, wdir := buildPositiveCronFixture(t, tmpDir)

	results := parseFile(cronPath, 1000)
	if len(results) != 5 {
		t.Fatalf("expected 5 results from parseFile, got %d: %+v", len(results), results)
	}

	// 1. Dangerous environment variable LD_PRELOAD
	r0 := results[0]
	if r0.Schedule != "env" || !r0.IsDangerous || !strings.Contains(r0.Reason, "LD_PRELOAD=/tmp/evil.so") {
		t.Errorf("r0 unexpected: %+v", r0)
	}

	// 2. Writable target script
	r1 := results[1]
	if !r1.IsDangerous || r1.RiskLevel != "CRITICAL" || !strings.Contains(r1.Reason, "Cron executes a WRITABLE target: "+writableJob) {
		t.Errorf("r1 unexpected: %+v", r1)
	}

	// 3. Target inside writable directory
	r2 := results[2]
	if !r2.IsDangerous || r2.RiskLevel != "CRITICAL" || !strings.Contains(r2.Reason, "Cron executes target in a WRITABLE directory: "+wdir) {
		t.Errorf("r2 unexpected: %+v", r2)
	}

	// 4. Suspicious root cron heuristics
	r3 := results[3]
	if !r3.IsDangerous || r3.RiskLevel != "CRITICAL" {
		t.Errorf("r3 not critical/dangerous: %+v", r3)
	}
	for _, expectedDetail := range []string{
		"hidden script execution",
		"non-standard/web directory: /var/www/html",
		"suspicious script keyword",
		"invokes sudo from root",
	} {
		if !strings.Contains(r3.Reason, expectedDetail) {
			t.Errorf("r3 reason missing %q: %s", expectedDetail, r3.Reason)
		}
	}

	// 5. Wildcard injection
	r4 := results[4]
	if !r4.IsDangerous || r4.RiskLevel != "CRITICAL" || !strings.Contains(r4.Reason, "vulnerable to Wildcard Injection") {
		t.Errorf("r4 unexpected: %+v", r4)
	}
}

// testCronJobsExtractTargets tests extractCronTargets directly with operators, wrappers, and interpreters (T0.5.1).
func testCronJobsExtractTargets(t *testing.T) {
	// Compound operators splitting
	compoundCmd := "run1 && run2 || run3 ; run4 | run5"
	targets := extractCronTargets(compoundCmd)
	if len(targets) != 5 {
		t.Fatalf("expected 5 targets from compound command, got %d", len(targets))
	}

	// Working dir via cd and relative target resolution
	cdCmd := "cd /srv/app && python3 -u worker.py"
	cdTargets := extractCronTargets(cdCmd)
	if len(cdTargets) != 1 {
		t.Fatalf("expected 1 target from cdCmd, got %d", len(cdTargets))
	}
	if cdTargets[0].workingDir != "/srv/app" || cdTargets[0].path != "/srv/app/worker.py" {
		t.Errorf("unexpected cdTarget: %+v", cdTargets[0])
	}

	// Leading environment variable assignments skipping
	envCmd := "FOO=bar BAZ=123 /usr/local/bin/backup"
	envTargets := extractCronTargets(envCmd)
	if len(envTargets) != 1 || envTargets[0].path != "/usr/local/bin/backup" {
		t.Errorf("unexpected envTargets: %+v", envTargets)
	}

	// Sudo wrapper tracking and flag skipping
	sudoCmd := "sudo -u root bash -e run.sh"
	sudoTargets := extractCronTargets(sudoCmd)
	if len(sudoTargets) != 1 || !sudoTargets[0].hasSudo || sudoTargets[0].path != "run.sh" {
		t.Errorf("unexpected sudoTargets: %+v", sudoTargets)
	}

	// Nice / nohup / env wrappers
	wrapCmd := "env nohup nice -10 /opt/custom/agent"
	wrapTargets := extractCronTargets(wrapCmd)
	if len(wrapTargets) != 1 || wrapTargets[0].path != "/opt/custom/agent" {
		t.Errorf("unexpected wrapTargets: %+v", wrapTargets)
	}

	// Various script interpreters unwrapping
	interpreters := []struct {
		cmd      string
		expected string
	}{
		{"python -O script.py", "script.py"},
		{"python2 -v script.py", "script.py"},
		{"python3 -u worker.py", "worker.py"},
		{"bash -x deploy.sh", "deploy.sh"},
		{"sh -e setup.sh", "setup.sh"},
		{"perl -w audit.pl", "audit.pl"},
		{"ruby -Wall app.rb", "app.rb"},
		{"php -f index.php", "index.php"},
		{"node --no-warnings app.js", "app.js"},
	}
	for _, tc := range interpreters {
		res := extractCronTargets(tc.cmd)
		if len(res) != 1 || res[0].path != tc.expected {
			t.Errorf("interpreter command %q: expected target %q, got %+v", tc.cmd, tc.expected, res)
		}
	}
}

// testCronJobsNegativeBoundary verifies comments, safe env vars, non-writable crontabs, and skip patterns (T0.5.2).
func testCronJobsNegativeBoundary(t *testing.T) {
	tmpDir := t.TempDir()

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:  1000,
		GID:  1000,
		GIDs: map[int]bool{1000: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	// 1. Commented-out dangerous entries in a writable crontab
	commentContent := "# LD_PRELOAD=/tmp/evil.so\n# * * * * * root /tmp/hack.sh\n# 15 2 * * * root /bin/tar *\n"
	commentPath := filepath.Join(tmpDir, "comments_crontab")
	if err := os.WriteFile(commentPath, []byte(commentContent), 0666); err != nil {
		t.Fatalf("failed to write comment fixture: %v", err)
	}
	if res := parseFile(commentPath, 1000); len(res) != 0 {
		t.Errorf("expected 0 findings for commented crontab, got %d: %+v", len(res), res)
	}

	// 2. Safe environment variables in a writable crontab
	safeEnvContent := "MAILTO=root\nHOME=/root\nSHELL_OPTIONS=safe\n"
	safeEnvPath := filepath.Join(tmpDir, "safe_env_crontab")
	if err := os.WriteFile(safeEnvPath, []byte(safeEnvContent), 0666); err != nil {
		t.Fatalf("failed to write safe env fixture: %v", err)
	}
	if res := parseFile(safeEnvPath, 1000); len(res) != 0 {
		t.Errorf("expected 0 findings for safe env crontab, got %d: %+v", len(res), res)
	}

	// 3. Dangerous env var in a non-writable crontab (mode 0400, owned by user 1000)
	roContent := "LD_PRELOAD=/tmp/evil.so\n"
	roPath := filepath.Join(tmpDir, "ro_crontab")
	if err := os.WriteFile(roPath, []byte(roContent), 0400); err != nil {
		t.Fatalf("failed to write read-only fixture: %v", err)
	}
	if res := parseFile(roPath, 1000); len(res) != 0 {
		t.Errorf("expected 0 findings for non-writable dangerous env crontab, got %d: %+v", len(res), res)
	}

	// 4. System maintenance skip patterns
	skipContent := strings.Join([]string{
		"* * * * * root /usr/bin/run-parts /etc/cron.daily",
		"* * * * * root /usr/sbin/anacron -s",
		"* * * * * root /usr/bin/popularity-contest",
		"* * * * * root /usr/sbin/checkarray",
		"* * * * * root /usr/bin/ua-reboot",
		"* * * * * root /usr/bin/ubuntu-advantage",
		"* * * * * root /usr/bin/apt-get update",
		"* * * * * root /usr/bin/dpkg --configure -a",
		"* * * * * root /usr/bin/update-notifier",
	}, "\n") + "\n"
	skipPath := filepath.Join(tmpDir, "skip_crontab")
	if err := os.WriteFile(skipPath, []byte(skipContent), 0666); err != nil {
		t.Fatalf("failed to write skip fixture: %v", err)
	}
	if res := parseFile(skipPath, 1000); len(res) != 0 {
		t.Errorf("expected 0 findings for maintenance skip patterns, got %d: %+v", len(res), res)
	}
}

// testCronJobsEmptyAndMissingPath tests behavior with empty or nonexistent crontabs (T0.5.3).
func testCronJobsEmptyAndMissingPath(t *testing.T) {
	tmpDir := t.TempDir()

	emptyPath := filepath.Join(tmpDir, "empty_crontab")
	if err := os.WriteFile(emptyPath, []byte(""), 0644); err != nil {
		t.Fatalf("failed to write empty file: %v", err)
	}
	if res := parseFile(emptyPath, 1000); len(res) != 0 {
		t.Errorf("expected 0 findings for empty file, got %d: %+v", len(res), res)
	}

	missingPath := filepath.Join(tmpDir, "nonexistent_crontab")
	if res := parseFile(missingPath, 1000); len(res) != 0 {
		t.Errorf("expected 0 findings for missing file, got %d: %+v", len(res), res)
	}
}

// testCronJobsMalformedLine tests resilience against truncated fields, bad syntax, and CRLF (T0.5.4).
func testCronJobsMalformedLine(t *testing.T) {
	// Directly verify analyzeCronLine on truncated fields (< 6)
	if res := analyzeCronLine("* * * * *", "test", 1000); res != nil {
		t.Errorf("expected nil for 5-field line, got: %+v", res)
	}
	if res := analyzeCronLine("* *", "test", 1000); res != nil {
		t.Errorf("expected nil for 2-field line, got: %+v", res)
	}
	if res := analyzeCronLine("", "test", 1000); res != nil {
		t.Errorf("expected nil for empty line, got: %+v", res)
	}

	tmpDir := t.TempDir()

	// Lines with fewer than 6 fields, trailing wrappers, env assignments only, and CRLF endings
	malformedContent := "* * * * *\n" +
		"* *\n" +
		"* * * * * root sudo -u\n" +
		"ONLY_VAR=123\n" +
		string([]byte{0x00, 0xff, 0xfe, 0x01, 0x02, '\n'}) +
		"15 2 * * * root /bin/tar czf /opt/backup.tgz *\r\n"

	malPath := filepath.Join(tmpDir, "malformed_crontab")
	if err := os.WriteFile(malPath, []byte(malformedContent), 0644); err != nil {
		t.Fatalf("failed to write malformed crontab: %v", err)
	}

	// Should not panic, and properly parse the trailing wrappers (safe INFO) and valid CRLF line (CRITICAL)
	results := parseFile(malPath, 1000)
	if len(results) != 2 {
		t.Fatalf("expected 2 results from malformed crontab (1 INFO root job, 1 CRITICAL wildcard), got %d: %+v", len(results), results)
	}

	// 1. Trailing sudo -u has 6+ fields and root owner -> parsed as benign root job INFO
	if results[0].Command != "sudo -u" || results[0].IsDangerous || results[0].RiskLevel != "INFO" {
		t.Errorf("unexpected first result: %+v", results[0])
	}

	// 2. CRLF line properly parsed as wildcard injection
	if results[1].Command != "/bin/tar czf /opt/backup.tgz *" || !results[1].IsDangerous || !strings.Contains(results[1].Reason, "Wildcard Injection") {
		t.Errorf("unexpected second result: %+v", results[1])
	}
}

// testCronJobsLineLongerThan64KiB verifies lines > 64 KiB are processed without bufio.ErrTooLong (#113 / T0.5.5).
func testCronJobsLineLongerThan64KiB(t *testing.T) {
	tmpDir := t.TempDir()

	hugeComment := "# " + strings.Repeat("A", 70000) + "\n"
	validCron := "15 2 * * * root /bin/tar czf /opt/backup.tgz *\n"
	longFilePath := filepath.Join(tmpDir, "long_crontab")
	if err := os.WriteFile(longFilePath, []byte(hugeComment+validCron), 0644); err != nil {
		t.Fatalf("failed to write long crontab file: %v", err)
	}

	results := parseFile(longFilePath, 1000)
	if len(results) != 1 {
		t.Fatalf("expected 1 result after >70KiB line, got %d: %+v", len(results), results)
	}
	if !strings.Contains(results[0].Reason, "Wildcard Injection") {
		t.Errorf("expected wildcard injection finding, got: %+v", results[0])
	}
}

// testCronJobsPermissionDenied tests graceful degradation on unreadable files (T0.5.6).
func testCronJobsPermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping permission denied test when running as root (root ignores 0000 perms)")
	}

	tmpDir := t.TempDir()
	unreadablePath := filepath.Join(tmpDir, "unreadable_crontab")
	if err := os.WriteFile(unreadablePath, []byte("15 2 * * * root /bin/tar *\n"), 0000); err != nil {
		t.Fatalf("failed to write unreadable file: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(unreadablePath, 0644)
	})

	results := parseFile(unreadablePath, os.Getuid())
	if len(results) != 0 {
		t.Errorf("expected 0 results on unreadable crontab, got %d: %+v", len(results), results)
	}
}

// testCronJobsSymlinkLoopAndDangling tests dangling symlinks and circular symlink loops (T0.5.7).
func testCronJobsSymlinkLoopAndDangling(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Dangling symlink
	dangling := filepath.Join(tmpDir, "dangling_crontab")
	if err := os.Symlink("/nonexistent/target/path", dangling); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	if res := parseFile(dangling, 1000); len(res) != 0 {
		t.Errorf("expected 0 findings for dangling symlink, got %d", len(res))
	}

	// 2. Symlink loop
	loop := filepath.Join(tmpDir, "loop_crontab")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatalf("failed to create symlink loop: %v", err)
	}
	if res := parseFile(loop, 1000); len(res) != 0 {
		t.Errorf("expected 0 findings for symlink loop, got %d", len(res))
	}
}

// testCronJobsDACCombinations tests POSIX DAC evaluation order with swapped UserContext (T0.5.9).
func testCronJobsDACCombinations(t *testing.T) {
	tmpDir := t.TempDir()

	InitUserContext()
	origCtx := cachedUserCtx
	currUID := os.Getuid()
	currGID := os.Getgid()

	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	// Non-root context matching file ownership (currUID)
	testCtx := &UserContext{
		UID:  currUID,
		GID:  currGID,
		GIDs: map[int]bool{currGID: true},
	}
	if currUID == 0 {
		// When running as root, mock non-root context (UID 1000) to verify POSIX DAC evaluation order
		testCtx.UID = 1000
		testCtx.GID = 1000
		testCtx.GIDs = map[int]bool{1000: true}
	}
	cachedUserCtx = testCtx

	// 1. Direct POSIX DAC evaluation order tests on UserContext.CanWrite
	// - Owner precedence: If user owns file, ONLY owner write bit is checked (mode 0002 -> false)
	if testCtx.CanWrite(testCtx.UID, 9999, 0002) {
		t.Errorf("CanWrite failed: owner with mode 0002 must return false (owner bit takes precedence)")
	}
	// - Owner writable: mode 0600 -> true
	if !testCtx.CanWrite(testCtx.UID, 9999, 0600) {
		t.Errorf("CanWrite failed: owner with mode 0600 must return true")
	}
	// - Group writable: mode 0020 when user is in group -> true
	if !testCtx.CanWrite(9999, testCtx.GID, 0020) {
		t.Errorf("CanWrite failed: group member with mode 0020 must return true")
	}
	// - Other writable: mode 0002 when user is neither owner nor group -> true
	if !testCtx.CanWrite(9999, 9999, 0002) {
		t.Errorf("CanWrite failed: other user with mode 0002 must return true")
	}

	// 2. Owner write vs owner read-only on dangerous env var in crontab file
	crontabRO := filepath.Join(tmpDir, "crontab_ro")
	if err := os.WriteFile(crontabRO, []byte("LD_PRELOAD=/tmp/evil.so\n"), 0400); err != nil {
		t.Fatalf("failed to create ro crontab: %v", err)
	}
	crontabRW := filepath.Join(tmpDir, "crontab_rw")
	if err := os.WriteFile(crontabRW, []byte("LD_PRELOAD=/tmp/evil.so\n"), 0600); err != nil {
		t.Fatalf("failed to create rw crontab: %v", err)
	}

	// Mode 0400: user owns file but owner write bit is 0 -> CanWrite is false -> 0 findings
	if res := parseFile(crontabRO, cachedUserCtx.UID); len(res) != 0 {
		t.Errorf("expected 0 findings for mode 0400 crontab, got %d", len(res))
	}
	// Mode 0600: user owns file and owner write bit is 1 -> CanWrite is true -> 1 finding
	if res := parseFile(crontabRW, cachedUserCtx.UID); len(res) != 1 {
		t.Errorf("expected 1 finding for mode 0600 crontab, got %d", len(res))
	}

	// 3. Target script writability: place targets inside a non-writable parent dir (0555)
	// to isolate script file writability from parent directory writability.
	roDir := filepath.Join(tmpDir, "ro_dir")
	if err := os.Mkdir(roDir, 0755); err != nil {
		t.Fatalf("failed to create ro_dir: %v", err)
	}

	targetRO := filepath.Join(roDir, "target_ro.sh")
	if err := os.WriteFile(targetRO, []byte("#!/bin/sh\n"), 0400); err != nil {
		t.Fatalf("failed to create target_ro: %v", err)
	}
	targetRW := filepath.Join(roDir, "target_rw.sh")
	if err := os.WriteFile(targetRW, []byte("#!/bin/sh\n"), 0600); err != nil {
		t.Fatalf("failed to create target_rw: %v", err)
	}

	// Change roDir to 0555 (read-only) so parent directory is not writable
	if err := os.Chmod(roDir, 0555); err != nil {
		t.Fatalf("failed to chmod ro_dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(roDir, 0755)
	})

	// Non-root cron job (e.g. nobody)
	lineRO := "* * * * * nobody " + targetRO
	lineRW := "* * * * * nobody " + targetRW

	// Mode 0400: target is read-only, parent is read-only, non-root job -> nil (no finding)
	if res := analyzeCronLine(lineRO, "cron", cachedUserCtx.UID); res != nil {
		t.Errorf("expected nil for read-only target in read-only dir under non-root job, got: %+v", res)
	}

	// Mode 0600: target is writable -> flagged as CRITICAL WRITABLE target
	resRW := analyzeCronLine(lineRW, "cron", cachedUserCtx.UID)
	if resRW == nil || !resRW.IsDangerous || !strings.Contains(resRW.Reason, "WRITABLE target: "+targetRW) {
		t.Errorf("expected WRITABLE target for targetRW, got: %+v", resRW)
	}

	// Root cron executing targetRO: when owned by unprivileged UID (1000), flags unprivileged owner
	if resRoot := analyzeCronLine("* * * * * root "+targetRO, "cron", cachedUserCtx.UID); resRoot != nil {
		if !strings.Contains(resRoot.Reason, "Root cron executes target owned by unprivileged user") {
			t.Errorf("expected unprivileged owner finding for root cron on targetRO, got: %+v", resRoot)
		}
	}
}

// testCronJobsResultLevelGolden validates normalized T0.5.1 results against char_cronjobs.json (T0.5.10).
func testCronJobsResultLevelGolden(t *testing.T) {
	tmpDir := t.TempDir()

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:  1000,
		GID:  1000,
		GIDs: map[int]bool{1000: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	cronPath, _, _ := buildPositiveCronFixture(t, tmpDir)
	results := parseFile(cronPath, 1000)

	if len(results) != 5 {
		t.Fatalf("expected 5 results to match golden, got %d", len(results))
	}

	var normalized []CronJobResult
	for _, r := range results {
		normalized = append(normalized, normalizeCronJobResult(r, tmpDir))
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(normalized); err != nil {
		t.Fatalf("failed to encode normalized results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_cronjobs.json")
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

// testCronJobsHostScannersNoPanic ensures live scanner entry points execute without panic.
func testCronJobsHostScannersNoPanic(t *testing.T) {
	// ScanCronJobs reads standard host cron paths
	_, err := ScanCronJobs()
	if err != nil {
		t.Errorf("ScanCronJobs failed: %v", err)
	}

	// ScanAnacronWritability reads /etc/anacrontab
	_, err = ScanAnacronWritability()
	if err != nil {
		t.Errorf("ScanAnacronWritability failed: %v", err)
	}

	// ScanSystemdTimers reads systemd paths
	_, err = ScanSystemdTimers()
	if err != nil {
		t.Errorf("ScanSystemdTimers failed: %v", err)
	}
}
