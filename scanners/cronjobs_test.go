package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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
	if err := os.Chmod(writableJob, 0777); err != nil {
		t.Fatalf("failed to chmod writable job: %v", err)
	}

	wdir := filepath.Join(tmpDir, "wdir")
	if err := os.Mkdir(wdir, 0777); err != nil {
		t.Fatalf("failed to create writable target dir: %v", err)
	}
	if err := os.Chmod(wdir, 0777); err != nil {
		t.Fatalf("failed to chmod writable target dir: %v", err)
	}
	missingJob := filepath.Join(wdir, "missing_job.sh")

	cronContent := fmt.Sprintf(
		"LD_PRELOAD=/tmp/evil.so\n"+
			"* * * * * root %s\n"+
			"* * * * * root %s\n"+
			"0 * * * * root cd /var/www/html && sudo -u root python3 .hidden_backdoor.py\n"+
			"15 2 * * * root /bin/tar czf /opt/backup.tgz %s/*\n",
		writableJob, missingJob, wdir,
	)

	cronPath := filepath.Join(tmpDir, "crontab")
	if err := os.WriteFile(cronPath, []byte(cronContent), 0666); err != nil {
		t.Fatalf("failed to create crontab file: %v", err)
	}
	if err := os.Chmod(cronPath, 0666); err != nil {
		t.Fatalf("failed to chmod crontab file: %v", err)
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

	results := parseFile(cronPath)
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
	if err := os.Chmod(commentPath, 0666); err != nil {
		t.Fatalf("failed to chmod comment fixture: %v", err)
	}
	if res := parseFile(commentPath); len(res) != 0 {
		t.Errorf("expected 0 findings for commented crontab, got %d: %+v", len(res), res)
	}

	// 2. Safe environment variables in a writable crontab
	safeEnvContent := "MAILTO=root\nHOME=/root\nSHELL_OPTIONS=safe\n"
	safeEnvPath := filepath.Join(tmpDir, "safe_env_crontab")
	if err := os.WriteFile(safeEnvPath, []byte(safeEnvContent), 0666); err != nil {
		t.Fatalf("failed to write safe env fixture: %v", err)
	}
	if err := os.Chmod(safeEnvPath, 0666); err != nil {
		t.Fatalf("failed to chmod safe env fixture: %v", err)
	}
	if res := parseFile(safeEnvPath); len(res) != 0 {
		t.Errorf("expected 0 findings for safe env crontab, got %d: %+v", len(res), res)
	}

	// 3. Dangerous env var in a non-writable crontab (mode 0400, owned by user 1000)
	roContent := "LD_PRELOAD=/tmp/evil.so\n"
	roPath := filepath.Join(tmpDir, "ro_crontab")
	if err := os.WriteFile(roPath, []byte(roContent), 0400); err != nil {
		t.Fatalf("failed to write read-only fixture: %v", err)
	}
	if res := parseFile(roPath); len(res) != 0 {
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
	if res := parseFile(skipPath); len(res) != 0 {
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
	if res := parseFile(emptyPath); len(res) != 0 {
		t.Errorf("expected 0 findings for empty file, got %d: %+v", len(res), res)
	}

	missingPath := filepath.Join(tmpDir, "nonexistent_crontab")
	if res := parseFile(missingPath); len(res) != 0 {
		t.Errorf("expected 0 findings for missing file, got %d: %+v", len(res), res)
	}
}

// testCronJobsMalformedLine tests resilience against truncated fields, bad syntax, and CRLF (T0.5.4).
func testCronJobsMalformedLine(t *testing.T) {
	// Directly verify analyzeCronLine on truncated fields (< 6)
	if res := analyzeCronLine("* * * * *", "test"); res != nil {
		t.Errorf("expected nil for 5-field line, got: %+v", res)
	}
	if res := analyzeCronLine("* *", "test"); res != nil {
		t.Errorf("expected nil for 2-field line, got: %+v", res)
	}
	if res := analyzeCronLine("", "test"); res != nil {
		t.Errorf("expected nil for empty line, got: %+v", res)
	}

	tmpDir := t.TempDir()

	// Lines with fewer than 6 fields, trailing wrappers, env assignments only, and CRLF endings
	wildcardCmd := "/bin/tar czf /opt/backup.tgz " + tmpDir + "/*"
	malformedContent := "* * * * *\n" +
		"* *\n" +
		"* * * * * root sudo -u\n" +
		"ONLY_VAR=123\n" +
		string([]byte{0x00, 0xff, 0xfe, 0x01, 0x02, '\n'}) +
		"15 2 * * * root " + wildcardCmd + "\r\n"

	malPath := filepath.Join(tmpDir, "malformed_crontab")
	if err := os.WriteFile(malPath, []byte(malformedContent), 0644); err != nil {
		t.Fatalf("failed to write malformed crontab: %v", err)
	}

	// Should not panic, and properly parse the trailing wrappers (safe INFO) and valid CRLF line (CRITICAL)
	results := parseFile(malPath)
	if len(results) != 2 {
		t.Fatalf("expected 2 results from malformed crontab (1 INFO root job, 1 CRITICAL wildcard), got %d: %+v", len(results), results)
	}

	// 1. Trailing sudo -u has 6+ fields and root owner -> parsed as benign root job INFO
	if results[0].Command != "sudo -u" || results[0].IsDangerous || results[0].RiskLevel != "INFO" {
		t.Errorf("unexpected first result: %+v", results[0])
	}

	// 2. CRLF line properly parsed as wildcard injection
	if results[1].Command != wildcardCmd || !results[1].IsDangerous || !strings.Contains(results[1].Reason, "Wildcard Injection") {
		t.Errorf("unexpected second result: %+v", results[1])
	}
}

// testCronJobsLineLongerThan64KiB verifies lines > 64 KiB are processed without bufio.ErrTooLong (#113 / T0.5.5).
func testCronJobsLineLongerThan64KiB(t *testing.T) {
	tmpDir := t.TempDir()

	hugeComment := "# " + strings.Repeat("A", 70000) + "\n"
	validCron := "15 2 * * * root /bin/tar czf /opt/backup.tgz " + tmpDir + "/*\n"
	longFilePath := filepath.Join(tmpDir, "long_crontab")
	if err := os.WriteFile(longFilePath, []byte(hugeComment+validCron), 0644); err != nil {
		t.Fatalf("failed to write long crontab file: %v", err)
	}

	results := parseFile(longFilePath)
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

	results := parseFile(unreadablePath)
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
	if res := parseFile(dangling); len(res) != 0 {
		t.Errorf("expected 0 findings for dangling symlink, got %d", len(res))
	}

	// 2. Symlink loop
	loop := filepath.Join(tmpDir, "loop_crontab")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatalf("failed to create symlink loop: %v", err)
	}
	if res := parseFile(loop); len(res) != 0 {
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
	if res := parseFile(crontabRO); len(res) != 0 {
		t.Errorf("expected 0 findings for mode 0400 crontab, got %d", len(res))
	}
	// Mode 0600: user owns file and owner write bit is 1 -> CanWrite is true -> 1 finding
	if res := parseFile(crontabRW); len(res) != 1 {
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
	if res := analyzeCronLine(lineRO, "cron"); res != nil {
		t.Errorf("expected nil for read-only target in read-only dir under non-root job, got: %+v", res)
	}

	// Mode 0600: target is writable -> flagged as CRITICAL WRITABLE target
	resRW := analyzeCronLine(lineRW, "cron")
	if resRW == nil || !resRW.IsDangerous || !strings.Contains(resRW.Reason, "WRITABLE target: "+targetRW) {
		t.Errorf("expected WRITABLE target for targetRW, got: %+v", resRW)
	}

	// Root cron executing targetRO: when owned by unprivileged UID (1000), flags unprivileged owner
	if resRoot := analyzeCronLine("* * * * * root "+targetRO, "cron"); resRoot != nil {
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
	results := parseFile(cronPath)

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

// TestStripCronWrappers covers boundary and wrapper stripping cases (T3.0.4).
func TestStripCronWrappers(t *testing.T) {
	cases := []struct {
		name     string
		tokens   []string
		wantIdx  int
		wantSudo bool
	}{
		{
			name:     "empty_tokens",
			tokens:   nil,
			wantIdx:  0,
			wantSudo: false,
		},
		{
			name:     "only_env_assignments",
			tokens:   []string{"FOO=bar", "BAZ=123"},
			wantIdx:  2,
			wantSudo: false,
		},
		{
			name:     "env_assignments_before_command",
			tokens:   []string{"FOO=bar", "BAZ=1", "/usr/local/bin/backup", "--fast"},
			wantIdx:  2,
			wantSudo: false,
		},
		{
			name:     "sudo_with_user_flag",
			tokens:   []string{"sudo", "-u", "www-data", "/usr/bin/php", "index.php"},
			wantIdx:  3,
			wantSudo: true,
		},
		{
			name:     "sudo_with_group_and_short_flag",
			tokens:   []string{"/usr/bin/sudo", "-g", "adm", "-E", "/bin/sh", "run.sh"},
			wantIdx:  4,
			wantSudo: true,
		},
		{
			name:     "env_and_nice_flags",
			tokens:   []string{"env", "-i", "nice", "-10", "/opt/agent"},
			wantIdx:  4,
			wantSudo: false,
		},
		{
			name:     "only_wrappers_truncated_sudo",
			tokens:   []string{"sudo", "-u"},
			wantIdx:  3,
			wantSudo: true,
		},
		{
			name:     "only_wrappers_env_nohup",
			tokens:   []string{"env", "-i", "nohup"},
			wantIdx:  3,
			wantSudo: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotIdx, gotSudo := stripCronWrappers(tc.tokens)
			if gotIdx != tc.wantIdx || gotSudo != tc.wantSudo {
				t.Errorf("stripCronWrappers(%v) = (%d, %v), want (%d, %v)",
					tc.tokens, gotIdx, gotSudo, tc.wantIdx, tc.wantSudo)
			}
		})
	}
}

// TestClassifySuspiciousRootCron covers suspicious root cron heuristics and benign boundaries (T3.0.4).
func TestClassifySuspiciousRootCron(t *testing.T) {
	cases := []struct {
		name        string
		tgt         cronExtractedTarget
		command     string
		wantFlagged bool
		wantSubstr  string
	}{
		{
			name:        "hidden_dotfile",
			tgt:         cronExtractedTarget{path: "/opt/scripts/.hidden.sh"},
			command:     "/opt/scripts/.hidden.sh",
			wantFlagged: true,
			wantSubstr:  "hidden script execution",
		},
		{
			name:        "tmp_directory",
			tgt:         cronExtractedTarget{path: "/tmp/runner.sh"},
			command:     "/tmp/runner.sh",
			wantFlagged: true,
			wantSubstr:  "non-standard/web directory: /tmp/runner.sh",
		},
		{
			name:        "var_www_working_dir",
			tgt:         cronExtractedTarget{path: "/var/www/html/job.php", workingDir: "/var/www/html"},
			command:     "cd /var/www/html && php job.php",
			wantFlagged: true,
			wantSubstr:  "non-standard/web directory: /var/www/html",
		},
		{
			name:        "secret_keyword_in_command",
			tgt:         cronExtractedTarget{path: "/opt/bin/dump.sh"},
			command:     "/opt/bin/dump.sh --secret-token",
			wantFlagged: true,
			wantSubstr:  "suspicious script keyword",
		},
		{
			name:        "backdoor_keyword_in_target",
			tgt:         cronExtractedTarget{path: "/opt/bin/backdoor.sh"},
			command:     "/opt/bin/backdoor.sh",
			wantFlagged: true,
			wantSubstr:  "suspicious script keyword",
		},
		{
			name:        "has_sudo_from_root",
			tgt:         cronExtractedTarget{path: "/usr/local/bin/backup.sh", hasSudo: true},
			command:     "sudo /usr/local/bin/backup.sh",
			wantFlagged: true,
			wantSubstr:  "invokes sudo from root",
		},
		{
			name:        "benign_standard_binary",
			tgt:         cronExtractedTarget{path: "/usr/local/bin/backup.sh"},
			command:     "/usr/local/bin/backup.sh --quiet",
			wantFlagged: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, flagged := classifySuspiciousRootCron(tc.tgt, tc.command)
			if flagged != tc.wantFlagged {
				t.Fatalf("classifySuspiciousRootCron(%+v, %q) flagged=%v (reason=%q), want %v",
					tc.tgt, tc.command, flagged, reason, tc.wantFlagged)
			}
			if tc.wantFlagged && !strings.Contains(reason, tc.wantSubstr) {
				t.Errorf("reason %q missing expected substring %q", reason, tc.wantSubstr)
			}
		})
	}
}

// TestDetectCronWildcardInjection covers wildcard injection triggers and safe boundaries (T3.0.4).
func TestDetectCronWildcardInjection(t *testing.T) {
	tmpDir := t.TempDir()
	rwDir := filepath.Join(tmpDir, "rw_dir")
	if err := os.Mkdir(rwDir, 0777); err != nil {
		t.Fatalf("mkdir rwDir: %v", err)
	}
	if err := os.Chmod(rwDir, 0777); err != nil {
		t.Fatalf("chmod rwDir: %v", err)
	}
	roDir := filepath.Join(tmpDir, "ro_dir")
	if err := os.Mkdir(roDir, 0555); err != nil {
		t.Fatalf("mkdir roDir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0755) })

	userCtx := &UserContext{
		UID:      os.Getuid() + 1,
		GID:      os.Getgid() + 1,
		Username: "tester",
		GIDs:     map[int]bool{os.Getgid() + 1: true},
	}

	cases := []struct {
		name        string
		command     string
		owner       string
		isRoot      bool
		wantFlagged bool
		wantCmd     string
	}{
		{
			name:        "tar_wildcard_cd_writable",
			command:     "cd " + rwDir + " && /bin/tar czf /opt/backup.tgz *",
			owner:       "root",
			isRoot:      true,
			wantFlagged: true,
			wantCmd:     "tar",
		},
		{
			name:        "chown_wildcard_writable_path",
			command:     "chown root:root " + rwDir + "/*",
			owner:       "root",
			isRoot:      true,
			wantFlagged: true,
			wantCmd:     "chown",
		},
		{
			name:        "rsync_wildcard_writable_path",
			command:     "rsync -a " + rwDir + "/* /srv/dst/",
			owner:       "root",
			isRoot:      true,
			wantFlagged: true,
			wantCmd:     "rsync",
		},
		{
			name:        "other_user_writable_dir",
			command:     "cd " + rwDir + " && /bin/tar czf /tmp/out.tgz *",
			owner:       "nobody",
			isRoot:      false,
			wantFlagged: true,
			wantCmd:     "tar",
		},
		{
			name:        "neg_cron_wild_root_no_cd",
			command:     "/bin/tar czf /opt/backup.tgz *",
			owner:       "root",
			isRoot:      true,
			wantFlagged: false,
		},
		{
			name:        "neg_cron_wild_ro_dir",
			command:     "cd " + roDir + " && /bin/tar czf /opt/backup.tgz *",
			owner:       "root",
			isRoot:      true,
			wantFlagged: false,
		},
		{
			name:        "neg_cron_wild_ro_explicit_path",
			command:     "chown root:root " + roDir + "/*",
			owner:       "root",
			isRoot:      true,
			wantFlagged: false,
		},
		{
			name:        "neg_single_quoted_star",
			command:     "cd " + rwDir + " && /bin/tar czf /opt/backup.tgz '*'",
			owner:       "root",
			isRoot:      true,
			wantFlagged: false,
		},
		{
			name:        "neg_double_quoted_star",
			command:     "cd " + rwDir + " && /bin/tar czf /opt/backup.tgz \"*\"",
			owner:       "root",
			isRoot:      true,
			wantFlagged: false,
		},
		{
			name:        "neg_exclude_flag_wildcard",
			command:     "cd " + rwDir + " && /bin/tar --exclude=*.log -czf /opt/backup.tgz /var/log/syslog",
			owner:       "root",
			isRoot:      true,
			wantFlagged: false,
		},
		{
			name:        "neg_escaped_star",
			command:     "cd " + rwDir + " && /bin/tar czf /opt/backup.tgz \\*",
			owner:       "root",
			isRoot:      true,
			wantFlagged: false,
		},
		{
			name:        "neg_same_unpriv_user",
			command:     "cd " + rwDir + " && /bin/tar czf /tmp/out.tgz *",
			owner:       "tester",
			isRoot:      false,
			wantFlagged: false,
		},
		{
			name:        "benign_tar_without_wildcard",
			command:     "/bin/tar czf /opt/backup.tgz /var/log/syslog",
			owner:       "root",
			isRoot:      true,
			wantFlagged: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, flagged := detectCronWildcardInjection(tc.command, tc.owner, tc.isRoot, userCtx)
			if flagged != tc.wantFlagged {
				t.Fatalf("detectCronWildcardInjection(%q) flagged=%v (reason=%q), want %v",
					tc.command, flagged, reason, tc.wantFlagged)
			}
			if tc.wantFlagged && !strings.Contains(reason, "'"+tc.wantCmd+"'") {
				t.Errorf("reason %q missing expected command %q", reason, tc.wantCmd)
			}
		})
	}
}

// TestParseSystemdExecTargets covers T3.0.1, T3.0.2, T3.0.3, and nil safety for parseSystemdUnitInfo.
func TestParseSystemdExecTargets(t *testing.T) {
	t.Run("T3.0.1_ParserFormatsAndEdgeInputs", func(t *testing.T) {
		cases := []struct {
			name  string
			input string
			want  []string
		}{
			{
				name:  "empty",
				input: "",
				want:  nil,
			},
			{
				name:  "comments_and_blank_lines",
				input: "# comment\n   # indented\n\n\t\n",
				want:  nil,
			},
			{
				name:  "crlf_tabs_spaces_and_modifiers",
				input: "[Service]\r\n\tExecStartPre=-/opt/pre.sh --init\r\n  ExecStart=@/opt/main.sh arg1\r\nExecStartPost=+/opt/post.sh\r\nExecStart=!/opt/cap.sh\r\n",
				want:  []string{"/opt/pre.sh", "/opt/main.sh", "/opt/post.sh", "/opt/cap.sh"},
			},
			{
				name:  "utf8_bom",
				input: "\uFEFFExecStart=/usr/local/bin/bom-worker --run\n",
				want:  []string{"/usr/local/bin/bom-worker"},
			},
			{
				name:  "relative_paths_ignored",
				input: "ExecStart=bin/relative.sh\nExecStartPre=-local/pre.sh\nExecStart=/usr/bin/abs.sh\n",
				want:  []string{"/usr/bin/abs.sh"},
			},
			{
				name:  "quoted_paths_with_spaces",
				input: "ExecStart=\"/opt/my app/bin/worker\" --daemon\nExecStartPre=-'/opt/space dir/pre.sh' arg1\nExecStartPost=\"/opt/simple/post.sh\"\n",
				want:  []string{"/opt/my app/bin/worker", "/opt/space dir/pre.sh", "/opt/simple/post.sh"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, got := parseSystemdUnitInfo(strings.NewReader(tc.input))
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("parseSystemdUnitInfo(%q) targets = %#v, want %#v", tc.input, got, tc.want)
				}
			})
		}
	})

	t.Run("T3.0.2_LineLongerThan64KiB", func(t *testing.T) {
		longComment := "# " + strings.Repeat("A", 70*1024)
		longExec := "ExecStart=/usr/bin/oversized " + strings.Repeat("--opt=1 ", 9000)
		input := longComment + "\n" + longExec + "\nExecStartPost=/usr/bin/after_long\n"
		_, got := parseSystemdUnitInfo(strings.NewReader(input))
		want := []string{"/usr/bin/oversized", "/usr/bin/after_long"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("T3.0.3_NonUTF8AndNULBytes", func(t *testing.T) {
		raw := append([]byte{0x00, 0xff, 0xfe, 0x01, '\n'}, []byte("ExecStart=/usr/bin/after_nul\n")...)
		_, got := parseSystemdUnitInfo(bytes.NewReader(raw))
		want := []string{"/usr/bin/after_nul"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("nil_reader", func(t *testing.T) {
		if _, got := parseSystemdUnitInfo(nil); got != nil {
			t.Fatalf("parseSystemdUnitInfo(nil) targets = %#v, want nil", got)
		}
	})
}

// TestScanSystemdTimersInternal covers T3.0.6, T3.0.7, and T3.1.A8 on temp systemd unit trees.
func TestScanSystemdTimersInternal(t *testing.T) {
	tmpDir := t.TempDir()
	systemdDir := filepath.Join(tmpDir, "systemd")
	externalDir := filepath.Join(tmpDir, "external")
	if err := os.MkdirAll(systemdDir, 0755); err != nil {
		t.Fatalf("mkdir systemdDir: %v", err)
	}
	if err := os.MkdirAll(externalDir, 0755); err != nil {
		t.Fatalf("mkdir externalDir: %v", err)
	}

	// 1. Writable unit file (world-writable 0666; Chmod explicitly to bypass umask)
	writableUnit := filepath.Join(systemdDir, "writable.timer")
	if err := os.WriteFile(writableUnit, []byte("[Timer]\nOnBootSec=1min\n"), 0666); err != nil {
		t.Fatalf("write writableUnit: %v", err)
	}
	if err := os.Chmod(writableUnit, 0666); err != nil {
		t.Fatalf("chmod writableUnit: %v", err)
	}

	// 2. Symlink to writable target vs symlink to /dev/null (masked unit)
	writableTarget := filepath.Join(externalDir, "target.service")
	if err := os.WriteFile(writableTarget, []byte("[Service]\nExecStart=/bin/true\n"), 0666); err != nil {
		t.Fatalf("write writableTarget: %v", err)
	}
	if err := os.Chmod(writableTarget, 0666); err != nil {
		t.Fatalf("chmod writableTarget: %v", err)
	}
	symWritable := filepath.Join(systemdDir, "sym_writable.service")
	if err := os.Symlink(writableTarget, symWritable); err != nil {
		t.Fatalf("symlink symWritable: %v", err)
	}
	symDevNull := filepath.Join(systemdDir, "masked.service")
	if err := os.Symlink("/dev/null", symDevNull); err != nil {
		t.Fatalf("symlink symDevNull: %v", err)
	}

	// 3. Read-only unit executing a writable ExecStart script
	writableScript := filepath.Join(externalDir, "exec_writable.sh")
	if err := os.WriteFile(writableScript, []byte("#!/bin/sh\necho hi\n"), 0777); err != nil {
		t.Fatalf("write writableScript: %v", err)
	}
	if err := os.Chmod(writableScript, 0777); err != nil {
		t.Fatalf("chmod writableScript: %v", err)
	}
	roUnitWritableExec := filepath.Join(systemdDir, "ro_exec.service")
	if err := os.WriteFile(roUnitWritableExec, []byte("[Service]\nExecStart="+writableScript+"\n"), 0644); err != nil {
		t.Fatalf("write roUnitWritableExec: %v", err)
	}

	// 4. Benign read-only unit (0644) + non-writable binary (0755)
	benignBin := filepath.Join(externalDir, "benign_bin")
	if err := os.WriteFile(benignBin, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatalf("write benignBin: %v", err)
	}
	benignUnit := filepath.Join(systemdDir, "benign.service")
	if err := os.WriteFile(benignUnit, []byte("[Service]\nExecStart="+benignBin+"\n"), 0644); err != nil {
		t.Fatalf("write benignUnit: %v", err)
	}

	// 5. Heavy irrelevant subdir (.git) must be pruned even if it contains a writable unit
	gitSubdir := filepath.Join(systemdDir, ".git")
	if err := os.MkdirAll(gitSubdir, 0755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	gitUnit := filepath.Join(gitSubdir, "ignored.service")
	if err := os.WriteFile(gitUnit, []byte("[Service]\nExecStart=/bin/true\n"), 0666); err != nil {
		t.Fatalf("write gitUnit: %v", err)
	}
	if err := os.Chmod(gitUnit, 0666); err != nil {
		t.Fatalf("chmod gitUnit: %v", err)
	}

	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	// Use a non-owner unprivileged UID/GID so 0644/0755 owned by test runner UID are read-only
	// while 0666/0777 remain world-writable regardless of whether tests run as root or user.
	cachedUserCtx = &UserContext{
		UID:  os.Getuid() + 1,
		GID:  os.Getgid() + 1,
		GIDs: map[int]bool{os.Getgid() + 1: true},
	}

	results, err := scanSystemdTimersInternal([]string{systemdDir, filepath.Join(tmpDir, "missing")})
	if err != nil {
		t.Fatalf("scanSystemdTimersInternal failed: %v", err)
	}

	if len(results) != 3 {
		t.Fatalf("expected 3 findings (writable unit, writable symlink target, writable ExecStart), got %d: %+v", len(results), results)
	}

	foundReasons := make(map[string]string)
	for _, r := range results {
		foundReasons[r.Path] = r.Reason
	}
	if !strings.Contains(foundReasons[writableUnit], "Writable systemd unit file (world-writeable)") {
		t.Errorf("unexpected reason for writableUnit: %q", foundReasons[writableUnit])
	}
	if !strings.Contains(foundReasons[symWritable], "Systemd symlink target is writable: "+writableTarget) {
		t.Errorf("unexpected reason for symWritable: %q", foundReasons[symWritable])
	}
	if !strings.Contains(foundReasons[roUnitWritableExec], "Service executes a writable script/binary: "+writableScript) {
		t.Errorf("unexpected reason for roUnitWritableExec: %q", foundReasons[roUnitWritableExec])
	}
	if _, exists := foundReasons[symDevNull]; exists {
		t.Errorf("/dev/null symlink should be skipped, got finding: %q", foundReasons[symDevNull])
	}
	if _, exists := foundReasons[benignUnit]; exists {
		t.Errorf("benign 0644 unit + 0755 binary should not be flagged, got finding: %q", foundReasons[benignUnit])
	}

	// Nil userCtx safety
	if ok, rsn := isSystemdPathWritable(writableUnit, nil); ok || rsn != "" {
		t.Errorf("isSystemdPathWritable with nil userCtx returned (%v, %q), want (false, \"\")", ok, rsn)
	}
	cachedUserCtx = nil
	nilRes, err := scanSystemdTimersInternal([]string{systemdDir})
	if err != nil || len(nilRes) != 0 {
		t.Errorf("scanSystemdTimersInternal with nil userCtx = (%+v, %v), want empty/nil", nilRes, err)
	}
}

// TestCronSpecialSchedules covers @reboot/@daily/@hourly/... in system and user crontabs.
func TestCronSpecialSchedules(t *testing.T) {
	tmpDir := t.TempDir()

	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})
	cachedUserCtx = &UserContext{
		UID:  os.Getuid() + 1,
		GID:  os.Getgid() + 1,
		GIDs: map[int]bool{os.Getgid() + 1: true},
	}

	roDir := filepath.Join(tmpDir, "ro_dir")
	if err := os.Mkdir(roDir, 0755); err != nil {
		t.Fatalf("mkdir ro_dir: %v", err)
	}
	safeScript := filepath.Join(roDir, "safe.sh")
	if err := os.WriteFile(safeScript, []byte("#!/bin/sh\n"), 0444); err != nil {
		t.Fatalf("write safeScript: %v", err)
	}
	writableScript := filepath.Join(roDir, "writable.sh")
	if err := os.WriteFile(writableScript, []byte("#!/bin/sh\n"), 0777); err != nil {
		t.Fatalf("write writableScript: %v", err)
	}
	if err := os.Chmod(writableScript, 0777); err != nil {
		t.Fatalf("chmod writableScript: %v", err)
	}
	if err := os.Chmod(roDir, 0555); err != nil {
		t.Fatalf("chmod roDir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(roDir, 0755)
	})

	t.Run("system_crontabs_positive", func(t *testing.T) {
		specs := []string{"@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"}
		for _, spec := range specs {
			res := analyzeCronLine(spec+" root "+writableScript, "/etc/cron.d/custom")
			if res == nil {
				t.Fatalf("expected non-nil result for %s", spec)
			}
			if res.Schedule != spec || res.Owner != "root" || res.Command != writableScript || !res.IsDangerous {
				t.Errorf("unexpected result for %s: %+v", spec, res)
			}
		}
		// Non-root user running writable script in /etc/crontab
		res := analyzeCronLine("@daily nobody "+writableScript, "/etc/crontab")
		if res == nil || !res.IsDangerous || res.Owner != "nobody" || res.Schedule != "@daily" {
			t.Errorf("expected dangerous finding for @daily nobody writable script, got %+v", res)
		}
	})

	t.Run("user_crontabs_positive", func(t *testing.T) {
		res := analyzeCronLine("@reboot "+writableScript, "/var/spool/cron/crontabs/alice")
		if res == nil {
			t.Fatal("expected non-nil result for user crontab @reboot")
		}
		if res.Schedule != "@reboot" || res.Owner != "alice" || res.Command != writableScript || !res.IsDangerous {
			t.Errorf("unexpected user crontab result: %+v", res)
		}

		resRoot := analyzeCronLine("@hourly /tmp/evil_boot.sh", "/var/spool/cron/root")
		if resRoot == nil || !resRoot.IsRootJob || !resRoot.IsDangerous || resRoot.Schedule != "@hourly" {
			t.Errorf("unexpected root user crontab result: %+v", resRoot)
		}
	})

	t.Run("negative_boundaries", func(t *testing.T) {
		// System crontab missing command (< 3 fields) must return nil
		for _, line := range []string{"@reboot root", "@daily " + writableScript, "@hourly"} {
			if res := analyzeCronLine(line, "/etc/crontab"); res != nil {
				t.Errorf("expected nil for malformed system special line %q, got %+v", line, res)
			}
		}
		// User crontab missing command (< 2 fields) must return nil
		if res := analyzeCronLine("@reboot", "/var/spool/cron/crontabs/alice"); res != nil {
			t.Errorf("expected nil for malformed user special line, got %+v", res)
		}
		// Benign non-root user crontab entry must return nil
		if res := analyzeCronLine("@daily "+safeScript, "/var/spool/cron/crontabs/alice"); res != nil {
			t.Errorf("expected nil for benign non-root user special line, got %+v", res)
		}
		// Benign non-root system crontab entry must return nil
		if res := analyzeCronLine("@hourly nobody "+safeScript, "/etc/cron.d/benign"); res != nil {
			t.Errorf("expected nil for benign non-root system special line, got %+v", res)
		}
		// Standard 5-field malformed lines remain nil
		if res := analyzeCronLine("* * * * *", "/etc/crontab"); res != nil {
			t.Errorf("expected nil for 5-field line without command, got %+v", res)
		}
	})
}

// TestCronPercentStdinSeparator covers '%' stdin truncation vs '\%' literal unescaping.
func TestCronPercentStdinSeparator(t *testing.T) {
	tmpDir := t.TempDir()

	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})
	cachedUserCtx = &UserContext{
		UID:  os.Getuid() + 1,
		GID:  os.Getgid() + 1,
		GIDs: map[int]bool{os.Getgid() + 1: true},
	}

	roDir := filepath.Join(tmpDir, "ro_dir")
	if err := os.Mkdir(roDir, 0755); err != nil {
		t.Fatalf("mkdir ro_dir: %v", err)
	}
	safeScript := filepath.Join(roDir, "safe.sh")
	if err := os.WriteFile(safeScript, []byte("#!/bin/sh\n"), 0444); err != nil {
		t.Fatalf("write safeScript: %v", err)
	}
	writableScript := filepath.Join(roDir, "writable.sh")
	if err := os.WriteFile(writableScript, []byte("#!/bin/sh\n"), 0777); err != nil {
		t.Fatalf("write writableScript: %v", err)
	}
	if err := os.Chmod(writableScript, 0777); err != nil {
		t.Fatalf("chmod writableScript: %v", err)
	}
	if err := os.Chmod(roDir, 0555); err != nil {
		t.Fatalf("chmod roDir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(roDir, 0755)
	})

	t.Run("extractCronTargets_percent_handling", func(t *testing.T) {
		// Unescaped % strips stdin data (including chained operators after %)
		tgts := extractCronTargets("/usr/bin/mail -s alert admin % /tmp/stdin_only.sh && /tmp/ignored.sh")
		if len(tgts) != 1 || tgts[0].path != "/usr/bin/mail" {
			t.Fatalf("expected only /usr/bin/mail before %%, got %+v", tgts)
		}

		// Escaped \% is unescaped to % and does not truncate command
		escTgts := extractCronTargets("/usr/bin/date +\\%Y-\\%m-\\%d && /opt/after_escape.sh")
		if len(escTgts) != 2 || escTgts[0].path != "/usr/bin/date" || escTgts[1].path != "/opt/after_escape.sh" {
			t.Fatalf("expected 2 targets across escaped \\%%, got %+v", escTgts)
		}

		// Target filename with escaped \% followed by unescaped % stdin
		nameTgts := extractCronTargets("/opt/run\\%1.sh % /tmp/stdin.sh")
		if len(nameTgts) != 1 || nameTgts[0].path != "/opt/run%1.sh" {
			t.Fatalf("expected unescaped target /opt/run%%1.sh, got %+v", nameTgts)
		}

		// Leading unescaped % yields zero targets
		if emptyTgts := extractCronTargets("% /tmp/only_stdin.sh"); len(emptyTgts) != 0 {
			t.Fatalf("expected 0 targets for leading %%, got %+v", emptyTgts)
		}
	})

	t.Run("analyzeCronLine_positive_and_negative_percent", func(t *testing.T) {
		// Negative: writable path & wildcard in stdin after unescaped % must NOT be flagged
		negWritableStdin := "* * * * * nobody " + safeScript + " % " + writableScript
		if res := analyzeCronLine(negWritableStdin, "/etc/crontab"); res != nil {
			t.Errorf("expected nil when writable script is only in stdin after %%, got %+v", res)
		}
		negWildcardStdin := "* * * * * nobody " + safeScript + " % /bin/tar czf /tmp/out.tgz *"
		if res := analyzeCronLine(negWildcardStdin, "/etc/crontab"); res != nil {
			t.Errorf("expected nil when tar wildcard is only in stdin after %%, got %+v", res)
		}

		// Positive: escaped \% keeps command active so trailing writable script IS flagged
		posEscaped := "* * * * * nobody /usr/bin/date +\\%Y && " + writableScript
		res := analyzeCronLine(posEscaped, "/etc/crontab")
		if res == nil || !res.IsDangerous || !strings.Contains(res.Reason, writableScript) {
			t.Errorf("expected writable script after escaped \\%% to be flagged, got %+v", res)
		}
	})
}

// TestScanCronJobsInternal tests directory/file scanning, deduplication, and nil context handling.
func TestScanCronJobsInternal(t *testing.T) {
	tmpDir := t.TempDir()
	cronFile := filepath.Join(tmpDir, "crontab")
	cronDir := filepath.Join(tmpDir, "cron.d")
	subDir := filepath.Join(cronDir, "nested")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatalf("mkdir cron.d/nested: %v", err)
	}

	writableScript := filepath.Join(tmpDir, "job.sh")
	if err := os.WriteFile(writableScript, []byte("#!/bin/sh\n"), 0777); err != nil {
		t.Fatalf("write writableScript: %v", err)
	}
	if err := os.Chmod(writableScript, 0777); err != nil {
		t.Fatalf("chmod writableScript: %v", err)
	}

	if err := os.WriteFile(cronFile, []byte("@reboot root "+writableScript+"\n"), 0644); err != nil {
		t.Fatalf("write cronFile: %v", err)
	}
	dirJob := filepath.Join(cronDir, "daily_backup")
	if err := os.WriteFile(dirJob, []byte("0 2 * * * root /bin/tar czf /tmp/b.tgz *\n"), 0644); err != nil {
		t.Fatalf("write dirJob: %v", err)
	}
	// Nested directory files should be ignored (os.ReadDir skips subdirectories)
	if err := os.WriteFile(filepath.Join(subDir, "ignored"), []byte("* * * * * root /bin/tar *\n"), 0644); err != nil {
		t.Fatalf("write nested ignored: %v", err)
	}

	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})
	cachedUserCtx = &UserContext{
		UID:  os.Getuid() + 1,
		GID:  os.Getgid() + 1,
		GIDs: map[int]bool{os.Getgid() + 1: true},
	}

	// Duplicate paths and missing path should deduplicate cleanly without error
	results, err := scanCronJobsInternal([]string{cronFile, cronFile, cronDir, cronDir, filepath.Join(tmpDir, "missing")})
	if err != nil {
		t.Fatalf("scanCronJobsInternal failed: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 deduplicated findings, got %d: %+v", len(results), results)
	}

	// Negative boundary: nil UserContext returns empty without error
	cachedUserCtx = nil
	nilRes, err := scanCronJobsInternal([]string{cronFile, cronDir})
	if err != nil || len(nilRes) != 0 {
		t.Errorf("scanCronJobsInternal with nil userCtx = (%+v, %v), want empty/nil", nilRes, err)
	}
}

// TestScanAnacronWritabilityInternal tests positive, negative, missing, and nil-context paths.
func TestScanAnacronWritabilityInternal(t *testing.T) {
	tmpDir := t.TempDir()

	writableAnacron := filepath.Join(tmpDir, "anacrontab_rw")
	if err := os.WriteFile(writableAnacron, []byte("1 5 cron.daily /bin/true\n"), 0666); err != nil {
		t.Fatalf("write writableAnacron: %v", err)
	}
	if err := os.Chmod(writableAnacron, 0666); err != nil {
		t.Fatalf("chmod writableAnacron: %v", err)
	}

	roAnacron := filepath.Join(tmpDir, "anacrontab_ro")
	if err := os.WriteFile(roAnacron, []byte("1 5 cron.daily /bin/true\n"), 0444); err != nil {
		t.Fatalf("write roAnacron: %v", err)
	}

	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})
	cachedUserCtx = &UserContext{
		UID:  os.Getuid() + 1,
		GID:  os.Getgid() + 1,
		GIDs: map[int]bool{os.Getgid() + 1: true},
	}

	// Positive: world-writable anacrontab
	res := scanAnacronWritabilityInternal(writableAnacron)
	if len(res) != 1 || res[0].Path != writableAnacron || !res[0].IsDangerous || res[0].RiskLevel != "CRITICAL" {
		t.Fatalf("expected 1 critical finding for writable anacrontab, got %+v", res)
	}

	// Negative: read-only anacrontab
	if roRes := scanAnacronWritabilityInternal(roAnacron); len(roRes) != 0 {
		t.Errorf("expected 0 findings for read-only anacrontab, got %+v", roRes)
	}

	// Negative: missing file
	if missRes := scanAnacronWritabilityInternal(filepath.Join(tmpDir, "missing")); len(missRes) != 0 {
		t.Errorf("expected 0 findings for missing anacrontab, got %+v", missRes)
	}

	// Negative: nil UserContext must not panic
	cachedUserCtx = nil
	if nilRes := scanAnacronWritabilityInternal(writableAnacron); len(nilRes) != 0 {
		t.Errorf("expected 0 findings for nil userCtx, got %+v", nilRes)
	}
}

// TestShouldSkipTimerSubdir verifies heavy directory pruning while preserving /run/systemd/system.
func TestShouldSkipTimerSubdir(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		// Must skip heavy irrelevant subdirs
		{path: "/etc/systemd/system/.git", want: true},
		{path: "/run/systemd/system/.git", want: true},
		{path: "/tmp/systemd/node_modules", want: true},
		{path: "/tmp/systemd/__pycache__", want: true},
		{path: "/var/lib/dpkg", want: true},
		{path: "/var/lib/dpkg/info", want: true},
		{path: "/proc/1", want: true},
		// Must NOT skip /run or /run/systemd/system or legitimate unit drop-in dirs
		{path: "/run", want: false},
		{path: "/run/systemd", want: false},
		{path: "/run/systemd/system", want: false},
		{path: "/run/systemd/system/multi-user.target.wants", want: false},
		{path: "/etc/systemd/system", want: false},
		{path: "/etc/systemd/system/timers.target.wants", want: false},
	}

	for _, tc := range cases {
		if got := shouldSkipTimerSubdir(tc.path); got != tc.want {
			t.Errorf("shouldSkipTimerSubdir(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// TestCronFalsePositiveFixes verifies positive and negative boundaries for all 4 cron/systemd FP fixes.
func TestCronFalsePositiveFixes(t *testing.T) {
	tmpDir := t.TempDir()

	rwDir := filepath.Join(tmpDir, "rw_dir")
	if err := os.Mkdir(rwDir, 0777); err != nil {
		t.Fatalf("mkdir rwDir: %v", err)
	}
	if err := os.Chmod(rwDir, 0777); err != nil {
		t.Fatalf("chmod rwDir: %v", err)
	}

	roDir := filepath.Join(tmpDir, "ro_dir")
	if err := os.Mkdir(roDir, 0755); err != nil {
		t.Fatalf("mkdir roDir: %v", err)
	}
	writableScript := filepath.Join(roDir, "writable.sh")
	if err := os.WriteFile(writableScript, []byte("#!/bin/sh\necho hi\n"), 0777); err != nil {
		t.Fatalf("write writableScript: %v", err)
	}
	if err := os.Chmod(writableScript, 0777); err != nil {
		t.Fatalf("chmod writableScript: %v", err)
	}
	if err := os.Chmod(writableScript, 0777); err != nil {
		t.Fatalf("chmod writableScript: %v", err)
	}
	if err := os.Chmod(roDir, 0555); err != nil {
		t.Fatalf("chmod roDir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0755) })

	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })
	cachedUserCtx = &UserContext{
		UID:      os.Getuid() + 1,
		GID:      os.Getgid() + 1,
		Username: "tester",
		GIDs:     map[int]bool{os.Getgid() + 1: true},
	}

	t.Run("1_WildcardWritableDirGate", func(t *testing.T) {
		// Negative: neg-cron-wild-root (root cron with * and no cd -> /root not writable)
		if res := analyzeCronLine("15 2 * * * root /bin/tar czf /opt/backup.tgz *", "/etc/crontab"); res == nil || res.IsDangerous {
			t.Errorf("neg-cron-wild-root: expected non-dangerous INFO root job, got %+v", res)
		}
		// Negative: neg-cron-wild-ro (root cron cd into read-only system dir /etc with *, and explicit roDir/*)
		if res := analyzeCronLine("15 2 * * * root cd /etc && /bin/tar czf /opt/backup.tgz *", "/etc/crontab"); res == nil || res.IsDangerous {
			t.Errorf("neg-cron-wild-ro (cd /etc): expected non-dangerous INFO root job, got %+v", res)
		}
		if res := analyzeCronLine("15 2 * * * root /bin/tar czf /opt/backup.tgz "+roDir+"/*", "/etc/crontab"); res == nil || res.IsDangerous {
			t.Errorf("neg-cron-wild-ro (roDir/*): expected non-dangerous INFO root job, got %+v", res)
		}
		// Negative: quoted wildcard in writable dir
		if res := analyzeCronLine("15 2 * * * root /bin/tar czf /opt/backup.tgz '"+rwDir+"/*'", "/etc/crontab"); res == nil || res.IsDangerous {
			t.Errorf("expected quoted wildcard to be non-dangerous, got %+v", res)
		}
		// Positive: unquoted wildcard into writable dir
		res := analyzeCronLine("15 2 * * * root /bin/tar czf /opt/backup.tgz "+rwDir+"/*", "/etc/crontab")
		if res == nil || !res.IsDangerous || !strings.Contains(res.Reason, "Wildcard Injection") {
			t.Errorf("expected CRITICAL Wildcard Injection for writable dir, got %+v", res)
		}
	})

	t.Run("2_DotAndRelativeTarget_NegCronQuoted", func(t *testing.T) {
		// Ensure even with a world-writable CWD, os.Stat(".") is never triggered
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatalf("getwd: %v", err)
		}
		if err := os.Chdir(rwDir); err != nil {
			t.Fatalf("chdir rwDir: %v", err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		// extractCronTargets must ignore standalone '.' and '..'
		for _, cmd := range []string{".", "..", "cd /etc && .", `bash -c "."`, `bash -c ".."`} {
			if tgts := extractCronTargets(cmd); len(tgts) != 0 {
				t.Errorf("extractCronTargets(%q) = %+v, want empty", cmd, tgts)
			}
		}

		// Negative: neg-cron-quoted and bare relative commands must not stat CWD
		for _, line := range []string{
			`0 * * * * root bash -c ". /etc/profile && echo ok"`,
			`0 * * * * root find . -name "*.log"`,
			`0 * * * * root .`,
			`0 * * * * root echo hello`,
		} {
			res := analyzeCronLine(line, "/etc/crontab")
			if res == nil || res.IsDangerous {
				t.Errorf("line %q flagged as dangerous FP: %+v", line, res)
			}
		}

		// Positive: bash -c executing writable absolute script IS flagged
		resAbs := analyzeCronLine(`0 * * * * root bash -c "`+writableScript+`"`, "/etc/crontab")
		if resAbs == nil || !resAbs.IsDangerous || !strings.Contains(resAbs.Reason, writableScript) {
			t.Errorf("expected writable script inside bash -c to be flagged, got %+v", resAbs)
		}

		// Positive: relative script resolved against explicit `cd` into writable dir IS flagged
		relWritable := filepath.Join(rwDir, "rel_job.py")
		if err := os.WriteFile(relWritable, []byte("print(1)\n"), 0777); err != nil {
			t.Fatalf("write relWritable: %v", err)
		}
		if err := os.Chmod(relWritable, 0777); err != nil {
			t.Fatalf("chmod relWritable: %v", err)
		}
		resCD := analyzeCronLine("0 * * * * root cd "+rwDir+" && python3 rel_job.py", "/etc/crontab")
		if resCD == nil || !resCD.IsDangerous {
			t.Errorf("expected relative script resolved via cd to be flagged, got %+v", resCD)
		}
	})

	t.Run("3_FiveFieldUserSpoolCrontabOwner", func(t *testing.T) {
		testerSpool := "/var/spool/cron/crontabs/tester"
		aliceSpool := "/var/spool/cron/crontabs/alice"
		rootSpool := "/var/spool/cron/root"

		// parseCronScheduleAndCommand must derive owner from spool filename for 5-field lines
		sched, owner, cmd, ok := parseCronScheduleAndCommand(strings.Fields("0 * * * * /home/tester/run.sh --fast"), testerSpool)
		if !ok || sched != "0 * * * *" || owner != "tester" || cmd != "/home/tester/run.sh --fast" {
			t.Fatalf("parseCronScheduleAndCommand unexpected: ok=%v sched=%q owner=%q cmd=%q", ok, sched, owner, cmd)
		}

		// Negative: neg-cron-user (current user's own 5-field spool crontab must not be flagged as root/LPE)
		if res := analyzeCronLine("0 * * * * "+writableScript, testerSpool); res != nil {
			t.Errorf("neg-cron-user: expected nil for user's own 5-field spool job, got %+v", res)
		}

		// Positive: another user's 5-field spool crontab executing writable script IS flagged with correct owner
		resAlice := analyzeCronLine("0 * * * * "+writableScript, aliceSpool)
		if resAlice == nil || !resAlice.IsDangerous || resAlice.IsRootJob || resAlice.Owner != "alice" {
			t.Errorf("expected dangerous finding owned by alice, got %+v", resAlice)
		}

		// Positive: root's 5-field spool crontab executing writable script IS flagged as root
		resRoot := analyzeCronLine("0 * * * * "+writableScript, rootSpool)
		if resRoot == nil || !resRoot.IsDangerous || !resRoot.IsRootJob || resRoot.Owner != "root" {
			t.Errorf("expected dangerous root finding, got %+v", resRoot)
		}
	})

	t.Run("4_SystemdUnitUserCheck", func(t *testing.T) {
		systemdDir := filepath.Join(tmpDir, "systemd_user_check")
		if err := os.MkdirAll(systemdDir, 0755); err != nil {
			t.Fatalf("mkdir systemdDir: %v", err)
		}

		// parseSystemdUnitInfo defaults User= to root when omitted, and parses User= in [Service]
		uDefault, _ := parseSystemdUnitInfo(strings.NewReader("[Service]\nExecStart=/bin/true\n"))
		if uDefault != "root" {
			t.Errorf("expected default User=root, got %q", uDefault)
		}
		uTester, tgts := parseSystemdUnitInfo(strings.NewReader("[Unit]\nDescription=test\n[Service]\nUser=tester\nExecStart=" + writableScript + "\n"))
		if uTester != "tester" || len(tgts) != 1 || tgts[0] != writableScript {
			t.Errorf("unexpected parseSystemdUnitInfo: user=%q targets=%v", uTester, tgts)
		}

		// Negative: neg-unit-user (read-only .service with User=tester executing writable script)
		negUnit := filepath.Join(systemdDir, "neg-unit-user.service")
		if err := os.WriteFile(negUnit, []byte("[Service]\nUser=tester\nExecStart="+writableScript+"\n"), 0644); err != nil {
			t.Fatalf("write negUnit: %v", err)
		}

		// Positive: read-only .service with User=alice (other user) executing writable script
		posOtherUnit := filepath.Join(systemdDir, "pos-other-user.service")
		if err := os.WriteFile(posOtherUnit, []byte("[Service]\nUser=alice\nExecStart="+writableScript+"\n"), 0644); err != nil {
			t.Fatalf("write posOtherUnit: %v", err)
		}

		// Positive: read-only .service omitting User= (defaults to root) executing writable script
		posRootUnit := filepath.Join(systemdDir, "pos-root-default.service")
		if err := os.WriteFile(posRootUnit, []byte("[Service]\nExecStart="+writableScript+"\n"), 0644); err != nil {
			t.Fatalf("write posRootUnit: %v", err)
		}

		results, err := scanSystemdTimersInternal([]string{systemdDir})
		if err != nil {
			t.Fatalf("scanSystemdTimersInternal: %v", err)
		}

		flagged := make(map[string]bool)
		for _, r := range results {
			flagged[r.Path] = true
		}
		if flagged[negUnit] {
			t.Errorf("neg-unit-user: service with User=tester should NOT be flagged for writable ExecStart")
		}
		if !flagged[posOtherUnit] {
			t.Errorf("expected service with User=alice and writable ExecStart to be flagged")
		}
		if !flagged[posRootUnit] {
			t.Errorf("expected service defaulting to User=root and writable ExecStart to be flagged")
		}
	})
}
