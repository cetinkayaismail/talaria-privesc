package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestAuditdAuditor executes characterization tests for scanners/auditd.go (M11 Wave 2).
func TestAuditdAuditor(t *testing.T) {
	origRulesDir, origRulesFile := auditRulesDir, auditRulesFile
	auditRulesDir = filepath.Join(t.TempDir(), "no-rules.d")
	auditRulesFile = filepath.Join(t.TempDir(), "no-audit.rules")
	t.Cleanup(func() {
		auditRulesDir = origRulesDir
		auditRulesFile = origRulesFile
	})

	t.Run("T0.5.1_Positive", func(t *testing.T) {
		testAuditdPositiveDaemons(t)
		testAuditdPositiveRules(t)
	})
	t.Run("T0.5.2_NegativeBoundary", func(t *testing.T) {
		testAuditdNegativeBoundaryDaemons(t)
		testAuditdNegativeBoundaryRules(t)
	})
	t.Run("T0.5.3_EmptyMissing", testAuditdEmptyMissing)
	t.Run("T0.5.4_Malformed", testAuditdMalformed)
	t.Run("T0.5.5_LongLine", testAuditdLongLine)
	t.Run("T0.5.6_PermissionDenied", testAuditdPermissionDenied)
	t.Run("T0.5.7_Symlinks", testAuditdSymlinks)
	t.Run("T0.5.8_HostExecution", testAuditdHostExecution)
	t.Run("T0.5.9_DaemonOverrideAndDeduplication", testAuditdOverrideAndDeduplication)
	t.Run("T0.5.10_GoldenJSON", testAuditdGoldenJSON)
	t.Run("T0.5.11_RuleFileTamperAndWritable", testAuditdRuleFileTamperAndWritable)
}

func testAuditdPositiveDaemons(t *testing.T) {
	procs := []ProcessResult{
		{PID: 101, Command: "/sbin/auditd"},
		{PID: 102, Command: "/usr/sbin/RSYSLOGD -n"},
		{PID: 103, Command: "/usr/sbin/syslog-ng -F"},
		{PID: 104, Command: "/lib/systemd/systemd-journald"},
		{PID: 105, Command: "/usr/share/auditbeat/bin/auditbeat -e"},
		{PID: 106, Command: "/usr/sbin/rsyslogd -n"},
		{PID: 107, Command: "/lib/systemd/systemd-journald"},
	}

	results, err := ScanAuditdAuditor(procs)
	if err != nil {
		t.Fatalf("unexpected error from ScanAuditdAuditor: %v", err)
	}
	if len(results) != 5 {
		t.Fatalf("expected 5 deduplicated daemons, got %d", len(results))
	}

	for _, res := range results {
		if res.Status != "ACTIVE" {
			t.Errorf("expected Status ACTIVE for %s, got %s", res.DaemonName, res.Status)
		}
		if res.RiskLevel != "INFO" {
			t.Errorf("expected RiskLevel INFO for %s, got %s", res.DaemonName, res.RiskLevel)
		}
		if res.ComplianceTag != "CIS-Linux-4.1.1 / NIST-AU-2, AU-12" {
			t.Errorf("unexpected ComplianceTag for %s: %s", res.DaemonName, res.ComplianceTag)
		}
		if !res.IsDangerous {
			t.Errorf("expected IsDangerous true for %s", res.DaemonName)
		}
		if !strings.Contains(res.Reason, fmt.Sprintf("Active audit daemon '%s' detected running on system", res.DaemonName)) {
			t.Errorf("reason mismatch for %s: %s", res.DaemonName, res.Reason)
		}
	}
}

func testAuditdPositiveRules(t *testing.T) {
	tmpDir := t.TempDir()
	ruleFile := filepath.Join(tmpDir, "positive.rules")
	content := `# Positive audit rules fixture
-a always,exit -F arch=b64 -S execve -k exec_rule
-w /etc/shadow -p wa -k shadow_watch
   -w /etc/passwd -p wa -k passwd_watch   
-a always,exit -F arch=b32 -S execve -k exec_32
-w /var/log/audit/ -p wa -k audit_log_tamper
`
	if err := os.WriteFile(ruleFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write rule file: %v", err)
	}

	got := parseRuleFile(ruleFile)
	if got != 5 {
		t.Fatalf("expected 5 parsed rules (-a and -w), got %d", got)
	}
}

func testAuditdNegativeBoundaryDaemons(t *testing.T) {
	benignProcs := []ProcessResult{
		{PID: 201, Command: "/usr/sbin/cron -f"},
		{PID: 202, Command: "/usr/bin/dbus-daemon --system"},
		{PID: 203, Command: "/usr/sbin/syslogd"},
		{PID: 204, Command: "/usr/sbin/sshd -D"},
		{PID: 205, Command: "/bin/bash"},
		{PID: 206, Command: "nginx: master process /usr/sbin/nginx"},
	}

	results, err := ScanAuditdAuditor(benignProcs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 daemons for benign processes, got %d", len(results))
	}

	// Characterize substring matching behavior (known gap: kauditd, vim auditd.conf match auditd)
	gapProcs := []ProcessResult{
		{PID: 210, Command: "[kauditd]"},
		{PID: 211, Command: "vim /etc/audit/auditd.conf"},
	}
	gapRes, err := ScanAuditdAuditor(gapProcs)
	if err != nil || len(gapRes) != 1 || gapRes[0].DaemonName != "auditd" {
		t.Fatalf("expected 1 finding for auditd substring match gap, got: %v", gapRes)
	}
}

func testAuditdNegativeBoundaryRules(t *testing.T) {
	tmpDir := t.TempDir()
	ruleFile := filepath.Join(tmpDir, "negative.rules")
	content := `# Comment line
# -a always,exit -F arch=b64 -S execve
# -w /etc/shadow -p wa
-D
-b 8192
-f 1
-e 2
--backlog_wait_time 60000
-A always,exit -F arch=b64 -S execve
-W /etc/shadow
-s
`
	if err := os.WriteFile(ruleFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write rule file: %v", err)
	}

	got := parseRuleFile(ruleFile)
	if got != 0 {
		t.Fatalf("expected 0 rules counted for comments/directives/uppercase -A/-W, got %d", got)
	}
}

func testAuditdEmptyMissing(t *testing.T) {
	resNil, err := ScanAuditdAuditor(nil)
	if err != nil || len(resNil) != 0 {
		t.Fatalf("expected 0 results for nil procResults, got: %v, err: %v", resNil, err)
	}

	resEmpty, err := ScanAuditdAuditor([]ProcessResult{})
	if err != nil || len(resEmpty) != 0 {
		t.Fatalf("expected 0 results for empty slice, got: %v, err: %v", resEmpty, err)
	}

	if got := parseRuleFile(""); got != 0 {
		t.Fatalf("expected 0 for empty path, got %d", got)
	}

	nonExistent := filepath.Join(t.TempDir(), "nonexistent.rules")
	if got := parseRuleFile(nonExistent); got != 0 {
		t.Fatalf("expected 0 for nonexistent file, got %d", got)
	}

	emptyFile := filepath.Join(t.TempDir(), "empty.rules")
	if err := os.WriteFile(emptyFile, []byte{}, 0644); err != nil {
		t.Fatalf("failed to write empty file: %v", err)
	}
	if got := parseRuleFile(emptyFile); got != 0 {
		t.Fatalf("expected 0 for empty file, got %d", got)
	}
}

func testAuditdMalformed(t *testing.T) {
	tmpDir := t.TempDir()
	binFile := filepath.Join(tmpDir, "binary.rules")
	if err := os.WriteFile(binFile, []byte{0x00, 0xff, 0xfe, 0x1f, 0x8b, 0x08, 0x00}, 0644); err != nil {
		t.Fatalf("failed to write binary file: %v", err)
	}
	if got := parseRuleFile(binFile); got != 0 {
		t.Fatalf("expected 0 for binary garbage, got %d", got)
	}

	crlfFile := filepath.Join(tmpDir, "crlf.rules")
	crlfContent := "-w /etc/sudoers -p wa\r\n-a always,exit -S chmod\r\n"
	if err := os.WriteFile(crlfFile, []byte(crlfContent), 0644); err != nil {
		t.Fatalf("failed to write crlf file: %v", err)
	}
	if got := parseRuleFile(crlfFile); got != 2 {
		t.Fatalf("expected 2 for CRLF lines, got %d", got)
	}

	bareFile := filepath.Join(tmpDir, "bare.rules")
	if err := os.WriteFile(bareFile, []byte("-a\n-w\n"), 0644); err != nil {
		t.Fatalf("failed to write bare file: %v", err)
	}
	if got := parseRuleFile(bareFile); got != 2 {
		t.Fatalf("expected 2 for bare -a and -w, got %d", got)
	}

	emptyCmdProcs := []ProcessResult{{PID: 10, Command: ""}, {PID: 11, Command: "   "}}
	res, err := ScanAuditdAuditor(emptyCmdProcs)
	if err != nil || len(res) != 0 {
		t.Fatalf("expected 0 results for empty command processes, got: %v", res)
	}
}

func testAuditdLongLine(t *testing.T) {
	tmpDir := t.TempDir()
	longFile := filepath.Join(tmpDir, "long.rules")

	commentLong := "# " + strings.Repeat("C", 70000) + "\n"
	ruleLong := "-a always,exit -F arch=b64 -S execve " + strings.Repeat("A", 70000) + "\n"
	ruleShort := "-w /etc/shadow -p wa -k identity\n"

	fullContent := commentLong + ruleLong + ruleShort
	if err := os.WriteFile(longFile, []byte(fullContent), 0644); err != nil {
		t.Fatalf("failed to write long rule file: %v", err)
	}

	got := parseRuleFile(longFile)
	if got < 2 {
		t.Fatalf("expected >= 2 rules parsed across long lines (>64KiB), got %d", got)
	}
}

func testAuditdPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping DAC permission denied test when running as root")
	}

	tmpDir := t.TempDir()
	unreadableFile := filepath.Join(tmpDir, "unreadable.rules")
	if err := os.WriteFile(unreadableFile, []byte("-w /etc/shadow -p wa\n"), 0644); err != nil {
		t.Fatalf("failed to write file: %v", err)
	}
	if err := os.Chmod(unreadableFile, 0000); err != nil {
		t.Fatalf("failed to chmod: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(unreadableFile, 0644)
	})

	if got := parseRuleFile(unreadableFile); got != 0 {
		t.Fatalf("expected 0 for unreadable file, got %d", got)
	}

	unreadableDir := filepath.Join(tmpDir, "no_access_dir")
	if err := os.Mkdir(unreadableDir, 0000); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(unreadableDir, 0755)
	})

	if got := parseRuleFile(filepath.Join(unreadableDir, "rule.rules")); got != 0 {
		t.Fatalf("expected 0 for file in unreadable directory, got %d", got)
	}
}

func testAuditdSymlinks(t *testing.T) {
	tmpDir := t.TempDir()
	targetFile := filepath.Join(tmpDir, "real.rules")
	ruleContent := "-a always,exit -S execve\n-w /etc/passwd -p wa\n-a always,exit -S fork\n"
	if err := os.WriteFile(targetFile, []byte(ruleContent), 0644); err != nil {
		t.Fatalf("failed to write target rule file: %v", err)
	}

	validSym := filepath.Join(tmpDir, "valid.rules")
	if err := os.Symlink(targetFile, validSym); err != nil {
		t.Fatalf("failed to create valid symlink: %v", err)
	}
	if got := parseRuleFile(validSym); got != 3 {
		t.Fatalf("expected 3 rules parsed via valid symlink, got %d", got)
	}

	danglingSym := filepath.Join(tmpDir, "dangling.rules")
	if err := os.Symlink(filepath.Join(tmpDir, "missing.rules"), danglingSym); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	if got := parseRuleFile(danglingSym); got != 0 {
		t.Fatalf("expected 0 for dangling symlink, got %d", got)
	}

	loopA := filepath.Join(tmpDir, "loop_a.rules")
	loopB := filepath.Join(tmpDir, "loop_b.rules")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)
	if got := parseRuleFile(loopA); got != 0 {
		t.Fatalf("expected 0 for circular symlink, got %d", got)
	}
}

func testAuditdHostExecution(t *testing.T) {
	savedDir, savedFile := auditRulesDir, auditRulesFile
	auditRulesDir = "/etc/audit/rules.d"
	auditRulesFile = "/etc/audit/audit.rules"
	defer func() {
		auditRulesDir = savedDir
		auditRulesFile = savedFile
	}()

	hostRules := countAuditRules()
	if hostRules < 0 {
		t.Fatalf("countAuditRules returned negative value: %d", hostRules)
	}

	procs := []ProcessResult{{PID: 1, Command: "/sbin/auditd"}}
	res, err := ScanAuditdAuditor(procs)
	if err != nil {
		t.Fatalf("ScanAuditdAuditor failed on host execution: %v", err)
	}

	var item *AuditdResult
	for i := range res {
		if res[i].DaemonName == "auditd" && res[i].Status == "ACTIVE" {
			item = &res[i]
			break
		}
	}
	if item == nil {
		t.Fatalf("expected active auditd daemon result, got %+v", res)
	}
	if !item.IsDangerous {
		t.Fatalf("invalid host execution item fields: %+v", *item)
	}
	if item.RuleCount != hostRules {
		t.Fatalf("expected RuleCount %d, got %d", hostRules, item.RuleCount)
	}
	if hostRules > 0 && !strings.Contains(item.Reason, "active audit rules configured") {
		t.Fatalf("expected rule count in reason for host rules > 0, got: %s", item.Reason)
	}
	if hostRules == 0 && item.Reason != "Active audit daemon 'auditd' detected running on system" {
		t.Fatalf("unexpected reason when host rules == 0: %s", item.Reason)
	}
}

func testAuditdOverrideAndDeduplication(t *testing.T) {
	origDaemons := auditDaemons
	t.Cleanup(func() {
		auditDaemons = origDaemons
	})

	auditDaemons = []string{"custom-logger", "my-audit"}
	customProcs := []ProcessResult{{PID: 50, Command: "/opt/bin/custom-logger -d"}}
	res, err := ScanAuditdAuditor(customProcs)
	if err != nil || len(res) != 1 || res[0].DaemonName != "custom-logger" {
		t.Fatalf("failed custom daemon override detection: %v, err: %v", res, err)
	}

	unmatchedProcs := []ProcessResult{{PID: 51, Command: "/sbin/auditd"}}
	unmatchedRes, err := ScanAuditdAuditor(unmatchedProcs)
	if err != nil || len(unmatchedRes) != 0 {
		t.Fatalf("expected 0 results for standard daemon during override, got: %v", unmatchedRes)
	}

	auditDaemons = origDaemons

	dupProcs := make([]ProcessResult, 10)
	for i := 0; i < 10; i++ {
		dupProcs[i] = ProcessResult{PID: 1000 + i, Command: "/usr/sbin/rsyslogd -n"}
	}
	dupRes, err := ScanAuditdAuditor(dupProcs)
	if err != nil || len(dupRes) != 1 || dupRes[0].DaemonName != "rsyslogd" {
		t.Fatalf("expected 1 deduplicated result for 10 rsyslogd processes, got: %v", dupRes)
	}
}

func testAuditdGoldenJSON(t *testing.T) {
	procs := []ProcessResult{
		{PID: 1001, Command: "/usr/share/auditbeat/bin/auditbeat -c /etc/auditbeat.yml"},
		{PID: 1002, Command: "/sbin/auditd -s enable"},
		{PID: 1003, Command: "/usr/sbin/rsyslogd -n -iNONE"},
		{PID: 1004, Command: "/usr/sbin/syslog-ng -F -p /var/run/syslog-ng.pid"},
		{PID: 1005, Command: "/lib/systemd/systemd-journald"},
	}

	results, err := ScanAuditdAuditor(procs)
	if err != nil {
		t.Fatalf("failed to scan daemons: %v", err)
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].DaemonName < results[j].DaemonName
	})

	// Normalize auditd host rule count / reason so test is deterministic across hosts
	for i := range results {
		if results[i].DaemonName == "auditd" {
			results[i].RuleCount = 0
			results[i].Reason = "Active audit daemon 'auditd' detected running on system"
		}
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_auditd.json")
	wantBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("failed to read golden file %s: %v", goldenPath, err)
	}

	gotStr := strings.TrimSpace(buf.String())
	wantStr := strings.TrimSpace(string(wantBytes))
	if gotStr != wantStr {
		t.Fatalf("golden mismatch for %s:\n--- GOT ---\n%s\n--- WANT ---\n%s", goldenPath, gotStr, wantStr)
	}

	// Deterministic parseRuleFile check
	tmpDir := t.TempDir()
	fixedRulePath := filepath.Join(tmpDir, "fixed.rules")
	ruleText := "-a always,exit -F arch=b64 -S execve\n-a always,exit -F arch=b32 -S execve\n-w /etc/shadow -p wa\n-w /etc/sudoers -p wa\n"
	if err := os.WriteFile(fixedRulePath, []byte(ruleText), 0644); err != nil {
		t.Fatalf("failed to write fixed rule file: %v", err)
	}
	if ruleCount := parseRuleFile(fixedRulePath); ruleCount != 4 {
		t.Fatalf("expected 4 rules from fixed rule file, got %d", ruleCount)
	}
}

func testAuditdRuleFileTamperAndWritable(t *testing.T) {
	nonOwnerUID := os.Geteuid() + 1000
	nonOwnerCtx := &UserContext{UID: nonOwnerUID, GID: nonOwnerUID, Username: "unpriv"}

	t.Run("Positive_WritableAndTampered_NoAuditd", func(t *testing.T) {
		rulesDir := t.TempDir()
		labRules := filepath.Join(rulesDir, "lab.rules")
		if err := os.WriteFile(labRules, []byte("-D\n-e 0\n-w /etc/passwd -p wa\n"), 0666); err != nil {
			t.Fatalf("failed to write lab.rules: %v", err)
		}
		if err := os.Chmod(labRules, 0666); err != nil {
			t.Fatalf("failed to chmod lab.rules: %v", err)
		}

		results := auditAuditdRuleFiles(rulesDir, filepath.Join(t.TempDir(), "missing.rules"), nonOwnerCtx)
		if len(results) != 1 {
			t.Fatalf("expected 1 finding for 0666 tampered lab.rules without running auditd, got %d: %+v", len(results), results)
		}
		res := results[0]
		if res.DaemonName != "auditd" || res.Status != "Tampered / Writable Rules" || res.RiskLevel != "HIGH" || !res.IsDangerous {
			t.Fatalf("unexpected finding metadata: %+v", res)
		}
		if !strings.Contains(res.Reason, labRules) || !strings.Contains(res.Reason, "-e 0") || !strings.Contains(res.Reason, "-D") {
			t.Fatalf("expected path, -e 0, and -D in reason, got: %s", res.Reason)
		}
	})

	t.Run("Positive_AuditRulesPathOnly_Tampered", func(t *testing.T) {
		auditRules := filepath.Join(t.TempDir(), "audit.rules")
		if err := os.WriteFile(auditRules, []byte("-e 0\n"), 0644); err != nil {
			t.Fatalf("failed to write audit.rules: %v", err)
		}
		results := auditAuditdRuleFiles("", auditRules, nonOwnerCtx)
		if len(results) != 1 {
			t.Fatalf("expected 1 finding for audit.rules with -e 0, got %d", len(results))
		}
		if !strings.Contains(results[0].Reason, auditRules) || !strings.Contains(results[0].Reason, "-e 0") {
			t.Fatalf("unexpected reason for audit.rules: %s", results[0].Reason)
		}
	})

	t.Run("Negative_Benign0644Rules", func(t *testing.T) {
		rulesDir := t.TempDir()
		benignRules := filepath.Join(rulesDir, "benign.rules")
		content := "# -e 0\n# -D\n-w /etc/passwd -p wa -k passwd_watch # -e 0 -D\n-e 2\n-a always,exit -F arch=b64 -S execve -k -D_tag\n"
		if err := os.WriteFile(benignRules, []byte(content), 0644); err != nil {
			t.Fatalf("failed to write benign.rules: %v", err)
		}
		if err := os.Chmod(benignRules, 0644); err != nil {
			t.Fatalf("failed to chmod benign.rules: %v", err)
		}
		benignAuditRules := filepath.Join(t.TempDir(), "audit.rules")
		if err := os.WriteFile(benignAuditRules, []byte("-w /etc/passwd -p wa\n"), 0644); err != nil {
			t.Fatalf("failed to write benign audit.rules: %v", err)
		}
		if err := os.Chmod(benignAuditRules, 0644); err != nil {
			t.Fatalf("failed to chmod benign audit.rules: %v", err)
		}

		results := auditAuditdRuleFiles(rulesDir, benignAuditRules, nonOwnerCtx)
		if len(results) != 0 {
			t.Fatalf("expected 0 findings for 0644 benign rules, got %d: %+v", len(results), results)
		}
		if resNil := auditAuditdRuleFiles(rulesDir, benignAuditRules, nil); len(resNil) != 0 {
			t.Fatalf("expected 0 findings with nil userCtx on benign rules, got %d", len(resNil))
		}
	})
}
