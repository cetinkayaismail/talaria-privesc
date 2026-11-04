package scanners

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// setupFakeSudo creates an executable fake sudo script in a temporary directory
// and prepends that directory to PATH for the duration of the test.
func setupFakeSudo(t *testing.T, scriptBody string) string {
	t.Helper()
	tmpDir := t.TempDir()
	sudoPath := filepath.Join(tmpDir, "sudo")

	var content string
	if strings.HasPrefix(scriptBody, "#!") {
		content = scriptBody
	} else {
		content = fmt.Sprintf("#!/bin/sh\n%s\n", scriptBody)
	}

	if err := os.WriteFile(sudoPath, []byte(content), 0755); err != nil {
		t.Fatalf("failed to write fake sudo script: %v", err)
	}

	t.Setenv("PATH", tmpDir+":"+os.Getenv("PATH"))
	return sudoPath
}

const scenarioAScript = `cat << 'EOF'
Matching Defaults entries for user on host:
    env_reset, mail_badpass

User user may run the following commands on host:
    (root) NOPASSWD: /usr/bin/vim
    (root) SETENV: /opt/app/run.sh
    (www-data) NOPASSWD: /usr/bin/id
    (postgres) /usr/bin/psql
EOF
`

func TestSudo(t *testing.T) {
	t.Run("T0.5.1_Positive_ScenarioA_Standard", testSudoPositiveScenarioA)
	t.Run("T0.5.1_Positive_ScenarioB_LDPreload", testSudoPositiveScenarioB)
	t.Run("T0.5.1_Positive_ScenarioC_CheckSudoDanger", testSudoPositiveScenarioC)
	t.Run("T0.5.2_NegativeBoundary", testSudoNegativeBoundary)
	t.Run("T0.5.3_EmptyOutput_And_NonZeroExit", testSudoEmptyAndNonZeroExit)
	t.Run("T0.5.4_MalformedLines", testSudoMalformedLines)
	t.Run("T0.5.5_LineLongerThan64KiB", testSudoLineLongerThan64KiB)
	t.Run("T0.5.6_MissingSudo_And_Timeout", testSudoMissingAndTimeout)
	t.Run("T0.5.10_ResultLevelJSON", testSudoResultLevelJSON)
}

// testSudoPositiveScenarioA tests standard non-interactive sudo listing (sudo -n -l)
// without LD_PRELOAD in env_keep covering CRITICAL, HIGH, and LOW risk findings.
func testSudoPositiveScenarioA(t *testing.T) {
	setupFakeSudo(t, scenarioAScript)

	results, err := ScanSudoPrivileges(5*time.Second, "")
	if err != nil {
		t.Fatalf("ScanSudoPrivileges failed: %v", err)
	}

	if len(results) != 4 {
		t.Fatalf("expected 4 results, got %d: %+v", len(results), results)
	}

	// 1. (root) NOPASSWD: /usr/bin/vim -> CRITICAL (dangerous GTFOBins editor)
	r0 := results[0]
	if r0.Command != "/usr/bin/vim" {
		t.Errorf("r0 Command: got %q, want %q", r0.Command, "/usr/bin/vim")
	}
	if r0.RunAs != "root" {
		t.Errorf("r0 RunAs: got %q, want %q", r0.RunAs, "root")
	}
	if !r0.NoPassword {
		t.Errorf("r0 NoPassword: got false, want true")
	}
	if !r0.IsDangerous {
		t.Errorf("r0 IsDangerous: got false, want true")
	}
	if r0.HasSetEnv {
		t.Errorf("r0 HasSetEnv: got true, want false")
	}
	if r0.HasLDPreload {
		t.Errorf("r0 HasLDPreload: got true, want false")
	}
	if r0.RiskLevel != "CRITICAL" {
		t.Errorf("r0 RiskLevel: got %q, want %q", r0.RiskLevel, "CRITICAL")
	}
	if r0.Reason != "Direct shell escape or SETENV privilege" {
		t.Errorf("r0 Reason: got %q", r0.Reason)
	}
	if r0.Remediation != "visudo -f /etc/sudoers (remove NOPASSWD/SETENV and restrict command arguments)" {
		t.Errorf("r0 Remediation: got %q", r0.Remediation)
	}
	if r0.ComplianceTag != "CIS-Linux-5.3.4 / DISA-STIG-V-230534" {
		t.Errorf("r0 ComplianceTag: got %q", r0.ComplianceTag)
	}

	// 2. (root) SETENV: /opt/app/run.sh -> CRITICAL (SETENV capability)
	r1 := results[1]
	if r1.Command != "/opt/app/run.sh" {
		t.Errorf("r1 Command: got %q, want %q", r1.Command, "/opt/app/run.sh")
	}
	if r1.RunAs != "root" {
		t.Errorf("r1 RunAs: got %q, want %q", r1.RunAs, "root")
	}
	if r1.NoPassword {
		t.Errorf("r1 NoPassword: got true, want false")
	}
	if !r1.IsDangerous {
		t.Errorf("r1 IsDangerous: got false, want true")
	}
	if !r1.HasSetEnv {
		t.Errorf("r1 HasSetEnv: got false, want true")
	}
	if r1.HasLDPreload {
		t.Errorf("r1 HasLDPreload: got true, want false")
	}
	if r1.RiskLevel != "CRITICAL" {
		t.Errorf("r1 RiskLevel: got %q, want %q", r1.RiskLevel, "CRITICAL")
	}

	// 3. (www-data) NOPASSWD: /usr/bin/id -> HIGH (NOPASSWD benign binary)
	r2 := results[2]
	if r2.Command != "/usr/bin/id" {
		t.Errorf("r2 Command: got %q, want %q", r2.Command, "/usr/bin/id")
	}
	if r2.RunAs != "www-data" {
		t.Errorf("r2 RunAs: got %q, want %q", r2.RunAs, "www-data")
	}
	if !r2.NoPassword {
		t.Errorf("r2 NoPassword: got false, want true")
	}
	if r2.IsDangerous {
		t.Errorf("r2 IsDangerous: got true, want false")
	}
	if r2.HasSetEnv {
		t.Errorf("r2 HasSetEnv: got true, want false")
	}
	if r2.RiskLevel != "HIGH" {
		t.Errorf("r2 RiskLevel: got %q, want %q", r2.RiskLevel, "HIGH")
	}
	if r2.Reason != "NOPASSWD entry without dangerous command — context-dependent" {
		t.Errorf("r2 Reason: got %q", r2.Reason)
	}

	// 4. (postgres) /usr/bin/psql -> LOW (Password required, benign binary)
	r3 := results[3]
	if r3.Command != "/usr/bin/psql" {
		t.Errorf("r3 Command: got %q, want %q", r3.Command, "/usr/bin/psql")
	}
	if r3.RunAs != "postgres" {
		t.Errorf("r3 RunAs: got %q, want %q", r3.RunAs, "postgres")
	}
	if r3.NoPassword {
		t.Errorf("r3 NoPassword: got true, want false")
	}
	if r3.IsDangerous {
		t.Errorf("r3 IsDangerous: got true, want false")
	}
	if r3.HasSetEnv {
		t.Errorf("r3 HasSetEnv: got true, want false")
	}
	if r3.RiskLevel != "LOW" {
		t.Errorf("r3 RiskLevel: got %q, want %q", r3.RiskLevel, "LOW")
	}
	if r3.Reason != "Normal sudo privilege" {
		t.Errorf("r3 Reason: got %q", r3.Reason)
	}
	if r3.Remediation != "" {
		t.Errorf("r3 Remediation: got %q, want empty", r3.Remediation)
	}
}

// testSudoPositiveScenarioB tests LD_PRELOAD in env_keep and password mode (sudo -S -l).
func testSudoPositiveScenarioB(t *testing.T) {
	script := `if [ "$1" != "-S" ] || [ "$2" != "-l" ]; then
    echo "Unexpected flags: $@" >&2
    exit 2
fi
read -r PASS
if [ "$PASS" != "testpass" ]; then
    echo "Incorrect password" >&2
    exit 1
fi
cat << 'EOF'
Matching Defaults entries for user on host:
    env_reset, env_keep += "LD_PRELOAD"

User user may run the following commands on host:
    (root) NOPASSWD: /usr/bin/id
EOF
`
	setupFakeSudo(t, script)

	results, err := ScanSudoPrivileges(5*time.Second, "testpass")
	if err != nil {
		t.Fatalf("ScanSudoPrivileges failed: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d: %+v", len(results), results)
	}

	r := results[0]
	if r.Command != "/usr/bin/id" {
		t.Errorf("Command: got %q, want %q", r.Command, "/usr/bin/id")
	}
	if r.RunAs != "root" {
		t.Errorf("RunAs: got %q, want %q", r.RunAs, "root")
	}
	if !r.NoPassword {
		t.Errorf("NoPassword: got false, want true")
	}
	if !r.HasLDPreload {
		t.Errorf("HasLDPreload: got false, want true")
	}
	if r.RiskLevel != "CRITICAL" {
		t.Errorf("RiskLevel: got %q, want %q", r.RiskLevel, "CRITICAL")
	}
	if !strings.Contains(r.Reason, "LD_PRELOAD in env_keep") {
		t.Errorf("Reason does not mention LD_PRELOAD in env_keep: %q", r.Reason)
	}
	if r.Remediation != "visudo -f /etc/sudoers (remove LD_PRELOAD from env_keep)" {
		t.Errorf("Remediation: got %q", r.Remediation)
	}

	// Also verify that other LDPreloadEnvVars trigger hasLDPreloadInEnvKeep
	for _, envVar := range []string{"LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG"} {
		t.Run("EnvVar_"+envVar, func(t *testing.T) {
			s := fmt.Sprintf(`cat << 'EOF'
Matching Defaults entries for user on host:
    env_reset, env_keep += "%s"

User user may run the following commands on host:
    (root) NOPASSWD: /usr/bin/id
EOF
`, envVar)
			setupFakeSudo(t, s)
			res, err := ScanSudoPrivileges(5*time.Second, "")
			if err != nil {
				t.Fatalf("failed with %s: %v", envVar, err)
			}
			if len(res) != 1 || !res[0].HasLDPreload || res[0].RiskLevel != "CRITICAL" {
				t.Errorf("envVar %s failed: %+v", envVar, res)
			}
		})
	}
}

// testSudoPositiveScenarioC tests checkSudoDanger unit coverage:
// ALL, CriticalSudoCommands, and ConditionalSudoCommands.
func testSudoPositiveScenarioC(t *testing.T) {
	// 1. ALL keyword
	allTests := []string{
		"ALL",
		"(ALL) ALL",
		"(ALL:ALL) ALL",
		"/bin/cat ALL",
		"sudo ALL",
		"NOPASSWD: ALL",
	}
	for _, cmd := range allTests {
		if !checkSudoDanger(cmd) {
			t.Errorf("checkSudoDanger(%q) = false, want true", cmd)
		}
	}

	// 2. CriticalSudoCommands
	criticalTests := []struct {
		cmd      string
		expected bool
	}{
		{"/bin/bash", true},
		{"/bin/sh", true},
		{"/bin/zsh", true},
		{"/bin/ksh", true},
		{"/bin/tcsh", true},
		{"/usr/bin/vim", true},
		{"/usr/bin/vi", true},
		{"/usr/bin/nano", true},
		{"/usr/bin/less", true},
		{"/usr/bin/more", true},
		{"/usr/bin/ed", true},
		{"/usr/bin/python", true},
		{"/usr/bin/python3", true},
		{"/usr/bin/perl", true},
		{"/usr/bin/ruby", true},
		{"/usr/bin/node", true},
		{"/usr/bin/php", true},
		{"/bin/cat", true},
		{"/usr/bin/awk", true},
		{"/bin/sed", true},
		{"/bin/chmod", true},
		{"/bin/chown", true},
		{"/usr/sbin/visudo", true},
		{"/usr/bin/sudo", true},
		// Bare command names without directory path
		{"bash", true},
		{"python3", true},
		{"vim", true},
		{"awk", true},
		{"chmod", true},
		{"sudo", true},
	}
	for _, tt := range criticalTests {
		if got := checkSudoDanger(tt.cmd); got != tt.expected {
			t.Errorf("checkSudoDanger(%q) = %v, want %v", tt.cmd, got, tt.expected)
		}
	}

	// 3. ConditionalSudoCommands
	conditionalTests := []struct {
		cmd      string
		expected bool
	}{
		{"/usr/bin/find /tmp -exec /bin/sh \\;", true},
		{"find . -name foo -exec /bin/bash \\;", true},
		{"/usr/bin/docker run -v /:/host alpine", true},
		{"docker exec -it mycontainer /bin/sh", true},
		{"/usr/bin/kubectl exec -it pod -- /bin/sh", true},
		{"kubectl run -i --tty testpod", true},
	}
	for _, tt := range conditionalTests {
		if got := checkSudoDanger(tt.cmd); got != tt.expected {
			t.Errorf("checkSudoDanger(%q) = %v, want %v", tt.cmd, got, tt.expected)
		}
	}
}

// testSudoNegativeBoundary tests checkSudoDanger with benign commands
// and characterizes known pre-M13 gaps.
func testSudoNegativeBoundary(t *testing.T) {
	benignTests := []string{
		"/usr/bin/id",
		"/usr/bin/systemctl restart nginx",
		"/usr/bin/find /var/log -name *.log", // find without -exec is NOT dangerous
		"/bin/mount /dev/sda1 /mnt",          // mount has no active branch in checkSudoDanger
		"/bin/umount /mnt",                   // umount has no active branch in checkSudoDanger
		"",
		"   ",
		"/bin/echo hello",
		"/usr/bin/grep root /etc/passwd",
		"/usr/bin/whoami",
		"/usr/bin/stat /etc/shadow",
		"/usr/bin/tail -n 100 /var/log/syslog",
		"/usr/bin/head -n 20 /var/log/syslog",
		"/usr/bin/uptime",
	}

	for _, cmd := range benignTests {
		if checkSudoDanger(cmd) {
			t.Errorf("checkSudoDanger(%q) = true, want false (false positive)", cmd)
		}
	}

	// Pre-M13 gap characterization:
	// checkSudoDanger performs strings.Contains(upperCmd, "ALL") on the entire command line.
	// As a result, benign commands whose name or arguments contain the substring "ALL"
	// (such as /usr/bin/killall or /usr/bin/wall) erroneously evaluate to true.
	// This characterization records the current behavior so refactor milestones cannot silently alter it.
	gapTests := []string{
		"/usr/bin/killall",
		"/usr/bin/wall",
		"/usr/bin/killall -9 daemon",
	}
	for _, cmd := range gapTests {
		if !checkSudoDanger(cmd) {
			t.Errorf("expected pre-M13 gap behavior checkSudoDanger(%q) = true, got false", cmd)
		}
	}
}

// testSudoEmptyAndNonZeroExit tests empty output and non-zero exit code scenarios.
func testSudoEmptyAndNonZeroExit(t *testing.T) {
	// 1. Empty output with exit code 0
	t.Run("EmptyOutput", func(t *testing.T) {
		setupFakeSudo(t, "exit 0")
		results, err := ScanSudoPrivileges(5*time.Second, "")
		if err != nil {
			t.Fatalf("expected nil error for empty output, got: %v", err)
		}
		if len(results) != 0 {
			t.Errorf("expected 0 results, got %d: %+v", len(results), results)
		}
	})

	// 2. Non-zero exit code (e.g. exit 1: password required)
	t.Run("NonZeroExit", func(t *testing.T) {
		setupFakeSudo(t, `echo "sudo: a password is required" >&2
exit 1`)
		results, err := ScanSudoPrivileges(5*time.Second, "")
		if err == nil {
			t.Fatalf("expected error for non-zero exit, got nil")
		}
		if results != nil {
			t.Errorf("expected nil results on exit error, got %+v", results)
		}
	})
}

// testSudoMalformedLines tests unclosed parenthesis, empty (), missing command after NOPASSWD,
// and CRLF line endings to ensure no panics and predictable parsing.
func testSudoMalformedLines(t *testing.T) {
	script := `cat << 'EOF'
Matching Defaults entries for user on host:
    env_reset
User user may run the following commands on host:
    (root /usr/bin/id
    ()
    NOPASSWD:
    (root) NOPASSWD: /usr/bin/id
EOF
`
	setupFakeSudo(t, script)

	results, err := ScanSudoPrivileges(5*time.Second, "")
	if err != nil {
		t.Fatalf("ScanSudoPrivileges failed on malformed lines: %v", err)
	}

	if len(results) != 4 {
		t.Fatalf("expected 4 results from malformed lines, got %d: %+v", len(results), results)
	}

	// 1. Unclosed "(root /usr/bin/id" -> runAs defaults to "root", command is the unclosed string
	if results[0].Command != "(root /usr/bin/id" || results[0].RunAs != "root" || results[0].RiskLevel != "LOW" {
		t.Errorf("unexpected results[0]: %+v", results[0])
	}

	// 2. Empty "()" -> runAs is "", command is ""
	if results[1].Command != "" || results[1].RunAs != "" || results[1].RiskLevel != "LOW" {
		t.Errorf("unexpected results[1]: %+v", results[1])
	}

	// 3. "NOPASSWD:" alone -> command is "", NoPassword is true, RiskLevel is "HIGH"
	if results[2].Command != "" || !results[2].NoPassword || results[2].RiskLevel != "HIGH" {
		t.Errorf("unexpected results[2]: %+v", results[2])
	}

	// 4. Normal command "(root) NOPASSWD: /usr/bin/id"
	if results[3].Command != "/usr/bin/id" || results[3].RunAs != "root" || !results[3].NoPassword || results[3].RiskLevel != "HIGH" {
		t.Errorf("unexpected results[3]: %+v", results[3])
	}

	// CRLF line ending subtest
	t.Run("CRLF_LineEndings", func(t *testing.T) {
		setupFakeSudo(t, `printf "Matching Defaults entries for user on host:\r\n    env_reset\r\nUser user may run the following commands on host:\r\n    (root) NOPASSWD: /usr/bin/id\r\n"`)
		crlfResults, err := ScanSudoPrivileges(5*time.Second, "")
		if err != nil {
			t.Fatalf("ScanSudoPrivileges failed with CRLF: %v", err)
		}
		if len(crlfResults) != 1 {
			t.Fatalf("expected 1 result with CRLF, got %d", len(crlfResults))
		}
		if crlfResults[0].Command != "/usr/bin/id" || crlfResults[0].RunAs != "root" {
			t.Errorf("unexpected CRLF result: %+v", crlfResults[0])
		}
	})
}

// testSudoLineLongerThan64KiB verifies that lines exceeding standard 64 KiB buffer limits
// are handled cleanly without panic or truncation errors.
func testSudoLineLongerThan64KiB(t *testing.T) {
	longLine := "# " + strings.Repeat("A", 70000)
	script := fmt.Sprintf("cat << 'EOF'\n%s\n    (root) NOPASSWD: /bin/bash\nEOF\n", longLine)
	setupFakeSudo(t, script)

	results, err := ScanSudoPrivileges(5*time.Second, "")
	if err != nil {
		t.Fatalf("unexpected error with >64KiB line: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d: %+v", len(results), results)
	}
	if results[0].Command != "/bin/bash" || results[0].RiskLevel != "CRITICAL" || !results[0].IsDangerous {
		t.Errorf("unexpected result: %+v", results[0])
	}
}

// testSudoMissingAndTimeout tests missing sudo binary and context timeout termination.
func testSudoMissingAndTimeout(t *testing.T) {
	// 1. Missing sudo binary
	t.Run("MissingSudo", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir()) // Empty temp dir with no sudo binary
		results, err := ScanSudoPrivileges(5*time.Second, "")
		if err == nil {
			t.Errorf("expected error when sudo is missing from PATH, got nil")
		}
		if results != nil {
			t.Errorf("expected nil results on missing sudo, got %+v", results)
		}
	})

	// 2. Context timeout termination
	t.Run("ContextTimeout", func(t *testing.T) {
		setupFakeSudo(t, "exec sleep 5")
		results, err := ScanSudoPrivileges(30*time.Millisecond, "")
		if err == nil {
			t.Errorf("expected timeout error, got nil")
		}
		if results != nil {
			t.Errorf("expected nil results on timeout, got %+v", results)
		}
	})
}

// testSudoResultLevelJSON compares the Scenario A results against scanners/testdata/char_sudo.json.
func testSudoResultLevelJSON(t *testing.T) {
	setupFakeSudo(t, scenarioAScript)

	results, err := ScanSudoPrivileges(5*time.Second, "")
	if err != nil {
		t.Fatalf("ScanSudoPrivileges failed: %v", err)
	}

	gotBytes, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		t.Fatalf("failed to marshal results to JSON: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_sudo.json")
	expectedBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", goldenPath, err)
	}

	expectedStr := strings.TrimSpace(strings.ReplaceAll(string(expectedBytes), "\r\n", "\n"))
	gotStr := strings.TrimSpace(strings.ReplaceAll(string(gotBytes), "\r\n", "\n"))

	if gotStr != expectedStr {
		t.Errorf("result JSON mismatch against %s:\nGOT:\n%s\nEXPECTED:\n%s", goldenPath, gotStr, expectedStr)
	}
}
