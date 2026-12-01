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
	t.Run("T3.0.1_ParserEdgeInputs", testSudoParserEdgeInputs)
	t.Run("T3.0.2_ParserLineLongerThan64KiB", testSudoParserLineLongerThan64KiB)
	t.Run("T3.0.3_ParserNonUTF8AndNUL", testSudoParserNonUTF8AndNUL)
	t.Run("T3.0.4_T3.1.C1_HelpersAndTable", testSudoHelpersAndTable)
	t.Run("T3.2_Bugfixes_TagsCommasDefaultsPartialExit", testSudoBugfixesAndBoundary)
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
		"ALL -arg",
		"ALL /bin/ls",
		"(ALL) ALL",
		"(ALL:ALL) ALL",
		"/bin/cat ALL",
		"sudo ALL",
		"NOPASSWD: ALL",
		"NOPASSWD:ALL",
		"root:ALL",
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
// including commands whose names contain the substring "all" (killall, wall, install).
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
		"/usr/bin/killall",
		"/usr/bin/wall",
		"/usr/bin/killall -9 daemon",
		"install",
		"/usr/bin/install -m 755 app /usr/local/bin/app",
	}

	for _, cmd := range benignTests {
		if checkSudoDanger(cmd) {
			t.Errorf("checkSudoDanger(%q) = true, want false (false positive)", cmd)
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

// testSudoParserEdgeInputs covers T3.0.1: empty, comment-only, blank lines,
// CRLF, tabs vs spaces, and leading UTF-8 BOM.
func testSudoParserEdgeInputs(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		wantCount int
		wantCmd   string
		wantRunAs string
		wantRisk  string
	}{
		{name: "Empty", input: "", wantCount: 0},
		{name: "CommentOnly", input: "# sudoers comment\n# another comment\n", wantCount: 0},
		{name: "BlankLines", input: "\n   \n\t\t\n", wantCount: 0},
		{name: "CRLF", input: "Matching Defaults:\r\n    env_reset\r\n    (root) NOPASSWD: /usr/bin/ls\r\n", wantCount: 1, wantCmd: "/usr/bin/ls", wantRunAs: "root", wantRisk: "HIGH"},
		{name: "TabsVsSpaces", input: "\t(operator)\t/usr/bin/ls\n", wantCount: 1, wantCmd: "/usr/bin/ls", wantRunAs: "operator", wantRisk: "LOW"},
		{name: "LeadingUTF8BOMOnHeader", input: "\xef\xbb\xbfMatching Defaults:\n    (root) /usr/bin/ls\n", wantCount: 1, wantCmd: "/usr/bin/ls", wantRunAs: "root", wantRisk: "LOW"},
		{name: "LeadingUTF8BOMOnCommand", input: "\xef\xbb\xbf(root) /usr/bin/ls\n", wantCount: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseSudoListOutput(strings.NewReader(tc.input))
			if len(got) != tc.wantCount {
				t.Fatalf("len(results) = %d, want %d (%+v)", len(got), tc.wantCount, got)
			}
			if tc.wantCount > 0 {
				if got[0].Command != tc.wantCmd || got[0].RunAs != tc.wantRunAs || got[0].RiskLevel != tc.wantRisk {
					t.Errorf("got %+v, want cmd=%q runAs=%q risk=%q", got[0], tc.wantCmd, tc.wantRunAs, tc.wantRisk)
				}
			}
		})
	}

	t.Run("NilReader", func(t *testing.T) {
		if got := parseSudoListOutput(nil); got != nil {
			t.Errorf("parseSudoListOutput(nil) = %+v, want nil", got)
		}
	})
}

// testSudoParserLineLongerThan64KiB covers T3.0.2: lines > 64 KiB are not truncated.
func testSudoParserLineLongerThan64KiB(t *testing.T) {
	longArg := strings.Repeat("x", 70000)
	longCmd := "/usr/bin/ls " + longArg
	input := fmt.Sprintf("# %s\n    (root) %s\n", strings.Repeat("h", 70000), longCmd)

	got := parseSudoListOutput(strings.NewReader(input))
	if len(got) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(got))
	}
	if got[0].Command != longCmd {
		t.Errorf("Command length = %d, want %d (truncated)", len(got[0].Command), len(longCmd))
	}
}

// testSudoParserNonUTF8AndNUL covers T3.0.3: non-UTF8 and NUL bytes do not panic.
func testSudoParserNonUTF8AndNUL(t *testing.T) {
	input := "\xff\xfe\x00env_keep += \"LD_PRELOAD\"\n    (root) \xff\x00/usr/bin/ls\x00\n"
	got := parseSudoListOutput(strings.NewReader(input))
	if len(got) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(got))
	}
	if !got[0].HasLDPreload || got[0].RiskLevel != "CRITICAL" {
		t.Errorf("unexpected result for non-UTF8/NUL input: %+v", got[0])
	}
}

// testSudoHelpersAndTable covers T3.0.4 & T3.1.C1 across extracted helpers and error paths.
func testSudoHelpersAndTable(t *testing.T) {
	t.Run("hasLDPreloadEnvKeep", func(t *testing.T) {
		cases := []struct {
			name  string
			lines []string
			want  bool
		}{
			{"LD_PRELOAD", []string{`env_reset, env_keep += "LD_PRELOAD"`}, true},
			{"LD_LIBRARY_PATH", []string{`env_keep += "LD_LIBRARY_PATH"`}, true},
			{"LD_AUDIT", []string{`env_keep += "LD_AUDIT"`}, true},
			{"LD_DEBUG", []string{`env_keep += "LD_DEBUG"`}, true},
			{"BenignEnvKeep", []string{`env_reset, env_keep += "LANG PATH HOME"`}, false},
			{"NoEnvKeepKeyword", []string{`LD_PRELOAD=/tmp/evil.so`}, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := hasLDPreloadEnvKeep(tc.lines); got != tc.want {
					t.Errorf("hasLDPreloadEnvKeep(%v) = %v, want %v", tc.lines, got, tc.want)
				}
			})
		}
	})

	t.Run("parseSudoCommandLine", func(t *testing.T) {
		cases := []struct {
			name     string
			line     string
			wantOK   bool
			wantRun  string
			wantCmd  string
			wantNoPW bool
			wantSet  bool
		}{
			{"NopasswdAll", "    (root) NOPASSWD: ALL", true, "root", "ALL", true, false},
			{"Setenv", "    (root) SETENV: /opt/app/run.sh", true, "root", "/opt/app/run.sh", false, true},
			{"Wildcard", "    (root) NOPASSWD: /usr/bin/cat /var/log/*", true, "root", "/usr/bin/cat /var/log/*", true, false},
			{"Negation", "    (root) NOPASSWD: !/usr/bin/su", true, "root", "!/usr/bin/su", true, false},
			{"CmndAliasDef", "Cmnd_Alias SHELLS = /bin/sh, /bin/bash", false, "", "", false, false},
			{"CmndAliasFirewall", "Cmnd_Alias FIREWALL = /usr/bin/ufw", false, "", "", false, false},
			{"HeaderLine", "User alice may run the following commands on host:", false, "", "", false, false},
			{"BenignReadOnly", "    (backup) /usr/bin/ls", true, "backup", "/usr/bin/ls", false, false},
			{"KillallNoPrefix", "    /usr/bin/killall", false, "", "", false, false},
			{"WallNoPrefix", "    /usr/bin/wall", false, "", "", false, false},
			{"KillallWithRunAs", "    (root) /usr/bin/killall", true, "root", "/usr/bin/killall", false, false},
			{"StandaloneAll", "    ALL", true, "root", "ALL", false, false},
			{"NopasswdAllCompact", "    NOPASSWD:ALL", true, "root", "ALL", true, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				runAs, cmd, noPW, setEnv, ok := parseSudoCommandLine(tc.line)
				if ok != tc.wantOK || runAs != tc.wantRun || cmd != tc.wantCmd || noPW != tc.wantNoPW || setEnv != tc.wantSet {
					t.Errorf("got (%q, %q, %v, %v, %v), want (%q, %q, %v, %v, %v)",
						runAs, cmd, noPW, setEnv, ok, tc.wantRun, tc.wantCmd, tc.wantNoPW, tc.wantSet, tc.wantOK)
				}
			})
		}
	})

	t.Run("classifySudoPrivilege", func(t *testing.T) {
		cases := []struct {
			name      string
			runAs     string
			cmd       string
			noPW      bool
			setEnv    bool
			ldPreload bool
			wantRisk  string
			wantDang  bool
		}{
			{"NopasswdAll", "root", "ALL", true, false, false, "CRITICAL", true},
			{"LDPreloadEnvKeep", "root", "/usr/bin/ls", false, false, true, "CRITICAL", false},
			{"SetEnv", "root", "/usr/bin/ls", false, true, false, "CRITICAL", true},
			{"WildcardCat", "root", "/usr/bin/cat /var/log/*", true, false, false, "CRITICAL", true},
			{"NegationNopasswd", "root", "!/usr/bin/su", true, false, false, "HIGH", false},
			{"BenignNopasswd", "root", "/usr/bin/ls", true, false, false, "HIGH", false},
			{"BenignPassword", "root", "/usr/bin/ls", false, false, false, "LOW", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := classifySudoPrivilege(tc.runAs, tc.cmd, tc.noPW, tc.setEnv, tc.ldPreload)
				if got.RiskLevel != tc.wantRisk || got.IsDangerous != tc.wantDang {
					t.Errorf("got RiskLevel=%q IsDangerous=%v, want RiskLevel=%q IsDangerous=%v",
						got.RiskLevel, got.IsDangerous, tc.wantRisk, tc.wantDang)
				}
			})
		}
	})

	t.Run("parseSudoListOutput_Scenarios", func(t *testing.T) {
		input := strings.Join([]string{
			"Matching Defaults entries for user on host:",
			`    env_reset, env_keep += "LANG PATH HOME"`,
			"Cmnd_Alias READONLY = /usr/bin/ls, /usr/bin/stat",
			"User user may run the following commands on host:",
			"    (root) NOPASSWD: ALL",
			"    (root) SETENV: /usr/bin/ls",
			"    (root) NOPASSWD: /usr/bin/cat /var/log/*",
			"    (root) NOPASSWD: !/usr/bin/su",
			"    (root) /usr/bin/ls",
		}, "\n")

		got := parseSudoListOutput(strings.NewReader(input))
		if len(got) != 5 {
			t.Fatalf("len(results) = %d, want 5: %+v", len(got), got)
		}
		if got[0].HasLDPreload {
			t.Errorf("benign env_keep should not set HasLDPreload")
		}
		if got[0].Command != "ALL" || got[0].RiskLevel != "CRITICAL" {
			t.Errorf("entry 0 mismatch: %+v", got[0])
		}
		if !got[1].HasSetEnv || got[1].RiskLevel != "CRITICAL" {
			t.Errorf("entry 1 mismatch: %+v", got[1])
		}
		if got[2].Command != "/usr/bin/cat /var/log/*" || got[2].RiskLevel != "CRITICAL" {
			t.Errorf("entry 2 mismatch: %+v", got[2])
		}
		if got[3].Command != "!/usr/bin/su" || got[3].RiskLevel != "HIGH" {
			t.Errorf("entry 3 mismatch: %+v", got[3])
		}
		if got[4].Command != "/usr/bin/ls" || got[4].RiskLevel != "LOW" {
			t.Errorf("entry 4 mismatch: %+v", got[4])
		}
	})

	t.Run("execSudoList_Unavailable", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		out, err := execSudoList(time.Second, "")
		if err == nil {
			t.Fatalf("expected error when sudo is unavailable, got out=%q", string(out))
		}
	})
}

// testSudoBugfixesAndBoundary verifies tag ordering, merged prompt stripping, comma-separated
// multi-command evaluation, pagers, Defaults (!tty_tickets / timestamp_timeout), and partial exit output.
func testSudoBugfixesAndBoundary(t *testing.T) {
	t.Run("TagStrippingOrderAndPromptPrefix", func(t *testing.T) {
		cases := []struct {
			name       string
			line       string
			wantOK     bool
			wantRunAs  string
			wantCmd    string
			wantNoPW   bool
			wantSetEnv bool
		}{
			{"SetenvNopasswdLess", "    (root) SETENV: NOPASSWD: /usr/bin/less", true, "root", "/usr/bin/less", true, true},
			{"NopasswdSetenvLess", "    (root) NOPASSWD: SETENV: /usr/bin/less", true, "root", "/usr/bin/less", true, true},
			{"PasswdVim", "    (root) PASSWD: /usr/bin/vim", true, "root", "/usr/bin/vim", false, false},
			{"NoexecExecId", "    (root) NOEXEC: EXEC: /usr/bin/id", true, "root", "/usr/bin/id", false, false},
			{"MergedSudoPrompt", "[sudo] password for alice:     (root) SETENV: NOPASSWD: /usr/bin/less", true, "root", "/usr/bin/less", true, true},
			{"MergedPromptOnly", "[sudo] password for alice: ", false, "", "", false, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				runAs, cmd, noPW, setEnv, ok := parseSudoCommandLine(tc.line)
				if ok != tc.wantOK || runAs != tc.wantRunAs || cmd != tc.wantCmd || noPW != tc.wantNoPW || setEnv != tc.wantSetEnv {
					t.Errorf("got (%q, %q, %v, %v, %v), want (%q, %q, %v, %v, %v)",
						runAs, cmd, noPW, setEnv, ok, tc.wantRunAs, tc.wantCmd, tc.wantNoPW, tc.wantSetEnv, tc.wantOK)
				}
			})
		}

		res := parseSudoListOutput(strings.NewReader("[sudo] password for alice:     (root) SETENV: NOPASSWD: /usr/bin/less\n    (root) PASSWD: /usr/bin/vim\n"))
		if len(res) != 2 {
			t.Fatalf("expected 2 results, got %d: %+v", len(res), res)
		}
		if res[0].Command != "/usr/bin/less" || !res[0].NoPassword || !res[0].HasSetEnv || !res[0].IsDangerous || res[0].RiskLevel != "CRITICAL" {
			t.Errorf("unexpected SETENV NOPASSWD less result: %+v", res[0])
		}
		if res[1].Command != "/usr/bin/vim" || res[1].NoPassword || !res[1].IsDangerous || res[1].RiskLevel != "CRITICAL" {
			t.Errorf("unexpected PASSWD vim result: %+v", res[1])
		}
	})

	t.Run("CommaSeparatedAndPagers", func(t *testing.T) {
		posCases := []string{
			"/usr/bin/find, /usr/bin/python3",
			"/usr/bin/docker, /usr/bin/kubectl",
			"/usr/bin/id, /usr/bin/less",
			`"/usr/bin/find", "/usr/bin/man"`,
			"/usr/bin/pg",
			"/usr/bin/man",
		}
		for _, cmd := range posCases {
			if !checkSudoDanger(cmd) {
				t.Errorf("checkSudoDanger(%q) = false, want true", cmd)
			}
		}

		negCases := []string{
			"/usr/bin/killall, /usr/bin/wall",
			"/usr/bin/id, /usr/bin/uptime",
			"/usr/bin/find /var/log -name *.log, /usr/bin/wall",
		}
		for _, cmd := range negCases {
			if checkSudoDanger(cmd) {
				t.Errorf("checkSudoDanger(%q) = true, want false (false positive)", cmd)
			}
		}

		res := parseSudoListOutput(strings.NewReader("    (root) NOPASSWD: /usr/bin/find, /usr/bin/python3\n    (root) NOPASSWD: /usr/bin/docker, /usr/bin/kubectl\n    (root) /usr/bin/killall, /usr/bin/wall\n"))
		if len(res) != 3 {
			t.Fatalf("expected 3 results, got %d: %+v", len(res), res)
		}
		if !res[0].IsDangerous || res[0].RiskLevel != "CRITICAL" {
			t.Errorf("expected CRITICAL for find+python3, got %+v", res[0])
		}
		if !res[1].IsDangerous || res[1].RiskLevel != "CRITICAL" {
			t.Errorf("expected CRITICAL for docker+kubectl, got %+v", res[1])
		}
		if res[2].IsDangerous || res[2].RiskLevel != "LOW" {
			t.Errorf("expected LOW/safe for killall+wall, got %+v", res[2])
		}
	})

	t.Run("DefaultsTTYTicAndTimeout", func(t *testing.T) {
		posInput := strings.Join([]string{
			"Matching Defaults entries for user on host:",
			"    env_reset, !tty_tickets, timestamp_timeout=1440",
			"Defaults timestamp_timeout=-1",
		}, "\n")
		posRes := parseSudoListOutput(strings.NewReader(posInput))
		if len(posRes) != 3 {
			t.Fatalf("expected 3 Defaults findings, got %d: %+v", len(posRes), posRes)
		}
		for i, r := range posRes {
			if r.RiskLevel != "HIGH" || !r.IsDangerous || r.Command == "" || r.Reason == "" || r.Remediation == "" {
				t.Errorf("Defaults finding %d missing expected fields: %+v", i, r)
			}
		}

		negInput := strings.Join([]string{
			"Matching Defaults entries for user on host:",
			"    env_reset, tty_tickets, timestamp_timeout=5",
			"Defaults timestamp_timeout=0",
			"Defaults timestamp_timeout=15",
		}, "\n")
		negRes := parseSudoListOutput(strings.NewReader(negInput))
		if len(negRes) != 0 {
			t.Errorf("expected 0 findings for safe Defaults (5, 0, 15), got %d: %+v", len(negRes), negRes)
		}
	})

	t.Run("PartialOutputOnNonZeroExit", func(t *testing.T) {
		setupFakeSudo(t, `cat << 'EOF'
[sudo] password for user: Matching Defaults entries for user on host:
    env_reset, !tty_tickets

User user may run the following commands on host:
    (root) NOPASSWD: /usr/bin/less
EOF
echo "sudo: unable to send audit message" >&2
exit 1`)
		results, err := ScanSudoPrivileges(5*time.Second, "")
		if err != nil {
			t.Fatalf("expected nil error when partial output yielded findings, got: %v", err)
		}
		if len(results) != 2 {
			t.Fatalf("expected 2 results from partial output, got %d: %+v", len(results), results)
		}
		if results[0].RiskLevel != "HIGH" || results[1].Command != "/usr/bin/less" || results[1].RiskLevel != "CRITICAL" {
			t.Errorf("unexpected partial results: %+v", results)
		}
	})
}
