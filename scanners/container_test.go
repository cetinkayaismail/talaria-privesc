package scanners

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// charContainerEntry models the deterministic characterization structure
// compared against scanners/testdata/char_container.json (T0.5.10).
type charContainerEntry struct {
	Case        string   `json:"case"`
	Rules       []string `json:"rules,omitempty"`
	HasWildcard *bool    `json:"has_wildcard,omitempty"`
	ConsoleOnly *bool    `json:"console_only,omitempty"`
	ServiceName string   `json:"service_name,omitempty"`
	Comm        string   `json:"comm,omitempty"`
	Cmdline     string   `json:"cmdline,omitempty"`
	Running     *bool    `json:"running,omitempty"`
}

func boolPtr(b bool) *bool {
	return &b
}

// parseDBusAllowRules is a test-only wrapper around parseDBusPolicyFile for legacy callers in dbus_test.go.
func parseDBusAllowRules(filePath string) (rules []string, hasWildcard bool, consoleOnly bool) {
	res := parseDBusPolicyFile(filePath)
	return res.rules, res.hasWildcard, res.consoleOnly
}

func TestContainer(t *testing.T) {
	t.Run("T0.5.1_Positive_CIEnvironment", testContainerPositiveCIEnvironment)
	t.Run("T0.5.1_Positive_DBusAllowRules", testContainerPositiveDBusAllowRules)
	t.Run("T0.5.1_Positive_DBusServiceRunning", testContainerPositiveDBusServiceRunning)
	t.Run("T0.5.2_NegativeBoundary", testContainerNegativeBoundary)
	t.Run("T0.5.3_EmptyAndMissingFile", testContainerEmptyAndMissingFile)
	t.Run("T0.5.4_MalformedAndCRLF", testContainerMalformedAndCRLF)
	t.Run("T0.5.5_LargeFileOver64KiB", testContainerLargeFileOver64KiB)
	t.Run("T0.5.6_PermissionDenied", testContainerPermissionDenied)
	t.Run("T0.5.7_SymlinkLoopAndDangling", testContainerSymlinkLoopAndDangling)
	t.Run("T0.5.8_HostSmoke", testContainerHostSmoke)
	t.Run("T0.5.10_ResultLevelGolden", testContainerResultLevelGolden)
}

// testContainerPositiveCIEnvironment tests T0.5.1 for IsCIEnvironment().
func testContainerPositiveCIEnvironment(t *testing.T) {
	cases := []struct {
		envVar string
		value  string
	}{
		{"CI", "true"},
		{"GITHUB_ACTIONS", "true"},
		{"GITLAB_CI", "true"},
	}

	for _, tc := range cases {
		t.Run(tc.envVar, func(t *testing.T) {
			t.Setenv("CI", "")
			t.Setenv("GITHUB_ACTIONS", "")
			t.Setenv("GITLAB_CI", "")

			t.Setenv(tc.envVar, tc.value)
			if !IsCIEnvironment() {
				t.Errorf("expected IsCIEnvironment() to be true when %s=%s", tc.envVar, tc.value)
			}
		})
	}
}

// testContainerPositiveDBusAllowRules tests T0.5.1 for parseDBusPolicyFile().
func testContainerPositiveDBusAllowRules(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. send_destination="*"
	destWildFile := filepath.Join(tmpDir, "wild_dest.conf")
	destWildContent := `<busconfig>
  <policy context="default">
    <allow send_destination="*"/>
  </policy>
</busconfig>`
	if err := os.WriteFile(destWildFile, []byte(destWildContent), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", destWildFile, err)
	}
	res := parseDBusPolicyFile(destWildFile)
	if !res.hasWildcard {
		t.Errorf("expected hasWildcard=true for send_destination=\"*\", got false")
	}
	if res.consoleOnly {
		t.Errorf("expected consoleOnly=false for send_destination=\"*\", got true")
	}
	if len(res.rules) != 1 || res.rules[0] != "send_destination=*" {
		t.Errorf("unexpected rules for send_destination=\"*\": %v", res.rules)
	}

	// 2. own="*"
	ownWildFile := filepath.Join(tmpDir, "wild_own.conf")
	ownWildContent := `<busconfig>
  <policy context="default">
    <allow own="*"/>
  </policy>
</busconfig>`
	if err := os.WriteFile(ownWildFile, []byte(ownWildContent), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", ownWildFile, err)
	}
	res = parseDBusPolicyFile(ownWildFile)
	if !res.hasWildcard {
		t.Errorf("expected hasWildcard=true for own=\"*\", got false")
	}
	if res.consoleOnly {
		t.Errorf("expected consoleOnly=false for own=\"*\", got true")
	}
	if len(res.rules) != 1 || res.rules[0] != "own=*" {
		t.Errorf("unexpected rules for own=\"*\": %v", res.rules)
	}

	// 3. send_destination + send_interface + at_console
	pkgFile := filepath.Join(tmpDir, "pkgkit.conf")
	pkgContent := `<busconfig>
  <policy context="default">
    <allow send_destination="org.freedesktop.PackageKit" send_interface="org.freedesktop.PackageKit.Transaction" at_console="true"/>
  </policy>
</busconfig>`
	if err := os.WriteFile(pkgFile, []byte(pkgContent), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", pkgFile, err)
	}
	res = parseDBusPolicyFile(pkgFile)
	if res.hasWildcard {
		t.Errorf("expected hasWildcard=false for interface-restricted PackageKit rule, got true")
	}
	if !res.consoleOnly {
		t.Errorf("expected consoleOnly=true for at_console rule, got false")
	}
	expectedRule := "send_destination=org.freedesktop.PackageKit send_interface=org.freedesktop.PackageKit.Transaction at_console=true"
	if len(res.rules) != 1 || res.rules[0] != expectedRule {
		t.Errorf("unexpected rules for PackageKit: got %v, want [%s]", res.rules, expectedRule)
	}
}

// testContainerPositiveDBusServiceRunning tests T0.5.1 for isDBusServiceRunning().
func testContainerPositiveDBusServiceRunning(t *testing.T) {
	snap := &ProcSnapshot{
		Processes: []ProcProcessEntry{
			{PID: 101, Comm: "packagekit"},
			{PID: 102, Comm: "packagekitd"},
			{PID: 103, Comm: "accounts-daemon"},
			{PID: 104, Comm: "ubuntu"},
			{PID: 105, Comm: "python3", Cmdline: "/usr/share/packagekit/daemon.py"},
		},
	}

	tests := []struct {
		name        string
		serviceName string
		want        bool
	}{
		{"exact_packagekit", "org.freedesktop.PackageKit", true},
		{"exact_packagekitd", "org.freedesktop.PackageKit", true},
		{"exact_accounts_daemon", "org.freedesktop.Accounts", true},
		{"second_to_last_ubuntu", "com.ubuntu.USBCreator", true},
		{"cmdline_fallback_packagekit", "org.freedesktop.PackageKit", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := isDBusServiceRunning(snap, tc.serviceName)
			if got != tc.want {
				t.Errorf("isDBusServiceRunning(snap, %q) = %v, want %v", tc.serviceName, got, tc.want)
			}
		})
	}
}

// testContainerNegativeBoundary tests T0.5.2 (FP guard).
func testContainerNegativeBoundary(t *testing.T) {
	// 1. IsCIEnvironment() when all unset
	t.Setenv("CI", "")
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GITLAB_CI", "")
	if IsCIEnvironment() {
		t.Errorf("expected IsCIEnvironment()=false when CI vars are unset, got true")
	}

	tmpDir := t.TempDir()

	// 2. parseDBusPolicyFile with <allow user="root"/> (no send_destination, own, send_interface, at_console)
	userFile := filepath.Join(tmpDir, "user_root.conf")
	userContent := `<busconfig>
  <policy context="default">
    <allow user="root"/>
  </policy>
</busconfig>`
	if err := os.WriteFile(userFile, []byte(userContent), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", userFile, err)
	}
	res := parseDBusPolicyFile(userFile)
	if len(res.rules) != 0 || res.hasWildcard || res.consoleOnly {
		t.Errorf("expected empty/false/false for user-only allow rule, got rules=%v, wild=%v, console=%v", res.rules, res.hasWildcard, res.consoleOnly)
	}

	// 3. parseDBusPolicyFile with send_interface restriction -> hasWildcard == false
	ifaceFile := filepath.Join(tmpDir, "peer_restricted.conf")
	ifaceContent := `<busconfig>
  <policy context="default">
    <allow send_destination="*" send_interface="org.freedesktop.DBus.Peer"/>
  </policy>
</busconfig>`
	if err := os.WriteFile(ifaceFile, []byte(ifaceContent), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", ifaceFile, err)
	}
	res = parseDBusPolicyFile(ifaceFile)
	if res.hasWildcard {
		t.Errorf("expected hasWildcard=false when send_interface is restricted, got true")
	}
	if len(res.rules) != 1 || res.rules[0] != "send_destination=* send_interface=org.freedesktop.DBus.Peer" {
		t.Errorf("unexpected rules for peer-restricted allow: %v", res.rules)
	}

	// 4. isDBusServiceRunning negative cases
	// nil snapshot
	if isDBusServiceRunning(nil, "org.freedesktop.PackageKit") {
		t.Errorf("expected isDBusServiceRunning(nil, ...) to return false")
	}

	// non-matching process
	nonMatchSnap := &ProcSnapshot{
		Processes: []ProcProcessEntry{
			{PID: 201, Comm: "sshd", Cmdline: "/usr/sbin/sshd -D"},
		},
	}
	if isDBusServiceRunning(nonMatchSnap, "org.freedesktop.PackageKit") {
		t.Errorf("expected isDBusServiceRunning to return false for non-matching process")
	}

	// generic second-to-last prefixes ignored ("freedesktop", "com", "org", "fi")
	genericSnap := &ProcSnapshot{
		Processes: []ProcProcessEntry{
			{PID: 301, Comm: "freedesktop"},
			{PID: 302, Comm: "com"},
			{PID: 303, Comm: "org"},
			{PID: 304, Comm: "fi"},
		},
	}
	if isDBusServiceRunning(genericSnap, "org.freedesktop.PackageKit") {
		t.Errorf("expected 'freedesktop' second-to-last segment to be ignored")
	}
	if isDBusServiceRunning(genericSnap, "com.ubuntu.USBCreator") {
		// "com" is prefix, "ubuntu" is second-to-last; process comm is "com", should be false
		t.Errorf("expected 'com' prefix to be ignored")
	}
	if isDBusServiceRunning(genericSnap, "fi.w1.wpa_supplicant1") {
		t.Errorf("expected 'fi' prefix to be ignored")
	}
}

// testContainerEmptyAndMissingFile tests T0.5.3.
func testContainerEmptyAndMissingFile(t *testing.T) {
	tmpDir := t.TempDir()

	// Empty file
	emptyFile := filepath.Join(tmpDir, "empty.conf")
	if err := os.WriteFile(emptyFile, []byte{}, 0644); err != nil {
		t.Fatalf("failed to write empty file: %v", err)
	}
	res := parseDBusPolicyFile(emptyFile)
	if len(res.rules) != 0 || res.hasWildcard || res.consoleOnly {
		t.Errorf("expected nil/false/false for empty file, got rules=%v wild=%v console=%v", res.rules, res.hasWildcard, res.consoleOnly)
	}

	// Nonexistent path
	missingPath := filepath.Join(tmpDir, "nonexistent.conf")
	res = parseDBusPolicyFile(missingPath)
	if len(res.rules) != 0 || res.hasWildcard || res.consoleOnly {
		t.Errorf("expected nil/false/false for missing file, got rules=%v wild=%v console=%v", res.rules, res.hasWildcard, res.consoleOnly)
	}
}

// testContainerMalformedAndCRLF tests T0.5.4.
func testContainerMalformedAndCRLF(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Unclosed tag
	unclosedFile := filepath.Join(tmpDir, "unclosed.conf")
	if err := os.WriteFile(unclosedFile, []byte(`<busconfig><allow send_destination="*"`), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", unclosedFile, err)
	}
	res := parseDBusPolicyFile(unclosedFile)
	if len(res.rules) != 0 || res.hasWildcard || res.consoleOnly {
		t.Errorf("expected nil/false/false for unclosed allow tag, got rules=%v", res.rules)
	}

	// 2. Empty allow tag
	emptyAllowFile := filepath.Join(tmpDir, "empty_allow.conf")
	if err := os.WriteFile(emptyAllowFile, []byte(`<busconfig><allow   /></busconfig>`), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", emptyAllowFile, err)
	}
	res = parseDBusPolicyFile(emptyAllowFile)
	if len(res.rules) != 0 || res.hasWildcard || res.consoleOnly {
		t.Errorf("expected nil/false/false for empty allow tag, got rules=%v", res.rules)
	}

	// 3. Binary garbage
	binaryFile := filepath.Join(tmpDir, "binary.conf")
	binaryContent := []byte("\x00\xff\xfe\x01\x02<allow send_destination=\"*\"/>\x00\x00")
	if err := os.WriteFile(binaryFile, binaryContent, 0644); err != nil {
		t.Fatalf("failed to write %s: %v", binaryFile, err)
	}
	res = parseDBusPolicyFile(binaryFile)
	if !res.hasWildcard || len(res.rules) != 1 || res.rules[0] != "send_destination=*" {
		t.Errorf("unexpected parsing with binary garbage: rules=%v wild=%v", res.rules, res.hasWildcard)
	}

	// 4. CRLF line endings
	crlfFile := filepath.Join(tmpDir, "crlf.conf")
	crlfContent := "<busconfig>\r\n  <policy context=\"default\">\r\n    <allow send_destination=\"*\"/>\r\n  </policy>\r\n</busconfig>\r\n"
	if err := os.WriteFile(crlfFile, []byte(crlfContent), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", crlfFile, err)
	}
	res = parseDBusPolicyFile(crlfFile)
	if !res.hasWildcard || len(res.rules) != 1 || res.rules[0] != "send_destination=*" {
		t.Errorf("unexpected parsing with CRLF line endings: rules=%v wild=%v", res.rules, res.hasWildcard)
	}
}

// testContainerLargeFileOver64KiB tests T0.5.5 (32 KiB chunking reader regression).
func testContainerLargeFileOver64KiB(t *testing.T) {
	tmpDir := t.TempDir()
	largeFile := filepath.Join(tmpDir, "large_policy.conf")

	var sb strings.Builder
	sb.WriteString("<busconfig>\n")
	// Write ~72 KiB of XML comments
	padding := strings.Repeat("A", 100)
	for i := 0; i < 720; i++ {
		sb.WriteString("  <!-- ")
		sb.WriteString(padding)
		sb.WriteString(" -->\n")
	}
	// Append target rule beyond 64 KiB boundary
	sb.WriteString("  <policy context=\"default\">\n")
	sb.WriteString("    <allow send_destination=\"*\" own=\"org.test.Large\"/>\n")
	sb.WriteString("  </policy>\n</busconfig>\n")

	content := sb.String()
	if len(content) < 65536 {
		t.Fatalf("test setup failure: large file size %d < 64 KiB", len(content))
	}

	if err := os.WriteFile(largeFile, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", largeFile, err)
	}

	res := parseDBusPolicyFile(largeFile)
	if !res.hasWildcard {
		t.Errorf("expected hasWildcard=true in >64KiB policy file, got false")
	}
	if res.consoleOnly {
		t.Errorf("expected consoleOnly=false in >64KiB policy file, got true")
	}
	expectedRule := "send_destination=* own=org.test.Large"
	if len(res.rules) != 1 || res.rules[0] != expectedRule {
		t.Errorf("expected rule %q across multi-chunk read, got %v", expectedRule, res.rules)
	}
}

// testContainerPermissionDenied tests T0.5.6.
func testContainerPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping permission-denied test: running as root")
	}

	tmpDir := t.TempDir()
	unreadableFile := filepath.Join(tmpDir, "unreadable.conf")
	if err := os.WriteFile(unreadableFile, []byte("<allow send_destination=\"*\"/>"), 0644); err != nil {
		t.Fatalf("failed to create file: %v", err)
	}
	if err := os.Chmod(unreadableFile, 0000); err != nil {
		t.Fatalf("failed to chmod 0000: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(unreadableFile, 0644)
	})

	res := parseDBusPolicyFile(unreadableFile)
	if len(res.rules) != 0 || res.hasWildcard || res.consoleOnly {
		t.Errorf("expected nil/false/false for unreadable file, got rules=%v", res.rules)
	}
}

// testContainerSymlinkLoopAndDangling tests T0.5.7.
func testContainerSymlinkLoopAndDangling(t *testing.T) {
	tmpDir := t.TempDir()

	// Dangling symlink
	dangling := filepath.Join(tmpDir, "dangling.conf")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent"), dangling); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	res := parseDBusPolicyFile(dangling)
	if len(res.rules) != 0 || res.hasWildcard || res.consoleOnly {
		t.Errorf("expected nil/false/false for dangling symlink, got rules=%v", res.rules)
	}

	// Symlink loop
	loop := filepath.Join(tmpDir, "loop.conf")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatalf("failed to create symlink loop: %v", err)
	}
	res = parseDBusPolicyFile(loop)
	if len(res.rules) != 0 || res.hasWildcard || res.consoleOnly {
		t.Errorf("expected nil/false/false for symlink loop, got rules=%v", res.rules)
	}
}

// testContainerHostSmoke tests T0.5.8 host-level execution without panic.
func testContainerHostSmoke(t *testing.T) {
	isCont, cType := DetectContainerEnvironment()
	t.Logf("Host DetectContainerEnvironment(): isContainer=%v, type=%s", isCont, cType)

	isEnv := IsContainerEnvironment()
	if isEnv != isCont {
		t.Errorf("IsContainerEnvironment() = %v mismatch with DetectContainerEnvironment() = %v", isEnv, isCont)
	}

	contResults, err := ScanContainer()
	if err != nil {
		t.Errorf("ScanContainer() returned unexpected error: %v", err)
	}
	t.Logf("Host ScanContainer() findings: %d", len(contResults))

	dbusResults, err := ScanDBusPolicy()
	if err != nil {
		t.Errorf("ScanDBusPolicy() returned unexpected error: %v", err)
	}
	t.Logf("Host ScanDBusPolicy() findings: %d", len(dbusResults))
}

// testContainerResultLevelGolden compares deterministic characterization cases
// against testdata/char_container.json (T0.5.10).
func testContainerResultLevelGolden(t *testing.T) {
	tmpDir := t.TempDir()

	writeConf := func(name, content string) string {
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatalf("failed to write %s: %v", p, err)
		}
		return p
	}

	// Case 1: parse_wildcard_dest
	p1 := writeConf("c1.conf", `<busconfig><policy context="default"><allow send_destination="*"/></policy></busconfig>`)
	res1 := parseDBusPolicyFile(p1)

	// Case 2: parse_wildcard_own
	p2 := writeConf("c2.conf", `<busconfig><policy context="default"><allow own="*"/></policy></busconfig>`)
	res2 := parseDBusPolicyFile(p2)

	// Case 3: parse_packagekit_console
	p3 := writeConf("c3.conf", `<busconfig><policy context="default"><allow send_destination="org.freedesktop.PackageKit" send_interface="org.freedesktop.PackageKit.Transaction" at_console="true"/></policy></busconfig>`)
	res3 := parseDBusPolicyFile(p3)

	// Case 4: parse_interface_restricted
	p4 := writeConf("c4.conf", `<busconfig><policy context="default"><allow send_destination="*" send_interface="org.freedesktop.DBus.Peer"/></policy></busconfig>`)
	res4 := parseDBusPolicyFile(p4)

	records := []charContainerEntry{
		{
			Case:        "parse_wildcard_dest",
			Rules:       res1.rules,
			HasWildcard: boolPtr(res1.hasWildcard),
			ConsoleOnly: boolPtr(res1.consoleOnly),
		},
		{
			Case:        "parse_wildcard_own",
			Rules:       res2.rules,
			HasWildcard: boolPtr(res2.hasWildcard),
			ConsoleOnly: boolPtr(res2.consoleOnly),
		},
		{
			Case:        "parse_packagekit_console",
			Rules:       res3.rules,
			HasWildcard: boolPtr(res3.hasWildcard),
			ConsoleOnly: boolPtr(res3.consoleOnly),
		},
		{
			Case:        "parse_interface_restricted",
			Rules:       res4.rules,
			HasWildcard: boolPtr(res4.hasWildcard),
			ConsoleOnly: boolPtr(res4.consoleOnly),
		},
		{
			Case:        "running_packagekitd_exact",
			ServiceName: "org.freedesktop.PackageKit",
			Comm:        "packagekitd",
			Running:     boolPtr(isDBusServiceRunning(&ProcSnapshot{Processes: []ProcProcessEntry{{PID: 10, Comm: "packagekitd"}}}, "org.freedesktop.PackageKit")),
		},
		{
			Case:        "running_accounts_daemon_exact",
			ServiceName: "org.freedesktop.Accounts",
			Comm:        "accounts-daemon",
			Running:     boolPtr(isDBusServiceRunning(&ProcSnapshot{Processes: []ProcProcessEntry{{PID: 11, Comm: "accounts-daemon"}}}, "org.freedesktop.Accounts")),
		},
		{
			Case:        "running_usbcreator_second_to_last",
			ServiceName: "com.ubuntu.USBCreator",
			Comm:        "ubuntu",
			Running:     boolPtr(isDBusServiceRunning(&ProcSnapshot{Processes: []ProcProcessEntry{{PID: 12, Comm: "ubuntu"}}}, "com.ubuntu.USBCreator")),
		},
		{
			Case:        "running_cmdline_fallback",
			ServiceName: "org.freedesktop.PackageKit",
			Comm:        "python3",
			Cmdline:     "/usr/share/packagekit/daemon.py",
			Running:     boolPtr(isDBusServiceRunning(&ProcSnapshot{Processes: []ProcProcessEntry{{PID: 13, Comm: "python3", Cmdline: "/usr/share/packagekit/daemon.py"}}}, "org.freedesktop.PackageKit")),
		},
		{
			Case:        "not_running_generic_prefix",
			ServiceName: "org.freedesktop.PackageKit",
			Comm:        "freedesktop",
			Running:     boolPtr(isDBusServiceRunning(&ProcSnapshot{Processes: []ProcProcessEntry{{PID: 14, Comm: "freedesktop"}}}, "org.freedesktop.PackageKit")),
		},
		{
			Case:        "not_running_sshd",
			ServiceName: "org.freedesktop.PackageKit",
			Comm:        "sshd",
			Cmdline:     "/usr/sbin/sshd -D",
			Running:     boolPtr(isDBusServiceRunning(&ProcSnapshot{Processes: []ProcProcessEntry{{PID: 15, Comm: "sshd", Cmdline: "/usr/sbin/sshd -D"}}}, "org.freedesktop.PackageKit")),
		},
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_container.json")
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

// TestContainerCapEffPrivileged covers T3.0.1-T3.0.3 and T3.1.B1 for parseCapEffPrivileged.
func TestContainerCapEffPrivileged(t *testing.T) {
	longPad := strings.Repeat("A", 70*1024)

	tests := []struct {
		name   string
		reader io.Reader
		want   bool
	}{
		{"nil_reader", nil, false},
		{"empty", strings.NewReader(""), false},
		{"unprivileged_zero", strings.NewReader("Name:\tbash\nCapEff:\t0000000000000000\n"), false},
		{"privileged_000001ffffffffff", strings.NewReader("CapEff:\t000001ffffffffff\n"), true},
		{"privileged_ffffffffffffffff", strings.NewReader("CapEff:\tffffffffffffffff\n"), true},
		{"privileged_uppercase_crlf", strings.NewReader("Name:\tinit\r\nCapEff:\t000001FFFFFFFFFF\r\n"), true},
		{"over_64kib_line_before_capeff", strings.NewReader("Name:\t" + longPad + "\nCapEff:\tffffffffffffffff\n"), true},
		{"non_utf8_nul_bytes_match", strings.NewReader("Name:\t\x00\xff\xfe\nCapEff:\t000001ffffffffff\n"), true},
		{"non_utf8_nul_bytes_no_match", strings.NewReader("Name:\t\x00\xff\xfe\nCapEff:\t0000000000000000\n"), false},
		{"malformed_capeff_missing_value", strings.NewReader("CapEff:\n"), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseCapEffPrivileged(tc.reader); got != tc.want {
				t.Errorf("parseCapEffPrivileged() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestContainerHostPIDAndMounts covers T3.0.1, T3.0.3, and T3.1.B1 for
// parseHostPIDCmdline and parseMountTargets.
func TestContainerHostPIDAndMounts(t *testing.T) {
	pidTests := []struct {
		name string
		data []byte
		want bool
	}{
		{"nil", nil, false},
		{"empty", []byte{}, false},
		{"systemd_nul_delimited", []byte("/lib/systemd/systemd\x00--system\x00"), true},
		{"sbin_init_nul_delimited", []byte("/sbin/init\x00splash\x00"), true},
		{"container_entrypoint", []byte("/bin/sh\x00-c\x00sleep 10\x00"), false},
		{"non_utf8_nul", []byte("\x00\xff\xfe\x01"), false},
	}
	for _, tc := range pidTests {
		t.Run("HostPID/"+tc.name, func(t *testing.T) {
			if got := parseHostPIDCmdline(tc.data); got != tc.want {
				t.Errorf("parseHostPIDCmdline(%q) = %v, want %v", tc.data, got, tc.want)
			}
		})
	}

	mountTests := []struct {
		name string
		data []byte
		want map[string]bool
	}{
		{"nil", nil, map[string]bool{}},
		{"empty", []byte{}, map[string]bool{}},
		{
			"mountinfo_and_mounts_crlf",
			[]byte("36 25 8:1 /etc/shadow /etc/shadow rw,relatime - ext4 /dev/sda1 rw\r\n/dev/sda2 /hostfs ext4 rw 0 0\r\nmalformed\r\n"),
			map[string]bool{"25": true, "/etc/shadow": true, "/hostfs": true, "0": true},
		},
		{
			"benign_root_mount",
			[]byte("/dev/sda1 / ext4 rw,relatime 0 0\n"),
			map[string]bool{"/": true, "0": true},
		},
	}
	for _, tc := range mountTests {
		t.Run("Mounts/"+tc.name, func(t *testing.T) {
			got := parseMountTargets(tc.data)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parseMountTargets() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestContainerClassifyDBusAllowPolicy covers T3.0.4 for all 5 switch branches of
// classifyDBusAllowPolicy.
func TestContainerClassifyDBusAllowPolicy(t *testing.T) {
	rules := []string{"send_destination=*"}

	tests := []struct {
		name           string
		filePath       string
		serviceName    string
		rules          []string
		hasWildcard    bool
		hasDefaultOwn  bool
		hasConsoleOnly bool
		running        bool
		wantRisk       string
		wantDanger     bool
		wantHintSubstr string
		wantCVE        bool
	}{
		{
			name:           "HIGH_default_context_own_not_running",
			filePath:       "/etc/dbus-1/system.d/com.talaria.LabOpen.conf",
			serviceName:    "com.talaria.LabOpen",
			rules:          []string{"own=com.talaria.LabOpen"},
			hasDefaultOwn:  true,
			running:        false,
			wantRisk:       "HIGH",
			wantDanger:     true,
			wantHintSubstr: "com.talaria.LabOpen",
			wantCVE:        false,
		},
		{
			name:           "HIGH_high_value_running",
			filePath:       "/etc/dbus-1/system.d/org.freedesktop.PackageKit.conf",
			serviceName:    "org.freedesktop.PackageKit",
			hasWildcard:    true,
			running:        true,
			wantRisk:       "HIGH",
			wantDanger:     true,
			wantHintSubstr: "org.freedesktop.PackageKit.InstallPackages",
			wantCVE:        true,
		},
		{
			name:           "HIGH_generic_running",
			filePath:       "/etc/dbus-1/system.d/com.example.Custom.conf",
			serviceName:    "com.example.Custom",
			hasWildcard:    true,
			running:        true,
			wantRisk:       "HIGH",
			wantDanger:     true,
			wantHintSubstr: "org.freedesktop.DBus.Introspectable.Introspect",
			wantCVE:        false,
		},
		{
			name:        "INFO_wildcard_not_running",
			filePath:    "/etc/dbus-1/system.d/com.example.Idle.conf",
			serviceName: "com.example.Idle",
			hasWildcard: true,
			running:     false,
			wantRisk:    "INFO",
			wantDanger:  false,
		},
		{
			name:           "MEDIUM_high_value_running",
			filePath:       "/etc/dbus-1/system.d/org.freedesktop.Accounts.conf",
			serviceName:    "org.freedesktop.Accounts",
			hasWildcard:    false,
			running:        true,
			wantRisk:       "MEDIUM",
			wantDanger:     false,
			wantHintSubstr: "org.freedesktop.Accounts.CreateUser",
			wantCVE:        true,
		},
		{
			name:           "INFO_console_only",
			filePath:       "/etc/dbus-1/system.d/com.example.Gui.conf",
			serviceName:    "com.example.Gui",
			hasWildcard:    false,
			hasConsoleOnly: true,
			running:        false,
			wantRisk:       "INFO",
			wantDanger:     false,
		},
		{
			name:        "INFO_generic_default",
			filePath:    "/etc/dbus-1/system.d/com.example.Other.conf",
			serviceName: "com.example.Other",
			hasWildcard: false,
			running:     false,
			wantRisk:    "INFO",
			wantDanger:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inRules := tc.rules
			if len(inRules) == 0 {
				inRules = rules
			}
			got := classifyDBusAllowPolicy(tc.filePath, tc.serviceName, inRules, tc.hasWildcard, tc.hasDefaultOwn, tc.hasConsoleOnly, tc.running)
			if got.RiskLevel != tc.wantRisk {
				t.Errorf("RiskLevel = %q, want %q", got.RiskLevel, tc.wantRisk)
			}
			if got.IsDangerous != tc.wantDanger {
				t.Errorf("IsDangerous = %v, want %v", got.IsDangerous, tc.wantDanger)
			}
			if tc.wantHintSubstr != "" && !strings.Contains(got.ExploitHint, tc.wantHintSubstr) {
				t.Errorf("ExploitHint = %q, want substring %q", got.ExploitHint, tc.wantHintSubstr)
			}
			if (got.CVENote != "") != tc.wantCVE {
				t.Errorf("CVENote presence = %v (%q), want %v", got.CVENote != "", got.CVENote, tc.wantCVE)
			}
			if got.ConfigFile != tc.filePath || got.ServiceName != tc.serviceName || got.ServiceRunning != tc.running {
				t.Errorf("metadata mismatch: got=%+v", got)
			}
		})
	}
}

// TestContainerParseDBusAllowRulesReader covers T3.0.1-T3.0.3 and T3.1.B1 for
// parseDBusPolicyFromReader and parseSingleDBusAllowAttr.
func TestContainerParseDBusAllowRulesReader(t *testing.T) {
	attrTests := []struct {
		name        string
		attrs       string
		wantSummary string
		wantWild    bool
		wantConsole bool
	}{
		{"whitespace_only", "   \t\n ", "", false, false},
		{"send_destination_wildcard", `send_destination="*"`, "send_destination=*", true, false},
		{"own_wildcard", `own="*"`, "own=*", true, false},
		{"send_interface_restriction", `send_destination="*" send_interface="org.freedesktop.DBus.Peer"`, "send_destination=* send_interface=org.freedesktop.DBus.Peer", false, false},
		{"at_console_double_quote", `send_destination="org.example.A" at_console="true"`, "send_destination=org.example.A at_console=true", false, true},
		{"at_console_single_quote", `send_destination="org.example.B" at_console='true'`, "send_destination=org.example.B at_console=true", false, true},
	}
	for _, tc := range attrTests {
		t.Run("Attr/"+tc.name, func(t *testing.T) {
			sum, wild, cons := parseSingleDBusAllowAttr(tc.attrs)
			if sum != tc.wantSummary || wild != tc.wantWild || cons != tc.wantConsole {
				t.Errorf("parseSingleDBusAllowAttr(%q) = (%q, %v, %v), want (%q, %v, %v)",
					tc.attrs, sum, wild, cons, tc.wantSummary, tc.wantWild, tc.wantConsole)
			}
		})
	}

	overLimit := strings.Repeat(" ", (1<<20)+64) + `<allow send_destination="*"/>`
	readerTests := []struct {
		name        string
		reader      io.Reader
		wantRules   []string
		wantWild    bool
		wantConsole bool
	}{
		{"nil_reader", nil, nil, false, false},
		{"empty", strings.NewReader(""), nil, false, false},
		{"malformed_xml_unclosed", strings.NewReader(`<busconfig><allow send_destination="*"`), nil, false, false},
		{"empty_allow_tag", strings.NewReader(`<busconfig><allow   /></busconfig>`), nil, false, false},
		{"send_destination_wildcard", strings.NewReader(`<allow send_destination="*"/>`), []string{"send_destination=*"}, true, false},
		{"own_wildcard", strings.NewReader(`<allow own="*"/>`), []string{"own=*"}, true, false},
		{"send_interface_restricted", strings.NewReader(`<allow send_destination="*" send_interface="org.freedesktop.DBus.Peer"/>`), []string{"send_destination=* send_interface=org.freedesktop.DBus.Peer"}, false, false},
		{"at_console_single_quote", strings.NewReader(`<allow send_destination="org.test.Gui" at_console='true'/>`), []string{"send_destination=org.test.Gui at_console=true"}, false, true},
		{"at_console_double_quote", strings.NewReader(`<allow send_destination="org.test.Gui" at_console="true"/>`), []string{"send_destination=org.test.Gui at_console=true"}, false, true},
		{"mixed_user_and_console_not_console_only", strings.NewReader(`<allow user="root"/><allow send_destination="org.test.Gui" at_console='true'/>`), []string{"send_destination=org.test.Gui at_console=true"}, false, false},
		{"exceeds_1mib_limit_ignored", strings.NewReader(overLimit), nil, false, false},
	}
	for _, tc := range readerTests {
		t.Run("Reader/"+tc.name, func(t *testing.T) {
			res := parseDBusPolicyFromReader(tc.reader)
			if !reflect.DeepEqual(res.rules, tc.wantRules) || res.hasWildcard != tc.wantWild || res.consoleOnly != tc.wantConsole {
				t.Errorf("parseDBusPolicyFromReader() = (%v, %v, %v), want (%v, %v, %v)",
					res.rules, res.hasWildcard, res.consoleOnly, tc.wantRules, tc.wantWild, tc.wantConsole)
			}
		})
	}
}

// TestContainerAuditDBusPolicyDir covers T3.1.B1 for auditDBusPolicyDir using t.TempDir().
func TestContainerAuditDBusPolicyDir(t *testing.T) {
	tmpDir := t.TempDir()

	writeFile := func(name, content string) {
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatalf("failed to write %s: %v", p, err)
		}
	}

	// Valid writable/permissive policy
	writeFile("com.example.Permissive.conf", `<busconfig><policy context="default"><allow send_destination="*"/></policy></busconfig>`)
	// Noisy name must be skipped
	writeFile("org.freedesktop.DBus.conf", `<busconfig><policy context="default"><allow send_destination="*"/></policy></busconfig>`)
	// Non-.conf file must be skipped
	writeFile("readme.txt", `<busconfig><policy context="default"><allow send_destination="*"/></policy></busconfig>`)
	// Subdirectory ending in .conf must be skipped
	if err := os.Mkdir(filepath.Join(tmpDir, "nested.conf"), 0755); err != nil {
		t.Fatalf("failed to mkdir nested.conf: %v", err)
	}

	ownerCtx := &UserContext{
		UID:  os.Getuid(),
		GID:  os.Getgid(),
		GIDs: map[int]bool{os.Getgid(): true},
	}
	writableRes := auditDBusPolicyDir(tmpDir, ownerCtx, nil)
	if len(writableRes) != 1 {
		t.Fatalf("expected 1 finding for ownerCtx, got %d: %+v", len(writableRes), writableRes)
	}
	if writableRes[0].ServiceName != "com.example.Permissive" || writableRes[0].RiskLevel != "CRITICAL" || !writableRes[0].IsDangerous {
		t.Errorf("unexpected writable finding: %+v", writableRes[0])
	}

	// Non-owner context treats 0644 file as read-only and classifies via Gate 2
	nonOwnerCtx := &UserContext{
		UID:  os.Getuid() + 10000,
		GID:  os.Getgid() + 10000,
		GIDs: map[int]bool{os.Getgid() + 10000: true},
	}
	snap := &ProcSnapshot{
		Processes: []ProcProcessEntry{{PID: 42, Comm: "permissive"}},
	}
	roRes := auditDBusPolicyDir(tmpDir, nonOwnerCtx, snap)
	if len(roRes) != 1 {
		t.Fatalf("expected 1 finding for nonOwnerCtx, got %d: %+v", len(roRes), roRes)
	}
	if roRes[0].ServiceName != "com.example.Permissive" || roRes[0].RiskLevel != "HIGH" || !roRes[0].IsDangerous || !roRes[0].ServiceRunning {
		t.Errorf("unexpected read-only finding: %+v", roRes[0])
	}
}

// TestDetectContainerEnvironmentInternal exercises detectContainerEnvironmentInternal
// across positive container indicators and negative boundaries using temp-dir fixtures.
func TestDetectContainerEnvironmentInternal(t *testing.T) {
	tmpDir := t.TempDir()
	missing := filepath.Join(tmpDir, "missing")

	t.Run("dockerenv", func(t *testing.T) {
		p := filepath.Join(tmpDir, "dockerenv")
		if err := os.WriteFile(p, nil, 0644); err != nil {
			t.Fatal(err)
		}
		ok, kind := detectContainerEnvironmentInternal(p, missing, missing, missing)
		if !ok || kind != "Docker" {
			t.Errorf("got (%v, %q), want (true, %q)", ok, kind, "Docker")
		}
	})

	t.Run("cgroup_variants", func(t *testing.T) {
		cases := []struct {
			name    string
			cgroup  string
			wantStr string
		}{
			{"docker", "12:devices:/docker/abc123\n", "Docker (cgroup)"},
			{"lxc", "12:devices:/lxc/box1\n", "LXC (cgroup)"},
			{"kubepods", "12:devices:/kubepods/pod123\n", "Kubernetes Pod"},
		}
		for _, tc := range cases {
			cg := filepath.Join(tmpDir, "cg_"+tc.name)
			if err := os.WriteFile(cg, []byte(tc.cgroup), 0644); err != nil {
				t.Fatal(err)
			}
			ok, kind := detectContainerEnvironmentInternal(missing, cg, missing, missing)
			if !ok || kind != tc.wantStr {
				t.Errorf("%s: got (%v, %q), want (true, %q)", tc.name, ok, kind, tc.wantStr)
			}
		}
	})

	t.Run("cgroupv2_overlay", func(t *testing.T) {
		cg := filepath.Join(tmpDir, "cg_v2")
		mi := filepath.Join(tmpDir, "mountinfo_overlay")
		if err := os.WriteFile(cg, []byte("0::/\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(mi, []byte("25 1 0:20 / / rw - overlay overlay rw\n"), 0644); err != nil {
			t.Fatal(err)
		}
		ok, kind := detectContainerEnvironmentInternal(missing, cg, mi, missing)
		if !ok || kind != "Container (cgroupv2 + overlay)" {
			t.Errorf("got (%v, %q), want (true, %q)", ok, kind, "Container (cgroupv2 + overlay)")
		}
	})

	t.Run("sched_heuristic_and_empty_guard", func(t *testing.T) {
		schedApp := filepath.Join(tmpDir, "sched_app")
		if err := os.WriteFile(schedApp, []byte("python3 (1, #threads: 1)\n"), 0644); err != nil {
			t.Fatal(err)
		}
		ok, kind := detectContainerEnvironmentInternal(missing, missing, missing, schedApp)
		if !ok || kind != "Container (sched heuristic: PID1=python3)" {
			t.Errorf("got (%v, %q), want (true, %q)", ok, kind, "Container (sched heuristic: PID1=python3)")
		}

		// Negative boundaries: empty sched must not panic; systemd/init must return false
		schedEmpty := filepath.Join(tmpDir, "sched_empty")
		if err := os.WriteFile(schedEmpty, []byte(""), 0644); err != nil {
			t.Fatal(err)
		}
		if ok, kind := detectContainerEnvironmentInternal(missing, missing, missing, schedEmpty); ok || kind != "unknown" {
			t.Errorf("empty sched: got (%v, %q), want (false, unknown)", ok, kind)
		}

		schedSystemd := filepath.Join(tmpDir, "sched_systemd")
		if err := os.WriteFile(schedSystemd, []byte("systemd (1, #threads: 1)\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if ok, kind := detectContainerEnvironmentInternal(missing, missing, missing, schedSystemd); ok || kind != "unknown" {
			t.Errorf("systemd sched: got (%v, %q), want (false, unknown)", ok, kind)
		}
	})
}

// TestScanContainerInternalE2E exercises scanContainerInternal end-to-end with temp-dir fixtures.
func TestScanContainerInternalE2E(t *testing.T) {
	t.Run("positive_all_escape_vectors", func(t *testing.T) {
		tmpDir := t.TempDir()
		missing := filepath.Join(tmpDir, "missing")

		dockerEnv := filepath.Join(tmpDir, "dockerenv")
		statusFile := filepath.Join(tmpDir, "status")
		cmdlineFile := filepath.Join(tmpDir, "cmdline")
		sysrqFile := filepath.Join(tmpDir, "sysrq-trigger")
		mountinfoFile := filepath.Join(tmpDir, "mountinfo")
		sockPath := filepath.Join(tmpDir, "d.sock")

		if err := os.WriteFile(dockerEnv, nil, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statusFile, []byte("Name:\tsh\nCapEff:\t000001ffffffffff\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cmdlineFile, []byte("/lib/systemd/systemd\x00--system\x00"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sysrqFile, nil, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(mountinfoFile, []byte("30 25 8:1 /etc/shadow /etc/shadow rw - ext4 /dev/sda1 rw\n"), 0644); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix socket: %v", err)
		}
		defer ln.Close()

		res, err := scanContainerInternal(containerScanPaths{
			dockerEnvPath:   dockerEnv,
			cgroupPath:      missing,
			mountinfoPath:   missing,
			schedPath:       missing,
			statusPath:      statusFile,
			dockerSockPaths: []string{sockPath},
			pid1CmdlinePath: cmdlineFile,
			sysrqPath:       sysrqFile,
			mountPaths:      []string{mountinfoFile},
		})
		if err != nil {
			t.Fatalf("scanContainerInternal error: %v", err)
		}

		wantVectors := map[string]bool{
			"Container Detected: Docker":               false,
			"Privileged Container":                     false,
			"Docker Socket in Container":               false,
			"Host PID Namespace":                       false,
			"Writable /proc/sysrq-trigger":             false,
			"Sensitive Host Path Mounted: /etc/shadow": false,
		}
		for _, r := range res {
			if _, ok := wantVectors[r.Vector]; ok {
				wantVectors[r.Vector] = true
			}
		}
		for vec, seen := range wantVectors {
			if !seen {
				t.Errorf("missing expected vector %q in results: %+v", vec, res)
			}
		}
	})

	t.Run("negative_not_container_and_hardened_container", func(t *testing.T) {
		tmpDir := t.TempDir()
		missing := filepath.Join(tmpDir, "missing")

		// 1. Not in container: returns 0 findings even if escape targets exist
		statusFile := filepath.Join(tmpDir, "status")
		if err := os.WriteFile(statusFile, []byte("CapEff:\t000001ffffffffff\n"), 0644); err != nil {
			t.Fatal(err)
		}
		nonCont, err := scanContainerInternal(containerScanPaths{
			dockerEnvPath: missing,
			cgroupPath:    missing,
			mountinfoPath: missing,
			schedPath:     missing,
			statusPath:    statusFile,
		})
		if err != nil || len(nonCont) != 0 {
			t.Fatalf("expected 0 results outside container, got len=%d err=%v", len(nonCont), err)
		}

		// 2. Hardened container: non-privileged, regular file instead of socket, container init cmdline, safe mounts
		dockerEnv := filepath.Join(tmpDir, "dockerenv")
		safeStatus := filepath.Join(tmpDir, "safe_status")
		notASock := filepath.Join(tmpDir, "not_a_sock")
		safeCmdline := filepath.Join(tmpDir, "safe_cmdline")
		safeMounts := filepath.Join(tmpDir, "safe_mounts")
		for p, data := range map[string]string{
			dockerEnv:   "",
			safeStatus:  "CapEff:\t00000000a80425fb\n",
			notASock:    "regular file",
			safeCmdline: "/bin/sh\x00-c\x00sleep\x00",
			safeMounts:  "25 1 0:20 / / rw - overlay overlay rw\n",
		} {
			if err := os.WriteFile(p, []byte(data), 0644); err != nil {
				t.Fatal(err)
			}
		}
		hardened, err := scanContainerInternal(containerScanPaths{
			dockerEnvPath:   dockerEnv,
			cgroupPath:      missing,
			mountinfoPath:   missing,
			schedPath:       missing,
			statusPath:      safeStatus,
			dockerSockPaths: []string{notASock},
			pid1CmdlinePath: safeCmdline,
			sysrqPath:       missing,
			mountPaths:      []string{safeMounts},
		})
		if err != nil {
			t.Fatalf("hardened scan error: %v", err)
		}
		if len(hardened) != 1 || hardened[0].Vector != "Container Detected: Docker" || hardened[0].IsDangerous {
			t.Errorf("expected only non-dangerous Container Detected finding, got %+v", hardened)
		}
	})
}

// TestScanDBusPolicyInternalE2E exercises scanDBusPolicyInternal using temp-dir fixtures.
func TestScanDBusPolicyInternalE2E(t *testing.T) {
	tmpDir := t.TempDir()
	policyDir := filepath.Join(tmpDir, "system.d")
	if err := os.MkdirAll(policyDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Positive trigger: writable policy file (0644 owned by test user)
	vulnConf := filepath.Join(policyDir, "com.example.VulnSvc.conf")
	if err := os.WriteFile(vulnConf, []byte(`<busconfig><policy context="default"><allow send_destination="*"/></policy></busconfig>`), 0644); err != nil {
		t.Fatal(err)
	}
	// Ignored noisy name + non-.conf file
	if err := os.WriteFile(filepath.Join(policyDir, "org.freedesktop.DBus.conf"), []byte(`<allow send_destination="*"/>`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(policyDir, "notes.txt"), []byte(`<allow send_destination="*"/>`), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := scanDBusPolicyInternal([]string{policyDir, filepath.Join(tmpDir, "missing.d")})
	if err != nil {
		t.Fatalf("scanDBusPolicyInternal error: %v", err)
	}
	if len(res) != 1 || res[0].ServiceName != "com.example.VulnSvc" || res[0].RiskLevel != "CRITICAL" || !res[0].IsDangerous {
		t.Fatalf("expected 1 CRITICAL finding for com.example.VulnSvc, got %+v", res)
	}

	// Negative boundary: missing/empty dirs and (when non-root) read-only benign policy
	negDir := filepath.Join(tmpDir, "safe.d")
	if err := os.MkdirAll(negDir, 0755); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		safeConf := filepath.Join(negDir, "com.example.SafeSvc.conf")
		if err := os.WriteFile(safeConf, []byte(`<busconfig><policy context="default"><allow user="root"/></policy></busconfig>`), 0444); err != nil {
			t.Fatal(err)
		}
	}
	neg, err := scanDBusPolicyInternal([]string{negDir, filepath.Join(tmpDir, "absent.d")})
	if err != nil {
		t.Fatalf("unexpected error for negative boundary: %v", err)
	}
	if len(neg) != 0 {
		t.Errorf("expected 0 findings for safe/empty dirs, got %+v", neg)
	}
}

// TestDBusPolicyDefaultContextOwnership verifies positive detection of <allow own="..."/>
// inside <policy context="default"> (dbus-open) and negative-control safety for
// <policy user="root"><allow own="..."/></policy> and standalone send_destination rules.
func TestDBusPolicyDefaultContextOwnership(t *testing.T) {
	tmpDir := t.TempDir()
	nonOwnerCtx := &UserContext{
		UID:  os.Getuid() + 10000,
		GID:  os.Getgid() + 10000,
		GIDs: map[int]bool{os.Getgid() + 10000: true},
	}

	writeConf := func(name, content string) {
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	// Positive: non-wildcard <allow own="com.talaria.LabOpen"/> in context="default"
	writeConf("com.talaria.LabOpen.conf", `<busconfig>
  <policy context="default">
    <allow own="com.talaria.LabOpen"/>
  </policy>
</busconfig>`)

	// Negative 1 (neg-dbus-safe): <allow own=.../> restricted to user="root" + deny in default
	writeConf("com.talaria.LabSafe.conf", `<busconfig>
  <policy user="root">
    <allow own="com.talaria.LabSafe"/>
  </policy>
  <policy context="default">
    <deny own="com.talaria.LabSafe"/>
  </policy>
</busconfig>`)

	// Negative 2: standalone <allow send_destination="..."/> in context="default"
	writeConf("com.example.ClientCall.conf", `<busconfig>
  <policy context="default">
    <allow send_destination="org.freedesktop.PolicyKit1"/>
  </policy>
</busconfig>`)

	results := auditDBusPolicyDir(tmpDir, nonOwnerCtx, nil)
	if len(results) != 1 {
		t.Fatalf("expected exactly 1 finding (com.talaria.LabOpen), got %d: %+v", len(results), results)
	}
	got := results[0]
	if got.ServiceName != "com.talaria.LabOpen" || got.RiskLevel != "HIGH" || !got.IsDangerous {
		t.Errorf("unexpected finding: %+v", got)
	}
	if !strings.Contains(strings.ToLower(got.Reason), "hijack") {
		t.Errorf("expected Reason to explain ownership hijacking, got %q", got.Reason)
	}
}
