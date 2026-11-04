package scanners

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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

// testContainerPositiveDBusAllowRules tests T0.5.1 for parseDBusAllowRules().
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
	rules, hasWildcard, consoleOnly := parseDBusAllowRules(destWildFile)
	if !hasWildcard {
		t.Errorf("expected hasWildcard=true for send_destination=\"*\", got false")
	}
	if consoleOnly {
		t.Errorf("expected consoleOnly=false for send_destination=\"*\", got true")
	}
	if len(rules) != 1 || rules[0] != "send_destination=*" {
		t.Errorf("unexpected rules for send_destination=\"*\": %v", rules)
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
	rules, hasWildcard, consoleOnly = parseDBusAllowRules(ownWildFile)
	if !hasWildcard {
		t.Errorf("expected hasWildcard=true for own=\"*\", got false")
	}
	if consoleOnly {
		t.Errorf("expected consoleOnly=false for own=\"*\", got true")
	}
	if len(rules) != 1 || rules[0] != "own=*" {
		t.Errorf("unexpected rules for own=\"*\": %v", rules)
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
	rules, hasWildcard, consoleOnly = parseDBusAllowRules(pkgFile)
	if hasWildcard {
		t.Errorf("expected hasWildcard=false for interface-restricted PackageKit rule, got true")
	}
	if !consoleOnly {
		t.Errorf("expected consoleOnly=true for at_console rule, got false")
	}
	expectedRule := "send_destination=org.freedesktop.PackageKit send_interface=org.freedesktop.PackageKit.Transaction at_console=true"
	if len(rules) != 1 || rules[0] != expectedRule {
		t.Errorf("unexpected rules for PackageKit: got %v, want [%s]", rules, expectedRule)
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

	// 2. parseDBusAllowRules with <allow user="root"/> (no send_destination, own, send_interface, at_console)
	userFile := filepath.Join(tmpDir, "user_root.conf")
	userContent := `<busconfig>
  <policy context="default">
    <allow user="root"/>
  </policy>
</busconfig>`
	if err := os.WriteFile(userFile, []byte(userContent), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", userFile, err)
	}
	rules, hasWildcard, consoleOnly := parseDBusAllowRules(userFile)
	if len(rules) != 0 || hasWildcard || consoleOnly {
		t.Errorf("expected nil/false/false for user-only allow rule, got rules=%v, wild=%v, console=%v", rules, hasWildcard, consoleOnly)
	}

	// 3. parseDBusAllowRules with send_interface restriction -> hasWildcard == false
	ifaceFile := filepath.Join(tmpDir, "peer_restricted.conf")
	ifaceContent := `<busconfig>
  <policy context="default">
    <allow send_destination="*" send_interface="org.freedesktop.DBus.Peer"/>
  </policy>
</busconfig>`
	if err := os.WriteFile(ifaceFile, []byte(ifaceContent), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", ifaceFile, err)
	}
	rules, hasWildcard, consoleOnly = parseDBusAllowRules(ifaceFile)
	if hasWildcard {
		t.Errorf("expected hasWildcard=false when send_interface is restricted, got true")
	}
	if len(rules) != 1 || rules[0] != "send_destination=* send_interface=org.freedesktop.DBus.Peer" {
		t.Errorf("unexpected rules for peer-restricted allow: %v", rules)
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
	rules, hasWildcard, consoleOnly := parseDBusAllowRules(emptyFile)
	if len(rules) != 0 || hasWildcard || consoleOnly {
		t.Errorf("expected nil/false/false for empty file, got rules=%v wild=%v console=%v", rules, hasWildcard, consoleOnly)
	}

	// Nonexistent path
	missingPath := filepath.Join(tmpDir, "nonexistent.conf")
	rules, hasWildcard, consoleOnly = parseDBusAllowRules(missingPath)
	if len(rules) != 0 || hasWildcard || consoleOnly {
		t.Errorf("expected nil/false/false for missing file, got rules=%v wild=%v console=%v", rules, hasWildcard, consoleOnly)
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
	rules, hasWildcard, consoleOnly := parseDBusAllowRules(unclosedFile)
	if len(rules) != 0 || hasWildcard || consoleOnly {
		t.Errorf("expected nil/false/false for unclosed allow tag, got rules=%v", rules)
	}

	// 2. Empty allow tag
	emptyAllowFile := filepath.Join(tmpDir, "empty_allow.conf")
	if err := os.WriteFile(emptyAllowFile, []byte(`<busconfig><allow   /></busconfig>`), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", emptyAllowFile, err)
	}
	rules, hasWildcard, consoleOnly = parseDBusAllowRules(emptyAllowFile)
	if len(rules) != 0 || hasWildcard || consoleOnly {
		t.Errorf("expected nil/false/false for empty allow tag, got rules=%v", rules)
	}

	// 3. Binary garbage
	binaryFile := filepath.Join(tmpDir, "binary.conf")
	binaryContent := []byte("\x00\xff\xfe\x01\x02<allow send_destination=\"*\"/>\x00\x00")
	if err := os.WriteFile(binaryFile, binaryContent, 0644); err != nil {
		t.Fatalf("failed to write %s: %v", binaryFile, err)
	}
	rules, hasWildcard, _ = parseDBusAllowRules(binaryFile)
	if !hasWildcard || len(rules) != 1 || rules[0] != "send_destination=*" {
		t.Errorf("unexpected parsing with binary garbage: rules=%v wild=%v", rules, hasWildcard)
	}

	// 4. CRLF line endings
	crlfFile := filepath.Join(tmpDir, "crlf.conf")
	crlfContent := "<busconfig>\r\n  <policy context=\"default\">\r\n    <allow send_destination=\"*\"/>\r\n  </policy>\r\n</busconfig>\r\n"
	if err := os.WriteFile(crlfFile, []byte(crlfContent), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", crlfFile, err)
	}
	rules, hasWildcard, _ = parseDBusAllowRules(crlfFile)
	if !hasWildcard || len(rules) != 1 || rules[0] != "send_destination=*" {
		t.Errorf("unexpected parsing with CRLF line endings: rules=%v wild=%v", rules, hasWildcard)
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

	rules, hasWildcard, consoleOnly := parseDBusAllowRules(largeFile)
	if !hasWildcard {
		t.Errorf("expected hasWildcard=true in >64KiB policy file, got false")
	}
	if consoleOnly {
		t.Errorf("expected consoleOnly=false in >64KiB policy file, got true")
	}
	expectedRule := "send_destination=* own=org.test.Large"
	if len(rules) != 1 || rules[0] != expectedRule {
		t.Errorf("expected rule %q across multi-chunk read, got %v", expectedRule, rules)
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

	rules, hasWildcard, consoleOnly := parseDBusAllowRules(unreadableFile)
	if len(rules) != 0 || hasWildcard || consoleOnly {
		t.Errorf("expected nil/false/false for unreadable file, got rules=%v", rules)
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
	rules, hasWildcard, consoleOnly := parseDBusAllowRules(dangling)
	if len(rules) != 0 || hasWildcard || consoleOnly {
		t.Errorf("expected nil/false/false for dangling symlink, got rules=%v", rules)
	}

	// Symlink loop
	loop := filepath.Join(tmpDir, "loop.conf")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatalf("failed to create symlink loop: %v", err)
	}
	rules, hasWildcard, consoleOnly = parseDBusAllowRules(loop)
	if len(rules) != 0 || hasWildcard || consoleOnly {
		t.Errorf("expected nil/false/false for symlink loop, got rules=%v", rules)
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
	r1, w1, c1 := parseDBusAllowRules(p1)

	// Case 2: parse_wildcard_own
	p2 := writeConf("c2.conf", `<busconfig><policy context="default"><allow own="*"/></policy></busconfig>`)
	r2, w2, c2 := parseDBusAllowRules(p2)

	// Case 3: parse_packagekit_console
	p3 := writeConf("c3.conf", `<busconfig><policy context="default"><allow send_destination="org.freedesktop.PackageKit" send_interface="org.freedesktop.PackageKit.Transaction" at_console="true"/></policy></busconfig>`)
	r3, w3, c3 := parseDBusAllowRules(p3)

	// Case 4: parse_interface_restricted
	p4 := writeConf("c4.conf", `<busconfig><policy context="default"><allow send_destination="*" send_interface="org.freedesktop.DBus.Peer"/></policy></busconfig>`)
	r4, w4, c4 := parseDBusAllowRules(p4)

	records := []charContainerEntry{
		{
			Case:        "parse_wildcard_dest",
			Rules:       r1,
			HasWildcard: boolPtr(w1),
			ConsoleOnly: boolPtr(c1),
		},
		{
			Case:        "parse_wildcard_own",
			Rules:       r2,
			HasWildcard: boolPtr(w2),
			ConsoleOnly: boolPtr(c2),
		},
		{
			Case:        "parse_packagekit_console",
			Rules:       r3,
			HasWildcard: boolPtr(w3),
			ConsoleOnly: boolPtr(c3),
		},
		{
			Case:        "parse_interface_restricted",
			Rules:       r4,
			HasWildcard: boolPtr(w4),
			ConsoleOnly: boolPtr(c4),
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
