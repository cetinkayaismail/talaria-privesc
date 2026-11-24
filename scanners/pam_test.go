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
	"time"
)

// pamMockFileInfo implements os.FileInfo for synthetic DAC permission testing in getFileOwnership.
type pamMockFileInfo struct {
	sys any
}

func (m pamMockFileInfo) Name() string       { return "mock" }
func (m pamMockFileInfo) Size() int64        { return 0 }
func (m pamMockFileInfo) Mode() os.FileMode  { return 0644 }
func (m pamMockFileInfo) ModTime() time.Time { return time.Time{} }
func (m pamMockFileInfo) IsDir() bool        { return false }
func (m pamMockFileInfo) Sys() any           { return m.sys }

func TestPAM(t *testing.T) {
	t.Run("T0.5.1_Positive_WritableModule", testPAMPositiveWritableModule)
	t.Run("T0.5.2_NegativeBoundary", testPAMNegativeBoundary)
	t.Run("T0.5.3_EmptyAndMissingPath", testPAMEmptyAndMissingPath)
	t.Run("T0.5.6_PermissionDenied", testPAMPermissionDenied)
	t.Run("T0.5.7_SymlinkLoopAndDangling", testPAMSymlinkLoopAndDangling)
	t.Run("T0.5.9_DACCombinations", testPAMDACCombinations)
	t.Run("T0.5.10_ResultLevelGolden", testPAMResultLevelGolden)
}

// findFirstPAMModule inspects /etc/pam.d to locate the first relative .so module
// referenced by a non-comment line, along with the PAM service entry name.
func findFirstPAMModule(t *testing.T) (string, string) {
	t.Helper()
	const pamDir = "/etc/pam.d"
	entries, err := os.ReadDir(pamDir)
	if err != nil {
		t.Skipf("skipping PAM test: cannot read %s: %v", pamDir, err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		content, err := os.ReadFile(filepath.Join(pamDir, entry.Name()))
		if err != nil {
			continue
		}
		lines := strings.Split(string(content), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			for _, field := range strings.Fields(line) {
				if strings.HasSuffix(field, ".so") && !strings.HasPrefix(field, "/") {
					return field, entry.Name()
				}
			}
		}
	}
	t.Skip("skipping PAM test: no relative .so module found in /etc/pam.d")
	return "", ""
}

// testPAMPositiveWritableModule verifies detection of a writable PAM module (T0.5.1).
func testPAMPositiveWritableModule(t *testing.T) {
	modName, entryName := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{tmpSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	writableModule := filepath.Join(tmpSecDir, modName)
	if err := os.WriteFile(writableModule, []byte(""), 0755); err != nil {
		t.Fatalf("failed to create writable PAM module: %v", err)
	}

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error: %v", err)
	}

	var matched []PAMResult
	for _, r := range results {
		if strings.HasPrefix(r.Path, tmpSecDir) {
			matched = append(matched, r)
		}
	}

	if len(matched) == 0 {
		t.Fatalf("expected at least 1 finding in %s, got 0", tmpSecDir)
	}

	res := matched[0]
	if res.Type != "pam_module_writable" {
		t.Errorf("expected Type == 'pam_module_writable', got %q", res.Type)
	}
	if res.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel == 'CRITICAL', got %q", res.RiskLevel)
	}
	if !res.IsDangerous {
		t.Errorf("expected IsDangerous == true, got %v", res.IsDangerous)
	}

	wantReason := fmt.Sprintf("PAM module %s referenced in %s is writable", modName, entryName)
	if res.Reason != wantReason {
		t.Errorf("expected Reason == %q, got %q", wantReason, res.Reason)
	}

	wantExploit := "Overwrite " + writableModule + " with a custom malicious shared library"
	if res.ExploitHint != wantExploit {
		t.Errorf("expected ExploitHint == %q, got %q", wantExploit, res.ExploitHint)
	}

	wantRemediation := "chown root:root " + writableModule + " && chmod 0755 " + writableModule
	if res.Remediation != wantRemediation {
		t.Errorf("expected Remediation == %q, got %q", wantRemediation, res.Remediation)
	}

	wantTag := "CIS-Linux-5.3.3 / NIST-SI-7"
	if res.ComplianceTag != wantTag {
		t.Errorf("expected ComplianceTag == %q, got %q", wantTag, res.ComplianceTag)
	}
}

// testPAMNegativeBoundary verifies that read-only modules are not flagged (T0.5.2).
func testPAMNegativeBoundary(t *testing.T) {
	modName, _ := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{tmpSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	roModule := filepath.Join(tmpSecDir, modName)
	if err := os.WriteFile(roModule, []byte(""), 0444); err != nil {
		t.Fatalf("failed to create read-only PAM module: %v", err)
	}

	fi, err := os.Stat(roModule)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	fileUID, fileGID := getFileOwnership(fi)

	// Ensure cachedUserCtx is non-root and matches fileUID so CanWrite checks owner bits (0444 -> false).
	InitUserContext()
	origCtx := cachedUserCtx
	testUID := fileUID
	if testUID == 0 {
		testUID = 1000
	}
	cachedUserCtx = &UserContext{
		UID:  testUID,
		GID:  fileGID,
		GIDs: map[int]bool{fileGID: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error: %v", err)
	}

	for _, r := range results {
		if strings.HasPrefix(r.Path, tmpSecDir) {
			t.Errorf("unexpected finding in %s for read-only module: %+v", tmpSecDir, r)
		}
	}
}

// testPAMEmptyAndMissingPath verifies graceful handling of empty and nonexistent search dirs (T0.5.3).
func testPAMEmptyAndMissingPath(t *testing.T) {
	emptyDir := t.TempDir()
	missingDir := filepath.Join(t.TempDir(), "nonexistent_sec_dir")

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{emptyDir, missingDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error: %v", err)
	}

	for _, r := range results {
		if strings.HasPrefix(r.Path, emptyDir) || strings.HasPrefix(r.Path, missingDir) {
			t.Errorf("unexpected finding in empty/missing security dir: %+v", r)
		}
	}
}

// testPAMPermissionDenied verifies graceful degradation on an unreadable security dir (T0.5.6).
func testPAMPermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping chmod 0000 permission test when running as root")
	}

	modName, _ := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	unreadableDir := filepath.Join(tmpSecDir, "unreadable")
	if err := os.Mkdir(unreadableDir, 0755); err != nil {
		t.Fatalf("failed to create dir: %v", err)
	}
	dummyPath := filepath.Join(unreadableDir, modName)
	if err := os.WriteFile(dummyPath, []byte(""), 0755); err != nil {
		t.Fatalf("failed to write dummy: %v", err)
	}
	if err := os.Chmod(unreadableDir, 0000); err != nil {
		t.Fatalf("chmod 0000 failed: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(unreadableDir, 0755)
	})

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{unreadableDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error on unreadable dir: %v", err)
	}

	for _, r := range results {
		if strings.HasPrefix(r.Path, unreadableDir) {
			t.Errorf("unexpected finding in unreadable security dir: %+v", r)
		}
	}
}

// testPAMSymlinkLoopAndDangling verifies handling of dangling symlinks and loops (T0.5.7).
func testPAMSymlinkLoopAndDangling(t *testing.T) {
	modName, _ := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{tmpSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	// 1. Dangling symlink
	danglingSym := filepath.Join(tmpSecDir, modName)
	targetNonexistent := filepath.Join(tmpSecDir, "target_that_does_not_exist.so")
	if err := os.Symlink(targetNonexistent, danglingSym); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned error for dangling symlink: %v", err)
	}
	for _, r := range results {
		if strings.HasPrefix(r.Path, tmpSecDir) {
			t.Errorf("unexpected finding for dangling symlink: %+v", r)
		}
	}

	// 2. Symlink loop
	if err := os.Remove(danglingSym); err != nil {
		t.Fatalf("failed to remove dangling symlink: %v", err)
	}
	loopA := filepath.Join(tmpSecDir, "loop_a.so")
	loopB := filepath.Join(tmpSecDir, modName)
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatalf("failed to create symlink loop A: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatalf("failed to create symlink loop B: %v", err)
	}

	done := make(chan struct{})
	go func() {
		results, err = ScanPAM()
		close(done)
	}()

	select {
	case <-done:
		if err != nil {
			t.Fatalf("ScanPAM returned unexpected error for symlink loop: %v", err)
		}
		for _, r := range results {
			if strings.HasPrefix(r.Path, tmpSecDir) {
				t.Errorf("unexpected finding for symlink loop: %+v", r)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ScanPAM hung on symlink loop")
	}
}

// testPAMDACCombinations tests getFileOwnership extraction and POSIX DAC evaluation (T0.5.9).
func testPAMDACCombinations(t *testing.T) {
	// 1. Test getFileOwnership on real file
	tmpDir := t.TempDir()
	realFile := filepath.Join(tmpDir, "owner_test.txt")
	if err := os.WriteFile(realFile, []byte("x"), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}
	fi, err := os.Stat(realFile)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	uid, gid := getFileOwnership(fi)
	if uid != os.Getuid() || gid != os.Getgid() {
		t.Errorf("expected real file ownership (%d, %d), got (%d, %d)", os.Getuid(), os.Getgid(), uid, gid)
	}

	// 2. Synthetic Stat_t
	synthFI := pamMockFileInfo{sys: &syscall.Stat_t{Uid: 1001, Gid: 2002}}
	uid, gid = getFileOwnership(synthFI)
	if uid != 1001 || gid != 2002 {
		t.Errorf("expected synthetic ownership (1001, 2002), got (%d, %d)", uid, gid)
	}

	// 3. Fallback: nil Sys()
	nilSysFI := pamMockFileInfo{sys: nil}
	uid, gid = getFileOwnership(nilSysFI)
	if uid != 0 || gid != 0 {
		t.Errorf("expected fallback (0, 0) for nil Sys(), got (%d, %d)", uid, gid)
	}

	// 4. Fallback: non-syscall.Stat_t Sys()
	otherSysFI := pamMockFileInfo{sys: "not-a-syscall-stat"}
	uid, gid = getFileOwnership(otherSysFI)
	if uid != 0 || gid != 0 {
		t.Errorf("expected fallback (0, 0) for non-stat Sys(), got (%d, %d)", uid, gid)
	}

	// 5. ScanPAM with mode 0002 (owner has no write bit, other has write bit)
	if os.Getuid() == 0 {
		t.Skip("skipping DAC owner precedence test with ScanPAM when running as root (root bypasses DAC)")
	}

	modName, _ := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{tmpSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	modulePath := filepath.Join(tmpSecDir, modName)
	if err := os.WriteFile(modulePath, []byte(""), 0002); err != nil {
		t.Fatalf("failed to create 0002 PAM module: %v", err)
	}

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:  os.Getuid(),
		GID:  os.Getgid(),
		GIDs: map[int]bool{os.Getgid(): true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error: %v", err)
	}

	for _, r := range results {
		if strings.HasPrefix(r.Path, tmpSecDir) {
			t.Errorf("unexpected finding in %s for mode 0002 (POSIX DAC owner precedence violation): %+v", tmpSecDir, r)
		}
	}
}

// testPAMResultLevelGolden compares normalized ScanPAM results against char_pam.json (T0.5.10).
func testPAMResultLevelGolden(t *testing.T) {
	modName, _ := findFirstPAMModule(t)
	tmpSecDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{tmpSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	fullPath := filepath.Join(tmpSecDir, modName)
	if err := os.WriteFile(fullPath, []byte(""), 0755); err != nil {
		t.Fatalf("failed to write PAM module: %v", err)
	}

	results, err := ScanPAM()
	if err != nil {
		t.Fatalf("ScanPAM returned unexpected error: %v", err)
	}

	var matched []PAMResult
	for _, r := range results {
		if strings.HasPrefix(r.Path, tmpSecDir) {
			norm := r
			norm.Path = "<TEMP_SEC>/pam_test.so"
			norm.Reason = "PAM module pam_test.so referenced in <PAM_SERVICE> is writable"
			norm.ExploitHint = "Overwrite <TEMP_SEC>/pam_test.so with a custom malicious shared library"
			norm.Remediation = "chown root:root <TEMP_SEC>/pam_test.so && chmod 0755 <TEMP_SEC>/pam_test.so"
			matched = append(matched, norm)
		}
	}

	if len(matched) == 0 {
		t.Fatalf("expected at least 1 finding in %s, got 0", tmpSecDir)
	}

	// Compare only the first normalized finding per requirement
	goldenSlice := []PAMResult{matched[0]}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(goldenSlice); err != nil {
		t.Fatalf("failed to json-encode normalized results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_pam.json")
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

// TestParsePAMConfigRefs verifies PAM line and stream parsing edge cases (T3.0.1-T3.0.4, T3.0.6, T3.1.A5).
func TestParsePAMConfigRefs(t *testing.T) {
	if got := parsePAMConfigRefs(nil); len(got) != 0 {
		t.Fatalf("parsePAMConfigRefs(nil) = %+v, want empty", got)
	}
	if got := parsePAMConfigRefs(strings.NewReader("")); len(got) != 0 {
		t.Fatalf("parsePAMConfigRefs(empty) = %+v, want empty", got)
	}

	longComment := "# " + strings.Repeat("a", 70*1024)
	tests := []struct {
		name  string
		input string
		want  []pamTargetRef
	}{
		{
			name:  "comments_and_blank_lines_ignored",
			input: "\n   \n\t# nullok\n  # pam_exec.so /tmp/x.sh\n@include common-auth\n",
			want:  nil,
		},
		{
			name:  "crlf_and_tabs_with_bracketed_control_flags",
			input: "\tauth\t[success=1 default=ignore]\tpam_unix.so\ttry_first_pass\r\n",
			want: []pamTargetRef{
				{kind: pamTargetModule, value: "pam_unix.so"},
			},
		},
		{
			name:  "utf8_bom_and_binary_bytes",
			input: "\xef\xbb\xbfauth required pam_bom.so\nauth\x00required\xff\xfe pam_bin.so\n",
			want: []pamTargetRef{
				{kind: pamTargetModule, value: "pam_bom.so"},
				{kind: pamTargetModule, value: "pam_bin.so"},
			},
		},
		{
			name:  "oversized_line_over_64kb_does_not_truncate",
			input: longComment + "\nauth required pam_after_long.so\n",
			want: []pamTargetRef{
				{kind: pamTargetModule, value: "pam_after_long.so"},
			},
		},
		{
			name:  "pam_exec_absolute_script_and_module",
			input: "auth optional pam_exec.so quiet /usr/local/bin/hook.sh arg1\n",
			want: []pamTargetRef{
				{kind: pamTargetExec, value: "/usr/local/bin/hook.sh"},
				{kind: pamTargetModule, value: "pam_exec.so"},
			},
		},
		{
			name:  "pam_env_absolute_and_relative_envfiles",
			input: "session required pam_env.so envfile=/etc/custom.env user_envfile=/opt/user.env envfile=rel.env user_envfile=sub/u.env\n",
			want: []pamTargetRef{
				{kind: pamTargetEnv, value: "/etc/custom.env"},
				{kind: pamTargetEnv, value: "/opt/user.env"},
				{kind: pamTargetModule, value: "pam_env.so"},
			},
		},
		{
			name:  "absolute_and_relative_modules",
			input: "auth sufficient /opt/pam/custom.so\naccount required pam_permit.so\n",
			want: []pamTargetRef{
				{kind: pamTargetModule, value: "/opt/pam/custom.so"},
				{kind: pamTargetModule, value: "pam_permit.so"},
			},
		},
		{
			name:  "backslash_line_continuation_pam_exec",
			input: "auth optional pam_exec.so \\\n    /tmp/hook.sh\n",
			want: []pamTargetRef{
				{kind: pamTargetExec, value: "/tmp/hook.sh"},
				{kind: pamTargetModule, value: "pam_exec.so"},
			},
		},
		{
			name:  "backslash_line_continuation_ignores_comments",
			input: "# commented continuation \\\nauth optional pam_exec.so \\\n# mid-continuation comment\n    /tmp/hook2.sh\n",
			want: []pamTargetRef{
				{kind: pamTargetExec, value: "/tmp/hook2.sh"},
				{kind: pamTargetModule, value: "pam_exec.so"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parsePAMConfigRefs(strings.NewReader(tc.input))
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parsePAMConfigRefs() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestBuildPAMResults verifies exact field formatting for all PAM finding constructors.
func TestBuildPAMResults(t *testing.T) {
	tests := []struct {
		name string
		got  PAMResult
		want PAMResult
	}{
		{
			name: "config_writable",
			got:  buildPAMConfigWritableResult("/etc/pam.d/su"),
			want: PAMResult{
				Path:          "/etc/pam.d/su",
				Type:          "pam_config_writable",
				RiskLevel:     "CRITICAL",
				Reason:        "PAM configuration file is writable by current user (authentication bypass vector)",
				ExploitHint:   "echo 'auth sufficient pam_permit.so' >> /etc/pam.d/su",
				Remediation:   "chown root:root /etc/pam.d/su && chmod 0644 /etc/pam.d/su",
				ComplianceTag: "CIS-Linux-5.3.3 / DISA-STIG-V-230360",
				IsDangerous:   true,
			},
		},
		{
			name: "exec_writable",
			got:  buildPAMExecWritableResult("/usr/local/bin/hook.sh", "su"),
			want: PAMResult{
				Path:          "/usr/local/bin/hook.sh",
				Type:          "pam_exec_writable",
				RiskLevel:     "CRITICAL",
				Reason:        "Script executed by pam_exec in su is writable",
				ExploitHint:   "echo 'chmod +s /bin/bash' >> /usr/local/bin/hook.sh",
				Remediation:   "chown root:root /usr/local/bin/hook.sh && chmod 0700 /usr/local/bin/hook.sh",
				ComplianceTag: "CIS-Linux-5.3.3 / NIST-IA-2",
				IsDangerous:   true,
			},
		},
		{
			name: "env_writable",
			got:  buildPAMEnvWritableResult("/etc/security/pam_env.conf", "sshd"),
			want: PAMResult{
				Path:          "/etc/security/pam_env.conf",
				Type:          "pam_env_writable",
				RiskLevel:     "HIGH",
				Reason:        "Environment file referenced by pam_env in sshd is writable",
				ExploitHint:   "echo 'LD_PRELOAD=/tmp/evil.so' >> /etc/security/pam_env.conf",
				Remediation:   "chown root:root /etc/security/pam_env.conf && chmod 0640 /etc/security/pam_env.conf",
				ComplianceTag: "CIS-Linux-5.3.3 / NIST-IA-5",
				IsDangerous:   true,
			},
		},
		{
			name: "module_writable_relative",
			got:  buildPAMModuleWritableResult("/lib/security/pam_unix.so", "pam_unix.so", "common-auth", true),
			want: PAMResult{
				Path:          "/lib/security/pam_unix.so",
				Type:          "pam_module_writable",
				RiskLevel:     "CRITICAL",
				Reason:        "PAM module pam_unix.so referenced in common-auth is writable",
				ExploitHint:   "Overwrite /lib/security/pam_unix.so with a custom malicious shared library",
				Remediation:   "chown root:root /lib/security/pam_unix.so && chmod 0755 /lib/security/pam_unix.so",
				ComplianceTag: "CIS-Linux-5.3.3 / NIST-SI-7",
				IsDangerous:   true,
			},
		},
		{
			name: "module_writable_absolute",
			got:  buildPAMModuleWritableResult("/opt/pam/custom.so", "/opt/pam/custom.so", "login", false),
			want: PAMResult{
				Path:          "/opt/pam/custom.so",
				Type:          "pam_module_writable",
				RiskLevel:     "CRITICAL",
				Reason:        "PAM module /opt/pam/custom.so is writable by current user",
				ExploitHint:   "Overwrite /opt/pam/custom.so with a malicious shared library",
				Remediation:   "chown root:root /opt/pam/custom.so && chmod 0755 /opt/pam/custom.so",
				ComplianceTag: "CIS-Linux-5.3.3 / NIST-SI-7",
				IsDangerous:   true,
			},
		},
		{
			name: "nullok_enabled",
			got:  buildPAMNullokResult("/etc/pam.d/common-auth"),
			want: PAMResult{
				Path:          "/etc/pam.d/common-auth",
				Type:          "pam_nullok",
				RiskLevel:     "HIGH",
				Reason:        "PAM configuration permits empty passwords via 'nullok' option",
				ExploitHint:   "Authenticate to accounts with empty or blank passwords without providing credentials",
				Remediation:   "Remove 'nullok' from /etc/pam.d/common-auth (or run pam-auth-update)",
				ComplianceTag: "CIS-Linux-5.3.3.2.4 / DISA-STIG-V-230363",
				IsDangerous:   true,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Errorf("got %+v, want %+v", tc.got, tc.want)
			}
		})
	}
}

// TestScanPAMInternalEndToEnd tests synthetic pam.d directory scanning, search-dir precedence, and missing-dir errors.
func TestScanPAMInternalEndToEnd(t *testing.T) {
	pamDir := t.TempDir()
	firstSecDir := t.TempDir()
	secondSecDir := t.TempDir()
	targetDir := t.TempDir()

	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{firstSecDir, secondSecDir}
	t.Cleanup(func() {
		pamSecurityDirs = origDirs
	})

	fi, err := os.Stat(pamDir)
	if err != nil {
		t.Fatalf("stat pamDir failed: %v", err)
	}
	dirUID, dirGID := getFileOwnership(fi)

	InitUserContext()
	origCtx := cachedUserCtx
	testUID := dirUID
	if testUID == 0 {
		testUID = 1000
	}
	cachedUserCtx = &UserContext{
		UID:  testUID,
		GID:  dirGID,
		GIDs: map[int]bool{dirGID: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	writeWithMode := func(path, content string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatalf("WriteFile(%s) failed: %v", path, err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("Chmod(%s) failed: %v", path, err)
		}
	}

	if err := os.Mkdir(filepath.Join(pamDir, "nested.d"), 0755); err != nil {
		t.Fatalf("Mkdir failed: %v", err)
	}

	writableCfg := filepath.Join(pamDir, "writable-svc")
	writeWithMode(writableCfg, "# empty\n", 0664)

	execScript := filepath.Join(targetDir, "hook.sh")
	writeWithMode(execScript, "#!/bin/sh\n", 0775)

	commentedScript := filepath.Join(targetDir, "ignored.sh")
	writeWithMode(commentedScript, "#!/bin/sh\n", 0775)

	envFile := filepath.Join(targetDir, "pam.env")
	writeWithMode(envFile, "FOO=bar\n", 0664)

	absMod := filepath.Join(targetDir, "abs_custom.so")
	writeWithMode(absMod, "", 0775)

	// First dir has read-only module; second dir has writable module of same name.
	// Resolution must stop at the first existing match and NOT flag the shadowed writable one.
	roFirst := filepath.Join(firstSecDir, "pam_shadowed.so")
	writeWithMode(roFirst, "", 0444)
	rwShadowed := filepath.Join(secondSecDir, "pam_shadowed.so")
	writeWithMode(rwShadowed, "", 0775)

	rwSecondOnly := filepath.Join(secondSecDir, "pam_second_only.so")
	writeWithMode(rwSecondOnly, "", 0775)

	roCfgContent := strings.Join([]string{
		"# auth required pam_exec.so " + commentedScript,
		"auth required pam_exec.so " + execScript,
		"session required pam_env.so envfile=" + envFile,
		"auth required pam_shadowed.so",
		"auth required pam_second_only.so",
		"auth required " + absMod,
	}, "\n") + "\n"
	roCfg := filepath.Join(pamDir, "ro-svc")
	writeWithMode(roCfg, roCfgContent, 0444)

	results, err := scanPAMInternal(pamDir)
	if err != nil {
		t.Fatalf("scanPAMInternal(%s) returned unexpected error: %v", pamDir, err)
	}

	gotTypes := make(map[string]string, len(results))
	for _, r := range results {
		gotTypes[r.Path] = r.Type
	}

	wantTypes := map[string]string{
		writableCfg:  "pam_config_writable",
		execScript:   "pam_exec_writable",
		envFile:      "pam_env_writable",
		rwSecondOnly: "pam_module_writable",
		absMod:       "pam_module_writable",
	}

	if !reflect.DeepEqual(gotTypes, wantTypes) {
		t.Fatalf("scanPAMInternal findings mismatch:\n got: %+v\nwant: %+v", gotTypes, wantTypes)
	}

	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := scanPAMInternal(missingDir); err == nil {
		t.Fatalf("scanPAMInternal(%s) expected error for missing dir, got nil", missingDir)
	}
}

// TestPAMContinuationsIncludesAndNullok tests '\' continuations, @include traversal/cycles, and nullok boundaries.
func TestPAMContinuationsIncludesAndNullok(t *testing.T) {
	pamDir := t.TempDir()
	outsideDir := t.TempDir()
	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{t.TempDir()}
	t.Cleanup(func() { pamSecurityDirs = origDirs })

	fi, err := os.Stat(pamDir)
	if err != nil {
		t.Fatalf("stat pamDir failed: %v", err)
	}
	dirUID, dirGID := getFileOwnership(fi)

	InitUserContext()
	origCtx := cachedUserCtx
	testUID := dirUID
	if testUID == 0 {
		testUID = 1000
	}
	cachedUserCtx = &UserContext{
		UID:  testUID,
		GID:  dirGID,
		GIDs: map[int]bool{dirGID: true},
	}
	t.Cleanup(func() { cachedUserCtx = origCtx })

	writeWithMode := func(path, content string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatalf("WriteFile(%s) failed: %v", path, err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("Chmod(%s) failed: %v", path, err)
		}
	}

	contScript := filepath.Join(outsideDir, "cont_hook.sh")
	writeWithMode(contScript, "#!/bin/sh\n", 0775)

	absIncHook := filepath.Join(outsideDir, "abs_inc_hook.sh")
	writeWithMode(absIncHook, "#!/bin/sh\n", 0775)

	absIncFile := filepath.Join(outsideDir, "external.pam")
	writeWithMode(absIncFile, "auth optional pam_exec.so \\\n    "+absIncHook+"\n", 0664)

	relIncFile := filepath.Join(pamDir, "common-inc")
	writeWithMode(relIncFile, "auth sufficient \\\n    pam_unix.so \\\n    nullok\n", 0444)

	safeSvc := filepath.Join(pamDir, "safe-svc")
	writeWithMode(safeSvc, strings.Join([]string{
		"# auth sufficient pam_unix.so nullok",
		"auth sufficient pam_unix.so nullok_secure",
		"auth required pam_unix.so # nullok",
		"auth optional pam_exec.so \\",
		"    " + contScript,
		"@include common-inc",
		"@include " + absIncFile,
	}, "\n")+"\n", 0444)

	// Mutual @include cycle must not loop or duplicate findings.
	cycleA := filepath.Join(pamDir, "cycle-a")
	cycleB := filepath.Join(pamDir, "cycle-b")
	writeWithMode(cycleA, "@include cycle-b\nauth required pam_unix.so nullok\n", 0444)
	writeWithMode(cycleB, "@include cycle-a\n", 0444)

	results, err := scanPAMInternal(pamDir)
	if err != nil {
		t.Fatalf("scanPAMInternal(%s) error: %v", pamDir, err)
	}

	type findingKey struct {
		path string
		kind string
	}
	got := make(map[findingKey]int, len(results))
	for _, r := range results {
		got[findingKey{path: r.Path, kind: r.Type}]++
	}

	want := map[findingKey]int{
		{path: contScript, kind: "pam_exec_writable"}:   1,
		{path: absIncFile, kind: "pam_config_writable"}: 1,
		{path: absIncHook, kind: "pam_exec_writable"}:   1,
		{path: relIncFile, kind: "pam_nullok"}:          1,
		{path: cycleA, kind: "pam_nullok"}:              1,
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findings mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

// TestPAMIncludeNonRegularSkipped verifies FIFOs and /dev/* symlink @include targets are skipped without blocking.
func TestPAMIncludeNonRegularSkipped(t *testing.T) {
	pamDir := t.TempDir()
	outsideDir := t.TempDir()
	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{t.TempDir()}
	t.Cleanup(func() { pamSecurityDirs = origDirs })

	fifoInc := filepath.Join(outsideDir, "inc.fifo")
	if err := syscall.Mkfifo(fifoInc, 0666); err != nil {
		t.Fatalf("Mkfifo(%s) failed: %v", fifoInc, err)
	}
	directFifo := filepath.Join(pamDir, "direct.fifo")
	if err := syscall.Mkfifo(directFifo, 0666); err != nil {
		t.Fatalf("Mkfifo(%s) failed: %v", directFifo, err)
	}
	devNullSym := filepath.Join(outsideDir, "devnull.pam")
	if err := os.Symlink("/dev/null", devNullSym); err != nil {
		t.Fatalf("Symlink(/dev/null) failed: %v", err)
	}

	validInc := filepath.Join(pamDir, "valid-inc")
	if err := os.WriteFile(validInc, []byte("auth required pam_unix.so nullok\n"), 0444); err != nil {
		t.Fatalf("WriteFile(%s) failed: %v", validInc, err)
	}
	_ = os.Chmod(validInc, 0444)

	svc := filepath.Join(pamDir, "svc")
	svcContent := strings.Join([]string{
		"@include " + fifoInc,
		"@include " + devNullSym,
		"@include /dev/null",
		"@include valid-inc",
	}, "\n") + "\n"
	if err := os.WriteFile(svc, []byte(svcContent), 0444); err != nil {
		t.Fatalf("WriteFile(%s) failed: %v", svc, err)
	}
	_ = os.Chmod(svc, 0444)

	type scanOut struct {
		results []PAMResult
		err     error
	}
	ch := make(chan scanOut, 1)
	go func() {
		res, err := scanPAMInternal(pamDir)
		ch <- scanOut{results: res, err: err}
	}()

	var out scanOut
	select {
	case out = <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("scanPAMInternal blocked on non-regular @include target")
	}

	if out.err != nil {
		t.Fatalf("scanPAMInternal(%s) error: %v", pamDir, out.err)
	}

	var gotNullok []string
	for _, r := range out.results {
		if r.Path == fifoInc || r.Path == directFifo || r.Path == devNullSym || strings.HasPrefix(r.Path, "/dev/") {
			t.Errorf("non-regular target should be skipped, got finding: %+v", r)
		}
		if r.Type == "pam_nullok" {
			gotNullok = append(gotNullok, r.Path)
		}
	}
	if len(gotNullok) != 1 || gotNullok[0] != validInc {
		t.Fatalf("expected single pam_nullok finding for %s, got %v", validInc, gotNullok)
	}
}

// TestPAMIncludeDepthBound verifies recursive @include traversal stops cleanly at maxPAMIncludeDepth.
func TestPAMIncludeDepthBound(t *testing.T) {
	pamDir := t.TempDir()
	incDir := t.TempDir()
	origDirs := pamSecurityDirs
	pamSecurityDirs = []string{t.TempDir()}
	t.Cleanup(func() { pamSecurityDirs = origDirs })

	total := maxPAMIncludeDepth + 2
	paths := make([]string, total+1)
	paths[0] = filepath.Join(pamDir, "entry")
	for i := 1; i <= total; i++ {
		paths[i] = filepath.Join(incDir, fmt.Sprintf("inc-%d", i))
	}

	for i := 0; i <= total; i++ {
		var lines []string
		if i >= maxPAMIncludeDepth {
			lines = append(lines, "auth required pam_unix.so nullok")
		}
		if i < total {
			lines = append(lines, "@include "+paths[i+1])
		}
		content := strings.Join(lines, "\n") + "\n"
		if err := os.WriteFile(paths[i], []byte(content), 0444); err != nil {
			t.Fatalf("WriteFile(%s) failed: %v", paths[i], err)
		}
		_ = os.Chmod(paths[i], 0444)
	}

	results, err := scanPAMInternal(pamDir)
	if err != nil {
		t.Fatalf("scanPAMInternal(%s) error: %v", pamDir, err)
	}

	found := make(map[string]bool, len(results))
	for _, r := range results {
		if r.Type == "pam_nullok" {
			found[r.Path] = true
		}
	}

	if !found[paths[maxPAMIncludeDepth]] {
		t.Errorf("expected depth %d file %s to be audited", maxPAMIncludeDepth, paths[maxPAMIncludeDepth])
	}
	for i := maxPAMIncludeDepth + 1; i <= total; i++ {
		if found[paths[i]] {
			t.Errorf("depth %d file %s exceeded maxPAMIncludeDepth (%d) and should not be audited", i, paths[i], maxPAMIncludeDepth)
		}
	}
}
