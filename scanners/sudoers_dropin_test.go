package scanners

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanSudoersDropin(t *testing.T) {
	InitUserContext()
	tmpDir := t.TempDir()

	sudoersFile := filepath.Join(tmpDir, "sudoers")
	dropinDir := filepath.Join(tmpDir, "sudoers.d")

	// Create mock sudoers with #includedir
	sudoersContent := "# /etc/sudoers mock\n#includedir " + dropinDir + "\n"
	if err := os.WriteFile(sudoersFile, []byte(sudoersContent), 0640); err != nil {
		t.Fatalf("failed to write sudoers: %v", err)
	}

	// 1. FP: Missing directory
	res, err := scanSudoersDropinInternal(filepath.Join(tmpDir, "nonexistent"), sudoersFile)
	if err != nil || len(res) != 0 {
		t.Fatalf("expected 0 findings for nonexistent dir, got %d, err: %v", len(res), err)
	}

	// 2. Setup directory with 0755
	if err := os.Mkdir(dropinDir, 0755); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}

	// 3. FP: Dotfiles and backup files with ~ should be ignored even if writable
	dotFile := filepath.Join(dropinDir, ".hidden_rules")
	if err := os.WriteFile(dotFile, []byte("ALL ALL=(ALL) ALL"), 0666); err != nil {
		t.Fatalf("failed to write dotfile: %v", err)
	}
	tildeFile := filepath.Join(dropinDir, "backup~")
	if err := os.WriteFile(tildeFile, []byte("ALL ALL=(ALL) ALL"), 0666); err != nil {
		t.Fatalf("failed to write tildfile: %v", err)
	}
	dotExtFile := filepath.Join(dropinDir, "rules.conf")
	if err := os.WriteFile(dotExtFile, []byte("ALL ALL=(ALL) ALL"), 0666); err != nil {
		t.Fatalf("failed to write dotExtFile: %v", err)
	}

	res, err = scanSudoersDropinInternal(dropinDir, sudoersFile)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	// Directory is owned by current test user so directory itself might be writable by user.
	// Let's verify files: dotfile and tildeFile should NOT appear in results.
	for _, r := range res {
		if r.Path == dotFile || r.Path == tildeFile || r.Path == dotExtFile {
			t.Errorf("dotfile/tilde file should be skipped by sudoers parser, but got finding: %s", r.Path)
		}
	}

	// 4. TP: Valid rule file without dot
	validRuleFile := filepath.Join(dropinDir, "99_custom_rules")
	if err := os.WriteFile(validRuleFile, []byte("ALL ALL=(ALL) ALL"), 0666); err != nil {
		t.Fatalf("failed to write validRuleFile: %v", err)
	}

	res, err = scanSudoersDropinInternal(dropinDir, sudoersFile)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	foundValid := false
	for _, r := range res {
		if r.Path == validRuleFile {
			foundValid = true
			if r.RiskLevel != "CRITICAL" {
				t.Errorf("expected CRITICAL risk, got %s", r.RiskLevel)
			}
		}
	}
	if !foundValid {
		t.Errorf("expected finding for valid rule file %s, but got none", validRuleFile)
	}

	// 5. FP: When scanning as UID 0 (root), standard 0750 directory / 0440 file must NOT be flagged
	userCtx := GetUserContext()
	origUID := userCtx.UID
	userCtx.UID = 0
	defer func() { userCtx.UID = origUID }()

	secureDir := filepath.Join(tmpDir, "secure_dropin.d")
	if err := os.Mkdir(secureDir, 0750); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}
	secureRule := filepath.Join(secureDir, "01_secure")
	if err := os.WriteFile(secureRule, []byte("root ALL=(ALL) ALL"), 0440); err != nil {
		t.Fatalf("failed to write secure file: %v", err)
	}

	res, err = scanSudoersDropinInternal(secureDir, sudoersFile)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if len(res) != 0 {
		t.Errorf("standard 0750/0440 files should NOT be flagged as vulnerable when scanning as root (UID 0), got: %+v", res)
	}
}

func TestSudoersDropinParseInclude(t *testing.T) {
	const dropin = "/etc/sudoers.d"

	t.Run("T3.0.1_EdgeInputsAndDirectives", func(t *testing.T) {
		cases := []struct {
			name  string
			r     io.Reader
			want  bool
		}{
			{"nil_reader", nil, false},
			{"empty", strings.NewReader(""), false},
			{"comment_only", strings.NewReader("# /etc/sudoers\n# just comments\n"), false},
			{"blank_lines", strings.NewReader("\n\n   \n\t\n"), false},
			{"crlf_includedir", strings.NewReader("Defaults\tenv_reset\r\n#includedir /etc/sudoers.d\r\n"), true},
			{"tabs_at_includedir", strings.NewReader("\t@includedir\t\t/etc/sudoers.d  \n"), true},
			{"hash_include", strings.NewReader("#include /etc/sudoers.d/extra\n"), true},
			{"at_include", strings.NewReader("@include /etc/sudoers.d\n"), true},
			{"trailing_backslash", strings.NewReader("# line \\\n#includedir /etc/sudoers.d\n"), true},
			{"bom_before_comment", strings.NewReader("\xef\xbb\xbf# sudoers\n#includedir /etc/sudoers.d\n"), true},
			{"bom_on_directive_no_panic", strings.NewReader("\xef\xbb\xbf#includedir /etc/sudoers.d\n"), false},
			{"unrelated_path", strings.NewReader("#includedir /etc/other.d\n"), false},
			{"syntax_error_missing_target", strings.NewReader("#includedir\n@includedir   \n#include\n"), false},
			{"syntax_error_garbage", strings.NewReader("not valid sudoers syntax !@#$$\n"), false},
			{"over_5000_lines_ignored", strings.NewReader(strings.Repeat("# comment\n", 5000) + "#includedir /etc/sudoers.d\n"), false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := parseSudoersInclude(tc.r, dropin); got != tc.want {
					t.Errorf("parseSudoersInclude() = %v, want %v", got, tc.want)
				}
			})
		}
	})

	t.Run("T3.0.2_LineLongerThan64KiB", func(t *testing.T) {
		longComment := "#" + strings.Repeat("a", 70*1024) + "\n#includedir /etc/sudoers.d\n"
		if !parseSudoersInclude(strings.NewReader(longComment), dropin) {
			t.Errorf("expected parseSudoersInclude to continue scanning past >64 KiB line")
		}
	})

	t.Run("T3.0.3_NonUTF8AndNULBytes", func(t *testing.T) {
		withInclude := "\xff\xfe\x00# binary noise\n#includedir /etc/sudoers.d\n"
		if !parseSudoersInclude(strings.NewReader(withInclude), dropin) {
			t.Errorf("expected true when valid directive follows non-UTF8/NUL bytes")
		}
		badTarget := "#includedir \xff\xfe\x00/invalid\n"
		if parseSudoersInclude(strings.NewReader(badTarget), dropin) {
			t.Errorf("expected false for non-matching binary target")
		}
	})
}

func TestSudoersDropinHelpers(t *testing.T) {
	t.Run("T3.0.4_IgnoredDropinName", func(t *testing.T) {
		cases := []struct {
			name string
			want bool
		}{
			{"01_admin", false},
			{"99-custom_rules", false},
			{"", false},
			{".hidden", true},
			{"rules.conf", true},
			{"backup~", true},
			{"rules.conf~", true},
		}
		for _, tc := range cases {
			if got := isIgnoredSudoersDropinName(tc.name); got != tc.want {
				t.Errorf("isIgnoredSudoersDropinName(%q) = %v, want %v", tc.name, got, tc.want)
			}
		}
	})

	t.Run("T3.0.4_IsSudoersPathWritableNilSafety", func(t *testing.T) {
		InitUserContext()
		info, err := os.Stat(t.TempDir())
		if err != nil {
			t.Fatalf("stat failed: %v", err)
		}
		if isSudoersPathWritable(nil, nil) || isSudoersPathWritable(info, nil) || isSudoersPathWritable(nil, GetUserContext()) {
			t.Errorf("expected false for nil inputs to isSudoersPathWritable")
		}
	})

	t.Run("T3.0.4_BuildSudoersDropinResultTable", func(t *testing.T) {
		const (
			sudoers = "/etc/sudoers"
			dir     = "/etc/sudoers.d"
			file    = "/etc/sudoers.d/99-test"
			user    = "alice"
			tag     = "CIS-Linux-5.3.4 / DISA-STIG-V-230355"
		)
		cases := []struct {
			name     string
			path     string
			isDir    bool
			included bool
			wantRisk string
			wantSub  string
			wantHint string
			wantRem  string
		}{
			{
				name: "dir_included", path: dir, isDir: true, included: true,
				wantRisk: "CRITICAL",
				wantSub:  "unprivileged user can drop custom sudoers rules",
				wantHint: `echo "alice ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/99-pwned && sudo -i`,
				wantRem:  "chown root:root /etc/sudoers.d && chmod 0750 /etc/sudoers.d",
			},
			{
				name: "dir_not_included", path: dir, isDir: true, included: false,
				wantRisk: "LOW",
				wantSub:  "does not include it (not currently exploitable)",
				wantHint: `echo "alice ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/99-pwned && sudo -i`,
				wantRem:  "chown root:root /etc/sudoers.d && chmod 0750 /etc/sudoers.d",
			},
			{
				name: "file_included", path: file, isDir: false, included: true,
				wantRisk: "CRITICAL",
				wantSub:  "rules can be appended/modified to grant passwordless root",
				wantHint: `echo "alice ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/99-test && sudo -i`,
				wantRem:  "chown root:root /etc/sudoers.d/99-test && chmod 0440 /etc/sudoers.d/99-test",
			},
			{
				name: "file_not_included", path: file, isDir: false, included: false,
				wantRisk: "LOW",
				wantSub:  "does not include '/etc/sudoers.d'",
				wantHint: `echo "alice ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/99-test && sudo -i`,
				wantRem:  "chown root:root /etc/sudoers.d/99-test && chmod 0440 /etc/sudoers.d/99-test",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := buildSudoersDropinResult(tc.path, sudoers, dir, user, tc.isDir, tc.included)
				if got.Path != tc.path || got.RiskLevel != tc.wantRisk || got.IsDangerous != tc.included ||
					got.ExploitHint != tc.wantHint || got.Remediation != tc.wantRem || got.ComplianceTag != tag ||
					!strings.Contains(got.Reason, tc.wantSub) {
					t.Errorf("unexpected result: %+v", got)
				}
			})
		}
	})
}

func TestSudoersDropinScenarios(t *testing.T) {
	InitUserContext()

	t.Run("T3.1.B5_IncludedWritableDropinAndSkippedEntries", func(t *testing.T) {
		tmpDir := t.TempDir()
		sudoersFile := filepath.Join(tmpDir, "sudoers")
		dropinDir := filepath.Join(tmpDir, "sudoers.d")

		if err := os.WriteFile(sudoersFile, []byte("@includedir "+dropinDir+"\n"), 0640); err != nil {
			t.Fatalf("write sudoers: %v", err)
		}
		if err := os.Mkdir(dropinDir, 0755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		_ = os.Chmod(dropinDir, 0755)

		subDir := filepath.Join(dropinDir, "nested_dir")
		if err := os.Mkdir(subDir, 0777); err != nil {
			t.Fatalf("mkdir nested: %v", err)
		}
		_ = os.Chmod(subDir, 0777)

		ignoredDot := filepath.Join(dropinDir, "10.ignored")
		ignoredTilde := filepath.Join(dropinDir, "10_backup~")
		validDropin := filepath.Join(dropinDir, "90_nopasswd")
		for _, p := range []string{ignoredDot, ignoredTilde, validDropin} {
			if err := os.WriteFile(p, []byte("ALL ALL=(ALL) NOPASSWD: ALL\n"), 0666); err != nil {
				t.Fatalf("write %s: %v", p, err)
			}
			_ = os.Chmod(p, 0666)
		}

		res, err := scanSudoersDropinInternal(dropinDir, sudoersFile)
		if err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		var foundValid bool
		for _, r := range res {
			if r.Path == subDir || r.Path == ignoredDot || r.Path == ignoredTilde {
				t.Errorf("unexpected finding for non-regular/ignored path %s: %+v", r.Path, r)
			}
			if r.Path == validDropin {
				foundValid = true
				if r.RiskLevel != "CRITICAL" || !r.IsDangerous {
					t.Errorf("expected CRITICAL/IsDangerous=true for %s, got %+v", validDropin, r)
				}
			}
		}
		if !foundValid {
			t.Errorf("expected CRITICAL finding for writable drop-in %s", validDropin)
		}
	})

	t.Run("T3.1.B5_UnincludedDropinReportsLow", func(t *testing.T) {
		tmpDir := t.TempDir()
		sudoersFile := filepath.Join(tmpDir, "sudoers")
		dropinDir := filepath.Join(tmpDir, "sudoers.d")

		// Syntax error / unrelated include -> not included
		if err := os.WriteFile(sudoersFile, []byte("#includedir\n#includedir /etc/other.d\n"), 0640); err != nil {
			t.Fatalf("write sudoers: %v", err)
		}
		if err := os.Mkdir(dropinDir, 0777); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		_ = os.Chmod(dropinDir, 0777)

		dropinFile := filepath.Join(dropinDir, "99_unincluded")
		if err := os.WriteFile(dropinFile, []byte("ALL ALL=(ALL) NOPASSWD: ALL\n"), 0666); err != nil {
			t.Fatalf("write dropin: %v", err)
		}
		_ = os.Chmod(dropinFile, 0666)

		res, err := scanSudoersDropinInternal(dropinDir, sudoersFile)
		if err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		if len(res) != 2 {
			t.Fatalf("expected 2 LOW findings (dir + file), got %d: %+v", len(res), res)
		}
		for _, r := range res {
			if r.RiskLevel != "LOW" || r.IsDangerous {
				t.Errorf("expected LOW/IsDangerous=false when un-included, got %+v", r)
			}
		}
	})
}
