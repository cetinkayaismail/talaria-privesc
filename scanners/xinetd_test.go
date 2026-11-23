package scanners

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestScanXinetd(t *testing.T) {
	InitUserContext()
	tmpDir := t.TempDir()

	// 1. FP: Missing directory
	res, err := scanXinetdInternal(filepath.Join(tmpDir, "nonexistent"))
	if err != nil || len(res) != 0 {
		t.Fatalf("expected 0 findings for missing dir, got %d", len(res))
	}

	xinetdDir := filepath.Join(tmpDir, "xinetd.d")
	if err := os.Mkdir(xinetdDir, 0755); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}

	// 2. FP: Disabled service with writable config
	disabledConf := filepath.Join(xinetdDir, "disabled_svc")
	disabledContent := "service disabled_svc\n{\n    disable = yes\n    server = /bin/true\n}\n"
	if err := os.WriteFile(disabledConf, []byte(disabledContent), 0666); err != nil {
		t.Fatalf("failed to write disabled config: %v", err)
	}

	res, err = scanXinetdInternal(xinetdDir)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if len(res) != 0 {
		t.Errorf("expected 0 findings for disabled service, got: %+v", res)
	}
	_ = os.Remove(disabledConf)

	// 3. TP: Enabled service with server_args following server directive
	binPath := filepath.Join(tmpDir, "my_handler")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0777); err != nil {
		t.Fatalf("failed to write binary: %v", err)
	}

	enabledConf := filepath.Join(xinetdDir, "custom_svc")
	enabledContent := "service custom_svc\n{\n    disable = no\n    server = " + binPath + "\n    server_args = -s /var/log\n}\n"
	if err := os.WriteFile(enabledConf, []byte(enabledContent), 0644); err != nil {
		t.Fatalf("failed to write enabled config: %v", err)
	}

	res, err = scanXinetdInternal(xinetdDir)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	foundBin := false
	for _, r := range res {
		if r.ServerBinary == binPath {
			foundBin = true
			if r.RiskLevel != "CRITICAL" {
				t.Errorf("expected CRITICAL for writable server binary, got: %s", r.RiskLevel)
			}
		}
	}
	if !foundBin {
		t.Errorf("expected finding for writable server binary %s (not overwritten by server_args), got none", binPath)
	}

	// 4. FP: Root user context (UID 0) scanning 0644 root-owned config should NOT produce false positive
	userCtx := GetUserContext()
	origUID := userCtx.UID
	userCtx.UID = 0
	defer func() { userCtx.UID = origUID }()

	// Normal config file with 0644 permissions
	normalConf := filepath.Join(xinetdDir, "normal_svc")
	normalContent := "service normal_svc\n{\n    disable = no\n    server = /bin/true\n}\n"
	if err := os.WriteFile(normalConf, []byte(normalContent), 0644); err != nil {
		t.Fatalf("failed to write normal config: %v", err)
	}

	res, err = scanXinetdInternal(xinetdDir)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	for _, r := range res {
		if r.ConfigFile == normalConf {
			t.Errorf("normal 0644 root config should NOT be flagged as writable when scanning as root (UID 0), got: %+v", r)
		}
	}
}

type fakeXinetdFileInfo struct {
	name string
	mode os.FileMode
	sys  any
}

func (f fakeXinetdFileInfo) Name() string       { return f.name }
func (f fakeXinetdFileInfo) Size() int64        { return 0 }
func (f fakeXinetdFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeXinetdFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeXinetdFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeXinetdFileInfo) Sys() any           { return f.sys }

// TestParseXinetdConfig covers T3.0.1-T3.0.3 and T3.0.4 edge cases for parseXinetdConfig.
func TestParseXinetdConfig(t *testing.T) {
	longPadding := strings.Repeat("a", 70*1024)
	cases := []struct {
		name        string
		reader      io.Reader
		defaultName string
		want        xinetdServiceConfig
	}{
		{
			name:        "T3.0.1_NilReader",
			reader:      nil,
			defaultName: "default_svc",
			want:        xinetdServiceConfig{serviceName: "default_svc"},
		},
		{
			name:        "T3.0.1_Empty",
			reader:      strings.NewReader(""),
			defaultName: "empty_svc",
			want:        xinetdServiceConfig{serviceName: "empty_svc"},
		},
		{
			name:        "T3.0.1_CommentsAndBlankLines",
			reader:      strings.NewReader("\n   # comment line\n\t\n# another\n"),
			defaultName: "comment_svc",
			want:        xinetdServiceConfig{serviceName: "comment_svc"},
		},
		{
			name:        "T3.0.1_CRLF_TabsSpaces_ServiceRename",
			reader:      strings.NewReader("service renamed_svc\r\n{\r\n\tdisable\t=\tno\r\n\tserver\t=\t/usr/sbin/in.telnetd\r\n}\r\n"),
			defaultName: "orig_name",
			want: xinetdServiceConfig{
				serviceName:  "renamed_svc",
				serverBinary: "/usr/sbin/in.telnetd",
				isDisabled:   false,
			},
		},
		{
			name:        "T3.0.1_TrailingInlineComment",
			reader:      strings.NewReader("service inline_svc\n{\n  server = /usr/bin/mybin # inline comment\n  disable = no # enabled\n}\n"),
			defaultName: "inline_default",
			want: xinetdServiceConfig{
				serviceName:  "inline_svc",
				serverBinary: "/usr/bin/mybin",
				isDisabled:   false,
			},
		},
		{
			name:        "T3.0.1_T3.0.3_UTF8BOM_NonUTF8_NUL",
			reader:      strings.NewReader("\xef\xbb\xbf# BOM header\n# garbage \xff\xfe\x00bytes\nservice safe_svc\n{\n  server = /usr/sbin/safe\n}\n"),
			defaultName: "bom_svc",
			want: xinetdServiceConfig{
				serviceName:  "safe_svc",
				serverBinary: "/usr/sbin/safe",
				isDisabled:   false,
			},
		},
		{
			name:        "T3.0.2_LineLongerThan64KiB",
			reader:      strings.NewReader("# " + longPadding + "\nservice long_svc\n{\n  server = /usr/local/bin/after_long\n}\n"),
			defaultName: "long_default",
			want: xinetdServiceConfig{
				serviceName:  "long_svc",
				serverBinary: "/usr/local/bin/after_long",
				isDisabled:   false,
			},
		},
		{
			name:        "T3.0.4_DisableCaseInsensitive",
			reader:      strings.NewReader("service upper_svc\n{\n  disable = YES # disabled\n  server = /bin/true\n}\n"),
			defaultName: "upper_default",
			want: xinetdServiceConfig{
				serviceName:  "upper_svc",
				serverBinary: "/bin/true",
				isDisabled:   true,
			},
		},
		{
			name:        "T3.0.4_ServerArgsDoesNotOverwriteServer",
			reader:      strings.NewReader("service args_svc\n{\n  server = /usr/sbin/daemon\n  server_args = --port 8080\n}\n"),
			defaultName: "args_default",
			want: xinetdServiceConfig{
				serviceName:  "args_svc",
				serverBinary: "/usr/sbin/daemon",
				isDisabled:   false,
			},
		},
		{
			name:        "T3.0.4_MalformedLinesWithoutEquals",
			reader:      strings.NewReader("service malformed_svc\n{\n  just_a_token\n  server_without_equals /bin/bad\n  disable\n}\n"),
			defaultName: "malformed_default",
			want: xinetdServiceConfig{
				serviceName:  "malformed_svc",
				serverBinary: "",
				isDisabled:   false,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseXinetdConfig(tc.reader, tc.defaultName)
			if got != tc.want {
				t.Fatalf("parseXinetdConfig() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestIsXinetdFileWritable covers T3.0.4 and T3.0.6 DAC permission boundaries for isXinetdFileWritable.
func TestIsXinetdFileWritable(t *testing.T) {
	nonRootCtx := &UserContext{
		UID:  1000,
		GID:  1000,
		GIDs: map[int]bool{1000: true, 2000: true},
	}
	rootCtx := &UserContext{
		UID:  0,
		GID:  0,
		GIDs: map[int]bool{0: true},
	}

	cases := []struct {
		name    string
		info    os.FileInfo
		userCtx *UserContext
		want    bool
	}{
		{
			name:    "NilBoth",
			info:    nil,
			userCtx: nil,
			want:    false,
		},
		{
			name:    "NilInfo",
			info:    nil,
			userCtx: nonRootCtx,
			want:    false,
		},
		{
			name:    "NilUserCtx",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0666, sys: &syscall.Stat_t{Uid: 1000, Gid: 1000}},
			userCtx: nil,
			want:    false,
		},
		{
			name:    "NilSys",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0666, sys: nil},
			userCtx: nonRootCtx,
			want:    false,
		},
		{
			name:    "WrongSysType",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0666, sys: "not-stat"},
			userCtx: nonRootCtx,
			want:    false,
		},
		{
			name:    "NonRoot_OwnerWritable",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0600, sys: &syscall.Stat_t{Uid: 1000, Gid: 0}},
			userCtx: nonRootCtx,
			want:    true,
		},
		{
			name:    "NonRoot_OwnerReadOnly_GroupOtherWritable_DeniedByDAC",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0466, sys: &syscall.Stat_t{Uid: 1000, Gid: 1000}},
			userCtx: nonRootCtx,
			want:    false,
		},
		{
			name:    "NonRoot_GroupWritable",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0660, sys: &syscall.Stat_t{Uid: 0, Gid: 2000}},
			userCtx: nonRootCtx,
			want:    true,
		},
		{
			name:    "NonRoot_OtherWritable",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0646, sys: &syscall.Stat_t{Uid: 0, Gid: 0}},
			userCtx: nonRootCtx,
			want:    true,
		},
		{
			name:    "NonRoot_ReadOnly0644",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0644, sys: &syscall.Stat_t{Uid: 0, Gid: 0}},
			userCtx: nonRootCtx,
			want:    false,
		},
		{
			name:    "Root_WorldWritable_SIWOTH",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0646, sys: &syscall.Stat_t{Uid: 0, Gid: 0}},
			userCtx: rootCtx,
			want:    true,
		},
		{
			name:    "Root_NonZeroGID_GroupWritable",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0664, sys: &syscall.Stat_t{Uid: 0, Gid: 100}},
			userCtx: rootCtx,
			want:    true,
		},
		{
			name:    "Root_ZeroGID_GroupWritable_Negative",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0664, sys: &syscall.Stat_t{Uid: 0, Gid: 0}},
			userCtx: rootCtx,
			want:    false,
		},
		{
			name:    "Root_0644_Negative",
			info:    fakeXinetdFileInfo{name: "svc", mode: 0644, sys: &syscall.Stat_t{Uid: 0, Gid: 0}},
			userCtx: rootCtx,
			want:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := isXinetdFileWritable(tc.info, tc.userCtx)
			if got != tc.want {
				t.Fatalf("isXinetdFileWritable() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestBuildXinetdResults verifies exact finding field values for config and server builders (T3.0.4).
func TestBuildXinetdResults(t *testing.T) {
	confPath := "/etc/xinetd.d/telnet"
	serviceName := "telnet"
	serverBinary := "/usr/sbin/in.telnetd"

	cfgRes := buildWritableXinetdConfigResult(confPath, serviceName, serverBinary)
	if cfgRes.ConfigFile != confPath ||
		cfgRes.ServiceName != serviceName ||
		cfgRes.ServerBinary != serverBinary ||
		cfgRes.RiskLevel != "CRITICAL" ||
		cfgRes.Reason != fmt.Sprintf("xinetd service configuration file '%s' is writable by current user — attacker can modify 'server' directive to execute arbitrary root commands on network connection", confPath) ||
		cfgRes.ExploitHint != fmt.Sprintf("sed -i 's|server.*|server = /tmp/rootshell|' %s", confPath) ||
		cfgRes.Remediation != fmt.Sprintf("chown root:root %s && chmod 0644 %s", confPath, confPath) ||
		cfgRes.ComplianceTag != "Legacy-Service-Hijack" ||
		!cfgRes.IsDangerous {
		t.Fatalf("unexpected config result fields: %+v", cfgRes)
	}

	srvRes := buildWritableXinetdServerResult(confPath, serviceName, serverBinary)
	if srvRes.ConfigFile != confPath ||
		srvRes.ServiceName != serviceName ||
		srvRes.ServerBinary != serverBinary ||
		srvRes.RiskLevel != "CRITICAL" ||
		srvRes.Reason != fmt.Sprintf("Target server binary '%s' configured in xinetd service '%s' is writable by current user — replacing binary achieves root execution upon service trigger", serverBinary, serviceName) ||
		srvRes.ExploitHint != fmt.Sprintf("cp /tmp/rootshell %s", serverBinary) ||
		srvRes.Remediation != fmt.Sprintf("chown root:root %s && chmod 0755 %s", serverBinary, serverBinary) ||
		srvRes.ComplianceTag != "Legacy-Service-Hijack" ||
		!srvRes.IsDangerous {
		t.Fatalf("unexpected server result fields: %+v", srvRes)
	}
}

// TestScanXinetdInternalEntries covers T3.1.A6 entry filtering, dual findings, missing server binary, and root vs non-root behavior.
func TestScanXinetdInternalEntries(t *testing.T) {
	InitUserContext()
	userCtx := GetUserContext()
	origUID := userCtx.UID
	defer func() { userCtx.UID = origUID }()

	t.Run("WritableConfig_And_SkippedEntries", func(t *testing.T) {
		dir := t.TempDir()
		userCtx.UID = 1000
		if os.Getuid() != 0 {
			userCtx.UID = os.Getuid()
		}

		// Skipped: subdirectory, hidden dotfile, backup tilde file
		if err := os.Mkdir(filepath.Join(dir, "subdir"), 0755); err != nil {
			t.Fatalf("mkdir subdir: %v", err)
		}
		for _, skipped := range []string{".hidden_svc", "backup_svc~"} {
			p := filepath.Join(dir, skipped)
			if err := os.WriteFile(p, []byte("service x\n{\n server = /bin/sh\n}\n"), 0666); err != nil {
				t.Fatalf("write skipped %s: %v", skipped, err)
			}
			if err := os.Chmod(p, 0666); err != nil {
				t.Fatalf("chmod skipped %s: %v", skipped, err)
			}
		}

		// Writable config pointing to missing server binary -> exactly 1 config finding
		missingBin := filepath.Join(dir, "does_not_exist")
		confPath := filepath.Join(dir, "svc_conf")
		confBody := "service renamed_conf_svc\n{\n  disable = no\n  server = " + missingBin + "\n}\n"
		if err := os.WriteFile(confPath, []byte(confBody), 0666); err != nil {
			t.Fatalf("write conf: %v", err)
		}
		if err := os.Chmod(confPath, 0666); err != nil {
			t.Fatalf("chmod conf: %v", err)
		}

		res, err := scanXinetdInternal(dir)
		if err != nil {
			t.Fatalf("scanXinetdInternal error: %v", err)
		}
		if len(res) != 1 {
			t.Fatalf("expected 1 finding (only writable config, missing binary negative, skipped entries ignored), got %d: %+v", len(res), res)
		}
		if res[0].ConfigFile != confPath || res[0].ServiceName != "renamed_conf_svc" || res[0].ServerBinary != missingBin {
			t.Fatalf("unexpected finding: %+v", res[0])
		}
		if !strings.Contains(res[0].Reason, "configuration file") {
			t.Fatalf("expected config finding reason, got: %s", res[0].Reason)
		}
	})

	t.Run("BothConfigAndServerWritable_ReturnsTwoFindings", func(t *testing.T) {
		rootDir := t.TempDir()
		xinetdDir := filepath.Join(rootDir, "xinetd.d")
		if err := os.Mkdir(xinetdDir, 0755); err != nil {
			t.Fatalf("mkdir xinetd.d: %v", err)
		}
		userCtx.UID = 1000
		if os.Getuid() != 0 {
			userCtx.UID = os.Getuid()
		}

		binPath := filepath.Join(rootDir, "vuln_server")
		if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0777); err != nil {
			t.Fatalf("write bin: %v", err)
		}
		if err := os.Chmod(binPath, 0777); err != nil {
			t.Fatalf("chmod bin: %v", err)
		}

		confPath := filepath.Join(xinetdDir, "both_svc")
		confBody := "service both_svc\n{\n  disable = no\n  server = " + binPath + "\n}\n"
		if err := os.WriteFile(confPath, []byte(confBody), 0666); err != nil {
			t.Fatalf("write conf: %v", err)
		}
		if err := os.Chmod(confPath, 0666); err != nil {
			t.Fatalf("chmod conf: %v", err)
		}

		res, err := scanXinetdInternal(xinetdDir)
		if err != nil {
			t.Fatalf("scanXinetdInternal error: %v", err)
		}
		if len(res) != 2 {
			t.Fatalf("expected 2 findings (config + server), got %d: %+v", len(res), res)
		}
		if !strings.Contains(res[0].Reason, "configuration file") {
			t.Errorf("expected first finding to be config finding, got: %s", res[0].Reason)
		}
		if !strings.Contains(res[1].Reason, "Target server binary") {
			t.Errorf("expected second finding to be server binary finding, got: %s", res[1].Reason)
		}
	})

	t.Run("RootVsNonRoot_0644OwnedConfig", func(t *testing.T) {
		dir := t.TempDir()
		confPath := filepath.Join(dir, "owned_svc")
		if err := os.WriteFile(confPath, []byte("service owned_svc\n{\n  disable = no\n  server = /bin/true\n}\n"), 0644); err != nil {
			t.Fatalf("write conf: %v", err)
		}
		if err := os.Chmod(confPath, 0644); err != nil {
			t.Fatalf("chmod conf: %v", err)
		}

		// Non-root matching file owner: 0644 is writable by owner unless running as UID 0 file owner with non-0 check.
		// Note: if test process runs as UID 0, file UID is 0; skip non-root owner-match check in that environment.
		if os.Getuid() != 0 {
			userCtx.UID = os.Getuid()
			nonRootRes, err := scanXinetdInternal(dir)
			if err != nil {
				t.Fatalf("non-root scan error: %v", err)
			}
			if len(nonRootRes) != 1 {
				t.Fatalf("expected 1 finding for owner-writable 0644 file as non-root, got %d", len(nonRootRes))
			}
		}

		// Root UID 0: 0644 without S_IWOTH or non-zero-gid S_IWGRP produces 0 findings.
		userCtx.UID = 0
		rootRes, err := scanXinetdInternal(dir)
		if err != nil {
			t.Fatalf("root scan error: %v", err)
		}
		if len(rootRes) != 0 {
			t.Fatalf("expected 0 findings for 0644 config as root UID 0, got %d: %+v", len(rootRes), rootRes)
		}
	})
}
