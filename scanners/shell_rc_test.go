package scanners

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestScanShellRC(t *testing.T) {
	InitUserContext()
	tmpDir := t.TempDir()

	customRoot := filepath.Join(tmpDir, "custom_root")
	if err := os.Mkdir(customRoot, 0755); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}

	mockPasswd := filepath.Join(tmpDir, "passwd")
	passwdContent := "root:x:0:0:root:" + customRoot + ":/bin/bash\nbin:x:1:1:bin:/bin:/sbin/nologin\n"
	if err := os.WriteFile(mockPasswd, []byte(passwdContent), 0644); err != nil {
		t.Fatalf("failed to write passwd: %v", err)
	}

	// 1. Resolve root home test
	resolved := resolveRootHome(mockPasswd)
	if resolved != customRoot {
		t.Fatalf("expected resolved root home %s, got %s", customRoot, resolved)
	}

	// 2. Symlink to /dev/null test (should be skipped)
	devNullLink := filepath.Join(customRoot, ".bashrc")
	if err := os.Symlink("/dev/null", devNullLink); err != nil {
		t.Fatalf("failed to symlink: %v", err)
	}

	res, err := scanShellRCInternal(mockPasswd, customRoot, nil)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	for _, r := range res {
		if r.Path == devNullLink || r.Path == "/dev/null" {
			t.Errorf("symlink to /dev/null should be skipped, but got: %s", r.Path)
		}
	}
	_ = os.Remove(devNullLink)

	// 3. Writable .bashrc test (CRITICAL)
	realBashrc := filepath.Join(customRoot, ".bashrc")
	if err := os.WriteFile(realBashrc, []byte("# bashrc\n"), 0666); err != nil {
		t.Fatalf("failed to write bashrc: %v", err)
	}

	res, err = scanShellRCInternal(mockPasswd, customRoot, nil)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	found := false
	for _, r := range res {
		if r.Path == realBashrc {
			found = true
			if r.RiskLevel != "CRITICAL" {
				t.Errorf("expected CRITICAL for root bashrc, got: %s", r.RiskLevel)
			}
		}
	}
	if !found {
		t.Errorf("expected finding for root bashrc %s, got none", realBashrc)
	}

	// 4. FP: When scanning as UID 0 (root), standard 0644 .bashrc must NOT be flagged
	userCtx := GetUserContext()
	origUID := userCtx.UID
	userCtx.UID = 0
	defer func() { userCtx.UID = origUID }()

	if err := os.Chmod(realBashrc, 0644); err != nil {
		t.Fatalf("failed to chmod: %v", err)
	}
	res, err = scanShellRCInternal(mockPasswd, customRoot, nil)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	for _, r := range res {
		if r.Path == realBashrc {
			t.Errorf("standard 0644 root .bashrc should NOT be flagged as vulnerable when scanning as root (UID 0), got: %+v", r)
		}
	}
}

type mockShellRCFileInfo struct {
	name string
	mode fs.FileMode
	sys  any
}

func (m mockShellRCFileInfo) Name() string       { return m.name }
func (m mockShellRCFileInfo) Size() int64        { return 0 }
func (m mockShellRCFileInfo) Mode() fs.FileMode  { return m.mode }
func (m mockShellRCFileInfo) ModTime() time.Time { return time.Time{} }
func (m mockShellRCFileInfo) IsDir() bool        { return m.mode.IsDir() }
func (m mockShellRCFileInfo) Sys() any           { return m.sys }

func TestParseRootHomeFromPasswd(t *testing.T) {
	t.Run("NilReader", func(t *testing.T) {
		if got := parseRootHomeFromPasswd(nil); got != "/root" {
			t.Errorf("expected /root for nil reader, got %q", got)
		}
	})

	longComment := "# " + strings.Repeat("x", 70*1024)
	longGecos := strings.Repeat("g", 70*1024)

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "T3.0.1_Empty",
			input: "",
			want:  "/root",
		},
		{
			name:  "T3.0.1_CommentsAndBlankLines",
			input: "\n   \n\t\t\n# comment\n  # indented comment\n",
			want:  "/root",
		},
		{
			name:  "T3.0.1_CRLF_And_TabsSpaces",
			input: "  \t# header\r\n\troot:x:0:0:root:/custom/root/:/bin/bash\t\r\n",
			want:  "/custom/root",
		},
		{
			name:  "T3.0.1_UTF8_BOM_And_NonUTF8_NUL",
			input: "\xef\xbb\xbf# bom comment\nbin:x:1:1:\xff\xfe\x00:/bin:/sbin/nologin\nroot:x:0:0:\xff\x00:/var/root:/bin/sh\n",
			want:  "/var/root",
		},
		{
			name:  "T3.0.2_LineOver64KiB",
			input: longComment + "\ndaemon:x:1:1:" + longGecos + ":/usr/sbin:/usr/sbin/nologin\nroot:x:0:0:" + longGecos + ":/opt/roothome:/bin/bash\n",
			want:  "/opt/roothome",
		},
		{
			name:  "T3.0.3_MultipleEntriesFirstUID0Wins",
			input: "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nroot:x:0:0:root:/first/root:/bin/bash\ntoor:x:0:0:toor:/second/root:/bin/zsh\n",
			want:  "/first/root",
		},
		{
			name:  "T3.0.4_MissingOrEmptyHomeFieldDefaultsToRoot",
			input: "root:x:0:0:root::/bin/bash\n",
			want:  "/root",
		},
		{
			name:  "T3.0.4_MalformedShortLine",
			input: "root:x:0:0:root\n",
			want:  "/root",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseRootHomeFromPasswd(strings.NewReader(tc.input))
			if got != tc.want {
				t.Errorf("parseRootHomeFromPasswd() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIsShellRCWritable(t *testing.T) {
	nonRootCtx := &UserContext{
		UID:  1000,
		GID:  1000,
		GIDs: map[int]bool{1000: true, 42: true},
	}
	rootCtx := &UserContext{
		UID:  0,
		GID:  0,
		GIDs: map[int]bool{0: true},
	}

	t.Run("NilInputs", func(t *testing.T) {
		info := mockShellRCFileInfo{mode: 0666, sys: &syscall.Stat_t{Uid: 0, Gid: 0}}
		if isShellRCWritable(nil, nonRootCtx) {
			t.Errorf("expected false for nil info")
		}
		if isShellRCWritable(info, nil) {
			t.Errorf("expected false for nil userCtx")
		}
		if isShellRCWritable(mockShellRCFileInfo{mode: 0666, sys: nil}, nonRootCtx) {
			t.Errorf("expected false for nil Sys()")
		}
		if isShellRCWritable(mockShellRCFileInfo{mode: 0666, sys: (*syscall.Stat_t)(nil)}, nonRootCtx) {
			t.Errorf("expected false for typed-nil *syscall.Stat_t")
		}
	})

	cases := []struct {
		name    string
		info    os.FileInfo
		userCtx *UserContext
		want    bool
	}{
		{
			name:    "NonRoot_OwnerWritable",
			info:    mockShellRCFileInfo{mode: 0600, sys: &syscall.Stat_t{Uid: 1000, Gid: 0}},
			userCtx: nonRootCtx,
			want:    true,
		},
		{
			name:    "NonRoot_GroupWritable",
			info:    mockShellRCFileInfo{mode: 0660, sys: &syscall.Stat_t{Uid: 0, Gid: 42}},
			userCtx: nonRootCtx,
			want:    true,
		},
		{
			name:    "NonRoot_OtherWritable",
			info:    mockShellRCFileInfo{mode: 0646, sys: &syscall.Stat_t{Uid: 0, Gid: 0}},
			userCtx: nonRootCtx,
			want:    true,
		},
		{
			name:    "NonRoot_ReadOnlyNegative",
			info:    mockShellRCFileInfo{mode: 0644, sys: &syscall.Stat_t{Uid: 0, Gid: 0}},
			userCtx: nonRootCtx,
			want:    false,
		},
		{
			name:    "Root_WorldWritablePositive",
			info:    mockShellRCFileInfo{mode: 0646, sys: &syscall.Stat_t{Uid: 0, Gid: 0}},
			userCtx: rootCtx,
			want:    true,
		},
		{
			name:    "Root_NonZeroGroupWritablePositive",
			info:    mockShellRCFileInfo{mode: 0664, sys: &syscall.Stat_t{Uid: 0, Gid: 50}},
			userCtx: rootCtx,
			want:    true,
		},
		{
			name:    "Root_ZeroGroupWritableNegative",
			info:    mockShellRCFileInfo{mode: 0664, sys: &syscall.Stat_t{Uid: 0, Gid: 0}},
			userCtx: rootCtx,
			want:    false,
		},
		{
			name:    "Root_0644Negative",
			info:    mockShellRCFileInfo{mode: 0644, sys: &syscall.Stat_t{Uid: 0, Gid: 0}},
			userCtx: rootCtx,
			want:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isShellRCWritable(tc.info, tc.userCtx); got != tc.want {
				t.Errorf("isShellRCWritable() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestClassifyWritableShellRC(t *testing.T) {
	cases := []struct {
		name         string
		target       shellRCTarget
		resolvedPath string
		wantRisk     string
		wantSubstr   string
		wantExploit  string
	}{
		{
			name:         "RootRC_CRITICAL",
			target:       shellRCTarget{path: "/root/.bashrc", isRoot: true},
			resolvedPath: "/tmp/linked_bashrc",
			wantRisk:     "CRITICAL",
			wantSubstr:   "Root shell startup script '/tmp/linked_bashrc'",
			wantExploit:  "chmod +s /bin/bash",
		},
		{
			name:         "EtcEnvironment_HIGH",
			target:       shellRCTarget{path: "/etc/environment", isRoot: false},
			resolvedPath: "/etc/environment",
			wantRisk:     "HIGH",
			wantSubstr:   "System-wide /etc/environment file is writable",
			wantExploit:  "PATH=/tmp/evil:$PATH",
		},
		{
			name:         "SystemRC_HIGH",
			target:       shellRCTarget{path: "/etc/profile", isRoot: false},
			resolvedPath: "/etc/profile",
			wantRisk:     "HIGH",
			wantSubstr:   "System startup file '/etc/profile' is writable",
			wantExploit:  "echo \"hacked\"",
		},
		{
			name:         "PeerUser_HIGH",
			target:       shellRCTarget{path: "/home/appuser/.zshrc", isRoot: false, peerUser: "appuser", peerHome: "/home/appuser"},
			resolvedPath: "/home/appuser/.zshrc",
			wantRisk:     "HIGH",
			wantSubstr:   "User 'appuser' shell startup script '/home/appuser/.zshrc' is writable",
			wantExploit:  "/home/appuser/.zshrc",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyWritableShellRC(tc.target, tc.resolvedPath)
			if got.Path != tc.resolvedPath {
				t.Errorf("Path = %q, want %q", got.Path, tc.resolvedPath)
			}
			if got.RiskLevel != tc.wantRisk {
				t.Errorf("RiskLevel = %q, want %q", got.RiskLevel, tc.wantRisk)
			}
			if !strings.Contains(got.Reason, tc.wantSubstr) {
				t.Errorf("Reason %q missing %q", got.Reason, tc.wantSubstr)
			}
			if !strings.Contains(got.ExploitHint, tc.wantExploit) {
				t.Errorf("ExploitHint %q missing %q", got.ExploitHint, tc.wantExploit)
			}
			if !got.IsDangerous {
				t.Errorf("expected IsDangerous=true")
			}
		})
	}
}

func TestCheckCreatableShellRC(t *testing.T) {
	InitUserContext()
	tmpDir := t.TempDir()

	writableDir := filepath.Join(tmpDir, "writable_root")
	if err := os.Mkdir(writableDir, 0777); err != nil {
		t.Fatalf("mkdir writableDir: %v", err)
	}
	if err := os.Chmod(writableDir, 0777); err != nil {
		t.Fatalf("chmod writableDir: %v", err)
	}

	readonlyDir := filepath.Join(tmpDir, "readonly_root")
	if err := os.Mkdir(readonlyDir, 0555); err != nil {
		t.Fatalf("mkdir readonlyDir: %v", err)
	}
	defer os.Chmod(readonlyDir, 0755)

	rootCtx := &UserContext{UID: 0, GID: 0, GIDs: map[int]bool{0: true}}
	checkedDirs := make(map[string]bool)

	t.Run("CreatableTargetInWritableDir", func(t *testing.T) {
		target := shellRCTarget{path: filepath.Join(writableDir, ".bashrc"), isRoot: true, isCreatableCheck: true}
		finding, ok := checkCreatableShellRC(target, checkedDirs, rootCtx)
		if !ok {
			t.Fatalf("expected creatable finding, got false")
		}
		if finding.RiskLevel != "CRITICAL" || finding.Path != target.path || !finding.IsDangerous {
			t.Errorf("unexpected finding: %+v", finding)
		}
	})

	t.Run("CheckedDirsDeduplication", func(t *testing.T) {
		target := shellRCTarget{path: filepath.Join(writableDir, ".profile"), isRoot: true, isCreatableCheck: true}
		if _, ok := checkCreatableShellRC(target, checkedDirs, rootCtx); ok {
			t.Errorf("expected deduplicated parent dir to be skipped")
		}
	})

	t.Run("NonCreatableTargetSkipped", func(t *testing.T) {
		freshDir := filepath.Join(tmpDir, "fresh_writable")
		if err := os.Mkdir(freshDir, 0777); err != nil {
			t.Fatalf("mkdir freshDir: %v", err)
		}
		if err := os.Chmod(freshDir, 0777); err != nil {
			t.Fatalf("chmod freshDir: %v", err)
		}
		target := shellRCTarget{path: filepath.Join(freshDir, ".profile"), isRoot: true, isCreatableCheck: false}
		if _, ok := checkCreatableShellRC(target, make(map[string]bool), rootCtx); ok {
			t.Errorf("expected isCreatableCheck=false target to be skipped")
		}
	})

	t.Run("ReadOnlyDirNegative", func(t *testing.T) {
		target := shellRCTarget{path: filepath.Join(readonlyDir, ".bashrc"), isRoot: true, isCreatableCheck: true}
		if _, ok := checkCreatableShellRC(target, make(map[string]bool), rootCtx); ok {
			t.Errorf("expected read-only directory not to produce finding")
		}
	})
}

func TestResolveShellRCFile(t *testing.T) {
	tmpDir := t.TempDir()

	regFile := filepath.Join(tmpDir, "regular_rc")
	if err := os.WriteFile(regFile, []byte("# ok\n"), 0644); err != nil {
		t.Fatalf("write regFile: %v", err)
	}

	subDir := filepath.Join(tmpDir, "subdir")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatalf("mkdir subDir: %v", err)
	}

	symRegular := filepath.Join(tmpDir, "sym_regular")
	if err := os.Symlink(regFile, symRegular); err != nil {
		t.Fatalf("symlink symRegular: %v", err)
	}

	symDevNull := filepath.Join(tmpDir, "sym_devnull")
	if err := os.Symlink("/dev/null", symDevNull); err != nil {
		t.Fatalf("symlink symDevNull: %v", err)
	}

	symDevZero := filepath.Join(tmpDir, "sym_devzero")
	if err := os.Symlink("/dev/zero", symDevZero); err != nil {
		t.Fatalf("symlink symDevZero: %v", err)
	}

	symDangling := filepath.Join(tmpDir, "sym_dangling")
	if err := os.Symlink(filepath.Join(tmpDir, "does_not_exist"), symDangling); err != nil {
		t.Fatalf("symlink symDangling: %v", err)
	}

	cases := []struct {
		name     string
		path     string
		wantOK   bool
		wantPath string
	}{
		{name: "RegularFile", path: regFile, wantOK: true, wantPath: regFile},
		{name: "SymlinkToRegular", path: symRegular, wantOK: true, wantPath: regFile},
		{name: "SymlinkToDevNullSkipped", path: symDevNull, wantOK: false},
		{name: "SymlinkToDevZeroSkipped", path: symDevZero, wantOK: false},
		{name: "DanglingSymlinkSkipped", path: symDangling, wantOK: false},
		{name: "DirectorySkipped", path: subDir, wantOK: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lstat, err := os.Lstat(tc.path)
			if err != nil {
				t.Fatalf("lstat %s: %v", tc.path, err)
			}
			gotPath, info, ok := resolveShellRCFile(tc.path, lstat)
			if ok != tc.wantOK {
				t.Fatalf("resolveShellRCFile(%s) ok = %v, want %v", tc.path, ok, tc.wantOK)
			}
			if tc.wantOK {
				if gotPath != tc.wantPath {
					t.Errorf("resolvedPath = %q, want %q", gotPath, tc.wantPath)
				}
				if info == nil || !info.Mode().IsRegular() {
					t.Errorf("expected regular FileInfo, got %v", info)
				}
			}
		})
	}
}

func TestScanShellRCInternalCreatableAndSymlink(t *testing.T) {
	InitUserContext()
	tmpDir := t.TempDir()

	rootHome := filepath.Join(tmpDir, "root_home")
	if err := os.Mkdir(rootHome, 0777); err != nil {
		t.Fatalf("mkdir rootHome: %v", err)
	}
	if err := os.Chmod(rootHome, 0777); err != nil {
		t.Fatalf("chmod rootHome: %v", err)
	}

	// .bashrc is missing -> creatable finding in writable rootHome
	expectedBashrc := filepath.Join(rootHome, ".bashrc")

	// .profile is a symlink to a world-writable target file
	linkedProfileTarget := filepath.Join(tmpDir, "real_profile")
	if err := os.WriteFile(linkedProfileTarget, []byte("# profile\n"), 0666); err != nil {
		t.Fatalf("write real_profile: %v", err)
	}
	if err := os.Chmod(linkedProfileTarget, 0666); err != nil {
		t.Fatalf("chmod real_profile: %v", err)
	}
	profileSymlink := filepath.Join(rootHome, ".profile")
	if err := os.Symlink(linkedProfileTarget, profileSymlink); err != nil {
		t.Fatalf("symlink .profile: %v", err)
	}

	// .zshrc is 0644 -> must NOT be flagged when scanning as UID 0
	zshrcFile := filepath.Join(rootHome, ".zshrc")
	if err := os.WriteFile(zshrcFile, []byte("# zshrc\n"), 0644); err != nil {
		t.Fatalf("write .zshrc: %v", err)
	}

	userCtx := GetUserContext()
	origUID := userCtx.UID
	userCtx.UID = 0
	defer func() { userCtx.UID = origUID }()

	mockPasswd := filepath.Join(tmpDir, "passwd")
	if err := os.WriteFile(mockPasswd, []byte("root:x:0:0:root:"+rootHome+":/bin/bash\n"), 0644); err != nil {
		t.Fatalf("write passwd: %v", err)
	}

	res, err := scanShellRCInternal(mockPasswd, "", nil)
	if err != nil {
		t.Fatalf("scanShellRCInternal failed: %v", err)
	}

	foundCreatable := false
	foundSymlinkProfile := false
	for _, r := range res {
		if r.Path == expectedBashrc && r.RiskLevel == "CRITICAL" && strings.Contains(r.Reason, "does not exist") {
			foundCreatable = true
		}
		if r.Path == linkedProfileTarget && r.RiskLevel == "CRITICAL" {
			foundSymlinkProfile = true
		}
		if r.Path == zshrcFile {
			t.Errorf("benign 0644 .zshrc should not be flagged for UID 0, got: %+v", r)
		}
	}

	if !foundCreatable {
		t.Errorf("expected creatable finding for %s, got %+v", expectedBashrc, res)
	}
	if !foundSymlinkProfile {
		t.Errorf("expected writable symlink target finding for %s, got %+v", linkedProfileTarget, res)
	}
}

func TestExtractSourcedPathsFromLine(t *testing.T) {
	home := "/home/rootuser"
	cases := []struct {
		name string
		line string
		want []string
	}{
		{name: "SourceDoubleQuoted", line: `  source "/opt/my dir/script.sh"`, want: []string{"/opt/my dir/script.sh"}},
		{name: "SourceSingleQuoted", line: `source '/opt/plain.sh'`, want: []string{"/opt/plain.sh"}},
		{name: "DotTilde", line: `  . ~/custom.sh`, want: []string{"/home/rootuser/custom.sh"}},
		{name: "DotDoubleQuotedHome", line: `. "$HOME/env.sh"`, want: []string{"/home/rootuser/env.sh"}},
		{name: "SourceBracedHome", line: `source ${HOME}/sub/env.sh # trailing comment`, want: []string{"/home/rootuser/sub/env.sh"}},
		{name: "ConditionalIfThen", line: `if [ -f ~/.bash_aliases ]; then . ~/.bash_aliases; fi`, want: []string{"/home/rootuser/.bash_aliases"}},
		{name: "ConditionalAndAnd", line: `[ -r /opt/cond.sh ] && source /opt/cond.sh`, want: []string{"/opt/cond.sh"}},
		{name: "RedirectIgnored", line: `source /opt/quiet.sh >/dev/null 2>&1`, want: []string{"/opt/quiet.sh"}},
		{name: "CommentSkipped", line: `  # source /opt/evil.sh`, want: nil},
		{name: "EchoQuotedSkipped", line: `echo "source /opt/evil.sh"`, want: nil},
		{name: "RelativeDotSlashSkipped", line: `./evil.sh`, want: nil},
		{name: "RelativeSourceSkipped", line: `source local_helper.sh`, want: nil},
		{name: "OtherUserTildeSkipped", line: `source ~alice/.bashrc`, want: nil},
		{name: "SubshellSkipped", line: `source "$(echo /tmp/evil.sh; . /tmp/evil2.sh)"`, want: nil},
		{name: "BacktickSkipped", line: ". `which evil.sh`", want: nil},
		{name: "UnknownVarSkipped", line: `source "$CUSTOM_DIR/evil.sh"`, want: nil},
		{name: "HomePrefixVarSkipped", line: `source "$HOME_EXTRA/evil.sh"`, want: nil},
		{name: "SingleQuotedHomeSkipped", line: `source '$HOME/evil.sh'`, want: nil},
		{name: "GlobSkipped", line: `source /etc/profile.d/*.sh`, want: nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractSourcedPathsFromLine(tc.line, home)
			if len(got) != len(tc.want) {
				t.Fatalf("extractSourcedPathsFromLine(%q) = %v, want %v", tc.line, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("idx %d = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestScanShellRCSourcedScripts(t *testing.T) {
	InitUserContext()
	userCtx := GetUserContext()
	origUID := userCtx.UID
	userCtx.UID = 0
	defer func() { userCtx.UID = origUID }()

	tmpDir := t.TempDir()
	rootHome := filepath.Join(tmpDir, "root")
	if err := os.Mkdir(rootHome, 0755); err != nil {
		t.Fatalf("mkdir rootHome: %v", err)
	}
	passwdPath := filepath.Join(tmpDir, "passwd")
	if err := os.WriteFile(passwdPath, []byte("root:x:0:0:root:"+rootHome+":/bin/bash\n"), 0644); err != nil {
		t.Fatalf("write passwd: %v", err)
	}

	// Positive targets
	quotedScript := filepath.Join(tmpDir, "quoted script.sh")
	if err := os.WriteFile(quotedScript, []byte("#!/bin/sh\n"), 0666); err != nil {
		t.Fatalf("write quotedScript: %v", err)
	}
	_ = os.Chmod(quotedScript, 0666)

	tildeScript := filepath.Join(rootHome, "custom.sh")
	if err := os.WriteFile(tildeScript, []byte("#!/bin/sh\n"), 0666); err != nil {
		t.Fatalf("write tildeScript: %v", err)
	}
	_ = os.Chmod(tildeScript, 0666)

	homeEnvScript := filepath.Join(rootHome, "env.sh")
	if err := os.WriteFile(homeEnvScript, []byte("#!/bin/sh\n"), 0666); err != nil {
		t.Fatalf("write homeEnvScript: %v", err)
	}
	_ = os.Chmod(homeEnvScript, 0666)

	writableDir := filepath.Join(tmpDir, "writable_drop")
	if err := os.Mkdir(writableDir, 0777); err != nil {
		t.Fatalf("mkdir writableDir: %v", err)
	}
	_ = os.Chmod(writableDir, 0777)
	missingSourced := filepath.Join(writableDir, "missing.sh")

	// Negative read-only sourced file
	readonlyScript := filepath.Join(tmpDir, "readonly.sh")
	if err := os.WriteFile(readonlyScript, []byte("#!/bin/sh\n"), 0644); err != nil {
		t.Fatalf("write readonlyScript: %v", err)
	}
	_ = os.Chmod(readonlyScript, 0644)

	// Negative decoy files referenced inside comments, $(), backticks, unknown $VAR
	decoyDir := filepath.Join(tmpDir, "decoys")
	if err := os.Mkdir(decoyDir, 0755); err != nil {
		t.Fatalf("mkdir decoyDir: %v", err)
	}
	commentDecoy := filepath.Join(decoyDir, "comment.sh")
	subshellDecoy := filepath.Join(decoyDir, "subshell.sh")
	backtickDecoy := filepath.Join(decoyDir, "backtick.sh")
	for _, p := range []string{commentDecoy, subshellDecoy, backtickDecoy} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0666); err != nil {
			t.Fatalf("write decoy %s: %v", p, err)
		}
		_ = os.Chmod(p, 0666)
	}

	// Cycle: cycleA -> cycleB -> cycleA (read-only cycleA, writable cycleB)
	cycleA := filepath.Join(tmpDir, "cycle_a.sh")
	cycleB := filepath.Join(tmpDir, "cycle_b.sh")
	if err := os.WriteFile(cycleA, []byte("source "+cycleB+"\n"), 0644); err != nil {
		t.Fatalf("write cycleA: %v", err)
	}
	if err := os.WriteFile(cycleB, []byte(". "+cycleA+"\n"), 0666); err != nil {
		t.Fatalf("write cycleB: %v", err)
	}
	_ = os.Chmod(cycleB, 0666)

	// Depth boundary: d1 -> d2 -> d3 -> d4 -> d5 (maxShellRCSourceDepth == 4)
	d5 := filepath.Join(tmpDir, "depth5.sh")
	d4 := filepath.Join(tmpDir, "depth4.sh")
	d3 := filepath.Join(tmpDir, "depth3.sh")
	d2 := filepath.Join(tmpDir, "depth2.sh")
	d1 := filepath.Join(tmpDir, "depth1.sh")
	if err := os.WriteFile(d5, []byte("# depth 5\n"), 0666); err != nil {
		t.Fatalf("write d5: %v", err)
	}
	_ = os.Chmod(d5, 0666)
	for _, pair := range [][2]string{{d4, d5}, {d3, d4}, {d2, d3}, {d1, d2}} {
		if err := os.WriteFile(pair[0], []byte("source "+pair[1]+"\n"), 0644); err != nil {
			t.Fatalf("write %s: %v", pair[0], err)
		}
		_ = os.Chmod(pair[0], 0644)
	}
	_ = os.Chmod(d4, 0666)

	bashrc := filepath.Join(rootHome, ".bashrc")
	bashrcBody := strings.Join([]string{
		`source "` + quotedScript + `"`,
		`. ~/custom.sh`,
		`. "$HOME/env.sh"`,
		`source ` + missingSourced,
		`source ` + readonlyScript,
		`# source ` + commentDecoy,
		`source $(echo ` + subshellDecoy + `)`,
		". `echo " + backtickDecoy + "`",
		`source $UNKNOWN_VAR/nope.sh`,
		`source ` + cycleA,
		`source ` + d1,
	}, "\n") + "\n"
	if err := os.WriteFile(bashrc, []byte(bashrcBody), 0644); err != nil {
		t.Fatalf("write bashrc: %v", err)
	}

	// Parameterized system target in tmpDir (100% isolated from host /etc)
	sysTarget := filepath.Join(tmpDir, "etc_profile")
	sysSourced := filepath.Join(tmpDir, "sys_sourced.sh")
	if err := os.WriteFile(sysSourced, []byte("# sys\n"), 0666); err != nil {
		t.Fatalf("write sysSourced: %v", err)
	}
	_ = os.Chmod(sysSourced, 0666)
	if err := os.WriteFile(sysTarget, []byte("  . "+sysSourced+"\n"), 0644); err != nil {
		t.Fatalf("write sysTarget: %v", err)
	}

	res, err := scanShellRCInternal(passwdPath, "", []string{sysTarget})
	if err != nil {
		t.Fatalf("scanShellRCInternal failed: %v", err)
	}

	byPath := make(map[string]ShellRCResult, len(res))
	for _, r := range res {
		byPath[r.Path] = r
	}

	expectedPositive := []struct {
		path       string
		risk       string
		parentHint string
	}{
		{quotedScript, "CRITICAL", bashrc},
		{tildeScript, "CRITICAL", bashrc},
		{homeEnvScript, "CRITICAL", bashrc},
		{missingSourced, "CRITICAL", bashrc},
		{cycleB, "CRITICAL", cycleA},
		{d4, "CRITICAL", d3},
		{sysSourced, "HIGH", sysTarget},
	}
	for _, exp := range expectedPositive {
		r, ok := byPath[exp.path]
		if !ok {
			t.Errorf("expected finding for %s, got results: %+v", exp.path, res)
			continue
		}
		if !r.IsDangerous || r.RiskLevel != exp.risk {
			t.Errorf("unexpected risk/dangerous for %s: %+v", exp.path, r)
		}
		if !strings.Contains(r.Reason, exp.parentHint) {
			t.Errorf("reason for %s should reference parent %q, got %q", exp.path, exp.parentHint, r.Reason)
		}
	}

	for _, neg := range []string{bashrc, readonlyScript, commentDecoy, subshellDecoy, backtickDecoy, cycleA, d5} {
		if r, ok := byPath[neg]; ok {
			t.Errorf("negative boundary %s should NOT be flagged, got: %+v", neg, r)
		}
	}
}

func TestScanShellRCPeerUsers(t *testing.T) {
	InitUserContext()
	userCtx := GetUserContext()
	origUID, origGID, origGIDs := userCtx.UID, userCtx.GID, userCtx.GIDs
	testUID := os.Getuid() + 10000
	testGID := os.Getgid() + 10000
	userCtx.UID = testUID
	userCtx.GID = testGID
	userCtx.GIDs = map[int]bool{testGID: true}
	defer func() {
		userCtx.UID = origUID
		userCtx.GID = origGID
		userCtx.GIDs = origGIDs
	}()

	tmpDir := t.TempDir()
	rootHome := filepath.Join(tmpDir, "root")
	testerHome := filepath.Join(tmpDir, "home", "tester")
	appUserHome := filepath.Join(tmpDir, "home", "appuser")
	safePeerHome := filepath.Join(tmpDir, "home", "safepeer")
	nologinHome := filepath.Join(tmpDir, "home", "svc")
	for _, dir := range []string{rootHome, testerHome, appUserHome, safePeerHome, nologinHome} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	// Positive: 0666 peer /home/appuser/.zshrc
	appUserZshrc := filepath.Join(appUserHome, ".zshrc")
	if err := os.WriteFile(appUserZshrc, []byte("# appuser zshrc\n"), 0666); err != nil {
		t.Fatalf("write appUserZshrc: %v", err)
	}
	if err := os.Chmod(appUserZshrc, 0666); err != nil {
		t.Fatalf("chmod appUserZshrc: %v", err)
	}

	// Negative: 0666 current user .bashrc (neg-tester-bashrc) must be skipped
	testerBashrc := filepath.Join(testerHome, ".bashrc")
	if err := os.WriteFile(testerBashrc, []byte("# tester bashrc\n"), 0666); err != nil {
		t.Fatalf("write testerBashrc: %v", err)
	}
	if err := os.Chmod(testerBashrc, 0666); err != nil {
		t.Fatalf("chmod testerBashrc: %v", err)
	}

	// Negative: 0644 peer .zshrc must be skipped
	safePeerZshrc := filepath.Join(safePeerHome, ".zshrc")
	if err := os.WriteFile(safePeerZshrc, []byte("# safe peer zshrc\n"), 0644); err != nil {
		t.Fatalf("write safePeerZshrc: %v", err)
	}
	if err := os.Chmod(safePeerZshrc, 0644); err != nil {
		t.Fatalf("chmod safePeerZshrc: %v", err)
	}

	// Negative: non-login account RC must be skipped
	nologinBashrc := filepath.Join(nologinHome, ".bashrc")
	if err := os.WriteFile(nologinBashrc, []byte("# svc bashrc\n"), 0666); err != nil {
		t.Fatalf("write nologinBashrc: %v", err)
	}
	if err := os.Chmod(nologinBashrc, 0666); err != nil {
		t.Fatalf("chmod nologinBashrc: %v", err)
	}

	passwdContent := strings.Join([]string{
		"root:x:0:0:root:" + rootHome + ":/bin/bash",
		"tester:x:" + strconv.Itoa(testUID) + ":" + strconv.Itoa(testGID) + "::" + testerHome + ":/bin/bash",
		"appuser:x:" + strconv.Itoa(testUID+1) + ":" + strconv.Itoa(testGID+1) + "::" + appUserHome + ":/bin/zsh",
		"safepeer:x:" + strconv.Itoa(testUID+2) + ":" + strconv.Itoa(testGID+2) + "::" + safePeerHome + ":/bin/zsh",
		"svc:x:" + strconv.Itoa(testUID+3) + ":" + strconv.Itoa(testGID+3) + "::" + nologinHome + ":/usr/sbin/nologin",
		"syncer:x:4:65534:sync:/bin:/bin/sync",
		"halted:x:7:0:halt:/sbin:/sbin/halt",
		"shut:x:6:0:shutdown:/sbin:/sbin/shutdown",
		"falsed:x:8:8:false:/var/empty:/bin/false",
		"emptyhome:x:1099:1099:::/bin/bash",
		"slashhome:x:1100:1100::/:/bin/bash",
	}, "\n") + "\n"

	mockPasswd := filepath.Join(tmpDir, "passwd")
	if err := os.WriteFile(mockPasswd, []byte(passwdContent), 0644); err != nil {
		t.Fatalf("write mockPasswd: %v", err)
	}

	res, err := scanShellRCInternal(mockPasswd, "", nil)
	if err != nil {
		t.Fatalf("scanShellRCInternal failed: %v", err)
	}

	byPath := make(map[string]ShellRCResult, len(res))
	for _, r := range res {
		byPath[r.Path] = r
	}

	got, ok := byPath[appUserZshrc]
	if !ok {
		t.Fatalf("expected finding for writable peer %s, got %+v", appUserZshrc, res)
	}
	if got.RiskLevel != "HIGH" || !got.IsDangerous || got.Reason == "" || got.ExploitHint == "" || got.Remediation == "" || got.ComplianceTag == "" {
		t.Errorf("unexpected peer ShellRCResult fields: %+v", got)
	}

	for _, neg := range []string{testerBashrc, safePeerZshrc, nologinBashrc} {
		if r, flagged := byPath[neg]; flagged {
			t.Errorf("negative case %s should NOT be flagged, got: %+v", neg, r)
		}
	}
}
