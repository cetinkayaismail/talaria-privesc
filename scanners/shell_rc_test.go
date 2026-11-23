package scanners

import (
	"io/fs"
	"os"
	"path/filepath"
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

	res, err := scanShellRCInternal(mockPasswd, customRoot)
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

	res, err = scanShellRCInternal(mockPasswd, customRoot)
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
	res, err = scanShellRCInternal(mockPasswd, customRoot)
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

	res, err := scanShellRCInternal(mockPasswd, "")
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
