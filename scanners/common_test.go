package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"talaria/internal/walkpool"
)

// TestCommon executes characterization tests for scanners/common.go (M11 Wave 2).
func TestCommon(t *testing.T) {
	t.Run("T0.5.1_Positive", testCommonPositive)
	t.Run("T0.5.2_NegativeBoundary", testCommonNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testCommonEmptyMissing)
	t.Run("T0.5.4_Malformed", testCommonMalformed)
	t.Run("T0.5.5_LongLine", testCommonLongLine)
	t.Run("T0.5.6_WalkpoolIntegration", testCommonWalkpoolIntegration)
	t.Run("T0.5.7_SymlinksInWalk", testCommonSymlinksAndInvariants)
	t.Run("T0.5.8_PoolWorkersBounds", testCommonPoolWorkersBounds)
	t.Run("T0.5.9_CustomGlobalIgnoreDirsOverride", testCommonCustomIgnoreOverride)
	t.Run("T0.5.10_GoldenJSON", testCommonGoldenJSON)
}

func testCommonPositive(t *testing.T) {
	for _, dir := range GlobalIgnoreDirs {
		if !ShouldIgnore(dir) {
			t.Errorf("ShouldIgnore(%q) = false, want true (exact match)", dir)
		}
		child := dir + "/child"
		if !ShouldIgnore(child) {
			t.Errorf("ShouldIgnore(%q) = false, want true (direct child)", child)
		}
		nested := dir + "/a/b/c"
		if !ShouldIgnore(nested) {
			t.Errorf("ShouldIgnore(%q) = false, want true (nested descendant)", nested)
		}
		trailing := dir + "/"
		if !ShouldIgnore(trailing) {
			t.Errorf("ShouldIgnore(%q) = false, want true (trailing slash)", trailing)
		}
	}
}

func testCommonNegativeBoundary(t *testing.T) {
	negatives := []string{
		"/proc_fake",
		"/process",
		"/sysconfig",
		"/dev_tools",
		"/runner",
		"/snapd",
		"/var/cache_old",
		"/usr/lib/python3",
		"/usr/lib/python3.11/site-packages",
		"/etc/passwd",
		"/etc/shadow",
		"/root",
		"/home/user",
		"/tmp",
		"/var/tmp",
		"/opt",
	}
	for _, path := range negatives {
		if ShouldIgnore(path) {
			t.Errorf("ShouldIgnore(%q) = true, want false (negative boundary)", path)
		}
	}
}

func testCommonEmptyMissing(t *testing.T) {
	emptyAndMissing := []string{
		"",
		"/",
		".",
		"relative/proc/1",
		"proc",
		"proc/1",
		"   ",
		"nonexistent/path",
		"var/cache",
	}
	for _, p := range emptyAndMissing {
		if ShouldIgnore(p) {
			t.Errorf("ShouldIgnore(%q) = true, want false (empty/missing/relative)", p)
		}
	}
}

func testCommonMalformed(t *testing.T) {
	cases := []struct {
		path string
		want bool
		desc string
	}{
		{"/proc/\x00/1", true, "NUL byte in child path under /proc/"},
		{"\x00/proc", false, "NUL byte prefix"},
		{"/proc\r\n", false, "CRLF immediately after dirname without slash"},
		{"/proc/\r\n", true, "CRLF inside child path under /proc/"},
		{"/proc//1", true, "double slash child path under /proc/"},
		{"//proc/1", false, "double leading slash"},
		{"/etc/../proc/1", false, "dot-dot traversal uncleaned"},
		{"/proc/../etc/passwd", true, "dot-dot traversal under /proc/ prefix"},
		{"/PROC", false, "uppercase /PROC"},
		{"/Proc/1", false, "mixed-case /Proc/1"},
		{"/SYS", false, "uppercase /SYS"},
		{"/Dev", false, "mixed-case /Dev"},
	}
	for _, tc := range cases {
		if got := ShouldIgnore(tc.path); got != tc.want {
			t.Errorf("ShouldIgnore(%q) [%s] = %v, want %v", tc.path, tc.desc, got, tc.want)
		}
	}
}

func testCommonLongLine(t *testing.T) {
	longProc := "/proc/" + strings.Repeat("a", 70000)
	if !ShouldIgnore(longProc) {
		t.Errorf("ShouldIgnore(>64KiB under /proc/) = false, want true")
	}

	longOpt := "/opt/" + strings.Repeat("b", 70000)
	if ShouldIgnore(longOpt) {
		t.Errorf("ShouldIgnore(>64KiB under /opt/) = true, want false")
	}
}

func testCommonWalkpoolIntegration(t *testing.T) {
	tmpDir := t.TempDir()
	allowedDir := filepath.Join(tmpDir, "allowed_subdir")
	ignoredDir := filepath.Join(tmpDir, "ignored_subdir")

	if err := os.Mkdir(allowedDir, 0755); err != nil {
		t.Fatalf("failed to create allowed dir: %v", err)
	}
	if err := os.Mkdir(ignoredDir, 0755); err != nil {
		t.Fatalf("failed to create ignored dir: %v", err)
	}

	allowedFile := filepath.Join(allowedDir, "file1.txt")
	ignoredFile := filepath.Join(ignoredDir, "secret.txt")
	if err := os.WriteFile(allowedFile, []byte("ok"), 0644); err != nil {
		t.Fatalf("failed to write allowed file: %v", err)
	}
	if err := os.WriteFile(ignoredFile, []byte("secret"), 0644); err != nil {
		t.Fatalf("failed to write ignored file: %v", err)
	}

	orig := GlobalIgnoreDirs
	GlobalIgnoreDirs = append([]string{ignoredDir}, orig...)
	t.Cleanup(func() {
		GlobalIgnoreDirs = orig
	})

	visited := make(map[string]bool)
	for entry := range walkpool.Walk(context.Background(), tmpDir, poolWorkers(), ShouldIgnore) {
		visited[filepath.Base(entry.Path)] = true
	}

	if !visited["file1.txt"] {
		t.Errorf("expected allowed file1.txt to be visited")
	}
	if visited["secret.txt"] {
		t.Errorf("expected ignored secret.txt to be skipped")
	}
}

func testCommonSymlinksAndInvariants(t *testing.T) {
	if len(GlobalIgnoreDirs) != 32 {
		t.Fatalf("expected 32 GlobalIgnoreDirs entries, got %d", len(GlobalIgnoreDirs))
	}
	seen := make(map[string]bool)
	for _, dir := range GlobalIgnoreDirs {
		if !strings.HasPrefix(dir, "/") {
			t.Errorf("entry %q does not start with /", dir)
		}
		if strings.HasSuffix(dir, "/") && len(dir) > 1 {
			t.Errorf("entry %q has trailing slash", dir)
		}
		if dir == "" {
			t.Errorf("empty entry found in GlobalIgnoreDirs")
		}
		if seen[dir] {
			t.Errorf("duplicate entry in GlobalIgnoreDirs: %q", dir)
		}
		seen[dir] = true
	}

	tmpDir := t.TempDir()
	symlinkPath := filepath.Join(tmpDir, "proc_link")
	if err := os.Symlink("/proc", symlinkPath); err != nil {
		t.Skipf("symlink creation not supported: %v", err)
	}
	if ShouldIgnore(symlinkPath) {
		t.Errorf("ShouldIgnore(%q) = true, want false (lexical path check)", symlinkPath)
	}
	if !ShouldIgnore("/proc/self") {
		t.Errorf("ShouldIgnore('/proc/self') = false, want true")
	}
}

func testCommonPoolWorkersBounds(t *testing.T) {
	w := poolWorkers()
	if w < 2 || w > 16 {
		t.Fatalf("poolWorkers() = %d, expected range [2, 16]", w)
	}
	expected := runtime.NumCPU() * 2
	if expected > 16 {
		expected = 16
	} else if expected < 2 {
		expected = 2
	}
	if w != expected {
		t.Fatalf("poolWorkers() = %d, want %d", w, expected)
	}

	const goroutines = 30
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			val := poolWorkers()
			if val != w {
				t.Errorf("concurrent poolWorkers mismatch: got %d, want %d", val, w)
			}
		}()
	}
	wg.Wait()
}

func testCommonCustomIgnoreOverride(t *testing.T) {
	orig := GlobalIgnoreDirs
	t.Cleanup(func() {
		GlobalIgnoreDirs = orig
	})

	GlobalIgnoreDirs = []string{}
	if ShouldIgnore("/proc") || ShouldIgnore("/proc/1") {
		t.Fatalf("ShouldIgnore returned true when GlobalIgnoreDirs is empty")
	}

	// Empty string quirk: ignore + "/" becomes "/" matching all absolute paths
	GlobalIgnoreDirs = []string{""}
	if !ShouldIgnore("") {
		t.Errorf("ShouldIgnore('') = false, want true with empty string entry")
	}
	if !ShouldIgnore("/etc") {
		t.Errorf("ShouldIgnore('/etc') = false, want true with empty string quirk")
	}
	if !ShouldIgnore("/opt/bin") {
		t.Errorf("ShouldIgnore('/opt/bin') = false, want true with empty string quirk")
	}
	if ShouldIgnore("relative/file") {
		t.Errorf("ShouldIgnore('relative/file') = true, want false")
	}
}

type commonGoldenData struct {
	GlobalIgnoreDirs []string            `json:"global_ignore_dirs"`
	Evaluations      []commonGoldenEntry `json:"evaluations"`
}

type commonGoldenEntry struct {
	Path    string `json:"path"`
	Ignored bool   `json:"ignored"`
}

var goldenPaths = []string{
	"/proc",
	"/sys",
	"/dev",
	"/run",
	"/snap",
	"/var/cache",
	"/etc/fonts",
	"/etc/X11",
	"/etc/ssl",
	"/etc/terminfo",
	"/etc/bash_completion.d",
	"/usr/share/doc",
	"/usr/share/man",
	"/usr/share/locale",
	"/usr/share/icons",
	"/usr/share/fonts",
	"/usr/share/zoneinfo",
	"/usr/share/X11",
	"/var/lib/dpkg",
	"/var/lib/apt",
	"/var/lib/rpm",
	"/var/lib/mysql",
	"/var/lib/docker",
	"/var/lib/systemd",
	"/lib/modules",
	"/usr/lib/python",
	"/usr/lib/node_modules",
	"/usr/include",
	"/sys/fs/cgroup",
	"/sys/kernel/debug",
	"/sys/devices",
	"/var/lib/flatpak",
	"/proc/1/cmdline",
	"/sys/class/net",
	"/dev/null",
	"/run/systemd/private",
	"/snap/bin/sh",
	"/var/cache/apt/archives",
	"/etc/fonts/conf.d",
	"/usr/share/doc/package",
	"/var/lib/docker/overlay2",
	"/usr/lib/python/site-packages",
	"/sys/fs/cgroup/system.slice",
	"/proc/",
	"/sys/",
	"/dev/",
	"/run/",
	"/snap/",
	"/var/cache/",
	"/proc_fake",
	"/process",
	"/sysconfig",
	"/dev_tools",
	"/runner",
	"/snapd",
	"/var/cache_old",
	"/usr/lib/python3",
	"/usr/lib/python3.11/site-packages",
	"/etc/passwd",
	"/etc/shadow",
	"/root",
	"/home/user",
	"/tmp",
	"/var/tmp",
	"/opt",
	"",
	"/",
	".",
	"relative/proc/1",
	"proc/1",
	"etc/passwd",
	"/PROC",
	"/Proc/1",
	"/SYS",
	"/proc//1",
	"//proc/1",
	"/etc/../proc/1",
	"/proc/../etc/passwd",
}

func testCommonGoldenJSON(t *testing.T) {
	evals := make([]commonGoldenEntry, len(goldenPaths))
	for i, p := range goldenPaths {
		evals[i] = commonGoldenEntry{Path: p, Ignored: ShouldIgnore(p)}
	}

	dirsCopy := make([]string, len(GlobalIgnoreDirs))
	copy(dirsCopy, GlobalIgnoreDirs)

	payload := commonGoldenData{
		GlobalIgnoreDirs: dirsCopy,
		Evaluations:      evals,
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(payload); err != nil {
		t.Fatalf("failed to encode golden data: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_common.json")
	wantBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("failed to read golden file %s: %v", goldenPath, err)
	}

	gotStr := strings.TrimSpace(buf.String())
	wantStr := strings.TrimSpace(string(wantBytes))
	if gotStr != wantStr {
		t.Fatalf("golden mismatch for %s:\n--- GOT ---\n%s\n--- WANT ---\n%s", goldenPath, gotStr, wantStr)
	}
}
