package scanners

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// venvWrapMockFileInfo implements os.FileInfo for synthetic syscall ownership testing.
type venvWrapMockFileInfo struct {
	mode os.FileMode
	sys  any
}

func (m venvWrapMockFileInfo) Name() string       { return "mock" }
func (m venvWrapMockFileInfo) Size() int64        { return 0 }
func (m venvWrapMockFileInfo) Mode() os.FileMode  { return m.mode }
func (m venvWrapMockFileInfo) ModTime() time.Time { return time.Time{} }
func (m venvWrapMockFileInfo) IsDir() bool        { return m.mode.IsDir() }
func (m venvWrapMockFileInfo) Sys() any           { return m.sys }

// TestVirtualEnvsAndWrappers executes characterization tests for scanners/venv_wrap.go (M11 Wave 1).
func TestVirtualEnvsAndWrappers(t *testing.T) {
	t.Run("T0.5.1_Positive", testVenvWrapPositive)
	t.Run("T0.5.1_Positive_MultiplePackages", testVenvWrapPositiveMultiplePackages)
	t.Run("T0.5.2_NegativeBoundary", testVenvWrapNegativeBoundary)
	t.Run("T0.5.2_Negative_StructureVariants", testVenvWrapNegativeStructureVariants)
	t.Run("T0.5.3_EmptyMissing", testVenvWrapEmptyMissing)
	t.Run("T0.5.4_Malformed", testVenvWrapMalformed)
	t.Run("T0.5.5_DeepLongPaths", testVenvWrapDeepLongPaths)
	t.Run("T0.5.6_PermissionDenied", testVenvWrapPermissionDenied)
	t.Run("T0.5.7_Symlinks", testVenvWrapSymlinks)
	t.Run("T0.5.8_HostExecution", testVenvWrapHostExecution)
	t.Run("T0.5.9_DACModes", testVenvWrapDACModes)
	t.Run("T0.5.9_DAC_IsStatWritable", testVenvWrapIsStatWritable)
	t.Run("T0.5.10_GoldenJSON", testVenvWrapGoldenJSON)
}

// setupVenvWrapTestEnvironment sets up an isolated temp directory and synthetic UserContext.
func setupVenvWrapTestEnvironment(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	origDirs := venvSearchDirs
	venvSearchDirs = []string{tmpDir}
	t.Cleanup(func() {
		venvSearchDirs = origDirs
	})

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "talariatest",
		GIDs:     map[int]bool{9999: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	return tmpDir
}

// filterVenvWrapResults filters results to those matching the given path prefix.
func filterVenvWrapResults(results []VenvWrapResult, prefix string) []VenvWrapResult {
	var filtered []VenvWrapResult
	for _, r := range results {
		if strings.HasPrefix(r.Path, prefix) {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

// createVenvWrapDir creates a directory with requested mode and registers cleanup.
func createVenvWrapDir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatalf("failed to create dir %s: %v", path, err)
	}
	if mode != 0755 {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("failed to chmod dir %s: %v", path, err)
		}
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0755)
	})
}

// createVenvWrapFile writes content to a file with requested mode and registers cleanup.
func createVenvWrapFile(t *testing.T, path string, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("failed to create parent dir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("failed to write file %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("failed to chmod file %s: %v", path, err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0644)
	})
}

// chmodVenvWrapPath updates permissions on a path and registers restoration upon test cleanup.
func chmodVenvWrapPath(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("failed to chmod path %s: %v", path, err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0755)
	})
}

// normalizeVenvWrapResult replaces dynamic temp directory paths with <TMPDIR>.
func normalizeVenvWrapResult(r VenvWrapResult, tmpDir string) VenvWrapResult {
	norm := r
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.Path = strings.ReplaceAll(norm.Path, td, "<TMPDIR>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TMPDIR>")
		norm.ExploitHint = strings.ReplaceAll(norm.ExploitHint, td, "<TMPDIR>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TMPDIR>")
	}
	return norm
}

// testVenvWrapPositive validates detection of writable bin/activate and writable site-packages (T0.5.1).
func testVenvWrapPositive(t *testing.T) {
	tmpDir := setupVenvWrapTestEnvironment(t)

	// App 1: writable bin/activate, read-only site-packages
	act1 := filepath.Join(tmpDir, "app1", "bin", "activate")
	createVenvWrapFile(t, act1, "#!/bin/sh\n", 0666)
	sp1 := filepath.Join(tmpDir, "app1", "lib", "python3.10", "site-packages")
	createVenvWrapDir(t, sp1, 0555)

	// App 2: read-only bin/activate, writable site-packages
	act2 := filepath.Join(tmpDir, "app2", "bin", "activate")
	createVenvWrapFile(t, act2, "#!/bin/sh\n", 0444)
	sp2 := filepath.Join(tmpDir, "app2", "lib", "python3.11", "site-packages")
	createVenvWrapDir(t, sp2, 0777)

	raw, err := ScanVirtualEnvsAndWrappers()
	if err != nil {
		t.Fatalf("ScanVirtualEnvsAndWrappers failed: %v", err)
	}
	results := filterVenvWrapResults(raw, tmpDir)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d: %+v", len(results), results)
	}

	r0, r1 := results[0], results[1]
	if r0.TargetType != "VirtualEnv" || r0.Path != act1 || r0.RiskLevel != "CRITICAL" || !r0.IsDangerous {
		t.Errorf("unexpected finding 0: %+v", r0)
	}
	if !strings.Contains(r0.Reason, "Virtualenv activation script") || r0.ComplianceTag != "CIS-Linux-5.4.4 / NIST-SI-7" {
		t.Errorf("unexpected metadata 0: %+v", r0)
	}

	if r1.TargetType != "SitePackages" || r1.Path != sp2 || r1.RiskLevel != "CRITICAL" || !r1.IsDangerous {
		t.Errorf("unexpected finding 1: %+v", r1)
	}
	if !strings.Contains(r1.Reason, "Python site-packages directory") || r1.ComplianceTag != "CIS-Linux-5.4.4 / NIST-SI-7" {
		t.Errorf("unexpected metadata 1: %+v", r1)
	}
}

// testVenvWrapPositiveMultiplePackages validates both activate and multiple site-packages in one venv (T0.5.1).
func testVenvWrapPositiveMultiplePackages(t *testing.T) {
	tmpDir := setupVenvWrapTestEnvironment(t)

	appPath := filepath.Join(tmpDir, "app_multi")
	actPath := filepath.Join(appPath, "bin", "activate")
	createVenvWrapFile(t, actPath, "#!/bin/sh\n", 0666)

	sp1 := filepath.Join(appPath, "lib", "python3.10", "site-packages")
	createVenvWrapDir(t, sp1, 0777)
	sp2 := filepath.Join(appPath, "lib", "python3.12", "site-packages")
	createVenvWrapDir(t, sp2, 0777)

	raw, err := ScanVirtualEnvsAndWrappers()
	if err != nil {
		t.Fatalf("ScanVirtualEnvsAndWrappers failed: %v", err)
	}
	results := filterVenvWrapResults(raw, tmpDir)
	if len(results) != 3 {
		t.Fatalf("expected 3 findings for multi-package venv, got %d: %+v", len(results), results)
	}

	if results[0].TargetType != "VirtualEnv" || results[0].Path != actPath {
		t.Errorf("expected VirtualEnv finding first, got: %+v", results[0])
	}
	if results[1].TargetType != "SitePackages" || results[2].TargetType != "SitePackages" {
		t.Errorf("expected both sub-findings to be SitePackages, got: %+v, %+v", results[1], results[2])
	}
}

// testVenvWrapNegativeBoundary validates read-only venvs/lib64/site-packages and standalone site-packages without activate (T0.5.2).
func testVenvWrapNegativeBoundary(t *testing.T) {
	tmpDir := setupVenvWrapTestEnvironment(t)

	// Case 1: Read-only activate and read-only site-packages/dist-packages across lib and lib64
	app1 := filepath.Join(tmpDir, "app_ro")
	createVenvWrapFile(t, filepath.Join(app1, "bin", "activate"), "#!/bin/sh\n", 0444)
	createVenvWrapDir(t, filepath.Join(app1, "lib", "python3.11", "site-packages"), 0555)
	createVenvWrapDir(t, filepath.Join(app1, "lib", "python3.11", "dist-packages"), 0555)
	createVenvWrapDir(t, filepath.Join(app1, "lib64", "python3.11", "site-packages"), 0555)
	createVenvWrapDir(t, filepath.Join(app1, "lib64", "python3.11", "dist-packages"), 0555)

	// Case 2: Read-only standalone site-packages without bin/activate
	appROStandalone := filepath.Join(tmpDir, "app_ro_standalone")
	createVenvWrapDir(t, filepath.Join(appROStandalone, "python3.11", "site-packages"), 0555)
	createVenvWrapDir(t, filepath.Join(appROStandalone, "site-packages"), 0555)

	// Case 3: Writable site-packages without bin/activate (gap fixed: now detected)
	app2 := filepath.Join(tmpDir, "app_no_activate")
	spNoAct := filepath.Join(app2, "lib", "python3.11", "site-packages")
	createVenvWrapDir(t, spNoAct, 0777)

	// Case 4: Writable standalone site-packages without bin/activate
	appStandalone := filepath.Join(tmpDir, "app_standalone")
	spDirect := filepath.Join(appStandalone, "site-packages")
	createVenvWrapDir(t, spDirect, 0777)

	raw, err := ScanVirtualEnvsAndWrappers()
	if err != nil {
		t.Fatalf("ScanVirtualEnvsAndWrappers failed: %v", err)
	}
	results := filterVenvWrapResults(raw, tmpDir)
	if len(results) != 2 {
		t.Fatalf("expected 2 SitePackages findings (no-activate + standalone), got %d: %+v", len(results), results)
	}
	if results[0].TargetType != "SitePackages" || results[0].Path != spNoAct {
		t.Errorf("unexpected finding 0: %+v", results[0])
	}
	if results[1].TargetType != "SitePackages" || results[1].Path != spDirect {
		t.Errorf("unexpected finding 1: %+v", results[1])
	}
}

// testVenvWrapNegativeStructureVariants validates non-python libs, regular files, and lib64 detection (T0.5.2).
func testVenvWrapNegativeStructureVariants(t *testing.T) {
	tmpDir := setupVenvWrapTestEnvironment(t)

	// Case 1: Non-python subdirectories in lib and lib64 (must be ignored)
	app1 := filepath.Join(tmpDir, "app_non_python")
	createVenvWrapFile(t, filepath.Join(app1, "bin", "activate"), "#!/bin/sh\n", 0444)
	createVenvWrapDir(t, filepath.Join(app1, "lib", "ruby3.0", "site-packages"), 0777)
	createVenvWrapDir(t, filepath.Join(app1, "lib", "node_modules"), 0777)
	createVenvWrapDir(t, filepath.Join(app1, "lib64", "perl5", "site-packages"), 0777)
	createVenvWrapDir(t, filepath.Join(app1, "ruby3.0", "site-packages"), 0777)

	// Case 2: Regular files directly under baseDir or named site-packages (must be ignored)
	createVenvWrapFile(t, filepath.Join(tmpDir, "regular_file.sh"), "#!/bin/sh\n", 0777)
	createVenvWrapFile(t, filepath.Join(app1, "site-packages"), "not a dir", 0777)

	// Case 3: Writable lib64 site-packages and dist-packages (gap fixed: now detected)
	app2 := filepath.Join(tmpDir, "app_lib64")
	createVenvWrapFile(t, filepath.Join(app2, "bin", "activate"), "#!/bin/sh\n", 0444)
	spLib64 := filepath.Join(app2, "lib64", "python3.11", "site-packages")
	dpLib64 := filepath.Join(app2, "lib64", "python3.11", "dist-packages")
	createVenvWrapDir(t, spLib64, 0777)
	createVenvWrapDir(t, dpLib64, 0777)

	raw, err := ScanVirtualEnvsAndWrappers()
	if err != nil {
		t.Fatalf("ScanVirtualEnvsAndWrappers failed: %v", err)
	}
	results := filterVenvWrapResults(raw, tmpDir)
	if len(results) != 2 {
		t.Fatalf("expected 2 lib64 findings, got %d: %+v", len(results), results)
	}
	if results[0].TargetType != "SitePackages" || results[0].Path != spLib64 {
		t.Errorf("unexpected finding 0: %+v", results[0])
	}
	if results[1].TargetType != "SitePackages" || results[1].Path != dpLib64 {
		t.Errorf("unexpected finding 1: %+v", results[1])
	}
}

// testVenvWrapEmptyMissing validates empty dirs, non-existent paths, and nil UserContext (T0.5.3).
func testVenvWrapEmptyMissing(t *testing.T) {
	tmpDir := setupVenvWrapTestEnvironment(t)

	// Case 1: Non-existent search path in venvSearchDirs
	venvSearchDirs = []string{filepath.Join(tmpDir, "non_existent_dir")}
	results, err := ScanVirtualEnvsAndWrappers()
	if err != nil || len(filterVenvWrapResults(results, tmpDir)) != 0 {
		t.Errorf("expected 0 findings on missing search dir, got err=%v len=%d", err, len(results))
	}

	// Case 2: Empty base directory
	emptyBase := filepath.Join(tmpDir, "empty_base")
	createVenvWrapDir(t, emptyBase, 0755)
	venvSearchDirs = []string{emptyBase}
	results, err = ScanVirtualEnvsAndWrappers()
	if err != nil || len(filterVenvWrapResults(results, tmpDir)) != 0 {
		t.Errorf("expected 0 findings on empty base dir, got err=%v len=%d", err, len(results))
	}

	// Case 3: Empty app subdirectory
	createVenvWrapDir(t, filepath.Join(tmpDir, "empty_app"), 0755)
	venvSearchDirs = []string{tmpDir}
	results, err = ScanVirtualEnvsAndWrappers()
	if err != nil || len(filterVenvWrapResults(results, tmpDir)) != 0 {
		t.Errorf("expected 0 findings on empty app dir, got err=%v len=%d", err, len(results))
	}

	// Case 4: Nil UserContext returns empty results immediately
	cachedUserCtx = nil
	results, err = ScanVirtualEnvsAndWrappers()
	if err != nil || len(results) != 0 {
		t.Errorf("expected 0 results with nil user context, got err=%v len=%d", err, len(results))
	}
}

// testVenvWrapMalformed validates directory activate, file lib, and unusual paths (T0.5.4).
func testVenvWrapMalformed(t *testing.T) {
	tmpDir := setupVenvWrapTestEnvironment(t)

	// Case 1: bin/activate is a directory instead of a regular file
	app1 := filepath.Join(tmpDir, "app_dir_activate")
	createVenvWrapDir(t, filepath.Join(app1, "bin", "activate"), 0555)

	// Case 2: lib is a regular file instead of a directory
	app2 := filepath.Join(tmpDir, "app_file_lib")
	createVenvWrapFile(t, filepath.Join(app2, "bin", "activate"), "#!/bin/sh\n", 0444)
	createVenvWrapFile(t, filepath.Join(app2, "lib"), "not a directory", 0644)

	// Case 3: lib/python3.11 is a regular file instead of a directory
	app3 := filepath.Join(tmpDir, "app_file_py")
	createVenvWrapFile(t, filepath.Join(app3, "bin", "activate"), "#!/bin/sh\n", 0444)
	createVenvWrapFile(t, filepath.Join(app3, "lib", "python3.11"), "not a directory", 0644)

	// Case 4: Unusual folder names with spaces and special characters
	app4 := filepath.Join(tmpDir, "app with spaces and $special#")
	act4 := filepath.Join(app4, "bin", "activate")
	createVenvWrapFile(t, act4, "#!/bin/sh\n", 0666)

	raw, err := ScanVirtualEnvsAndWrappers()
	if err != nil {
		t.Fatalf("ScanVirtualEnvsAndWrappers failed on malformed tree: %v", err)
	}
	results := filterVenvWrapResults(raw, tmpDir)
	if len(results) != 1 || results[0].Path != act4 {
		t.Fatalf("expected exactly 1 finding for special path app4, got %d: %+v", len(results), results)
	}
}

// testVenvWrapDeepLongPaths validates long directory names and large activate scripts (T0.5.5).
func testVenvWrapDeepLongPaths(t *testing.T) {
	tmpDir := setupVenvWrapTestEnvironment(t)

	appPath := filepath.Join(tmpDir, "app_long")
	actPath := filepath.Join(appPath, "bin", "activate")
	largeContent := strings.Repeat("# comment line\n", 4096)
	createVenvWrapFile(t, actPath, largeContent, 0666)

	longPyDir := "python3." + strings.Repeat("x", 200)
	spPath := filepath.Join(appPath, "lib", longPyDir, "site-packages")
	createVenvWrapDir(t, spPath, 0777)

	raw, err := ScanVirtualEnvsAndWrappers()
	if err != nil {
		t.Fatalf("ScanVirtualEnvsAndWrappers failed on long paths: %v", err)
	}
	results := filterVenvWrapResults(raw, tmpDir)
	if len(results) != 2 {
		t.Fatalf("expected 2 findings for long paths, got %d: %+v", len(results), results)
	}
}

// testVenvWrapPermissionDenied validates graceful degradation on unreadable directories (T0.5.6).
func testVenvWrapPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping permission denied test under root")
	}
	tmpDir := setupVenvWrapTestEnvironment(t)

	// Unreadable base directory
	baseDenied := filepath.Join(tmpDir, "denied_base")
	createVenvWrapDir(t, baseDenied, 0000)

	// Unreadable app directory
	appDenied := filepath.Join(tmpDir, "denied_app")
	createVenvWrapDir(t, appDenied, 0000)

	// Unreadable lib directory
	appLibDenied := filepath.Join(tmpDir, "denied_lib")
	createVenvWrapFile(t, filepath.Join(appLibDenied, "bin", "activate"), "#!/bin/sh\n", 0444)
	createVenvWrapDir(t, filepath.Join(appLibDenied, "lib"), 0000)

	raw, err := ScanVirtualEnvsAndWrappers()
	if err != nil {
		t.Fatalf("ScanVirtualEnvsAndWrappers failed on permission denied: %v", err)
	}
	results := filterVenvWrapResults(raw, tmpDir)
	if len(results) != 0 {
		t.Fatalf("expected 0 findings on unreadable dirs, got %d: %+v", len(results), results)
	}
}

// testVenvWrapSymlinks validates dangling, circular, loop, deduplicated, and valid symlinks (T0.5.7).
func testVenvWrapSymlinks(t *testing.T) {
	tmpDir := setupVenvWrapTestEnvironment(t)

	// 1. Dangling symlink at bin/activate and broken app directory symlink
	app1 := filepath.Join(tmpDir, "app_dangling")
	createVenvWrapDir(t, filepath.Join(app1, "bin"), 0755)
	_ = os.Symlink(filepath.Join(tmpDir, "nonexistent"), filepath.Join(app1, "bin", "activate"))
	_ = os.Symlink(filepath.Join(tmpDir, "nonexistent_dir"), filepath.Join(tmpDir, "broken_app_link"))

	// 2. Circular symlink at bin/activate, self-loop to baseDir, and mutual symlink loop
	app2 := filepath.Join(tmpDir, "app_circular")
	createVenvWrapDir(t, filepath.Join(app2, "bin"), 0755)
	act2 := filepath.Join(app2, "bin", "activate")
	_ = os.Symlink(act2, act2)
	_ = os.Symlink(tmpDir, filepath.Join(tmpDir, "loop_to_base"))
	_ = os.Symlink(filepath.Join(tmpDir, "loop_b"), filepath.Join(tmpDir, "loop_a"))
	_ = os.Symlink(filepath.Join(tmpDir, "loop_a"), filepath.Join(tmpDir, "loop_b"))

	// 3. Symlinked app directory (gap fixed: auditVenvBaseDir now follows directory symlinks safely)
	realApp := filepath.Join(t.TempDir(), "real_external_app")
	createVenvWrapFile(t, filepath.Join(realApp, "bin", "activate"), "#!/bin/sh\n", 0666)
	symlinkAct := filepath.Join(tmpDir, "symlink_app", "bin", "activate")
	_ = os.Symlink(realApp, filepath.Join(tmpDir, "symlink_app"))

	// 4. Valid symlink at bin/activate pointing to writable target + duplicate directory symlink
	app4 := filepath.Join(tmpDir, "app_valid_link")
	createVenvWrapDir(t, filepath.Join(app4, "bin"), 0755)
	validTarget := filepath.Join(tmpDir, "target_activate.sh")
	createVenvWrapFile(t, validTarget, "#!/bin/sh\n", 0666)
	act4 := filepath.Join(app4, "bin", "activate")
	_ = os.Symlink(validTarget, act4)
	_ = os.Symlink(app4, filepath.Join(tmpDir, "z_dup_app4_link"))

	raw, err := ScanVirtualEnvsAndWrappers()
	if err != nil {
		t.Fatalf("ScanVirtualEnvsAndWrappers failed on symlinks: %v", err)
	}
	results := filterVenvWrapResults(raw, tmpDir)
	if len(results) != 2 {
		t.Fatalf("expected 2 findings (valid symlink activate + symlinked app), got %d: %+v", len(results), results)
	}
	if results[0].Path != act4 || results[1].Path != symlinkAct {
		t.Fatalf("unexpected symlink findings order/paths: got [%s, %s], want [%s, %s]", results[0].Path, results[1].Path, act4, symlinkAct)
	}
}

// testVenvWrapHostExecution verifies host execution with default search directories (T0.5.8).
func testVenvWrapHostExecution(t *testing.T) {
	results, err := ScanVirtualEnvsAndWrappers()
	if err != nil {
		t.Fatalf("ScanVirtualEnvsAndWrappers failed on host: %v", err)
	}
	for _, r := range results {
		if r.Path == "" || r.RiskLevel != "CRITICAL" || !r.IsDangerous || r.Reason == "" {
			t.Errorf("invalid host result structure: %+v", r)
		}
		if r.TargetType != "VirtualEnv" && r.TargetType != "SitePackages" && r.TargetType != "WrapperScript" {
			t.Errorf("unexpected TargetType on host result: %s", r.TargetType)
		}
	}
}

// testVenvWrapDACModes tests POSIX DAC evaluation logic across UserContext.CanWrite (T0.5.9).
func testVenvWrapDACModes(t *testing.T) {
	ctx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "dacuser",
		GIDs:     map[int]bool{1000: true, 2000: true},
	}

	// 1. Owner permissions check
	if !ctx.CanWrite(1000, 9999, 0700) || !ctx.CanWrite(1000, 9999, 0200) || !ctx.CanWrite(1000, 9999, 0644) {
		t.Errorf("expected CanWrite=true for owner write")
	}
	if ctx.CanWrite(1000, 9999, 0500) || ctx.CanWrite(1000, 9999, 0400) {
		t.Errorf("expected CanWrite=false for owner without S_IWUSR")
	}
	if ctx.CanWrite(1000, 9999, 0466) {
		t.Errorf("expected CanWrite=false when owner write is unset despite group/other write")
	}

	// 2. Group permissions check
	if !ctx.CanWrite(9999, 1000, 0020) || !ctx.CanWrite(9999, 2000, 0070) {
		t.Errorf("expected CanWrite=true for group write")
	}
	if ctx.CanWrite(9999, 1000, 0050) || ctx.CanWrite(9999, 2000, 0040) {
		t.Errorf("expected CanWrite=false for group without S_IWGRP")
	}
	if ctx.CanWrite(9999, 2000, 0407) {
		t.Errorf("expected CanWrite=false when group write is unset despite other write")
	}

	// 3. Other permissions check
	if !ctx.CanWrite(9999, 9999, 0002) || !ctx.CanWrite(9999, 9999, 0777) || !ctx.CanWrite(9999, 9999, 0666) {
		t.Errorf("expected CanWrite=true for other write")
	}
	if ctx.CanWrite(9999, 9999, 0755) || ctx.CanWrite(9999, 9999, 0644) {
		t.Errorf("expected CanWrite=false for other 0755/0644")
	}

	// 4. Root override and nil context
	rootCtx := &UserContext{UID: 0, GID: 0}
	if !rootCtx.CanWrite(9999, 9999, 0000) {
		t.Errorf("expected root CanWrite=true for mode 0000")
	}
	var nilCtx *UserContext
	if nilCtx.CanWrite(1000, 1000, 0777) {
		t.Errorf("expected nil context CanWrite=false")
	}
}

// testVenvWrapIsStatWritable tests isStatWritable behavior on mock FileInfo objects (T0.5.9).
func testVenvWrapIsStatWritable(t *testing.T) {
	ctx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "dacuser",
		GIDs:     map[int]bool{1000: true, 2000: true},
	}

	// 1. Missing Sys() returns false
	noSys := venvWrapMockFileInfo{mode: 0777, sys: nil}
	if isStatWritable(noSys, ctx) {
		t.Errorf("expected isStatWritable=false when Sys() is nil")
	}

	// 2. Owner file writable vs read-only
	ownerW := venvWrapMockFileInfo{mode: 0600, sys: &syscall.Stat_t{Uid: 1000, Gid: 9999}}
	if !isStatWritable(ownerW, ctx) {
		t.Errorf("expected isStatWritable=true for owner 0600")
	}
	ownerRO := venvWrapMockFileInfo{mode: 0400, sys: &syscall.Stat_t{Uid: 1000, Gid: 9999}}
	if isStatWritable(ownerRO, ctx) {
		t.Errorf("expected isStatWritable=false for owner 0400")
	}

	// 3. Group file writable vs read-only
	groupW := venvWrapMockFileInfo{mode: 0060, sys: &syscall.Stat_t{Uid: 9999, Gid: 2000}}
	if !isStatWritable(groupW, ctx) {
		t.Errorf("expected isStatWritable=true for group 0060")
	}
	groupRO := venvWrapMockFileInfo{mode: 0050, sys: &syscall.Stat_t{Uid: 9999, Gid: 2000}}
	if isStatWritable(groupRO, ctx) {
		t.Errorf("expected isStatWritable=false for group 0050")
	}

	// 4. Other file writable vs read-only
	otherW := venvWrapMockFileInfo{mode: 0002, sys: &syscall.Stat_t{Uid: 9999, Gid: 9999}}
	if !isStatWritable(otherW, ctx) {
		t.Errorf("expected isStatWritable=true for other 0002")
	}
	otherRO := venvWrapMockFileInfo{mode: 0004, sys: &syscall.Stat_t{Uid: 9999, Gid: 9999}}
	if isStatWritable(otherRO, ctx) {
		t.Errorf("expected isStatWritable=false for other 0004")
	}
}

// buildGoldenVenvWrapRecords constructs deterministic fixtures and runs ScanVirtualEnvsAndWrappers for T0.5.10.
func buildGoldenVenvWrapRecords(t *testing.T, tmpDir string) []VenvWrapResult {
	t.Helper()

	origDirs := venvSearchDirs
	venvSearchDirs = []string{tmpDir}
	t.Cleanup(func() {
		venvSearchDirs = origDirs
	})

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "goldenuser",
		GIDs:     map[int]bool{9999: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	// App 1: writable bin/activate, read-only site-packages
	createVenvWrapFile(t, filepath.Join(tmpDir, "app1", "bin", "activate"), "#!/bin/sh\n", 0666)
	createVenvWrapDir(t, filepath.Join(tmpDir, "app1", "lib", "python3.10", "site-packages"), 0555)

	// App 2: read-only bin/activate, writable site-packages
	createVenvWrapFile(t, filepath.Join(tmpDir, "app2", "bin", "activate"), "#!/bin/sh\n", 0444)
	createVenvWrapDir(t, filepath.Join(tmpDir, "app2", "lib", "python3.11", "site-packages"), 0777)

	// App 3: writable bin/activate, writable site-packages
	createVenvWrapFile(t, filepath.Join(tmpDir, "app3", "bin", "activate"), "#!/bin/sh\n", 0666)
	createVenvWrapDir(t, filepath.Join(tmpDir, "app3", "lib", "python3.12", "site-packages"), 0777)

	rawResults, err := ScanVirtualEnvsAndWrappers()
	if err != nil {
		t.Fatalf("ScanVirtualEnvsAndWrappers failed in golden builder: %v", err)
	}

	filtered := filterVenvWrapResults(rawResults, tmpDir)
	var records []VenvWrapResult
	for _, r := range filtered {
		records = append(records, normalizeVenvWrapResult(r, tmpDir))
	}
	return records
}

// testVenvWrapGoldenJSON validates normalized results against char_venv_wrap.json (T0.5.10).
func testVenvWrapGoldenJSON(t *testing.T) {
	tmpDir := t.TempDir()
	records := buildGoldenVenvWrapRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_venv_wrap.json")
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

// TestVirtualEnvsAndWrappers_T3_0_4_BuildResult validates buildVenvWrapResult across all target types (T3.0.4).
func TestVirtualEnvsAndWrappers_T3_0_4_BuildResult(t *testing.T) {
	tests := []struct {
		name            string
		targetType      string
		path            string
		wantReason      string
		wantExploitHint string
		wantRemediation string
	}{
		{
			name:            "WrapperScript",
			targetType:      "WrapperScript",
			path:            "/usr/local/bin/deploy.sh",
			wantReason:      "Wrapper executable '/usr/local/bin/deploy.sh' is writable by current user — if executed by root or admin users, grants code execution",
			wantExploitHint: "echo 'cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash' >> /usr/local/bin/deploy.sh",
			wantRemediation: "chown root:root /usr/local/bin/deploy.sh && chmod 0755 /usr/local/bin/deploy.sh",
		},
		{
			name:            "VirtualEnv",
			targetType:      "VirtualEnv",
			path:            "/opt/app/bin/activate",
			wantReason:      "Virtualenv activation script '/opt/app/bin/activate' is writable by current user",
			wantExploitHint: "echo '/tmp/payload.sh' >> /opt/app/bin/activate",
			wantRemediation: "chown root:root /opt/app/bin/activate && chmod 0644 /opt/app/bin/activate",
		},
		{
			name:            "SitePackages",
			targetType:      "SitePackages",
			path:            "/opt/app/lib/python3.11/site-packages",
			wantReason:      "Python site-packages directory '/opt/app/lib/python3.11/site-packages' is writable — poisoning packages executed by root services yields root execution",
			wantExploitHint: "Inject malicious payload into any module under /opt/app/lib/python3.11/site-packages",
			wantRemediation: "chown -R root:root /opt/app/lib/python3.11/site-packages && chmod -R 0755 /opt/app/lib/python3.11/site-packages",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := buildVenvWrapResult(tc.targetType, tc.path)
			if got.Path != tc.path || got.TargetType != tc.targetType || got.RiskLevel != "CRITICAL" || !got.IsDangerous {
				t.Fatalf("unexpected base fields: %+v", got)
			}
			if got.ComplianceTag != "CIS-Linux-5.4.4 / NIST-SI-7" {
				t.Errorf("unexpected ComplianceTag: %q", got.ComplianceTag)
			}
			if got.Reason != tc.wantReason {
				t.Errorf("Reason mismatch:\n got: %q\nwant: %q", got.Reason, tc.wantReason)
			}
			if got.ExploitHint != tc.wantExploitHint {
				t.Errorf("ExploitHint mismatch:\n got: %q\nwant: %q", got.ExploitHint, tc.wantExploitHint)
			}
			if got.Remediation != tc.wantRemediation {
				t.Errorf("Remediation mismatch:\n got: %q\nwant: %q", got.Remediation, tc.wantRemediation)
			}
		})
	}
}

// TestVirtualEnvsAndWrappers_T3_1_C2_Helpers directly tests decomposed venv/wrapper audit helpers (T3.1.C2).
func TestVirtualEnvsAndWrappers_T3_1_C2_Helpers(t *testing.T) {
	userCtx := &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "talariatest",
		GIDs:     map[int]bool{9999: true},
	}

	t.Run("auditWrapperDir", func(t *testing.T) {
		dir := t.TempDir()
		writableScript := filepath.Join(dir, "writable.sh")
		createVenvWrapFile(t, writableScript, "#!/bin/sh\n", 0777)
		createVenvWrapFile(t, filepath.Join(dir, "readonly.sh"), "#!/bin/sh\n", 0555)
		createVenvWrapDir(t, filepath.Join(dir, "subdir"), 0777)

		got := auditWrapperDir(dir, userCtx)
		if len(got) != 1 || got[0].TargetType != "WrapperScript" || got[0].Path != writableScript {
			t.Fatalf("expected 1 WrapperScript finding for %s, got %+v", writableScript, got)
		}

		if missing := auditWrapperDir(filepath.Join(dir, "missing"), userCtx); len(missing) != 0 {
			t.Errorf("expected 0 findings for missing wrapper dir, got %+v", missing)
		}
		if roCtx := auditWrapperDir(dir, nil); len(roCtx) != 0 {
			t.Errorf("expected 0 findings for nil userCtx, got %+v", roCtx)
		}
	})

	t.Run("auditVenvSitePackagesWithVisited", func(t *testing.T) {
		venvDir := t.TempDir()
		writableSP := filepath.Join(venvDir, "lib", "python3.11", "site-packages")
		writableDP := filepath.Join(venvDir, "lib", "python3.11", "dist-packages")
		writableLib64SP := filepath.Join(venvDir, "lib64", "python3.12", "site-packages")
		writableLib64DP := filepath.Join(venvDir, "lib64", "python3.12", "dist-packages")
		createVenvWrapDir(t, writableSP, 0777)
		createVenvWrapDir(t, writableDP, 0777)
		createVenvWrapDir(t, writableLib64SP, 0777)
		createVenvWrapDir(t, writableLib64DP, 0777)
		createVenvWrapDir(t, filepath.Join(venvDir, "lib", "python3.10", "site-packages"), 0555)
		createVenvWrapDir(t, filepath.Join(venvDir, "lib64", "python3.10", "site-packages"), 0555)
		createVenvWrapDir(t, filepath.Join(venvDir, "lib", "ruby3.2", "site-packages"), 0777)

		got := auditVenvSitePackagesWithVisited(venvDir, userCtx, make(map[dirVisitKey]bool), make(map[dirVisitKey]bool))
		if len(got) != 4 {
			t.Fatalf("expected 4 SitePackages findings, got %d: %+v", len(got), got)
		}
		wantPaths := []string{writableSP, writableDP, writableLib64SP, writableLib64DP}
		for i, want := range wantPaths {
			if got[i].TargetType != "SitePackages" || got[i].Path != want {
				t.Errorf("finding %d mismatch: got %+v, want path %s", i, got[i], want)
			}
		}

		// Symlinked lib64 -> lib must not duplicate findings
		dedupDir := t.TempDir()
		dedupSP := filepath.Join(dedupDir, "lib", "python3.11", "site-packages")
		createVenvWrapDir(t, dedupSP, 0777)
		_ = os.Symlink(filepath.Join(dedupDir, "lib"), filepath.Join(dedupDir, "lib64"))
		if gotDedup := auditVenvSitePackagesWithVisited(dedupDir, userCtx, make(map[dirVisitKey]bool), make(map[dirVisitKey]bool)); len(gotDedup) != 1 || gotDedup[0].Path != dedupSP {
			t.Errorf("expected 1 deduplicated finding for lib64->lib, got %+v", gotDedup)
		}

		// Standalone python*/site-packages and direct site-packages
		standaloneDir := t.TempDir()
		standalonePySP := filepath.Join(standaloneDir, "python3.11", "site-packages")
		standaloneDirect := filepath.Join(standaloneDir, "site-packages")
		createVenvWrapDir(t, standalonePySP, 0777)
		createVenvWrapDir(t, standaloneDirect, 0777)
		if gotStandalone := auditVenvSitePackagesWithVisited(standaloneDir, userCtx, make(map[dirVisitKey]bool), make(map[dirVisitKey]bool)); len(gotStandalone) != 2 {
			t.Errorf("expected 2 standalone SitePackages findings, got %+v", gotStandalone)
		}

		// Direct directory named site-packages
		directNamed := filepath.Join(t.TempDir(), "site-packages")
		createVenvWrapDir(t, directNamed, 0777)
		if gotNamed := auditVenvSitePackagesWithVisited(directNamed, userCtx, make(map[dirVisitKey]bool), make(map[dirVisitKey]bool)); len(gotNamed) != 1 || gotNamed[0].Path != directNamed {
			t.Errorf("expected 1 finding for direct site-packages dir, got %+v", gotNamed)
		}

		if missing := auditVenvSitePackagesWithVisited(filepath.Join(venvDir, "missing"), userCtx, make(map[dirVisitKey]bool), make(map[dirVisitKey]bool)); len(missing) != 0 {
			t.Errorf("expected 0 findings for missing lib dir, got %+v", missing)
		}
	})

	t.Run("auditVenvPathWithVisited", func(t *testing.T) {
		root := t.TempDir()

		// Writable activate + writable site-packages
		vulnVenv := filepath.Join(root, "vuln")
		actPath := filepath.Join(vulnVenv, "bin", "activate")
		spPath := filepath.Join(vulnVenv, "lib", "python3.11", "site-packages")
		createVenvWrapFile(t, actPath, "#!/bin/sh\n", 0666)
		createVenvWrapDir(t, spPath, 0777)

		got := auditVenvPathWithVisited(vulnVenv, userCtx, make(map[dirVisitKey]bool), make(map[dirVisitKey]bool))
		if len(got) != 2 || got[0].TargetType != "VirtualEnv" || got[0].Path != actPath || got[1].TargetType != "SitePackages" || got[1].Path != spPath {
			t.Fatalf("expected [VirtualEnv, SitePackages], got %+v", got)
		}

		// Standalone directory without bin/activate with writable site-packages -> detected
		nonVenv := filepath.Join(root, "non_venv")
		nonVenvSP := filepath.Join(nonVenv, "lib", "python3.11", "site-packages")
		createVenvWrapDir(t, nonVenvSP, 0777)
		gotNon := auditVenvPathWithVisited(nonVenv, userCtx, make(map[dirVisitKey]bool), make(map[dirVisitKey]bool))
		if len(gotNon) != 1 || gotNon[0].TargetType != "SitePackages" || gotNon[0].Path != nonVenvSP {
			t.Errorf("expected 1 SitePackages finding without bin/activate, got %+v", gotNon)
		}

		// Non-python writable directory without bin/activate -> ignored
		nonPyDir := filepath.Join(root, "non_py")
		createVenvWrapDir(t, filepath.Join(nonPyDir, "lib", "ruby3.0", "site-packages"), 0777)
		if gotNonPy := auditVenvPathWithVisited(nonPyDir, userCtx, make(map[dirVisitKey]bool), make(map[dirVisitKey]bool)); len(gotNonPy) != 0 {
			t.Errorf("expected 0 findings for non-python dir, got %+v", gotNonPy)
		}

		// Benign read-only negative control
		benignVenv := filepath.Join(root, "benign")
		createVenvWrapFile(t, filepath.Join(benignVenv, "bin", "activate"), "#!/bin/sh\n", 0444)
		createVenvWrapDir(t, filepath.Join(benignVenv, "lib", "python3.11", "site-packages"), 0555)
		if gotBenign := auditVenvPathWithVisited(benignVenv, userCtx, make(map[dirVisitKey]bool), make(map[dirVisitKey]bool)); len(gotBenign) != 0 {
			t.Errorf("expected 0 findings for read-only venv, got %+v", gotBenign)
		}

		// Missing path
		if gotMissing := auditVenvPathWithVisited(filepath.Join(root, "missing"), userCtx, make(map[dirVisitKey]bool), make(map[dirVisitKey]bool)); len(gotMissing) != 0 {
			t.Errorf("expected 0 findings for missing venv path, got %+v", gotMissing)
		}
	})

	t.Run("auditVenvBaseDir", func(t *testing.T) {
		base := t.TempDir()

		// Writable bin/activate only
		app1 := filepath.Join(base, "app1")
		act1 := filepath.Join(app1, "bin", "activate")
		createVenvWrapFile(t, act1, "#!/bin/sh\n", 0666)
		createVenvWrapDir(t, filepath.Join(app1, "lib", "python3.11", "site-packages"), 0555)

		// Standalone site-packages without bin/activate -> detected; stray file and non-python dir -> ignored
		standaloneSP := filepath.Join(base, "not_a_venv", "lib", "python3.11", "site-packages")
		createVenvWrapDir(t, standaloneSP, 0777)
		createVenvWrapDir(t, filepath.Join(base, "not_python", "lib", "node_modules"), 0777)
		createVenvWrapFile(t, filepath.Join(base, "stray_file.txt"), "data", 0666)

		// Benign read-only venv
		appRO := filepath.Join(base, "app_ro")
		createVenvWrapFile(t, filepath.Join(appRO, "bin", "activate"), "#!/bin/sh\n", 0444)
		createVenvWrapDir(t, filepath.Join(appRO, "lib", "python3.11", "site-packages"), 0555)

		got := auditVenvBaseDir(base, userCtx)
		if len(got) != 2 || got[0].TargetType != "VirtualEnv" || got[0].Path != act1 || got[1].TargetType != "SitePackages" || got[1].Path != standaloneSP {
			t.Fatalf("expected [VirtualEnv(%s), SitePackages(%s)], got %+v", act1, standaloneSP, got)
		}

		if gotMissing := auditVenvBaseDir(filepath.Join(base, "missing"), userCtx); len(gotMissing) != 0 {
			t.Errorf("expected 0 findings for missing base dir, got %+v", gotMissing)
		}
	})
}

// TestVirtualEnvsAndWrappers_ParameterizedInternal tests scanVirtualEnvsAndWrappersInternal with synthetic wrapper and venv dirs.
func TestVirtualEnvsAndWrappers_ParameterizedInternal(t *testing.T) {
	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "talariatest",
		GIDs:     map[int]bool{9999: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	wrapperDir := t.TempDir()
	wrapperScript := filepath.Join(wrapperDir, "deploy.sh")
	createVenvWrapFile(t, wrapperScript, "#!/bin/sh\n", 0777)
	createVenvWrapFile(t, filepath.Join(wrapperDir, "safe.sh"), "#!/bin/sh\n", 0755)
	wrapperSymlink := filepath.Join(t.TempDir(), "sbin_link")
	_ = os.Symlink(wrapperDir, wrapperSymlink)

	venvBase := t.TempDir()
	spLib64 := filepath.Join(venvBase, "svc", "lib64", "python3.11", "site-packages")
	createVenvWrapDir(t, spLib64, 0777)
	venvSymlink := filepath.Join(t.TempDir(), "venv_link")
	_ = os.Symlink(venvBase, venvSymlink)

	results, err := scanVirtualEnvsAndWrappersInternal(
		[]string{wrapperDir, wrapperSymlink, filepath.Join(wrapperDir, "missing")},
		[]string{venvBase, venvSymlink, filepath.Join(venvBase, "missing")},
	)
	if err != nil {
		t.Fatalf("scanVirtualEnvsAndWrappersInternal failed: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 deduplicated findings, got %d: %+v", len(results), results)
	}
	if results[0].TargetType != "WrapperScript" || results[0].Path != wrapperScript {
		t.Errorf("unexpected wrapper finding: %+v", results[0])
	}
	if results[1].TargetType != "SitePackages" || results[1].Path != spLib64 {
		t.Errorf("unexpected site-packages finding: %+v", results[1])
	}

	cachedUserCtx = nil
	if nilRes, err := scanVirtualEnvsAndWrappersInternal([]string{wrapperDir}, []string{venvBase}); err != nil || len(nilRes) != 0 {
		t.Errorf("expected 0 results for nil UserContext, got err=%v res=%+v", err, nilRes)
	}
}

// TestVirtualEnvsAndWrappers_DepthAndNestedSitePackages verifies depth-2/3 recursive venv discovery and pruning boundaries.
func TestVirtualEnvsAndWrappers_DepthAndNestedSitePackages(t *testing.T) {
	t.Run("Positive_Depth2And3Nested", func(t *testing.T) {
		tmpDir := setupVenvWrapTestEnvironment(t)

		// Depth-2 venv bin/activate: <base>/venvs/app/bin/activate
		depth2Act := filepath.Join(tmpDir, "venvs", "app", "bin", "activate")
		createVenvWrapFile(t, depth2Act, "#!/bin/sh\n", 0666)
		createVenvWrapDir(t, filepath.Join(tmpDir, "venvs", "app", "lib", "python3.12", "site-packages"), 0555)

		// Depth-2 symlinked venv: <base>/venvs/app-link -> external venv
		extApp := filepath.Join(t.TempDir(), "ext_app")
		createVenvWrapFile(t, filepath.Join(extApp, "bin", "activate"), "#!/bin/sh\n", 0666)
		depth2Link := filepath.Join(tmpDir, "venvs", "app-link")
		if err := os.Symlink(extApp, depth2Link); err != nil {
			t.Fatalf("failed to create symlink %s: %v", depth2Link, err)
		}
		depth2LinkAct := filepath.Join(depth2Link, "bin", "activate")

		// Depth-2 lib64 site-packages: <base>/venvs/app_lib64/lib64/python3.12/site-packages
		depth2Lib64SP := filepath.Join(tmpDir, "venvs", "app_lib64", "lib64", "python3.12", "site-packages")
		createVenvWrapFile(t, filepath.Join(tmpDir, "venvs", "app_lib64", "bin", "activate"), "#!/bin/sh\n", 0444)
		createVenvWrapDir(t, depth2Lib64SP, 0777)

		// Depth-2 standalone site-packages: <base>/pylab/standalone/site-packages (must not duplicate at depth 3)
		depth2StandaloneSP := filepath.Join(tmpDir, "pylab", "standalone", "site-packages")
		createVenvWrapDir(t, depth2StandaloneSP, 0777)

		// Depth-3 venv bin/activate: <base>/org/team/svc/bin/activate
		depth3Act := filepath.Join(tmpDir, "org", "team", "svc", "bin", "activate")
		createVenvWrapFile(t, depth3Act, "#!/bin/sh\n", 0666)

		raw, err := ScanVirtualEnvsAndWrappers()
		if err != nil {
			t.Fatalf("ScanVirtualEnvsAndWrappers failed: %v", err)
		}
		results := filterVenvWrapResults(raw, tmpDir)

		want := map[string]string{
			depth2Act:          "VirtualEnv",
			depth2LinkAct:      "VirtualEnv",
			depth2Lib64SP:      "SitePackages",
			depth2StandaloneSP: "SitePackages",
			depth3Act:          "VirtualEnv",
		}
		if len(results) != len(want) {
			t.Fatalf("expected %d findings, got %d: %+v", len(want), len(results), results)
		}
		seen := make(map[string]bool, len(results))
		for _, r := range results {
			wantType, ok := want[r.Path]
			if !ok {
				t.Errorf("unexpected finding: %+v", r)
				continue
			}
			if r.TargetType != wantType {
				t.Errorf("finding %s TargetType = %s, want %s", r.Path, r.TargetType, wantType)
			}
			if seen[r.Path] {
				t.Errorf("duplicate finding for %s", r.Path)
			}
			seen[r.Path] = true
		}
	})

	t.Run("Negative_DepthCapPrunedReadOnlyAndLoops", func(t *testing.T) {
		tmpDir := setupVenvWrapTestEnvironment(t)

		// 1. Depth-4 beyond maxVenvWalkDepth (3)
		createVenvWrapFile(t, filepath.Join(tmpDir, "l1", "l2", "l3", "app_depth4", "bin", "activate"), "#!/bin/sh\n", 0666)
		createVenvWrapDir(t, filepath.Join(tmpDir, "l1", "l2", "l3", "app_depth4", "lib64", "python3.12", "site-packages"), 0777)

		// 2. Pruned subtrees (node_modules, .git, __pycache__, .cache, vendor, .svn)
		for _, pruned := range []string{"node_modules", ".git", "__pycache__", ".cache", "vendor", ".svn"} {
			createVenvWrapFile(t, filepath.Join(tmpDir, "proj", pruned, "bin", "activate"), "#!/bin/sh\n", 0666)
			createVenvWrapDir(t, filepath.Join(tmpDir, "proj", pruned, "site-packages"), 0777)
			createVenvWrapFile(t, filepath.Join(tmpDir, pruned, "app", "bin", "activate"), "#!/bin/sh\n", 0666)
		}

		// 3. Read-only depth-2 venvs and standalone site-packages
		createVenvWrapFile(t, filepath.Join(tmpDir, "venvs", "ro_app", "bin", "activate"), "#!/bin/sh\n", 0444)
		createVenvWrapDir(t, filepath.Join(tmpDir, "venvs", "ro_app", "lib64", "python3.12", "site-packages"), 0555)
		createVenvWrapDir(t, filepath.Join(tmpDir, "pylab", "ro_standalone", "site-packages"), 0555)

		// 4. Symlink loops across depths and duplicate symlink to read-only depth-2 venv
		nested := filepath.Join(tmpDir, "nested")
		createVenvWrapDir(t, nested, 0755)
		_ = os.Symlink(tmpDir, filepath.Join(nested, "loop_to_base"))
		_ = os.Symlink(nested, filepath.Join(nested, "loop_to_parent"))
		_ = os.Symlink(filepath.Join(nested, "loop_b"), filepath.Join(nested, "loop_a"))
		_ = os.Symlink(filepath.Join(nested, "loop_a"), filepath.Join(nested, "loop_b"))
		_ = os.Symlink(filepath.Join(tmpDir, "venvs", "ro_app"), filepath.Join(tmpDir, "venvs", "ro_app_dup_link"))

		// 5. Recursion stops at bin/activate and site-packages roots
		createVenvWrapFile(t, filepath.Join(tmpDir, "venvs", "outer_venv", "bin", "activate"), "#!/bin/sh\n", 0444)
		createVenvWrapDir(t, filepath.Join(tmpDir, "venvs", "outer_venv", "inner", "site-packages"), 0777)
		createVenvWrapDir(t, filepath.Join(tmpDir, "site-packages", "nested_pkg", "site-packages"), 0777)
		chmodVenvWrapPath(t, filepath.Join(tmpDir, "site-packages"), 0555)

		raw, err := ScanVirtualEnvsAndWrappers()
		if err != nil {
			t.Fatalf("ScanVirtualEnvsAndWrappers failed: %v", err)
		}
		if results := filterVenvWrapResults(raw, tmpDir); len(results) != 0 {
			t.Fatalf("expected 0 findings for negative depth/prune/loop boundaries, got %d: %+v", len(results), results)
		}
	})
}
