package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSystemdEnvFiles executes characterization tests for scanners/env_file.go (M11 Wave 2).
func TestSystemdEnvFiles(t *testing.T) {
	t.Run("T0.5.1_Positive", testEnvFilePositive)
	t.Run("T0.5.2_NegativeBoundary", testEnvFileNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testEnvFileEmptyMissing)
	t.Run("T0.5.4_Malformed", testEnvFileMalformed)
	t.Run("T0.5.5_LongLine", testEnvFileLongLine)
	t.Run("T0.5.6_PermissionDenied", testEnvFilePermissionDenied)
	t.Run("T0.5.7_Symlinks", testEnvFileSymlinks)
	t.Run("T0.5.8_HostExecution", testEnvFileHostExecution)
	t.Run("T0.5.9_DACAndEtcDefaultBranch", testEnvFileDACAndEtcDefault)
	t.Run("T0.5.10_GoldenJSON", testEnvFileGoldenJSON)
}

// setupEnvFileTestEnvironment creates a temporary directory, overrides systemdServiceDirs,
// and sets a synthetic cachedUserCtx (UID 9999, GID 9999) for deterministic DAC checks.
func setupEnvFileTestEnvironment(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	origDirs := systemdServiceDirs
	systemdServiceDirs = []string{filepath.Join(tmpDir, "system")}
	t.Cleanup(func() {
		systemdServiceDirs = origDirs
	})

	createEnvFileTestDir(t, systemdServiceDirs[0], 0755)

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

// createEnvFileTestDir creates a directory with requested mode and registers cleanup.
func createEnvFileTestDir(t *testing.T, path string, mode os.FileMode) {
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

// createEnvFileTestFile writes content to a file with requested mode and registers cleanup.
func createEnvFileTestFile(t *testing.T, path string, content string, mode os.FileMode) {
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

// normalizeEnvFileResult replaces dynamic temp directory paths with <TMPDIR>.
func normalizeEnvFileResult(r EnvFileResult, tmpDir string) EnvFileResult {
	norm := r
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.ServiceFile = strings.ReplaceAll(norm.ServiceFile, td, "<TMPDIR>")
		norm.EnvFilePath = strings.ReplaceAll(norm.EnvFilePath, td, "<TMPDIR>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TMPDIR>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TMPDIR>")
	}
	return norm
}

// testEnvFilePositive tests T0.5.1 detection of writable EnvironmentFiles across injection types.
func testEnvFilePositive(t *testing.T) {
	tmpDir := setupEnvFileTestEnvironment(t)
	t.Run("PreloadPrecedence", func(t *testing.T) {
		subtestEnvFilePositivePreload(t, tmpDir)
	})
	t.Run("DashPrefixAndCaseInsensitivePATH", func(t *testing.T) {
		subtestEnvFilePositivePath(t, tmpDir)
	})
	t.Run("CaseInsensitiveDirectiveAndGeneric", func(t *testing.T) {
		subtestEnvFilePositiveGeneric(t, tmpDir)
	})
	t.Run("MultipleFilesAndDeduplication", func(t *testing.T) {
		subtestEnvFilePositiveDeduplication(t, tmpDir)
	})
}

// subtestEnvFilePositivePreload verifies LD_PRELOAD injection and precedence over PATH.
func subtestEnvFilePositivePreload(t *testing.T, tmpDir string) {
	envPath := filepath.Join(tmpDir, "env", "preload.env")
	createEnvFileTestFile(t, envPath, "PATH=/usr/bin\nLD_PRELOAD=/opt/lib.so\n", 0666)

	serviceContent := fmt.Sprintf("[Service]\nEnvironmentFile=%s\n", envPath)
	serviceFile := filepath.Join(systemdServiceDirs[0], "custom-app.service")
	createEnvFileTestFile(t, serviceFile, serviceContent, 0644)

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d: %+v", len(results), results)
	}

	r := results[0]
	if r.ServiceName != "custom-app" {
		t.Errorf("expected ServiceName 'custom-app', got %q", r.ServiceName)
	}
	if r.InjectionType != "LD_PRELOAD" {
		t.Errorf("expected InjectionType 'LD_PRELOAD', got %q", r.InjectionType)
	}
	if r.RiskLevel != "CRITICAL" || !r.IsWritable {
		t.Errorf("expected CRITICAL writable finding, got risk=%s writable=%v", r.RiskLevel, r.IsWritable)
	}
	if r.ComplianceTag != "CIS-Linux-5.1.9 / NIST-CM-6" {
		t.Errorf("expected CIS tag 'CIS-Linux-5.1.9 / NIST-CM-6', got %q", r.ComplianceTag)
	}
}

// subtestEnvFilePositivePath tests dash-prefix stripping and case-insensitive PATH= parsing.
func subtestEnvFilePositivePath(t *testing.T, tmpDir string) {
	envPath := filepath.Join(tmpDir, "env", "path.env")
	createEnvFileTestFile(t, envPath, "path=/usr/local/bin:/usr/bin\nFOO=bar\n", 0666)

	serviceContent := fmt.Sprintf("[Service]\nEnvironmentFile=-%s\n", envPath)
	serviceFile := filepath.Join(systemdServiceDirs[0], "path-app.service")
	createEnvFileTestFile(t, serviceFile, serviceContent, 0644)

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed: %v", err)
	}
	var found *EnvFileResult
	for i := range results {
		if results[i].ServiceName == "path-app" {
			found = &results[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("path-app finding not found in results: %+v", results)
	}
	if found.InjectionType != "PATH" {
		t.Errorf("expected InjectionType 'PATH', got %q", found.InjectionType)
	}
	if found.EnvFilePath != envPath {
		t.Errorf("expected EnvFilePath %q, got %q", envPath, found.EnvFilePath)
	}
}

// subtestEnvFilePositiveGeneric tests lowercase directive and generic variable fallback.
func subtestEnvFilePositiveGeneric(t *testing.T, tmpDir string) {
	envPath := filepath.Join(tmpDir, "env", "generic.env")
	createEnvFileTestFile(t, envPath, "PORT=8080\nDEBUG=true\n", 0666)

	serviceContent := fmt.Sprintf("[Service]\nenvironmentfile=%s\n", envPath)
	serviceFile := filepath.Join(systemdServiceDirs[0], "generic-app.service")
	createEnvFileTestFile(t, serviceFile, serviceContent, 0644)

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed: %v", err)
	}
	var found *EnvFileResult
	for i := range results {
		if results[i].ServiceName == "generic-app" {
			found = &results[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("generic-app finding not found in results: %+v", results)
	}
	if found.InjectionType != "GENERIC" {
		t.Errorf("expected InjectionType 'GENERIC', got %q", found.InjectionType)
	}
}

// subtestEnvFilePositiveDeduplication tests multiple files and duplicate line deduplication.
func subtestEnvFilePositiveDeduplication(t *testing.T, tmpDir string) {
	env1 := filepath.Join(tmpDir, "env", "dedup1.env")
	env2 := filepath.Join(tmpDir, "env", "dedup2.env")
	createEnvFileTestFile(t, env1, "APP_ENV=prod\n", 0666)
	createEnvFileTestFile(t, env2, "APP_PORT=9000\n", 0666)

	serviceContent := fmt.Sprintf(
		"[Service]\nEnvironmentFile=%s\nEnvironmentFile=%s\nEnvironmentFile=%s\n",
		env1, env2, env1,
	)
	serviceFile := filepath.Join(systemdServiceDirs[0], "multi-dedup.service")
	createEnvFileTestFile(t, serviceFile, serviceContent, 0644)

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed: %v", err)
	}
	count := 0
	for _, r := range results {
		if r.ServiceName == "multi-dedup" {
			count++
		}
	}
	if count != 2 {
		t.Errorf("expected exactly 2 deduplicated findings for multi-dedup, got %d", count)
	}
}

// testEnvFileNegativeBoundary tests T0.5.2 boundary conditions and false-positive prevention.
func testEnvFileNegativeBoundary(t *testing.T) {
	tmpDir := setupEnvFileTestEnvironment(t)
	t.Run("ScanBoundaries", func(t *testing.T) {
		subtestEnvFileNegativeScan(t, tmpDir)
	})
	t.Run("ExtractBoundaries", func(t *testing.T) {
		subtestEnvFileNegativeExtract(t, tmpDir)
	})
	t.Run("ClassifyBoundaries", func(t *testing.T) {
		subtestEnvFileNegativeClassify(t, tmpDir)
	})
}

// subtestEnvFileNegativeScan tests read-only env files, non-existent files, and non-service entries.
func subtestEnvFileNegativeScan(t *testing.T, tmpDir string) {
	roEnv := filepath.Join(tmpDir, "env", "readonly.env")
	createEnvFileTestFile(t, roEnv, "LD_PRELOAD=/opt/lib.so\n", 0444)

	roService := filepath.Join(systemdServiceDirs[0], "readonly.service")
	createEnvFileTestFile(t, roService, "[Service]\nEnvironmentFile="+roEnv+"\n", 0644)

	missingService := filepath.Join(systemdServiceDirs[0], "missing.service")
	missingEnv := filepath.Join(tmpDir, "env", "nonexistent.env")
	createEnvFileTestFile(t, missingService, "[Service]\nEnvironmentFile=-"+missingEnv+"\n", 0644)

	writableEnv := filepath.Join(tmpDir, "env", "ignored.env")
	createEnvFileTestFile(t, writableEnv, "LD_PRELOAD=/opt/lib.so\n", 0666)

	createEnvFileTestFile(t, filepath.Join(systemdServiceDirs[0], "app.socket"), "[Socket]\nEnvironmentFile="+writableEnv+"\n", 0644)
	createEnvFileTestFile(t, filepath.Join(systemdServiceDirs[0], "app.timer"), "[Timer]\nEnvironmentFile="+writableEnv+"\n", 0644)
	createEnvFileTestFile(t, filepath.Join(systemdServiceDirs[0], "app.service.bak"), "[Service]\nEnvironmentFile="+writableEnv+"\n", 0644)
	createEnvFileTestDir(t, filepath.Join(systemdServiceDirs[0], "nested.service"), 0755)

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for negative boundaries, got %d: %+v", len(results), results)
	}
}

// subtestEnvFileNegativeExtract tests comments, specifiers, and relative paths in extractEnvironmentFiles.
func subtestEnvFileNegativeExtract(t *testing.T, tmpDir string) {
	content := strings.Join([]string{
		"# EnvironmentFile=/etc/commented1.env",
		"; EnvironmentFile=/etc/commented2.env",
		"EnvironmentFile=/etc/%i.env",
		"EnvironmentFile=-%n.conf",
		"EnvironmentFile=/etc/%u/env",
		"EnvironmentFile=relative/path.env",
		"EnvironmentFile=-relative/path2.env",
	}, "\n")

	serviceFile := filepath.Join(tmpDir, "comments_specifiers.service")
	createEnvFileTestFile(t, serviceFile, content, 0644)

	paths := extractEnvironmentFiles(serviceFile)
	if len(paths) != 0 {
		t.Errorf("expected 0 extracted paths for comments/specifiers/relative, got %v", paths)
	}
}

// subtestEnvFileNegativeClassify tests commented variables inside env files.
func subtestEnvFileNegativeClassify(t *testing.T, tmpDir string) {
	envPath := filepath.Join(tmpDir, "env", "commented_vars.env")
	createEnvFileTestFile(t, envPath, "# LD_PRELOAD=/evil.so\n# PATH=/tmp\nSAFE_VAR=1\n", 0666)

	inj := classifyEnvFile(envPath)
	if inj != "GENERIC" {
		t.Errorf("expected GENERIC for commented variables, got %q", inj)
	}
}

// testEnvFileEmptyMissing tests T0.5.3 empty directories, missing paths, and blank values.
func testEnvFileEmptyMissing(t *testing.T) {
	origDirs := systemdServiceDirs
	systemdServiceDirs = []string{"/nonexistent/talaria/dir1", "/nonexistent/talaria/dir2"}
	t.Cleanup(func() { systemdServiceDirs = origDirs })

	res, err := ScanSystemdEnvFiles()
	if err != nil || len(res) != 0 {
		t.Fatalf("expected nil/empty slice and nil err for missing dirs, got res=%v err=%v", res, err)
	}

	_ = setupEnvFileTestEnvironment(t)

	emptySvc := filepath.Join(systemdServiceDirs[0], "empty.service")
	createEnvFileTestFile(t, emptySvc, "", 0644)

	blankSvc := filepath.Join(systemdServiceDirs[0], "blank.service")
	createEnvFileTestFile(t, blankSvc, "[Service]\nEnvironmentFile=\nEnvironmentFile=   \nEnvironmentFile=-\n", 0644)

	res, err = ScanSystemdEnvFiles()
	if err != nil || len(res) != 0 {
		t.Fatalf("expected 0 findings for empty/blank services, got res=%v err=%v", res, err)
	}

	if paths := extractEnvironmentFiles("/nonexistent/file.service"); paths != nil {
		t.Errorf("expected nil paths for non-existent service file, got %v", paths)
	}
}

// testEnvFileMalformed tests T0.5.4 malformed files, CRLF, binary bytes, and parser quirks.
func testEnvFileMalformed(t *testing.T) {
	tmpDir := setupEnvFileTestEnvironment(t)
	t.Run("MalformedFiles", func(t *testing.T) {
		subtestEnvFileMalformedFiles(t, tmpDir)
	})
	t.Run("ParserQuirks", func(t *testing.T) {
		subtestEnvFileMalformedQuirks(t, tmpDir)
	})
}

// subtestEnvFileMalformedFiles tests binary garbage and CRLF endings in service and env files.
func subtestEnvFileMalformedFiles(t *testing.T, tmpDir string) {
	envPath := filepath.Join(tmpDir, "env", "crlf.env")
	createEnvFileTestFile(t, envPath, "\x00\xff\xfe\r\nLD_PRELOAD=/opt/lib.so\r\n", 0666)

	serviceContent := fmt.Sprintf("\x00\xff\xfe\r\n[Service]\r\nEnvironmentFile=%s\r\n", envPath)
	serviceFile := filepath.Join(systemdServiceDirs[0], "crlf.service")
	createEnvFileTestFile(t, serviceFile, serviceContent, 0644)

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed on CRLF/binary: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding for CRLF/binary service, got %d: %+v", len(results), results)
	}
	if results[0].InjectionType != "LD_PRELOAD" {
		t.Errorf("expected LD_PRELOAD, got %q", results[0].InjectionType)
	}
}

// subtestEnvFileMalformedQuirks characterizes export prefix, semicolon comments, and space before =.
func subtestEnvFileMalformedQuirks(t *testing.T, tmpDir string) {
	envExport := filepath.Join(tmpDir, "env", "export.env")
	createEnvFileTestFile(t, envExport, "export LD_PRELOAD=/opt/lib.so\n", 0666)
	if inj := classifyEnvFile(envExport); inj != "GENERIC" {
		t.Errorf("expected 'export LD_PRELOAD=' to classify as GENERIC, got %q", inj)
	}

	envSemi := filepath.Join(tmpDir, "env", "semi.env")
	createEnvFileTestFile(t, envSemi, "; LD_PRELOAD=/opt/lib.so\n", 0666)
	if inj := classifyEnvFile(envSemi); inj != "GENERIC" {
		t.Errorf("expected '; LD_PRELOAD=' to classify as GENERIC, got %q", inj)
	}

	serviceSpace := filepath.Join(tmpDir, "spaces.service")
	createEnvFileTestFile(t, serviceSpace, "EnvironmentFile = /etc/valid.env\n", 0644)
	if paths := extractEnvironmentFiles(serviceSpace); len(paths) != 0 {
		t.Errorf("expected 'EnvironmentFile = ' with space before = to be ignored, got %v", paths)
	}
}

// testEnvFileLongLine tests T0.5.5 handling of lines exceeding default 64 KiB buffer.
func testEnvFileLongLine(t *testing.T) {
	tmpDir := setupEnvFileTestEnvironment(t)

	envPath := filepath.Join(tmpDir, "env", "oversized.env")
	longComment := "# " + strings.Repeat("A", 70000) + "\n"
	createEnvFileTestFile(t, envPath, longComment+"LD_PRELOAD=/opt/pwn.so\n", 0666)

	serviceContent := "# " + strings.Repeat("B", 70000) + "\n" +
		fmt.Sprintf("[Service]\nEnvironmentFile=%s\n", envPath)
	serviceFile := filepath.Join(systemdServiceDirs[0], "oversized.service")
	createEnvFileTestFile(t, serviceFile, serviceContent, 0644)

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed on oversized line: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding on oversized line, got %d: %+v", len(results), results)
	}
	if results[0].InjectionType != "LD_PRELOAD" {
		t.Errorf("expected LD_PRELOAD on oversized line, got %q", results[0].InjectionType)
	}
}

// testEnvFilePermissionDenied tests T0.5.6 unreadable service and write-only env files.
func testEnvFilePermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping DAC 0000/0200 permission-denied tests when executing as root")
	}

	tmpDir := setupEnvFileTestEnvironment(t)

	unreadableSvc := filepath.Join(systemdServiceDirs[0], "unreadable.service")
	createEnvFileTestFile(t, unreadableSvc, "[Service]\nEnvironmentFile=/etc/foo\n", 0000)

	writeOnlyEnv := filepath.Join(tmpDir, "env", "writeonly.env")
	createEnvFileTestFile(t, writeOnlyEnv, "LD_PRELOAD=/opt/lib.so\n", 0200)

	writeOnlySvc := filepath.Join(systemdServiceDirs[0], "writeonly.service")
	createEnvFileTestFile(t, writeOnlySvc, fmt.Sprintf("[Service]\nEnvironmentFile=%s\n", writeOnlyEnv), 0644)

	cachedUserCtx.UID = os.Getuid()
	cachedUserCtx.GID = os.Getgid()

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected exactly 1 finding for write-only env file, got %d: %+v", len(results), results)
	}
	r := results[0]
	if r.ServiceName != "writeonly" || r.InjectionType != "GENERIC" {
		t.Errorf("expected write-only file to yield GENERIC injection finding, got service=%s inj=%s", r.ServiceName, r.InjectionType)
	}
}

// testEnvFileSymlinks tests T0.5.7 valid, dangling, and circular symlink handling.
func testEnvFileSymlinks(t *testing.T) {
	tmpDir := setupEnvFileTestEnvironment(t)
	t.Run("ValidSymlinks", func(t *testing.T) {
		subtestEnvFileSymlinksValid(t, tmpDir)
	})
	t.Run("DanglingAndCircularSymlinks", func(t *testing.T) {
		subtestEnvFileSymlinksDanglingCircular(t, tmpDir)
	})
}

// subtestEnvFileSymlinksValid tests valid symlinks for both service units and env files.
func subtestEnvFileSymlinksValid(t *testing.T, tmpDir string) {
	realEnv := filepath.Join(tmpDir, "env", "real.env")
	createEnvFileTestFile(t, realEnv, "LD_PRELOAD=/opt/lib.so\n", 0666)

	symlinkEnv := filepath.Join(tmpDir, "env", "symlink.env")
	if err := os.Symlink(realEnv, symlinkEnv); err != nil {
		t.Fatalf("failed to create env symlink: %v", err)
	}

	realSvc := filepath.Join(tmpDir, "real.service")
	createEnvFileTestFile(t, realSvc, fmt.Sprintf("[Service]\nEnvironmentFile=%s\n", symlinkEnv), 0644)

	symlinkSvc := filepath.Join(systemdServiceDirs[0], "symlink-app.service")
	if err := os.Symlink(realSvc, symlinkSvc); err != nil {
		t.Fatalf("failed to create service symlink: %v", err)
	}

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed on valid symlinks: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding on valid symlinks, got %d: %+v", len(results), results)
	}
	if results[0].InjectionType != "LD_PRELOAD" {
		t.Errorf("expected LD_PRELOAD on valid symlinks, got %q", results[0].InjectionType)
	}
}

// subtestEnvFileSymlinksDanglingCircular tests dangling and circular symlink safety.
func subtestEnvFileSymlinksDanglingCircular(t *testing.T, tmpDir string) {
	danglingEnv := filepath.Join(tmpDir, "env", "dangling.env")
	_ = os.Symlink(filepath.Join(tmpDir, "env", "nonexistent_target.env"), danglingEnv)
	danglingSvc := filepath.Join(systemdServiceDirs[0], "dangling.service")
	createEnvFileTestFile(t, danglingSvc, fmt.Sprintf("[Service]\nEnvironmentFile=%s\n", danglingEnv), 0644)

	loopA := filepath.Join(tmpDir, "env", "loop_a.env")
	loopB := filepath.Join(tmpDir, "env", "loop_b.env")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)
	loopSvc := filepath.Join(systemdServiceDirs[0], "loop.service")
	createEnvFileTestFile(t, loopSvc, fmt.Sprintf("[Service]\nEnvironmentFile=%s\n", loopA), 0644)

	circSvc := filepath.Join(systemdServiceDirs[0], "circ.service")
	_ = os.Symlink(circSvc, circSvc)

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed on dangling/circular symlinks: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for dangling/circular symlinks, got %d: %+v", len(results), results)
	}
}

// testEnvFileHostExecution tests T0.5.8 smoke scan on default system search paths.
func testEnvFileHostExecution(t *testing.T) {
	origDirs := systemdServiceDirs
	systemdServiceDirs = []string{
		"/etc/systemd/system",
		"/lib/systemd/system",
		"/usr/lib/systemd/system",
	}
	t.Cleanup(func() { systemdServiceDirs = origDirs })

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = nil
	t.Cleanup(func() { cachedUserCtx = origCtx })

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed on host: %v", err)
	}
	t.Logf("host ScanSystemdEnvFiles completed with %d findings", len(results))
}

// testEnvFileDACAndEtcDefault tests T0.5.9 POSIX DAC logic, reason builder, and /etc/default/ branches.
func testEnvFileDACAndEtcDefault(t *testing.T) {
	t.Run("DACModes", subtestEnvFileDACModes)
	t.Run("ReasonBuilder", subtestEnvFileReasonBuilder)
	t.Run("EtcDefaultScan", subtestEnvFileEtcDefaultScan)
}

// subtestEnvFileDACModes tests POSIX DAC permissions truth table on UserContext.CanWrite.
func subtestEnvFileDACModes(t *testing.T) {
	ctx := &UserContext{
		UID:  1000,
		GID:  1000,
		GIDs: map[int]bool{1000: true, 2000: true},
	}

	if !ctx.CanWrite(1000, 9999, 0600) || !ctx.CanWrite(1000, 9999, 0200) {
		t.Errorf("expected CanWrite=true for owner write")
	}
	if ctx.CanWrite(1000, 9999, 0466) {
		t.Errorf("POSIX DAC owner trap failed: expected false when owner write bit is clear")
	}

	if !ctx.CanWrite(9999, 1000, 0060) || !ctx.CanWrite(9999, 2000, 0020) {
		t.Errorf("expected CanWrite=true for group write")
	}
	if ctx.CanWrite(9999, 2000, 0046) {
		t.Errorf("POSIX DAC group trap failed: expected false when group write bit is clear")
	}

	if !ctx.CanWrite(9999, 9999, 0006) || !ctx.CanWrite(9999, 9999, 0002) {
		t.Errorf("expected CanWrite=true for other write")
	}
	if ctx.CanWrite(9999, 9999, 0755) {
		t.Errorf("expected CanWrite=false for other 0755")
	}

	rootCtx := &UserContext{UID: 0, GID: 0}
	if !rootCtx.CanWrite(9999, 9999, 0000) {
		t.Errorf("expected root CanWrite=true for 0000")
	}
	var nilCtx *UserContext
	if nilCtx.CanWrite(1000, 1000, 0777) {
		t.Errorf("expected nil UserContext CanWrite=false")
	}
}

// subtestEnvFileReasonBuilder validates reason string generation across injection types and notes.
func subtestEnvFileReasonBuilder(t *testing.T) {
	fpNote := " (Note: test note)"

	rPreload := buildEnvFileReason("/lib/systemd/system/app.service", "/etc/app.env", "LD_PRELOAD", "")
	if !strings.Contains(rPreload, "already contains LD_PRELOAD=") {
		t.Errorf("unexpected LD_PRELOAD reason: %q", rPreload)
	}

	rPath := buildEnvFileReason("/lib/systemd/system/app.service", "/etc/app.env", "PATH", "")
	if !strings.Contains(rPath, "already contains PATH=") {
		t.Errorf("unexpected PATH reason: %q", rPath)
	}

	rGeneric := buildEnvFileReason("/lib/systemd/system/app.service", "/etc/default/app", "GENERIC", fpNote)
	if !strings.Contains(rGeneric, "Inject 'LD_PRELOAD=") || !strings.HasSuffix(rGeneric, fpNote) {
		t.Errorf("unexpected GENERIC reason with fpNote: %q", rGeneric)
	}
}

// subtestEnvFileEtcDefaultScan tests /etc/default/ riskLevel HIGH and fpNote logic in ScanSystemdEnvFiles.
func subtestEnvFileEtcDefaultScan(t *testing.T) {
	defaultEntries, err := os.ReadDir("/etc/default")
	if err != nil || len(defaultEntries) == 0 {
		t.Skip("skipping /etc/default/ test because /etc/default is inaccessible or empty")
	}

	var targetFile string
	for _, entry := range defaultEntries {
		if !entry.IsDir() {
			targetFile = filepath.Join("/etc/default", entry.Name())
			if _, statErr := os.Stat(targetFile); statErr == nil {
				break
			}
		}
	}
	if targetFile == "" {
		t.Skip("no readable file found in /etc/default")
	}

	_ = setupEnvFileTestEnvironment(t)
	serviceContent := fmt.Sprintf("[Service]\nEnvironmentFile=%s\n", targetFile)
	serviceFile := filepath.Join(systemdServiceDirs[0], "etc-default-test.service")
	createEnvFileTestFile(t, serviceFile, serviceContent, 0644)

	cachedUserCtx = &UserContext{UID: 0, GID: 0, Username: "root", GIDs: map[int]bool{0: true}}

	results, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding for /etc/default service, got %d: %+v", len(results), results)
	}
	r := results[0]
	if r.RiskLevel != "HIGH" {
		t.Errorf("expected RiskLevel 'HIGH' for /etc/default, got %q", r.RiskLevel)
	}
	if !strings.Contains(r.Reason, "(Note: /etc/default/ files are sometimes intentionally writable") {
		t.Errorf("expected fpNote in Reason, got %q", r.Reason)
	}
}

// buildGoldenEnvFileRecords creates a deterministic setup and returns normalized records.
func buildGoldenEnvFileRecords(t *testing.T, tmpDir string) []EnvFileResult {
	t.Helper()

	sysDir := filepath.Join(tmpDir, "system")
	envDir := filepath.Join(tmpDir, "env")
	createEnvFileTestDir(t, sysDir, 0755)
	createEnvFileTestDir(t, envDir, 0755)

	origDirs := systemdServiceDirs
	systemdServiceDirs = []string{sysDir}
	t.Cleanup(func() { systemdServiceDirs = origDirs })

	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:      9999,
		GID:      9999,
		Username: "talariatest",
		GIDs:     map[int]bool{9999: true},
	}
	t.Cleanup(func() { cachedUserCtx = origCtx })

	preloadEnv := filepath.Join(envDir, "preload.env")
	createEnvFileTestFile(t, preloadEnv, "# Preload conf\nLD_PRELOAD=/opt/malicious.so\nPATH=/usr/bin\n", 0666)

	pathEnv := filepath.Join(envDir, "path.env")
	createEnvFileTestFile(t, pathEnv, "# Path conf\nPATH=/custom/bin:/bin\n", 0666)

	genericEnv := filepath.Join(envDir, "generic.env")
	createEnvFileTestFile(t, genericEnv, "# Generic vars\nAPP_PORT=8080\nDEBUG=true\n", 0666)

	srv1 := filepath.Join(sysDir, "01-preload.service")
	createEnvFileTestFile(t, srv1, "[Service]\nEnvironmentFile="+preloadEnv+"\n", 0644)

	srv2 := filepath.Join(sysDir, "02-path.service")
	createEnvFileTestFile(t, srv2, "[Service]\nEnvironmentFile=-"+pathEnv+"\n", 0644)

	srv3 := filepath.Join(sysDir, "03-generic.service")
	createEnvFileTestFile(t, srv3, "[Service]\nEnvironmentFile="+genericEnv+"\n", 0644)

	raw, err := ScanSystemdEnvFiles()
	if err != nil {
		t.Fatalf("ScanSystemdEnvFiles failed in golden builder: %v", err)
	}

	var records []EnvFileResult
	for _, r := range raw {
		records = append(records, normalizeEnvFileResult(r, tmpDir))
	}
	return records
}

// testEnvFileGoldenJSON validates normalized results against char_env_file.json (T0.5.10).
func testEnvFileGoldenJSON(t *testing.T) {
	tmpDir := t.TempDir()
	records := buildGoldenEnvFileRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_env_file.json")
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
