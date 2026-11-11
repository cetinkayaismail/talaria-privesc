package scanners

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestELFRPathAuditor executes characterization tests for scanners/elf_rpath.go (M11 Wave 2).
func TestELFRPathAuditor(t *testing.T) {
	t.Run("T0.5.1_Positive", testELFRPathPositive)
	t.Run("T0.5.2_NegativeBoundary", testELFRPathNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testELFRPathEmptyMissing)
	t.Run("T0.5.4_Malformed", testELFRPathMalformed)
	t.Run("T0.5.5_LongLine", testELFRPathLongLine)
	t.Run("T0.5.6_PermissionDenied", testELFRPathPermissionDenied)
	t.Run("T0.5.7_Symlinks", testELFRPathSymlinks)
	t.Run("T0.5.8_HostExecution", testELFRPathHostExecution)
	t.Run("T0.5.9_DACModes", testELFRPathDACModes)
	t.Run("T0.5.10_GoldenJSON", testELFRPathGoldenJSON)
}

// setupELFRPathTestEnv initializes UserContext with current user and registers cleanup.
func setupELFRPathTestEnv(t *testing.T) (*UserContext, string) {
	t.Helper()
	tmpDir := t.TempDir()

	InitUserContext()
	origCtx := cachedUserCtx
	testCtx := &UserContext{
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Username: "talariatest",
		GIDs:     map[int]bool{os.Getgid(): true},
	}
	cachedUserCtx = testCtx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})
	return testCtx, tmpDir
}

// writeShdr writes a single 64-byte ELF64 Section Header to buf.
func writeShdr(buf *bytes.Buffer, shType elf.SectionType, flags uint64, off, size uint64, link uint32, align, entsize uint64) {
	binary.Write(buf, binary.LittleEndian, uint32(0)) // Name
	binary.Write(buf, binary.LittleEndian, uint32(shType))
	binary.Write(buf, binary.LittleEndian, flags)
	binary.Write(buf, binary.LittleEndian, uint64(0)) // Addr
	binary.Write(buf, binary.LittleEndian, off)
	binary.Write(buf, binary.LittleEndian, size)
	binary.Write(buf, binary.LittleEndian, link)
	binary.Write(buf, binary.LittleEndian, uint32(0)) // Info
	binary.Write(buf, binary.LittleEndian, align)
	binary.Write(buf, binary.LittleEndian, entsize)
}

// writeSyntheticELF writes a minimal 64-bit ELF binary with DT_RPATH and DT_RUNPATH entries.
func writeSyntheticELF(t *testing.T, path, rpath, runpath string) {
	t.Helper()
	buf := new(bytes.Buffer)
	ident := [16]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	buf.Write(ident[:])
	binary.Write(buf, binary.LittleEndian, uint16(elf.ET_DYN))
	binary.Write(buf, binary.LittleEndian, uint16(elf.EM_X86_64))
	binary.Write(buf, binary.LittleEndian, uint32(elf.EV_CURRENT))
	binary.Write(buf, binary.LittleEndian, uint64(0))  // Entry
	binary.Write(buf, binary.LittleEndian, uint64(0))  // Phoff
	binary.Write(buf, binary.LittleEndian, uint64(64)) // Shoff = 64
	binary.Write(buf, binary.LittleEndian, uint32(0))  // Flags
	binary.Write(buf, binary.LittleEndian, uint16(64)) // Ehsize
	binary.Write(buf, binary.LittleEndian, uint16(0))  // Phentsize
	binary.Write(buf, binary.LittleEndian, uint16(0))  // Phnum
	binary.Write(buf, binary.LittleEndian, uint16(64)) // Shentsize
	binary.Write(buf, binary.LittleEndian, uint16(3))  // Shnum
	binary.Write(buf, binary.LittleEndian, uint16(1))  // Shstrndx

	strtab, dynBuf := []byte{0}, new(bytes.Buffer)
	if rpath != "" {
		binary.Write(dynBuf, binary.LittleEndian, int64(elf.DT_RPATH))
		binary.Write(dynBuf, binary.LittleEndian, uint64(len(strtab)))
		strtab = append(append(strtab, []byte(rpath)...), 0)
	}
	if runpath != "" {
		binary.Write(dynBuf, binary.LittleEndian, int64(elf.DT_RUNPATH))
		binary.Write(dynBuf, binary.LittleEndian, uint64(len(strtab)))
		strtab = append(append(strtab, []byte(runpath)...), 0)
	}
	binary.Write(dynBuf, binary.LittleEndian, int64(elf.DT_NULL))
	binary.Write(dynBuf, binary.LittleEndian, uint64(0))

	dynBytes := dynBuf.Bytes()
	strtabOff, dynOff := uint64(256), uint64(256+len(strtab))
	buf.Write(make([]byte, 64)) // Section 0: SHT_NULL
	writeShdr(buf, elf.SHT_STRTAB, 0, strtabOff, uint64(len(strtab)), 0, 1, 0)
	writeShdr(buf, elf.SHT_DYNAMIC, 0, dynOff, uint64(len(dynBytes)), 1, 8, 16)

	buf.Write(strtab)
	buf.Write(dynBytes)
	if err := os.WriteFile(path, buf.Bytes(), 0755); err != nil {
		t.Fatalf("failed to write synthetic ELF: %v", err)
	}
}

// testELFRPathPositive dispatches positive detection tests (T0.5.1).
func testELFRPathPositive(t *testing.T) {
	ctx, tmpDir := setupELFRPathTestEnv(t)
	testPositiveRelativePaths(t, tmpDir, ctx)
	testPositiveOriginVariants(t, tmpDir, ctx)
	testPositiveWritableAndMulti(t, tmpDir, ctx)
}

// testPositiveRelativePaths verifies detection of relative directories in RPATH/RUNPATH.
func testPositiveRelativePaths(t *testing.T, tmpDir string, ctx *UserContext) {
	relEntries := []string{".", "./", "lib", "./lib", "../lib"}
	for _, rel := range relEntries {
		for _, tagType := range []string{"RPATH", "RUNPATH"} {
			var results []ELFRPathResult
			checkTags("/usr/bin/testbin", tagType, []string{rel}, ctx, &results)
			if len(results) != 1 {
				t.Fatalf("expected 1 finding for relative %s '%s', got %d", tagType, rel, len(results))
			}
			r := results[0]
			if r.RiskLevel != "CRITICAL" || r.TagType != tagType || r.Value != rel {
				t.Errorf("unexpected finding metadata: %+v", r)
			}
			if !strings.Contains(r.Reason, "relative") || !r.IsDangerous {
				t.Errorf("unexpected reason/danger for relative path: %+v", r)
			}
			if r.ComplianceTag != "CIS-Linux-5.4.2 / NIST-SI-7" {
				t.Errorf("unexpected compliance tag: %s", r.ComplianceTag)
			}
		}
	}
}

// testPositiveOriginVariants verifies detection of $ORIGIN traversal and safe-looking $ORIGIN tags.
func testPositiveOriginVariants(t *testing.T, tmpDir string, ctx *UserContext) {
	travEntries := []string{"$ORIGIN/..", "$ORIGIN/../lib", "/safe/path:$ORIGIN/../evil"}
	for _, trav := range travEntries {
		var results []ELFRPathResult
		checkTags("/usr/bin/testbin", "RPATH", []string{trav}, ctx, &results)
		if len(results) == 0 {
			t.Fatalf("expected findings for origin traversal '%s', got 0", trav)
		}
		found := false
		for _, r := range results {
			if strings.Contains(r.Value, "$ORIGIN/..") {
				found = true
				if r.RiskLevel != "CRITICAL" || !strings.Contains(r.Reason, "uses $ORIGIN traversal") {
					t.Errorf("expected CRITICAL origin traversal finding, got: %+v", r)
				}
			}
		}
		if !found {
			t.Errorf("expected origin traversal finding in results for %s", trav)
		}
	}

	safeEntries := []string{"$ORIGIN", "$ORIGIN/lib"}
	for _, safe := range safeEntries {
		var results []ELFRPathResult
		checkTags("/usr/bin/testbin", "RUNPATH", []string{safe}, ctx, &results)
		if len(results) != 1 {
			t.Fatalf("expected 1 finding for safe origin '%s', got %d", safe, len(results))
		}
		r := results[0]
		if r.RiskLevel != "HIGH" || !strings.Contains(r.Reason, "uses $ORIGIN in") || !r.IsDangerous {
			t.Errorf("expected HIGH origin finding, got: %+v", r)
		}
	}
}

// testPositiveWritableAndMulti verifies detection of writable absolute directories and multi-segment paths.
func testPositiveWritableAndMulti(t *testing.T, tmpDir string, ctx *UserContext) {
	writableDir := filepath.Join(tmpDir, "positive_writable")
	if err := os.MkdirAll(writableDir, 0755); err != nil {
		t.Fatalf("failed to create writable dir: %v", err)
	}
	if err := os.Chmod(writableDir, 0777); err != nil {
		t.Fatalf("failed to chmod writable dir: %v", err)
	}

	for _, tagType := range []string{"RPATH", "RUNPATH"} {
		var results []ELFRPathResult
		checkTags("/usr/bin/testbin", tagType, []string{writableDir}, ctx, &results)
		if len(results) != 1 {
			t.Fatalf("expected 1 finding for writable dir %s, got %d", tagType, len(results))
		}
		r := results[0]
		if r.RiskLevel != "CRITICAL" || !strings.Contains(r.Reason, "pointing to writable directory") || !r.IsDangerous {
			t.Errorf("unexpected writable dir finding: %+v", r)
		}
	}

	multi := fmt.Sprintf("/nonexistent_dir:$ORIGIN/lib:rel_dir:%s", writableDir)
	var multiResults []ELFRPathResult
	checkTags("/usr/bin/multibin", "RPATH", []string{multi}, ctx, &multiResults)
	if len(multiResults) != 3 {
		t.Fatalf("expected 3 findings for multi-entry, got %d: %+v", len(multiResults), multiResults)
	}
	if multiResults[0].Value != "$ORIGIN/lib" || multiResults[0].RiskLevel != "HIGH" {
		t.Errorf("expected first result to be $ORIGIN/lib HIGH, got %+v", multiResults[0])
	}
	if multiResults[1].Value != "rel_dir" || multiResults[1].RiskLevel != "CRITICAL" {
		t.Errorf("expected second result to be rel_dir CRITICAL, got %+v", multiResults[1])
	}
	if multiResults[2].Value != writableDir || multiResults[2].RiskLevel != "CRITICAL" {
		t.Errorf("expected third result to be writableDir CRITICAL, got %+v", multiResults[2])
	}
}

// testELFRPathNegativeBoundary verifies negative boundaries and empty colon segment skipping (T0.5.2).
func testELFRPathNegativeBoundary(t *testing.T) {
	ctx, tmpDir := setupELFRPathTestEnv(t)

	roDir := filepath.Join(tmpDir, "ro_dir")
	if err := os.MkdirAll(roDir, 0555); err != nil {
		t.Fatalf("failed to create roDir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0755) })

	var roResults []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{roDir}, ctx, &roResults)
	if len(roResults) != 0 {
		t.Errorf("expected 0 findings for read-only dir 0555, got %d: %+v", len(roResults), roResults)
	}

	var nonExistentResults []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{"/nonexistent/path/lib"}, ctx, &nonExistentResults)
	if len(nonExistentResults) != 0 {
		t.Errorf("expected 0 findings for non-existent path, got %d", len(nonExistentResults))
	}

	noTagsBin := filepath.Join(tmpDir, "no_tags_bin")
	writeSyntheticELF(t, noTagsBin, "", "")
	res, err := ScanELFRPathAuditor([]SUIDResult{{Path: noTagsBin}})
	if err != nil || len(res) != 0 {
		t.Errorf("expected 0 findings and nil err for ELF with no tags, got err=%v len=%d", err, len(res))
	}

	emptyGapEntries := []string{":::", "  :  ", ":/nonexistent", "", "   "}
	for _, entry := range emptyGapEntries {
		var gapResults []ELFRPathResult
		checkTags("/bin/test", "RPATH", []string{entry}, ctx, &gapResults)
		if len(gapResults) != 0 {
			t.Errorf("expected 0 findings for empty/gap entry '%s', got %d: %+v", entry, len(gapResults), gapResults)
		}
	}
}

// testELFRPathEmptyMissing verifies behavior with nil, empty, missing paths, and 0-byte files (T0.5.3).
func testELFRPathEmptyMissing(t *testing.T) {
	_, tmpDir := setupELFRPathTestEnv(t)

	res, err := ScanELFRPathAuditor(nil)
	if err != nil || len(res) != 0 {
		t.Errorf("expected 0 findings for nil slice, got err=%v len=%d", err, len(res))
	}

	res, err = ScanELFRPathAuditor([]SUIDResult{})
	if err != nil || len(res) != 0 {
		t.Errorf("expected 0 findings for empty slice, got err=%v len=%d", err, len(res))
	}

	res, err = ScanELFRPathAuditor([]SUIDResult{{Path: ""}})
	if err != nil || len(res) != 0 {
		t.Errorf("expected 0 findings for empty Path, got err=%v len=%d", err, len(res))
	}

	res, err = ScanELFRPathAuditor([]SUIDResult{{Path: "/path/does/not/exist/suid_bin"}})
	if err != nil || len(res) != 0 {
		t.Errorf("expected 0 findings for nonexistent binary, got err=%v len=%d", err, len(res))
	}

	emptyFile := filepath.Join(tmpDir, "empty_zero_byte")
	if err := os.WriteFile(emptyFile, []byte{}, 0755); err != nil {
		t.Fatalf("failed to write empty file: %v", err)
	}
	res, err = ScanELFRPathAuditor([]SUIDResult{{Path: emptyFile}})
	if err != nil || len(res) != 0 {
		t.Errorf("expected 0 findings for 0-byte file, got err=%v len=%d", err, len(res))
	}
}

// testELFRPathMalformed verifies graceful degradation on non-ELF binaries and braced syntax (T0.5.4).
func testELFRPathMalformed(t *testing.T) {
	ctx, tmpDir := setupELFRPathTestEnv(t)

	shFile := filepath.Join(tmpDir, "script.sh")
	if err := os.WriteFile(shFile, []byte("#!/bin/sh\necho hi\n"), 0755); err != nil {
		t.Fatalf("failed to write script: %v", err)
	}
	garbageFile := filepath.Join(tmpDir, "garbage.bin")
	if err := os.WriteFile(garbageFile, []byte{0x00, 0xff, 0xfe, 0x12, 0x34}, 0755); err != nil {
		t.Fatalf("failed to write garbage: %v", err)
	}
	truncFile := filepath.Join(tmpDir, "trunc.elf")
	if err := os.WriteFile(truncFile, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1}, 0755); err != nil {
		t.Fatalf("failed to write truncated ELF: %v", err)
	}

	for _, malformed := range []string{shFile, garbageFile, truncFile} {
		res, err := ScanELFRPathAuditor([]SUIDResult{{Path: malformed}})
		if err != nil || len(res) != 0 {
			t.Errorf("expected 0 findings for malformed file %s, got err=%v len=%d", malformed, err, len(res))
		}
	}

	var bracedResults []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{"${ORIGIN}/lib"}, ctx, &bracedResults)
	if len(bracedResults) != 1 {
		t.Fatalf("expected 1 finding for braced ${ORIGIN}/lib, got %d", len(bracedResults))
	}
	if bracedResults[0].RiskLevel != "CRITICAL" || !strings.Contains(bracedResults[0].Reason, "relative") {
		t.Errorf("expected CRITICAL relative finding for ${ORIGIN}/lib, got: %+v", bracedResults[0])
	}

	var wsResults []ELFRPathResult
	checkTags("/bin/test", "RUNPATH", []string{"  .  :  $ORIGIN/lib  "}, ctx, &wsResults)
	if len(wsResults) != 2 {
		t.Fatalf("expected 2 findings for whitespace-padded entries, got %d", len(wsResults))
	}
	if wsResults[0].Value != "." || wsResults[0].RiskLevel != "CRITICAL" {
		t.Errorf("expected trimmed '.' CRITICAL finding, got: %+v", wsResults[0])
	}
	if wsResults[1].Value != "$ORIGIN/lib" || wsResults[1].RiskLevel != "HIGH" {
		t.Errorf("expected trimmed '$ORIGIN/lib' HIGH finding, got: %+v", wsResults[1])
	}
}

// testELFRPathLongLine verifies parsing of >64 KiB colon-separated RPATH strings (T0.5.5).
func testELFRPathLongLine(t *testing.T) {
	_, tmpDir := setupELFRPathTestEnv(t)
	writableDir := filepath.Join(tmpDir, "long_writable")
	if err := os.MkdirAll(writableDir, 0755); err != nil {
		t.Fatalf("failed to create writable dir: %v", err)
	}
	if err := os.Chmod(writableDir, 0777); err != nil {
		t.Fatalf("failed to chmod writable dir: %v", err)
	}

	padding := strings.Repeat("/nonexistent/pad/dir:", 3500)
	longRPath := padding + writableDir
	if len(longRPath) <= 65536 {
		t.Fatalf("expected longRPath > 64 KiB, got %d bytes", len(longRPath))
	}

	longBin := filepath.Join(tmpDir, "long_rpath_bin")
	writeSyntheticELF(t, longBin, longRPath, "")

	res, err := ScanELFRPathAuditor([]SUIDResult{{Path: longBin}})
	if err != nil {
		t.Fatalf("ScanELFRPathAuditor failed on long RPATH: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("expected 1 finding for long RPATH, got %d", len(res))
	}
	if res[0].Value != writableDir || res[0].RiskLevel != "CRITICAL" {
		t.Errorf("unexpected finding for long RPATH: %+v", res[0])
	}
}

// testELFRPathPermissionDenied verifies graceful degradation on unreadable files and directories (T0.5.6).
func testELFRPathPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping permission denied tests as root")
	}
	ctx, tmpDir := setupELFRPathTestEnv(t)

	unreadableBin := filepath.Join(tmpDir, "unreadable_bin")
	writeSyntheticELF(t, unreadableBin, ".", "")
	if err := os.Chmod(unreadableBin, 0000); err != nil {
		t.Fatalf("failed to chmod 0000: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadableBin, 0755) })

	res, err := ScanELFRPathAuditor([]SUIDResult{{Path: unreadableBin}})
	if err != nil || len(res) != 0 {
		t.Errorf("expected 0 findings and nil err for unreadable ELF, got err=%v len=%d", err, len(res))
	}

	parentDir := filepath.Join(tmpDir, "unreadable_parent")
	targetDir := filepath.Join(parentDir, "target_lib")
	if err := os.MkdirAll(targetDir, 0777); err != nil {
		t.Fatalf("failed to create target dir: %v", err)
	}
	if err := os.Chmod(parentDir, 0000); err != nil {
		t.Fatalf("failed to chmod parent 0000: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(parentDir, 0755) })

	var targetResults []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{targetDir}, ctx, &targetResults)
	if len(targetResults) != 0 {
		t.Errorf("expected 0 findings when parent dir is unreadable, got %d: %+v", len(targetResults), targetResults)
	}
}

// testELFRPathSymlinks verifies symlink resolution for ELF binaries and RPATH directories (T0.5.7).
func testELFRPathSymlinks(t *testing.T) {
	ctx, tmpDir := setupELFRPathTestEnv(t)

	realBin := filepath.Join(tmpDir, "real_bin")
	writeSyntheticELF(t, realBin, ".", "")
	symlinkBin := filepath.Join(tmpDir, "symlink_bin")
	if err := os.Symlink(realBin, symlinkBin); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}

	res, err := ScanELFRPathAuditor([]SUIDResult{{Path: symlinkBin}})
	if err != nil || len(res) != 1 {
		t.Fatalf("expected 1 finding for symlink to ELF, got err=%v len=%d", err, len(res))
	}
	if res[0].Path != symlinkBin || res[0].Value != "." {
		t.Errorf("unexpected finding on symlink to ELF: %+v", res[0])
	}

	writableTarget := filepath.Join(tmpDir, "symlink_writable_target")
	if err := os.MkdirAll(writableTarget, 0755); err != nil {
		t.Fatalf("failed to create writable dir: %v", err)
	}
	if err := os.Chmod(writableTarget, 0777); err != nil {
		t.Fatalf("failed to chmod writable dir: %v", err)
	}
	symlinkDir := filepath.Join(tmpDir, "symlink_dir")
	if err := os.Symlink(writableTarget, symlinkDir); err != nil {
		t.Fatalf("failed to create symlink dir: %v", err)
	}

	var symlinkDirResults []ELFRPathResult
	checkTags("/bin/test", "RUNPATH", []string{symlinkDir}, ctx, &symlinkDirResults)
	if len(symlinkDirResults) != 1 || symlinkDirResults[0].RiskLevel != "CRITICAL" {
		t.Errorf("expected 1 CRITICAL finding for symlink to writable dir, got %+v", symlinkDirResults)
	}

	danglingLink := filepath.Join(tmpDir, "dangling_link")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent_target"), danglingLink); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	var danglingResults []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{danglingLink}, ctx, &danglingResults)
	if len(danglingResults) != 0 {
		t.Errorf("expected 0 findings for dangling symlink, got %d", len(danglingResults))
	}

	symA := filepath.Join(tmpDir, "circ_a")
	symB := filepath.Join(tmpDir, "circ_b")
	_ = os.Symlink(symB, symA)
	_ = os.Symlink(symA, symB)
	var circularResults []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{symA}, ctx, &circularResults)
	if len(circularResults) != 0 {
		t.Errorf("expected 0 findings for circular symlink, got %d", len(circularResults))
	}
}

// testELFRPathHostExecution verifies scanning real system host binaries without panic or error (T0.5.8).
func testELFRPathHostExecution(t *testing.T) {
	setupELFRPathTestEnv(t)

	hostCandidates := []string{"/bin/ls", "/usr/bin/env", "/bin/sh"}
	var tested []string
	for _, cand := range hostCandidates {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			tested = append(tested, cand)
		}
	}
	if len(tested) == 0 {
		t.Skip("no host candidate binaries found")
	}

	for _, bin := range tested {
		res, err := ScanELFRPathAuditor([]SUIDResult{{Path: bin}})
		if err != nil {
			t.Errorf("ScanELFRPathAuditor returned error for host binary %s: %v", bin, err)
		}
		_ = res
	}
}

// testELFRPathDACModes verifies POSIX DAC evaluation order and truth tables (T0.5.9).
func testELFRPathDACModes(t *testing.T) {
	_, tmpDir := setupELFRPathTestEnv(t)
	testELFRPathDACTruthTable(t)
	testELFRPathDACCheckTags(t, tmpDir)
}

// testELFRPathDACTruthTable validates UserContext.CanWrite across DAC permissions.
func testELFRPathDACTruthTable(t *testing.T) {
	ctx := &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "testuser",
		GIDs:     map[int]bool{1000: true, 2000: true},
	}

	if !ctx.CanWrite(1000, 9999, 0700) || !ctx.CanWrite(1000, 9999, 0200) {
		t.Errorf("expected CanWrite=true for owner write modes")
	}
	if ctx.CanWrite(1000, 9999, 0500) || ctx.CanWrite(1000, 9999, 0077) {
		t.Errorf("expected CanWrite=false for owner without S_IWUSR")
	}

	if !ctx.CanWrite(9999, 1000, 0020) || !ctx.CanWrite(9999, 2000, 0070) {
		t.Errorf("expected CanWrite=true for matching group write")
	}
	if ctx.CanWrite(9999, 2000, 0050) || ctx.CanWrite(9999, 2000, 0707) {
		t.Errorf("expected CanWrite=false when group write is 0 despite other write")
	}

	if !ctx.CanWrite(9999, 9999, 0002) || !ctx.CanWrite(9999, 9999, 0777) {
		t.Errorf("expected CanWrite=true for other write")
	}
	if ctx.CanWrite(9999, 9999, 0755) || ctx.CanWrite(9999, 9999, 0644) {
		t.Errorf("expected CanWrite=false for other non-writable")
	}

	rootCtx := &UserContext{UID: 0, GID: 0}
	if !rootCtx.CanWrite(9999, 9999, 0000) {
		t.Errorf("expected root CanWrite=true for mode 0000")
	}
}

// testELFRPathDACCheckTags validates checkTags DAC enforcement on filesystem directories.
func testELFRPathDACCheckTags(t *testing.T, tmpDir string) {
	myUID, myGID := os.Getuid(), os.Getgid()
	ownerCtx := &UserContext{UID: myUID, GID: myGID, GIDs: map[int]bool{myGID: true}}
	foreignCtx := &UserContext{UID: 9999, GID: 9999, GIDs: map[int]bool{9999: true}}
	rootCtx := &UserContext{UID: 0, GID: 0, GIDs: map[int]bool{0: true}}

	dOwnerWrite := filepath.Join(tmpDir, "dac_owner_write")
	_ = os.MkdirAll(dOwnerWrite, 0755)
	_ = os.Chmod(dOwnerWrite, 0700)
	dOwnerRO := filepath.Join(tmpDir, "dac_owner_ro")
	_ = os.MkdirAll(dOwnerRO, 0755)
	_ = os.Chmod(dOwnerRO, 0577)
	t.Cleanup(func() { _ = os.Chmod(dOwnerRO, 0755) })
	dWorldWrite := filepath.Join(tmpDir, "dac_world_write")
	_ = os.MkdirAll(dWorldWrite, 0755)
	_ = os.Chmod(dWorldWrite, 0777)

	var res1 []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{dOwnerWrite}, ownerCtx, &res1)
	if len(res1) != 1 {
		t.Errorf("expected 1 finding for owner writable dir, got %d", len(res1))
	}

	var res2 []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{dOwnerRO}, ownerCtx, &res2)
	if len(res2) != 0 {
		t.Errorf("expected 0 findings for owner 0577, got %d", len(res2))
	}

	var res3 []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{dWorldWrite}, foreignCtx, &res3)
	if len(res3) != 1 {
		t.Errorf("expected 1 finding for world writable dir with foreign user, got %d", len(res3))
	}

	var res4 []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{dOwnerRO}, rootCtx, &res4)
	if len(res4) != 1 {
		t.Errorf("expected 1 finding for root user on 0577 dir, got %d", len(res4))
	}

	var resNil []ELFRPathResult
	checkTags("/bin/test", "RPATH", []string{dWorldWrite, ".", "$ORIGIN/..", "$ORIGIN/lib"}, nil, &resNil)
	if len(resNil) != 3 {
		t.Fatalf("expected 3 findings for userCtx==nil (skipping absolute writable), got %d: %+v", len(resNil), resNil)
	}
	for _, r := range resNil {
		if r.Value == dWorldWrite {
			t.Errorf("absolute writable dir should not be flagged when userCtx is nil: %+v", r)
		}
	}
}

// normalizeELFRPathResult replaces dynamic temporary directory paths with <TMPDIR>.
func normalizeELFRPathResult(r ELFRPathResult, tmpDir string) ELFRPathResult {
	norm := r
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.Path = strings.ReplaceAll(norm.Path, td, "<TMPDIR>")
		norm.Value = strings.ReplaceAll(norm.Value, td, "<TMPDIR>")
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TMPDIR>")
		norm.ExploitHint = strings.ReplaceAll(norm.ExploitHint, td, "<TMPDIR>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TMPDIR>")
	}
	return norm
}

// buildGoldenELFRPathRecords constructs deterministic fixtures and runs ScanELFRPathAuditor for T0.5.10.
func buildGoldenELFRPathRecords(t *testing.T, tmpDir string) []ELFRPathResult {
	t.Helper()
	p1 := filepath.Join(tmpDir, "elf_relative")
	writeSyntheticELF(t, p1, ".", "")

	p2 := filepath.Join(tmpDir, "elf_origin_traversal")
	writeSyntheticELF(t, p2, "$ORIGIN/..", "")

	p3 := filepath.Join(tmpDir, "elf_origin_safe")
	writeSyntheticELF(t, p3, "", "$ORIGIN/lib")

	writableDir := filepath.Join(tmpDir, "writable_dir")
	if err := os.MkdirAll(writableDir, 0755); err != nil {
		t.Fatalf("failed to create writable dir: %v", err)
	}
	if err := os.Chmod(writableDir, 0777); err != nil {
		t.Fatalf("failed to chmod writable dir: %v", err)
	}

	p4 := filepath.Join(tmpDir, "elf_writable_runpath")
	writeSyntheticELF(t, p4, "", writableDir)

	cachedUserCtx = &UserContext{
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Username: "goldenuser",
		GIDs:     map[int]bool{os.Getgid(): true},
	}

	rawResults, err := ScanELFRPathAuditor([]SUIDResult{
		{Path: p1},
		{Path: p2},
		{Path: p3},
		{Path: p4},
	})
	if err != nil {
		t.Fatalf("ScanELFRPathAuditor failed in golden builder: %v", err)
	}

	records := make([]ELFRPathResult, len(rawResults))
	for i, r := range rawResults {
		records[i] = normalizeELFRPathResult(r, tmpDir)
	}
	return records
}

// testELFRPathGoldenJSON validates normalized results against char_elf_rpath.json (T0.5.10).
func testELFRPathGoldenJSON(t *testing.T) {
	_, tmpDir := setupELFRPathTestEnv(t)
	records := buildGoldenELFRPathRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_elf_rpath.json")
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
