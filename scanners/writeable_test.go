package scanners

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

func TestWriteable(t *testing.T) {
	t.Run("T0.5.1_Positive_SUID_Writable", testWriteablePositiveSUID)
	t.Run("T0.5.1_Positive_OtherUser", testWriteablePositiveOtherUser)
	t.Run("T0.5.2_Negative_ReadOnly", testWriteableNegativeReadOnly)
	t.Run("T0.5.2_Negative_TempDirFilter", testWriteableNegativeTempDirFilter)
	t.Run("T0.5.2_Negative_ExecutableGuards", testWriteableNegativeExecutableGuards)
	t.Run("T0.5.3_EmptyAndMissingPath", testWriteableEmptyAndMissingPath)
	t.Run("T0.5.4_HasShebang", testWriteableHasShebang)
	t.Run("T0.5.6_PermissionDenied", testWriteablePermissionDenied)
	t.Run("T0.5.7_Symlinks", testWriteableSymlinks)
	t.Run("T0.5.9_DACCombinations", testWriteableDACCombinations)
	t.Run("T0.5.10_ResultLevelGolden", testWriteableResultLevelGolden)
	t.Run("Auxiliary_Scanners", testWriteableAuxiliaryScanners)
}

// testWriteablePositiveSUID tests detection of writable SUID binaries (T0.5.1).
func testWriteablePositiveSUID(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "suid_bin")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho suid\n"), 0755); err != nil {
		t.Fatalf("failed to write suid_bin: %v", err)
	}
	if err := os.Chmod(binPath, os.ModeSetuid|0755); err != nil {
		t.Skipf("cannot set SUID bit: %v", err)
	}

	fi, err := os.Stat(binPath)
	if err != nil || fi.Mode()&os.ModeSetuid == 0 {
		t.Skip("filesystem ignores SUID bit")
	}

	// ScanWriteable filters out paths starting with /tmp/ when owned by current user.
	// Pass a relative path so strings.HasPrefix(path, "/tmp/") is false.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd failed: %v", err)
	}
	relRoot, err := filepath.Rel(wd, tmpDir)
	if err != nil {
		t.Fatalf("filepath.Rel failed: %v", err)
	}

	results, err := ScanWriteable(relRoot)
	if err != nil {
		t.Fatalf("ScanWriteable returned error: %v", err)
	}

	var matched *WriteableResult
	for i := range results {
		if filepath.Base(results[i].Path) == "suid_bin" {
			matched = &results[i]
			break
		}
	}

	if matched == nil {
		t.Fatalf("expected SUID Writable finding for suid_bin, got none in %v", results)
	}
	if matched.Type != "SUID Writable" {
		t.Errorf("expected Type 'SUID Writable', got %q", matched.Type)
	}
	if matched.RiskLevel != "CRITICAL" {
		t.Errorf("expected RiskLevel 'CRITICAL', got %q", matched.RiskLevel)
	}
	if !matched.IsDangerous {
		t.Errorf("expected IsDangerous true, got false")
	}
	if !matched.CurrentUserOwns {
		t.Errorf("expected CurrentUserOwns true, got false")
	}
	if matched.ComplianceTag != "CIS-Linux-6.1.13 / NIST-AC-6(1)" {
		t.Errorf("unexpected ComplianceTag %q", matched.ComplianceTag)
	}
}

// testWriteablePositiveOtherUser tests detection of writable other-user files (T0.5.1).
func testWriteablePositiveOtherUser(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping other-user test when running as root")
	}

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:  os.Getuid() + 5000,
		GID:  os.Getgid() + 5000,
		GIDs: map[int]bool{os.Getgid(): true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	tmpDir := t.TempDir()

	deploySh := filepath.Join(tmpDir, "deploy.sh")
	if err := os.WriteFile(deploySh, []byte("#!/bin/sh\necho deploy\n"), 0775); err != nil {
		t.Fatalf("failed to create deploy.sh: %v", err)
	}
	_ = os.Chmod(deploySh, 0775)

	pyCfg := filepath.Join(tmpDir, "python_runner.cfg")
	if err := os.WriteFile(pyCfg, []byte("config=true\n"), 0666); err != nil {
		t.Fatalf("failed to create python_runner.cfg: %v", err)
	}
	_ = os.Chmod(pyCfg, 0666)

	plainTxt := filepath.Join(tmpDir, "plain.txt")
	if err := os.WriteFile(plainTxt, []byte("plain text content\n"), 0666); err != nil {
		t.Fatalf("failed to create plain.txt: %v", err)
	}
	_ = os.Chmod(plainTxt, 0666)

	scriptLog := filepath.Join(tmpDir, "script.log")
	if err := os.WriteFile(scriptLog, []byte("#!/bin/sh\necho log\n"), 0777); err != nil {
		t.Fatalf("failed to create script.log: %v", err)
	}
	_ = os.Chmod(scriptLog, 0777)

	results, err := ScanWriteable(tmpDir)
	if err != nil {
		t.Fatalf("ScanWriteable returned error: %v", err)
	}

	byName := make(map[string]WriteableResult)
	for _, r := range results {
		byName[filepath.Base(r.Path)] = r
	}

	// 1. deploy.sh: executable script -> HIGH risk, dangerous, executable
	if r, ok := byName["deploy.sh"]; !ok {
		t.Errorf("missing result for deploy.sh")
	} else {
		if r.Type != "Writable (Other User)" {
			t.Errorf("deploy.sh: expected Type 'Writable (Other User)', got %q", r.Type)
		}
		if r.RiskLevel != "HIGH" {
			t.Errorf("deploy.sh: expected RiskLevel 'HIGH', got %q", r.RiskLevel)
		}
		if !r.IsDangerous {
			t.Errorf("deploy.sh: expected IsDangerous true")
		}
		if !r.IsExecutable {
			t.Errorf("deploy.sh: expected IsExecutable true")
		}
	}

	// 2. python_runner.cfg: non-executable config matching dangerousBinaries ("python") -> HIGH risk, dangerous, not executable
	if r, ok := byName["python_runner.cfg"]; !ok {
		t.Errorf("missing result for python_runner.cfg")
	} else {
		if r.Type != "Writable (Other User)" {
			t.Errorf("python_runner.cfg: expected Type 'Writable (Other User)', got %q", r.Type)
		}
		if r.RiskLevel != "HIGH" {
			t.Errorf("python_runner.cfg: expected RiskLevel 'HIGH', got %q", r.RiskLevel)
		}
		if !r.IsDangerous {
			t.Errorf("python_runner.cfg: expected IsDangerous true")
		}
		if r.IsExecutable {
			t.Errorf("python_runner.cfg: expected IsExecutable false")
		}
	}

	// 3. plain.txt: non-executable plain file -> MEDIUM risk, not dangerous, not executable
	if r, ok := byName["plain.txt"]; !ok {
		t.Errorf("missing result for plain.txt")
	} else {
		if r.Type != "Writable (Other User)" {
			t.Errorf("plain.txt: expected Type 'Writable (Other User)', got %q", r.Type)
		}
		if r.RiskLevel != "MEDIUM" {
			t.Errorf("plain.txt: expected RiskLevel 'MEDIUM', got %q", r.RiskLevel)
		}
		if r.IsDangerous {
			t.Errorf("plain.txt: expected IsDangerous false")
		}
		if r.IsExecutable {
			t.Errorf("plain.txt: expected IsExecutable false")
		}
	}

	// 4. script.log: .log extension with mode 0777 and shebang -> executable guard confirms shebang -> HIGH risk, dangerous, executable
	if r, ok := byName["script.log"]; !ok {
		t.Errorf("missing result for script.log")
	} else {
		if r.Type != "Writable (Other User)" {
			t.Errorf("script.log: expected Type 'Writable (Other User)', got %q", r.Type)
		}
		if r.RiskLevel != "HIGH" {
			t.Errorf("script.log: expected RiskLevel 'HIGH', got %q", r.RiskLevel)
		}
		if !r.IsDangerous {
			t.Errorf("script.log: expected IsDangerous true")
		}
		if !r.IsExecutable {
			t.Errorf("script.log: expected IsExecutable true")
		}
	}
}

// testWriteableNegativeReadOnly tests that read-only files produce 0 findings (T0.5.2).
func testWriteableNegativeReadOnly(t *testing.T) {
	tmpDir := t.TempDir()

	roFile := filepath.Join(tmpDir, "readonly.txt")
	if err := os.WriteFile(roFile, []byte("read only\n"), 0444); err != nil {
		t.Fatalf("failed to write readonly.txt: %v", err)
	}
	_ = os.Chmod(roFile, 0444)

	roExec := filepath.Join(tmpDir, "readonly.sh")
	if err := os.WriteFile(roExec, []byte("#!/bin/sh\necho hi\n"), 0555); err != nil {
		t.Fatalf("failed to write readonly.sh: %v", err)
	}
	_ = os.Chmod(roExec, 0555)

	results, err := ScanWriteable(tmpDir)
	if err != nil {
		t.Fatalf("ScanWriteable returned error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for read-only files, got %d: %v", len(results), results)
	}
}

// testWriteableNegativeTempDirFilter tests the C1 noise reduction filter for user-owned temp files (T0.5.2).
func testWriteableNegativeTempDirFilter(t *testing.T) {
	InitUserContext()
	origCtx := cachedUserCtx
	// Ensure context matches current user UID
	cachedUserCtx = &UserContext{
		UID:  os.Getuid(),
		GID:  os.Getgid(),
		GIDs: map[int]bool{os.Getgid(): true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	tmpDir := t.TempDir()
	if !strings.HasPrefix(tmpDir, "/tmp/") && !strings.HasPrefix(tmpDir, "/var/tmp/") && !strings.HasPrefix(tmpDir, "/dev/shm/") {
		t.Skip("t.TempDir() is not under /tmp, /var/tmp, or /dev/shm")
	}

	writableFile := filepath.Join(tmpDir, "user_scratch.sh")
	if err := os.WriteFile(writableFile, []byte("#!/bin/sh\necho hi\n"), 0777); err != nil {
		t.Fatalf("failed to create writableFile: %v", err)
	}
	_ = os.Chmod(writableFile, 0777)

	results, err := ScanWriteable(tmpDir)
	if err != nil {
		t.Fatalf("ScanWriteable returned error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings due to C1 temp directory noise filter, got %d: %v", len(results), results)
	}
}

// testWriteableNegativeExecutableGuards tests executable guard downgrades for non-shebang files (T0.5.2).
func testWriteableNegativeExecutableGuards(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping other-user test when running as root")
	}

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:  os.Getuid() + 5000,
		GID:  os.Getgid() + 5000,
		GIDs: map[int]bool{os.Getgid(): true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	tmpDir := t.TempDir()

	files := map[string][]byte{
		"empty.sh":       {},
		"service.pid":    []byte("1234\n"),
		"app.lock":       []byte("locked\n"),
		"app.sock":       []byte("socket\n"),
		"app.socket":     []byte("socket\n"),
		"app.tmp":        []byte("scratch\n"),
		"debug.log":      []byte("2026-01-01 OK\n"),
		".hidden_script": []byte("some commands\n"),
	}

	for name, content := range files {
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, content, 0777); err != nil {
			t.Fatalf("failed to create %s: %v", name, err)
		}
		_ = os.Chmod(p, 0777)
	}

	results, err := ScanWriteable(tmpDir)
	if err != nil {
		t.Fatalf("ScanWriteable returned error: %v", err)
	}

	if len(results) != len(files) {
		t.Fatalf("expected %d findings, got %d", len(files), len(results))
	}

	for _, r := range results {
		base := filepath.Base(r.Path)
		if r.IsExecutable {
			t.Errorf("%s: expected IsExecutable == false after guard check, got true", base)
		}
		if r.IsDangerous {
			t.Errorf("%s: expected IsDangerous == false, got true", base)
		}
		if r.RiskLevel != "MEDIUM" {
			t.Errorf("%s: expected RiskLevel == 'MEDIUM', got %q", base, r.RiskLevel)
		}
	}
}

// testWriteableEmptyAndMissingPath tests handling of empty and nonexistent roots (T0.5.3).
func testWriteableEmptyAndMissingPath(t *testing.T) {
	tmpDir := t.TempDir()
	results, err := ScanWriteable(tmpDir)
	if err != nil {
		t.Fatalf("unexpected error on empty directory: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results on empty directory, got %d", len(results))
	}

	missing := filepath.Join(tmpDir, "does_not_exist")
	results, err = ScanWriteable(missing)
	if err != nil {
		t.Fatalf("unexpected error on nonexistent directory: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results on nonexistent directory, got %d", len(results))
	}
}

// testWriteableHasShebang tests shebang detection across various edge cases (T0.5.4).
func testWriteableHasShebang(t *testing.T) {
	tmpDir := t.TempDir()

	cases := []struct {
		name    string
		content []byte
		want    bool
	}{
		{"empty", []byte{}, false},
		{"one_byte_hash", []byte("#"), false},
		{"two_byte_non_shebang", []byte("//"), false},
		{"binary_elf", []byte("\x7fELF\x02\x01\x01\x00"), false},
		{"reverse_shebang", []byte("!#\n"), false},
		{"valid_shebang_bash", []byte("#!/bin/bash\n"), true},
		{"valid_shebang_space", []byte("#! /usr/bin/env python3\n"), true},
		{"valid_shebang_min", []byte("#!"), true},
	}

	for _, tc := range cases {
		p := filepath.Join(tmpDir, tc.name)
		if err := os.WriteFile(p, tc.content, 0644); err != nil {
			t.Fatalf("failed to write %s: %v", tc.name, err)
		}
		if got := hasShebang(p); got != tc.want {
			t.Errorf("hasShebang(%s) = %v; want %v", tc.name, got, tc.want)
		}
	}

	// Nonexistent file test
	if hasShebang(filepath.Join(tmpDir, "nonexistent")) {
		t.Errorf("hasShebang(nonexistent) = true; want false")
	}
}

// testWriteablePermissionDenied tests graceful handling of unreadable subdirectories (T0.5.6).
func testWriteablePermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root bypasses filesystem permissions")
	}

	tmpDir := t.TempDir()
	locked := filepath.Join(tmpDir, "locked_dir")
	if err := os.Mkdir(locked, 0755); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(locked, "inner.sh"), []byte("#!/bin/sh\n"), 0777); err != nil {
		t.Fatalf("failed to write inner.sh: %v", err)
	}

	if err := os.Chmod(locked, 0000); err != nil {
		t.Skipf("cannot chmod 0000: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(locked, 0755)
	})

	// ScanWriteable should complete without panicking
	_, err := ScanWriteable(tmpDir)
	if err != nil {
		t.Fatalf("ScanWriteable returned error on unreadable dir: %v", err)
	}
}

// testWriteableSymlinks tests that symlinks are ignored and not traversed (T0.5.7).
func testWriteableSymlinks(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping other-user test when running as root")
	}

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:  os.Getuid() + 5000,
		GID:  os.Getgid() + 5000,
		GIDs: map[int]bool{os.Getgid(): true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	tmpDir := t.TempDir()

	target := filepath.Join(tmpDir, "real_target.txt")
	if err := os.WriteFile(target, []byte("target data"), 0666); err != nil {
		t.Fatalf("failed to write real_target.txt: %v", err)
	}
	_ = os.Chmod(target, 0666)

	symlink := filepath.Join(tmpDir, "link_to_target")
	if err := os.Symlink(target, symlink); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	dangling := filepath.Join(tmpDir, "dangling_link")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent"), dangling); err != nil {
		t.Skipf("cannot create dangling symlink: %v", err)
	}

	loopA := filepath.Join(tmpDir, "loopA")
	loopB := filepath.Join(tmpDir, "loopB")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)

	results, err := ScanWriteable(tmpDir)
	if err != nil {
		t.Fatalf("ScanWriteable returned error: %v", err)
	}

	foundReal := false
	for _, r := range results {
		base := filepath.Base(r.Path)
		if base == "link_to_target" || base == "dangling_link" || base == "loopA" || base == "loopB" {
			t.Errorf("symlink %s was improperly included in findings", base)
		}
		if base == "real_target.txt" {
			foundReal = true
		}
	}
	if !foundReal {
		t.Errorf("expected finding for real_target.txt")
	}
}

// testWriteableDACCombinations tests POSIX DAC evaluation order in UserContext.CanWrite (T0.5.9).
func testWriteableDACCombinations(t *testing.T) {
	// 1. Root context (UID 0) can write to any file regardless of mode
	rootCtx := &UserContext{UID: 0, GID: 0}
	if !rootCtx.CanWrite(1000, 1000, 0000) {
		t.Errorf("root context expected to have write permission for mode 0000")
	}

	// 2. Owner match (UID matches file UID): checks ONLY owner write bit (S_IWUSR)
	ownerCtx := &UserContext{UID: 1000, GID: 1000}
	// Mode 0002 has world write but NOT owner write bit: POSIX requires denying write access
	if ownerCtx.CanWrite(1000, 2000, syscall.S_IWOTH) {
		t.Errorf("owner match with mode 0002 must return false under POSIX DAC")
	}
	// Mode 0200 has owner write bit
	if !ownerCtx.CanWrite(1000, 2000, syscall.S_IWUSR) {
		t.Errorf("owner match with mode 0200 must return true")
	}

	// 3. Group match (UID does not match, but GID matches): checks ONLY group write bit (S_IWGRP)
	groupCtx := &UserContext{
		UID:  1000,
		GID:  2000,
		GIDs: map[int]bool{2000: true, 3000: true},
	}
	// Mode 0002 has world write but NOT group write bit: POSIX requires denying write access
	if groupCtx.CanWrite(5000, 2000, syscall.S_IWOTH) {
		t.Errorf("group match with mode 0002 must return false under POSIX DAC")
	}
	// Mode 0020 has group write bit
	if !groupCtx.CanWrite(5000, 2000, syscall.S_IWGRP) {
		t.Errorf("group match with mode 0020 must return true")
	}
	// Secondary group in GIDs map
	if !groupCtx.CanWrite(5000, 3000, syscall.S_IWGRP) {
		t.Errorf("secondary group match in GIDs map must return true")
	}

	// 4. Other (neither UID nor GID matches): checks other write bit (S_IWOTH)
	otherCtx := &UserContext{
		UID:  1000,
		GID:  1000,
		GIDs: map[int]bool{1000: true},
	}
	if !otherCtx.CanWrite(5000, 5000, syscall.S_IWOTH) {
		t.Errorf("other match with mode 0002 must return true")
	}
	if otherCtx.CanWrite(5000, 5000, syscall.S_IWUSR|syscall.S_IWGRP) {
		t.Errorf("other match with mode 0220 must return false")
	}
}

// testWriteableResultLevelGolden compares normalized results to JSON golden (T0.5.10).
func testWriteableResultLevelGolden(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping golden test when running as root")
	}

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:  os.Getuid() + 5000,
		GID:  os.Getgid() + 5000,
		GIDs: map[int]bool{os.Getgid(): true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	tmpDir := t.TempDir()

	deploySh := filepath.Join(tmpDir, "deploy.sh")
	if err := os.WriteFile(deploySh, []byte("#!/bin/sh\necho deploy\n"), 0775); err != nil {
		t.Fatalf("failed to create deploy.sh: %v", err)
	}
	_ = os.Chmod(deploySh, 0775)

	plainTxt := filepath.Join(tmpDir, "plain.txt")
	if err := os.WriteFile(plainTxt, []byte("plain text content\n"), 0666); err != nil {
		t.Fatalf("failed to create plain.txt: %v", err)
	}
	_ = os.Chmod(plainTxt, 0666)

	pyCfg := filepath.Join(tmpDir, "python_runner.cfg")
	if err := os.WriteFile(pyCfg, []byte("config=true\n"), 0666); err != nil {
		t.Fatalf("failed to create python_runner.cfg: %v", err)
	}
	_ = os.Chmod(pyCfg, 0666)

	scriptLog := filepath.Join(tmpDir, "script.log")
	if err := os.WriteFile(scriptLog, []byte("#!/bin/sh\necho log\n"), 0777); err != nil {
		t.Fatalf("failed to create script.log: %v", err)
	}
	_ = os.Chmod(scriptLog, 0777)

	results, err := ScanWriteable(tmpDir)
	if err != nil {
		t.Fatalf("ScanWriteable returned error: %v", err)
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].Path < results[j].Path
	})

	for i := range results {
		results[i].Path = strings.ReplaceAll(results[i].Path, tmpDir, "<TEMP>")
		results[i].Remediation = strings.ReplaceAll(results[i].Remediation, tmpDir, "<TEMP>")
		results[i].OwnerUID = 1000
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		t.Fatalf("failed to encode results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_writeable.json")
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

// testWriteableAuxiliaryScanners verifies that auxiliary scanners in writeable.go run without crashing.
func testWriteableAuxiliaryScanners(t *testing.T) {
	if _, err := ScanSystemdGenerators(); err != nil {
		t.Errorf("ScanSystemdGenerators returned unexpected error: %v", err)
	}
	if _, err := ScanWritableServices(); err != nil {
		t.Errorf("ScanWritableServices returned unexpected error: %v", err)
	}
	if _, err := ScanMotdProfiledHijack(); err != nil {
		t.Errorf("ScanMotdProfiledHijack returned unexpected error: %v", err)
	}
}

// TestIsUserOwnedTempPath tests temp-directory ownership filtering (T3.0.4 / T3.0.6).
func TestIsUserOwnedTempPath(t *testing.T) {
	const currentUID = 1000
	cases := []struct {
		name     string
		path     string
		ownerUID int
		want     bool
	}{
		{"tmp_owned_by_current", "/tmp/mine", currentUID, true},
		{"tmp_owned_by_root", "/tmp/rootfile", 0, false},
		{"var_tmp_owned_by_current", "/var/tmp/mine", currentUID, true},
		{"dev_shm_owned_by_current", "/dev/shm/mine", currentUID, true},
		{"opt_owned_by_current", "/opt/mine", currentUID, false},
		{"tmp_prefix_lookalike", "/tmp2/mine", currentUID, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isUserOwnedTempPath(tc.path, tc.ownerUID, currentUID); got != tc.want {
				t.Errorf("isUserOwnedTempPath(%q, %d, %d) = %v; want %v", tc.path, tc.ownerUID, currentUID, got, tc.want)
			}
		})
	}
}

// TestClassifyWritableRootFile tests root-owned file classification and branch precedence (T3.0.4 / T3.0.6).
func TestClassifyWritableRootFile(t *testing.T) {
	cases := []struct {
		name            string
		path            string
		isExecutable    bool
		wantOK          bool
		wantType        string
		wantRisk        string
		wantReason      string
		wantRemediation string
	}{
		{
			name:            "root_executable_critical",
			path:            "/usr/local/bin/custom_helper",
			isExecutable:    true,
			wantOK:          true,
			wantType:        "Writable (Root)",
			wantRisk:        "CRITICAL",
			wantReason:      "Root-owned executable is writable. Critical privilege escalation vector.",
			wantRemediation: "chmod o-w,g-w /usr/local/bin/custom_helper && chown root:root /usr/local/bin/custom_helper",
		},
		{
			name:            "sensitive_sudoers_critical",
			path:            "/etc/sudoers",
			isExecutable:    false,
			wantOK:          true,
			wantType:        "Writable (Root)",
			wantRisk:        "CRITICAL",
			wantReason:      "Critical system file is world-writable. High risk of system compromise.",
			wantRemediation: "chmod o-w,g-w /etc/sudoers && chown root:root /etc/sudoers",
		},
		{
			name:            "sensitive_ld_so_preload_critical",
			path:            "/etc/ld.so.preload",
			isExecutable:    false,
			wantOK:          true,
			wantType:        "Writable (Root)",
			wantRisk:        "CRITICAL",
			wantReason:      "Critical system file is world-writable. High risk of system compromise.",
			wantRemediation: "chmod o-w,g-w /etc/ld.so.preload && chown root:root /etc/ld.so.preload",
		},
		{
			name:            "sudoers_dropin_critical",
			path:            "/etc/sudoers.d/custom",
			isExecutable:    false,
			wantOK:          true,
			wantType:        "Writable (Root)",
			wantRisk:        "CRITICAL",
			wantReason:      "Critical system file is world-writable. High risk of system compromise.",
			wantRemediation: "chmod o-w,g-w /etc/sudoers.d/custom && chown root:root /etc/sudoers.d/custom",
		},
		{
			name:            "writable_etc_config_high",
			path:            "/etc/lab-root.conf",
			isExecutable:    false,
			wantOK:          true,
			wantType:        "Writable /etc Config (Root)",
			wantRisk:        "HIGH",
			wantReason:      "Root-owned /etc configuration file is writable. Can be abused for privilege escalation.",
			wantRemediation: "chmod 0644 /etc/lab-root.conf",
		},
		{
			name:            "executable_bash_high",
			path:            "/usr/local/bin/bash",
			isExecutable:    true,
			wantOK:          true,
			wantType:        "Writable (Root)",
			wantRisk:        "HIGH",
			wantReason:      "Root-owned executable is writable. Critical privilege escalation vector.",
			wantRemediation: "chmod o-w,g-w /usr/local/bin/bash && chown root:root /usr/local/bin/bash",
		},
		{
			name:         "etc_mtab_ignored",
			path:         "/etc/mtab",
			isExecutable: false,
			wantOK:       false,
		},
		{
			name:         "non_executable_bash_ignored",
			path:         "/opt/bash",
			isExecutable: false,
			wantOK:       false,
		},
		{
			name:         "benign_non_etc_ignored",
			path:         "/opt/motd",
			isExecutable: false,
			wantOK:       false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := classifyWritableRootFile(tc.path, tc.isExecutable)
			if ok != tc.wantOK {
				t.Fatalf("classifyWritableRootFile(%q, %v) ok = %v; want %v", tc.path, tc.isExecutable, ok, tc.wantOK)
			}
			if !tc.wantOK {
				return
			}
			if got.RiskLevel != tc.wantRisk {
				t.Errorf("RiskLevel = %q; want %q", got.RiskLevel, tc.wantRisk)
			}
			if got.Reason != tc.wantReason {
				t.Errorf("Reason = %q; want %q", got.Reason, tc.wantReason)
			}
			if got.Type != tc.wantType || got.OwnerUID != 0 || !got.IsDangerous {
				t.Errorf("unexpected result metadata: %+v", got)
			}
			if got.Remediation != tc.wantRemediation {
				t.Errorf("Remediation = %q; want %q", got.Remediation, tc.wantRemediation)
			}
		})
	}
}

// TestWriteableWorldWritableDirsNoSticky tests world-writable directory detection without sticky bit and boundary controls.
func TestWriteableWorldWritableDirsNoSticky(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping unprivileged world-writable dir test when running as root")
	}

	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = &UserContext{
		UID:  os.Getuid() + 5000,
		GID:  os.Getgid() + 5000,
		GIDs: map[int]bool{os.Getgid(): true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	tmpDir := t.TempDir()
	noStickyDir := filepath.Join(tmpDir, "shared_nosticky")
	if err := os.MkdirAll(noStickyDir, 0777); err != nil {
		t.Fatalf("mkdir noStickyDir: %v", err)
	}
	if err := os.Chmod(noStickyDir, 0777); err != nil {
		t.Fatalf("chmod 0777 noStickyDir: %v", err)
	}

	stickyDir := filepath.Join(tmpDir, "shared_sticky")
	if err := os.MkdirAll(stickyDir, 0777); err != nil {
		t.Fatalf("mkdir stickyDir: %v", err)
	}
	if err := os.Chmod(stickyDir, os.ModeSticky|0777); err != nil {
		t.Fatalf("chmod 1777 stickyDir: %v", err)
	}

	privateDir := filepath.Join(tmpDir, "shared_private")
	if err := os.MkdirAll(privateDir, 0755); err != nil {
		t.Fatalf("mkdir privateDir: %v", err)
	}
	if err := os.Chmod(privateDir, 0755); err != nil {
		t.Fatalf("chmod 0755 privateDir: %v", err)
	}

	results, err := ScanWriteable(tmpDir)
	if err != nil {
		t.Fatalf("ScanWriteable returned error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding for world-writable dir without sticky bit, got %d: %+v", len(results), results)
	}

	got := results[0]
	if got.Path != noStickyDir {
		t.Errorf("Path = %q; want %q", got.Path, noStickyDir)
	}
	if got.Type != "World-Writable Directory (No Sticky Bit)" {
		t.Errorf("Type = %q; want %q", got.Type, "World-Writable Directory (No Sticky Bit)")
	}
	if !got.IsDangerous || got.IsExecutable || got.RiskLevel != "HIGH" {
		t.Errorf("unexpected flags/risk: %+v", got)
	}
	wantRem := "chmod +t,o-w " + noStickyDir
	if got.Remediation != wantRem {
		t.Errorf("Remediation = %q; want %q", got.Remediation, wantRem)
	}

	// Verify /srv/shared (0777 vs 1777) and virtual/ignored path boundaries via evaluateWriteableDir & evaluateWriteableEntry.
	noStickyInfo, err := os.Stat(noStickyDir)
	if err != nil {
		t.Fatalf("stat noStickyDir: %v", err)
	}
	stickyInfo, err := os.Stat(stickyDir)
	if err != nil {
		t.Fatalf("stat stickyDir: %v", err)
	}

	srvRes := evaluateWriteableDir("/srv/shared", noStickyInfo, 0, 1000)
	if len(srvRes) != 1 || srvRes[0].Path != "/srv/shared" || srvRes[0].Type != "World-Writable Directory (No Sticky Bit)" || !srvRes[0].IsDangerous || srvRes[0].Remediation != "chmod +t,o-w /srv/shared" {
		t.Errorf("unexpected evaluateWriteableDir result for /srv/shared (0777): %+v", srvRes)
	}
	if gotSticky := evaluateWriteableDir("/srv/shared", stickyInfo, 0, 1000); len(gotSticky) != 0 {
		t.Errorf("expected 0 findings for /srv/shared (1777), got %+v", gotSticky)
	}
	for _, virt := range []string{"/proc/shared", "/sys/shared", "/dev/shared", "/run/shared"} {
		if gotVirt := evaluateWriteableDir(virt, noStickyInfo, 0, 1000); len(gotVirt) != 0 {
			t.Errorf("expected 0 findings for virtual path %s, got %+v", virt, gotVirt)
		}
	}

	// Verify current-user-owned 0777 directory inside /tmp is suppressed by C1 noise filter.
	if strings.HasPrefix(noStickyDir, "/tmp/") {
		entries, err := os.ReadDir(tmpDir)
		if err != nil {
			t.Fatalf("ReadDir tmpDir: %v", err)
		}
		ownCtx := &UserContext{UID: os.Getuid(), GID: os.Getgid(), GIDs: map[int]bool{os.Getgid(): true}}
		for _, entry := range entries {
			if entry.Name() == "shared_nosticky" {
				if ownRes := evaluateWriteableEntry(noStickyDir, entry, ownCtx); len(ownRes) != 0 {
					t.Errorf("expected 0 findings for current-user-owned /tmp dir %s, got %+v", noStickyDir, ownRes)
				}
			}
		}
	}
}

// TestClassifyWritableOtherUser tests other-user writable file risk classification (T3.0.4 / T3.0.6).
func TestClassifyWritableOtherUser(t *testing.T) {
	cases := []struct {
		name          string
		path          string
		ownerUID      int
		isExecutable  bool
		wantRisk      string
		wantDangerous bool
	}{
		{"non_exec_plain", "/var/data/notes.txt", 1001, false, "MEDIUM", false},
		{"exec_script", "/var/data/deploy.sh", 1002, true, "HIGH", true},
		{"dangerous_name_vim", "/var/data/vim_helper.cfg", 1003, false, "HIGH", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyWritableOtherUser(tc.path, tc.ownerUID, tc.isExecutable)
			if got.RiskLevel != tc.wantRisk {
				t.Errorf("RiskLevel = %q; want %q", got.RiskLevel, tc.wantRisk)
			}
			if got.IsDangerous != tc.wantDangerous {
				t.Errorf("IsDangerous = %v; want %v", got.IsDangerous, tc.wantDangerous)
			}
			if got.Type != "Writable (Other User)" || got.OwnerUID != tc.ownerUID || got.CurrentUserOwns {
				t.Errorf("unexpected result metadata: %+v", got)
			}
		})
	}
}

// TestScanMotdProfiledHijackInternal tests profile.d, update-motd.d, symlink skipping, and /etc/profile (T3.0.7 / T3.1.A3).
func TestScanMotdProfiledHijackInternal(t *testing.T) {
	InitUserContext()
	origCtx := cachedUserCtx
	testUID := os.Getuid()
	testGID := os.Getgid()
	if testUID == 0 {
		testUID = 65534
		testGID = 65534
	}
	cachedUserCtx = &UserContext{
		UID:  testUID,
		GID:  testGID,
		GIDs: map[int]bool{testGID: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	tmpDir := t.TempDir()
	profileDir := filepath.Join(tmpDir, "profile.d")
	motdDir := filepath.Join(tmpDir, "update-motd.d")
	if err := os.MkdirAll(profileDir, 0777); err != nil {
		t.Fatalf("mkdir profile.d: %v", err)
	}
	_ = os.Chmod(profileDir, 0777)
	if err := os.MkdirAll(motdDir, 0755); err != nil {
		t.Fatalf("mkdir update-motd.d: %v", err)
	}

	profileScript := filepath.Join(profileDir, "01-custom.sh")
	if err := os.WriteFile(profileScript, []byte("#!/bin/sh\necho hi\n"), 0777); err != nil {
		t.Fatalf("write profile script: %v", err)
	}
	_ = os.Chmod(profileScript, 0777)

	prunedSubdir := filepath.Join(profileDir, ".git")
	if err := os.MkdirAll(prunedSubdir, 0755); err != nil {
		t.Fatalf("mkdir pruned .git subdir: %v", err)
	}
	prunedScript := filepath.Join(prunedSubdir, "ignored.sh")
	if err := os.WriteFile(prunedScript, []byte("#!/bin/sh\n"), 0777); err != nil {
		t.Fatalf("write pruned script: %v", err)
	}
	_ = os.Chmod(prunedScript, 0777)

	outsideTarget := filepath.Join(tmpDir, "outside.sh")
	if err := os.WriteFile(outsideTarget, []byte("#!/bin/sh\n"), 0777); err != nil {
		t.Fatalf("write outside target: %v", err)
	}
	_ = os.Chmod(outsideTarget, 0777)
	symlinkPath := filepath.Join(profileDir, "99-link.sh")
	if err := os.Symlink(outsideTarget, symlinkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	motdScript := filepath.Join(motdDir, "00-header")
	if err := os.WriteFile(motdScript, []byte("#!/bin/sh\n"), 0444); err != nil {
		t.Fatalf("write motd script: %v", err)
	}
	_ = os.Chmod(motdScript, 0444)
	if err := os.Chmod(motdDir, 0555); err != nil {
		t.Fatalf("chmod motdDir 0555: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(motdDir, 0755)
	})

	targets := []motdHijackTarget{
		{
			path:       profileDir,
			dirType:    "Writable profile.d Directory",
			fileType:   "Writable profile.d Script",
			dirReason:  defaultMotdHijackTargets[0].dirReason,
			fileReason: defaultMotdHijackTargets[0].fileReason,
		},
		{
			path:       motdDir,
			dirType:    "Writable update-motd.d Directory",
			fileType:   "Writable update-motd.d Script",
			dirReason:  defaultMotdHijackTargets[1].dirReason,
			fileReason: defaultMotdHijackTargets[1].fileReason,
		},
	}

	writableProfile := filepath.Join(tmpDir, "profile_rw")
	if err := os.WriteFile(writableProfile, []byte("# rw\n"), 0666); err != nil {
		t.Fatalf("write writable profile: %v", err)
	}
	_ = os.Chmod(writableProfile, 0666)

	results, err := scanMotdProfiledHijackInternal(targets, writableProfile)
	if err != nil {
		t.Fatalf("scanMotdProfiledHijackInternal error: %v", err)
	}
	assertMotdHijackFindings(t, results, profileDir, profileScript, motdDir, symlinkPath, writableProfile)

	roProfile := filepath.Join(tmpDir, "profile_ro")
	if err := os.WriteFile(roProfile, []byte("# ro\n"), 0444); err != nil {
		t.Fatalf("write ro profile: %v", err)
	}
	_ = os.Chmod(roProfile, 0444)

	roResults, err := scanMotdProfiledHijackInternal(nil, roProfile)
	if err != nil {
		t.Fatalf("scanMotdProfiledHijackInternal(ro) error: %v", err)
	}
	if len(roResults) != 0 {
		t.Errorf("expected 0 findings for read-only profile, got %d: %+v", len(roResults), roResults)
	}
}

// assertMotdHijackFindings verifies expected positive and negative findings for TestScanMotdProfiledHijackInternal.
func assertMotdHijackFindings(t *testing.T, results []WriteableResult, profileDir, profileScript, motdDir, symlinkPath, writableProfile string) {
	t.Helper()
	hasDir, hasScript, hasProfile := false, false, false
	for _, r := range results {
		switch {
		case r.Path == profileDir && r.Type == "Writable profile.d Directory":
			hasDir = true
		case r.Path == profileScript && r.Type == "Writable profile.d Script":
			hasScript = true
			if !r.IsExecutable {
				t.Errorf("profile script %s: expected IsExecutable true", r.Path)
			}
		case r.Path == writableProfile && r.Type == "Writable /etc/profile":
			hasProfile = true
			if r.IsExecutable {
				t.Errorf("writable profile %s: expected IsExecutable false", r.Path)
			}
		case r.Path == symlinkPath:
			t.Errorf("symlink %s should have been skipped", symlinkPath)
		case strings.HasSuffix(r.Path, "ignored.sh"):
			t.Errorf("pruned subdir script %s should have been skipped", r.Path)
		case strings.HasPrefix(r.Path, motdDir):
			t.Errorf("non-writable motd path %s should not be flagged", r.Path)
		}
		if r.RiskLevel != "CRITICAL" {
			t.Errorf("expected CRITICAL risk for %s, got %q", r.Path, r.RiskLevel)
		}
	}
	if !hasDir || !hasScript || !hasProfile {
		t.Errorf("missing expected findings: dir=%v script=%v profile=%v (got %+v)", hasDir, hasScript, hasProfile, results)
	}
}

// TestShouldSkipAuxWriteableSubdir tests basename and GlobalIgnoreDirs pruning with /etc and /run exceptions.
func TestShouldSkipAuxWriteableSubdir(t *testing.T) {
	cases := []struct {
		name string
		path string
		want bool
	}{
		{"pruned_git", "/etc/systemd/system/.git", true},
		{"pruned_git_trailing_slash", "/etc/systemd/system/.git/", true},
		{"pruned_svn", "/etc/profile.d/.svn", true},
		{"pruned_hg", "/tmp/test/.hg", true},
		{"pruned_node_modules", "/etc/profile.d/node_modules", true},
		{"pruned_pycache", "/var/app/__pycache__", true},
		{"pruned_cache", "/run/systemd/.cache", true},
		{"pruned_vendor", "/opt/service/vendor", true},
		{"global_ignore_proc", "/proc", true},
		{"global_ignore_proc_child", "/proc/123", true},
		{"global_ignore_docker", "/var/lib/docker/overlay2", true},
		{"allow_etc_systemd_system", "/etc/systemd/system", false},
		{"allow_etc_systemd_wants", "/etc/systemd/system/multi-user.target.wants", false},
		{"allow_etc_profile_d", "/etc/profile.d", false},
		{"allow_etc_update_motd_d", "/etc/update-motd.d", false},
		{"allow_etc_fonts_prefix_exempt", "/etc/fonts", false},
		{"allow_run_systemd", "/run/systemd/system", false},
		{"allow_run_generators", "/run/systemd/system-generators", false},
		{"allow_normal_temp_subdir", "/tmp/systemd-test/override.d", false},
		{"empty_path", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldSkipAuxWriteableSubdir(tc.path); got != tc.want {
				t.Errorf("shouldSkipAuxWriteableSubdir(%q) = %v; want %v", tc.path, got, tc.want)
			}
		})
	}
}

// setupAuxWriteableTestUserContext initializes cachedUserCtx for auxiliary writeable tests and restores it on cleanup.
func setupAuxWriteableTestUserContext(t *testing.T) {
	t.Helper()
	InitUserContext()
	origCtx := cachedUserCtx
	testUID := os.Getuid()
	testGID := os.Getgid()
	if testUID == 0 {
		testUID = 65534
		testGID = 65534
	}
	cachedUserCtx = &UserContext{
		UID:  testUID,
		GID:  testGID,
		GIDs: map[int]bool{testGID: true},
	}
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})
}

// TestScanSystemdGeneratorsInternal tests writable generator directory detection and read-only/file/missing controls.
func TestScanSystemdGeneratorsInternal(t *testing.T) {
	setupAuxWriteableTestUserContext(t)
	tmpDir := t.TempDir()

	writableGen := filepath.Join(tmpDir, "system-generators")
	if err := os.MkdirAll(writableGen, 0777); err != nil {
		t.Fatalf("mkdir writableGen: %v", err)
	}
	_ = os.Chmod(writableGen, 0777)

	roGen := filepath.Join(tmpDir, "user-generators")
	if err := os.MkdirAll(roGen, 0555); err != nil {
		t.Fatalf("mkdir roGen: %v", err)
	}
	if err := os.Chmod(roGen, 0555); err != nil {
		t.Fatalf("chmod roGen 0555: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(roGen, 0755)
	})

	fileGen := filepath.Join(tmpDir, "not-a-dir")
	if err := os.WriteFile(fileGen, []byte("file\n"), 0777); err != nil {
		t.Fatalf("write fileGen: %v", err)
	}
	_ = os.Chmod(fileGen, 0777)

	missingGen := filepath.Join(tmpDir, "missing-generators")
	results := scanSystemdGeneratorsInternal([]string{writableGen, roGen, fileGen, missingGen})

	if len(results) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(results), results)
	}
	got := results[0]
	if got.Path != writableGen {
		t.Errorf("Path = %q; want %q", got.Path, writableGen)
	}
	if got.Type != "Systemd Generator Writable" || got.RiskLevel != "CRITICAL" || !got.IsDangerous || !got.IsExecutable {
		t.Errorf("unexpected finding metadata: %+v", got)
	}
}

// TestScanWritableServicesInternal tests writable .service detection and read-only/symlink/pruned subdir controls.
func TestScanWritableServicesInternal(t *testing.T) {
	setupAuxWriteableTestUserContext(t)
	tmpDir := t.TempDir()

	sysRoot := filepath.Join(tmpDir, "systemd-system")
	nestedDir := filepath.Join(sysRoot, "multi-user.target.wants")
	dropinRoot := filepath.Join(tmpDir, "app.service.d")
	gitDir := filepath.Join(sysRoot, ".git")
	nodeDir := filepath.Join(sysRoot, "node_modules")
	for _, dir := range []string{nestedDir, dropinRoot, gitDir, nodeDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	vulnSvc := filepath.Join(sysRoot, "vuln.service")
	nestedSvc := filepath.Join(nestedDir, "nested.service")
	dropinSvc := filepath.Join(dropinRoot, "override.service")
	outsideSvc := filepath.Join(tmpDir, "outside.service")
	gitSvc := filepath.Join(gitDir, "hook.service")
	nodeSvc := filepath.Join(nodeDir, "pkg.service")
	nonSvc := filepath.Join(sysRoot, "notes.conf")
	for _, p := range []string{vulnSvc, nestedSvc, dropinSvc, outsideSvc, gitSvc, nodeSvc, nonSvc} {
		if err := os.WriteFile(p, []byte("[Service]\nExecStart=/bin/true\n"), 0666); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		_ = os.Chmod(p, 0666)
	}

	roSvc := filepath.Join(sysRoot, "readonly.service")
	if err := os.WriteFile(roSvc, []byte("[Service]\nExecStart=/bin/true\n"), 0444); err != nil {
		t.Fatalf("write roSvc: %v", err)
	}
	_ = os.Chmod(roSvc, 0444)

	linkSvc := filepath.Join(sysRoot, "linked.service")
	if err := os.Symlink(outsideSvc, linkSvc); err != nil {
		t.Fatalf("symlink linkSvc: %v", err)
	}

	missingRoot := filepath.Join(tmpDir, "missing-systemd")
	results := scanWritableServicesInternal([]string{sysRoot, dropinRoot, missingRoot})

	found := make(map[string]WriteableResult, len(results))
	for _, r := range results {
		found[r.Path] = r
		if r.Type != "Writable Systemd Service" || r.RiskLevel != "CRITICAL" || !r.IsDangerous || r.IsExecutable {
			t.Errorf("unexpected finding metadata for %s: %+v", r.Path, r)
		}
	}
	for _, wantPath := range []string{vulnSvc, nestedSvc, dropinSvc} {
		if _, ok := found[wantPath]; !ok {
			t.Errorf("missing expected writable service finding %s (got %+v)", wantPath, results)
		}
	}
	for _, forbidden := range []string{roSvc, nonSvc, linkSvc, gitSvc, nodeSvc} {
		if _, ok := found[forbidden]; ok {
			t.Errorf("unexpected finding for control path %s", forbidden)
		}
	}
	if len(results) != 3 {
		t.Errorf("expected exactly 3 findings, got %d: %+v", len(results), results)
	}
}
