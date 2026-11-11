package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestMounts executes characterization tests for scanners/mounts.go (M11 Wave 2).
func TestMounts(t *testing.T) {
	t.Run("T0.5.1_Positive", testMountsPositive)
	t.Run("T0.5.2_NegativeBoundary", testMountsNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testMountsEmptyMissing)
	t.Run("T0.5.4_Malformed", testMountsMalformed)
	t.Run("T0.5.5_LongLine", testMountsLongLine)
	t.Run("T0.5.6_PermissionDenied", testMountsPermissionDenied)
	t.Run("T0.5.7_SymlinkAndTargetInvariants", testMountsSymlinkAndTargetInvariants)
	t.Run("T0.5.8_HostExecution", testMountsHostExecution)
	t.Run("T0.5.9_ContextIndependence", testMountsContextIndependence)
	t.Run("T0.5.10_GoldenJSON", testMountsGoldenJSON)
}

func mirrorScanMountAuditor(path string) ([]MountResult, error) {
	var results []MountResult

	file, err := os.Open(path)
	if err != nil {
		return results, err
	}
	defer file.Close()

	scanner := newLineScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) >= 4 {
			mountPoint := fields[1]
			fsType := fields[2]
			optsStr := fields[3]

			if tempMountTargets[mountPoint] {
				optsList := strings.Split(optsStr, ",")
				optsMap := make(map[string]bool)
				for _, o := range optsList {
					optsMap[o] = true
				}

				if !optsMap["noexec"] {
					results = append(results, MountResult{
						MountPoint:    mountPoint,
						FSType:        fsType,
						Options:       optsStr,
						MissingFlag:   "noexec",
						RiskLevel:     "MEDIUM",
						Reason:        fmt.Sprintf("Temporary storage partition '%s' is missing 'noexec' flag — allows execution of compiled binaries out of RAM/tmp disk", mountPoint),
						ExploitHint:   fmt.Sprintf("mount -o remount,noexec %s", mountPoint),
						Remediation:   fmt.Sprintf("mount -o remount,nodev,nosuid,noexec %s", mountPoint),
						ComplianceTag: "CIS-Linux-1.1.4 / DISA-STIG-V-230230",
						IsDangerous:   true,
					})
				}

				if !optsMap["nosuid"] {
					results = append(results, MountResult{
						MountPoint:    mountPoint,
						FSType:        fsType,
						Options:       optsStr,
						MissingFlag:   "nosuid",
						RiskLevel:     "HIGH",
						Reason:        fmt.Sprintf("Temporary storage partition '%s' is missing 'nosuid' flag — SUID bit honored on binary payload execution", mountPoint),
						ExploitHint:   fmt.Sprintf("mount -o remount,nosuid %s", mountPoint),
						Remediation:   fmt.Sprintf("mount -o remount,nodev,nosuid,noexec %s", mountPoint),
						ComplianceTag: "CIS-Linux-1.1.3 / DISA-STIG-V-230230",
						IsDangerous:   true,
					})
				}
			}
		}
	}

	return results, nil
}

func assertMountResultInvariants(t *testing.T, res MountResult) {
	t.Helper()
	if !tempMountTargets[res.MountPoint] {
		t.Errorf("unexpected MountPoint: %q", res.MountPoint)
	}
	if !res.IsDangerous {
		t.Errorf("expected IsDangerous=true for %s: %+v", res.MountPoint, res)
	}
	if res.FSType == "" || res.Options == "" {
		t.Errorf("expected non-empty FSType and Options: %+v", res)
	}
	switch res.MissingFlag {
	case "noexec":
		if res.RiskLevel != "MEDIUM" {
			t.Errorf("expected RiskLevel MEDIUM for noexec, got %q", res.RiskLevel)
		}
		if res.ComplianceTag != "CIS-Linux-1.1.4 / DISA-STIG-V-230230" {
			t.Errorf("unexpected ComplianceTag for noexec: %q", res.ComplianceTag)
		}
		expHint := fmt.Sprintf("mount -o remount,noexec %s", res.MountPoint)
		if res.ExploitHint != expHint {
			t.Errorf("expected ExploitHint %q, got %q", expHint, res.ExploitHint)
		}
	case "nosuid":
		if res.RiskLevel != "HIGH" {
			t.Errorf("expected RiskLevel HIGH for nosuid, got %q", res.RiskLevel)
		}
		if res.ComplianceTag != "CIS-Linux-1.1.3 / DISA-STIG-V-230230" {
			t.Errorf("unexpected ComplianceTag for nosuid: %q", res.ComplianceTag)
		}
		expHint := fmt.Sprintf("mount -o remount,nosuid %s", res.MountPoint)
		if res.ExploitHint != expHint {
			t.Errorf("expected ExploitHint %q, got %q", expHint, res.ExploitHint)
		}
	default:
		t.Errorf("unexpected MissingFlag: %q", res.MissingFlag)
	}
	expRem := fmt.Sprintf("mount -o remount,nodev,nosuid,noexec %s", res.MountPoint)
	if res.Remediation != expRem {
		t.Errorf("expected Remediation %q, got %q", expRem, res.Remediation)
	}
	if !strings.Contains(res.Reason, res.MountPoint) || !strings.Contains(res.Reason, res.MissingFlag) {
		t.Errorf("reason mismatch: %q", res.Reason)
	}
}

func testMountsPositive(t *testing.T) {
	testMountsPositiveNoexecOnly(t)
	testMountsPositiveNosuidOnly(t)
	testMountsPositiveBothMissing(t)
}

func testMountsPositiveNoexecOnly(t *testing.T) {
	tmpDir := t.TempDir()
	mountsPath := filepath.Join(tmpDir, "mounts_noexec")
	content := strings.Join([]string{
		"tmpfs /dev/shm tmpfs rw,nosuid,nodev,relatime 0 0",
		"tmpfs /tmp tmpfs rw,nosuid,nodev,relatime 0 0",
		"tmpfs /var/tmp tmpfs rw,nosuid,nodev,relatime 0 0",
		"tmpfs /run/shm tmpfs rw,nosuid,nodev,relatime 0 0",
	}, "\n")
	if err := os.WriteFile(mountsPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write mounts file: %v", err)
	}

	results, err := mirrorScanMountAuditor(mountsPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("expected 4 findings for missing noexec, got %d", len(results))
	}
	for _, res := range results {
		assertMountResultInvariants(t, res)
		if res.MissingFlag != "noexec" || res.RiskLevel != "MEDIUM" {
			t.Errorf("expected noexec MEDIUM, got %+v", res)
		}
	}
}

func testMountsPositiveNosuidOnly(t *testing.T) {
	tmpDir := t.TempDir()
	mountsPath := filepath.Join(tmpDir, "mounts_nosuid")
	content := strings.Join([]string{
		"tmpfs /dev/shm tmpfs rw,noexec,nodev,relatime 0 0",
		"tmpfs /tmp tmpfs rw,noexec,nodev,relatime 0 0",
		"tmpfs /var/tmp tmpfs rw,noexec,nodev,relatime 0 0",
		"tmpfs /run/shm tmpfs rw,noexec,nodev,relatime 0 0",
	}, "\n")
	if err := os.WriteFile(mountsPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write mounts file: %v", err)
	}

	results, err := mirrorScanMountAuditor(mountsPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("expected 4 findings for missing nosuid, got %d", len(results))
	}
	for _, res := range results {
		assertMountResultInvariants(t, res)
		if res.MissingFlag != "nosuid" || res.RiskLevel != "HIGH" {
			t.Errorf("expected nosuid HIGH, got %+v", res)
		}
	}
}

func testMountsPositiveBothMissing(t *testing.T) {
	tmpDir := t.TempDir()
	mountsPath := filepath.Join(tmpDir, "mounts_both")
	content := strings.Join([]string{
		"tmpfs /dev/shm tmpfs rw,nodev,relatime 0 0",
		"tmpfs /tmp tmpfs rw,nodev,relatime 0 0",
		"tmpfs /var/tmp tmpfs rw,nodev,relatime 0 0",
		"tmpfs /run/shm tmpfs rw,nodev,relatime 0 0",
	}, "\n")
	if err := os.WriteFile(mountsPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write mounts file: %v", err)
	}

	results, err := mirrorScanMountAuditor(mountsPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 8 {
		t.Fatalf("expected 8 findings for both missing flags across 4 mounts, got %d", len(results))
	}
	targets := []string{"/dev/shm", "/tmp", "/var/tmp", "/run/shm"}
	for i, target := range targets {
		rNoexec := results[i*2]
		rNosuid := results[i*2+1]
		assertMountResultInvariants(t, rNoexec)
		assertMountResultInvariants(t, rNosuid)
		if rNoexec.MountPoint != target || rNoexec.MissingFlag != "noexec" {
			t.Errorf("expected noexec first for %s, got %+v", target, rNoexec)
		}
		if rNosuid.MountPoint != target || rNosuid.MissingFlag != "nosuid" {
			t.Errorf("expected nosuid second for %s, got %+v", target, rNosuid)
		}
	}
}

func testMountsNegativeBoundary(t *testing.T) {
	testMountsNegativeHardenedAndNonTargets(t)
	testMountsNegativeOptionsAndComments(t)
}

func testMountsNegativeHardenedAndNonTargets(t *testing.T) {
	tmpDir := t.TempDir()
	mountsPath := filepath.Join(tmpDir, "mounts_hardened")
	content := strings.Join([]string{
		"tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime 0 0",
		"tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,relatime 0 0",
		"tmpfs /var/tmp tmpfs rw,nosuid,nodev,noexec,relatime 0 0",
		"tmpfs /run/shm tmpfs rw,nosuid,nodev,noexec,relatime 0 0",
		"/dev/sda1 / ext4 rw,relatime 0 0",
		"/dev/sda2 /boot ext4 rw,relatime 0 0",
		"/dev/sda3 /home ext4 rw,relatime 0 0",
		"/dev/sda4 /var ext4 rw,relatime 0 0",
		"tmpfs /tmp/sub tmpfs rw,relatime 0 0",
		"tmpfs /dev/shm2 tmpfs rw,relatime 0 0",
		"tmpfs /run tmpfs rw,relatime 0 0",
		"tmpfs /var/tmp/nested tmpfs rw,relatime 0 0",
	}, "\n")
	if err := os.WriteFile(mountsPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write mounts file: %v", err)
	}

	results, err := mirrorScanMountAuditor(mountsPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for hardened and non-target mounts, got %d: %+v", len(results), results)
	}
}

func testMountsNegativeOptionsAndComments(t *testing.T) {
	tmpDir := t.TempDir()
	mountsPath := filepath.Join(tmpDir, "mounts_opts")
	content := strings.Join([]string{
		"# tmpfs /tmp tmpfs rw 0 0",
		"   # tmpfs /dev/shm tmpfs rw 0 0",
		"tmpfs /tmp tmpfs rw,noexec2,xnoexec,nosuid_ext,xnosuid,nosuid_false 0 0",
		"tmpfs /var/tmp tmpfs rw,custom_opt,noexec,another,nosuid,last 0 0",
	}, "\n")
	if err := os.WriteFile(mountsPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write mounts file: %v", err)
	}

	results, err := mirrorScanMountAuditor(mountsPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 findings for substring lookalikes on /tmp, got %d: %+v", len(results), results)
	}
	if results[0].MountPoint != "/tmp" || results[1].MountPoint != "/tmp" {
		t.Errorf("expected findings only for /tmp, got %+v", results)
	}
}

func testMountsEmptyMissing(t *testing.T) {
	tmpDir := t.TempDir()

	// Missing file returns error
	_, err := mirrorScanMountAuditor(filepath.Join(tmpDir, "nonexistent"))
	if err == nil {
		t.Fatalf("expected error for nonexistent mounts file, got nil")
	}

	// Empty file returns 0 findings and nil error
	emptyPath := filepath.Join(tmpDir, "empty")
	if err := os.WriteFile(emptyPath, []byte(""), 0644); err != nil {
		t.Fatalf("failed to write empty file: %v", err)
	}
	resEmpty, err := mirrorScanMountAuditor(emptyPath)
	if err != nil || len(resEmpty) != 0 {
		t.Fatalf("expected 0 findings and nil error for empty file, got %v, err: %v", resEmpty, err)
	}

	// Whitespace-only file returns 0 findings and nil error
	wsPath := filepath.Join(tmpDir, "whitespace")
	if err := os.WriteFile(wsPath, []byte("   \n\t  \n \n"), 0644); err != nil {
		t.Fatalf("failed to write whitespace file: %v", err)
	}
	resWS, err := mirrorScanMountAuditor(wsPath)
	if err != nil || len(resWS) != 0 {
		t.Fatalf("expected 0 findings and nil error for whitespace file, got %v, err: %v", resWS, err)
	}
}

func testMountsMalformed(t *testing.T) {
	tmpDir := t.TempDir()
	mountsPath := filepath.Join(tmpDir, "malformed")
	content := strings.Join([]string{
		"tmpfs\n",
		"tmpfs /tmp\n",
		"tmpfs /tmp tmpfs\n",
		string([]byte{0x00, 0xff, 0xfe, 0x01, 0x02, '\n'}),
		"tmpfs /tmp tmpfs rw\r\n",
		"tmpfs /dev/shm tmpfs rw 0 0 trailing col1 col2\n",
		"tmpfs /var/tmp tmpfs rw 0 0\n",
		"tmpfs /var/tmp tmpfs rw 0 0\n",
	}, "")
	if err := os.WriteFile(mountsPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write malformed mounts file: %v", err)
	}

	results, err := mirrorScanMountAuditor(mountsPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 8 {
		t.Fatalf("expected 8 findings for malformed test, got %d: %+v", len(results), results)
	}
	for _, res := range results {
		assertMountResultInvariants(t, res)
	}
}

func testMountsLongLine(t *testing.T) {
	tmpDir := t.TempDir()
	mountsPath := filepath.Join(tmpDir, "long_line")

	longOpts := "rw," + strings.Repeat("opt_param=value,", 4500)
	longLine := fmt.Sprintf("tmpfs /tmp tmpfs %s 0 0\n", longOpts)

	if err := os.WriteFile(mountsPath, []byte(longLine), 0644); err != nil {
		t.Fatalf("failed to write long mounts file: %v", err)
	}

	results, err := mirrorScanMountAuditor(mountsPath)
	if err != nil {
		t.Fatalf("unexpected error scanning line > 64 KiB: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 findings for long line, got %d", len(results))
	}
	if results[0].MountPoint != "/tmp" || results[0].MissingFlag != "noexec" {
		t.Errorf("expected noexec finding on /tmp, got %+v", results[0])
	}
	if results[1].MountPoint != "/tmp" || results[1].MissingFlag != "nosuid" {
		t.Errorf("expected nosuid finding on /tmp, got %+v", results[1])
	}
}

func testMountsPermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping permission denied test when running as root")
	}
	tmpDir := t.TempDir()
	unreadablePath := filepath.Join(tmpDir, "unreadable_mounts")
	if err := os.WriteFile(unreadablePath, []byte("tmpfs /tmp tmpfs rw 0 0\n"), 0000); err != nil {
		t.Fatalf("failed to create unreadable file: %v", err)
	}

	_, err := mirrorScanMountAuditor(unreadablePath)
	if err == nil {
		t.Fatalf("expected permission denied error, got nil")
	}
}

func testMountsSymlinkAndTargetInvariants(t *testing.T) {
	expectedKeys := []string{"/dev/shm", "/tmp", "/var/tmp", "/run/shm"}
	if len(tempMountTargets) != len(expectedKeys) {
		t.Fatalf("expected %d targets in tempMountTargets, got %d", len(expectedKeys), len(tempMountTargets))
	}
	for _, k := range expectedKeys {
		if !tempMountTargets[k] {
			t.Errorf("expected tempMountTargets[%s]=true", k)
		}
	}

	tmpDir := t.TempDir()
	realPath := filepath.Join(tmpDir, "real_mounts")
	if err := os.WriteFile(realPath, []byte("tmpfs /tmp tmpfs rw 0 0\n"), 0644); err != nil {
		t.Fatalf("failed to write real file: %v", err)
	}

	validSymlink := filepath.Join(tmpDir, "valid_symlink")
	if err := os.Symlink(realPath, validSymlink); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}
	res, err := mirrorScanMountAuditor(validSymlink)
	if err != nil || len(res) != 2 {
		t.Fatalf("expected 2 findings via valid symlink, got %d, err: %v", len(res), err)
	}

	danglingSymlink := filepath.Join(tmpDir, "dangling_symlink")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent"), danglingSymlink); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	if _, err := mirrorScanMountAuditor(danglingSymlink); err == nil {
		t.Fatalf("expected error for dangling symlink, got nil")
	}

	cycleA := filepath.Join(tmpDir, "cycle_a")
	cycleB := filepath.Join(tmpDir, "cycle_b")
	_ = os.Symlink(cycleB, cycleA)
	_ = os.Symlink(cycleA, cycleB)
	if _, err := mirrorScanMountAuditor(cycleA); err == nil {
		t.Fatalf("expected error for circular symlink, got nil")
	}
}

func testMountsHostExecution(t *testing.T) {
	hostResults, err := ScanMountAuditor()
	if err != nil {
		t.Fatalf("ScanMountAuditor() failed on host: %v", err)
	}

	mirrorResults, err := mirrorScanMountAuditor("/proc/mounts")
	if err != nil {
		t.Fatalf("mirrorScanMountAuditor(/proc/mounts) failed: %v", err)
	}

	if len(hostResults) != len(mirrorResults) {
		t.Fatalf("hostResults count (%d) does not match mirrorResults count (%d)", len(hostResults), len(mirrorResults))
	}

	for i := range hostResults {
		if !reflect.DeepEqual(hostResults[i], mirrorResults[i]) {
			t.Errorf("mismatch at index %d:\nhost:   %+v\nmirror: %+v", i, hostResults[i], mirrorResults[i])
		}
		assertMountResultInvariants(t, hostResults[i])
	}
}

func testMountsContextIndependence(t *testing.T) {
	origCtx := cachedUserCtx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	cachedUserCtx = nil
	resNil, errNil := ScanMountAuditor()
	if errNil != nil {
		t.Fatalf("ScanMountAuditor failed with nil ctx: %v", errNil)
	}

	cachedUserCtx = &UserContext{UID: 0, GID: 0, Username: "root"}
	resRoot, errRoot := ScanMountAuditor()
	if errRoot != nil {
		t.Fatalf("ScanMountAuditor failed with root ctx: %v", errRoot)
	}

	cachedUserCtx = &UserContext{UID: 1000, GID: 1000, Username: "user"}
	resUser, errUser := ScanMountAuditor()
	if errUser != nil {
		t.Fatalf("ScanMountAuditor failed with user ctx: %v", errUser)
	}

	if !reflect.DeepEqual(resNil, resRoot) {
		t.Errorf("resNil does not match resRoot")
	}
	if !reflect.DeepEqual(resNil, resUser) {
		t.Errorf("resNil does not match resUser")
	}
}

func testMountsGoldenJSON(t *testing.T) {
	tmpDir := t.TempDir()
	mountsPath := filepath.Join(tmpDir, "golden_proc_mounts")
	content := strings.Join([]string{
		"sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0",
		"proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0",
		"udev /dev devtmpfs rw,nosuid,relatime,size=7942432k,nr_inodes=1985608,mode=755 0 0",
		"tmpfs /dev/shm tmpfs rw,nosuid,nodev,relatime 0 0",
		"tmpfs /tmp tmpfs rw,relatime 0 0",
		"tmpfs /var/tmp tmpfs rw,noexec,nodev,relatime 0 0",
		"tmpfs /run/shm tmpfs rw,nodev,relatime 0 0",
		"/dev/sda1 / ext4 rw,relatime 0 0",
	}, "\n")
	if err := os.WriteFile(mountsPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write golden mounts fixture: %v", err)
	}

	results, err := mirrorScanMountAuditor(mountsPath)
	if err != nil {
		t.Fatalf("failed to parse golden fixture: %v", err)
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_mounts.json")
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
