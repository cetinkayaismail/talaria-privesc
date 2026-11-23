package scanners

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestScanFstab(t *testing.T) {
	InitUserContext()
	tmpDir := t.TempDir()
	fstabFile := filepath.Join(tmpDir, "fstab")

	fstabContent := `
# /etc/fstab mock
/dev/sda1   /         ext4    defaults            0 1
/dev/sda2   /home     ext4    defaults            0 2
/dev/sdb1   /mnt/usb  ext4    user,exec           0 0
/dev/sdc1   none      swap    sw                  0 0
tmpfs       /tmp      tmpfs   defaults,nosuid,nodev,noexec 0 0
`
	if err := os.WriteFile(fstabFile, []byte(fstabContent), 0644); err != nil {
		t.Fatalf("failed to write fstab: %v", err)
	}

	results, err := scanFstabInternal(fstabFile)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	// 1. Root partition '/' must NOT be in results
	for _, r := range results {
		if r.MountPoint == "/" {
			t.Errorf("system partition '/' must be skipped, but got: %+v", r)
		}
		if r.MountPoint == "/tmp" {
			t.Errorf("hardened '/tmp' must produce no findings, but got: %+v", r)
		}
	}

	// 2. /mnt/usb has user,exec without nosuid -> CRITICAL
	foundUSB := false
	for _, r := range results {
		if r.MountPoint == "/mnt/usb" {
			foundUSB = true
			if r.RiskLevel != "CRITICAL" {
				t.Errorf("expected CRITICAL for user mount without nosuid, got: %s", r.RiskLevel)
			}
		}
	}
	if !foundUSB {
		t.Errorf("expected finding for /mnt/usb user mount, got none")
	}

	// 3. /home has defaults (missing nosuid) -> HIGH
	foundHome := false
	for _, r := range results {
		if r.MountPoint == "/home" {
			foundHome = true
			if r.RiskLevel != "HIGH" {
				t.Errorf("expected HIGH for /home missing nosuid, got: %s", r.RiskLevel)
			}
		}
	}
	if !foundHome {
		t.Errorf("expected finding for /home missing nosuid, got none")
	}
}

func TestParseFstabEntries(t *testing.T) {
	t.Run("NilReader", func(t *testing.T) {
		if entries := parseFstabEntries(nil); len(entries) != 0 {
			t.Errorf("expected 0 entries for nil reader, got %d", len(entries))
		}
	})

	longOpts := "defaults," + strings.Repeat("x,", 35000) + "user"
	longComment := "# " + strings.Repeat("c", 70*1024)

	cases := []struct {
		name      string
		input     string
		wantCount int
		check     func(t *testing.T, got []fstabEntry)
	}{
		{
			name:      "T3.0.1_Empty",
			input:     "",
			wantCount: 0,
		},
		{
			name:      "T3.0.1_CommentOnlyAndBlankLines",
			input:     "\n   \n\t\t\n# comment\n  # indented comment\n",
			wantCount: 0,
		},
		{
			name:      "T3.0.1_CRLF_And_TabsVsSpaces",
			input:     "/dev/sdb1\t/mnt/usb\text4\tuser,nosuid\t0\t0\r\n/dev/sdc1    /mnt/data   xfs   defaults,noexec   0 0\r\n",
			wantCount: 2,
			check: func(t *testing.T, got []fstabEntry) {
				if got[0].device != "/dev/sdb1" || got[0].mountPoint != "/mnt/usb" || !got[0].opts["user"] || !got[0].opts["nosuid"] {
					t.Errorf("unexpected first CRLF/tab entry: %+v", got[0])
				}
				if got[1].device != "/dev/sdc1" || got[1].mountPoint != "/mnt/data" || got[1].rawOptions != "defaults,noexec" {
					t.Errorf("unexpected second space entry: %+v", got[1])
				}
			},
		},
		{
			name:      "T3.0.2_LineOver64KiB",
			input:     longComment + "\n/dev/sdd1 /mnt/long ext4 " + longOpts + " 0 0\n/dev/sde1 /mnt/after ext4 defaults 0 0\n",
			wantCount: 2,
			check: func(t *testing.T, got []fstabEntry) {
				if got[0].mountPoint != "/mnt/long" || !got[0].opts["user"] {
					t.Errorf("expected oversized >64KiB line to parse without truncation, got %+v", got[0].mountPoint)
				}
				if got[1].mountPoint != "/mnt/after" {
					t.Errorf("expected entry after >64KiB line, got %+v", got[1])
				}
			},
		},
		{
			name:      "T3.0.3_NonUTF8AndNulBytes",
			input:     "# \xff\xfe\x00badheader\n/dev/sdf1 /mnt/raw\xff ext4 defaults\x00,user 0 0\n",
			wantCount: 1,
			check: func(t *testing.T, got []fstabEntry) {
				if got[0].device != "/dev/sdf1" || !got[0].opts["user"] {
					t.Errorf("unexpected non-UTF8/NUL entry: %+v", got[0])
				}
			},
		},
		{
			name:      "T3.1.A10_MissingFields_And_OctalEscape",
			input:     "onlyone\ntwo fields\nthree fields ext4\n//server/share /mnt/my\\040share cifs ro 0 0\n",
			wantCount: 1,
			check: func(t *testing.T, got []fstabEntry) {
				if got[0].mountPoint != `/mnt/my\040share` {
					t.Errorf("expected \\040 escape preserved as-is, got %q", got[0].mountPoint)
				}
			},
		},
		{
			name: "SkipSwapNoneAndSystemMounts",
			input: strings.Join([]string{
				"/dev/sda1 / ext4 defaults 0 1",
				"/dev/sda2 /boot ext4 defaults 0 2",
				"/dev/sda3 /usr ext4 defaults 0 2",
				"/dev/sda4 /var ext4 defaults 0 2",
				"/dev/sda5 none swap sw 0 0",
				"/dev/sda6 swap swap defaults 0 0",
				"/swapfile /swapfile swap defaults 0 0",
				"/dev/sda7 /mnt/kept ext4 defaults 0 0",
			}, "\n"),
			wantCount: 1,
			check: func(t *testing.T, got []fstabEntry) {
				if got[0].mountPoint != "/mnt/kept" {
					t.Errorf("expected only /mnt/kept, got %+v", got[0])
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var r io.Reader = strings.NewReader(tc.input)
			got := parseFstabEntries(r)
			if len(got) != tc.wantCount {
				t.Fatalf("got %d entries, want %d: %+v", len(got), tc.wantCount, got)
			}
			if tc.check != nil {
				tc.check(t, got)
			}
		})
	}
}

func TestClassifyFstabEntries(t *testing.T) {
	const testFstab = "/etc/fstab"

	cases := []struct {
		name          string
		line          string
		wantCount     int
		wantRisk      string
		wantDangerous bool
	}{
		{
			name:          "UserWithoutNosuid_CriticalDangerous",
			line:          "/dev/sdb1 /mnt/usb ext4 user,exec 0 0",
			wantCount:     1,
			wantRisk:      "CRITICAL",
			wantDangerous: true,
		},
		{
			name:          "UsersWithNosuid_HighNotDangerous",
			line:          "/dev/sdb2 /mnt/shared ext4 users,nosuid,noexec 0 0",
			wantCount:     1,
			wantRisk:      "HIGH",
			wantDangerous: false,
		},
		{
			name:          "TmpWithoutNoexecOrNosuid_High",
			line:          "tmpfs /tmp tmpfs defaults 0 0",
			wantCount:     1,
			wantRisk:      "HIGH",
			wantDangerous: false,
		},
		{
			name:      "TmpWithNosuid_Negative",
			line:      "tmpfs /tmp tmpfs defaults,nosuid 0 0",
			wantCount: 0,
		},
		{
			name:          "VarTmpWithoutNosuid_High",
			line:          "tmpfs /var/tmp tmpfs defaults 0 0",
			wantCount:     1,
			wantRisk:      "HIGH",
			wantDangerous: false,
		},
		{
			name:          "DevShmWithoutNosuid_High",
			line:          "tmpfs /dev/shm tmpfs defaults 0 0",
			wantCount:     1,
			wantRisk:      "HIGH",
			wantDangerous: false,
		},
		{
			name:          "NFSWithoutNosuid_High",
			line:          "10.0.0.5:/export /mnt/nfs nfs rw 0 0",
			wantCount:     1,
			wantRisk:      "HIGH",
			wantDangerous: false,
		},
		{
			name:      "NFSWithNosuid_Negative",
			line:      "10.0.0.5:/export /mnt/nfs nfs rw,nosuid 0 0",
			wantCount: 0,
		},
		{
			name:          "NFS4WithoutNosuid_High",
			line:          "10.0.0.5:/export /mnt/nfs4 nfs4 rw 0 0",
			wantCount:     1,
			wantRisk:      "HIGH",
			wantDangerous: false,
		},
		{
			name:      "NFS4WithNosuid_Negative",
			line:      "10.0.0.5:/export /mnt/nfs4 nfs4 rw,nosuid 0 0",
			wantCount: 0,
		},
		{
			name:      "NonSpecialMountDefault_Negative",
			line:      "UUID=1234 /mnt/archive ext4 defaults 0 2",
			wantCount: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry, ok := parseFstabLine(tc.line)
			if !ok {
				t.Fatalf("parseFstabLine unexpectedly skipped %q", tc.line)
			}
			got := evaluateFstabEntry(entry, testFstab, nil)
			if len(got) != tc.wantCount {
				t.Fatalf("got %d findings, want %d: %+v", len(got), tc.wantCount, got)
			}
			if tc.wantCount > 0 {
				if got[0].RiskLevel != tc.wantRisk {
					t.Errorf("RiskLevel = %q, want %q", got[0].RiskLevel, tc.wantRisk)
				}
				if got[0].IsDangerous != tc.wantDangerous {
					t.Errorf("IsDangerous = %v, want %v", got[0].IsDangerous, tc.wantDangerous)
				}
			}
		})
	}
}

func TestFstabBindMountSource(t *testing.T) {
	tmpDir := t.TempDir()
	writableDir := filepath.Join(tmpDir, "writable_src")
	readOnlyDir := filepath.Join(tmpDir, "readonly_src")
	regularFile := filepath.Join(tmpDir, "file_src")

	if err := os.Mkdir(writableDir, 0755); err != nil {
		t.Fatalf("mkdir writableDir: %v", err)
	}
	if err := os.Mkdir(readOnlyDir, 0555); err != nil {
		t.Fatalf("mkdir readOnlyDir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(readOnlyDir, 0755) })
	if err := os.WriteFile(regularFile, []byte("x"), 0644); err != nil {
		t.Fatalf("write regularFile: %v", err)
	}

	wInfo, err := os.Stat(writableDir)
	if err != nil {
		t.Fatalf("stat writableDir: %v", err)
	}
	wStat, ok := wInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected *syscall.Stat_t")
	}

	ownerCtx := &UserContext{UID: int(wStat.Uid), GID: int(wStat.Gid), GIDs: map[int]bool{int(wStat.Gid): true}}
	otherCtx := &UserContext{UID: int(wStat.Uid) + 1, GID: int(wStat.Gid) + 1, GIDs: map[int]bool{int(wStat.Gid) + 1: true}}

	cases := []struct {
		name    string
		line    string
		ctx     *UserContext
		wantHit bool
	}{
		{
			name:    "WritableBindSource_Hit",
			line:    writableDir + " /mnt/target none bind 0 0",
			ctx:     ownerCtx,
			wantHit: true,
		},
		{
			name:    "ReadOnlyBindSource_Negative",
			line:    readOnlyDir + " /mnt/target none bind 0 0",
			ctx:     otherCtx,
			wantHit: false,
		},
		{
			name:    "NilUserContext_Negative",
			line:    writableDir + " /mnt/target none bind 0 0",
			ctx:     nil,
			wantHit: false,
		},
		{
			name:    "NonDirBindSource_Negative",
			line:    regularFile + " /mnt/target none bind 0 0",
			ctx:     ownerCtx,
			wantHit: false,
		},
		{
			name:    "MissingBindOption_Negative",
			line:    writableDir + " /mnt/target ext4 defaults 0 0",
			ctx:     ownerCtx,
			wantHit: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry, ok := parseFstabLine(tc.line)
			if !ok {
				t.Fatalf("parseFstabLine unexpectedly skipped %q", tc.line)
			}
			res, hit := auditBindMountSource(entry, tc.ctx)
			if hit != tc.wantHit {
				t.Fatalf("hit = %v, want %v (res=%+v)", hit, tc.wantHit, res)
			}
			if hit {
				if res.RiskLevel != "HIGH" || !res.IsDangerous {
					t.Errorf("expected HIGH and IsDangerous=true, got RiskLevel=%q IsDangerous=%v", res.RiskLevel, res.IsDangerous)
				}
			}
		})
	}
}

func TestScanFstabInternalMissingFile(t *testing.T) {
	results, err := scanFstabInternal(filepath.Join(t.TempDir(), "nonexistent"))
	if err != nil {
		t.Fatalf("expected nil error for missing fstab, got %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results for missing fstab, got %d", len(results))
	}
}
