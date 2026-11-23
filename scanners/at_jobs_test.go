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

func TestScanAtJobs(t *testing.T) {
	InitUserContext()
	tmpDir := t.TempDir()

	spoolDir := filepath.Join(tmpDir, "atjobs")
	if err := os.Mkdir(spoolDir, 0755); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}

	atAllow := filepath.Join(tmpDir, "at.allow")
	atDeny := filepath.Join(tmpDir, "at.deny")

	// 1. FP: atd is NOT active -> must return 0 findings immediately
	res, err := scanAtJobsInternal(false, []string{spoolDir}, atAllow, atDeny)
	if err != nil || len(res) != 0 {
		t.Fatalf("expected 0 findings when atd is inactive, got %d, err: %v", len(res), err)
	}

	// 2. TP: atd is active and spool directory is writable by user
	res, err = scanAtJobsInternal(true, []string{spoolDir}, atAllow, atDeny)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	foundSpool := false
	for _, r := range res {
		if r.Path == spoolDir {
			foundSpool = true
			if r.RiskLevel != "CRITICAL" {
				t.Errorf("expected CRITICAL for writable spool dir, got: %s", r.RiskLevel)
			}
		}
	}
	if !foundSpool {
		t.Errorf("expected finding for writable spool directory, got none")
	}

	// 3. TP: Writable job file in spool
	jobFile := filepath.Join(spoolDir, "a0000101a01")
	if err := os.WriteFile(jobFile, []byte("#!/bin/sh\n"), 0666); err != nil {
		t.Fatalf("failed to write job file: %v", err)
	}
	if err := os.Chmod(jobFile, 0666); err != nil {
		t.Fatalf("failed to chmod job file: %v", err)
	}

	userCtx := GetUserContext()
	origUID := userCtx.UID
	origThresh := atJobPrivilegedThreshold
	atJobPrivilegedThreshold = origUID + 1000
	userCtx.UID = 9999
	defer func() {
		userCtx.UID = origUID
		atJobPrivilegedThreshold = origThresh
	}()

	res, err = scanAtJobsInternal(true, []string{spoolDir}, atAllow, atDeny)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	foundJob := false
	for _, r := range res {
		if r.Path == jobFile {
			foundJob = true
			if r.RiskLevel != "CRITICAL" {
				t.Errorf("expected CRITICAL for writable job file, got: %s", r.RiskLevel)
			}
		}
	}
	if !foundJob {
		t.Errorf("expected finding for writable job file %s, got none", jobFile)
	}
}

type mockAtFileInfo struct {
	name string
	mode fs.FileMode
	sys  any
}

func (m mockAtFileInfo) Name() string       { return m.name }
func (m mockAtFileInfo) Size() int64        { return 0 }
func (m mockAtFileInfo) Mode() fs.FileMode  { return m.mode }
func (m mockAtFileInfo) ModTime() time.Time { return time.Time{} }
func (m mockAtFileInfo) IsDir() bool        { return m.mode.IsDir() }
func (m mockAtFileInfo) Sys() any           { return m.sys }

func TestParseAtAccessListContains(t *testing.T) {
	t.Run("NilReader", func(t *testing.T) {
		if parseAtAccessListContains(nil, "alice") {
			t.Errorf("expected false for nil reader")
		}
	})

	longLine := strings.Repeat("otheruser_", 8000) // >64 KiB before match

	cases := []struct {
		name     string
		input    string
		username string
		want     bool
	}{
		{
			name:     "T3.0.1_Empty",
			input:    "",
			username: "alice",
			want:     false,
		},
		{
			name:     "T3.0.1_BlankLinesOnly",
			input:    "\n   \n\t\t\n  \t \n",
			username: "alice",
			want:     false,
		},
		{
			name:     "T3.0.1_BlankLinesBeforeMatch",
			input:    "\n   \n\t\t\nalice\n",
			username: "alice",
			want:     true,
		},
		{
			name:     "T3.0.1_CRLF_Match",
			input:    "bob\r\nalice\r\ncharlie\r\n",
			username: "alice",
			want:     true,
		},
		{
			name:     "T3.0.1_CRLF_NoMatch",
			input:    "bob\r\ncharlie\r\n",
			username: "alice",
			want:     false,
		},
		{
			name:     "T3.0.1_TabsAndSpacesAroundUsername",
			input:    "\t  alice  \t\n",
			username: "alice",
			want:     true,
		},
		{
			name:     "T3.0.1_ExactMatchRequired",
			input:    "alice2\nmyalice\nalice bob\n",
			username: "alice",
			want:     false,
		},
		{
			name:     "T3.0.2_Over64KiBLineBeforeMatch",
			input:    longLine + "\nalice\n",
			username: "alice",
			want:     true,
		},
		{
			name:     "T3.0.2_Over64KiBLineNoMatch",
			input:    longLine + "\nbob\n",
			username: "alice",
			want:     false,
		},
		{
			name:     "T3.0.3_NonUTF8AndNulBytesBeforeMatch",
			input:    "\xff\xfe\x00baduser\nalice\n",
			username: "alice",
			want:     true,
		},
		{
			name:     "T3.0.3_NonUTF8AndNulBytesAttachedNoMatch",
			input:    "\xff\x00alice\n",
			username: "alice",
			want:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseAtAccessListContains(strings.NewReader(tc.input), tc.username)
			if got != tc.want {
				t.Errorf("parseAtAccessListContains(%q) = %v, want %v", tc.username, got, tc.want)
			}
		})
	}
}

func TestUserInAtAccessFile(t *testing.T) {
	tmpDir := t.TempDir()
	allowPath := filepath.Join(tmpDir, "at.allow")
	if err := os.WriteFile(allowPath, []byte("bob\n  alice  \n"), 0644); err != nil {
		t.Fatalf("write at.allow: %v", err)
	}

	exists, listed := userInAtAccessFile(filepath.Join(tmpDir, "missing"), "alice")
	if exists || listed {
		t.Errorf("missing file: got (%v, %v), want (false, false)", exists, listed)
	}

	exists, listed = userInAtAccessFile(allowPath, "alice")
	if !exists || !listed {
		t.Errorf("listed user: got (%v, %v), want (true, true)", exists, listed)
	}

	exists, listed = userInAtAccessFile(allowPath, "charlie")
	if !exists || listed {
		t.Errorf("unlisted user: got (%v, %v), want (true, false)", exists, listed)
	}
}

func TestIsAtSpoolDirWritable(t *testing.T) {
	nonRoot := &UserContext{UID: 1000, GID: 1000, Username: "alice", GIDs: map[int]bool{1000: true, 2000: true}}
	rootCtx := &UserContext{UID: 0, GID: 0, Username: "root", GIDs: map[int]bool{0: true}}

	dirWith := func(uid, gid uint32, perm fs.FileMode) os.FileInfo {
		return mockAtFileInfo{
			name: "atjobs",
			mode: fs.ModeDir | perm,
			sys:  &syscall.Stat_t{Uid: uid, Gid: gid},
		}
	}

	cases := []struct {
		name string
		info os.FileInfo
		ctx  *UserContext
		want bool
	}{
		{"NilFileInfo", nil, nonRoot, false},
		{"NilUserCtx", dirWith(0, 0, 0777), nil, false},
		{"NonStatSys", mockAtFileInfo{name: "x", mode: fs.ModeDir | 0777, sys: nil}, nonRoot, false},
		{"NonRoot_OwnerWritable", dirWith(1000, 0, 0700), nonRoot, true},
		{"NonRoot_OwnerReadOnly", dirWith(1000, 0, 0555), nonRoot, false},
		{"NonRoot_GroupWritableMember", dirWith(0, 2000, 0770), nonRoot, true},
		{"NonRoot_GroupWritableNonMember", dirWith(0, 3000, 0770), nonRoot, false},
		{"NonRoot_WorldWritable", dirWith(0, 0, 0757), nonRoot, true},
		{"Root_Standard0700", dirWith(0, 0, 0700), rootCtx, false},
		{"Root_Group0720_Gid0", dirWith(0, 0, 0720), rootCtx, false},
		{"Root_Group0720_NonZeroGid", dirWith(0, 42, 0720), rootCtx, true},
		{"Root_WorldWritable", dirWith(0, 0, 0702), rootCtx, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isAtSpoolDirWritable(tc.info, tc.ctx); got != tc.want {
				t.Errorf("isAtSpoolDirWritable() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestClassifyAtAccessControl(t *testing.T) {
	userCtx := &UserContext{UID: 1000, GID: 1000, Username: "alice", GIDs: map[int]bool{1000: true}}
	rootCtx := &UserContext{UID: 0, GID: 0, Username: "root", GIDs: map[int]bool{0: true}}

	cases := []struct {
		name      string
		allowBody *string
		denyBody  *string
		ctx       *UserContext
		wantHit   bool
		wantAllow bool // when wantHit is true, expect Path == allowPath (else denyPath)
	}{
		{
			name:    "NilUserContext",
			ctx:     nil,
			wantHit: false,
		},
		{
			name:      "T3.1.A9_NeitherAllowNorDeny",
			ctx:       userCtx,
			wantHit:   false,
		},
		{
			name:      "T3.1.A9_OnlyDeny_UserNotListed",
			denyBody:  strPtr("bob\ncharlie\n"),
			ctx:       userCtx,
			wantHit:   true,
			wantAllow: false,
		},
		{
			name:     "T3.1.A9_OnlyDeny_UserListed",
			denyBody: strPtr("bob\n  alice \n"),
			ctx:      userCtx,
			wantHit:  false,
		},
		{
			name:      "T3.1.A9_OnlyDeny_EmptyFile",
			denyBody:  strPtr(""),
			ctx:       userCtx,
			wantHit:   true,
			wantAllow: false,
		},
		{
			name:      "T3.1.A9_OnlyAllow_UserListed",
			allowBody: strPtr("alice\n"),
			ctx:       userCtx,
			wantHit:   true,
			wantAllow: true,
		},
		{
			name:      "T3.1.A9_OnlyAllow_UserNotListed",
			allowBody: strPtr("bob\n"),
			ctx:       userCtx,
			wantHit:   false,
		},
		{
			name:      "T3.1.A9_OnlyAllow_EmptyFile",
			allowBody: strPtr(""),
			ctx:       userCtx,
			wantHit:   false,
		},
		{
			name:      "T3.1.A9_BothPresent_AllowTakesPrecedence_Permits",
			allowBody: strPtr("alice\n"),
			denyBody:  strPtr("alice\n"),
			ctx:       userCtx,
			wantHit:   true,
			wantAllow: true,
		},
		{
			name:      "T3.1.A9_BothPresent_AllowTakesPrecedence_Denies",
			allowBody: strPtr("bob\n"),
			denyBody:  strPtr("bob\n"),
			ctx:       userCtx,
			wantHit:   false,
		},
		{
			name:      "T3.1.A9_RootUIDZero_Suppressed",
			allowBody: strPtr("root\n"),
			denyBody:  strPtr(""),
			ctx:       rootCtx,
			wantHit:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			allowPath := filepath.Join(tmpDir, "at.allow")
			denyPath := filepath.Join(tmpDir, "at.deny")
			if tc.allowBody != nil {
				if err := os.WriteFile(allowPath, []byte(*tc.allowBody), 0644); err != nil {
					t.Fatalf("write at.allow: %v", err)
				}
			}
			if tc.denyBody != nil {
				if err := os.WriteFile(denyPath, []byte(*tc.denyBody), 0644); err != nil {
					t.Fatalf("write at.deny: %v", err)
				}
			}

			res, hit := classifyAtAccessControl(allowPath, denyPath, tc.ctx)
			if hit != tc.wantHit {
				t.Fatalf("hit = %v, want %v (res=%+v)", hit, tc.wantHit, res)
			}
			if hit {
				wantPath := denyPath
				if tc.wantAllow {
					wantPath = allowPath
				}
				if res.Path != wantPath {
					t.Errorf("Path = %q, want %q", res.Path, wantPath)
				}
				if res.RiskLevel != "MEDIUM" || res.IsDangerous || res.ComplianceTag != "CIS-Linux-5.1.8" {
					t.Errorf("unexpected finding metadata: %+v", res)
				}
			}
		})
	}
}

func TestScanAtJobsInternalAccessAndSpoolEntries(t *testing.T) {
	InitUserContext()
	userCtx := GetUserContext()
	origUID := userCtx.UID
	origUsername := userCtx.Username
	origThresh := atJobPrivilegedThreshold
	t.Cleanup(func() {
		userCtx.UID = origUID
		userCtx.Username = origUsername
		atJobPrivilegedThreshold = origThresh
	})

	t.Run("AccessControlViaScanAtJobsInternal", func(t *testing.T) {
		tmpDir := t.TempDir()
		missingSpool := filepath.Join(tmpDir, "missing_spool")
		allowPath := filepath.Join(tmpDir, "at.allow")
		denyPath := filepath.Join(tmpDir, "at.deny")

		userCtx.UID = 1000
		userCtx.Username = "alice"

		// Only at.deny without user -> MEDIUM finding
		if err := os.WriteFile(denyPath, []byte("bob\n"), 0644); err != nil {
			t.Fatalf("write at.deny: %v", err)
		}
		res, err := scanAtJobsInternal(true, []string{missingSpool}, allowPath, denyPath)
		if err != nil {
			t.Fatalf("scanAtJobsInternal error: %v", err)
		}
		if len(res) != 1 || res[0].Path != denyPath || res[0].RiskLevel != "MEDIUM" {
			t.Fatalf("expected 1 MEDIUM finding on %s, got %+v", denyPath, res)
		}

		// at.allow overrides at.deny
		if err := os.WriteFile(allowPath, []byte("bob\n"), 0644); err != nil {
			t.Fatalf("write at.allow: %v", err)
		}
		res, err = scanAtJobsInternal(true, []string{missingSpool}, allowPath, denyPath)
		if err != nil || len(res) != 0 {
			t.Fatalf("expected 0 findings when at.allow excludes user, got %+v (err=%v)", res, err)
		}
	})

	t.Run("SpoolEntriesFilteringAndReadOnlyVsWritable", func(t *testing.T) {
		tmpDir := t.TempDir()
		spoolDir := filepath.Join(tmpDir, "atjobs")
		if err := os.Mkdir(spoolDir, 0755); err != nil {
			t.Fatalf("mkdir spoolDir: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(spoolDir, 0755) })

		// Skipped entries: dotfile, "spool", and non-regular subdir
		if err := os.WriteFile(filepath.Join(spoolDir, ".SEQ"), []byte("1\n"), 0666); err != nil {
			t.Fatalf("write .SEQ: %v", err)
		}
		if err := os.WriteFile(filepath.Join(spoolDir, "spool"), []byte("x"), 0666); err != nil {
			t.Fatalf("write spool file: %v", err)
		}
		if err := os.Mkdir(filepath.Join(spoolDir, "subdir"), 0777); err != nil {
			t.Fatalf("mkdir subdir: %v", err)
		}
		// Read-only job script -> skipped
		roJob := filepath.Join(spoolDir, "a00001")
		if err := os.WriteFile(roJob, []byte("#!/bin/sh\n"), 0444); err != nil {
			t.Fatalf("write roJob: %v", err)
		}
		// Writable job script -> CRITICAL finding
		rwJob := filepath.Join(spoolDir, "a00002")
		if err := os.WriteFile(rwJob, []byte("#!/bin/sh\n"), 0666); err != nil {
			t.Fatalf("write rwJob: %v", err)
		}
		if err := os.Chmod(rwJob, 0666); err != nil {
			t.Fatalf("chmod rwJob: %v", err)
		}
		if err := os.Chmod(spoolDir, 0555); err != nil {
			t.Fatalf("chmod spoolDir: %v", err)
		}

		// Simulate a different non-root user so file owner (origUID) != userCtx.UID
		// and file owner < atJobPrivilegedThreshold.
		atJobPrivilegedThreshold = origUID + 1000
		userCtx.UID = origUID + 5000
		userCtx.Username = "attacker"

		allowPath := filepath.Join(tmpDir, "at.allow")
		if err := os.WriteFile(allowPath, []byte("attacker\n"), 0644); err != nil {
			t.Fatalf("write at.allow: %v", err)
		}

		res, err := scanAtJobsInternal(true, []string{spoolDir}, allowPath, filepath.Join(tmpDir, "at.deny"))
		if err != nil {
			t.Fatalf("scanAtJobsInternal error: %v", err)
		}
		// Only rwJob should be reported; access-control MEDIUM is suppressed because len(results) > 0.
		if len(res) != 1 || res[0].Path != rwJob || res[0].RiskLevel != "CRITICAL" || !res[0].IsDangerous {
			t.Fatalf("expected exactly 1 CRITICAL finding for %s, got %+v", rwJob, res)
		}
	})
}

func strPtr(s string) *string { return &s }
