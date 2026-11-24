package scanners

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestProcSnapshotCapture(t *testing.T) {
	InvalidateProcSnapshot()

	snap, err := GetProcSnapshot()
	if err != nil {
		t.Fatalf("GetProcSnapshot failed: %v", err)
	}
	if snap == nil {
		t.Fatal("Expected non-nil ProcSnapshot")
	}

	if len(snap.Processes) == 0 {
		t.Fatal("Expected snap.Processes to contain at least 1 process")
	}

	currentPID := os.Getpid()
	entry, found := snap.ByPID[currentPID]
	if !found {
		t.Fatalf("Expected current process PID %d to be in snap.ByPID", currentPID)
	}

	if entry.PID != currentPID {
		t.Errorf("Expected entry.PID %d, got %d", currentPID, entry.PID)
	}

	expectedUID := os.Getuid()
	if entry.UID != expectedUID {
		t.Errorf("Expected entry.UID %d, got %d", expectedUID, entry.UID)
	}

	if entry.Comm == "" && entry.Cmdline == "" {
		t.Errorf("Expected non-empty Comm or Cmdline for PID %d", currentPID)
	}
}

func TestProcSnapshotCacheTTL(t *testing.T) {
	InvalidateProcSnapshot()

	snap1, err1 := GetProcSnapshot()
	if err1 != nil {
		t.Fatalf("First GetProcSnapshot failed: %v", err1)
	}

	snap2, err2 := GetProcSnapshot()
	if err2 != nil {
		t.Fatalf("Second GetProcSnapshot failed: %v", err2)
	}

	if snap1 != snap2 {
		t.Errorf("Expected snap1 and snap2 to be identical pointer due to TTL cache, got %p vs %p", snap1, snap2)
	}
}

func TestProcSnapshotInvalidate(t *testing.T) {
	InvalidateProcSnapshot()

	snap1, err := GetProcSnapshot()
	if err != nil {
		t.Fatalf("GetProcSnapshot failed: %v", err)
	}

	InvalidateProcSnapshot()

	snap2, err := GetProcSnapshot()
	if err != nil {
		t.Fatalf("GetProcSnapshot after invalidate failed: %v", err)
	}

	if snap1 == snap2 {
		t.Errorf("Expected fresh snapshot pointer after InvalidateProcSnapshot, but got identical pointer %p", snap1)
	}
}

func TestProcSnapshotConcurrency(t *testing.T) {
	InvalidateProcSnapshot()

	const workers = 20
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snap, err := GetProcSnapshot()
			if err != nil {
				errs <- err
				return
			}
			if snap == nil || len(snap.Processes) == 0 {
				t.Errorf("Received empty or nil snapshot in worker")
			}
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("Concurrent worker encountered error: %v", err)
	}
}

func TestProcSnapshotSocketResolver(t *testing.T) {
	snap, err := GetProcSnapshot()
	if err != nil {
		t.Fatalf("GetProcSnapshot failed: %v", err)
	}

	// Non-existent inode must return false
	_, found := snap.GetSocketProcessInfo("99999999999999")
	if found {
		t.Errorf("Expected non-existent inode to return false, but returned true")
	}

	// If there are any socket inodes captured, verify lookup
	for inode, info := range snap.InodeMap {
		resolved, ok := snap.GetSocketProcessInfo(inode)
		if !ok {
			t.Errorf("Failed to resolve existing inode %s", inode)
		}
		if resolved.PID != info.PID || resolved.Name != info.Name {
			t.Errorf("Mismatched resolution for inode %s: expected %+v, got %+v", inode, info, resolved)
		}
		break
	}
}

func TestScanProcessesAndProcEnvIntegration(t *testing.T) {
	// Verify that ScanProcesses works with the snapshot
	procResults, err := ScanProcesses()
	if err != nil {
		t.Fatalf("ScanProcesses failed: %v", err)
	}

	// Verify that ScanProcEnvAuditor works with the snapshot and procResults
	envResults, err := ScanProcEnvAuditor(procResults)
	if err != nil {
		t.Fatalf("ScanProcEnvAuditor failed: %v", err)
	}

	// Should not panic, results can be 0 or more depending on environment
	t.Logf("ScanProcesses discovered %d processes, ScanProcEnvAuditor discovered %d findings", len(procResults), len(envResults))
}

func TestParseStatusUID(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{
			name:     "empty input (T3.0.1)",
			input:    "",
			expected: -1,
		},
		{
			name:     "comments and blank lines only (T3.0.1)",
			input:    "# Proc status comment\n\n   \n# Another comment\n",
			expected: -1,
		},
		{
			name:     "tabs separator (T3.0.1)",
			input:    "Name:\tproc\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n",
			expected: 1000,
		},
		{
			name:     "spaces separator (T3.0.1)",
			input:    "Name: proc\nUid:   1001   1001   1001   1001\nGid: 1001\n",
			expected: 1001,
		},
		{
			name:     "CRLF line endings (T3.0.1)",
			input:    "Name:\tproc\r\nUid:\t1002\t1002\t1002\t1002\r\nGid:\t1002\r\n",
			expected: 1002,
		},
		{
			name:     "line > 64 KiB before Uid (T3.0.2)",
			input:    "LongLine: " + strings.Repeat("A", 70000) + "\nUid:\t1003\t1003\t1003\t1003\n",
			expected: 1003,
		},
		{
			name:     "non-UTF8 and NUL bytes (T3.0.3)",
			input:    "\x00\xff\xfe\x00\nUid:\t1004\t1004\t1004\t1004\n",
			expected: 1004,
		},
		{
			name:     "negative Uid token rejected",
			input:    "Uid:\t-5\t0\t0\t0\n",
			expected: -1,
		},
		{
			name:     "invalid non-numeric token rejected",
			input:    "Uid:\tnotanumber\t0\t0\t0\n",
			expected: -1,
		},
		{
			name:     "empty Uid line rejected",
			input:    "Uid:\n",
			expected: -1,
		},
		{
			name:     "root UID 0 parsed correctly",
			input:    "Name:\tsystemd\nUid:\t0\t0\t0\t0\n",
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseStatusUID(strings.NewReader(tt.input))
			if got != tt.expected {
				t.Errorf("parseStatusUID() = %d, expected %d", got, tt.expected)
			}
		})
	}

	t.Run("nil reader returns -1", func(t *testing.T) {
		if got := parseStatusUID(nil); got != -1 {
			t.Errorf("parseStatusUID(nil) = %d, expected -1", got)
		}
	})
}

func TestParseSocketLinkInode(t *testing.T) {
	tests := []struct {
		name      string
		link      string
		wantInode string
		wantOK    bool
	}{
		{
			name:      "standard socket link",
			link:      "socket:[12345]",
			wantInode: "12345",
			wantOK:    true,
		},
		{
			name:      "empty socket link",
			link:      "socket:[]",
			wantInode: "",
			wantOK:    false,
		},
		{
			name:      "pipe link",
			link:      "pipe:[99]",
			wantInode: "",
			wantOK:    false,
		},
		{
			name:      "device path",
			link:      "/dev/null",
			wantInode: "",
			wantOK:    false,
		},
		{
			name:      "empty string",
			link:      "",
			wantInode: "",
			wantOK:    false,
		},
		{
			name:      "single digit inode",
			link:      "socket:[1]",
			wantInode: "1",
			wantOK:    true,
		},
		{
			name:      "malformed prefix without bracket",
			link:      "socket:99",
			wantInode: "",
			wantOK:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inode, ok := parseSocketLinkInode(tt.link)
			if ok != tt.wantOK || inode != tt.wantInode {
				t.Errorf("parseSocketLinkInode(%q) = (%q, %v), want (%q, %v)",
					tt.link, inode, ok, tt.wantInode, tt.wantOK)
			}
		})
	}
}

func TestResolveFallbackComm(t *testing.T) {
	tests := []struct {
		name     string
		comm     string
		cmdline  string
		pid      int
		expected string
	}{
		{
			name:     "comm present takes precedence",
			comm:     "python3",
			cmdline:  "/usr/bin/python3 -m http.server",
			pid:      100,
			expected: "python3",
		},
		{
			name:     "comm present with empty cmdline",
			comm:     "kworker/0:1",
			cmdline:  "",
			pid:      5,
			expected: "kworker/0:1",
		},
		{
			name:     "empty comm falls back to cmdline binary base",
			comm:     "",
			cmdline:  "/usr/sbin/sshd -D",
			pid:      200,
			expected: "sshd",
		},
		{
			name:     "empty comm falls back to single-word cmdline",
			comm:     "",
			cmdline:  "nginx",
			pid:      300,
			expected: "nginx",
		},
		{
			name:     "empty comm and empty cmdline falls back to PID label",
			comm:     "",
			cmdline:  "",
			pid:      42,
			expected: "PID 42",
		},
		{
			name:     "empty comm and whitespace cmdline falls back to PID label",
			comm:     "",
			cmdline:  "   \t  \n  ",
			pid:      42,
			expected: "PID 42",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveFallbackComm(tt.comm, tt.cmdline, tt.pid)
			if got != tt.expected {
				t.Errorf("resolveFallbackComm(%q, %q, %d) = %q, want %q",
					tt.comm, tt.cmdline, tt.pid, got, tt.expected)
			}
		})
	}
}

func TestCaptureProcEntrySynthetic(t *testing.T) {
	tmpDir := t.TempDir()

	t.Run("non-numeric entry name returns false", func(t *testing.T) {
		_, ok := captureProcEntry(tmpDir, "self", nil)
		if ok {
			t.Errorf("expected non-numeric entry to return false")
		}
	})

	t.Run("vanishing process directory ENOENT handled gracefully", func(t *testing.T) {
		entry, ok := captureProcEntry(tmpDir, "99999", nil)
		if !ok {
			t.Fatalf("expected captureProcEntry to return true for numeric entry name")
		}
		if entry.PID != 99999 {
			t.Errorf("expected PID 99999, got %d", entry.PID)
		}
		if entry.UID != -1 {
			t.Errorf("expected UID -1 for missing status, got %d", entry.UID)
		}
		if entry.Comm != "PID 99999" {
			t.Errorf("expected fallback comm 'PID 99999', got %q", entry.Comm)
		}
	})

	t.Run("synthetic full process with socket symlinks and environ", func(t *testing.T) {
		pidDir := filepath.Join(tmpDir, "1234")
		if err := os.MkdirAll(pidDir, 0755); err != nil {
			t.Fatalf("failed to create pidDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "status"), []byte("Name:\tmydaemon\nUid:\t1000\t1000\t1000\t1000\n"), 0644); err != nil {
			t.Fatalf("failed to write status: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("/usr/bin/mydaemon\x00--config\x00/etc/my.conf\x00"), 0644); err != nil {
			t.Fatalf("failed to write cmdline: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte("mydaemon\n"), 0644); err != nil {
			t.Fatalf("failed to write comm: %v", err)
		}
		envContent := []byte("USER=alice\x00PATH=/bin\x00")
		if err := os.WriteFile(filepath.Join(pidDir, "environ"), envContent, 0644); err != nil {
			t.Fatalf("failed to write environ: %v", err)
		}

		fdDir := filepath.Join(pidDir, "fd")
		if err := os.MkdirAll(fdDir, 0755); err != nil {
			t.Fatalf("failed to create fdDir: %v", err)
		}
		if err := os.Symlink("/dev/null", filepath.Join(fdDir, "0")); err != nil {
			t.Fatalf("failed to create symlink fd 0: %v", err)
		}
		if err := os.Symlink("socket:[55555]", filepath.Join(fdDir, "3")); err != nil {
			t.Fatalf("failed to create symlink fd 3: %v", err)
		}
		if err := os.Symlink("socket:[66666]", filepath.Join(fdDir, "4")); err != nil {
			t.Fatalf("failed to create symlink fd 4: %v", err)
		}

		inodeMap := make(map[string]socketProcessInfo)
		entry, ok := captureProcEntry(tmpDir, "1234", inodeMap)
		if !ok {
			t.Fatalf("expected captureProcEntry to succeed")
		}

		if entry.PID != 1234 {
			t.Errorf("entry.PID = %d, want 1234", entry.PID)
		}
		if entry.UID != 1000 {
			t.Errorf("entry.UID = %d, want 1000", entry.UID)
		}
		if entry.Comm != "mydaemon" {
			t.Errorf("entry.Comm = %q, want 'mydaemon'", entry.Comm)
		}
		if entry.Cmdline != "/usr/bin/mydaemon --config /etc/my.conf" {
			t.Errorf("entry.Cmdline = %q, want '/usr/bin/mydaemon --config /etc/my.conf'", entry.Cmdline)
		}
		if !bytes.Equal(entry.EnvironRaw, envContent) {
			t.Errorf("entry.EnvironRaw = %q, want %q", entry.EnvironRaw, envContent)
		}
		if len(entry.SocketInodes) != 2 {
			t.Fatalf("entry.SocketInodes len = %d, want 2", len(entry.SocketInodes))
		}
		if info, ok := inodeMap["55555"]; !ok || info.Name != "mydaemon" || info.PID != 1234 {
			t.Errorf("inodeMap[55555] = %+v, want Name: mydaemon, PID: 1234", info)
		}
		if info, ok := inodeMap["66666"]; !ok || info.Name != "mydaemon" || info.PID != 1234 {
			t.Errorf("inodeMap[66666] = %+v, want Name: mydaemon, PID: 1234", info)
		}
		if _, ok := inodeMap["/dev/null"]; ok {
			t.Errorf("inodeMap should not contain /dev/null")
		}
	})

	t.Run("huge environ data is preserved", func(t *testing.T) {
		pidDir := filepath.Join(tmpDir, "1235")
		if err := os.MkdirAll(pidDir, 0755); err != nil {
			t.Fatalf("failed to create pidDir: %v", err)
		}
		hugeEnv := bytes.Repeat([]byte("KEY=VALUE\x00"), 10000)
		if err := os.WriteFile(filepath.Join(pidDir, "environ"), hugeEnv, 0644); err != nil {
			t.Fatalf("failed to write huge environ: %v", err)
		}
		entry, ok := captureProcEntry(tmpDir, "1235", nil)
		if !ok {
			t.Fatalf("expected captureProcEntry to succeed")
		}
		if len(entry.EnvironRaw) != len(hugeEnv) {
			t.Errorf("huge environ len = %d, want %d", len(entry.EnvironRaw), len(hugeEnv))
		}
	})

	t.Run("missing environ does not fail entry", func(t *testing.T) {
		pidDir := filepath.Join(tmpDir, "1236")
		if err := os.MkdirAll(pidDir, 0755); err != nil {
			t.Fatalf("failed to create pidDir: %v", err)
		}
		entry, ok := captureProcEntry(tmpDir, "1236", nil)
		if !ok {
			t.Fatalf("expected captureProcEntry to succeed")
		}
		if entry.EnvironRaw != nil {
			t.Errorf("expected nil EnvironRaw when file absent, got %v", entry.EnvironRaw)
		}
	})
}

// InvalidateProcSnapshot forces eviction of the cached snapshot.
func InvalidateProcSnapshot() {
	procSnapMu.Lock()
	defer procSnapMu.Unlock()
	cachedSnapshot = nil
}

func TestCaptureProcSnapshotInternal(t *testing.T) {
	tmpRoot := t.TempDir()

	// Non-numeric directories should be ignored.
	for _, nonPID := range []string{"self", "net", "sys"} {
		if err := os.MkdirAll(filepath.Join(tmpRoot, nonPID), 0755); err != nil {
			t.Fatalf("failed to create %s dir: %v", nonPID, err)
		}
	}

	// PID 101 with status, cmdline, comm, environ, and socket fd symlink.
	pid101 := filepath.Join(tmpRoot, "101")
	if err := os.MkdirAll(filepath.Join(pid101, "fd"), 0755); err != nil {
		t.Fatalf("failed to create pid 101 fd dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pid101, "status"), []byte("Name:\tworker\nUid:\t0\t0\t0\t0\n"), 0644); err != nil {
		t.Fatalf("failed to write pid 101 status: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pid101, "cmdline"), []byte("/usr/bin/worker\x00--serve\x00"), 0644); err != nil {
		t.Fatalf("failed to write pid 101 cmdline: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pid101, "comm"), []byte("worker\n"), 0644); err != nil {
		t.Fatalf("failed to write pid 101 comm: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pid101, "environ"), []byte("API_KEY=secret123\x00"), 0644); err != nil {
		t.Fatalf("failed to write pid 101 environ: %v", err)
	}
	if err := os.Symlink("socket:[77777]", filepath.Join(pid101, "fd", "3")); err != nil {
		t.Fatalf("failed to create socket symlink: %v", err)
	}

	// PID 202 minimal entry.
	pid202 := filepath.Join(tmpRoot, "202")
	if err := os.MkdirAll(pid202, 0755); err != nil {
		t.Fatalf("failed to create pid 202 dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pid202, "status"), []byte("Name:\thelper\nUid:\t1000\t1000\t1000\t1000\n"), 0644); err != nil {
		t.Fatalf("failed to write pid 202 status: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pid202, "comm"), []byte("helper\n"), 0644); err != nil {
		t.Fatalf("failed to write pid 202 comm: %v", err)
	}

	snap, err := captureProcSnapshotInternal(tmpRoot)
	if err != nil {
		t.Fatalf("captureProcSnapshotInternal failed: %v", err)
	}
	if snap == nil || len(snap.Processes) != 2 {
		t.Fatalf("expected 2 processes, got %v", snap)
	}

	p101, ok101 := snap.ByPID[101]
	if !ok101 || p101.UID != 0 || p101.Comm != "worker" || p101.Cmdline != "/usr/bin/worker --serve" {
		t.Errorf("unexpected ByPID[101] entry: ok=%v, entry=%+v", ok101, p101)
	}
	p202, ok202 := snap.ByPID[202]
	if !ok202 || p202.UID != 1000 || p202.Comm != "helper" {
		t.Errorf("unexpected ByPID[202] entry: ok=%v, entry=%+v", ok202, p202)
	}

	sockInfo, okSock := snap.GetSocketProcessInfo("77777")
	if !okSock || sockInfo.PID != 101 || sockInfo.Name != "worker" {
		t.Errorf("expected socket 77777 -> PID 101 worker, got ok=%v, info=%+v", okSock, sockInfo)
	}

	if _, err := captureProcSnapshotInternal(filepath.Join(tmpRoot, "missing")); err == nil {
		t.Errorf("expected error for missing procRoot, got nil")
	}
}
