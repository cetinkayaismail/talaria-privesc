package scanners

import (
	"sync"
	"syscall"
	"testing"
)

func TestCanWrite_POSIXPrecedence(t *testing.T) {
	ctx := &UserContext{
		UID:  1000,
		GID:  1000,
		GIDs: map[int]bool{1000: true, 1001: true},
	}

	// Case 1: Owner match — ONLY owner bits apply.
	// File owned by user (UID 1000), mode 0002 (world-writable, but owner has NO write bit).
	// Under POSIX, the kernel stops at owner match and denies write!
	if ctx.CanWrite(1000, 2000, 0002) {
		t.Errorf("Expected CanWrite to be false for owner match with mode 0002 (POSIX DAC violation)")
	}
	// File owned by user, mode 0200 (owner has write bit).
	if !ctx.CanWrite(1000, 2000, syscall.S_IWUSR) {
		t.Errorf("Expected CanWrite to be true for owner with S_IWUSR")
	}

	// Case 2: Group match — ONLY group bits apply.
	// File owned by someone else (UID 2000), but group matches (GID 1001).
	// Mode 0002 (world-writable, but group has NO write bit).
	if ctx.CanWrite(2000, 1001, 0002) {
		t.Errorf("Expected CanWrite to be false for group match with mode 0002 (POSIX DAC violation)")
	}
	// File owned by someone else, group matches, mode 0020 (group write bit).
	if !ctx.CanWrite(2000, 1001, syscall.S_IWGRP) {
		t.Errorf("Expected CanWrite to be true for group match with S_IWGRP")
	}

	// Case 3: Other match — neither owner nor group matches.
	// Mode 0002 (world-writable).
	if !ctx.CanWrite(2000, 2000, syscall.S_IWOTH) {
		t.Errorf("Expected CanWrite to be true for other match with S_IWOTH")
	}
	// Mode 0220 (owner & group writable, but other is not).
	if ctx.CanWrite(2000, 2000, syscall.S_IWUSR|syscall.S_IWGRP) {
		t.Errorf("Expected CanWrite to be false for other match without S_IWOTH")
	}
}

func TestCanRead_POSIXPrecedence(t *testing.T) {
	ctx := &UserContext{
		UID:  1000,
		GID:  1000,
		GIDs: map[int]bool{1000: true, 1001: true},
	}

	// Case 1: Owner match — ONLY owner bits apply.
	// Mode 0004 (world-readable, but owner read bit is missing).
	if ctx.CanRead(1000, 2000, syscall.S_IROTH) {
		t.Errorf("Expected CanRead to be false for owner match with only S_IROTH (POSIX DAC violation)")
	}
	if !ctx.CanRead(1000, 2000, syscall.S_IRUSR) {
		t.Errorf("Expected CanRead to be true for owner with S_IRUSR")
	}

	// Case 2: Group match — ONLY group bits apply.
	if ctx.CanRead(2000, 1001, syscall.S_IROTH) {
		t.Errorf("Expected CanRead to be false for group match with only S_IROTH (POSIX DAC violation)")
	}
	if !ctx.CanRead(2000, 1001, syscall.S_IRGRP) {
		t.Errorf("Expected CanRead to be true for group match with S_IRGRP")
	}

	// Case 3: Other match.
	if !ctx.CanRead(2000, 2000, syscall.S_IROTH) {
		t.Errorf("Expected CanRead to be true for other match with S_IROTH")
	}
	if ctx.CanRead(2000, 2000, syscall.S_IRUSR|syscall.S_IRGRP) {
		t.Errorf("Expected CanRead to be false for other match without S_IROTH")
	}
}

func TestUserContext_RootBypassAndNil(t *testing.T) {
	// Root bypass
	rootCtx := &UserContext{UID: 0, GID: 0}
	if !rootCtx.CanWrite(1000, 1000, 0000) {
		t.Errorf("Expected root (UID 0) to bypass write permission check")
	}
	if !rootCtx.CanRead(1000, 1000, 0000) {
		t.Errorf("Expected root (UID 0) to bypass read permission check")
	}

	// Nil context safety
	var nilCtx *UserContext
	if nilCtx.CanWrite(1000, 1000, 0777) {
		t.Errorf("Expected nil UserContext to return false for CanWrite")
	}
	if nilCtx.CanRead(1000, 1000, 0777) {
		t.Errorf("Expected nil UserContext to return false for CanRead")
	}
}

func TestGetUserContext_ThreadSafe(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := GetUserContext()
			if ctx == nil {
				t.Errorf("GetUserContext returned nil")
			}
		}()
	}
	wg.Wait()
}
