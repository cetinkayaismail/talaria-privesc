package scanners

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanGitHooks(t *testing.T) {
	InitUserContext()
	tmpDir := t.TempDir()

	userCtx := GetUserContext()
	origUID := userCtx.UID
	defer func() { userCtx.UID = origUID }()

	// 1. Setup repository owned by current test user
	repoDir := filepath.Join(tmpDir, "myrepo")
	hooksDir := filepath.Join(repoDir, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0777); err != nil {
		t.Fatalf("failed to mkdir: %v", err)
	}
	_ = os.Chmod(hooksDir, 0777)

	// Put a sample file and a real hook
	sampleHook := filepath.Join(hooksDir, "pre-commit.sample")
	if err := os.WriteFile(sampleHook, []byte("#!/bin/sh\n"), 0777); err != nil {
		t.Fatalf("failed to write sample: %v", err)
	}
	realHook := filepath.Join(hooksDir, "post-merge")
	if err := os.WriteFile(realHook, []byte("#!/bin/sh\n"), 0777); err != nil {
		t.Fatalf("failed to write hook: %v", err)
	}
	if err := os.Chmod(realHook, 0777); err != nil {
		t.Fatalf("failed to chmod realHook: %v", err)
	}

	// FP: When userCtx.UID matches repo owner, scanner must SKIP (it's user's own repo!)
	results, err := scanGitHooksInternal([]string{tmpDir})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 findings for user's own repository, got: %+v", results)
	}

	// TP: When repo is owned by another user (simulate by setting userCtx.UID = 9999)
	userCtx.UID = 9999
	results, err = scanGitHooksInternal([]string{tmpDir})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	foundHook := false
	for _, r := range results {
		if r.HookPath == sampleHook {
			t.Errorf(".sample hook files must never be flagged, but got: %s", r.HookPath)
		}
		if r.HookName == "post-merge" {
			foundHook = true
			if r.RiskLevel != "CRITICAL" {
				t.Errorf("expected CRITICAL for post-merge hook, got: %s", r.RiskLevel)
			}
		}
	}
	if !foundHook {
		t.Errorf("expected finding for writable post-merge hook in cross-privilege repo, got none")
	}
}

func TestResolveGitRepoDir(t *testing.T) {
	tmpDir := t.TempDir()

	stdRepo := filepath.Join(tmpDir, "std")
	if err := os.MkdirAll(filepath.Join(stdRepo, ".git"), 0755); err != nil {
		t.Fatalf("mkdir std .git: %v", err)
	}

	bareRepo := filepath.Join(tmpDir, "bare.git")
	if err := os.MkdirAll(filepath.Join(bareRepo, "hooks"), 0755); err != nil {
		t.Fatalf("mkdir bare hooks: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bareRepo, "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
		t.Fatalf("write bare HEAD: %v", err)
	}

	nonRepo := filepath.Join(tmpDir, "plain")
	if err := os.MkdirAll(nonRepo, 0755); err != nil {
		t.Fatalf("mkdir nonRepo: %v", err)
	}

	headOnly := filepath.Join(tmpDir, "head-only")
	if err := os.MkdirAll(headOnly, 0755); err != nil {
		t.Fatalf("mkdir headOnly: %v", err)
	}
	if err := os.WriteFile(filepath.Join(headOnly, "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
		t.Fatalf("write headOnly HEAD: %v", err)
	}

	tests := []struct {
		name       string
		path       string
		wantGitDir string
		wantBare   bool
		wantOK     bool
	}{
		{
			name:       "standard .git repo",
			path:       stdRepo,
			wantGitDir: filepath.Join(stdRepo, ".git"),
			wantBare:   false,
			wantOK:     true,
		},
		{
			name:       "bare repo with HEAD and hooks",
			path:       bareRepo,
			wantGitDir: bareRepo,
			wantBare:   true,
			wantOK:     true,
		},
		{
			name:       "non-repo directory",
			path:       nonRepo,
			wantGitDir: "",
			wantBare:   false,
			wantOK:     false,
		},
		{
			name:       "HEAD without hooks directory",
			path:       headOnly,
			wantGitDir: "",
			wantBare:   false,
			wantOK:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotDir, gotBare, gotOK := resolveGitRepoDir(tc.path)
			if gotDir != tc.wantGitDir || gotBare != tc.wantBare || gotOK != tc.wantOK {
				t.Errorf("resolveGitRepoDir(%q) = (%q, %v, %v), want (%q, %v, %v)",
					tc.path, gotDir, gotBare, gotOK, tc.wantGitDir, tc.wantBare, tc.wantOK)
			}
		})
	}
}

func TestBuildGitHookResults(t *testing.T) {
	dirStdRoot := buildWritableHooksDirResult("/srv/app", "/srv/app/.git/hooks", false, 0)
	if dirStdRoot.RiskLevel != "HIGH" || dirStdRoot.HookName != "(directory)" || !dirStdRoot.IsDangerous {
		t.Errorf("unexpected standard root hooks-dir result: %+v", dirStdRoot)
	}
	if !strings.Contains(dirStdRoot.Reason, "Shared Git repository at '/srv/app' is owned by UID 0") {
		t.Errorf("unexpected standard hooks-dir reason: %s", dirStdRoot.Reason)
	}
	if dirStdRoot.ComplianceTag != "DevOps-Git-Integrity" {
		t.Errorf("unexpected compliance tag: %s", dirStdRoot.ComplianceTag)
	}

	dirBareNonRoot := buildWritableHooksDirResult("/srv/git/repo.git", "/srv/git/repo.git/hooks", true, 1000)
	if dirBareNonRoot.IsDangerous {
		t.Errorf("expected IsDangerous=false for OwnerUID 1000, got true")
	}
	if !strings.Contains(dirBareNonRoot.Reason, "Shared bare Git repository at '/srv/git/repo.git' is owned by UID 1000") {
		t.Errorf("unexpected bare hooks-dir reason: %s", dirBareNonRoot.Reason)
	}

	fileRoot := buildWritableHookFileResult("/srv/app", "/srv/app/.git/hooks/post-merge", "post-merge", 0)
	if fileRoot.RiskLevel != "CRITICAL" || fileRoot.HookName != "post-merge" || !fileRoot.IsDangerous {
		t.Errorf("unexpected root hook-file result: %+v", fileRoot)
	}
	if fileRoot.RepoPath != "/srv/app" || fileRoot.HookPath != "/srv/app/.git/hooks/post-merge" {
		t.Errorf("unexpected hook-file paths: %+v", fileRoot)
	}

	fileNonRoot := buildWritableHookFileResult("/srv/app", "/srv/app/.git/hooks/update", "update", 1000)
	if fileNonRoot.IsDangerous {
		t.Errorf("expected IsDangerous=false for OwnerUID 1000, got true")
	}
}

func TestAuditGitHookFiles(t *testing.T) {
	tmpDir := t.TempDir()
	repoPath := filepath.Join(tmpDir, "repo")
	hooksDir := filepath.Join(repoPath, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0755); err != nil {
		t.Fatalf("mkdir hooksDir: %v", err)
	}

	writeHook := func(name string, mode os.FileMode) {
		p := filepath.Join(hooksDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatalf("chmod %s: %v", name, err)
		}
	}

	// Positive triggers: writable target hooks
	writeHook("post-merge", 0777)
	writeHook("pre-receive", 0666)
	// Negative triggers: .sample, non-target hook, non-regular dir, read-only target hook
	writeHook("post-merge.sample", 0777)
	writeHook("fsmonitor-watchman", 0777)
	writeHook("post-checkout", 0644)
	if err := os.MkdirAll(filepath.Join(hooksDir, "update"), 0777); err != nil {
		t.Fatalf("mkdir update dir: %v", err)
	}

	userCtx := &UserContext{
		UID: os.Getuid() + 1,
		GID: os.Getgid() + 1,
	}

	results := auditGitHookFiles(repoPath, hooksDir, 0, userCtx)
	got := make(map[string]GitHookResult, len(results))
	for _, r := range results {
		got[r.HookName] = r
	}

	if len(got) != 2 {
		t.Fatalf("expected exactly 2 findings (post-merge, pre-receive), got %d: %+v", len(results), results)
	}
	for _, expected := range []string{"post-merge", "pre-receive"} {
		r, ok := got[expected]
		if !ok {
			t.Errorf("missing expected finding for %s", expected)
			continue
		}
		if r.RiskLevel != "CRITICAL" || !r.IsDangerous {
			t.Errorf("unexpected finding fields for %s: %+v", expected, r)
		}
	}
	for _, forbidden := range []string{"post-merge.sample", "fsmonitor-watchman", "post-checkout", "update"} {
		if _, exists := got[forbidden]; exists {
			t.Errorf("unexpected finding for %s", forbidden)
		}
	}
}

func TestScanGitHooksInternalBareAndNegative(t *testing.T) {
	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })

	tmpDir := t.TempDir()

	// Regular file directly in parentDir must be skipped cleanly
	if err := os.WriteFile(filepath.Join(tmpDir, "not-a-dir"), []byte("x"), 0644); err != nil {
		t.Fatalf("write regular file: %v", err)
	}

	// Bare repo with writable hooks/ dir and writable update hook
	bareRepo := filepath.Join(tmpDir, "bare.git")
	bareHooks := filepath.Join(bareRepo, "hooks")
	if err := os.MkdirAll(bareHooks, 0755); err != nil {
		t.Fatalf("mkdir bareHooks: %v", err)
	}
	if err := os.Chmod(bareHooks, 0777); err != nil {
		t.Fatalf("chmod bareHooks: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bareRepo, "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
		t.Fatalf("write HEAD: %v", err)
	}
	updateHook := filepath.Join(bareHooks, "update")
	if err := os.WriteFile(updateHook, []byte("#!/bin/sh\n"), 0644); err != nil {
		t.Fatalf("write update hook: %v", err)
	}
	if err := os.Chmod(updateHook, 0777); err != nil {
		t.Fatalf("chmod update hook: %v", err)
	}

	// Simulate cross-privilege non-owner user
	cachedUserCtx = &UserContext{
		UID: os.Getuid() + 1,
		GID: os.Getgid() + 1,
	}

	missingDir := filepath.Join(tmpDir, "does-not-exist")
	results, err := scanGitHooksInternal([]string{missingDir, tmpDir})
	if err != nil {
		t.Fatalf("scanGitHooksInternal failed: %v", err)
	}

	var foundDir, foundUpdate bool
	for _, r := range results {
		if r.RepoPath == bareRepo && r.HookName == "(directory)" && r.RiskLevel == "HIGH" {
			foundDir = true
			if !strings.Contains(r.Reason, "Shared bare Git repository") {
				t.Errorf("expected bare repo reason, got: %s", r.Reason)
			}
		}
		if r.RepoPath == bareRepo && r.HookName == "update" && r.RiskLevel == "CRITICAL" {
			foundUpdate = true
		}
	}
	if !foundDir || !foundUpdate {
		t.Errorf("expected both bare hooks dir (%v) and update hook (%v) findings, got: %+v", foundDir, foundUpdate, results)
	}

	// nil UserContext must return empty results without panic
	cachedUserCtx = nil
	nilResults, err := scanGitHooksInternal([]string{tmpDir})
	if err != nil {
		t.Fatalf("scanGitHooksInternal with nil userCtx failed: %v", err)
	}
	if len(nilResults) != 0 {
		t.Errorf("expected 0 results when userCtx is nil, got: %+v", nilResults)
	}
}
