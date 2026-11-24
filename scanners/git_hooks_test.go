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

	bareConfigHooks := filepath.Join(tmpDir, "bare-config.git")
	if err := os.MkdirAll(bareConfigHooks, 0755); err != nil {
		t.Fatalf("mkdir bareConfigHooks: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bareConfigHooks, "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
		t.Fatalf("write bareConfigHooks HEAD: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bareConfigHooks, "config"), []byte("[core]\n\thooksPath = /opt/shared-hooks\n"), 0644); err != nil {
		t.Fatalf("write bareConfigHooks config: %v", err)
	}

	headWithPlainConfig := filepath.Join(tmpDir, "head-plain-config")
	if err := os.MkdirAll(headWithPlainConfig, 0755); err != nil {
		t.Fatalf("mkdir headWithPlainConfig: %v", err)
	}
	if err := os.WriteFile(filepath.Join(headWithPlainConfig, "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
		t.Fatalf("write headWithPlainConfig HEAD: %v", err)
	}
	if err := os.WriteFile(filepath.Join(headWithPlainConfig, "config"), []byte("[core]\n\tbare = true\n"), 0644); err != nil {
		t.Fatalf("write headWithPlainConfig config: %v", err)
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
			name:       "bare repo with HEAD and core.hooksPath config",
			path:       bareConfigHooks,
			wantGitDir: bareConfigHooks,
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
		{
			name:       "HEAD with config lacking hooksPath and hooks dir",
			path:       headWithPlainConfig,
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

func TestResolveGitHooksDir(t *testing.T) {
	tmpDir := t.TempDir()
	fakeHome := filepath.Join(tmpDir, "home")
	t.Setenv("HOME", fakeHome)

	writeCfg := func(name, content string, isBare bool) (string, string) {
		repoRoot := filepath.Join(tmpDir, name)
		gitDir := repoRoot
		if !isBare {
			gitDir = filepath.Join(repoRoot, ".git")
		}
		if err := os.MkdirAll(gitDir, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
		if content != "" {
			if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(content), 0644); err != nil {
				t.Fatalf("write config %s: %v", name, err)
			}
		}
		return repoRoot, gitDir
	}

	noCfgRoot, noCfgGit := writeCfg("no-config", "", false)
	otherSecRoot, otherSecGit := writeCfg("other-section", "[remote \"origin\"]\n\thooksPath = /wrong/hooks\n[core \"sub\"]\n\thooksPath = /wrong/sub\n", false)
	absRoot, absGit := writeCfg("abs", "[CORE]\n\thooksPath = /opt/custom-hooks # inline comment\n", false)
	quotedRoot, quotedGit := writeCfg("quoted", "[core]\n\thooksPath = \".githooks/custom dir\" ; comment\n", false)
	singleRoot, singleGit := writeCfg("single-quoted", "[core]\n\thooksPath = '/opt/my#hooks'\n", false)
	bareRelRoot, bareRelGit := writeCfg("bare-rel.git", "[core]\n\thooksPath = custom-hooks\n", true)
	tildeRoot, tildeGit := writeCfg("tilde", "[core]\n\thooksPath = ~/my-hooks\n", false)

	tests := []struct {
		name     string
		repoRoot string
		gitDir   string
		want     string
	}{
		{
			name:     "fallback when config missing",
			repoRoot: noCfgRoot,
			gitDir:   noCfgGit,
			want:     filepath.Join(noCfgGit, "hooks"),
		},
		{
			name:     "fallback when hooksPath only in non-core sections",
			repoRoot: otherSecRoot,
			gitDir:   otherSecGit,
			want:     filepath.Join(otherSecGit, "hooks"),
		},
		{
			name:     "absolute core.hooksPath with inline comment",
			repoRoot: absRoot,
			gitDir:   absGit,
			want:     "/opt/custom-hooks",
		},
		{
			name:     "quoted relative core.hooksPath resolves against repoRoot",
			repoRoot: quotedRoot,
			gitDir:   quotedGit,
			want:     filepath.Join(quotedRoot, ".githooks", "custom dir"),
		},
		{
			name:     "single-quoted path preserves hash character",
			repoRoot: singleRoot,
			gitDir:   singleGit,
			want:     "/opt/my#hooks",
		},
		{
			name:     "relative core.hooksPath in bare repo resolves against gitDir",
			repoRoot: bareRelRoot,
			gitDir:   bareRelGit,
			want:     filepath.Join(bareRelGit, "custom-hooks"),
		},
		{
			name:     "tilde core.hooksPath expands HOME",
			repoRoot: tildeRoot,
			gitDir:   tildeGit,
			want:     filepath.Join(fakeHome, "my-hooks"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveGitHooksDir(tc.repoRoot, tc.gitDir)
			if got != tc.want {
				t.Errorf("resolveGitHooksDir(%q, %q) = %q, want %q", tc.repoRoot, tc.gitDir, got, tc.want)
			}
		})
	}
}

func TestScanGitHooksCoreHooksPath(t *testing.T) {
	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })
	cachedUserCtx = &UserContext{
		UID: os.Getuid() + 1,
		GID: os.Getgid() + 1,
	}

	tmpDir := t.TempDir()
	parentDir := filepath.Join(tmpDir, "parent")
	if err := os.MkdirAll(parentDir, 0755); err != nil {
		t.Fatalf("mkdir parentDir: %v", err)
	}

	// 1. Positive: absolute core.hooksPath
	absHooksDir := filepath.Join(tmpDir, "shared-abs-hooks")
	if err := os.MkdirAll(absHooksDir, 0755); err != nil {
		t.Fatalf("mkdir absHooksDir: %v", err)
	}
	_ = os.Chmod(absHooksDir, 0777)
	absHookFile := filepath.Join(absHooksDir, "pre-commit")
	if err := os.WriteFile(absHookFile, []byte("#!/bin/sh\n"), 0644); err != nil {
		t.Fatalf("write absHookFile: %v", err)
	}
	_ = os.Chmod(absHookFile, 0777)

	repoAbs := filepath.Join(parentDir, "repo-abs")
	if err := os.MkdirAll(filepath.Join(repoAbs, ".git"), 0755); err != nil {
		t.Fatalf("mkdir repoAbs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoAbs, ".git", "config"), []byte("[core]\n\thooksPath = "+absHooksDir+"\n"), 0644); err != nil {
		t.Fatalf("write repoAbs config: %v", err)
	}

	// 2. Positive: quoted relative core.hooksPath in standard repo
	repoRel := filepath.Join(parentDir, "repo-rel")
	relHooksDir := filepath.Join(repoRel, ".githooks")
	if err := os.MkdirAll(filepath.Join(repoRel, ".git"), 0755); err != nil {
		t.Fatalf("mkdir repoRel .git: %v", err)
	}
	if err := os.MkdirAll(relHooksDir, 0755); err != nil {
		t.Fatalf("mkdir relHooksDir: %v", err)
	}
	_ = os.Chmod(relHooksDir, 0755)
	relHookFile := filepath.Join(relHooksDir, "post-merge")
	if err := os.WriteFile(relHookFile, []byte("#!/bin/sh\n"), 0644); err != nil {
		t.Fatalf("write relHookFile: %v", err)
	}
	_ = os.Chmod(relHookFile, 0777)
	if err := os.WriteFile(filepath.Join(repoRel, ".git", "config"), []byte("[core]\n\thooksPath = \".githooks\"\n"), 0644); err != nil {
		t.Fatalf("write repoRel config: %v", err)
	}

	// 3. Positive: bare repo with HEAD + config core.hooksPath (no hooks/ directory)
	bareRepo := filepath.Join(parentDir, "bare-cfg.git")
	bareCustomHooks := filepath.Join(bareRepo, "custom-hooks")
	if err := os.MkdirAll(bareCustomHooks, 0755); err != nil {
		t.Fatalf("mkdir bareCustomHooks: %v", err)
	}
	_ = os.Chmod(bareCustomHooks, 0777)
	if err := os.WriteFile(filepath.Join(bareRepo, "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
		t.Fatalf("write bareRepo HEAD: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bareRepo, "config"), []byte("[core]\n\thooksPath = custom-hooks\n"), 0644); err != nil {
		t.Fatalf("write bareRepo config: %v", err)
	}

	// 4. Negative: core.hooksPath pointing to non-existent directory (even if .git/hooks is writable)
	repoMissing := filepath.Join(parentDir, "repo-missing-hookspath")
	if err := os.MkdirAll(filepath.Join(repoMissing, ".git", "hooks"), 0755); err != nil {
		t.Fatalf("mkdir repoMissing: %v", err)
	}
	_ = os.Chmod(filepath.Join(repoMissing, ".git", "hooks"), 0777)
	if err := os.WriteFile(filepath.Join(repoMissing, ".git", "config"), []byte("[core]\n\thooksPath = "+filepath.Join(tmpDir, "does-not-exist")+"\n"), 0644); err != nil {
		t.Fatalf("write repoMissing config: %v", err)
	}

	// 5. Negative: core.hooksPath pointing to read-only directory with read-only hook
	roHooksDir := filepath.Join(tmpDir, "ro-hooks")
	if err := os.MkdirAll(roHooksDir, 0755); err != nil {
		t.Fatalf("mkdir roHooksDir: %v", err)
	}
	_ = os.Chmod(roHooksDir, 0755)
	roHookFile := filepath.Join(roHooksDir, "pre-commit")
	if err := os.WriteFile(roHookFile, []byte("#!/bin/sh\n"), 0644); err != nil {
		t.Fatalf("write roHookFile: %v", err)
	}
	_ = os.Chmod(roHookFile, 0644)
	repoRO := filepath.Join(parentDir, "repo-ro")
	if err := os.MkdirAll(filepath.Join(repoRO, ".git"), 0755); err != nil {
		t.Fatalf("mkdir repoRO: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoRO, ".git", "config"), []byte("[core]\n\thooksPath = "+roHooksDir+"\n"), 0644); err != nil {
		t.Fatalf("write repoRO config: %v", err)
	}

	results, err := scanGitHooksInternal([]string{parentDir})
	if err != nil {
		t.Fatalf("scanGitHooksInternal failed: %v", err)
	}

	found := make(map[string]bool)
	for _, r := range results {
		if r.RepoPath == repoMissing || r.RepoPath == repoRO {
			t.Errorf("unexpected finding for negative control repo %s: %+v", r.RepoPath, r)
		}
		found[r.RepoPath+"|"+r.HookPath+"|"+r.HookName] = true
	}

	wantKeys := []string{
		repoAbs + "|" + absHooksDir + "|(directory)",
		repoAbs + "|" + absHookFile + "|pre-commit",
		repoRel + "|" + relHookFile + "|post-merge",
		bareRepo + "|" + bareCustomHooks + "|(directory)",
	}
	for _, k := range wantKeys {
		if !found[k] {
			t.Errorf("missing expected finding %q in results: %+v", k, results)
		}
	}
}

func TestScanGitHooksNestedAndSymlinks(t *testing.T) {
	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() { cachedUserCtx = origCtx })
	cachedUserCtx = &UserContext{
		UID: os.Getuid() + 1,
		GID: os.Getgid() + 1,
	}

	tmpDir := t.TempDir()
	parentDir := filepath.Join(tmpDir, "parent")
	outsideDir := filepath.Join(tmpDir, "outside")

	makeRepoWithHook := func(repoPath, hookName string) string {
		hDir := filepath.Join(repoPath, ".git", "hooks")
		if err := os.MkdirAll(hDir, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", hDir, err)
		}
		_ = os.Chmod(hDir, 0755)
		hFile := filepath.Join(hDir, hookName)
		if err := os.WriteFile(hFile, []byte("#!/bin/sh\n"), 0644); err != nil {
			t.Fatalf("write %s: %v", hFile, err)
		}
		_ = os.Chmod(hFile, 0777)
		return hFile
	}

	// Depth 3 nested repo: parent/org/team/repo/.git/hooks/pre-commit
	nested3 := filepath.Join(parentDir, "org", "team", "repo")
	nested3Hook := makeRepoWithHook(nested3, "pre-commit")

	// Depth 5 boundary repo: parent/l1/l2/l3/l4/repo5/.git/hooks/post-checkout
	nested5 := filepath.Join(parentDir, "l1", "l2", "l3", "l4", "repo5")
	nested5Hook := makeRepoWithHook(nested5, "post-checkout")

	// Depth 6 beyond maxGitRepoWalkDepth (negative boundary)
	nested6 := filepath.Join(parentDir, "d1", "d2", "d3", "d4", "d5", "too-deep")
	_ = makeRepoWithHook(nested6, "pre-commit")

	// Pruned subtrees (negative controls)
	_ = makeRepoWithHook(filepath.Join(parentDir, "app", "node_modules", "pkg"), "pre-commit")
	_ = makeRepoWithHook(filepath.Join(parentDir, "app", "vendor", "lib"), "pre-commit")
	_ = makeRepoWithHook(filepath.Join(parentDir, "app", ".venv", "pkg"), "pre-commit")

	// Symlinked repo at top level + symlink cycle + broken symlink
	outsideRepo := filepath.Join(outsideDir, "real-repo")
	_ = makeRepoWithHook(outsideRepo, "post-merge")
	symlinkRepo := filepath.Join(parentDir, "link-repo")
	if err := os.Symlink(outsideRepo, symlinkRepo); err != nil {
		t.Fatalf("symlink repo: %v", err)
	}
	dupSymlinkRepo := filepath.Join(parentDir, "org", "dup-link-repo")
	if err := os.Symlink(outsideRepo, dupSymlinkRepo); err != nil {
		t.Fatalf("dup symlink repo: %v", err)
	}
	cycleDir := filepath.Join(parentDir, "cycle")
	if err := os.MkdirAll(cycleDir, 0755); err != nil {
		t.Fatalf("mkdir cycleDir: %v", err)
	}
	if err := os.Symlink(parentDir, filepath.Join(cycleDir, "loop")); err != nil {
		t.Fatalf("symlink loop: %v", err)
	}
	if err := os.Symlink(filepath.Join(tmpDir, "missing-target"), filepath.Join(parentDir, "broken-link")); err != nil {
		t.Fatalf("symlink broken: %v", err)
	}

	// Pass overlapping parentDirs (parentDir and parentDir/org) to verify repo deduplication
	results, err := scanGitHooksInternal([]string{parentDir, filepath.Join(parentDir, "org")})
	if err != nil {
		t.Fatalf("scanGitHooksInternal failed: %v", err)
	}

	nested3Count := 0
	nested5Found := false
	symlinkPostMergeCount := 0
	for _, r := range results {
		switch {
		case r.HookPath == nested3Hook && r.HookName == "pre-commit":
			nested3Count++
		case r.HookPath == nested5Hook && r.HookName == "post-checkout":
			nested5Found = true
		case r.HookName == "post-merge" && (r.RepoPath == symlinkRepo || r.RepoPath == dupSymlinkRepo):
			symlinkPostMergeCount++
		case strings.Contains(r.RepoPath, "too-deep") ||
			strings.Contains(r.RepoPath, "node_modules") ||
			strings.Contains(r.RepoPath, "vendor") ||
			strings.Contains(r.RepoPath, ".venv"):
			t.Errorf("unexpected finding in pruned/deep repo: %+v", r)
		}
	}

	if nested3Count != 1 {
		t.Errorf("expected depth-3 nested repo to be reported exactly once (deduplicated), got %d", nested3Count)
	}
	if !nested5Found {
		t.Errorf("expected depth-5 nested repo finding, got none")
	}
	if symlinkPostMergeCount != 1 {
		t.Errorf("expected symlinked repo to be reported exactly once (deduplicated), got %d", symlinkPostMergeCount)
	}
}
