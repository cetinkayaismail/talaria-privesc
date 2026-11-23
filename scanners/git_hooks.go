package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"talaria/models"
)

// GitHookResult represents an audit finding for a privileged Git repository with user-writable hooks.
type GitHookResult = models.GitHookResult

var defaultSharedRepoDirs = []string{
	"/opt",
	"/srv",
	"/var/www",
	"/usr/local/src",
	"/srv/git",
	"/var/lib/gitolite/repositories",
}

var targetGitHooks = map[string]bool{
	"post-merge":    true,
	"post-checkout": true,
	"post-receive":  true,
	"pre-commit":    true,
	"pre-receive":   true,
	"update":        true,
}

// ScanGitHooks audits shared and deployment repositories for user-writable Git hooks owned by privileged users.
func ScanGitHooks() ([]GitHookResult, error) {
	return scanGitHooksInternal(defaultSharedRepoDirs)
}

// scanGitHooksInternal scans each parent directory for privileged Git repositories with writable hooks.
func scanGitHooksInternal(parentDirs []string) ([]GitHookResult, error) {
	var results []GitHookResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	for _, parentDir := range parentDirs {
		entries, err := os.ReadDir(parentDir)
		if err != nil {
			continue
		}

		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			candidatePath := filepath.Join(parentDir, entry.Name())
			results = append(results, auditGitRepoCandidate(candidatePath, userCtx)...)
		}
	}

	return results, nil
}

// resolveGitRepoDir identifies whether candidatePath is a standard (.git) or bare (HEAD + hooks/) Git repository.
func resolveGitRepoDir(candidatePath string) (gitDir string, isBare bool, ok bool) {
	dotGit := filepath.Join(candidatePath, ".git")
	if info, err := os.Stat(dotGit); err == nil && info.IsDir() {
		return dotGit, false, true
	}

	headPath := filepath.Join(candidatePath, "HEAD")
	hooksCheck := filepath.Join(candidatePath, "hooks")
	if _, hErr := os.Stat(headPath); hErr == nil {
		if hInfo, hkErr := os.Stat(hooksCheck); hkErr == nil && hInfo.IsDir() {
			return candidatePath, true, true
		}
	}

	return "", false, false
}

// getFileOwnerUID extracts the numeric owner UID from FileInfo's underlying stat structure.
func getFileOwnerUID(info os.FileInfo) (int, bool) {
	if info == nil {
		return 0, false
	}
	sys := info.Sys()
	if sys == nil {
		return 0, false
	}
	stat, ok := sys.(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(stat.Uid), true
}

// isGitPathWritable checks whether userCtx can write to the path represented by info using POSIX DAC semantics.
func isGitPathWritable(info os.FileInfo, userCtx *UserContext) bool {
	if info == nil || userCtx == nil {
		return false
	}
	sys := info.Sys()
	if sys == nil {
		return false
	}
	stat, ok := sys.(*syscall.Stat_t)
	if !ok {
		return false
	}
	uid := int(stat.Uid)
	gid := int(stat.Gid)
	mode := uint32(info.Mode().Perm())
	return userCtx.CanWrite(uid, gid, mode)
}

// buildWritableHooksDirResult constructs a GitHookResult for a writable hooks directory.
func buildWritableHooksDirResult(candidatePath, hooksDir string, isBare bool, repoOwnerUID int) GitHookResult {
	repoType := "Shared Git repository"
	if isBare {
		repoType = "Shared bare Git repository"
	}
	return GitHookResult{
		RepoPath:      candidatePath,
		HookPath:      hooksDir,
		HookName:      "(directory)",
		OwnerUID:      repoOwnerUID,
		RiskLevel:     "HIGH",
		Reason:        fmt.Sprintf("%s at '%s' is owned by UID %d but has a writable hooks directory — attacker can create post-merge or pre-commit hooks that execute as owner during git operations", repoType, candidatePath, repoOwnerUID),
		ExploitHint:   fmt.Sprintf("echo '#!/bin/sh\nchmod +s /bin/bash' > %s/post-merge && chmod +x %s/post-merge", hooksDir, hooksDir),
		Remediation:   fmt.Sprintf("chown -R root:root %s && chmod 0755 %s", hooksDir, hooksDir),
		ComplianceTag: "DevOps-Git-Integrity",
		IsDangerous:   repoOwnerUID == 0,
	}
}

// buildWritableHookFileResult constructs a GitHookResult for a writable Git hook script file.
func buildWritableHookFileResult(candidatePath, hookPath, hookName string, repoOwnerUID int) GitHookResult {
	return GitHookResult{
		RepoPath:      candidatePath,
		HookPath:      hookPath,
		HookName:      hookName,
		OwnerUID:      repoOwnerUID,
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("Git hook script '%s' in repository owned by UID %d is writable by current user — arbitrary command execution when repository owner performs git commands", hookPath, repoOwnerUID),
		ExploitHint:   fmt.Sprintf("echo 'chmod +s /bin/bash' >> %s", hookPath),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", hookPath, hookPath),
		ComplianceTag: "DevOps-Git-Integrity",
		IsDangerous:   repoOwnerUID == 0,
	}
}

// auditGitHookFiles inspects hooksDir for writable, non-sample target Git hook scripts.
func auditGitHookFiles(candidatePath, hooksDir string, repoOwnerUID int, userCtx *UserContext) []GitHookResult {
	hookEntries, err := os.ReadDir(hooksDir)
	if err != nil {
		return nil
	}

	var results []GitHookResult
	for _, hEntry := range hookEntries {
		hName := hEntry.Name()
		if strings.HasSuffix(hName, ".sample") || !targetGitHooks[hName] {
			continue
		}

		hInfo, err := hEntry.Info()
		if err != nil || !hInfo.Mode().IsRegular() {
			continue
		}

		if !isGitPathWritable(hInfo, userCtx) {
			continue
		}

		hFilePath := filepath.Join(hooksDir, hName)
		results = append(results, buildWritableHookFileResult(candidatePath, hFilePath, hName, repoOwnerUID))
	}

	return results
}

// auditGitRepoCandidate audits a single candidate directory as a standard or bare Git repository.
func auditGitRepoCandidate(candidatePath string, userCtx *UserContext) []GitHookResult {
	if userCtx == nil {
		return nil
	}

	gitDir, isBare, ok := resolveGitRepoDir(candidatePath)
	if !ok {
		return nil
	}

	gInfo, err := os.Stat(gitDir)
	if err != nil {
		return nil
	}

	repoOwnerUID, ok := getFileOwnerUID(gInfo)
	if !ok || repoOwnerUID == userCtx.UID {
		return nil
	}

	hooksDir := filepath.Join(gitDir, "hooks")
	hkInfo, err := os.Stat(hooksDir)
	if err != nil {
		return nil
	}

	var results []GitHookResult
	if isGitPathWritable(hkInfo, userCtx) {
		results = append(results, buildWritableHooksDirResult(candidatePath, hooksDir, isBare, repoOwnerUID))
	}

	results = append(results, auditGitHookFiles(candidatePath, hooksDir, repoOwnerUID, userCtx)...)
	return results
}
