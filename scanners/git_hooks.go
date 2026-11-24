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

const maxGitRepoWalkDepth = 5

var gitWalkSkipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
}

type dirIdentity struct {
	dev uint64
	ino uint64
}

type gitWalkState struct {
	userCtx      *UserContext
	visitedWalk  map[dirIdentity]int
	visitedRepos map[dirIdentity]bool
	results      []GitHookResult
}

// ScanGitHooks audits shared and deployment repositories for user-writable Git hooks owned by privileged users.
func ScanGitHooks() ([]GitHookResult, error) {
	return scanGitHooksInternal(defaultSharedRepoDirs)
}

// scanGitHooksInternal scans each parent directory recursively (bounded depth) for privileged Git repositories with writable hooks.
func scanGitHooksInternal(parentDirs []string) ([]GitHookResult, error) {
	userCtx := GetUserContext()
	if userCtx == nil {
		return nil, nil
	}

	state := &gitWalkState{
		userCtx:      userCtx,
		visitedWalk:  make(map[dirIdentity]int),
		visitedRepos: make(map[dirIdentity]bool),
	}

	for _, parentDir := range parentDirs {
		if ShouldIgnore(parentDir) {
			continue
		}
		info, err := os.Stat(parentDir)
		if err != nil || !info.IsDir() {
			continue
		}
		walkGitRepos(parentDir, info, 0, state)
	}

	return state.results, nil
}

// walkGitRepos traverses dirPath up to maxGitRepoWalkDepth while pruning ignored/vendor subtrees and symlink cycles.
func walkGitRepos(dirPath string, info os.FileInfo, depth int, state *gitWalkState) {
	if ShouldIgnore(dirPath) {
		return
	}
	id, ok := getDirIdentity(info)
	if !ok {
		return
	}
	if prevDepth, seen := state.visitedWalk[id]; seen && prevDepth <= depth {
		return
	}
	state.visitedWalk[id] = depth

	if depth > 0 {
		findings, isBare := auditGitRepoCandidateWithVisited(dirPath, state.userCtx, state.visitedRepos)
		state.results = append(state.results, findings...)
		if isBare {
			return
		}
	}

	if depth >= maxGitRepoWalkDepth {
		return
	}

	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return
	}

	for _, entry := range entries {
		name := entry.Name()
		if gitWalkSkipDirs[name] {
			continue
		}
		if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			continue
		}
		childPath := filepath.Join(dirPath, name)
		childInfo, err := os.Stat(childPath)
		if err != nil || !childInfo.IsDir() {
			continue
		}
		walkGitRepos(childPath, childInfo, depth+1, state)
	}
}

// getDirIdentity extracts the (device, inode) pair from FileInfo for cycle and duplicate-repo detection.
func getDirIdentity(info os.FileInfo) (dirIdentity, bool) {
	if info == nil {
		return dirIdentity{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return dirIdentity{}, false
	}
	return dirIdentity{dev: uint64(stat.Dev), ino: uint64(stat.Ino)}, true
}

// resolveGitRepoDir identifies whether candidatePath is a standard (.git) or bare (HEAD + hooks/ or core.hooksPath) Git repository.
func resolveGitRepoDir(candidatePath string) (gitDir string, isBare bool, ok bool) {
	dotGit := filepath.Join(candidatePath, ".git")
	if info, err := os.Stat(dotGit); err == nil && info.IsDir() {
		return dotGit, false, true
	}

	headPath := filepath.Join(candidatePath, "HEAD")
	if hInfo, hErr := os.Stat(headPath); hErr == nil && !hInfo.IsDir() {
		hooksCheck := filepath.Join(candidatePath, "hooks")
		if hkInfo, hkErr := os.Stat(hooksCheck); hkErr == nil && hkInfo.IsDir() {
			return candidatePath, true, true
		}
		if parseCoreHooksPath(filepath.Join(candidatePath, "config")) != "" {
			return candidatePath, true, true
		}
	}

	return "", false, false
}

// resolveGitHooksDir resolves the effective hooks directory from core.hooksPath in <gitDir>/config, falling back to <gitDir>/hooks.
func resolveGitHooksDir(repoRoot, gitDir string) string {
	rawPath := parseCoreHooksPath(filepath.Join(gitDir, "config"))
	if rawPath == "" {
		return filepath.Join(gitDir, "hooks")
	}

	if rawPath == "~" || strings.HasPrefix(rawPath, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if rawPath == "~" {
				rawPath = home
			} else {
				rawPath = filepath.Join(home, rawPath[2:])
			}
		}
	}

	if !filepath.IsAbs(rawPath) {
		baseDir := repoRoot
		if baseDir == "" {
			baseDir = gitDir
		}
		rawPath = filepath.Join(baseDir, rawPath)
	}

	return filepath.Clean(rawPath)
}

// parseCoreHooksPath reads a Git config file and extracts [core] hooksPath, returning "" if unset.
func parseCoreHooksPath(configPath string) string {
	f, err := os.Open(configPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	scanner := newLineScanner(f)
	inCore := false
	hooksPath := ""

	for scanner.Scan() {
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			sec := strings.TrimSpace(stripGitConfigComment(trimmed))
			if strings.HasPrefix(sec, "[") && strings.HasSuffix(sec, "]") {
				inCore = strings.EqualFold(strings.TrimSpace(sec[1:len(sec)-1]), "core")
			} else {
				inCore = false
			}
			continue
		}
		if !inCore {
			continue
		}
		eqIdx := strings.IndexByte(trimmed, '=')
		if eqIdx < 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:eqIdx])
		if !strings.EqualFold(key, "hooksPath") {
			continue
		}
		val := strings.TrimSpace(stripGitConfigComment(strings.TrimSpace(trimmed[eqIdx+1:])))
		hooksPath = unquoteGitConfigValue(val)
	}

	if err := scanner.Err(); err != nil {
		return ""
	}
	return hooksPath
}

// stripGitConfigComment removes unquoted inline # or ; comments from a Git config value or header.
func stripGitConfigComment(s string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' || c == ';' {
			return s[:i]
		}
	}
	return s
}

// unquoteGitConfigValue strips matching outer quotes and simple backslash escapes from a Git config value.
func unquoteGitConfigValue(s string) string {
	if len(s) < 2 {
		return s
	}
	quote := s[0]
	if (quote != '"' && quote != '\'') || s[len(s)-1] != quote {
		return s
	}
	inner := s[1 : len(s)-1]
	if quote == '\'' {
		return inner
	}
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			i++
		}
		b.WriteByte(inner[i])
	}
	return b.String()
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

// auditGitRepoCandidateWithVisited audits candidatePath and deduplicates already-inspected gitDirs via visitedRepos.
func auditGitRepoCandidateWithVisited(candidatePath string, userCtx *UserContext, visitedRepos map[dirIdentity]bool) ([]GitHookResult, bool) {
	if userCtx == nil {
		return nil, false
	}

	gitDir, isBare, ok := resolveGitRepoDir(candidatePath)
	if !ok {
		return nil, false
	}

	gInfo, err := os.Stat(gitDir)
	if err != nil {
		return nil, isBare
	}

	if visitedRepos != nil {
		if id, idOK := getDirIdentity(gInfo); idOK {
			if visitedRepos[id] {
				return nil, isBare
			}
			visitedRepos[id] = true
		}
	}

	repoOwnerUID, ok := getFileOwnerUID(gInfo)
	if !ok || repoOwnerUID == userCtx.UID {
		return nil, isBare
	}

	hooksDir := resolveGitHooksDir(candidatePath, gitDir)
	hkInfo, err := os.Stat(hooksDir)
	if err != nil || !hkInfo.IsDir() {
		return nil, isBare
	}

	var results []GitHookResult
	if isGitPathWritable(hkInfo, userCtx) {
		results = append(results, buildWritableHooksDirResult(candidatePath, hooksDir, isBare, repoOwnerUID))
	}

	results = append(results, auditGitHookFiles(candidatePath, hooksDir, repoOwnerUID, userCtx)...)
	return results, isBare
}
