package scanners

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"talaria/models"

	"talaria/internal/walkpool"
)

// SessionHijackResult represents a discovered tmux/screen session hijack vector
type SessionHijackResult = models.SessionHijackResult

// ScanSessionHijack checks for writable tmux and screen sockets that could allow
// session hijacking to escalate privileges.
func ScanSessionHijack() ([]SessionHijackResult, error) {
	return scanSessionHijackInternal("/tmp/tmux-*", "/var/run/screen")
}

// scanSessionHijackInternal checks for writable tmux sockets matching tmuxGlob and
// screen sockets under screenDir belonging to other users.
func scanSessionHijackInternal(tmuxGlob, screenDir string) ([]SessionHijackResult, error) {
	var results []SessionHijackResult

	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	results = append(results, auditTmuxSockets(tmuxGlob, userCtx)...)
	results = append(results, auditScreenDir(screenDir, userCtx)...)
	return results, nil
}

// shouldSkipTmuxDir reports whether a /tmp/tmux-* directory path is malformed
// or belongs to the current user's UID.
func shouldSkipTmuxDir(dir string, uid int) bool {
	parts := strings.Split(dir, "-")
	if len(parts) < 2 {
		return true
	}
	targetUID := parts[len(parts)-1]
	return targetUID == strconv.Itoa(uid)
}

// isOwnScreenDir reports whether a /var/run/screen entry name belongs to the
// current user (by username or UID, with or without the "S-" prefix).
func isOwnScreenDir(name, username string, uid int) bool {
	uidStr := strconv.Itoa(uid)
	return name == username || name == "S-"+username || name == uidStr || name == "S-"+uidStr
}

// checkSessionSocket checks whether a session socket is writable by the current
// user and owned by another user, building a SessionHijackResult if hijackable.
func checkSessionSocket(path string, info os.FileInfo, userCtx *UserContext, sessionType string) (SessionHijackResult, bool) {
	if info == nil || userCtx == nil {
		return SessionHijackResult{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) == userCtx.UID {
		return SessionHijackResult{}, false
	}
	if !userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
		return SessionHijackResult{}, false
	}
	targetUsername := CachedUserName(int(stat.Uid))
	return SessionHijackResult{
		Path:          path,
		TargetUser:    targetUsername,
		IsDangerous:   true,
		Reason:        fmt.Sprintf("%s socket writable — can hijack session of user %s", sessionType, targetUsername),
		Remediation:   fmt.Sprintf("chmod 0700 $(dirname %s) && chmod 0600 %s", path, path),
		ComplianceTag: "CIS-Linux-5.4.1 / NIST-AC-3",
	}, true
}

// tmuxSkipDirNames lists heavy VCS/dependency/cache directory names pruned during tmux walks.
var tmuxSkipDirNames = map[string]bool{
	".git":         true,
	".svn":         true,
	".hg":          true,
	"node_modules": true,
	"__pycache__":  true,
	".cache":       true,
	".venv":        true,
	"venv":         true,
}

// shouldSkipTmuxSubdir prunes heavy VCS/cache directories and system ignore paths
// during tmux socket traversal while preserving /tmp and temp directories.
func shouldSkipTmuxSubdir(p string) bool {
	if tmuxSkipDirNames[filepath.Base(p)] {
		return true
	}
	return ShouldIgnore(p)
}

// auditTmuxSockets walks tmux directories matching tmuxGlob belonging to other users
// and collects findings for writable tmux sockets.
func auditTmuxSockets(tmuxGlob string, userCtx *UserContext) []SessionHijackResult {
	if userCtx == nil {
		return nil
	}
	var results []SessionHijackResult
	tmuxDirs, _ := filepath.Glob(tmuxGlob)
	for _, dir := range tmuxDirs {
		if shouldSkipTmuxDir(dir, userCtx.UID) {
			continue
		}
		for entry := range walkpool.Walk(context.Background(), dir, poolWorkers(), shouldSkipTmuxSubdir) {
			if entry.Entry.IsDir() {
				continue
			}
			info, err := entry.Entry.Info()
			if err != nil {
				continue
			}
			if res, ok := checkSessionSocket(entry.Path, info, userCtx, "Tmux"); ok {
				results = append(results, res)
			}
		}
	}
	return results
}

// auditScreenDir inspects a screen socket root directory (e.g. /var/run/screen)
// and returns findings for writable sockets owned by other users.
func auditScreenDir(screenDir string, userCtx *UserContext) []SessionHijackResult {
	if userCtx == nil {
		return nil
	}
	info, err := os.Stat(screenDir)
	if err != nil || !info.IsDir() {
		return nil
	}
	entries, err := os.ReadDir(screenDir)
	if err != nil {
		return nil
	}
	var results []SessionHijackResult
	for _, entry := range entries {
		if !entry.IsDir() || isOwnScreenDir(entry.Name(), userCtx.Username, userCtx.UID) {
			continue
		}
		userDir := filepath.Join(screenDir, entry.Name())
		results = append(results, auditScreenUserDir(userDir, userCtx)...)
	}
	return results
}

// auditScreenUserDir scans a single user's screen socket directory for writable sockets.
func auditScreenUserDir(userDir string, userCtx *UserContext) []SessionHijackResult {
	if userCtx == nil {
		return nil
	}
	sockEntries, err := os.ReadDir(userDir)
	if err != nil {
		return nil
	}
	var results []SessionHijackResult
	for _, sock := range sockEntries {
		sockPath := filepath.Join(userDir, sock.Name())
		sockInfo, err := os.Stat(sockPath)
		if err != nil {
			continue
		}
		if res, ok := checkSessionSocket(sockPath, sockInfo, userCtx, "Screen"); ok {
			results = append(results, res)
		}
	}
	return results
}
