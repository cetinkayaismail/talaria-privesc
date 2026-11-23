package scanners

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"talaria/models"
)

// ShellRCResult represents an audit finding for a writable shell initialization or environment file.
type ShellRCResult = models.ShellRCResult

// shellRCTarget describes a root or system-wide shell startup or environment file to audit.
type shellRCTarget struct {
	path             string
	isRoot           bool
	isCreatableCheck bool
}

// buildShellRCTargets returns the ordered list of root and system shell startup targets.
func buildShellRCTargets(rootHome string) []shellRCTarget {
	return []shellRCTarget{
		// Root personal shell startup files
		{path: filepath.Join(rootHome, ".bashrc"), isRoot: true, isCreatableCheck: true},
		{path: filepath.Join(rootHome, ".bash_profile"), isRoot: true, isCreatableCheck: false},
		{path: filepath.Join(rootHome, ".profile"), isRoot: true, isCreatableCheck: false},
		{path: filepath.Join(rootHome, ".bash_login"), isRoot: true, isCreatableCheck: false},
		{path: filepath.Join(rootHome, ".zshrc"), isRoot: true, isCreatableCheck: false},

		// System-wide shell startup and environment files
		{path: "/etc/bash.bashrc", isRoot: false, isCreatableCheck: false},
		{path: "/etc/profile", isRoot: false, isCreatableCheck: false},
		{path: "/etc/environment", isRoot: false, isCreatableCheck: false},
	}
}

// parseRootHomeFromPasswd parses passwd-formatted lines from r to find UID 0's home directory, defaulting to /root.
func parseRootHomeFromPasswd(r io.Reader) string {
	if r == nil {
		return "/root"
	}
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		parts := strings.Split(line, ":")
		// username:password:uid:gid:gecos:home:shell
		if len(parts) >= 6 && parts[2] == "0" {
			if parts[5] != "" {
				return filepath.Clean(parts[5])
			}
		}
	}
	return "/root"
}

// resolveRootHome parses /etc/passwd to find UID 0 user's home directory, defaulting to /root.
func resolveRootHome(passwdPath string) string {
	f, err := os.Open(passwdPath)
	if err != nil {
		return "/root"
	}
	defer f.Close()
	return parseRootHomeFromPasswd(f)
}

// isShellRCWritable checks whether info permits writes by userCtx (or group/world writes when running as UID 0).
func isShellRCWritable(info os.FileInfo, userCtx *UserContext) bool {
	if info == nil || userCtx == nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return false
	}
	uid := int(stat.Uid)
	gid := int(stat.Gid)
	mode := uint32(info.Mode().Perm())
	if userCtx.UID != 0 {
		return userCtx.CanWrite(uid, gid, mode)
	}
	return (mode&syscall.S_IWOTH != 0) || (gid != 0 && (mode&syscall.S_IWGRP != 0))
}

// checkCreatableShellRC checks whether a missing target can be created inside a writable parent directory.
func checkCreatableShellRC(target shellRCTarget, checkedDirs map[string]bool, userCtx *UserContext) (ShellRCResult, bool) {
	if !target.isCreatableCheck || userCtx == nil {
		return ShellRCResult{}, false
	}
	parentDir := filepath.Dir(target.path)
	if checkedDirs != nil {
		if checkedDirs[parentDir] {
			return ShellRCResult{}, false
		}
		checkedDirs[parentDir] = true
	}
	pInfo, pErr := os.Stat(parentDir)
	if pErr != nil || !isShellRCWritable(pInfo, userCtx) {
		return ShellRCResult{}, false
	}
	return ShellRCResult{
		Path:          target.path,
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("Root initialization file '%s' does not exist but directory '%s' is writable — attacker can create malicious startup script", target.path, parentDir),
		ExploitHint:   fmt.Sprintf("echo 'chmod +s /bin/bash' > %s", target.path),
		Remediation:   fmt.Sprintf("chmod 0700 %s", parentDir),
		ComplianceTag: "CIS-Linux-5.4.4",
		IsDangerous:   true,
	}, true
}

// resolveShellRCFile resolves symlinks for targetPath and verifies the target is a regular, non-device file.
func resolveShellRCFile(targetPath string, lstat os.FileInfo) (string, os.FileInfo, bool) {
	if lstat == nil {
		return "", nil, false
	}
	resolvedPath := targetPath
	// Handle symlinks
	if lstat.Mode()&os.ModeSymlink != 0 {
		targetLink, evalErr := filepath.EvalSymlinks(targetPath)
		if evalErr != nil {
			return "", nil, false
		}
		// Skip /dev/null or non-regular files
		if targetLink == "/dev/null" || strings.HasPrefix(targetLink, "/dev/") {
			return "", nil, false
		}
		resolvedPath = targetLink
	}

	info, err := os.Stat(resolvedPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, false
	}
	return resolvedPath, info, true
}

// classifyWritableShellRC builds the ShellRCResult finding for a writable shell startup or environment file.
func classifyWritableShellRC(target shellRCTarget, resolvedPath string) ShellRCResult {
	risk := "HIGH"
	reason := fmt.Sprintf("System startup file '%s' is writable by current user — executes commands on user or administrator interactive shell sessions", resolvedPath)
	exploit := fmt.Sprintf("echo 'echo \"hacked\"' >> %s", resolvedPath)

	if target.isRoot {
		risk = "CRITICAL"
		reason = fmt.Sprintf("Root shell startup script '%s' is writable by current user — payload executes as root on next root interactive shell or su/sudo session", resolvedPath)
		exploit = fmt.Sprintf("echo 'chmod +s /bin/bash' >> %s", resolvedPath)
	} else if target.path == "/etc/environment" {
		risk = "HIGH"
		reason = "System-wide /etc/environment file is writable — can inject malicious environment variables (e.g., PATH manipulation or LD_PRELOAD) during login"
		exploit = fmt.Sprintf("echo 'PATH=/tmp/evil:$PATH' >> %s", resolvedPath)
	}

	return ShellRCResult{
		Path:          resolvedPath,
		RiskLevel:     risk,
		Reason:        reason,
		ExploitHint:   exploit,
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0644 %s", resolvedPath, resolvedPath),
		ComplianceTag: "CIS-Linux-5.4.4 / DISA-STIG-V-230356",
		IsDangerous:   true,
	}
}

// ScanShellRC audits root shell startup scripts and system-wide environment files for unauthorized writability.
func ScanShellRC() ([]ShellRCResult, error) {
	return scanShellRCInternal("/etc/passwd", "")
}

// scanShellRCInternal audits root and system-wide shell startup files using passwdPath and optional customRootHome.
func scanShellRCInternal(passwdPath string, customRootHome string) ([]ShellRCResult, error) {
	var results []ShellRCResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	rootHome := customRootHome
	if rootHome == "" {
		rootHome = resolveRootHome(passwdPath)
	}

	targets := buildShellRCTargets(rootHome)
	checkedDirs := make(map[string]bool)

	for _, target := range targets {
		lstat, err := os.Lstat(target.path)
		if err != nil {
			if finding, ok := checkCreatableShellRC(target, checkedDirs, userCtx); ok {
				results = append(results, finding)
			}
			continue
		}

		resolvedPath, info, ok := resolveShellRCFile(target.path, lstat)
		if !ok {
			continue
		}

		if isShellRCWritable(info, userCtx) {
			results = append(results, classifyWritableShellRC(target, resolvedPath))
		}
	}

	return results, nil
}
