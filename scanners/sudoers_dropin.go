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

// SudoersDropinResult represents an audit finding for a writable /etc/sudoers.d directory or drop-in file.
type SudoersDropinResult = models.SudoersDropinResult

// parseSudoersInclude parses a sudoers configuration stream and reports whether it includes dropinDir.
func parseSudoersInclude(r io.Reader, dropinDir string) bool {
	if r == nil {
		return false
	}
	scanner := newLineScanner(r)
	lineCount := 0
	cleanDropin := filepath.Clean(dropinDir)

	for scanner.Scan() && lineCount < 5000 {
		lineCount++
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#includedir") && !strings.HasPrefix(line, "#include") {
			continue
		}
		// Match #includedir /etc/sudoers.d or @includedir /etc/sudoers.d
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			directive := fields[0]
			target := filepath.Clean(fields[1])
			if directive == "#includedir" || directive == "@includedir" || directive == "#include" || directive == "@include" {
				if target == cleanDropin || strings.HasPrefix(cleanDropin, target) || strings.HasPrefix(target, cleanDropin) {
					return true
				}
			}
		}
	}
	return false
}

// hasSudoersInclude checks if /etc/sudoers includes /etc/sudoers.d.
// Returns true if the directive is present or if /etc/sudoers is unreadable (err on side of reporting).
func hasSudoersInclude(sudoersFile, dropinDir string) bool {
	f, err := os.Open(sudoersFile)
	if err != nil {
		return true // Default safe assumption: include is present
	}
	defer f.Close()
	return parseSudoersInclude(f, dropinDir)
}

// isSudoersPathWritable reports whether a sudoers directory or drop-in file is writable by userCtx.
func isSudoersPathWritable(info os.FileInfo, userCtx *UserContext) bool {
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

// isIgnoredSudoersDropinName reports whether sudo ignores a drop-in filename (contains '.' or ends with '~').
func isIgnoredSudoersDropinName(name string) bool {
	return strings.Contains(name, ".") || strings.HasSuffix(name, "~")
}

// buildSudoersDropinResult constructs a SudoersDropinResult for a writable drop-in directory or file.
func buildSudoersDropinResult(path, sudoersPath, dirPath, username string, isDir, included bool) SudoersDropinResult {
	risk := "CRITICAL"
	if !included {
		risk = "LOW"
	}

	var reason, exploitHint, remediation string
	if isDir {
		if included {
			reason = fmt.Sprintf("Directory '%s' is writable by current user — unprivileged user can drop custom sudoers rules granting passwordless root access", path)
		} else {
			reason = fmt.Sprintf("Directory '%s' is writable by current user, but '%s' does not include it (not currently exploitable)", path, sudoersPath)
		}
		exploitHint = fmt.Sprintf("echo \"%s ALL=(ALL) NOPASSWD: ALL\" > %s/99-pwned && sudo -i", username, path)
		remediation = fmt.Sprintf("chown root:root %s && chmod 0750 %s", path, path)
	} else {
		if included {
			reason = fmt.Sprintf("Sudoers drop-in file '%s' is writable by current user — rules can be appended/modified to grant passwordless root", path)
		} else {
			reason = fmt.Sprintf("Sudoers drop-in file '%s' is writable, but '%s' does not include '%s'", path, sudoersPath, dirPath)
		}
		exploitHint = fmt.Sprintf("echo \"%s ALL=(ALL) NOPASSWD: ALL\" >> %s && sudo -i", username, path)
		remediation = fmt.Sprintf("chown root:root %s && chmod 0440 %s", path, path)
	}

	return SudoersDropinResult{
		Path:          path,
		RiskLevel:     risk,
		Reason:        reason,
		ExploitHint:   exploitHint,
		Remediation:   remediation,
		ComplianceTag: "CIS-Linux-5.3.4 / DISA-STIG-V-230355",
		IsDangerous:   included,
	}
}

// auditSudoersDropinFiles audits regular drop-in files inside dirPath for unauthorized write permissions.
func auditSudoersDropinFiles(dirPath, sudoersPath string, included bool, userCtx *UserContext) []SudoersDropinResult {
	if userCtx == nil {
		return nil
	}
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil
	}

	var results []SudoersDropinResult
	for _, entry := range entries {
		name := entry.Name()
		// Sudo ignores any file that contains a dot '.' or ends with a tilde '~'
		if isIgnoredSudoersDropinName(name) {
			continue
		}

		fileInfo, err := entry.Info()
		if err != nil || !fileInfo.Mode().IsRegular() {
			continue
		}

		if isSudoersPathWritable(fileInfo, userCtx) {
			filePath := filepath.Join(dirPath, name)
			results = append(results, buildSudoersDropinResult(filePath, sudoersPath, dirPath, userCtx.Username, false, included))
		}
	}
	return results
}

// ScanSudoersDropin audits /etc/sudoers.d and drop-in files for unauthorized write permissions.
func ScanSudoersDropin() ([]SudoersDropinResult, error) {
	return scanSudoersDropinInternal("/etc/sudoers.d", "/etc/sudoers")
}

// scanSudoersDropinInternal allows testing against mock directories.
func scanSudoersDropinInternal(dirPath, sudoersPath string) ([]SudoersDropinResult, error) {
	var results []SudoersDropinResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	dirInfo, err := os.Stat(dirPath)
	if err != nil {
		return results, nil // Sudoers.d does not exist on this system
	}

	included := hasSudoersInclude(sudoersPath, dirPath)

	if isSudoersPathWritable(dirInfo, userCtx) {
		results = append(results, buildSudoersDropinResult(dirPath, sudoersPath, dirPath, userCtx.Username, true, included))
	}

	results = append(results, auditSudoersDropinFiles(dirPath, sudoersPath, included, userCtx)...)
	return results, nil
}
