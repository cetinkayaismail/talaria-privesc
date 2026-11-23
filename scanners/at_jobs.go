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

// AtJobResult represents an audit finding for at daemon access, spool writability, or job tampering.
type AtJobResult = models.AtJobResult

var defaultAtSpoolDirs = []string{
	"/var/spool/cron/atjobs",
	"/var/spool/at",
	"/var/spool/at/spool",
}

var atJobPrivilegedThreshold = 1000

// isAtdRunning checks if atd process is currently active.
func isAtdRunning() bool {
	snap, err := GetProcSnapshot()
	if err != nil {
		// Fallback: check /proc directly for atd
		entries, rErr := os.ReadDir("/proc")
		if rErr != nil {
			return false
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			commBytes, cErr := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
			if cErr == nil && strings.TrimSpace(string(commBytes)) == "atd" {
				return true
			}
		}
		return false
	}

	for _, proc := range snap.Processes {
		if proc.Comm == "atd" {
			return true
		}
		fields := strings.Fields(proc.Cmdline)
		if len(fields) > 0 && (fields[0] == "atd" || filepath.Base(fields[0]) == "atd") {
			return true
		}
	}
	return false
}

// ScanAtJobInjection audits the at daemon spool directories, access lists, and scheduled job files.
func ScanAtJobInjection() ([]AtJobResult, error) {
	return scanAtJobsInternal(isAtdRunning(), defaultAtSpoolDirs, "/etc/at.allow", "/etc/at.deny")
}

// isAtSpoolDirWritable checks whether the at spool directory permits dangerous writes.
func isAtSpoolDirWritable(dirInfo os.FileInfo, userCtx *UserContext) bool {
	if dirInfo == nil || userCtx == nil {
		return false
	}
	stat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return false
	}
	uid := int(stat.Uid)
	gid := int(stat.Gid)
	mode := uint32(dirInfo.Mode().Perm())
	if userCtx.UID != 0 {
		return userCtx.CanWrite(uid, gid, mode)
	}
	return (mode&syscall.S_IWOTH != 0) || (gid != 0 && (mode&syscall.S_IWGRP != 0))
}

// auditAtSpoolEntries inspects existing regular job files in spoolDir for tampering risk.
func auditAtSpoolEntries(spoolDir string, userCtx *UserContext) []AtJobResult {
	if userCtx == nil {
		return nil
	}
	entries, err := os.ReadDir(spoolDir)
	if err != nil {
		return nil
	}
	var results []AtJobResult
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || name == "spool" {
			continue
		}
		info, iErr := entry.Info()
		if iErr != nil || !info.Mode().IsRegular() {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat == nil {
			continue
		}
		jobUID := int(stat.Uid)
		jobGID := int(stat.Gid)
		mode := uint32(info.Mode().Perm())
		// Check if job is owned by root/privileged and writable by current user
		if (jobUID == 0 || jobUID < atJobPrivilegedThreshold) && userCtx.CanWrite(jobUID, jobGID, mode) && jobUID != userCtx.UID {
			jobPath := filepath.Join(spoolDir, name)
			results = append(results, AtJobResult{
				Path:          jobPath,
				RiskLevel:     "CRITICAL",
				Reason:        fmt.Sprintf("Scheduled at job file '%s' is owned by UID %d and writable by current user — arbitrary command injection into scheduled task", jobPath, jobUID),
				ExploitHint:   fmt.Sprintf("echo 'chmod +s /bin/bash' >> %s", jobPath),
				Remediation:   fmt.Sprintf("chown root:root %s && chmod 0600 %s", jobPath, jobPath),
				ComplianceTag: "CIS-Linux-5.1.8",
				IsDangerous:   true,
			})
		}
	}
	return results
}

// auditAtSpoolDir audits a single at spool directory and its scheduled job entries.
func auditAtSpoolDir(spoolDir string, userCtx *UserContext) []AtJobResult {
	dirInfo, err := os.Stat(spoolDir)
	if err != nil {
		return nil
	}
	var results []AtJobResult
	if isAtSpoolDirWritable(dirInfo, userCtx) {
		results = append(results, AtJobResult{
			Path:          spoolDir,
			RiskLevel:     "CRITICAL",
			Reason:        fmt.Sprintf("at daemon spool directory '%s' is writable by current user — attacker can schedule arbitrary jobs executing as root", spoolDir),
			ExploitHint:   "echo 'chmod +s /bin/bash' | at now + 1 minute",
			Remediation:   fmt.Sprintf("chown daemon:daemon %s && chmod 0770 %s", spoolDir, spoolDir),
			ComplianceTag: "CIS-Linux-5.1.8",
			IsDangerous:   true,
		})
	}
	return append(results, auditAtSpoolEntries(spoolDir, userCtx)...)
}

// parseAtAccessListContains reports whether username appears as a trimmed line in r.
func parseAtAccessListContains(r io.Reader, username string) bool {
	if r == nil {
		return false
	}
	scanner := newLineScanner(r)
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) == username {
			return true
		}
	}
	return false
}

// userInAtAccessFile reports whether path exists and lists username on a trimmed line.
func userInAtAccessFile(path, username string) (exists bool, listed bool) {
	f, err := os.Open(path)
	if err != nil {
		return false, false
	}
	defer f.Close()
	return true, parseAtAccessListContains(f, username)
}

// classifyAtAccessControl evaluates at.allow / at.deny precedence for non-root users.
func classifyAtAccessControl(atAllowPath, atDenyPath string, userCtx *UserContext) (AtJobResult, bool) {
	if userCtx == nil || userCtx.UID == 0 {
		return AtJobResult{}, false
	}

	allowExists, allowListed := userInAtAccessFile(atAllowPath, userCtx.Username)
	canSchedule := false
	reportPath := atAllowPath

	if allowExists {
		canSchedule = allowListed
	} else {
		denyExists, denyListed := userInAtAccessFile(atDenyPath, userCtx.Username)
		if denyExists {
			canSchedule = !denyListed
			reportPath = atDenyPath
		}
	}

	if !canSchedule {
		return AtJobResult{}, false
	}

	return AtJobResult{
		Path:          reportPath,
		RiskLevel:     "MEDIUM",
		Reason:        fmt.Sprintf("User '%s' is permitted to schedule jobs via 'at' daemon. While jobs execute under user privileges, this enables deferred scheduled execution", userCtx.Username),
		ExploitHint:   "echo '/path/to/script.sh' | at now + 1 minute",
		Remediation:   fmt.Sprintf("Restrict access via %s or %s", atAllowPath, atDenyPath),
		ComplianceTag: "CIS-Linux-5.1.8",
		IsDangerous:   false,
	}, true
}

func scanAtJobsInternal(atdActive bool, spoolDirs []string, atAllowPath, atDenyPath string) ([]AtJobResult, error) {
	var results []AtJobResult

	// Critical safeguard: If atd is not running, scheduled jobs never execute -> exit early
	if !atdActive {
		return results, nil
	}

	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	// 1. Audit Spool Directories & Existing Jobs
	for _, spoolDir := range spoolDirs {
		results = append(results, auditAtSpoolDir(spoolDir, userCtx)...)
	}

	// 2. Audit Access Control: at.allow and at.deny
	if len(results) == 0 {
		if finding, ok := classifyAtAccessControl(atAllowPath, atDenyPath, userCtx); ok {
			results = append(results, finding)
		}
	}

	return results, nil
}
