package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"talaria/models"
)

// AuditdResult represents an audit daemon or logging system detection result.
type AuditdResult = models.AuditdResult

var auditDaemons = []string{
	"auditd", "rsyslogd", "syslog-ng", "systemd-journald", "auditbeat",
}

// ScanAuditdAuditor checks for active audit daemons and inspects audit rules in /etc/audit/.
func ScanAuditdAuditor(procResults []ProcessResult) ([]AuditdResult, error) {
	var results []AuditdResult

	activeDaemons := make(map[string]bool)
	for _, proc := range procResults {
		cmdLower := strings.ToLower(proc.Command)
		for _, d := range auditDaemons {
			if strings.Contains(cmdLower, d) {
				activeDaemons[d] = true
			}
		}
	}

	for d := range activeDaemons {
		ruleCount := 0
		if d == "auditd" {
			ruleCount = countAuditRules()
		}

		reason := fmt.Sprintf("Active audit daemon '%s' detected running on system", d)
		if ruleCount > 0 {
			reason += fmt.Sprintf(" (%d active audit rules configured in /etc/audit/rules.d/)", ruleCount)
		}

		results = append(results, AuditdResult{
			DaemonName:    d,
			Status:        "ACTIVE",
			RuleCount:     ruleCount,
			RiskLevel:     "INFO",
			Reason:        reason,
			ExploitHint:   "OPSEC Warning: Commands and process executions may be logged by system audit daemon",
			Remediation:   "Ensure auditd rules are enabled in /etc/audit/rules.d/ and auditd service is active",
			ComplianceTag: "CIS-Linux-4.1.1 / NIST-AU-2, AU-12",
			IsDangerous:   true,
		})
	}

	results = append(results, auditAuditdRuleFiles(auditRulesDir, auditRulesFile, GetUserContext())...)

	return results, nil
}

var (
	auditRulesDir  = "/etc/audit/rules.d"
	auditRulesFile = "/etc/audit/audit.rules"
)

func countAuditRules() int {
	count := 0
	ruleDir := auditRulesDir
	parsedFiles := make(map[string]bool)

	// 1. Audit rules in /etc/audit/rules.d/ (RHEL 7/8/9, Debian 10+)
	if entries, err := os.ReadDir(ruleDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".rules") && entry.Name() != "audit.rules") {
				continue
			}
			filePath := filepath.Join(ruleDir, entry.Name())
			parsedFiles[filePath] = true
			count += parseRuleFile(filePath)
		}
	}

	// 2. Direct /etc/audit/audit.rules fallback (older RHEL/CentOS or systems without rules.d)
	directRules := auditRulesFile
	if !parsedFiles[directRules] {
		count += parseRuleFile(directRules)
	}

	return count
}

func parseRuleFile(path string) int {
	file, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer file.Close()

	fileCount := 0
	scanner := newLineScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Count syscall audit rules (-a) and file watch rules (-w)
		if strings.HasPrefix(line, "-a") || strings.HasPrefix(line, "-w") {
			fileCount++
		}
	}
	return fileCount
}

// auditAuditdRuleFiles inspects auditd rule files in rulesDir and auditRulesPath
// for unprivileged write permissions and tampering directives (-e 0, -D),
// regardless of whether auditd is currently running.
func auditAuditdRuleFiles(rulesDir, auditRulesPath string, userCtx *UserContext) []AuditdResult {
	var results []AuditdResult
	seen := make(map[string]bool)

	if rulesDir != "" {
		if entries, err := os.ReadDir(rulesDir); err == nil {
			for _, entry := range entries {
				if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".rules") {
					continue
				}
				filePath := filepath.Join(rulesDir, entry.Name())
				cleanPath := filepath.Clean(filePath)
				if seen[cleanPath] {
					continue
				}
				seen[cleanPath] = true
				if res, ok := inspectAuditdRuleFile(filePath, userCtx); ok {
					results = append(results, res)
				}
			}
		}
	}

	if auditRulesPath != "" {
		cleanPath := filepath.Clean(auditRulesPath)
		if !seen[cleanPath] {
			seen[cleanPath] = true
			if res, ok := inspectAuditdRuleFile(auditRulesPath, userCtx); ok {
				results = append(results, res)
			}
		}
	}

	return results
}

func inspectAuditdRuleFile(path string, userCtx *UserContext) (AuditdResult, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return AuditdResult{}, false
	}

	writable := isAuditdRuleWritable(info, userCtx)
	hasDisable, hasDelete := detectTamperedAuditdRules(path)
	if !writable && !hasDisable && !hasDelete {
		return AuditdResult{}, false
	}

	var issues []string
	if writable {
		issues = append(issues, "file is writable by unprivileged/current user")
	}
	if hasDisable {
		issues = append(issues, "contains '-e 0' directive disabling auditd")
	}
	if hasDelete {
		issues = append(issues, "contains '-D' directive deleting all audit rules")
	}

	return AuditdResult{
		DaemonName:    "auditd",
		Status:        "Tampered / Writable Rules",
		RiskLevel:     "HIGH",
		Reason:        fmt.Sprintf("Auditd rule file '%s' %s", path, strings.Join(issues, "; ")),
		ExploitHint:   fmt.Sprintf("Attacker can disable or flush audit logging via '%s' ('-e 0' or '-D') to blind security monitoring", path),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0640 %s; remove '-e 0' or unauthorized '-D' directives and reload audit rules", path, path),
		ComplianceTag: "CIS-Linux-4.1.1 / NIST-AU-2, AU-9",
		IsDangerous:   true,
	}, true
}

func isAuditdRuleWritable(info os.FileInfo, userCtx *UserContext) bool {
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

func detectTamperedAuditdRules(path string) (hasDisable, hasDelete bool) {
	file, err := os.Open(path)
	if err != nil {
		return false, false
	}
	defer file.Close()

	scanner := newLineScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		for i := 0; i < len(fields); i++ {
			if strings.HasPrefix(fields[i], "#") {
				break
			}
			if fields[i] == "-D" {
				hasDelete = true
			}
			if fields[i] == "-e" && i+1 < len(fields) && fields[i+1] == "0" {
				hasDisable = true
			}
		}
		if hasDisable && hasDelete {
			break
		}
	}
	return hasDisable, hasDelete
}
