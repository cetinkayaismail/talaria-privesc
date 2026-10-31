package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"talaria/core"
	"talaria/models"
)

type textSection struct {
	Title string
	Lines []string
}

// SaveReport writes the scan results to disk in the requested format (text, json, or sarif), with optional encryption.
func SaveReport(report *models.ScanReport, path, format, encryptKey string) error {
	var data []byte

	switch strings.ToLower(format) {
	case "json":
		jsonData, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return fmt.Errorf("JSON serialization failed: %w", err)
		}
		data = jsonData
	case "sarif":
		sarifData, err := core.GenerateSARIFReport(report)
		if err != nil {
			return fmt.Errorf("SARIF serialization failed: %w", err)
		}
		data = sarifData
	default:
		data = []byte(GenerateTextReport(report))
	}

	// Optional AES-256-GCM encryption
	if encryptKey != "" {
		encrypted, err := core.EncryptReport(data, encryptKey)
		if err != nil {
			fmt.Printf("\033[1;31m[-] Encryption failed: %v — saving plaintext\033[0m\n", err)
		} else {
			data = encrypted
			fmt.Printf("\033[1;32m[+] Report encrypted with AES-256-GCM\033[0m\n")
		}
	}

	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write report file: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("failed to set report permissions: %w", err)
	}
	fmt.Printf("\033[1;32m[+] Report saved to %s\033[0m\n", path)
	return nil
}

func appendRegistryTextSection(r *models.ScanReport, sections *[]textSection, key string) {
	desc, ok := models.LookupSectionDescriptor(key)
	if !ok || desc.RenderTextSection == nil {
		return
	}
	if title, lines := desc.RenderTextSection(r); len(lines) > 0 {
		*sections = append(*sections, textSection{Title: title, Lines: lines})
	}
}

var textReportSections = []string{
	"Secrets", "SUID", "SGID", "SudoPrivileges", "SudoTokens",
	"Capabilities", "Writeable", "CronJobs", "SystemdTimers",
	"NetworkConnections", "NFSExports", "Processes", "Sockets",
	"FilePermissions", "FilePermsExploit", "Groups", "PATHHijack",
	"SSHKeys", "PtraceScope", "ContainerEscape", "DBusPolicy",
	"Services", "Packages", "Vulnerabilities", "SessionHijack",
	"KernelConfig", "PolkitRules", "HistorySecrets", "XAuthority",
	"Logrotate", "EnvFileResults", "PAMResults", "SysctlResults",
	"SystemdOverrides", "SubUIDResults", "MountResults", "ELFRPathResults",
	"AuditdResults", "UdevResults", "CronDirResults", "ProcEnvResults",
	"LDNSSResults", "ModprobeResults", "CloudMetaResults", "VenvWrapResults",
	"Wildcards", "PythonHijack", "SudoersDropin", "ShellRC",
	"AtJobs", "Fstab", "SnapAudit", "GitHooks", "Xinetd",
}

// GenerateTextReport formats the ScanReport into human-readable text covering all scanner sections.
func GenerateTextReport(report *models.ScanReport) string {
	if report == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Talaria Scan Report\n===================\nScan Time: %s\nTarget: %s @ %s\n\n", report.ScanTime, report.TargetUser, report.TargetScanPath))

	var sections []textSection
	for _, key := range textReportSections {
		appendRegistryTextSection(report, &sections, key)
	}

	// Render all sections
	for _, sec := range sections {
		sb.WriteString(fmt.Sprintf("=== %s ===\n", sec.Title))
		for _, line := range sec.Lines {
			sb.WriteString(line + "\n")
		}
		sb.WriteString("\n")
	}

	writeTextReportSummaryCounts(&sb, report)
	return core.SanitizeOutputText(sb.String())
}

func writeTextReportSummaryCounts(sb *strings.Builder, report *models.ScanReport) {
	sb.WriteString(fmt.Sprintf("\nSummary Counts:\nSecrets: %d | SUID: %d | SGID: %d | Sudo: %d | Sudo Tokens: %d\nCapabilities: %d | CronJobs: %d | Timers: %d | Writeable: %d\nNetwork: %d | NFS: %d | Processes: %d | Sockets: %d\nFilePerms: %d | FilePermsExploit: %d | Groups: %d | PATH Hijack: %d\nSSH Keys: %d | Container: %d | D-Bus: %d | Services: %d | Packages: %d\nVulnerabilities: %d | Sessions: %d | KernelConfig: %d | Polkit: %d\nHistory: %d | XAuth: %d | Logrotate: %d | EnvFile: %d\nPAM: %d | Sysctl: %d | SystemdOverrides: %d | SubUID: %d\nMounts: %d | ELF RPATH: %d | Auditd: %d | Udev: %d\nCronDirs: %d | ProcEnv: %d | LD/NSS: %d | Modprobe: %d\nCloudMeta: %d | VenvWrap: %d | Wildcards: %d | PythonHijack: %d\nSudoersDropin: %d | ShellRC: %d | AtJobs: %d | Fstab: %d\nSnapAudit: %d | GitHooks: %d | Xinetd: %d\n",
		len(report.Secrets), len(report.SUID), len(report.SGID), len(report.SudoPrivileges), len(report.SudoTokens),
		len(report.Capabilities), len(report.CronJobs), len(report.SystemdTimers), len(report.Writeable),
		len(report.NetworkConnections), len(report.NFSExports), len(report.Processes), len(report.Sockets),
		len(report.FilePermissions), len(report.FilePermsExploit), len(report.Groups), len(report.PATHHijack),
		len(report.SSHKeys), len(report.ContainerEscape), len(report.DBusPolicy), len(report.Services), len(report.Packages),
		len(report.Vulnerabilities), len(report.SessionHijack), len(report.KernelConfig), len(report.PolkitRules),
		len(report.HistorySecrets), len(report.XAuthority), len(report.Logrotate), len(report.EnvFileResults),
		len(report.PAMResults), len(report.SysctlResults), len(report.SystemdOverrides), len(report.SubUIDResults),
		len(report.MountResults), len(report.ELFRPathResults), len(report.AuditdResults), len(report.UdevResults),
		len(report.CronDirResults), len(report.ProcEnvResults), len(report.LDNSSResults), len(report.ModprobeResults),
		len(report.CloudMetaResults), len(report.VenvWrapResults), len(report.Wildcards), len(report.PythonHijack),
		len(report.SudoersDropin), len(report.ShellRC), len(report.AtJobs), len(report.Fstab),
		len(report.SnapAudit), len(report.GitHooks), len(report.Xinetd)))
}

// EvaluatePolicy checks if any finding meets or exceeds the specified failOn threshold (Phase 4).
// Returns true if the policy failed (i.e. process should terminate with exit code 1).
func EvaluatePolicy(report *models.ScanReport, failOn string) (bool, string) {
	if failOn == "" {
		return false, ""
	}

	threshold := strings.ToUpper(failOn)

	criticalCount, highCount, mediumCount := report.CountBySeverity()

	switch threshold {
	case "CRITICAL":
		if criticalCount > 0 {
			return true, fmt.Sprintf("CI/CD Policy Gate Violated: %d CRITICAL findings detected (threshold: %s)", criticalCount, threshold)
		}
	case "HIGH":
		if criticalCount > 0 || highCount > 0 {
			return true, fmt.Sprintf("CI/CD Policy Gate Violated: %d CRITICAL and %d HIGH findings detected (threshold: %s)", criticalCount, highCount, threshold)
		}
	case "MEDIUM":
		if criticalCount > 0 || highCount > 0 || mediumCount > 0 {
			return true, fmt.Sprintf("CI/CD Policy Gate Violated: %d CRITICAL, %d HIGH, and %d MEDIUM findings detected (threshold: %s)", criticalCount, highCount, mediumCount, threshold)
		}
	}

	return false, fmt.Sprintf("CI/CD Policy Gate Passed: 0 findings exceeded threshold '%s'", threshold)
}

