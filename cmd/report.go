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

// GenerateTextReport formats the ScanReport into human-readable text covering all scanner sections.
func GenerateTextReport(report *models.ScanReport) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Talaria Scan Report\n===================\nScan Time: %s\nTarget: %s @ %s\n\n", report.ScanTime, report.TargetUser, report.TargetScanPath))

	var sections []textSection

	// Secrets
	if len(report.Secrets) > 0 {
		var lines []string
		for _, r := range report.Secrets {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Type: %s", r.RiskLevel, r.Path, r.Type))
		}
		sections = append(sections, textSection{"Secrets", lines})
	}

	// SUID
	appendRegistryTextSection(report, &sections, "SUID")

	// SGID
	appendRegistryTextSection(report, &sections, "SGID")

	// Sudo Privileges
	if len(report.SudoPrivileges) > 0 {
		var lines []string
		for _, r := range report.SudoPrivileges {
			if r.IsDangerous || r.NoPassword {
				lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", r.RiskLevel, r.Command, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"Sudo Privileges", lines})
		}
	}

	// Sudo Tokens
	if len(report.SudoTokens) > 0 {
		var lines []string
		for _, r := range report.SudoTokens {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", r.RiskLevel, r.Vector, r.Reason))
		}
		sections = append(sections, textSection{"Sudo Tokens & TTY Hijack", lines})
	}

	// Capabilities
	appendRegistryTextSection(report, &sections, "Capabilities")

	// Writable Files
	appendRegistryTextSection(report, &sections, "Writeable")

	// Cron Jobs
	appendRegistryTextSection(report, &sections, "CronJobs")

	// Systemd Timers
	appendRegistryTextSection(report, &sections, "SystemdTimers")

	// Network Connections
	if len(report.NetworkConnections) > 0 {
		var lines []string
		for _, r := range report.NetworkConnections {
			if r.State == "LISTEN" {
				severity := "INFO"
				if r.RiskLevel != "" {
					severity = r.RiskLevel
				}
				lines = append(lines, fmt.Sprintf("[%s] %s:%d (%s) — %s", severity, r.LocalAddr, r.LocalPort, r.Protocol, r.ProcessName))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"Network Connections", lines})
		}
	}

	// NFS Exports
	if len(report.NFSExports) > 0 {
		var lines []string
		for _, r := range report.NFSExports {
			if r.HasNoRootSquash {
				lines = append(lines, fmt.Sprintf("[CRITICAL] %s — no_root_squash", r.Path))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"NFS Exports", lines})
		}
	}

	// Processes
	appendRegistryTextSection(report, &sections, "Processes")

	// Sockets
	if len(report.Sockets) > 0 {
		var lines []string
		for _, r := range report.Sockets {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[CRITICAL] %s — %s", r.Path, r.Service))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"Sockets", lines})
		}
	}

	// File Permissions
	appendRegistryTextSection(report, &sections, "FilePermissions")

	// File Perms Exploit
	appendRegistryTextSection(report, &sections, "FilePermsExploit")

	// Groups
	if len(report.Groups) > 0 {
		var lines []string
		for _, r := range report.Groups {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", r.GroupName, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"Privileged Groups", lines})
		}
	}

	// PATH Hijack
	appendRegistryTextSection(report, &sections, "PATHHijack")

	// SSH Keys
	if len(report.SSHKeys) > 0 {
		var lines []string
		for _, r := range report.SSHKeys {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[CRITICAL] %s (%s)\n  Reason: %s", r.Path, r.Type, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"SSH Keys", lines})
		}
	}

	// Ptrace Scope
	_ = report.PtraceScope
	appendRegistryTextSection(report, &sections, "PtraceScope")

	// Container Escape
	if len(report.ContainerEscape) > 0 {
		var lines []string
		for _, r := range report.ContainerEscape {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", r.Vector, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"Container Escape", lines})
		}
	}

	// D-Bus Policy
	if len(report.DBusPolicy) > 0 {
		var lines []string
		for _, r := range report.DBusPolicy {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", r.ServiceName, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"D-Bus Policies", lines})
		}
	}

	// Services
	appendRegistryTextSection(report, &sections, "Services")

	// Packages
	appendRegistryTextSection(report, &sections, "Packages")

	// Vulnerabilities
	appendRegistryTextSection(report, &sections, "Vulnerabilities")

	// Session Hijack
	if len(report.SessionHijack) > 0 {
		var lines []string
		for _, r := range report.SessionHijack {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[CRITICAL] %s (owner: %s)\n  Reason: %s", r.Path, r.TargetUser, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"Session Hijack", lines})
		}
	}

	// Kernel Config
	appendRegistryTextSection(report, &sections, "KernelConfig")

	// Polkit Rules
	if len(report.PolkitRules) > 0 {
		var lines []string
		for _, r := range report.PolkitRules {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[CRITICAL] %s — %s (%s)", r.FilePath, r.Action, r.Authorized))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"Polkit Rules", lines})
		}
	}

	// History Secrets
	if len(report.HistorySecrets) > 0 {
		var lines []string
		for _, r := range report.HistorySecrets {
			lines = append(lines, fmt.Sprintf("[%s] %s:%d\n  Cmd: %s", r.RiskLevel, r.HistoryFile, r.LineNumber, r.Command))
		}
		sections = append(sections, textSection{"Shell History Secrets", lines})
	}

	// XAuthority
	if len(report.XAuthority) > 0 {
		var lines []string
		for _, r := range report.XAuthority {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[CRITICAL] %s (owner: %s)\n  Reason: %s", r.Path, r.TargetUser, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"X11 Authority", lines})
		}
	}

	// Logrotate
	appendRegistryTextSection(report, &sections, "Logrotate")

	// EnvironmentFile
	appendRegistryTextSection(report, &sections, "EnvFileResults")

	// PAM
	if len(report.PAMResults) > 0 {
		var lines []string
		for _, r := range report.PAMResults {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", r.RiskLevel, r.Path, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"PAM Security Policies", lines})
		}
	}

	// Sysctl
	appendRegistryTextSection(report, &sections, "SysctlResults")

	// Systemd Overrides
	appendRegistryTextSection(report, &sections, "SystemdOverrides")

	// SubUID
	if len(report.SubUIDResults) > 0 {
		var lines []string
		for _, r := range report.SubUIDResults {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[%s] %s (%s)\n  Reason: %s", r.RiskLevel, r.Type, r.TargetUser, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"Unprivileged Namespaces & SubUID", lines})
		}
	}

	// Mounts
	appendRegistryTextSection(report, &sections, "MountResults")

	// ELF RPATH
	appendRegistryTextSection(report, &sections, "ELFRPathResults")

	// Auditd
	appendRegistryTextSection(report, &sections, "AuditdResults")

	// Udev
	appendRegistryTextSection(report, &sections, "UdevResults")

	// Cron Dirs
	appendRegistryTextSection(report, &sections, "CronDirResults")

	// ProcEnv
	if len(report.ProcEnvResults) > 0 {
		var lines []string
		for _, r := range report.ProcEnvResults {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[%s] PID %d (%s) — Key: %s (Preview: %s)\n  Reason: %s", r.RiskLevel, r.PID, r.ProcessName, r.Key, r.ValueSample, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"Exposed Process Environment Secrets", lines})
		}
	}

	// LD/NSS
	appendRegistryTextSection(report, &sections, "LDNSSResults")

	// Modprobe
	appendRegistryTextSection(report, &sections, "ModprobeResults")

	// Cloud Meta
	if len(report.CloudMetaResults) > 0 {
		var lines []string
		for _, r := range report.CloudMetaResults {
			if r.IsDangerous {
				lines = append(lines, fmt.Sprintf("[%s] %s — %s", r.RiskLevel, r.Provider, r.Reason))
			}
		}
		if len(lines) > 0 {
			sections = append(sections, textSection{"Cloud Metadata & Kubernetes", lines})
		}
	}

	// VenvWrap
	appendRegistryTextSection(report, &sections, "VenvWrapResults")

	// Wildcards
	appendRegistryTextSection(report, &sections, "Wildcards")

	// Python Library Hijacking
	appendRegistryTextSection(report, &sections, "PythonHijack")

	// Sudoers Drop-In Configurations
	if len(report.SudoersDropin) > 0 {
		var lines []string
		for _, r := range report.SudoersDropin {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s\n  Remediation: %s", r.RiskLevel, r.Path, r.Reason, r.Remediation))
		}
		sections = append(sections, textSection{"Sudoers Drop-In Files", lines})
	}

	// Shell Startup RC Files
	if len(report.ShellRC) > 0 {
		var lines []string
		for _, r := range report.ShellRC {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s\n  Remediation: %s", r.RiskLevel, r.Path, r.Reason, r.Remediation))
		}
		sections = append(sections, textSection{"Shell Startup & Environment Files", lines})
	}

	// at Daemon Jobs & Spool
	appendRegistryTextSection(report, &sections, "AtJobs")

	// Fstab Persistent Mounts
	appendRegistryTextSection(report, &sections, "Fstab")

	// Snap & Flatpak SUID Audit
	if len(report.SnapAudit) > 0 {
		var lines []string
		for _, r := range report.SnapAudit {
			lines = append(lines, fmt.Sprintf("[%s] %s (%s %s)\n  Reason: %s\n  Remediation: %s", r.RiskLevel, r.Binary, r.CVE, r.Version, r.Reason, r.Remediation))
		}
		sections = append(sections, textSection{"Snap & Flatpak SUID Confinement", lines})
	}

	// Shared Git Repository Hooks
	if len(report.GitHooks) > 0 {
		var lines []string
		for _, r := range report.GitHooks {
			lines = append(lines, fmt.Sprintf("[%s] %s (Hook: %s, Owner UID: %d)\n  Reason: %s\n  Remediation: %s", r.RiskLevel, r.RepoPath, r.HookName, r.OwnerUID, r.Reason, r.Remediation))
		}
		sections = append(sections, textSection{"Shared Git Repository Hooks", lines})
	}

	// xinetd Services
	if len(report.Xinetd) > 0 {
		var lines []string
		for _, r := range report.Xinetd {
			lines = append(lines, fmt.Sprintf("[%s] %s (Config: %s, Binary: %s)\n  Reason: %s\n  Remediation: %s", r.RiskLevel, r.ServiceName, r.ConfigFile, r.ServerBinary, r.Reason, r.Remediation))
		}
		sections = append(sections, textSection{"xinetd Service Configurations", lines})
	}

	// Render all sections
	for _, sec := range sections {
		sb.WriteString(fmt.Sprintf("=== %s ===\n", sec.Title))
		for _, line := range sec.Lines {
			sb.WriteString(line + "\n")
		}
		sb.WriteString("\n")
	}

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

	return sb.String()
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

