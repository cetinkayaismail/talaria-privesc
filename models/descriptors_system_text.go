package models

import (
	"fmt"
)

func init() {
	registerSystemTextRenderers()
}

func registerSystemTextRenderers() {
	RegisterTextSectionRenderer("CronJobs", renderCronJobsTextSection)
	RegisterTextSectionRenderer("SystemdTimers", renderSystemdTimersTextSection)
	RegisterTextSectionRenderer("Processes", renderProcessesTextSection)
	RegisterTextSectionRenderer("PtraceScope", renderPtraceScopeTextSection)
	RegisterTextSectionRenderer("Services", renderServicesTextSection)
	RegisterTextSectionRenderer("Packages", renderPackagesTextSection)
	RegisterTextSectionRenderer("Vulnerabilities", renderVulnerabilitiesTextSection)
	RegisterTextSectionRenderer("KernelConfig", renderKernelConfigTextSection)
	RegisterTextSectionRenderer("Logrotate", renderLogrotateTextSection)
	RegisterTextSectionRenderer("EnvFileResults", renderEnvFileResultsTextSection)
	RegisterTextSectionRenderer("SysctlResults", renderSysctlResultsTextSection)
	RegisterTextSectionRenderer("SystemdOverrides", renderSystemdOverridesTextSection)
	RegisterTextSectionRenderer("AuditdResults", renderAuditdResultsTextSection)
	RegisterTextSectionRenderer("UdevResults", renderUdevResultsTextSection)
	RegisterTextSectionRenderer("CronDirResults", renderCronDirResultsTextSection)
	RegisterTextSectionRenderer("ModprobeResults", renderModprobeResultsTextSection)
	RegisterTextSectionRenderer("AtJobs", renderAtJobsTextSection)
}

func renderCronJobsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.CronJobs) == 0 {
		return "Cron Jobs", nil
	}
	var lines []string
	for _, x := range r.CronJobs {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", x.Command, x.Reason))
		}
	}
	return "Cron Jobs", lines
}

func renderSystemdTimersTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SystemdTimers) == 0 {
		return "Systemd Timers", nil
	}
	var lines []string
	for _, x := range r.SystemdTimers {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", x.Path, x.Reason))
		}
	}
	return "Systemd Timers", lines
}

func renderProcessesTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Processes) == 0 {
		return "Processes", nil
	}
	var lines []string
	for _, x := range r.Processes {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] PID %d (%s) — %s", x.PID, x.User, x.Command))
		}
	}
	return "Processes", lines
}

func renderPtraceScopeTextSection(r *ScanReport) (string, []string) {
	if r == nil || r.PtraceScope == nil || !r.PtraceScope.IsDangerous {
		return "Ptrace Scope", nil
	}
	lines := []string{
		fmt.Sprintf("[CRITICAL] Scope: %d\n  Reason: %s", r.PtraceScope.Scope, r.PtraceScope.Reason),
	}
	return "Ptrace Scope", lines
}

func renderServicesTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Services) == 0 {
		return "Local Services", nil
	}
	var lines []string
	for _, x := range r.Services {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", x.ServiceName, x.Reason))
		}
	}
	return "Local Services", lines
}

func renderPackagesTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Packages) == 0 {
		return "Package Managers", nil
	}
	var lines []string
	for _, x := range r.Packages {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", x.RiskLevel, x.Name, x.Reason))
		}
	}
	return "Package Managers", lines
}

func renderVulnerabilitiesTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Vulnerabilities) == 0 {
		return "System Vulnerabilities", nil
	}
	var lines []string
	for _, x := range r.Vulnerabilities {
		if x.IsDangerous {
			for _, v := range x.Vulnerabilities {
				if x.Software == "Kernel" {
					sev := "INFO"
					if !r.AuditMode && v.IsCritical {
						sev = "CRITICAL"
					}
					note := ""
					if v.ContainerNote != "" {
						note = fmt.Sprintf(" [%s]", v.ContainerNote)
					} else if r.AuditMode {
						note = " [Advisory: Unverified heuristic]"
					}
					lines = append(lines, fmt.Sprintf("[%s] %s — %s (%s %s)%s", sev, v.CVE, v.Name, x.Software, x.Version, note))
				} else {
					lines = append(lines, fmt.Sprintf("[CRITICAL] %s — %s (%s %s)", v.CVE, v.Name, x.Software, x.Version))
				}
			}
		}
	}
	return "System Vulnerabilities", lines
}

func renderKernelConfigTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.KernelConfig) == 0 {
		return "Kernel Config", nil
	}
	var lines []string
	for _, x := range r.KernelConfig {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", x.RiskLevel, x.ConfigKey, x.Reason))
		}
	}
	return "Kernel Config", lines
}

func renderLogrotateTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Logrotate) == 0 {
		return "Logrotate", nil
	}
	var lines []string
	for _, x := range r.Logrotate {
		lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", x.RiskLevel, x.ConfigPath, x.Reason))
	}
	return "Logrotate", lines
}

func renderEnvFileResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.EnvFileResults) == 0 {
		return "Systemd EnvironmentFile", nil
	}
	var lines []string
	for _, x := range r.EnvFileResults {
		lines = append(lines, fmt.Sprintf("[%s] %s → %s\n  Reason: %s", x.RiskLevel, x.ServiceFile, x.EnvFilePath, x.Reason))
	}
	return "Systemd EnvironmentFile", lines
}

func renderSysctlResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SysctlResults) == 0 {
		return "Kernel Sysctl Hardening", nil
	}
	var lines []string
	for _, x := range r.SysctlResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s = %s (expected %s)\n  Reason: %s", x.RiskLevel, x.Key, x.CurrentValue, x.ExpectedVal, x.Reason))
		}
	}
	return "Kernel Sysctl Hardening", lines
}

func renderSystemdOverridesTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SystemdOverrides) == 0 {
		return "Systemd Unit Overrides", nil
	}
	var lines []string
	for _, x := range r.SystemdOverrides {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s (%s)\n  Reason: %s", x.RiskLevel, x.Path, x.ServiceName, x.Reason))
		}
	}
	return "Systemd Unit Overrides", lines
}

func renderAuditdResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.AuditdResults) == 0 {
		return "Active System Audit Daemons", nil
	}
	var lines []string
	for _, x := range r.AuditdResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s (%d rules)\n  Reason: %s", x.RiskLevel, x.DaemonName, x.RuleCount, x.Reason))
		}
	}
	return "Active System Audit Daemons", lines
}

func renderUdevResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.UdevResults) == 0 {
		return "Udev Event Rules", nil
	}
	var lines []string
	for _, x := range r.UdevResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s (%s)\n  Reason: %s", x.RiskLevel, x.RuleFile, x.Directive, x.Reason))
		}
	}
	return "Udev Event Rules", lines
}

func renderCronDirResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.CronDirResults) == 0 {
		return "Cron & Timer Directory Permissions", nil
	}
	var lines []string
	for _, x := range r.CronDirResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", x.RiskLevel, x.Path, x.Reason))
		}
	}
	return "Cron & Timer Directory Permissions", lines
}

func renderModprobeResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.ModprobeResults) == 0 {
		return "Modprobe Kernel Module Rules", nil
	}
	var lines []string
	for _, x := range r.ModprobeResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", x.RiskLevel, x.Path, x.Reason))
		}
	}
	return "Modprobe Kernel Module Rules", lines
}

func renderAtJobsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.AtJobs) == 0 {
		return "at Daemon Scheduled Jobs", nil
	}
	var lines []string
	for _, x := range r.AtJobs {
		lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s\n  Remediation: %s", x.RiskLevel, x.Path, x.Reason, x.Remediation))
	}
	return "at Daemon Scheduled Jobs", lines
}
