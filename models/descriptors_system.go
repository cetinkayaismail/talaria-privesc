package models

import (
	"fmt"
	"strconv"
	"strings"
)

var (
	sarifRuleCron = &SARIFRuleMeta{
		ID:               "TAL-CRON-001",
		Name:             "VulnerableCronJob",
		ShortDescription: "Vulnerable or user-writable cron job discovered",
		FullDescription:  "Cron job executes unquoted binaries, writable scripts, or insecure relative paths as root.",
		Tags:             []string{"security", "privilege-escalation", "cron"},
	}
	sarifRuleCronDir = &SARIFRuleMeta{
		ID:               "TAL-CRON-002",
		Name:             "WritableCronDirectory",
		ShortDescription: "Cron drop-in directory is user-writable",
		FullDescription:  "Unprivileged users can inject new scheduled jobs into /etc/cron.* to execute code as root.",
		Tags:             []string{"security", "privilege-escalation", "cron"},
	}
	sarifRuleEnvFile = &SARIFRuleMeta{
		ID:               "TAL-ENVF-001",
		Name:             "WritableEnvironmentFile",
		ShortDescription: "Systemd EnvironmentFile is user-writable",
		FullDescription:  "Modifying this environment file injects malicious LD_PRELOAD or PATH variables on service restart.",
		Tags:             []string{"security", "privilege-escalation", "systemd"},
	}
	sarifRuleLogrotate = &SARIFRuleMeta{
		ID:               "TAL-LOGR-001",
		Name:             "WritableLogrotateConfig",
		ShortDescription: "Logrotate configuration file is user-writable",
		FullDescription:  "Modifying this file allows arbitrary command execution via postrotate script directives.",
		Tags:             []string{"security", "privilege-escalation", "logrotate"},
	}
)

func init() {
	registerSystemCronAndServiceDescriptors()
	registerSystemDaemonAndKernelDescriptors()
}

func registerSystemCronAndServiceDescriptors() {
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "CronJobs",
		Domain:    "system",
		Title:     "CRON JOBS",
		SARIFRule: sarifRuleCron,
		Extract:   extractCronJobFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "CronDirResults",
		Domain:    "system",
		Title:     "CRON & TIMER DROP-IN DIRECTORIES",
		SARIFRule: sarifRuleCronDir,
		Extract:   extractCronDirFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "SystemdTimers",
		Domain:  "system",
		Title:   "SYSTEMD TIMERS",
		Extract: extractSystemdTimerFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "SystemdOverrides",
		Domain:  "system",
		Title:   "SYSTEMD UNIT OVERRIDES & DROP-INS",
		Extract: extractSystemdOverrideFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "Services",
		Domain:  "system",
		Title:   "LOCAL SERVICE AUDIT",
		Extract: extractServiceFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "Packages",
		Domain:  "system",
		Title:   "PACKAGE & HOOK AUDIT",
		Extract: extractPackageFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "AtJobs",
		Domain:  "system",
		Title:   "AT DAEMON & SCHEDULED JOBS",
		Extract: extractAtJobFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "Logrotate",
		Domain:    "system",
		Title:     "LOGROTATE CONFIGURATIONS",
		SARIFRule: sarifRuleLogrotate,
		Extract:   extractLogrotateFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "EnvFileResults",
		Domain:    "system",
		Title:     "SYSTEMD ENVIRONMENT FILES",
		SARIFRule: sarifRuleEnvFile,
		Extract:   extractEnvFileFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "Xinetd",
		Domain:  "system",
		Title:   "XINETD & INETD SERVICES",
		Extract: extractXinetdFindings,
	})
}

func registerSystemDaemonAndKernelDescriptors() {
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "UdevResults",
		Domain:  "system",
		Title:   "UDEV RULES & HARDWARE HOOKS",
		Extract: extractUdevFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "AuditdResults",
		Domain:  "system",
		Title:   "AUDITD & LOGGING DAEMON STATUS",
		Extract: extractAuditdFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "PolkitRules",
		Domain:  "system",
		Title:   "POLKIT AUTHORIZATION RULES",
		Extract: extractPolkitRuleFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "Processes",
		Domain:  "system",
		Title:   "PRIVILEGED PROCESSES",
		Extract: extractProcessFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "PtraceScope",
		Domain:  "system",
		Title:   "PTRACE SCOPE",
		Extract: extractPtraceScopeFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "Vulnerabilities",
		Domain:  "system",
		Title:   "KERNEL & SOFTWARE VULNERABILITIES",
		Extract: extractVulnerabilityFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "KernelConfig",
		Domain:  "system",
		Title:   "KERNEL CONFIGURATION AUDIT",
		Extract: extractKernelConfigFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "SysctlResults",
		Domain:  "system",
		Title:   "SYSCTL KERNEL HARDENING",
		Extract: extractSysctlFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "LDNSSResults",
		Domain:  "system",
		Title:   "DYNAMIC LINKER & NSS CONFIG",
		Extract: extractLDNSSFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:     "ModprobeResults",
		Domain:  "system",
		Title:   "MODPROBE HOOKS & MODULE LOADING",
		Extract: extractModprobeFindings,
	})
}

func extractCronJobFindings(r *ScanReport) []NormalizedFinding {
	if len(r.CronJobs) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.CronJobs))
	for _, x := range r.CronJobs {
		nf := NewNormalizedFindingWithSeverity("CronJobs", boolDerivedSeverity(x.IsDangerous), x.RiskLevel, x.IsDangerous)
		nf.Title = "Cron Job"
		nf.Path = x.CronFile
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("Owner", x.Owner)
		nf.AddField("Schedule", x.Schedule)
		nf.AddField("Command", x.Command)
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleCron
			nf.SARIFMessage = fmt.Sprintf("Vulnerable cron entry '%s' in %s: %s", x.Command, x.CronFile, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractCronDirFindings(r *ScanReport) []NormalizedFinding {
	if len(r.CronDirResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.CronDirResults))
	for _, x := range r.CronDirResults {
		nf := NewNormalizedFinding("CronDirResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "Cron Drop-In Directory"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Path", x.Path)
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleCronDir
			nf.SARIFMessage = fmt.Sprintf("Writable cron directory '%s': %s", x.Path, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractSystemdTimerFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SystemdTimers) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SystemdTimers))
	for _, x := range r.SystemdTimers {
		nf := NewNormalizedFindingWithSeverity("SystemdTimers", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "Systemd Timer"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddFieldAlways("ServiceName", x.ServiceName)
		out = append(out, nf)
	}
	return out
}

func extractSystemdOverrideFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SystemdOverrides) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SystemdOverrides))
	for _, x := range r.SystemdOverrides {
		nf := NewNormalizedFinding("SystemdOverrides", x.RiskLevel, x.IsDangerous)
		nf.Title = "Systemd Unit Override"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("ServiceName", x.ServiceName)
		nf.AddField("Type", x.Type)
		out = append(out, nf)
	}
	return out
}

func extractServiceFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Services) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Services))
	for _, x := range r.Services {
		nf := NewNormalizedFindingWithSeverity("Services", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "Local Service Audit"
		nf.Path = x.ServiceName
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("ServiceName", x.ServiceName)
		nf.AddField("Port", strconv.Itoa(x.Port))
		out = append(out, nf)
	}
	return out
}

func extractPackageFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Packages) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Packages))
	for _, x := range r.Packages {
		nf := NewNormalizedFinding("Packages", x.RiskLevel, x.IsDangerous)
		nf.Title = "Package Audit"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddFieldAlways("Name", x.Name)
		out = append(out, nf)
	}
	return out
}

func extractAtJobFindings(r *ScanReport) []NormalizedFinding {
	if len(r.AtJobs) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.AtJobs))
	for _, x := range r.AtJobs {
		nf := NewNormalizedFinding("AtJobs", x.RiskLevel, true)
		nf.Title = "At Scheduled Job"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Path", x.Path)
		out = append(out, nf)
	}
	return out
}

func extractLogrotateFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Logrotate) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Logrotate))
	for _, x := range r.Logrotate {
		nf := NewNormalizedFinding("Logrotate", x.RiskLevel, true)
		nf.Title = "Logrotate Configuration"
		nf.Path = x.ConfigPath
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsWritable || len(x.PostrotatePaths) > 0
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("IsWritable", strconv.FormatBool(x.IsWritable))
		if len(x.PostrotatePaths) > 0 {
			nf.AddField("PostrotatePaths", strings.Join(x.PostrotatePaths, ","))
		}
		if x.IsWritable || len(x.PostrotatePaths) > 0 {
			nf.SARIFRule = sarifRuleLogrotate
			nf.SARIFMessage = fmt.Sprintf("Writable Logrotate configuration '%s': %s", x.ConfigPath, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractEnvFileFindings(r *ScanReport) []NormalizedFinding {
	if len(r.EnvFileResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.EnvFileResults))
	for _, x := range r.EnvFileResults {
		nf := NewNormalizedFinding("EnvFileResults", x.RiskLevel, true)
		nf.Title = "Systemd EnvironmentFile"
		nf.Path = x.EnvFilePath
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsWritable
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("ServiceName", x.ServiceName)
		nf.AddField("ServiceFile", x.ServiceFile)
		nf.AddField("InjectionType", x.InjectionType)
		if x.IsWritable {
			nf.SARIFRule = sarifRuleEnvFile
			nf.SARIFMessage = fmt.Sprintf("Writable Systemd EnvironmentFile '%s' for service '%s' (injection: %s): %s",
				x.EnvFilePath, x.ServiceName, x.InjectionType, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractXinetdFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Xinetd) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Xinetd))
	for _, x := range r.Xinetd {
		nf := NewNormalizedFinding("Xinetd", x.RiskLevel, true)
		nf.Title = "Xinetd Service"
		nf.Path = x.ConfigFile
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("ServiceName", x.ServiceName)
		nf.AddField("ServerBinary", x.ServerBinary)
		out = append(out, nf)
	}
	return out
}

func extractUdevFindings(r *ScanReport) []NormalizedFinding {
	if len(r.UdevResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.UdevResults))
	for _, x := range r.UdevResults {
		nf := NewNormalizedFinding("UdevResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "Udev Rule"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("RuleFile", x.RuleFile)
		nf.AddField("Directive", x.Directive)
		out = append(out, nf)
	}
	return out
}

func extractAuditdFindings(r *ScanReport) []NormalizedFinding {
	if len(r.AuditdResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.AuditdResults))
	for _, x := range r.AuditdResults {
		nf := NewNormalizedFinding("AuditdResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "Auditd Status"
		nf.Path = x.DaemonName
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Status", x.Status)
		nf.AddField("RuleCount", strconv.Itoa(x.RuleCount))
		out = append(out, nf)
	}
	return out
}

func extractPolkitRuleFindings(r *ScanReport) []NormalizedFinding {
	if len(r.PolkitRules) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.PolkitRules))
	for _, x := range r.PolkitRules {
		nf := NewNormalizedFindingWithSeverity("PolkitRules", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "Polkit Rule"
		nf.Path = x.FilePath
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("Action", x.Action)
		nf.AddField("Authorized", x.Authorized)
		out = append(out, nf)
	}
	return out
}

func extractProcessFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Processes) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Processes))
	for _, x := range r.Processes {
		nf := NewNormalizedFindingWithSeverity("Processes", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "Process Finding"
		nf.Path = x.Command
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.AddField("PID", strconv.Itoa(x.PID))
		nf.AddField("User", x.User)
		nf.AddField("Command", x.Command)
		out = append(out, nf)
	}
	return out
}

// extractPtraceScopeFindings handles the pointer-based PtraceScope section (R18, T1.2.4):
// nil pointer produces zero findings; non-nil pointer produces exactly 1 NormalizedFinding.
func extractPtraceScopeFindings(r *ScanReport) []NormalizedFinding {
	if r.PtraceScope == nil {
		return nil
	}
	x := r.PtraceScope
	nf := NewNormalizedFindingWithSeverity("PtraceScope", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
	nf.Title = "Ptrace Scope"
	nf.Path = "/proc/sys/kernel/yama/ptrace_scope"
	nf.Reason = x.Reason
	nf.IsDangerous = x.IsDangerous
	nf.AddFieldAlways("Scope", strconv.Itoa(x.Scope))
	return []NormalizedFinding{nf}
}

func extractVulnerabilityFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Vulnerabilities) == 0 {
		return nil
	}
	var out []NormalizedFinding
	for _, v := range r.Vulnerabilities {
		if len(v.Vulnerabilities) == 0 {
			nf := NewNormalizedFindingWithSeverity("Vulnerabilities", SeverityLow, "", false)
			nf.Title = v.Software
			nf.Path = v.Software
			nf.Reason = v.Version
			nf.AddFieldAlways("Version", v.Version)
			out = append(out, nf)
			continue
		}
		for _, sub := range v.Vulnerabilities {
			sev, count := classifyVulnerabilitySubFinding(r.AuditMode, v, sub)
			nf := NewNormalizedFindingWithSeverity("Vulnerabilities", sev, sub.Severity, count)
			nf.Title = sub.Name
			nf.Path = v.Software
			nf.Reason = sub.Description
			nf.IsDangerous = v.IsDangerous
			nf.Remediation = sub.Remediation
			nf.ComplianceTag = sub.ComplianceTag
			nf.ExploitHint = sub.ExploitHint
			nf.AddFieldAlways("CVE", sub.CVE)
			nf.AddFieldAlways("Version", v.Version)
			nf.AddField("PatchStatus", sub.PatchStatus)
			out = append(out, nf)
		}
	}
	return out
}

func classifyVulnerabilitySubFinding(auditMode bool, v VersionInfo, sub KernelVulnerability) (Severity, bool) {
	if !v.IsDangerous {
		return NormalizeSeverity(sub.Severity), false
	}
	if v.Software == "Kernel" {
		if !auditMode && sub.IsCritical && sub.PatchStatus != "likely_patched" {
			return SeverityCritical, true
		}
		return NormalizeSeverity(sub.Severity), false
	}
	if sub.PatchStatus == "likely_patched" {
		return SeverityMedium, true
	}
	return SeverityCritical, true
}

func extractKernelConfigFindings(r *ScanReport) []NormalizedFinding {
	if len(r.KernelConfig) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.KernelConfig))
	for _, x := range r.KernelConfig {
		nf := NewNormalizedFinding("KernelConfig", x.RiskLevel, x.IsDangerous)
		nf.Title = "Kernel Configuration"
		nf.Path = x.ConfigKey
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddFieldAlways("ConfigKey", x.ConfigKey)
		nf.AddFieldAlways("Value", x.Value)
		out = append(out, nf)
	}
	return out
}

func extractSysctlFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SysctlResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SysctlResults))
	for _, x := range r.SysctlResults {
		nf := NewNormalizedFinding("SysctlResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "Sysctl Hardening"
		nf.Path = x.Key
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddFieldAlways("CurrentValue", x.CurrentValue)
		nf.AddFieldAlways("ExpectedVal", x.ExpectedVal)
		out = append(out, nf)
	}
	return out
}

func extractLDNSSFindings(r *ScanReport) []NormalizedFinding {
	if len(r.LDNSSResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.LDNSSResults))
	for _, x := range r.LDNSSResults {
		nf := NewNormalizedFinding("LDNSSResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "Dynamic Linker / NSS"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddFieldAlways("Path", x.Path)
		out = append(out, nf)
	}
	return out
}

func extractModprobeFindings(r *ScanReport) []NormalizedFinding {
	if len(r.ModprobeResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.ModprobeResults))
	for _, x := range r.ModprobeResults {
		nf := NewNormalizedFinding("ModprobeResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "Modprobe Configuration"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddFieldAlways("Path", x.Path)
		nf.AddField("Directive", x.Directive)
		out = append(out, nf)
	}
	return out
}
