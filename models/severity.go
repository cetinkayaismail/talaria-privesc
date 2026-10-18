package models

import "strings"

// Severity represents the canonical normalized risk level of a finding (Decision D1).
type Severity uint8

const (
	SeverityUnknown Severity = iota
	SeverityInfo
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// String returns the canonical upper-case token for the severity enum.
func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "CRITICAL"
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityLow:
		return "LOW"
	case SeverityInfo:
		return "INFO"
	default:
		return "UNKNOWN"
	}
}

// NormalizeSeverity converts a scanner RiskLevel or RiskSummary string into the canonical
// Severity enum by trimming whitespace, upper-casing, and matching the leading whole-word token (D1).
func NormalizeSeverity(raw string) Severity {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return SeverityUnknown
	}
	end := 0
	for end < len(trimmed) && isSeverityWordByte(trimmed[end]) {
		end++
	}
	if end == 0 {
		return SeverityUnknown
	}
	token := trimmed[:end]
	if strings.EqualFold(token, "CRITICAL") {
		return SeverityCritical
	}
	if strings.EqualFold(token, "HIGH") {
		return SeverityHigh
	}
	if strings.EqualFold(token, "MEDIUM") {
		return SeverityMedium
	}
	if strings.EqualFold(token, "LOW") {
		return SeverityLow
	}
	if strings.EqualFold(token, "INFO") {
		return SeverityInfo
	}
	return SeverityUnknown
}

func isSeverityWordByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

type severityAccumulator struct {
	critical int
	high     int
	medium   int
}

func (a *severityAccumulator) add(s Severity) {
	switch s {
	case SeverityCritical:
		a.critical++
	case SeverityHigh:
		a.high++
	case SeverityMedium:
		a.medium++
	}
}

func (a *severityAccumulator) addRaw(raw string) {
	a.add(NormalizeSeverity(raw))
}

// CountFindingsBySeverity computes the canonical Decision D1 (Critical, High, Medium)
// counts across all 57 ScanReport finding sections.
// Callers must synchronize report.AuditMode prior to calling if engine mode is configured externally.
func CountFindingsBySeverity(report *ScanReport) (int, int, int) {
	if report == nil {
		return 0, 0, 0
	}
	var acc severityAccumulator
	countBoolCriticalSections(report, &acc)
	countUnconditionalRiskSections(report, &acc)
	countGuardedRiskSections(report, &acc)
	countSpecialRuleSections(report, &acc)
	return acc.critical, acc.high, acc.medium
}

func countBoolCriticalSections(r *ScanReport, acc *severityAccumulator) {
	for _, x := range r.Processes {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.SUID {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.SGID {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.Capabilities {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.CronJobs {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.SystemdTimers {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.ContainerEscape {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.PolkitRules {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.Sockets {
		if x.IsDangerous {
			acc.critical++
		}
	}
	countBoolCriticalSectionsPart2(r, acc)
}

func countBoolCriticalSectionsPart2(r *ScanReport, acc *severityAccumulator) {
	for _, x := range r.FilePermsExploit {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.Groups {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.PATHHijack {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.SSHKeys {
		if x.IsDangerous {
			acc.critical++
		}
	}
	if r.PtraceScope != nil && r.PtraceScope.IsDangerous {
		acc.critical++
	}
	for _, x := range r.DBusPolicy {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.Services {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.SessionHijack {
		if x.IsDangerous {
			acc.critical++
		}
	}
	for _, x := range r.XAuthority {
		if x.IsDangerous {
			acc.critical++
		}
	}
}

func countUnconditionalRiskSections(r *ScanReport, acc *severityAccumulator) {
	for _, x := range r.Secrets {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.HistorySecrets {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.NetworkConnections {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.Logrotate {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.EnvFileResults {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.SudoersDropin {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.ShellRC {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.AtJobs {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.Fstab {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.SnapAudit {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.GitHooks {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.Xinetd {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.DockerSockets {
		acc.addRaw(x.RiskLevel)
	}
	for _, x := range r.TmpfilesD {
		acc.addRaw(x.RiskLevel)
	}
}

func countGuardedRiskSections(r *ScanReport, acc *severityAccumulator) {
	for _, x := range r.SudoTokens {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.Writeable {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.Wildcards {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.PythonHijack {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.ELFRPathResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.ProcEnvResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.MountResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.UdevResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.CronDirResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.LDNSSResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	countGuardedRiskSectionsPart2(r, acc)
}

func countGuardedRiskSectionsPart2(r *ScanReport, acc *severityAccumulator) {
	for _, x := range r.ModprobeResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.CloudMetaResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.VenvWrapResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.SystemdOverrides {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.PAMResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.SysctlResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.SubUIDResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.Packages {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.KernelConfig {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
	for _, x := range r.AuditdResults {
		if x.IsDangerous {
			acc.addRaw(x.RiskLevel)
		}
	}
}

func countSpecialRuleSections(r *ScanReport, acc *severityAccumulator) {
	// SecretContent is supplemental snippet context and is never counted (T1.0.5).
	_ = r.SecretContent

	for _, s := range r.SudoPrivileges {
		if s.HasLDPreload || s.IsDangerous {
			acc.critical++
		} else if s.NoPassword {
			acc.high++
		} else {
			acc.addRaw(s.RiskLevel)
		}
	}
	for _, n := range r.NFSExports {
		if n.HasNoRootSquash {
			acc.critical++
		} else {
			acc.addRaw(n.RiskSummary)
		}
	}
	for _, f := range r.FilePermissions {
		if f.IsDangerous {
			acc.critical++
		} else if f.IsWorldWritable || f.CanWrite {
			acc.high++
		}
	}
	for _, v := range r.Vulnerabilities {
		if !v.IsDangerous {
			continue
		}
		for _, sub := range v.Vulnerabilities {
			if v.Software == "Kernel" {
				if !r.AuditMode && sub.IsCritical && sub.PatchStatus != "likely_patched" {
					acc.critical++
				}
			} else if sub.PatchStatus == "likely_patched" {
				acc.medium++
			} else {
				acc.critical++
			}
		}
	}
}
