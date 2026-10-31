package models

import (
	"fmt"
)

func init() {
	registerCredsTextRenderers()
}

func registerCredsTextRenderers() {
	RegisterTextSectionRenderer("Secrets", renderSecretsTextSection)
	RegisterTextSectionRenderer("SudoPrivileges", renderSudoPrivilegesTextSection)
	RegisterTextSectionRenderer("SudoTokens", renderSudoTokensTextSection)
	RegisterTextSectionRenderer("Groups", renderGroupsTextSection)
	RegisterTextSectionRenderer("SSHKeys", renderSSHKeysTextSection)
	RegisterTextSectionRenderer("SessionHijack", renderSessionHijackTextSection)
	RegisterTextSectionRenderer("PolkitRules", renderPolkitRulesTextSection)
	RegisterTextSectionRenderer("HistorySecrets", renderHistorySecretsTextSection)
	RegisterTextSectionRenderer("XAuthority", renderXAuthorityTextSection)
	RegisterTextSectionRenderer("PAMResults", renderPAMResultsTextSection)
	RegisterTextSectionRenderer("SubUIDResults", renderSubUIDResultsTextSection)
	RegisterTextSectionRenderer("ProcEnvResults", renderProcEnvResultsTextSection)
	RegisterTextSectionRenderer("SudoersDropin", renderSudoersDropinTextSection)
	RegisterTextSectionRenderer("ShellRC", renderShellRCTextSection)
	RegisterTextSectionRenderer("GitHooks", renderGitHooksTextSection)
}

func renderSecretsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Secrets) == 0 {
		return "Secrets", nil
	}
	var lines []string
	for _, x := range r.Secrets {
		lines = append(lines, fmt.Sprintf("[%s] %s\n  Type: %s", x.RiskLevel, x.Path, x.Type))
	}
	return "Secrets", lines
}

func renderSudoPrivilegesTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SudoPrivileges) == 0 {
		return "Sudo Privileges", nil
	}
	var lines []string
	for _, x := range r.SudoPrivileges {
		if x.IsDangerous || x.NoPassword {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", x.RiskLevel, x.Command, x.Reason))
		}
	}
	return "Sudo Privileges", lines
}

func renderSudoTokensTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SudoTokens) == 0 {
		return "Sudo Tokens & TTY Hijack", nil
	}
	var lines []string
	for _, x := range r.SudoTokens {
		lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", x.RiskLevel, x.Vector, x.Reason))
	}
	return "Sudo Tokens & TTY Hijack", lines
}

func renderGroupsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Groups) == 0 {
		return "Privileged Groups", nil
	}
	var lines []string
	for _, x := range r.Groups {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", x.GroupName, x.Reason))
		}
	}
	return "Privileged Groups", lines
}

func renderSSHKeysTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SSHKeys) == 0 {
		return "SSH Keys", nil
	}
	var lines []string
	for _, x := range r.SSHKeys {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s (%s)\n  Reason: %s", x.Path, x.Type, x.Reason))
		}
	}
	return "SSH Keys", lines
}

func renderSessionHijackTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SessionHijack) == 0 {
		return "Session Hijack", nil
	}
	var lines []string
	for _, x := range r.SessionHijack {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s (owner: %s)\n  Reason: %s", x.Path, x.TargetUser, x.Reason))
		}
	}
	return "Session Hijack", lines
}

func renderPolkitRulesTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.PolkitRules) == 0 {
		return "Polkit Rules", nil
	}
	var lines []string
	for _, x := range r.PolkitRules {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s — %s (%s)", x.FilePath, x.Action, x.Authorized))
		}
	}
	return "Polkit Rules", lines
}

func renderHistorySecretsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.HistorySecrets) == 0 {
		return "Shell History Secrets", nil
	}
	var lines []string
	for _, x := range r.HistorySecrets {
		lines = append(lines, fmt.Sprintf("[%s] %s:%d\n  Cmd: %s", x.RiskLevel, x.HistoryFile, x.LineNumber, x.Command))
	}
	return "Shell History Secrets", lines
}

func renderXAuthorityTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.XAuthority) == 0 {
		return "X11 Authority", nil
	}
	var lines []string
	for _, x := range r.XAuthority {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s (owner: %s)\n  Reason: %s", x.Path, x.TargetUser, x.Reason))
		}
	}
	return "X11 Authority", lines
}

func renderPAMResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.PAMResults) == 0 {
		return "PAM Security Policies", nil
	}
	var lines []string
	for _, x := range r.PAMResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", x.RiskLevel, x.Path, x.Reason))
		}
	}
	return "PAM Security Policies", lines
}

func renderSubUIDResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SubUIDResults) == 0 {
		return "Unprivileged Namespaces & SubUID", nil
	}
	var lines []string
	for _, x := range r.SubUIDResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s (%s)\n  Reason: %s", x.RiskLevel, x.Type, x.TargetUser, x.Reason))
		}
	}
	return "Unprivileged Namespaces & SubUID", lines
}

func renderProcEnvResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.ProcEnvResults) == 0 {
		return "Exposed Process Environment Secrets", nil
	}
	var lines []string
	for _, x := range r.ProcEnvResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] PID %d (%s) — Key: %s (Preview: %s)\n  Reason: %s", x.RiskLevel, x.PID, x.ProcessName, x.Key, x.ValueSample, x.Reason))
		}
	}
	return "Exposed Process Environment Secrets", lines
}

func renderSudoersDropinTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SudoersDropin) == 0 {
		return "Sudoers Drop-In Files", nil
	}
	var lines []string
	for _, x := range r.SudoersDropin {
		lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s\n  Remediation: %s", x.RiskLevel, x.Path, x.Reason, x.Remediation))
	}
	return "Sudoers Drop-In Files", lines
}

func renderShellRCTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.ShellRC) == 0 {
		return "Shell Startup & Environment Files", nil
	}
	var lines []string
	for _, x := range r.ShellRC {
		lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s\n  Remediation: %s", x.RiskLevel, x.Path, x.Reason, x.Remediation))
	}
	return "Shell Startup & Environment Files", lines
}

func renderGitHooksTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.GitHooks) == 0 {
		return "Shared Git Repository Hooks", nil
	}
	var lines []string
	for _, x := range r.GitHooks {
		lines = append(lines, fmt.Sprintf("[%s] %s (Hook: %s, Owner UID: %d)\n  Reason: %s\n  Remediation: %s", x.RiskLevel, x.RepoPath, x.HookName, x.OwnerUID, x.Reason, x.Remediation))
	}
	return "Shared Git Repository Hooks", lines
}
