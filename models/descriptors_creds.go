package models

import (
	"fmt"
	"strconv"
)

var (
	sarifRuleSecrets = &SARIFRuleMeta{
		ID:               "TAL-SEC-001",
		Name:             "ExposedSensitiveFile",
		ShortDescription: "Exposed sensitive credential or key file found",
		FullDescription:  "A sensitive file such as a private key, cloud credential, or password file is accessible.",
		Tags:             []string{"security", "credentials", "secrets"},
	}
	sarifRuleSecretContent = &SARIFRuleMeta{
		ID:               "TAL-SEC-002",
		Name:             "HardcodedSecretContent",
		ShortDescription: "Hardcoded secret content discovered in file",
		FullDescription:  "File contains inline cleartext passwords, API tokens, or credentials.",
		Tags:             []string{"security", "credentials", "secrets"},
	}
	sarifRuleSudoPriv = &SARIFRuleMeta{
		ID:               "TAL-SUDO-001",
		Name:             "InsecureSudoRule",
		ShortDescription: "Insecure or exploitable sudo rule",
		FullDescription:  "Sudoers configuration grants unprivileged users execution rights on exploitable commands.",
		Tags:             []string{"security", "privilege-escalation", "sudo"},
	}
	sarifRuleSudoToken = &SARIFRuleMeta{
		ID:               "TAL-SUDO-002",
		Name:             "SudoTokenReuse",
		ShortDescription: "Active sudo ticket reuse or writable ticket directory",
		FullDescription:  "Unexpired sudo credential allows passwordless elevation or terminal session injection.",
		Tags:             []string{"security", "privilege-escalation", "sudo"},
	}
	sarifRuleProcEnv = &SARIFRuleMeta{
		ID:               "TAL-PROC-001",
		Name:             "ProcessEnvironmentSecret",
		ShortDescription: "Sensitive credential exposed in /proc/[pid]/environ",
		FullDescription:  "Process environment contains accessible passwords, API tokens, or secrets.",
		Tags:             []string{"security", "credentials", "process"},
	}
)

func init() {
	registerCredsDescriptorsPart1()
	registerCredsDescriptorsPart2()
}

func registerCredsDescriptorsPart1() {
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "Secrets", Domain: "creds", Title: "SENSITIVE FILES", SARIFRule: sarifRuleSecrets,
		Extract:      extractSecretFindings,
		ExtractSARIF: extractSecretSARIF,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "SecretContent", Domain: "creds", Title: "SENSITIVE CONTENT SNIPPETS", SARIFRule: sarifRuleSecretContent,
		Extract: extractSecretContentFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "SudoPrivileges", Domain: "creds", Title: "SUDO PRIVILEGES", SARIFRule: sarifRuleSudoPriv,
		Extract: extractSudoPrivilegeFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "SudoTokens", Domain: "creds", Title: "SUDO TOKENS & TICKETS", SARIFRule: sarifRuleSudoToken,
		Extract: extractSudoTokenFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "SudoersDropin", Domain: "creds", Title: "SUDOERS DROP-IN AUDIT", SARIFRule: nil,
		Extract: extractSudoersDropinFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "SSHKeys", Domain: "creds", Title: "SSH KEYS & CONFIGURATIONS", SARIFRule: nil,
		Extract: extractSSHKeyFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "HistorySecrets", Domain: "creds", Title: "SHELL HISTORY SECRETS", SARIFRule: nil,
		Extract: extractHistorySecretFindings,
	})
}

func registerCredsDescriptorsPart2() {
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "PAMResults", Domain: "creds", Title: "PAM CONFIGURATION AUDIT", SARIFRule: nil,
		Extract: extractPAMFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "Groups", Domain: "creds", Title: "PRIVILEGED GROUPS", SARIFRule: nil,
		Extract: extractGroupFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "SessionHijack", Domain: "creds", Title: "TMUX & SCREEN SESSION HIJACKING", SARIFRule: nil,
		Extract: extractSessionHijackFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "XAuthority", Domain: "creds", Title: "X11 / XAUTHORITY HIJACKING", SARIFRule: nil,
		Extract: extractXAuthorityFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "ProcEnvResults", Domain: "creds", Title: "PROCESS ENVIRONMENT SECRETS", SARIFRule: sarifRuleProcEnv,
		Extract: extractProcEnvFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "ShellRC", Domain: "creds", Title: "SHELL RC & PROFILE STARTUP FILES", SARIFRule: nil,
		Extract: extractShellRCFindings,
	})
}

func extractSecretFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Secrets) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, len(r.Secrets))
	fieldsBuf := make([]FindingField, len(r.Secrets))
	for i := range r.Secrets {
		x := &r.Secrets[i]
		nf := &out[i]
		nf.SectionKey = "Secrets"
		nf.Title = "Sensitive File"
		nf.Path = x.Path
		nf.Reason = x.Type
		nf.Severity = NormalizeSeverity(x.RiskLevel)
		nf.RawSeverity = x.RiskLevel
		nf.IsDangerous = true
		nf.CountInSummary = true
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		if x.Type != "" {
			fieldsBuf[i] = FindingField{Key: "Type", Value: x.Type}
			nf.Fields = fieldsBuf[i : i+1 : i+1]
		}
		nf.SARIFRule = sarifRuleSecrets
		nf.SARIFMessage = "Exposed " + x.Type + " in " + x.Path
	}
	return out
}

func extractSecretSARIF(r *ScanReport, emit func(*NormalizedFinding)) {
	var nf NormalizedFinding
	nf.SectionKey = "Secrets"
	nf.SARIFRule = sarifRuleSecrets
	for i := range r.Secrets {
		x := &r.Secrets[i]
		nf.Path = x.Path
		nf.RawSeverity = x.RiskLevel
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.SARIFMessage = "Exposed " + x.Type + " in " + x.Path
		emit(&nf)
	}
}

func extractSecretContentFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SecretContent) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SecretContent))
	for _, x := range r.SecretContent {
		nf := NewNormalizedFindingWithSeverity("SecretContent", SeverityHigh, "HIGH", false)
		nf.Title = "Sensitive Content Snippet"
		nf.Path = x.Path
		nf.Reason = x.Snippet
		nf.IsDangerous = true
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("Snippet", x.Snippet)
		nf.SARIFRule = sarifRuleSecretContent
		nf.SARIFMessage = fmt.Sprintf("Hardcoded secret snippet discovered in %s: %s", x.Path, x.Snippet)
		out = append(out, nf)
	}
	return out
}

func extractSudoPrivilegeFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SudoPrivileges) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SudoPrivileges))
	for _, x := range r.SudoPrivileges {
		var nf NormalizedFinding
		if x.HasLDPreload || x.IsDangerous {
			nf = NewNormalizedFindingWithSeverity("SudoPrivileges", SeverityCritical, x.RiskLevel, true)
		} else if x.NoPassword {
			nf = NewNormalizedFindingWithSeverity("SudoPrivileges", SeverityHigh, x.RiskLevel, true)
		} else {
			nf = NewNormalizedFinding("SudoPrivileges", x.RiskLevel, true)
		}
		nf.Title = "Sudo Privilege"
		nf.Path = x.Command
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous || x.HasLDPreload
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("Command", x.Command)
		nf.AddField("RunAs", x.RunAs)
		nf.AddField("NoPassword", strconv.FormatBool(x.NoPassword))
		nf.AddField("HasSetEnv", strconv.FormatBool(x.HasSetEnv))
		nf.AddField("HasLDPreload", strconv.FormatBool(x.HasLDPreload))
		nf.SARIFRule = sarifRuleSudoPriv
		nf.SARIFMessage = fmt.Sprintf("Sudo rule allows command '%s' as run_as '%s' (NoPassword: %t): %s",
			x.Command, x.RunAs, x.NoPassword, x.Reason)
		out = append(out, nf)
	}
	return out
}

func extractSudoTokenFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SudoTokens) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SudoTokens))
	for _, x := range r.SudoTokens {
		nf := NewNormalizedFinding("SudoTokens", x.RiskLevel, x.IsDangerous)
		nf.Title = "Sudo Token"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Vector", x.Vector)
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleSudoToken
			nf.SARIFMessage = fmt.Sprintf("Active sudo ticket or writable timestamp vector: %s (%s)", x.Vector, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractSudoersDropinFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SudoersDropin) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SudoersDropin))
	for _, x := range r.SudoersDropin {
		nf := NewNormalizedFinding("SudoersDropin", x.RiskLevel, true)
		nf.Title = "Sudoers Drop-in"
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

func extractSSHKeyFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SSHKeys) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SSHKeys))
	for _, x := range r.SSHKeys {
		nf := NewNormalizedFindingWithSeverity("SSHKeys", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "SSH Key"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("Type", x.Type)
		nf.AddField("TargetUser", x.TargetUser)
		nf.AddField("Preview", x.Preview)
		out = append(out, nf)
	}
	return out
}

func extractHistorySecretFindings(r *ScanReport) []NormalizedFinding {
	if len(r.HistorySecrets) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.HistorySecrets))
	for _, x := range r.HistorySecrets {
		nf := NewNormalizedFinding("HistorySecrets", x.RiskLevel, true)
		nf.Title = "Shell History Secret"
		nf.Path = x.HistoryFile
		nf.Reason = x.Reason
		nf.IsDangerous = true
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("User", x.User)
		nf.AddField("LineNumber", strconv.Itoa(x.LineNumber))
		nf.AddField("Command", x.Command)
		out = append(out, nf)
	}
	return out
}

func extractPAMFindings(r *ScanReport) []NormalizedFinding {
	if len(r.PAMResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.PAMResults))
	for _, x := range r.PAMResults {
		nf := NewNormalizedFinding("PAMResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "PAM Configuration"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Type", x.Type)
		out = append(out, nf)
	}
	return out
}

func extractGroupFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Groups) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Groups))
	for _, x := range r.Groups {
		nf := NewNormalizedFindingWithSeverity("Groups", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "Privileged Group"
		nf.Path = x.GroupName
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("GroupName", x.GroupName)
		out = append(out, nf)
	}
	return out
}

func extractSessionHijackFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SessionHijack) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SessionHijack))
	for _, x := range r.SessionHijack {
		nf := NewNormalizedFindingWithSeverity("SessionHijack", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "Session Hijack"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("TargetUser", x.TargetUser)
		out = append(out, nf)
	}
	return out
}

func extractXAuthorityFindings(r *ScanReport) []NormalizedFinding {
	if len(r.XAuthority) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.XAuthority))
	for _, x := range r.XAuthority {
		nf := NewNormalizedFindingWithSeverity("XAuthority", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "XAuthority Cookie"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("TargetUser", x.TargetUser)
		out = append(out, nf)
	}
	return out
}

func extractProcEnvFindings(r *ScanReport) []NormalizedFinding {
	if len(r.ProcEnvResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.ProcEnvResults))
	for _, x := range r.ProcEnvResults {
		nf := NewNormalizedFinding("ProcEnvResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "Process Environment Secret"
		nf.Path = fmt.Sprintf("/proc/%d/environ", x.PID)
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("PID", strconv.Itoa(x.PID))
		nf.AddField("ProcessName", x.ProcessName)
		nf.AddField("Key", x.Key)
		nf.AddField("ValueSample", x.ValueSample)
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleProcEnv
			nf.SARIFMessage = fmt.Sprintf("Exposed secret in PID %d (%s) environment variable '%s': %s",
				x.PID, x.ProcessName, x.Key, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractShellRCFindings(r *ScanReport) []NormalizedFinding {
	if len(r.ShellRC) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.ShellRC))
	for _, x := range r.ShellRC {
		nf := NewNormalizedFinding("ShellRC", x.RiskLevel, true)
		nf.Title = "Shell Startup File"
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
