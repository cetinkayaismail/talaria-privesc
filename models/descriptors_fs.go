package models

import (
	"fmt"
	"strconv"
	"strings"
)

var (
	sarifRuleSUID = &SARIFRuleMeta{
		ID:               "TAL-SUID-001",
		Name:             "DangerousSUIDBinary",
		ShortDescription: "Dangerous SUID binary with exploit vector discovered",
		FullDescription:  "Binary runs with effective root UID and contains known GTFOBins or shell bypass vectors.",
		Tags:             []string{"security", "privilege-escalation", "suid"},
	}
	sarifRuleSGID = &SARIFRuleMeta{
		ID:               "TAL-SGID-001",
		Name:             "DangerousSGIDBinary",
		ShortDescription: "Dangerous SGID binary discovered",
		FullDescription:  "Binary runs with group privileges and contains exploitable execution vectors.",
		Tags:             []string{"security", "privilege-escalation", "sgid"},
	}
	sarifRuleCap = &SARIFRuleMeta{
		ID:               "TAL-CAP-001",
		Name:             "DangerousFileCapability",
		ShortDescription: "Dangerous Linux capability granted to binary",
		FullDescription:  "Binary possesses elevated POSIX capabilities such as CAP_SETUID, CAP_DAC_OVERRIDE, or CAP_SYS_ADMIN.",
		Tags:             []string{"security", "privilege-escalation", "capabilities"},
	}
	sarifRuleWrit = &SARIFRuleMeta{
		ID:               "TAL-WRIT-001",
		Name:             "WritableSystemFile",
		ShortDescription: "Critical system file or script is user-writable",
		FullDescription:  "A privileged script, generator, or configuration file can be modified by unprivileged users.",
		Tags:             []string{"security", "privilege-escalation", "writable-file"},
	}
	sarifRuleWild = &SARIFRuleMeta{
		ID:               "TAL-WILD-001",
		Name:             "WildcardInjection",
		ShortDescription: "Shell script wildcard expansion parameter injection",
		FullDescription:  "Root script or cron job executes vulnerable command with wildcard * inside user-writable working directory.",
		Tags:             []string{"security", "privilege-escalation", "wildcard"},
	}
	sarifRulePyth = &SARIFRuleMeta{
		ID:               "TAL-PYTH-001",
		Name:             "PythonLibraryHijack",
		ShortDescription: "Python sys.path or standard library directory writable",
		FullDescription:  "Root-owned Python script or global site-packages directory allows library injection.",
		Tags:             []string{"security", "privilege-escalation", "python"},
	}
	sarifRuleTmpf = &SARIFRuleMeta{
		ID:               "TAL-TMPF-001",
		Name:             "InsecureTmpfilesDropin",
		ShortDescription: "systemd-tmpfiles configuration allows root privilege escalation",
		FullDescription:  "A writable systemd-tmpfiles configuration or insecure directive allows an unprivileged user to modify root-owned system files.",
		Tags:             []string{"security", "privilege-escalation", "systemd", "tmpfiles"},
	}
)

func init() {
	registerFilesystemDescriptorsPart1()
	registerFilesystemDescriptorsPart2()
}

func registerFilesystemDescriptorsPart1() {
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "SUID", Domain: "fs", Title: "SUID BINARIES", SARIFRule: sarifRuleSUID,
		Extract:      extractSUIDFindings,
		ExtractSARIF: extractSUIDSARIF,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "SGID", Domain: "fs", Title: "SGID BINARIES", SARIFRule: sarifRuleSGID,
		Extract: extractSGIDFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "Capabilities", Domain: "fs", Title: "CAPABILITIES", SARIFRule: sarifRuleCap,
		Extract: extractCapabilityFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "Writeable", Domain: "fs", Title: "WRITEABLE PATHS", SARIFRule: sarifRuleWrit,
		Extract: extractWriteableFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "FilePermissions", Domain: "fs", Title: "CRITICAL FILE PERMISSIONS", SARIFRule: nil,
		Extract: extractFilePermissionFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "FilePermsExploit", Domain: "fs", Title: "FILE PERMISSION EXPLOITS", SARIFRule: nil,
		Extract: extractFilePermExploitFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "ELFRPathResults", Domain: "fs", Title: "ELF RPATH / RUNPATH AUDIT", SARIFRule: nil,
		Extract: extractELFRPathFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "Fstab", Domain: "fs", Title: "FSTAB CONFIGURATION AUDIT", SARIFRule: nil,
		Extract: extractFstabFindings,
	})
}

func registerFilesystemDescriptorsPart2() {
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "MountResults", Domain: "fs", Title: "MOUNT OPTIONS AUDIT", SARIFRule: nil,
		Extract: extractMountFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "TmpfilesD", Domain: "fs", Title: "SYSTEMD-TMPFILES AUDIT", SARIFRule: sarifRuleTmpf,
		Extract: extractTmpfilesFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "PATHHijack", Domain: "fs", Title: "PATH HIJACKING", SARIFRule: nil,
		Extract: extractPATHHijackFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "Wildcards", Domain: "fs", Title: "WILDCARD INJECTIONS", SARIFRule: sarifRuleWild,
		Extract: extractWildcardFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "PythonHijack", Domain: "fs", Title: "PYTHON LIBRARY HIJACKING", SARIFRule: sarifRulePyth,
		Extract: extractPythonHijackFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "VenvWrapResults", Domain: "fs", Title: "VIRTUALENV & WRAPPER SCRIPTS", SARIFRule: nil,
		Extract: extractVenvWrapFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key: "GitHooks", Domain: "fs", Title: "GIT HOOKS AUDIT", SARIFRule: nil,
		Extract: extractGitHookFindings,
	})
}

func boolDerivedSeverity(isDangerous bool) Severity {
	if isDangerous {
		return SeverityCritical
	}
	return SeverityInfo
}

func extractSUIDFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SUID) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, len(r.SUID))
	for i := range r.SUID {
		x := &r.SUID[i]
		sev := boolDerivedSeverity(x.IsDangerous)
		nf := &out[i]
		nf.SectionKey = "SUID"
		nf.Title = "SUID Binary"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.Severity = sev
		nf.RawSeverity = sev.String()
		nf.IsDangerous = x.IsDangerous
		nf.CountInSummary = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		if len(x.WritableLibraryPaths) > 0 {
			nf.AddField("WritableLibraryPaths", strings.Join(x.WritableLibraryPaths, ", "))
		}
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleSUID
			nf.SARIFMessage = "Dangerous SUID binary '" + x.Path + "' allows root escalation: " + x.Reason
		}
	}
	return out
}

func extractSUIDSARIF(r *ScanReport, emit func(*NormalizedFinding)) {
	var nf NormalizedFinding
	nf.SectionKey = "SUID"
	nf.SARIFRule = sarifRuleSUID
	nf.RawSeverity = SeverityCritical.String()
	for i := range r.SUID {
		x := &r.SUID[i]
		if !x.IsDangerous {
			continue
		}
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.SARIFMessage = "Dangerous SUID binary '" + x.Path + "' allows root escalation: " + x.Reason
		emit(&nf)
	}
}

func extractSGIDFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SGID) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SGID))
	for _, x := range r.SGID {
		nf := NewNormalizedFindingWithSeverity("SGID", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "SGID Binary"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("OwnerGroup", x.OwnerGroup)
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleSGID
			nf.SARIFMessage = fmt.Sprintf("Dangerous SGID binary '%s' (owner group: %s): %s", x.Path, x.OwnerGroup, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractCapabilityFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Capabilities) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Capabilities))
	for _, x := range r.Capabilities {
		nf := NewNormalizedFindingWithSeverity("Capabilities", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "File Capability"
		nf.Path = x.Path
		nf.Reason = x.Capabilities
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Capabilities", x.Capabilities)
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleCap
			nf.SARIFMessage = fmt.Sprintf("Dangerous Linux file capability '%s' on %s", x.Capabilities, x.Path)
		}
		out = append(out, nf)
	}
	return out
}

func extractWriteableFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Writeable) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Writeable))
	for _, x := range r.Writeable {
		nf := NewNormalizedFinding("Writeable", x.RiskLevel, x.IsDangerous)
		nf.Title = "Writable System File"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("Type", x.Type)
		nf.AddField("Owner", x.Owner)
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleWrit
			nf.SARIFMessage = fmt.Sprintf("Writable system file '%s' (%s): %s", x.Path, x.Type, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractFilePermissionFindings(r *ScanReport) []NormalizedFinding {
	if len(r.FilePermissions) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, len(r.FilePermissions))
	fieldsBuf := make([]FindingField, 0, len(r.FilePermissions))
	for i := range r.FilePermissions {
		x := &r.FilePermissions[i]
		sev := SeverityLow
		count := false
		if x.IsDangerous {
			sev, count = SeverityCritical, true
		} else if x.IsWorldWritable || x.CanWrite {
			sev, count = SeverityHigh, true
		}
		nf := &out[i]
		nf.SectionKey = "FilePermissions"
		nf.Title = "File Permission Issue"
		nf.Path = x.Path
		nf.Reason = x.Issue
		nf.Severity = sev
		nf.RawSeverity = sev.String()
		nf.IsDangerous = x.IsDangerous
		nf.CountInSummary = count
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		start := len(fieldsBuf)
		if x.Permissions != "" {
			fieldsBuf = append(fieldsBuf, FindingField{Key: "Permissions", Value: x.Permissions})
		}
		if x.Owner != "" {
			fieldsBuf = append(fieldsBuf, FindingField{Key: "Owner", Value: x.Owner})
		}
		if len(fieldsBuf) > start {
			nf.Fields = fieldsBuf[start:len(fieldsBuf):len(fieldsBuf)]
		}
	}
	return out
}

func extractFilePermExploitFindings(r *ScanReport) []NormalizedFinding {
	if len(r.FilePermsExploit) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.FilePermsExploit))
	for _, x := range r.FilePermsExploit {
		nf := NewNormalizedFindingWithSeverity("FilePermsExploit", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "File Permission Exploit"
		nf.Path = x.Path
		nf.Reason = x.PotentialAttackVector
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("ExploitMethod", x.ExploitMethod)
		nf.AddField("Permissions", x.Permissions)
		out = append(out, nf)
	}
	return out
}

func extractELFRPathFindings(r *ScanReport) []NormalizedFinding {
	if len(r.ELFRPathResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.ELFRPathResults))
	for _, x := range r.ELFRPathResults {
		nf := NewNormalizedFinding("ELFRPathResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "ELF RPATH/RUNPATH"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("TagType", x.TagType)
		nf.AddField("Value", x.Value)
		out = append(out, nf)
	}
	return out
}

func extractFstabFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Fstab) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Fstab))
	for _, x := range r.Fstab {
		nf := NewNormalizedFinding("Fstab", x.RiskLevel, true)
		nf.Title = "Fstab Misconfiguration"
		nf.Path = x.MountPoint
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Device", x.Device)
		nf.AddField("FSType", x.FSType)
		nf.AddField("Options", x.Options)
		out = append(out, nf)
	}
	return out
}

func extractMountFindings(r *ScanReport) []NormalizedFinding {
	if len(r.MountResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.MountResults))
	for _, x := range r.MountResults {
		nf := NewNormalizedFinding("MountResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "Mount Option Issue"
		nf.Path = x.MountPoint
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("FSType", x.FSType)
		nf.AddField("Options", x.Options)
		nf.AddField("MissingFlag", x.MissingFlag)
		out = append(out, nf)
	}
	return out
}

func extractTmpfilesFindings(r *ScanReport) []NormalizedFinding {
	if len(r.TmpfilesD) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.TmpfilesD))
	for _, x := range r.TmpfilesD {
		nf := NewNormalizedFinding("TmpfilesD", x.RiskLevel, true)
		nf.Title = "systemd-tmpfiles Issue"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Type", x.Type)
		nf.AddField("Directive", x.Directive)
		nf.AddField("Target", x.Target)
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleTmpf
			nf.SARIFMessage = fmt.Sprintf("systemd-tmpfiles misconfiguration '%s' (%s): %s", x.Path, x.Type, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractPATHHijackFindings(r *ScanReport) []NormalizedFinding {
	if len(r.PATHHijack) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.PATHHijack))
	for _, x := range r.PATHHijack {
		nf := NewNormalizedFindingWithSeverity("PATHHijack", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "PATH Hijacking"
		nf.Path = x.Directory
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("Directory", x.Directory)
		out = append(out, nf)
	}
	return out
}

func extractWildcardFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Wildcards) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Wildcards))
	for _, x := range r.Wildcards {
		nf := NewNormalizedFinding("Wildcards", x.RiskLevel, x.IsDangerous)
		nf.Title = "Wildcard Injection"
		nf.Path = x.SourceFile
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("VulnerableCmd", x.VulnerableCmd)
		nf.AddField("WorkingDir", x.WorkingDir)
		nf.AddField("Command", x.Command)
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleWild
			nf.SARIFMessage = fmt.Sprintf("Wildcard injection vulnerability in '%s' via '%s' in directory '%s': %s", x.Command, x.VulnerableCmd, x.WorkingDir, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractPythonHijackFindings(r *ScanReport) []NormalizedFinding {
	if len(r.PythonHijack) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.PythonHijack))
	for _, x := range r.PythonHijack {
		nf := NewNormalizedFinding("PythonHijack", x.RiskLevel, x.IsDangerous)
		nf.Title = "Python Hijacking"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Type", x.Type)
		nf.AddField("ScriptName", x.ScriptName)
		if x.IsDangerous {
			nf.SARIFRule = sarifRulePyth
			nf.SARIFMessage = fmt.Sprintf("Python search path hijacking on '%s' (type: %s): %s", x.Path, x.Type, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractVenvWrapFindings(r *ScanReport) []NormalizedFinding {
	if len(r.VenvWrapResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.VenvWrapResults))
	for _, x := range r.VenvWrapResults {
		nf := NewNormalizedFinding("VenvWrapResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "VirtualEnv / Wrapper Script"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("TargetType", x.TargetType)
		out = append(out, nf)
	}
	return out
}

func extractGitHookFindings(r *ScanReport) []NormalizedFinding {
	if len(r.GitHooks) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.GitHooks))
	for _, x := range r.GitHooks {
		nf := NewNormalizedFinding("GitHooks", x.RiskLevel, true)
		nf.Title = "Writable Git Hook"
		nf.Path = x.HookPath
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("RepoPath", x.RepoPath)
		nf.AddField("HookName", x.HookName)
		nf.AddField("OwnerUID", strconv.Itoa(x.OwnerUID))
		out = append(out, nf)
	}
	return out
}
