package models

import (
	"fmt"
)

func init() {
	registerFilesystemTextRenderers()
}

func registerFilesystemTextRenderers() {
	RegisterTextSectionRenderer("SUID", renderSUIDTextSection)
	RegisterTextSectionRenderer("SGID", renderSGIDTextSection)
	RegisterTextSectionRenderer("Capabilities", renderCapabilitiesTextSection)
	RegisterTextSectionRenderer("Writeable", renderWriteableTextSection)
	RegisterTextSectionRenderer("FilePermissions", renderFilePermissionsTextSection)
	RegisterTextSectionRenderer("FilePermsExploit", renderFilePermsExploitTextSection)
	RegisterTextSectionRenderer("PATHHijack", renderPATHHijackTextSection)
	RegisterTextSectionRenderer("MountResults", renderMountResultsTextSection)
	RegisterTextSectionRenderer("ELFRPathResults", renderELFRPathResultsTextSection)
	RegisterTextSectionRenderer("LDNSSResults", renderLDNSSResultsTextSection)
	RegisterTextSectionRenderer("VenvWrapResults", renderVenvWrapResultsTextSection)
	RegisterTextSectionRenderer("Wildcards", renderWildcardsTextSection)
	RegisterTextSectionRenderer("PythonHijack", renderPythonHijackTextSection)
	RegisterTextSectionRenderer("Fstab", renderFstabTextSection)
}

func renderSUIDTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SUID) == 0 {
		return "SUID Binaries", nil
	}
	var lines []string
	for _, x := range r.SUID {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", x.Path, x.Reason))
		}
	}
	return "SUID Binaries", lines
}

func renderSGIDTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SGID) == 0 {
		return "SGID Binaries", nil
	}
	var lines []string
	for _, x := range r.SGID {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", x.Path, x.Reason))
		}
	}
	return "SGID Binaries", lines
}

func renderCapabilitiesTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Capabilities) == 0 {
		return "Capabilities", nil
	}
	var lines []string
	for _, x := range r.Capabilities {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Caps: %s", x.Path, x.Capabilities))
		}
	}
	return "Capabilities", lines
}

func renderWriteableTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Writeable) == 0 {
		return "Writable Files", nil
	}
	var lines []string
	for _, x := range r.Writeable {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", x.RiskLevel, x.Path, x.Reason))
		}
	}
	return "Writable Files", lines
}

func renderFilePermissionsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.FilePermissions) == 0 {
		return "File Permissions", nil
	}
	var lines []string
	for _, x := range r.FilePermissions {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s (%s)\n  Issue: %s", x.Path, x.Permissions, x.Issue))
		}
	}
	return "File Permissions", lines
}

func renderFilePermsExploitTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.FilePermsExploit) == 0 {
		return "File Permissions Exploit", nil
	}
	var lines []string
	for _, x := range r.FilePermsExploit {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s — %s", x.Path, x.ExploitMethod))
		}
	}
	return "File Permissions Exploit", lines
}

func renderPATHHijackTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.PATHHijack) == 0 {
		return "PATH Hijacking", nil
	}
	var lines []string
	for _, x := range r.PATHHijack {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", x.Directory, x.Reason))
		}
	}
	return "PATH Hijacking", lines
}

func renderMountResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.MountResults) == 0 {
		return "Shared Memory & Temp Mount Flags", nil
	}
	var lines []string
	for _, x := range r.MountResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s (missing %s)\n  Reason: %s", x.RiskLevel, x.MountPoint, x.MissingFlag, x.Reason))
		}
	}
	return "Shared Memory & Temp Mount Flags", lines
}

func renderELFRPathResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.ELFRPathResults) == 0 {
		return "Dynamic ELF RPATH / RUNPATH", nil
	}
	var lines []string
	for _, x := range r.ELFRPathResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s (%s: %s)\n  Reason: %s", x.RiskLevel, x.Path, x.TagType, x.Value, x.Reason))
		}
	}
	return "Dynamic ELF RPATH / RUNPATH", lines
}

func renderLDNSSResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.LDNSSResults) == 0 {
		return "Dynamic Linker & NSS", nil
	}
	var lines []string
	for _, x := range r.LDNSSResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s\n  Reason: %s", x.RiskLevel, x.Path, x.Reason))
		}
	}
	return "Dynamic Linker & NSS", lines
}

func renderVenvWrapResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.VenvWrapResults) == 0 {
		return "Python VirtualEnvs & Wrappers", nil
	}
	var lines []string
	for _, x := range r.VenvWrapResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s (%s)\n  Reason: %s", x.RiskLevel, x.Path, x.TargetType, x.Reason))
		}
	}
	return "Python VirtualEnvs & Wrappers", lines
}

func renderWildcardsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Wildcards) == 0 {
		return "Wildcard Injections", nil
	}
	var lines []string
	for _, x := range r.Wildcards {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s (%s)\n  WorkingDir: %s\n  Reason: %s", x.RiskLevel, x.Command, x.VulnerableCmd, x.WorkingDir, x.Reason))
		}
	}
	return "Wildcard Injections", lines
}

func renderPythonHijackTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.PythonHijack) == 0 {
		return "Python Library Hijacking", nil
	}
	var lines []string
	for _, x := range r.PythonHijack {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s (%s)\n  Path: %s\n  Reason: %s\n  Exploit: %s", x.RiskLevel, x.Type, x.ScriptName, x.Path, x.Reason, x.ExploitHint))
		}
	}
	return "Python Library Hijacking", lines
}

func renderFstabTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Fstab) == 0 {
		return "Persistent Fstab Mount Configuration", nil
	}
	var lines []string
	for _, x := range r.Fstab {
		lines = append(lines, fmt.Sprintf("[%s] %s (%s, opts: %s)\n  Reason: %s\n  Remediation: %s", x.RiskLevel, x.MountPoint, x.FSType, x.Options, x.Reason, x.Remediation))
	}
	return "Persistent Fstab Mount Configuration", lines
}
