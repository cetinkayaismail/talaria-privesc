package models

import (
	"fmt"
)

func init() {
	registerContainersTextRenderers()
}

func registerContainersTextRenderers() {
	RegisterTextSectionRenderer("ContainerEscape", renderContainerEscapeTextSection)
	RegisterTextSectionRenderer("DBusPolicy", renderDBusPolicyTextSection)
	RegisterTextSectionRenderer("SnapAudit", renderSnapAuditTextSection)
}

func renderContainerEscapeTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.ContainerEscape) == 0 {
		return "Container Escape", nil
	}
	var lines []string
	for _, x := range r.ContainerEscape {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", x.Vector, x.Reason))
		}
	}
	return "Container Escape", lines
}

func renderDBusPolicyTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.DBusPolicy) == 0 {
		return "D-Bus Policies", nil
	}
	var lines []string
	for _, x := range r.DBusPolicy {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s\n  Reason: %s", x.ServiceName, x.Reason))
		}
	}
	return "D-Bus Policies", lines
}

func renderSnapAuditTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.SnapAudit) == 0 {
		return "Snap & Flatpak SUID Confinement", nil
	}
	var lines []string
	for _, x := range r.SnapAudit {
		lines = append(lines, fmt.Sprintf("[%s] %s (%s %s)\n  Reason: %s\n  Remediation: %s", x.RiskLevel, x.Binary, x.CVE, x.Version, x.Reason, x.Remediation))
	}
	return "Snap & Flatpak SUID Confinement", lines
}
