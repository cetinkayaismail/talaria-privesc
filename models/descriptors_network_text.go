package models

import (
	"fmt"
)

func init() {
	registerNetworkTextRenderers()
}

func registerNetworkTextRenderers() {
	RegisterTextSectionRenderer("NetworkConnections", renderNetworkConnectionsTextSection)
	RegisterTextSectionRenderer("NFSExports", renderNFSExportsTextSection)
	RegisterTextSectionRenderer("Sockets", renderSocketsTextSection)
	RegisterTextSectionRenderer("CloudMetaResults", renderCloudMetaResultsTextSection)
	RegisterTextSectionRenderer("Xinetd", renderXinetdTextSection)
}

func renderNetworkConnectionsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.NetworkConnections) == 0 {
		return "Network Connections", nil
	}
	var lines []string
	for _, x := range r.NetworkConnections {
		if x.State == "LISTEN" {
			severity := "INFO"
			if x.RiskLevel != "" {
				severity = x.RiskLevel
			}
			lines = append(lines, fmt.Sprintf("[%s] %s:%d (%s) — %s", severity, x.LocalAddr, x.LocalPort, x.Protocol, x.ProcessName))
		}
	}
	return "Network Connections", lines
}

func renderNFSExportsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.NFSExports) == 0 {
		return "NFS Exports", nil
	}
	var lines []string
	for _, x := range r.NFSExports {
		if x.HasNoRootSquash {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s — no_root_squash", x.Path))
		}
	}
	return "NFS Exports", lines
}

func renderSocketsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Sockets) == 0 {
		return "Sockets", nil
	}
	var lines []string
	for _, x := range r.Sockets {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[CRITICAL] %s — %s", x.Path, x.Service))
		}
	}
	return "Sockets", lines
}

func renderCloudMetaResultsTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.CloudMetaResults) == 0 {
		return "Cloud Metadata & Kubernetes", nil
	}
	var lines []string
	for _, x := range r.CloudMetaResults {
		if x.IsDangerous {
			lines = append(lines, fmt.Sprintf("[%s] %s — %s", x.RiskLevel, x.Provider, x.Reason))
		}
	}
	return "Cloud Metadata & Kubernetes", lines
}

func renderXinetdTextSection(r *ScanReport) (string, []string) {
	if r == nil || len(r.Xinetd) == 0 {
		return "xinetd Service Configurations", nil
	}
	var lines []string
	for _, x := range r.Xinetd {
		lines = append(lines, fmt.Sprintf("[%s] %s (Config: %s, Binary: %s)\n  Reason: %s\n  Remediation: %s", x.RiskLevel, x.ServiceName, x.ConfigFile, x.ServerBinary, x.Reason, x.Remediation))
	}
	return "xinetd Service Configurations", lines
}
