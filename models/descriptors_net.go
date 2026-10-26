package models

import (
	"fmt"
	"strconv"
)

var (
	sarifRuleNFS = &SARIFRuleMeta{
		ID:               "TAL-NFS-001",
		Name:             "NFSNoRootSquash",
		ShortDescription: "NFS export allows client root privilege preservation (no_root_squash)",
		FullDescription:  "NFS share allows remote clients to upload and execute SUID root binaries.",
		Tags:             []string{"security", "privilege-escalation", "nfs"},
	}
)

func init() {
	registerNetworkDescriptors()
}

func registerNetworkDescriptors() {
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "NetworkConnections",
		Domain:    "net",
		Title:     "NETWORK CONNECTIONS",
		SARIFRule: nil,
		Extract:   extractNetworkConnectionFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "NFSExports",
		Domain:    "net",
		Title:     "NFS EXPORTS",
		SARIFRule: sarifRuleNFS,
		Extract:   extractNFSExportFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "Sockets",
		Domain:    "net",
		Title:     "UNIX DOMAIN SOCKETS",
		SARIFRule: nil,
		Extract:   extractSocketFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "CloudMetaResults",
		Domain:    "net",
		Title:     "CLOUD METADATA & KUBERNETES",
		SARIFRule: nil,
		Extract:   extractCloudMetaFindings,
	})
}

func extractNetworkConnectionFindings(r *ScanReport) []NormalizedFinding {
	if len(r.NetworkConnections) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.NetworkConnections))
	for _, x := range r.NetworkConnections {
		nf := NewNormalizedFinding("NetworkConnections", x.RiskLevel, true)
		nf.Title = "Network Connection"
		nf.Path = fmt.Sprintf("%s:%d", x.LocalAddr, x.LocalPort)
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("Protocol", x.Protocol)
		nf.AddField("LocalAddr", x.LocalAddr)
		nf.AddField("LocalPort", strconv.Itoa(x.LocalPort))
		nf.AddField("RemoteAddr", x.RemoteAddr)
		nf.AddField("RemotePort", strconv.Itoa(x.RemotePort))
		nf.AddField("State", x.State)
		nf.AddField("PID", strconv.Itoa(x.PID))
		nf.AddField("ProcessName", x.ProcessName)
		out = append(out, nf)
	}
	return out
}

func extractNFSExportFindings(r *ScanReport) []NormalizedFinding {
	if len(r.NFSExports) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.NFSExports))
	for _, x := range r.NFSExports {
		var nf NormalizedFinding
		if x.HasNoRootSquash {
			nf = NewNormalizedFindingWithSeverity("NFSExports", SeverityCritical, x.RiskSummary, true)
		} else {
			nf = NewNormalizedFinding("NFSExports", x.RiskSummary, true)
		}
		nf.Title = "NFS Export"
		nf.Path = x.Path
		nf.Reason = x.RiskSummary
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("ExportedTo", x.ExportedTo)
		nf.AddField("Options", x.Options)
		nf.AddField("HasNoRootSquash", strconv.FormatBool(x.HasNoRootSquash))
		nf.AddField("HasNoAllSquash", strconv.FormatBool(x.HasNoAllSquash))
		nf.AddField("IsWritable", strconv.FormatBool(x.IsWritable))
		if x.HasNoRootSquash {
			nf.SARIFRule = sarifRuleNFS
			nf.SARIFMessage = fmt.Sprintf("NFS export '%s' configured with no_root_squash: %s", x.Path, x.RiskSummary)
		}
		out = append(out, nf)
	}
	return out
}

func extractSocketFindings(r *ScanReport) []NormalizedFinding {
	if len(r.Sockets) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.Sockets))
	for _, x := range r.Sockets {
		nf := NewNormalizedFindingWithSeverity("Sockets", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "Unix Domain Socket"
		nf.Path = x.Path
		nf.Reason = x.Service
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("Service", x.Service)
		nf.AddField("Owner", x.Owner)
		nf.AddField("OwnerUID", strconv.Itoa(x.OwnerUID))
		nf.AddField("Permissions", x.Permissions)
		nf.AddField("IsWritable", strconv.FormatBool(x.IsWritable))
		out = append(out, nf)
	}
	return out
}

func extractCloudMetaFindings(r *ScanReport) []NormalizedFinding {
	if len(r.CloudMetaResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.CloudMetaResults))
	for _, x := range r.CloudMetaResults {
		nf := NewNormalizedFinding("CloudMetaResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "Cloud Metadata & Kubernetes"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Provider", x.Provider)
		nf.AddField("TokenSnippet", x.TokenSnippet)
		out = append(out, nf)
	}
	return out
}
