package models

import (
	"fmt"
	"strconv"
	"strings"
)

var (
	sarifRuleContainerEscape = &SARIFRuleMeta{
		ID:               "TAL-CONT-001",
		Name:             "ContainerEscapeVector",
		ShortDescription: "Exposed Docker socket or privileged container escape vector",
		FullDescription:  "Container possesses mounted docker.sock, dangerous capabilities, or host IPC namespaces.",
		Tags:             []string{"security", "container", "docker"},
	}
	sarifRuleDockerSocket = &SARIFRuleMeta{
		ID:               "TAL-DOCKER-001",
		Name:             "AccessibleDockerSocket",
		ShortDescription: "Accessible container daemon socket allows root filesystem takeover",
		FullDescription:  "The Docker/Container UNIX domain socket is writable or accessible by an unprivileged user, granting root access via container mounts.",
		Tags:             []string{"security", "privilege-escalation", "docker", "containers"},
	}
)

func init() {
	registerContainerDescriptors()
}

func registerContainerDescriptors() {
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "ContainerEscape",
		Domain:    "containers",
		Title:     "CONTAINER ESCAPE VECTORS",
		SARIFRule: sarifRuleContainerEscape,
		Extract:   extractContainerEscapeFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "DBusPolicy",
		Domain:    "containers",
		Title:     "D-BUS SYSTEM POLICIES",
		SARIFRule: nil,
		Extract:   extractDBusPolicyFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "SubUIDResults",
		Domain:    "containers",
		Title:     "SUBUID / SUBGID & USER NAMESPACES",
		SARIFRule: nil,
		Extract:   extractSubUIDFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "SnapAudit",
		Domain:    "containers",
		Title:     "SNAPD & FLATPAK SANDBOX AUDIT",
		SARIFRule: nil,
		Extract:   extractSnapAuditFindings,
	})
	RegisterSectionDescriptor(SectionDescriptor{
		Key:       "DockerSockets",
		Domain:    "containers",
		Title:     "CONTAINER DAEMON SOCKETS",
		SARIFRule: sarifRuleDockerSocket,
		Extract:   extractDockerSocketFindings,
	})
}

func extractContainerEscapeFindings(r *ScanReport) []NormalizedFinding {
	if len(r.ContainerEscape) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.ContainerEscape))
	for _, x := range r.ContainerEscape {
		nf := NewNormalizedFindingWithSeverity("ContainerEscape", boolDerivedSeverity(x.IsDangerous), "", x.IsDangerous)
		nf.Title = "Container Escape Vector"
		nf.Path = x.Vector
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.AddField("Vector", x.Vector)
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleContainerEscape
			nf.SARIFMessage = fmt.Sprintf("Container breakout vector '%s': %s", x.Vector, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}

func extractDBusPolicyFindings(r *ScanReport) []NormalizedFinding {
	if len(r.DBusPolicy) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.DBusPolicy))
	for _, x := range r.DBusPolicy {
		nf := NewNormalizedFindingWithSeverity("DBusPolicy", boolDerivedSeverity(x.IsDangerous), x.RiskLevel, x.IsDangerous)
		nf.Title = "D-Bus System Policy"
		nf.Path = x.ConfigFile
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("ServiceName", x.ServiceName)
		nf.AddField("ServiceRunning", strconv.FormatBool(x.ServiceRunning))
		nf.AddField("CVENote", x.CVENote)
		if len(x.AllowRules) > 0 {
			nf.AddField("AllowRules", strings.Join(x.AllowRules, "; "))
		}
		out = append(out, nf)
	}
	return out
}

func extractSubUIDFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SubUIDResults) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SubUIDResults))
	for _, x := range r.SubUIDResults {
		nf := NewNormalizedFinding("SubUIDResults", x.RiskLevel, x.IsDangerous)
		nf.Title = "SubUID / SubGID Allocation"
		nf.Path = x.TargetUser
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Type", x.Type)
		nf.AddField("TargetUser", x.TargetUser)
		nf.AddField("StartID", strconv.FormatInt(x.StartID, 10))
		nf.AddField("Count", strconv.FormatInt(x.Count, 10))
		out = append(out, nf)
	}
	return out
}

func extractSnapAuditFindings(r *ScanReport) []NormalizedFinding {
	if len(r.SnapAudit) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.SnapAudit))
	for _, x := range r.SnapAudit {
		nf := NewNormalizedFinding("SnapAudit", x.RiskLevel, true)
		nf.Title = "Snapd / Flatpak Component"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Binary", x.Binary)
		nf.AddField("Version", x.Version)
		nf.AddField("CVE", x.CVE)
		out = append(out, nf)
	}
	return out
}

func extractDockerSocketFindings(r *ScanReport) []NormalizedFinding {
	if len(r.DockerSockets) == 0 {
		return nil
	}
	out := make([]NormalizedFinding, 0, len(r.DockerSockets))
	for _, x := range r.DockerSockets {
		nf := NewNormalizedFinding("DockerSockets", x.RiskLevel, true)
		nf.Title = "Container Daemon Socket"
		nf.Path = x.Path
		nf.Reason = x.Reason
		nf.IsDangerous = x.IsDangerous
		nf.Remediation = x.Remediation
		nf.ComplianceTag = x.ComplianceTag
		nf.ExploitHint = x.ExploitHint
		nf.AddField("Type", x.Type)
		nf.AddField("SocketOwnerUID", strconv.Itoa(x.SocketOwnerUID))
		nf.AddField("SocketOwnerGID", strconv.Itoa(x.SocketOwnerGID))
		if x.IsDangerous {
			nf.SARIFRule = sarifRuleDockerSocket
			nf.SARIFMessage = fmt.Sprintf("Accessible container daemon socket '%s': %s", x.Path, x.Reason)
		}
		out = append(out, nf)
	}
	return out
}
