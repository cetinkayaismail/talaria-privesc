package core

import (
	"fmt"
	"os"
	"strings"

	"talaria/models"
)

// ── CHAIN 6: ptrace scope=0 + root process running ──────────────
type PtraceRootChain struct{}

func (c *PtraceRootChain) Evaluate(report *models.ScanReport) []ChainResult {
	if report.PtraceScope != nil && report.PtraceScope.IsDangerous {
		currentUID := os.Getuid()
		for _, proc := range report.Processes {
			if proc.UID == 0 {
				if currentUID == 0 {
					return []ChainResult{{
						Name:        fmt.Sprintf("ptrace unrestricted + root process PID %d (%s)", proc.PID, proc.Command),
						RiskLevel:   "100% CONFIRMED",
						Description: "As root, you can inject shellcode into other processes for hijacking, stealth, or lateral movement.",
					}}
				} else {
					return []ChainResult{{
						Name:        fmt.Sprintf("ptrace unrestricted + root process PID %d (%s)", proc.PID, proc.Command),
						RiskLevel:   "POTENTIAL",
						Description: "Exploitation requires CAP_SYS_PTRACE. If possessed, you can inject shellcode to escalate privileges.",
					}}
				}
			}
		}
	}
	return nil
}

// ── CHAIN 7: Docker socket accessible + docker group membership ──────────────
type DockerSocketGroupChain struct{}

func (c *DockerSocketGroupChain) Evaluate(report *models.ScanReport) []ChainResult {
	hasDockerSocket := len(report.DockerSockets) > 0
	for _, sock := range report.Sockets {
		if strings.Contains(sock.Service, "docker") && sock.IsDangerous {
			hasDockerSocket = true
		}
	}
	hasDockerGroup := false
	for _, grp := range report.Groups {
		if strings.EqualFold(grp.GroupName, "docker") {
			hasDockerGroup = true
		}
	}
	if hasDockerSocket || hasDockerGroup {
		exploit := "docker run -v /:/mnt --rm -it alpine chroot /mnt sh"
		if len(report.DockerSockets) > 0 && report.DockerSockets[0].ExploitHint != "" {
			exploit = report.DockerSockets[0].ExploitHint
		}
		return []ChainResult{{
			Name:      fmt.Sprintf("Docker socket accessible (group=%v, socket=%v)", hasDockerGroup, hasDockerSocket),
			RiskLevel: "100% CONFIRMED",
			Exploit:   exploit,
		}}
	}
	return nil
}

// ── CHAIN 8: Container with docker.sock mount ──────────────
type DockerContainerEscapeChain struct{}

func (c *DockerContainerEscapeChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, ce := range report.ContainerEscape {
		if ce.IsDangerous && strings.Contains(ce.Vector, "Docker Socket") {
			for _, sock := range report.Sockets {
				if strings.Contains(sock.Service, "docker") {
					results = append(results, ChainResult{
						Name:      "Docker socket mounted INSIDE container",
						RiskLevel: "100% CONFIRMED",
						Exploit:   "docker run -v /:/host --rm -it alpine chroot /host sh → full host root",
					})
				}
			}
		}
	}
	return results
}

// ── CHAIN 21: High Reliability Kernel / Software CVE LPE ──────────────────
type VulnerabilitiesKernelChain struct{}

func (c *VulnerabilitiesKernelChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, vInfo := range report.Vulnerabilities {
		if !vInfo.IsDangerous {
			continue
		}
		// In Audit mode, speculative kernel version heuristics are advisory and do not form actionable attack chains
		if vInfo.Software == "Kernel" && report.AuditMode {
			continue
		}
		for _, vul := range vInfo.Vulnerabilities {
			if vul.IsCritical {
				riskLevel := "100% CONFIRMED"
				if vul.PatchStatus == "likely_patched" {
					riskLevel = "POTENTIAL"
				}
				desc := fmt.Sprintf("%s. Kernel/Software version: %s.", vul.Description, vInfo.Version)
				if vul.ContainerNote != "" {
					desc += fmt.Sprintf(" [%s]", vul.ContainerNote)
				}
				results = append(results, ChainResult{
					Name:        fmt.Sprintf("High-Reliability LPE Vulnerability: %s (%s)", vul.CVE, vul.Name),
					RiskLevel:   riskLevel,
					Description: desc,
					Exploit:     vul.ExploitHint,
				})
			}
		}
	}
	return results
}

// ── CHAIN 32: Modprobe Kernel Module Hook & Target Hijack ────────────────
type ModprobeChain struct{}

func (c *ModprobeChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, m := range report.ModprobeResults {
		if !m.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Modprobe configuration vulnerability in '%s'", m.Path),
			RiskLevel:   m.RiskLevel,
			Description: m.Reason,
			Exploit:     m.ExploitHint,
			TargetPath:  m.Path,
		})
	}
	return results
}

// ── CHAIN 33: Exposed Cloud IMDS & Kubernetes Token Harvester ────────────
type CloudMetaChain struct{}

func (c *CloudMetaChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, cm := range report.CloudMetaResults {
		if !cm.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Exposed %s credential token / metadata endpoint", cm.Provider),
			RiskLevel:   cm.RiskLevel,
			Description: cm.Reason,
			Exploit:     cm.ExploitHint,
			TargetPath:  cm.Path,
		})
	}
	return results
}

// ── CHAIN 42: Snap/Flatpak SUID Helper Escape ───────────────
type SnapEscapeChain struct{}

func (c *SnapEscapeChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, snap := range report.SnapAudit {
		risk := "100% CONFIRMED"
		if !snap.IsDangerous {
			risk = "POTENTIAL"
		}
		name := fmt.Sprintf("Snap Confinement Bypass: %s", snap.Binary)
		if snap.CVE != "" {
			if snap.IsDangerous {
				name = fmt.Sprintf("Snapd SUID Privilege Escalation: %s (%s)", snap.Binary, snap.CVE)
			} else {
				name = fmt.Sprintf("Flatpak Portal Sandbox Escape: %s (%s)", snap.Binary, snap.CVE)
			}
		}
		results = append(results, ChainResult{
			Name:        name,
			RiskLevel:   risk,
			Description: snap.Reason,
			Exploit:     snap.ExploitHint,
			TargetPath:  snap.Path,
			TriggerType: "⚡ INSTANT",
			MitreID:     "T1548.001",
		})
	}
	return results
}

// ── CHAIN 47: Unprivileged User Namespace Kernel LPE Prerequisite ──
type SysctlKernelExploitChain struct{}

func (c *SysctlKernelExploitChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	hasUserNS := false
	for _, sc := range report.SysctlResults {
		if sc.Key == "kernel.unprivileged_userns_clone" && sc.CurrentValue == "1" {
			hasUserNS = true
			break
		}
	}
	if !hasUserNS {
		for _, sub := range report.SubUIDResults {
			if sub.IsDangerous && (sub.Type == "userns_unprivileged_enabled" || sub.Type == "sysctl") {
				hasUserNS = true
				break
			}
		}
	}
	if !hasUserNS {
		return results
	}

	for _, vInfo := range report.Vulnerabilities {
		if !vInfo.IsDangerous {
			continue
		}
		for _, vul := range vInfo.Vulnerabilities {
			lower := strings.ToLower(vul.Name + " " + vul.Description + " " + vul.CVE)
			if strings.Contains(lower, "namespace") || strings.Contains(lower, "overlayfs") || strings.Contains(lower, "gameover") || strings.Contains(lower, "dirty cred") || strings.Contains(lower, "cve-2022-25636") || strings.Contains(lower, "cve-2023-0386") {
				results = append(results, ChainResult{
					Name:        fmt.Sprintf("Kernel Namespace LPE Actionable: %s (%s)", vul.CVE, vul.Name),
					RiskLevel:   "100% CONFIRMED",
					Description: fmt.Sprintf("Kernel vulnerability %s is verified actionable because kernel.unprivileged_userns_clone=1 permits unprivileged namespace creation required for exploitation.", vul.CVE),
					Exploit:     vul.ExploitHint,
					TriggerType: "⚡ INSTANT",
					MitreID:     "T1068",
				})
			}
		}
	}
	return results
}

// ── CHAIN 48: SubUID / SubGID User Namespace Mapping ────────
type SubUIDNamespaceChain struct{}

func (c *SubUIDNamespaceChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, sub := range report.SubUIDResults {
		if sub.IsDangerous && (sub.Type == "userns_unprivileged_enabled" || sub.Type == "sysctl" || strings.Contains(sub.Type, "subuid") || strings.Contains(sub.Type, "subgid")) {
			name := "Unprivileged User Namespace Clone Enabled"
			if strings.Contains(sub.Type, "subuid") || strings.Contains(sub.Type, "subgid") {
				name = fmt.Sprintf("SubUID/SubGID User Namespace Mapping: %s", sub.TargetUser)
			}
			exploit := sub.ExploitHint
			if exploit == "" {
				exploit = "unshare -U -m -r"
			}
			results = append(results, ChainResult{
				Name:        name,
				RiskLevel:   "POTENTIAL",
				Description: sub.Reason,
				Exploit:     exploit,
				TriggerType: "⚡ INSTANT",
				MitreID:     "T1068",
			})
		}
	}
	return results
}
