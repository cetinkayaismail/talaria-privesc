package core

import (
	"fmt"
	"path/filepath"
	"strings"
	"talaria/models"
)

type Node struct {
	ID   string
	Type string // "User", "File", "Group", "Goal", "Command"
}

type Edge struct {
	From        *Node
	To          *Node
	Description string // Action description
	Weight      int    // Risk/priority weight for path scoring
}

type Graph struct {
	Nodes map[string]*Node
	Edges map[string][]Edge
}

func NewGraph() *Graph {
	return &Graph{
		Nodes: make(map[string]*Node),
		Edges: make(map[string][]Edge),
	}
}

func (g *Graph) AddNode(id string, nodeType string) *Node {
	if n, exists := g.Nodes[id]; exists {
		return n
	}
	n := &Node{ID: id, Type: nodeType}
	g.Nodes[id] = n
	return n
}

// AddEdgeWeight adds a weighted edge to the graph (#8).
// Automatically creates missing nodes with a generic type.
func (g *Graph) AddEdgeWeight(fromID, toID, desc string, weight int) {
	fromNode := g.AddNode(fromID, "auto")
	toNode := g.AddNode(toID, "auto")
	g.Edges[fromID] = append(g.Edges[fromID], Edge{From: fromNode, To: toNode, Description: desc, Weight: weight})
}

func addWritableAndFilePermEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 1. Map Writable Files
	for _, w := range report.Writeable {
		fileID := fmt.Sprintf("file:%s", w.Path)
		g.AddNode(fileID, "File")
		weight := 5
		if w.RiskLevel == "CRITICAL" {
			weight = 10
		}
		g.AddEdgeWeight(currentUser, fileID, "Can write to", weight)
	}

	// 10. Map File Permissions
	for _, fp := range report.FilePermissions {
		if !fp.IsDangerous {
			continue
		}
		fileID := fmt.Sprintf("file:%s", fp.Path)
		g.AddNode(fileID, "File")
		if fp.Path == "/etc/passwd" && (fp.IsWorldWritable || fp.IsGroupWritable) {
			g.AddEdgeWeight(currentUser, fileID, "Can write to /etc/passwd", 10)
			g.AddEdgeWeight(fileID, "goal:root", "Writable passwd allows adding privileged user", 10)
		} else if fp.Path == "/etc/shadow" {
			if fp.IsWorldWritable || fp.IsGroupWritable {
				g.AddEdgeWeight(currentUser, fileID, "Can write to /etc/shadow", 10)
				g.AddEdgeWeight(fileID, "goal:root", "Writable shadow allows changing root password", 10)
			} else if fp.IsWorldReadable || fp.Permissions == "readable" {
				g.AddEdgeWeight(currentUser, fileID, "Can read /etc/shadow", 8)
				g.AddEdgeWeight(fileID, "goal:shadow", "Readable shadow allows cracking password hashes", 10)
			}
		} else if fp.Path == "/etc/sudoers" && (fp.IsWorldWritable || fp.IsGroupWritable) {
			g.AddEdgeWeight(currentUser, fileID, "Can write to /etc/sudoers", 10)
			g.AddEdgeWeight(fileID, "goal:root", "Writable sudoers allows arbitrary NOPASSWD privileges", 10)
		} else if strings.HasPrefix(fp.Path, "/etc/sudoers.d/") && (fp.IsWorldWritable || fp.IsGroupWritable) {
			g.AddEdgeWeight(currentUser, fileID, fmt.Sprintf("Can write to sudoers drop-in %s", fp.Path), 10)
			g.AddEdgeWeight(fileID, "goal:root", "Writable sudoers drop-in allows adding root privileges", 10)
		} else if strings.HasPrefix(fp.Path, "/etc/ld.so.conf") && (fp.IsWorldWritable || fp.IsGroupWritable) {
			g.AddEdgeWeight(currentUser, fileID, fmt.Sprintf("Can write to library loader config %s", fp.Path), 9)
			g.AddEdgeWeight(fileID, "goal:root", "Writable ld.so.conf allows library injection", 10)
		} else if strings.HasPrefix(fp.Path, "/etc/logrotate.d/") && (fp.IsWorldWritable || fp.IsGroupWritable) {
			g.AddEdgeWeight(currentUser, fileID, fmt.Sprintf("Can write to logrotate config %s", fp.Path), 8)
			g.AddEdgeWeight(fileID, "goal:root", "Writable logrotate allows privilege escalation via postrotate commands", 9)
		}
	}
}

func addMountAndFstabEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 19. Map Shared Memory & Temp Mount Flags
	for _, m := range report.MountResults {
		if !m.IsDangerous {
			continue
		}
		mntID := fmt.Sprintf("mount:%s", m.MountPoint)
		g.AddNode(mntID, "File")
		g.AddEdgeWeight(currentUser, mntID, fmt.Sprintf("Can write to executable temp mount %s (missing %s)", m.MountPoint, m.MissingFlag), 6)
		g.AddEdgeWeight(mntID, "goal:root", fmt.Sprintf("Executable mount %s permits binary payload execution", m.MountPoint), 7)
	}

	// 34. Map Insecure Fstab Mounts
	for _, fs := range report.Fstab {
		if !fs.IsDangerous {
			continue
		}
		fsID := fmt.Sprintf("mount:%s", fs.MountPoint)
		g.AddNode(fsID, "Mount")
		g.AddEdgeWeight(currentUser, fsID, fmt.Sprintf("Insecure fstab mount %s", fs.MountPoint), 9)
		g.AddEdgeWeight(fsID, "goal:root", "User mount without nosuid permits mounting crafted SUID root binary", 9)
	}

	// 39. Map Insecure Shared Memory & Tempfs SUID Delivery
	for _, m := range report.MountResults {
		if !m.IsDangerous {
			continue
		}
		mID := fmt.Sprintf("mount:%s", m.MountPoint)
		g.AddNode(mID, "Mount")
		g.AddEdgeWeight(currentUser, mID, fmt.Sprintf("Insecure mount %s missing %s", m.MountPoint, m.MissingFlag), 8)
		g.AddEdgeWeight(mID, "goal:root", fmt.Sprintf("Mount %s without %s allows SUID binary delivery and execution", m.MountPoint, m.MissingFlag), 9)
	}
}

func addNfsGitHookAndExploitEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 12. Map NFS Exports with no_root_squash
	for _, nfs := range report.NFSExports {
		if nfs.IsDangerous && nfs.HasNoRootSquash {
			nfsID := fmt.Sprintf("file:%s", nfs.Path)
			g.AddNode(nfsID, "File")
			weight := 8
			desc := fmt.Sprintf("Can access NFS export %s", nfs.Path)
			if nfs.IsWritable {
				weight = 10
				desc = fmt.Sprintf("Can write to NFS export %s", nfs.Path)
			}
			g.AddEdgeWeight(currentUser, nfsID, desc, weight)
			g.AddEdgeWeight(nfsID, "goal:root", "NFS export has no_root_squash (upload SUID binary)", 10)
		}
	}

	// 36. Map Shared Git Hook Injections
	for _, gh := range report.GitHooks {
		if !gh.IsDangerous {
			continue
		}
		ghID := fmt.Sprintf("file:%s", gh.HookPath)
		g.AddNode(ghID, "File")
		g.AddEdgeWeight(currentUser, ghID, fmt.Sprintf("Can inject Git hook in shared repo %s", gh.RepoPath), 9)
		g.AddEdgeWeight(ghID, "goal:root", "Git hook executes as privileged repository owner during git operations", 9)
	}

	// 50. Map File Permissions Exploit
	for _, f := range report.FilePermsExploit {
		if !f.IsDangerous {
			continue
		}
		fID := fmt.Sprintf("exploit:%s", f.Path)
		g.AddNode(fID, "Exploit")
		g.AddEdgeWeight(currentUser, fID, fmt.Sprintf("Relative binary/script hijack: %s", f.Path), 9)
		g.AddEdgeWeight(fID, "goal:root", "Execution of hijacked binary path yields root", 10)
	}
}

func addFilesystemEdges(g *Graph, report *models.ScanReport, currentUser string) {
	addWritableAndFilePermEdges(g, report, currentUser)
	addMountAndFstabEdges(g, report, currentUser)
	addNfsGitHookAndExploitEdges(g, report, currentUser)
}

func addScheduledEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 2. Map CronJobs
	for _, cron := range report.CronJobs {
		// Identify user goals from cronjob owners
		targetUser := cron.Owner
		if targetUser == "" || targetUser == report.TargetUser {
			continue
		}

		userGoal := fmt.Sprintf("goal:user:%s", targetUser)
		if targetUser == "root" || targetUser == "0" {
			userGoal = "goal:root"
		}

		for _, w := range report.Writeable {
			if resolveCommandPath(cron.Command, w.Path) {
				fileID := fmt.Sprintf("file:%s", w.Path)
				g.AddNode(fileID, "File")
				g.AddEdgeWeight(fileID, userGoal, fmt.Sprintf("Executed by %s CronJob: %s", targetUser, cron.Command), 10)
			}
		}
	}

	// 22. Map Cron & Timer Directory Permission Drift
	for _, cd := range report.CronDirResults {
		if !cd.IsDangerous {
			continue
		}
		cdID := fmt.Sprintf("file:%s", cd.Path)
		g.AddNode(cdID, "File")
		g.AddEdgeWeight(currentUser, cdID, fmt.Sprintf("Can write to system task directory %s", cd.Path), 10)
		g.AddEdgeWeight(cdID, "goal:root", "Cron/task directory writability permits arbitrary root payload creation", 10)
	}

	// 33. Map at Daemon Scheduled Jobs
	for _, at := range report.AtJobs {
		if !at.IsDangerous {
			continue
		}
		atID := fmt.Sprintf("file:%s", at.Path)
		g.AddNode(atID, "File")
		g.AddEdgeWeight(currentUser, atID, fmt.Sprintf("Can modify at job / spool path %s", at.Path), 10)
		g.AddEdgeWeight(atID, "goal:root", "at daemon job tampering grants scheduled root execution", 10)
	}

	// 44. Map Systemd Timers
	for _, t := range report.SystemdTimers {
		if !t.IsDangerous {
			continue
		}
		timerID := fmt.Sprintf("timer:%s", t.Path)
		g.AddNode(timerID, "Timer")
		g.AddEdgeWeight(currentUser, timerID, fmt.Sprintf("Writable systemd timer/service: %s", t.ServiceName), 9)
		g.AddEdgeWeight(timerID, "goal:root", "Systemd timer executes modified service unit as root", 10)
	}

	// 45. Map Writable Logrotate Entries
	for _, l := range report.Logrotate {
		if !l.IsWritable && len(l.PostrotatePaths) == 0 && l.RiskLevel != "CRITICAL" {
			continue
		}
		logID := fmt.Sprintf("logrotate:%s", l.ConfigPath)
		g.AddNode(logID, "Logrotate")
		g.AddEdgeWeight(currentUser, logID, fmt.Sprintf("Writable logrotate entry: %s", l.ConfigPath), 9)
		g.AddEdgeWeight(logID, "goal:root", "Logrotate daily/hourly execution triggers arbitrary command execution as root", 9)
	}
}

func addSudoPrivilegeEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 3. Map Sudo Privileges
	for _, sudo := range report.SudoPrivileges {
		if sudo.NoPassword {
			targetUser := sudo.RunAs
			userGoal := fmt.Sprintf("goal:user:%s", targetUser)
			if strings.Contains(targetUser, "root") || targetUser == "0" {
				userGoal = "goal:root"
			}

			if strings.Contains(sudo.Command, "ALL") {
				if targetUser != report.TargetUser {
					g.AddEdgeWeight(currentUser, userGoal, fmt.Sprintf("NOPASSWD sudo ALL as %s", targetUser), 9)
				}
			} else {
				cmdID := fmt.Sprintf("cmd:%s", sudo.Command)
				g.AddNode(cmdID, "Command")
				if targetUser != report.TargetUser {
					g.AddEdgeWeight(currentUser, cmdID, fmt.Sprintf("NOPASSWD sudo as %s", targetUser), 7)
				}
				for _, w := range report.Writeable {
					if resolveCommandPath(sudo.Command, w.Path) {
						fileID := fmt.Sprintf("file:%s", w.Path)
						g.AddEdgeWeight(cmdID, fileID, "Executes writable file", 8)
						g.AddEdgeWeight(fileID, userGoal, fmt.Sprintf("Results in %s execution", targetUser), 10)
					}
				}
			}
		}
	}

	// 31. Map Sudoers Drop-In Configurations
	for _, s := range report.SudoersDropin {
		if !s.IsDangerous {
			continue
		}
		sID := fmt.Sprintf("file:%s", s.Path)
		g.AddNode(sID, "File")
		g.AddEdgeWeight(currentUser, sID, fmt.Sprintf("Can write to sudoers drop-in %s", s.Path), 10)
		g.AddEdgeWeight(sID, "goal:root", "Writable sudoers drop-in grants arbitrary NOPASSWD root privileges", 10)
	}

	// 38. Map Active Sudo Tokens & TTY Injection Hijack
	for _, tok := range report.SudoTokens {
		if !tok.IsDangerous {
			continue
		}
		tokID := fmt.Sprintf("token:%s", tok.Vector)
		if tok.Path != "" {
			tokID = fmt.Sprintf("token:%s", tok.Path)
		}
		g.AddNode(tokID, "Credential")
		g.AddEdgeWeight(currentUser, tokID, fmt.Sprintf("Active sudo credential or TTY injection: %s", tok.Vector), 9)
		g.AddEdgeWeight(tokID, "goal:root", "Active sudo session ticket allows passwordless root command execution", 10)
	}
}

func addAuthPolicyEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 13. Map Polkit Rules
	for _, pk := range report.PolkitRules {
		if !pk.IsDangerous {
			continue
		}
		ruleID := fmt.Sprintf("file:%s", pk.FilePath)
		g.AddNode(ruleID, "File")
		g.AddEdgeWeight(currentUser, ruleID, fmt.Sprintf("Subject to custom Polkit rule in %s", pk.FilePath), 9)
		g.AddEdgeWeight(ruleID, "goal:root", fmt.Sprintf("Rule grants passwordless authorization for %s", pk.Action), 10)
	}

	// 14. Map PAM Misconfigurations & Writable Modules
	for _, pam := range report.PAMResults {
		if !pam.IsDangerous {
			continue
		}
		pamID := fmt.Sprintf("file:%s", pam.Path)
		g.AddNode(pamID, "File")
		g.AddEdgeWeight(currentUser, pamID, fmt.Sprintf("Can access writable PAM asset %s (%s)", pam.Path, pam.Type), 9)
		g.AddEdgeWeight(pamID, "goal:root", fmt.Sprintf("PAM %s permits authentication bypass / root code execution", pam.Type), 10)
	}
}

func addSudoAndAuthPolicyEdges(g *Graph, report *models.ScanReport, currentUser string) {
	addSudoPrivilegeEdges(g, report, currentUser)
	addAuthPolicyEdges(g, report, currentUser)
}

func addBinaryAndCapabilityEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 6. Map PATH hijack + SUID cross-chain (#1)
	for _, ph := range report.PATHHijack {
		if ph.IsDangerous && ph.IsWriteable {
			pathID := fmt.Sprintf("path:%s", ph.Directory)
			g.AddNode(pathID, "File")
			g.AddEdgeWeight(currentUser, pathID, "Writable PATH entry", 6)
			for _, suid := range report.SUID {
				if suid.IsDangerous && !strings.HasPrefix(suid.Path, "/snap") {
					suidID := fmt.Sprintf("suid:%s", suid.Path)
					g.AddNode(suidID, "File")
					g.AddEdgeWeight(pathID, suidID, "Writable PATH can hijack SUID script", 9)
					g.AddEdgeWeight(suidID, "goal:root", "SUID binary provides root", 10)
				}
			}
		}
	}

	// 11. Map Capabilities
	for _, capResult := range report.Capabilities {
		if !capResult.IsDangerous {
			continue
		}
		capID := fmt.Sprintf("file:%s", capResult.Path)
		g.AddNode(capID, "File")
		capsLower := strings.ToLower(capResult.Capabilities)
		if strings.Contains(capsLower, "cap_setuid") || strings.Contains(capsLower, "cap_sys_admin") || strings.Contains(capsLower, "cap_dac_override") {
			g.AddEdgeWeight(currentUser, capID, fmt.Sprintf("Can execute capability binary %s", capResult.Path), 9)
			g.AddEdgeWeight(capID, "goal:root", fmt.Sprintf("Binary has %s", capResult.Capabilities), 10)
		} else if strings.Contains(capsLower, "cap_dac_read_search") {
			g.AddEdgeWeight(currentUser, capID, fmt.Sprintf("Can execute capability binary %s", capResult.Path), 8)
			g.AddEdgeWeight(capID, "goal:shadow", fmt.Sprintf("Binary has %s (bypass file read checks)", capResult.Capabilities), 9)
		}
	}

	// 35. Map Snap/Flatpak SUID Helpers
	for _, snap := range report.SnapAudit {
		if !snap.IsDangerous {
			continue
		}
		snapID := fmt.Sprintf("binary:%s", snap.Path)
		g.AddNode(snapID, "Binary")
		g.AddEdgeWeight(currentUser, snapID, fmt.Sprintf("Vulnerable SUID helper %s (%s)", snap.Binary, snap.CVE), 10)
		g.AddEdgeWeight(snapID, "goal:root", "Exploiting vulnerable snapd/flatpak SUID binary yields root", 10)
	}

	// 43. Map Dangerous SGID Binaries
	for _, sg := range report.SGID {
		if !sg.IsDangerous {
			continue
		}
		sgID := fmt.Sprintf("sgid:%s", sg.Path)
		g.AddNode(sgID, "Binary")
		g.AddEdgeWeight(currentUser, sgID, fmt.Sprintf("SGID binary %s", sg.Path), 8)
		if strings.Contains(strings.ToLower(sg.OwnerGroup), "shadow") {
			g.AddEdgeWeight(sgID, "goal:shadow", "SGID shadow binary allows cracking password hashes", 8)
		} else if strings.Contains(strings.ToLower(sg.OwnerGroup), "disk") {
			g.AddEdgeWeight(sgID, "goal:root", "SGID disk binary allows raw block device write", 9)
		} else {
			g.AddEdgeWeight(sgID, "goal:root", fmt.Sprintf("SGID binary executes with group %s permissions", sg.OwnerGroup), 7)
		}
	}
}

func addLibraryAndRuntimePrivilegeEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 20. Map Dynamic ELF RPATH / RUNPATH Vectors
	for _, r := range report.ELFRPathResults {
		if !r.IsDangerous {
			continue
		}
		elfID := fmt.Sprintf("file:%s", r.Path)
		g.AddNode(elfID, "File")
		g.AddEdgeWeight(currentUser, elfID, fmt.Sprintf("Can hijack SUID binary %s via %s %s", r.Path, r.TagType, r.Value), 9)
		g.AddEdgeWeight(elfID, "goal:root", "Shared library hijacking on SUID binary yields root", 10)
	}

	// 25. Map Dynamic Linker & NSS Configuration Flaws
	for _, r := range report.LDNSSResults {
		if !r.IsDangerous {
			continue
		}
		ldID := fmt.Sprintf("file:%s", r.Path)
		g.AddNode(ldID, "File")
		g.AddEdgeWeight(currentUser, ldID, fmt.Sprintf("Can write to dynamic linker / NSS path %s", r.Path), 10)
		g.AddEdgeWeight(ldID, "goal:root", "Shared library injection into dynamic linker yields root execution", 10)
	}

	// 28. Map VirtualEnv & Wrapper Executables
	for _, vw := range report.VenvWrapResults {
		if !vw.IsDangerous {
			continue
		}
		vwID := fmt.Sprintf("file:%s", vw.Path)
		g.AddNode(vwID, "File")
		g.AddEdgeWeight(currentUser, vwID, fmt.Sprintf("Can write to %s %s", vw.TargetType, vw.Path), 9)
		g.AddEdgeWeight(vwID, "goal:root", "Execution of poisoned package or wrapper by root grants root", 10)
	}

	// 29. Map Wildcard Injections
	for _, w := range report.Wildcards {
		if !w.IsDangerous {
			continue
		}
		wID := fmt.Sprintf("cmd:wildcard:%s:%s", w.VulnerableCmd, w.SourceFile)
		g.AddNode(wID, "Command")
		weight := 7
		desc := fmt.Sprintf("Wildcard expansion on %s in %s", w.VulnerableCmd, w.SourceFile)
		if w.IsWritableDir {
			weight = 10
			desc = fmt.Sprintf("Can plant wildcard files in writable dir %s for %s", w.WorkingDir, w.VulnerableCmd)
		}
		g.AddEdgeWeight(currentUser, wID, desc, weight)
		g.AddEdgeWeight(wID, "goal:root", fmt.Sprintf("Wildcard injection in %s executes arbitrary commands as root", w.VulnerableCmd), weight)
	}

	// 30. Map Python Library Hijacking Vectors
	for _, ph := range report.PythonHijack {
		if !ph.IsDangerous {
			continue
		}
		phID := fmt.Sprintf("file:%s", ph.Path)
		g.AddNode(phID, "File")
		weight := 8
		if ph.Type == "Writable Script Directory" {
			weight = 10
		}
		g.AddEdgeWeight(currentUser, phID, fmt.Sprintf("Can plant hijacking module in %s (%s)", ph.Path, ph.Type), weight)
		g.AddEdgeWeight(phID, "goal:root", "Python module hijacking yields arbitrary root code execution", weight)
	}
}

func addPrivilegeEdges(g *Graph, report *models.ScanReport, currentUser string) {
	addSudoAndAuthPolicyEdges(g, report, currentUser)
	addBinaryAndCapabilityEdges(g, report, currentUser)
	addLibraryAndRuntimePrivilegeEdges(g, report, currentUser)
}

func addSystemdAndDaemonServiceEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 7. Map writable .service files to root goal (#3)
	for _, w := range report.Writeable {
		if strings.Contains(w.Type, "Systemd Service") || strings.Contains(w.Type, "Systemd Generator") {
			fileID := fmt.Sprintf("file:%s", w.Path)
			g.AddEdgeWeight(fileID, "goal:root", "Writable systemd unit — root execution on restart", 10)
		}
	}

	// 15. Map Systemd EnvironmentFile Results
	for _, ef := range report.EnvFileResults {
		if !ef.IsWritable {
			continue
		}
		envID := fmt.Sprintf("file:%s", ef.EnvFilePath)
		g.AddNode(envID, "File")
		g.AddEdgeWeight(currentUser, envID, fmt.Sprintf("Can write to Systemd EnvironmentFile %s", ef.EnvFilePath), 9)
		g.AddEdgeWeight(envID, "goal:root", fmt.Sprintf("Service %s executes %s payload as root on restart", ef.ServiceName, ef.InjectionType), 10)
	}

	// 17. Map Systemd Unit Overrides
	for _, ov := range report.SystemdOverrides {
		if !ov.IsDangerous {
			continue
		}
		ovID := fmt.Sprintf("file:%s", ov.Path)
		g.AddNode(ovID, "File")
		g.AddEdgeWeight(currentUser, ovID, fmt.Sprintf("Can access Systemd override %s (%s)", ov.Path, ov.Type), 9)
		g.AddEdgeWeight(ovID, "goal:root", fmt.Sprintf("Systemd override for service %s grants root code execution", ov.ServiceName), 10)
	}

	// Map systemd-tmpfiles drop-ins & configurations
	for _, tf := range report.TmpfilesD {
		if !tf.IsDangerous {
			continue
		}
		tfID := fmt.Sprintf("tmpfile:%s", tf.Path)
		g.AddNode(tfID, "File")
		g.AddEdgeWeight(currentUser, tfID, fmt.Sprintf("Can abuse systemd-tmpfiles (%s)", tf.Type), 8)
		g.AddEdgeWeight(tfID, "goal:root", "systemd-tmpfiles executes as root creating or modifying system files", 9)
	}

	// 37. Map Xinetd Service Hijacking
	for _, x := range report.Xinetd {
		if !x.IsDangerous {
			continue
		}
		xID := fmt.Sprintf("file:%s", x.ConfigFile)
		g.AddNode(xID, "File")
		g.AddEdgeWeight(currentUser, xID, fmt.Sprintf("Can hijack xinetd service %s", x.ServiceName), 10)
		g.AddEdgeWeight(xID, "goal:root", "Writable xinetd service configuration executes arbitrary command as root", 10)
	}

	// 46. Map D-Bus Policy Bypasses
	for _, d := range report.DBusPolicy {
		if !d.IsDangerous {
			continue
		}
		dbusID := fmt.Sprintf("dbus:%s", d.ServiceName)
		g.AddNode(dbusID, "DBus")
		g.AddEdgeWeight(currentUser, dbusID, fmt.Sprintf("Unauthenticated D-Bus service: %s", d.ServiceName), 9)
		g.AddEdgeWeight(dbusID, "goal:root", "Invoking privileged D-Bus method enables root code execution", 9)
	}
}

func addContainerAndSocketEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 5. Map Sockets (Docker socket)
	for _, sock := range report.Sockets {
		if strings.Contains(sock.Service, "docker") && sock.IsDangerous {
			sockID := "sock:docker.sock"
			g.AddNode(sockID, "File")
			g.AddEdgeWeight(currentUser, sockID, "Can access Docker socket", 9)
			g.AddEdgeWeight(sockID, "goal:root", "Docker socket provides trivial root access", 10)
		}
	}
	for _, ds := range report.DockerSockets {
		if ds.IsDangerous {
			sockID := fmt.Sprintf("sock:%s", filepath.Base(ds.Path))
			g.AddNode(sockID, "File")
			g.AddEdgeWeight(currentUser, sockID, "Can access host container daemon socket", 9)
			g.AddEdgeWeight(sockID, "goal:root", "Container socket provides trivial root access", 10)
		}
	}

	// 18. Map SubUID / Unprivileged User Namespaces
	for _, sub := range report.SubUIDResults {
		if !sub.IsDangerous {
			continue
		}
		subID := fmt.Sprintf("subuid:%s", sub.Type)
		g.AddNode(subID, "File")
		g.AddEdgeWeight(currentUser, subID, fmt.Sprintf("Has %s (%s)", sub.Type, sub.TargetUser), 6)
		g.AddEdgeWeight(subID, "goal:root", "User namespace creation enables unprivileged container root mapping", 7)
	}

	// 40. Map Unprivileged User Namespaces & SubUID
	for _, sub := range report.SubUIDResults {
		if !sub.IsDangerous {
			continue
		}
		subID := fmt.Sprintf("userns:%s", sub.Type)
		g.AddNode(subID, "Capability")
		g.AddEdgeWeight(currentUser, subID, fmt.Sprintf("Unprivileged user namespace capability (%s)", sub.Reason), 8)
		g.AddEdgeWeight(subID, "goal:root", "User namespace creation enables container escape & kernel LPE exploits", 9)
	}

	// 42. Map Container Escape Vectors
	for _, c := range report.ContainerEscape {
		if !c.IsDangerous {
			continue
		}
		escID := fmt.Sprintf("container:%s", c.Vector)
		g.AddNode(escID, "Container")
		g.AddEdgeWeight(currentUser, escID, fmt.Sprintf("Container breakout vector: %s", c.Reason), 9)
		g.AddEdgeWeight(escID, "goal:root", "Container escape yields host root execution", 10)
	}
}

func addPackageAndDriverEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 21. Map Udev Event Rules & Execution Targets
	for _, u := range report.UdevResults {
		if !u.IsDangerous {
			continue
		}
		udevID := fmt.Sprintf("file:%s", u.Path)
		g.AddNode(udevID, "File")
		g.AddEdgeWeight(currentUser, udevID, fmt.Sprintf("Can write to udev rule / target %s (%s)", u.Path, u.Directive), 10)
		g.AddEdgeWeight(udevID, "goal:root", "Udev event rule execution grants root code execution on device events", 10)
	}

	// 24. Map Package Manager Hooks & Repository Configurations
	for _, pkg := range report.Packages {
		if !pkg.IsDangerous {
			continue
		}
		pkgID := fmt.Sprintf("file:%s", pkg.Path)
		if pkg.Path == "" {
			pkgID = fmt.Sprintf("pkg:%s", pkg.Name)
		}
		g.AddNode(pkgID, "File")
		weight := 7
		if pkg.IsHookDir {
			weight = 10
		}
		g.AddEdgeWeight(currentUser, pkgID, fmt.Sprintf("Can write to package manager %s configuration/hook (%s)", pkg.Name, pkg.Path), weight)
		g.AddEdgeWeight(pkgID, "goal:root", fmt.Sprintf("Package manager %s executes arbitrary root commands on package events", pkg.Name), weight)
	}

	// 26. Map Modprobe Kernel Module Execution Hooks
	for _, m := range report.ModprobeResults {
		if !m.IsDangerous {
			continue
		}
		modID := fmt.Sprintf("file:%s", m.Path)
		g.AddNode(modID, "File")
		g.AddEdgeWeight(currentUser, modID, fmt.Sprintf("Can write to modprobe configuration / target %s", m.Path), 10)
		g.AddEdgeWeight(modID, "goal:root", "Kernel module loading executes arbitrary root commands", 10)
	}
}

func addKernelAndVulnerabilityEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 16. Map Kernel Sysctl Hardening Gaps
	// Sysctl deviations (e.g. fs.suid_dumpable, kernel.kptr_restrict) are defensive posture gaps / enablers,
	// not standalone execution paths to root. We map them as informational nodes reachable from currentUser
	// without a direct edge to goal:root, preventing false-positive attack paths in DFS synthesis.
	for _, sys := range report.SysctlResults {
		if !sys.IsDangerous {
			continue
		}
		sysID := fmt.Sprintf("sysctl:%s", sys.Key)
		g.AddNode(sysID, "File")
		g.AddEdgeWeight(currentUser, sysID, fmt.Sprintf("Unprotected sysctl %s = %s", sys.Key, sys.CurrentValue), 7)
	}

	// 41. Map High-Reliability Kernel & Software Vulnerabilities
	for _, v := range report.Vulnerabilities {
		if !v.IsDangerous {
			continue
		}
		for _, sub := range v.Vulnerabilities {
			if sub.PatchStatus == "likely_patched" {
				continue
			}
			if v.Software == "Kernel" && report.AuditMode {
				// In Audit mode, unverified kernel version heuristics do not construct speculative root edges
				continue
			}
			cveID := fmt.Sprintf("cve:%s", sub.Name)
			g.AddNode(cveID, "Vulnerability")
			g.AddEdgeWeight(currentUser, cveID, fmt.Sprintf("High-reliability exploit: %s (%s)", sub.Name, sub.Description), 9)
			g.AddEdgeWeight(cveID, "goal:root", fmt.Sprintf("Exploiting %s yields immediate root privileges", sub.Name), 10)
		}
	}

	// 49. Map Ptrace Memory Injection
	if report.PtraceScope != nil && report.PtraceScope.IsDangerous {
		ptID := "ptrace:scope0"
		g.AddNode(ptID, "Process")
		g.AddEdgeWeight(currentUser, ptID, "ptrace_scope=0 allows cross-process shellcode injection", 8)
		g.AddEdgeWeight(ptID, "goal:root", "Process injection into running root service", 9)
	}
}

func addServiceAndContainerEdges(g *Graph, report *models.ScanReport, currentUser string) {
	addSystemdAndDaemonServiceEdges(g, report, currentUser)
	addContainerAndSocketEdges(g, report, currentUser)
	addPackageAndDriverEdges(g, report, currentUser)
	addKernelAndVulnerabilityEdges(g, report, currentUser)
}

func addGroupAndSessionEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 4. Map Groups (e.g., Docker, LXD)
	for _, grp := range report.Groups {
		grpID := fmt.Sprintf("group:%s", grp.GroupName)
		g.AddNode(grpID, "Group")
		g.AddEdgeWeight(currentUser, grpID, "Member of group", 3)

		switch strings.ToLower(grp.GroupName) {
		case "docker":
			g.AddEdgeWeight(grpID, "goal:root", "Docker group provides trivial root access", 10)
		case "lxd":
			g.AddEdgeWeight(grpID, "goal:root", "LXD group provides trivial root access", 10)
		case "shadow":
			g.AddEdgeWeight(grpID, "goal:shadow", "Shadow group allows cracking passwords", 7)
		case "disk":
			g.AddEdgeWeight(grpID, "goal:root", "Disk group allows raw disk read/write", 8)
		}
	}

	// 8. Map tmux/screen session hijack to user goals (#4)
	for _, sh := range report.SessionHijack {
		if sh.IsDangerous {
			targetUser := sh.TargetUser
			if targetUser == report.TargetUser {
				continue
			}

			userGoal := fmt.Sprintf("goal:user:%s", targetUser)
			if strings.Contains(targetUser, "root") || targetUser == "0" {
				userGoal = "goal:root"
			}

			sessionID := fmt.Sprintf("session:%s", sh.Path)
			g.AddNode(sessionID, "File")
			g.AddEdgeWeight(currentUser, sessionID, "Can hijack terminal session", 8)
			g.AddEdgeWeight(sessionID, userGoal, fmt.Sprintf("%s session hijack", targetUser), 10)
		}
	}

	// 48. Map X11 Session Hijack
	for _, x := range report.XAuthority {
		if !x.IsDangerous {
			continue
		}
		xID := fmt.Sprintf("x11:%s", x.TargetUser)
		g.AddNode(xID, "Session")
		g.AddEdgeWeight(currentUser, xID, fmt.Sprintf("Readable .Xauthority for user %s", x.TargetUser), 8)
		g.AddEdgeWeight(xID, "goal:root", "X11 session hijacking enables keystroke injection and command execution as target user", 9)
	}
}

func addCredentialAndSecretEdges(g *Graph, report *models.ScanReport, currentUser string) {
	// 9. Map SSH Keys to user goals
	for _, key := range report.SSHKeys {
		if key.IsDangerous && key.TargetUser != report.TargetUser {
			targetUser := key.TargetUser
			userGoal := fmt.Sprintf("goal:user:%s", targetUser)
			if strings.Contains(targetUser, "root") || targetUser == "0" {
				userGoal = "goal:root"
			}

			keyID := fmt.Sprintf("file:%s", key.Path)
			g.AddNode(keyID, "File")
			g.AddEdgeWeight(currentUser, keyID, fmt.Sprintf("Can access %s for %s", key.Type, targetUser), 8)
			g.AddEdgeWeight(keyID, userGoal, fmt.Sprintf("SSH access as %s", targetUser), 10)
		}
	}

	// 23. Map Exposed Process Environment Secrets
	for _, pe := range report.ProcEnvResults {
		if !pe.IsDangerous {
			continue
		}
		peID := fmt.Sprintf("procenv:%d:%s", pe.PID, pe.Key)
		g.AddNode(peID, "Credential")
		g.AddEdgeWeight(currentUser, peID, fmt.Sprintf("Exposed environment secret %s in process %s (PID %d)", pe.Key, pe.ProcessName, pe.PID), 8)
		g.AddEdgeWeight(peID, "goal:root", fmt.Sprintf("Plaintext secret %s in /proc/%d/environ allows authentication / escalation", pe.Key, pe.PID), 9)
	}

	// 27. Map Cloud & Kubernetes Credential Harvester
	for _, cm := range report.CloudMetaResults {
		if !cm.IsDangerous {
			continue
		}
		cmID := fmt.Sprintf("cloud:%s", cm.Provider)
		if cm.Path != "" {
			cmID = fmt.Sprintf("file:%s", cm.Path)
		}
		g.AddNode(cmID, "Credential")
		g.AddEdgeWeight(currentUser, cmID, fmt.Sprintf("Exposed %s credential token / metadata endpoint", cm.Provider), 9)
		g.AddEdgeWeight(cmID, "goal:root", fmt.Sprintf("%s credential allows cluster/infrastructure privilege takeover", cm.Provider), 9)
	}

	// 32. Map Root Shell Startup Script Poisoning
	for _, rc := range report.ShellRC {
		if !rc.IsDangerous {
			continue
		}
		rcID := fmt.Sprintf("file:%s", rc.Path)
		g.AddNode(rcID, "File")
		weight := 8
		if rc.RiskLevel == "CRITICAL" {
			weight = 10
		}
		g.AddEdgeWeight(currentUser, rcID, fmt.Sprintf("Can poison shell startup script %s", rc.Path), weight)
		g.AddEdgeWeight(rcID, "goal:root", "Shell initialization file poisoning executes commands on root session login", weight)
	}

	// 47. Map History & Sensitive Secrets
	for _, h := range report.HistorySecrets {
		if strings.EqualFold(h.RiskLevel, "CRITICAL") {
			histID := fmt.Sprintf("secret:history:%d", h.LineNumber)
			g.AddNode(histID, "Credential")
			g.AddEdgeWeight(currentUser, histID, fmt.Sprintf("Discovered credential in %s", h.HistoryFile), 9)
			g.AddEdgeWeight(histID, "goal:root", "Leaked root/sudo credential in shell history", 9)
		}
	}
	for _, s := range report.Secrets {
		if strings.EqualFold(s.RiskLevel, "CRITICAL") && (strings.Contains(s.Path, "id_rsa") || strings.Contains(s.Path, "root")) {
			secID := fmt.Sprintf("file:%s", s.Path)
			g.AddNode(secID, "Credential")
			g.AddEdgeWeight(currentUser, secID, fmt.Sprintf("Sensitive key or credential file: %s", s.Path), 9)
			g.AddEdgeWeight(secID, "goal:root", "Readable private key or admin credentials", 9)
		}
	}
}

func addCredentialAndGroupEdges(g *Graph, report *models.ScanReport, currentUser string) {
	addGroupAndSessionEdges(g, report, currentUser)
	addCredentialAndSecretEdges(g, report, currentUser)
}

// BuildIntelligenceGraph creates a lightweight graph from interesting scan report findings
func BuildIntelligenceGraph(report *models.ScanReport) *Graph {
	g := NewGraph()

	currentUser := fmt.Sprintf("user:%s", report.TargetUser)
	g.AddNode(currentUser, "User")
	g.AddNode("goal:root", "Goal")
	g.AddNode("goal:sudo", "Goal")
	g.AddNode("goal:shadow", "Goal")
	g.AddNode("goal:docker_group", "Goal")

	addFilesystemEdges(g, report, currentUser)
	addScheduledEdges(g, report, currentUser)
	addPrivilegeEdges(g, report, currentUser)
	addServiceAndContainerEdges(g, report, currentUser)
	addCredentialAndGroupEdges(g, report, currentUser)

	return g
}

// FindPathsAndBest executes a single depth-bounded DFS traversal that simultaneously
// discovers all valid paths to targetID and identifies the highest-weighted best path.
// This eliminates redundant graph traversals (OPT-05).
func (g *Graph) FindPathsAndBest(startID, targetID string, maxDepth int) ([][]Edge, []Edge) {
	if g.Nodes[startID] == nil || g.Nodes[targetID] == nil {
		return nil, nil
	}

	var allPaths [][]Edge
	var bestPath []Edge
	bestScore := -1

	var currentPath []Edge
	visited := make(map[string]bool)

	var dfs func(curr string, depth int, currentScore int)
	dfs = func(curr string, depth int, currentScore int) {
		if curr == targetID {
			pathCopy := make([]Edge, len(currentPath))
			copy(pathCopy, currentPath)
			allPaths = append(allPaths, pathCopy)

			if bestPath == nil || currentScore > bestScore {
				bestPathCopy := make([]Edge, len(currentPath))
				copy(bestPathCopy, currentPath)
				bestPath = bestPathCopy
				bestScore = currentScore
			}
			return
		}
		if depth >= maxDepth {
			return
		}

		visited[curr] = true
		for _, edge := range g.Edges[curr] {
			if !visited[edge.To.ID] {
				currentPath = append(currentPath, edge)
				dfs(edge.To.ID, depth+1, currentScore+edge.Weight)
				currentPath = currentPath[:len(currentPath)-1]
			}
		}
		visited[curr] = false
	}

	dfs(startID, 0, 0)
	return allPaths, bestPath
}
