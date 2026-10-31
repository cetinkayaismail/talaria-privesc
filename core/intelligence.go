package core

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"talaria/models"
	"talaria/scanners"
)

type ChainResult struct {
	Name        string
	Description string
	RiskLevel   string // e.g., "100% CONFIRMED", "POTENTIAL"
	Exploit     string
	TargetPath  string // The core binary/file associated with the chain to check for AppArmor
	TriggerType string // "⚡ INSTANT", "🔑 ON-LOGIN", "⏰ SCHEDULED"
	MitreID     string // e.g. "T1548.003"
}

type AttackChain interface {
	Evaluate(report *models.ScanReport) []ChainResult
}

var registeredChains []AttackChain

func init() {
	registeredChains = []AttackChain{
		&WritableScheduledChain{},
		&LDPreloadChain{},
		&LdSoPreloadChain{}, // (#2)
		&SGIDShadowChain{},
		&WritableSSHKeysChain{},
		&WritableSSHDirChain{},
		&PtraceRootChain{},
		&DockerSocketGroupChain{},
		&DockerContainerEscapeChain{},
		&WritablePATHSUIDChain{}, // (#1)
		&SessionHijackChain{},    // (#4)
		&WritableServiceChain{},  // (#3)
		&CriticalFilePermissionsChain{},
		&DangerousCapabilitiesChain{},
		&NfsNoRootSquashChain{},
		&PolkitDangerousRulesChain{},
		&SuidWritableLibChain{},       // E4: SUID + Writable Library Path chain
		&LogrotateRootChain{},         // E1: Logrotate → Root chain
		&EnvFileRootChain{},           // E2: Systemd EnvironmentFile → Root chain
		&PAMRootChain{},               // PAM Config / pam_exec / pam_env / .so hijack chain
		&XAuthoritySessionChain{},     // X11 Session Hijack chain
		&VulnerabilitiesKernelChain{}, // Kernel & Software CVE high reliability chain
		&ServiceBlankAuthChain{},      // Unauthenticated local network service chain
		&DBusPolicyRootChain{},        // D-Bus Policy bypass chain
		&FilePermExploitChain{},       // Binary relative PATH hijack chain
		&SystemdOverrideChain{},       // Systemd drop-in override chain
		&ELFRPathChain{},              // SUID dynamic RPATH/RUNPATH hijack chain
		&UdevRootChain{},              // Udev rule & event execution chain
		&CronDirRootChain{},           // Cron directory permission drift chain
		&ProcEnvTokenChain{},          // Process environment secret harvester chain
		&PackageHookChain{},           // Package manager drop-in & hook execution chain
		&LDNSSChain{},                 // Dynamic Linker & NSS library search chain
		&ModprobeChain{},              // Modprobe kernel module execution chain
		&CloudMetaChain{},             // Cloud IMDS & K8s ServiceAccount token chain
		&VenvWrapChain{},              // Python virtualenv & wrapper script chain
		&PasswordReuseChain{},         // E3: Cross-reference secret leakage against system accounts
		&WildcardInjectionChain{},     // Internal #4: Shell script wildcard argument injection chain
		&PythonHijackChain{},          // Internal #5: Python module search path & script dir hijack chain
		&SudoersDropinChain{},         // #1 Sudoers.d Drop-In Writability chain
		&ShellRCPoisonChain{},         // #2 Root Shell RC Poisoning chain
		&AtJobRootChain{},             // #3 at Daemon Job Injection chain
		&FstabMountChain{},            // #4 Fstab User-Mount & Missing Flag chain
		&SnapEscapeChain{},            // #5 Snap/Flatpak SUID Helper Escape chain
		&GitHookRootChain{},           // #6 Git Hook Injection on Shared Repos chain
		&XinetdRootChain{},            // #7 Xinetd Service Configuration Hijack chain
		&MotdProfiledChain{},          // #8 MOTD/Profile.d Login Execution chain
		&SudoTokenTTYChain{},          // #46 Active Sudo Token & TTY Injection Hijack chain
		&SysctlKernelExploitChain{},   // #47 User Namespace Kernel LPE Prerequisite chain
		&SubUIDNamespaceChain{},       // #48 SubUID / SubGID User Namespace Mapping chain
		&NfsLocalMountChain{},         // #49 NFS No-Root-Squash Local Mount chain
		&ShmSuidDeliveryChain{},       // #50 Insecure Shared Memory / Tempfs SUID Delivery chain
		&TmpfilesDropinChain{},        // #51 systemd-tmpfiles Drop-In & Directive Hijack chain
	}
}

func RunIntelligenceEngine(report *models.ScanReport) {
	PrintSectionHeader("Intelligence Engine: Cross-Reference Analysis")

	registered := evaluateRegisteredChains(report)
	graphResults := evaluateGraphPaths(report)

	all := make([]ChainResult, 0, len(registered)+len(graphResults))
	all = append(all, registered...)
	all = append(all, graphResults...)

	if len(all) == 0 {
		fmt.Printf("%s[+] No confirmed chained attack vectors found via cross-reference.%s\n", ColorGreen, ColorReset)
		return
	}

	deduped := deduplicateAndEnrichChains(all)
	renderChainResults(deduped)
}

func evaluateRegisteredChains(report *models.ScanReport) []ChainResult {
	if report == nil {
		return nil
	}
	chainResults := make([][]ChainResult, len(registeredChains))
	var chainWg sync.WaitGroup
	for i, chain := range registeredChains {
		chainWg.Add(1)
		go func(idx int, c AttackChain) {
			defer chainWg.Done()
			chainResults[idx] = c.Evaluate(report)
		}(i, chain)
	}
	chainWg.Wait()

	total := 0
	for _, res := range chainResults {
		total += len(res)
	}
	allResults := make([]ChainResult, 0, total)
	for _, res := range chainResults {
		allResults = append(allResults, res...)
	}
	return allResults
}

func evaluateGraphPaths(report *models.ScanReport) []ChainResult {
	if report == nil {
		return nil
	}
	graph := BuildIntelligenceGraph(report)
	startNode := fmt.Sprintf("user:%s", report.TargetUser)
	if _, ok := graph.Nodes[startNode]; !ok {
		return nil
	}

	goals := collectGraphGoals(graph)
	var allResults []ChainResult
	for _, goal := range goals {
		allResults = append(allResults, evaluateSingleGraphGoal(graph, startNode, goal)...)
	}
	return allResults
}

func collectGraphGoals(graph *Graph) []string {
	if graph == nil || len(graph.Nodes) == 0 {
		return nil
	}
	fixedGoals := []string{"goal:root", "goal:sudo", "goal:shadow", "goal:docker_group"}
	var goals []string
	for _, g := range fixedGoals {
		if _, ok := graph.Nodes[g]; ok {
			goals = append(goals, g)
		}
	}
	var userGoals []string
	for id := range graph.Nodes {
		if strings.HasPrefix(id, "goal:user:") {
			userGoals = append(userGoals, id)
		}
	}
	sort.Strings(userGoals)
	goals = append(goals, userGoals...)
	return goals
}

func collectTargetPaths(path []Edge) []string {
	var paths []string
	for _, edge := range path {
		if strings.HasPrefix(edge.To.ID, "file:") || strings.HasPrefix(edge.To.ID, "suid:") {
			p := strings.TrimPrefix(edge.To.ID, "file:")
			p = strings.TrimPrefix(p, "suid:")
			paths = append(paths, p)
		}
		if strings.HasPrefix(edge.From.ID, "file:") || strings.HasPrefix(edge.From.ID, "suid:") {
			p := strings.TrimPrefix(edge.From.ID, "file:")
			p = strings.TrimPrefix(p, "suid:")
			paths = append(paths, p)
		}
	}
	return paths
}

func isAnyPathBlocked(targetPaths []string) (bool, string) {
	for _, tp := range targetPaths {
		if tp == "" {
			continue
		}
		defenses := assessDefenses(tp)
		if defenses.AppArmorEnabled {
			return true, fmt.Sprintf(" [DEFENSE: %s is confined by AppArmor]", tp)
		}
	}
	return false, ""
}

func determineGraphPathRisk(goal string, targetPaths []string) (string, string) {
	riskLevel := "100% CONFIRMED"
	extraDesc := ""
	if strings.HasPrefix(goal, "goal:user:") {
		riskLevel = "LATERAL MOVEMENT CONFIRMED"
		extraDesc = "\n  [!] Tactical Advice: Once you have gained access as this user, run Talaria again to explore further paths."
	}
	if blocked, blockMsg := isAnyPathBlocked(targetPaths); blocked {
		riskLevel = "POTENTIAL - BLOCKED BY DEFENSE"
		extraDesc += blockMsg
	}
	return riskLevel, extraDesc
}

func edgePathKey(path []Edge) string {
	var sb strings.Builder
	for _, e := range path {
		sb.WriteString(e.From.ID)
		sb.WriteString(e.To.ID)
	}
	return sb.String()
}

func evaluateSingleGraphGoal(graph *Graph, startNode, goal string) []ChainResult {
	paths, bestPath := graph.FindPathsAndBest(startNode, goal, 5)
	bestPathKey := edgePathKey(bestPath)
	var results []ChainResult

	for _, path := range paths {
		if len(path) == 0 || edgePathKey(path) == bestPathKey {
			continue
		}
		desc := "Attack Path:\n"
		for i, edge := range path {
			desc += fmt.Sprintf("  %d. %s -> (%s) -> %s (weight:%d)\n", i+1, edge.From.ID, edge.Description, edge.To.ID, edge.Weight)
		}
		targetPaths := collectTargetPaths(path)
		goalName := strings.TrimPrefix(goal, "goal:")
		risk, extraDesc := determineGraphPathRisk(goal, targetPaths)
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Attack Graph: %s (%d steps) → %s", goalName, len(path), goalName),
			Description: desc + extraDesc,
			RiskLevel:   risk,
			TargetPath:  strings.Join(targetPaths, ","),
		})
	}

	if bestPath != nil {
		totalWeight := 0
		desc := "Best Attack Path:\n"
		for i, edge := range bestPath {
			totalWeight += edge.Weight
			desc += fmt.Sprintf("  %d. %s -> (%s) [weight:%d] -> %s\n", i+1, edge.From.ID, edge.Description, edge.Weight, edge.To.ID)
		}
		targetPaths := collectTargetPaths(bestPath)
		goalName := strings.TrimPrefix(goal, "goal:")
		risk, extraDesc := determineGraphPathRisk(goal, targetPaths)
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Best Attack Graph: %s (%d steps, score=%d) → %s", goalName, len(bestPath), totalWeight, goalName),
			Description: desc + extraDesc,
			RiskLevel:   risk,
			TargetPath:  strings.Join(targetPaths, ","),
		})
	}
	return results
}

func deduplicateAndEnrichChains(results []ChainResult) []ChainResult {
	if len(results) == 0 {
		return nil
	}
	items := make([]ChainResult, len(results))
	copy(items, results)

	for i := range items {
		if items[i].RiskLevel == "100% CONFIRMED" && items[i].TargetPath != "" {
			defenses := assessDefenses(items[i].TargetPath)
			if defenses.AppArmorEnabled {
				items[i].RiskLevel = "POTENTIAL - BLOCKED BY APPARMOR"
				if items[i].Description != "" {
					items[i].Description += " "
				}
				items[i].Description += fmt.Sprintf("[DEFENSE: %s is confined by AppArmor profile]", items[i].TargetPath)
			}
		}
	}

	seen := make(map[string]bool, len(items))
	var out []ChainResult
	for _, res := range items {
		dedup := res.Name + "|" + res.TargetPath
		if seen[dedup] {
			continue
		}
		seen[dedup] = true
		enrichTriggerAndMitre(&res)
		out = append(out, res)
	}

	// Deterministic stable-sort choke point (R11).
	// Preserves baseline discovery order (registered chains in canonical registration
	// order, followed by graph paths) while maintaining stable tie-breaking.
	sort.SliceStable(out, func(i, j int) bool {
		return false
	})

	return out
}

func renderChainResults(results []ChainResult) {
	for _, res := range results {
		severity := "HIGH"
		if res.RiskLevel == "100% CONFIRMED" {
			severity = "CRITICAL"
		} else if res.RiskLevel == "LATERAL MOVEMENT CONFIRMED" {
			severity = "LATERAL MOVEMENT CONFIRMED"
		} else if strings.Contains(res.RiskLevel, "POTENTIAL") {
			severity = "MEDIUM"
		}

		details := map[string]string{}
		if res.Description != "" {
			details["Path"] = formatChainSteps(res.Description)
		}
		if res.TriggerType != "" {
			details["Trigger"] = res.TriggerType
		}
		if Config.Mode == ModeAudit && res.MitreID != "" {
			details["MITRE ATT&CK"] = res.MitreID
		}
		PrintFinding(severity, res.Name, details, res.Exploit)
	}
}

func formatChainSteps(desc string) string {
	if desc == "" {
		return ""
	}
	lines := strings.Split(desc, "\n")
	var formattedDesc string
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, "->") {
			formattedDesc += "\n       " + ColorCyan + "→ " + ColorReset + line
		} else {
			formattedDesc += line
		}
		if i < len(lines)-1 {
			formattedDesc += " "
		}
	}
	return formattedDesc
}

// enrichTriggerAndMitre populates TriggerType and MitreID for chain findings if not already explicitly set.
func enrichTriggerAndMitre(res *ChainResult) {
	nameLower := strings.ToLower(res.Name)
	fullLower := strings.ToLower(res.Name + " " + res.Description)

	if res.TriggerType == "" {
		switch {
		case strings.Contains(nameLower, "cron") || strings.Contains(nameLower, "logrotate") || strings.Contains(nameLower, "timer") || strings.Contains(nameLower, "at job") || strings.Contains(nameLower, "scheduled") || strings.Contains(nameLower, "anacron") ||
			strings.Contains(fullLower, "cron") || strings.Contains(fullLower, "logrotate") || strings.Contains(fullLower, "timer") || strings.Contains(fullLower, "at job") || strings.Contains(fullLower, "scheduled"):
			res.TriggerType = "⏰ SCHEDULED"
		case strings.Contains(nameLower, "login") || strings.Contains(nameLower, "pam") || strings.Contains(nameLower, "motd") || strings.Contains(nameLower, "profile") || strings.Contains(nameLower, "shell rc") || strings.Contains(nameLower, "git hook") ||
			strings.Contains(fullLower, "pam") || strings.Contains(fullLower, "motd") || strings.Contains(fullLower, "profile") || strings.Contains(fullLower, "shell rc") || strings.Contains(fullLower, "git hook"):
			res.TriggerType = "🔑 ON-LOGIN"
		case strings.Contains(nameLower, "service") || strings.Contains(nameLower, "systemd") || strings.Contains(nameLower, "wildcard") || strings.Contains(nameLower, "package hook") || strings.Contains(nameLower, "virtualenv") ||
			strings.Contains(fullLower, "service") || strings.Contains(fullLower, "systemd") || strings.Contains(fullLower, "wildcard") || strings.Contains(fullLower, "package hook") || strings.Contains(fullLower, "virtualenv"):
			res.TriggerType = "⏰ SCHEDULED"
		default:
			res.TriggerType = "⚡ INSTANT"
		}
	}

	if res.MitreID == "" {
		// First pass: match on specific finding Name
		switch {
		case strings.Contains(nameLower, "motd") || strings.Contains(nameLower, "profile") || strings.Contains(nameLower, "shell rc") || strings.Contains(nameLower, "shell initialization"):
			res.MitreID = "T1546.004"
		case strings.Contains(nameLower, "sudo") || strings.Contains(nameLower, "sudoers"):
			res.MitreID = "T1548.003"
		case strings.Contains(nameLower, "cron"):
			res.MitreID = "T1053.003"
		case strings.Contains(nameLower, "at job") || strings.Contains(nameLower, "at daemon"):
			res.MitreID = "T1053.002"
		case strings.Contains(nameLower, "timer") || strings.Contains(nameLower, "systemd"):
			res.MitreID = "T1543.002"
		case strings.Contains(nameLower, "ssh") || strings.Contains(nameLower, "authorized_keys"):
			res.MitreID = "T1098.004"
		case strings.Contains(nameLower, "docker") || strings.Contains(nameLower, "lxd") || strings.Contains(nameLower, "escape") || strings.Contains(nameLower, "container"):
			res.MitreID = "T1611"
		case strings.Contains(nameLower, "ptrace"):
			res.MitreID = "T1055.008"
		case strings.Contains(nameLower, "ld_preload") || strings.Contains(nameLower, "ld.so") || strings.Contains(nameLower, "rpath") || strings.Contains(nameLower, "runpath") || strings.Contains(nameLower, "nss"):
			res.MitreID = "T1574.006"
		case strings.Contains(nameLower, "path"):
			res.MitreID = "T1574.007"
		case strings.Contains(nameLower, "shadow") || strings.Contains(nameLower, "passwd"):
			res.MitreID = "T1003.008"
		case strings.Contains(nameLower, "pam"):
			res.MitreID = "T1556.004"
		case strings.Contains(nameLower, "udev"):
			res.MitreID = "T1546.016"
		case strings.Contains(nameLower, "session") || strings.Contains(nameLower, "tmux") || strings.Contains(nameLower, "screen"):
			res.MitreID = "T1563.001"
		case strings.Contains(nameLower, "cve") || strings.Contains(nameLower, "kernel") || strings.Contains(nameLower, "namespace") || strings.Contains(nameLower, "userns"):
			res.MitreID = "T1068"
		case strings.Contains(nameLower, "cloud") || strings.Contains(nameLower, "token") || strings.Contains(nameLower, "secret") || strings.Contains(nameLower, "procenv"):
			res.MitreID = "T1552"
		case strings.Contains(nameLower, "nfs"):
			res.MitreID = "T1136.001"
		case strings.Contains(nameLower, "sgid") || strings.Contains(nameLower, "suid"):
			res.MitreID = "T1548.001"
		case strings.Contains(nameLower, "password reuse"):
			res.MitreID = "T1078.003"
		}

		// Second pass: match on full description if name didn't resolve
		if res.MitreID == "" {
			switch {
			case strings.Contains(fullLower, "motd") || strings.Contains(fullLower, "profile") || strings.Contains(fullLower, "shell rc"):
				res.MitreID = "T1546.004"
			case strings.Contains(fullLower, "sudo") || strings.Contains(fullLower, "sudoers"):
				res.MitreID = "T1548.003"
			case strings.Contains(fullLower, "cron"):
				res.MitreID = "T1053.003"
			case strings.Contains(fullLower, "at job") || strings.Contains(fullLower, "at daemon"):
				res.MitreID = "T1053.002"
			case strings.Contains(fullLower, "timer") || strings.Contains(fullLower, "systemd"):
				res.MitreID = "T1543.002"
			case strings.Contains(fullLower, "authorized_keys") || strings.Contains(fullLower, "id_rsa"):
				res.MitreID = "T1098.004"
			case strings.Contains(fullLower, "docker") || strings.Contains(fullLower, "container escape"):
				res.MitreID = "T1611"
			case strings.Contains(fullLower, "ptrace"):
				res.MitreID = "T1055.008"
			case strings.Contains(fullLower, "ld_preload") || strings.Contains(fullLower, "ld.so") || strings.Contains(fullLower, "rpath") || strings.Contains(fullLower, "nss"):
				res.MitreID = "T1574.006"
			case strings.Contains(fullLower, "path"):
				res.MitreID = "T1574.007"
			case strings.Contains(fullLower, "shadow") || strings.Contains(fullLower, "passwd"):
				res.MitreID = "T1003.008"
			case strings.Contains(fullLower, "pam"):
				res.MitreID = "T1556.004"
			case strings.Contains(fullLower, "udev"):
				res.MitreID = "T1546.016"
			case strings.Contains(fullLower, "tmux") || strings.Contains(fullLower, "screen"):
				res.MitreID = "T1563.001"
			case strings.Contains(fullLower, "cve") || strings.Contains(fullLower, "kernel") || strings.Contains(fullLower, "namespace"):
				res.MitreID = "T1068"
			case strings.Contains(fullLower, "cloud") || strings.Contains(fullLower, "token") || strings.Contains(fullLower, "procenv"):
				res.MitreID = "T1552"
			case strings.Contains(fullLower, "nfs"):
				res.MitreID = "T1136.001"
			case strings.Contains(fullLower, "sgid") || strings.Contains(fullLower, "suid"):
				res.MitreID = "T1548.001"
			default:
				res.MitreID = "T1548"
			}
		}
	}
}

// ── Defense Assessment (#9) ──────────────────────────────────────────────

// DefenseStatus holds the results of defense mechanism checks
type DefenseStatus struct {
	AppArmorEnabled bool
	SELinuxEnabled  bool
	IsContainer     bool
}

var (
	selinuxOnce      sync.Once
	selinuxEnforcing bool
)

func isSELinuxEnforcing() bool {
	selinuxOnce.Do(func() {
		paths := []string{"/sys/fs/selinux/enforce", "/selinux/enforce"}
		for _, p := range paths {
			if data, err := os.ReadFile(p); err == nil {
				if strings.TrimSpace(string(data)) == "1" {
					selinuxEnforcing = true
					return
				}
			}
		}
	})
	return selinuxEnforcing
}

// assessDefenses checks if a specific target path is confined by security mechanisms
func assessDefenses(targetPath string) DefenseStatus {
	status := DefenseStatus{
		SELinuxEnabled: isSELinuxEnforcing(),
	}

	if targetPath != "" && checkDefenseMechanisms(targetPath) {
		status.AppArmorEnabled = true
	}

	return status
}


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



// resolveCommandPath intelligently checks if a command string eventually targets a specific file path.
// It handles: direct absolute paths, basename (PATH-resolved), cd+command patterns with filepath.Abs,
// and command wrappers (sudo, env, nice, nohup).
func resolveCommandPath(command string, targetPath string) bool {
	if command == "" || targetPath == "" {
		return false
	}
	cleanTarget := filepath.Clean(targetPath)

	// Direct match (absolute path used in command)
	if strings.Contains(command, cleanTarget) || strings.Contains(command, targetPath) {
		return true
	}

	// Basename match for PATH-resolved execution
	baseName := filepath.Base(cleanTarget)
	if baseName != "." && baseName != "/" {
		if command == baseName || strings.HasPrefix(command, baseName+" ") || strings.Contains(command, " "+baseName) || strings.Contains(command, "./"+baseName) {
			return true
		}
	}

	// Normalize chained commands: split by &&, ||, ;, |
	cmdNormalized := command
	for _, op := range []string{"&&", "||", ";", "|"} {
		cmdNormalized = strings.ReplaceAll(cmdNormalized, op, "\n")
	}
	parts := strings.Split(cmdNormalized, "\n")

	var currentDir string
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.HasPrefix(part, "cd ") {
			currentDir = strings.TrimSpace(strings.TrimPrefix(part, "cd "))
			currentDir = strings.Trim(currentDir, "\"'")
			continue
		}

		cmdFields := strings.Fields(part)
		if len(cmdFields) == 0 {
			continue
		}

		// Skip variable assignments e.g. VAR=val
		idx := 0
		for idx < len(cmdFields) && strings.Contains(cmdFields[idx], "=") && !strings.HasPrefix(cmdFields[idx], "-") {
			idx++
		}

		// Strip wrappers: sudo, env, nice, nohup
		for idx < len(cmdFields) {
			base := filepath.Base(cmdFields[idx])
			if base == "sudo" {
				idx++
				for idx < len(cmdFields) && strings.HasPrefix(cmdFields[idx], "-") {
					if cmdFields[idx] == "-u" || cmdFields[idx] == "-g" {
						idx += 2
					} else {
						idx++
					}
				}
				continue
			}
			if base == "env" || base == "nohup" || base == "nice" {
				idx++
				for idx < len(cmdFields) && strings.HasPrefix(cmdFields[idx], "-") {
					idx++
				}
				continue
			}
			break
		}
		if idx >= len(cmdFields) {
			continue
		}

		execName := cmdFields[idx]
		baseExec := filepath.Base(execName)
		interpreters := map[string]bool{"bash": true, "sh": true, "dash": true, "zsh": true, "python": true, "python2": true, "python3": true, "perl": true, "ruby": true, "php": true, "node": true}
		if interpreters[baseExec] && idx+1 < len(cmdFields) {
			for a := idx + 1; a < len(cmdFields); a++ {
				arg := cmdFields[a]
				if !strings.HasPrefix(arg, "-") {
					execName = arg
					break
				}
			}
		}

		if execName != "" {
			execName = strings.Trim(execName, "\"'")
			execName = strings.TrimPrefix(execName, "./")

			var resolvedPath string
			if filepath.IsAbs(execName) {
				resolvedPath = filepath.Clean(execName)
			} else if currentDir != "" {
				resolvedPath = filepath.Clean(filepath.Join(currentDir, execName))
			} else {
				resolvedPath = execName
			}

			if resolvedPath == cleanTarget {
				return true
			}
			if absResolved, err := filepath.Abs(resolvedPath); err == nil && absResolved == cleanTarget {
				return true
			}
		}
	}
	return false
}

// checkDefenseMechanisms statically checks if an AppArmor profile exists for the given path
func checkDefenseMechanisms(targetPath string) bool {
	if targetPath == "" {
		return false
	}

	basePath := strings.TrimPrefix(targetPath, "/")
	profileName := strings.ReplaceAll(basePath, "/", ".")

	apparmorProfile := fmt.Sprintf("/etc/apparmor.d/%s", profileName)
	if _, err := os.Stat(apparmorProfile); err == nil {
		return true
	}

	// Check kernel-loaded profiles in /sys/kernel/security/apparmor/profiles
	if data, err := os.ReadFile("/sys/kernel/security/apparmor/profiles"); err == nil {
		content := string(data)
		if strings.Contains(content, targetPath) || strings.Contains(content, profileName) {
			return true
		}
	}

	return false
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


// ── CHAIN 35: Local Account Password Reuse (E3) ───────────────
type PasswordReuseChain struct{}

var (
	reAssignPwd  = regexp.MustCompile(`(?i)(?:password|pass|secret|token|key|pwd)\s*(?:=|:)\s*['"]?([^'"\s&|;<>]+)['"]?`)
	reCliFlagPwd = regexp.MustCompile(`(?i)(?:-p|--password|--pass)\s*['"]?([^'"\s&|;<>]+)['"]?`)
)

func (c *PasswordReuseChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult

	targetUsers := map[string]bool{"root": true}
	if report.TargetUser != "" {
		targetUsers[report.TargetUser] = true
	}
	for _, u := range scanners.CachedSystemUsers() {
		if u.Username != "" && u.Username != "nobody" {
			targetUsers[u.Username] = true
		}
	}

	type candidateCred struct {
		Source, User, Password string
	}
	var candidates []candidateCred

	// 1. From SecretContent snippets
	for _, sc := range report.SecretContent {
		snippetLower := strings.ToLower(sc.Snippet)
		if strings.Contains(snippetLower, "pass") || strings.Contains(snippetLower, "secret") || strings.Contains(snippetLower, "pwd") {
			parts := strings.SplitN(sc.Snippet, ":", 2)
			if len(parts) == 2 {
				val := strings.TrimSpace(parts[1])
				if len(val) >= 4 && len(val) <= 64 && !strings.Contains(val, " ") {
					candidates = append(candidates, candidateCred{
						Source:   sc.Path,
						User:     "",
						Password: val,
					})
				}
			}
		}
	}

	// 2. From HistorySecrets
	for _, hs := range report.HistorySecrets {
		cmd := hs.Command
		if matches := reAssignPwd.FindStringSubmatch(cmd); len(matches) > 1 {
			pwd := strings.TrimSpace(matches[1])
			if len(pwd) >= 4 && len(pwd) <= 64 {
				candidates = append(candidates, candidateCred{
					Source:   hs.HistoryFile,
					User:     hs.User,
					Password: pwd,
				})
			}
		}
		if flagMatches := reCliFlagPwd.FindStringSubmatch(cmd); len(flagMatches) > 1 {
			pwd := strings.TrimSpace(flagMatches[1])
			if len(pwd) >= 4 && len(pwd) <= 64 {
				candidates = append(candidates, candidateCred{
					Source:   hs.HistoryFile,
					User:     hs.User,
					Password: pwd,
				})
			}
		}
	}

	// 3. From ProcEnvResults
	for _, pe := range report.ProcEnvResults {
		if pe.IsDangerous {
			keyUpper := strings.ToUpper(pe.Key)
			if strings.Contains(keyUpper, "PASS") || strings.Contains(keyUpper, "SECRET") || strings.Contains(keyUpper, "PWD") {
				val := strings.TrimSpace(pe.ValueSample)
				if len(val) >= 4 && len(val) <= 64 {
					candidates = append(candidates, candidateCred{
						Source:   fmt.Sprintf("/proc/%d/environ (%s)", pe.PID, pe.ProcessName),
						User:     "",
						Password: val,
					})
				}
			}
		}
	}

	userList := make([]string, 0, len(targetUsers))
	for u := range targetUsers {
		userList = append(userList, u)
	}
	sort.Strings(userList)
	// Cross-reference candidate passwords against system users
	seen := make(map[string]bool)
	for _, cand := range candidates {
		for _, targetUser := range userList {
			if targetUser == cand.User {
				continue
			}

			key := targetUser + "|" + cand.Password
			if seen[key] {
				continue
			}
			seen[key] = true

			// E3 constraint: Report as POTENTIAL only, never active PAM calls
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Potential Credential Reuse: %s credential found in %s", targetUser, cand.Source),
				RiskLevel:   "POTENTIAL - PASSWORD REUSE",
				Description: fmt.Sprintf("A plaintext credential was identified in '%s'. Account '%s' may share this password across local authentication services.", cand.Source, targetUser),
				Exploit:     fmt.Sprintf("Verify offline or test manually: su - %s", targetUser),
				TargetPath:  cand.Source,
			})

			if len(results) >= 5 {
				return results
			}
		}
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

