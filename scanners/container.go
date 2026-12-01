package scanners

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
	"talaria/models"
)

// ContainerEscapeResult holds findings about container environments and escape vectors
type ContainerEscapeResult = models.ContainerEscapeResult

// IsCIEnvironment returns true if running within common CI/CD environments (GitHub Actions, GitLab CI, generic CI).
func IsCIEnvironment() bool {
	return os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") != "" || os.Getenv("GITLAB_CI") != ""
}

// DetectContainerEnvironment detects if execution is occurring inside a container (Docker/LXC/k8s/overlay)
// and returns whether a container was detected along with its type description.
func DetectContainerEnvironment() (bool, string) {
	return detectContainerEnvironmentInternal("/.dockerenv", "/proc/1/cgroup", "/proc/1/mountinfo", "/proc/1/sched")
}

// detectContainerEnvironmentInternal inspects the specified indicator paths to determine
// whether execution is occurring inside a container and returns its type description.
func detectContainerEnvironmentInternal(dockerEnvPath, cgroupPath, mountinfoPath, schedPath string) (bool, string) {
	if dockerEnvPath != "" {
		if _, err := os.Stat(dockerEnvPath); err == nil {
			return true, "Docker"
		}
	}

	if cgroupPath != "" {
		if data, err := os.ReadFile(cgroupPath); err == nil {
			content := string(data)
			if strings.Contains(content, "docker") {
				return true, "Docker (cgroup)"
			} else if strings.Contains(content, "lxc") {
				return true, "LXC (cgroup)"
			} else if strings.Contains(content, "kubepods") {
				return true, "Kubernetes Pod"
			} else if strings.TrimSpace(content) == "0::/" || strings.Contains(content, "0::/") {
				if mountinfoPath != "" {
					if mountData, err := os.ReadFile(mountinfoPath); err == nil {
						mc := string(mountData)
						if strings.Contains(mc, "overlay") || strings.Contains(mc, "docker") || strings.Contains(mc, "containerd") {
							return true, "Container (cgroupv2 + overlay)"
						}
					}
				}
			}
		}
	}

	if schedPath != "" {
		if data, err := os.ReadFile(schedPath); err == nil {
			firstLine := strings.SplitN(string(data), "\n", 2)[0]
			fields := strings.Fields(firstLine)
			if len(fields) > 0 && !strings.Contains(firstLine, "systemd") && !strings.Contains(firstLine, "init") {
				return true, "Container (sched heuristic: PID1=" + fields[0] + ")"
			}
		}
	}

	return false, "unknown"
}

// IsContainerEnvironment returns true if the host is running within a container or namespace jail.
func IsContainerEnvironment() bool {
	isContainer, _ := DetectContainerEnvironment()
	return isContainer
}

// parseCapEffPrivileged reports whether a /proc/<pid>/status stream grants full
// effective capabilities (all-caps masks 000001ffffffffff or ffffffffffffffff).
func parseCapEffPrivileged(r io.Reader) bool {
	if r == nil {
		return false
	}
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		// CapEff: ffffffffffffffff means ALL capabilities (privileged)
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			val := strings.ToLower(fields[1])
			if val == "000001ffffffffff" || val == "ffffffffffffffff" {
				return true
			}
		}
	}
	return false
}

// parseHostPIDCmdline reports whether a /proc/1/cmdline payload resembles a host
// init process (systemd or /sbin/init), indicating a shared host PID namespace.
func parseHostPIDCmdline(data []byte) bool {
	cmd := strings.ReplaceAll(string(data), "\x00", " ")
	return strings.Contains(cmd, "systemd") || strings.Contains(cmd, "/sbin/init")
}

// parseMountTargets extracts mount target paths from /proc/self/mountinfo or
// /proc/mounts content into a lookup set.
func parseMountTargets(data []byte) map[string]bool {
	mountedTargets := make(map[string]bool)
	if len(data) == 0 {
		return mountedTargets
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 {
			mountedTargets[fields[4]] = true
		}
		if len(fields) >= 2 {
			mountedTargets[fields[1]] = true
		}
	}
	return mountedTargets
}

// containerScanPaths configures filesystem targets for container environment and escape checks.
type containerScanPaths struct {
	dockerEnvPath   string
	cgroupPath      string
	mountinfoPath   string
	schedPath       string
	statusPath      string
	dockerSockPaths []string
	pid1CmdlinePath string
	sysrqPath       string
	mountPaths      []string
}

var defaultContainerScanPaths = containerScanPaths{
	dockerEnvPath:   "/.dockerenv",
	cgroupPath:      "/proc/1/cgroup",
	mountinfoPath:   "/proc/1/mountinfo",
	schedPath:       "/proc/1/sched",
	statusPath:      "/proc/self/status",
	dockerSockPaths: []string{"/var/run/docker.sock", "/run/docker.sock"},
	pid1CmdlinePath: "/proc/1/cmdline",
	sysrqPath:       "/proc/sysrq-trigger",
	mountPaths:      []string{"/proc/self/mountinfo", "/proc/mounts"},
}

// checkPrivilegedContainer checks statusPath for full effective capabilities (--privileged).
func checkPrivilegedContainer(statusPath string) []ContainerEscapeResult {
	if statusPath == "" {
		return nil
	}
	f, err := os.Open(statusPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	if !parseCapEffPrivileged(f) {
		return nil
	}
	return []ContainerEscapeResult{{
		Vector:        "Privileged Container",
		IsDangerous:   true,
		Reason:        "Container running with --privileged: all capabilities available. Mount host filesystem and chroot to escape.",
		Remediation:   "Disallow --privileged mode and drop unnecessary capabilities in container runtime spec",
		ComplianceTag: "CIS-Docker-5.4 / NIST-AC-6",
	}}
}

// checkMountedDockerSockets checks Docker socket paths mounted inside the container.
func checkMountedDockerSockets(dockerSockPaths []string) []ContainerEscapeResult {
	var results []ContainerEscapeResult
	for _, dsp := range dockerSockPaths {
		if dsp == "" {
			continue
		}
		if info, err := os.Stat(dsp); err == nil && (info.Mode()&os.ModeSocket) != 0 {
			results = append(results, ContainerEscapeResult{
				Vector:        "Docker Socket in Container",
				IsDangerous:   true,
				Reason:        dsp + " is mounted inside the container. Use docker run to spawn a privileged container and mount the host filesystem.",
				Remediation:   "Remove " + dsp + " mount from container volume configuration",
				ComplianceTag: "CIS-Docker-2.1 / NIST-AC-6",
			})
		}
	}
	return results
}

// checkHostPIDNamespace checks pid1CmdlinePath to detect shared host PID namespace (--pid=host).
func checkHostPIDNamespace(pid1CmdlinePath string) []ContainerEscapeResult {
	if pid1CmdlinePath == "" {
		return nil
	}
	data, err := os.ReadFile(pid1CmdlinePath)
	if err != nil || !parseHostPIDCmdline(data) {
		return nil
	}
	return []ContainerEscapeResult{{
		Vector:        "Host PID Namespace",
		IsDangerous:   true,
		Reason:        "Container shares host PID namespace (--pid=host): can signal/ptrace host processes directly.",
		Remediation:   "Do not configure host PID namespace sharing (--pid=host) for unprivileged containers",
		ComplianceTag: "CIS-Docker-5.15 / NIST-SC-7",
	}}
}

// checkWritableSysrqTrigger checks if sysrqPath is writable from inside the container.
func checkWritableSysrqTrigger(sysrqPath string) []ContainerEscapeResult {
	if sysrqPath == "" {
		return nil
	}
	f, err := os.OpenFile(sysrqPath, os.O_WRONLY, 0)
	if err != nil {
		return nil
	}
	f.Close()
	return []ContainerEscapeResult{{
		Vector:        "Writable /proc/sysrq-trigger",
		IsDangerous:   true,
		Reason:        "Can write to sysrq-trigger: may indicate privileged access to host kernel interface.",
		Remediation:   "Mount /proc with read-only permissions inside container",
		ComplianceTag: "CIS-Docker-5.4 / NIST-SI-16",
	}}
}

// checkSensitiveHostMounts inspects mountPaths for sensitive host paths mounted in the container.
func checkSensitiveHostMounts(mountPaths []string) []ContainerEscapeResult {
	var mountData []byte
	for _, mp := range mountPaths {
		if mp == "" {
			continue
		}
		if data, err := os.ReadFile(mp); err == nil {
			mountData = data
			break
		}
	}
	mountedTargets := parseMountTargets(mountData)

	var results []ContainerEscapeResult
	sensitiveMounts := []string{"/etc/shadow", "/etc/sudoers", "/root/.ssh", "/host", "/hostfs", "/rootfs"}
	for _, p := range sensitiveMounts {
		if mountedTargets[p] {
			results = append(results, ContainerEscapeResult{
				Vector:        "Sensitive Host Path Mounted: " + p,
				IsDangerous:   true,
				Reason:        "Host path " + p + " is confirmed mounted inside container — permits host filesystem tampering or direct breakout.",
				Remediation:   "Remove bind mounts of sensitive host paths from container configuration",
				ComplianceTag: "CIS-Docker-5.4 / NIST-AC-6",
			})
		}
	}
	return results
}

// ScanContainer detects if we are running inside a container (Docker/LXC/podman)
// and then checks for common escape vectors.
func ScanContainer() ([]ContainerEscapeResult, error) {
	return scanContainerInternal(defaultContainerScanPaths)
}

// scanContainerInternal runs container detection and escape vector checks against cfg paths.
func scanContainerInternal(cfg containerScanPaths) ([]ContainerEscapeResult, error) {
	var results []ContainerEscapeResult

	isContainer, containerType := detectContainerEnvironmentInternal(cfg.dockerEnvPath, cfg.cgroupPath, cfg.mountinfoPath, cfg.schedPath)
	if !isContainer {
		// Not in a container — no escape vectors to report
		return results, nil
	}

	results = append(results, ContainerEscapeResult{
		Vector:      "Container Detected: " + containerType,
		IsDangerous: false,
		Reason:      "Running inside a container. Checking for escape vectors...",
	})

	results = append(results, checkPrivilegedContainer(cfg.statusPath)...)
	results = append(results, checkMountedDockerSockets(cfg.dockerSockPaths)...)
	results = append(results, checkHostPIDNamespace(cfg.pid1CmdlinePath)...)
	results = append(results, checkWritableSysrqTrigger(cfg.sysrqPath)...)
	results = append(results, checkSensitiveHostMounts(cfg.mountPaths)...)

	return results, nil
}

// DBusPolicyResult holds a finding from the D-Bus system policy scanner.
// Severity is tiered: CRITICAL (CVE match), HIGH (wildcard allow + running),
// MEDIUM (permissive policy + running, Polkit status unconfirmed), INFO (policy
// loose but service not running or only console-accessible).
type DBusPolicyResult = models.DBusPolicyResult

// dbusHighValueTarget describes a well-known D-Bus name worth auditing.
type dbusHighValueTarget struct {
	description string
	exploitHint string
	cveNote     string
}

// dbusHighValue maps well-known D-Bus names to their exploit description.
// Kept conservative — only names with documented abuse potential.
var dbusHighValue = map[string]dbusHighValueTarget{
	"org.freedesktop.PackageKit": {
		description: "Package manager service — can install arbitrary packages as root",
		exploitHint: "dbus-send --system --dest=org.freedesktop.PackageKit /org/freedesktop/PackageKit org.freedesktop.PackageKit.InstallPackages uint32:0 array:string:\"<pkg>\"",
		cveNote:     "Abuse requires Polkit interaction on modern systems; confirm with pkcheck first",
	},
	"org.freedesktop.Accounts": {
		description: "User accounts service — can create/modify system accounts",
		exploitHint: "dbus-send --system --dest=org.freedesktop.Accounts /org/freedesktop/Accounts org.freedesktop.Accounts.CreateUser string:\"attacker\" string:\"\" int32:1",
		cveNote:     "Related to CVE-2021-3560 (Polkit race on AccountsService)",
	},
	"com.ubuntu.USBCreator": {
		description: "USBCreator helper — arbitrary file write as root (CVE-2020-15708)",
		exploitHint: "dbus-send --system --dest=com.ubuntu.USBCreator /com/ubuntu/USBCreator com.ubuntu.USBCreator.Image string:/etc/shadow string:/tmp/shadow boolean:true",
		cveNote:     "CVE-2020-15708: affects ubuntu-gnome-disk-utility < 3.36.1 on Ubuntu 20.04",
	},
	"org.freedesktop.NetworkManager": {
		description: "NetworkManager — can add/activate VPN/network connections with arbitrary scripts",
		exploitHint: "nmcli connection add ... (requires active NetworkManager session); dispatcher scripts run as root",
		cveNote:     "Dispatcher scripts in /etc/NetworkManager/dispatcher.d/ run as root on connection events",
	},
	"org.freedesktop.hostname1": {
		description: "Hostname service — can write /etc/hostname; potential symlink abuse to overwrite files as root",
		exploitHint: "dbus-send --system --dest=org.freedesktop.hostname1 /org/freedesktop/hostname1 org.freedesktop.hostname1.SetHostname string:\"<name>\" boolean:false",
		cveNote:     "Low direct impact; useful for hostname-dependent trust relationships",
	},
	"org.freedesktop.login1": {
		description: "Logind session manager — can reboot, suspend, or manipulate active user sessions",
		exploitHint: "dbus-send --system --dest=org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager.Reboot boolean:false",
		cveNote:     "Session manipulation may enable TOCTOU attacks on credential files",
	},
}

// dbusNoisyNames are always present and well-understood — skip or suppress.
var dbusNoisyNames = map[string]bool{
	"org.freedesktop.DBus":       true, // The bus broker itself
	"org.freedesktop.PolicyKit1": true, // Polkit — always present
	"org.freedesktop.systemd1":   true, // systemd_overrides.go covers this
	"fi.w1.wpa_supplicant1":      true, // wpa_supplicant — low-value noise
}

// Pre-compiled patterns for D-Bus XML policy parsing
var (
	reDBusSendDest  = regexp.MustCompile(`send_destination\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reDBusOwn       = regexp.MustCompile(`\bown\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reDBusSendIface = regexp.MustCompile(`send_interface\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reDBusContext   = regexp.MustCompile(`(?i)\bcontext\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reDBusUser      = regexp.MustCompile(`(?i)\buser\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reDBusGroup     = regexp.MustCompile(`(?i)\bgroup\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reDBusConsole   = regexp.MustCompile(`(?i)\bat_console\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reDBusTag       = regexp.MustCompile(`(?is)<!--.*?-->|<policy\b((?:[^>"']|"[^"]*"|'[^']*')*)>|</policy\s*>|<allow\b((?:[^>"']|"[^"]*"|'[^']*')*?)/>`)
)

// firstOwnRuleTarget returns the first own=<name> target from allowRules, or fallback.
func firstOwnRuleTarget(allowRules []string, fallback string) string {
	for _, r := range allowRules {
		for _, tok := range strings.Fields(r) {
			if strings.HasPrefix(tok, "own=") {
				if val := strings.TrimPrefix(tok, "own="); val != "" {
					return val
				}
			}
		}
	}
	return fallback
}

// classifyDBusAllowPolicy maps parsed D-Bus allow rules and runtime state into a
// tiered DBusPolicyResult (HIGH, MEDIUM, or INFO).
func classifyDBusAllowPolicy(filePath, serviceName string, allowRules []string, hasWildcard, hasDefaultOwn, hasConsoleOnly, running bool) DBusPolicyResult {
	hvTarget, isHighValue := dbusHighValue[serviceName]

	var riskLevel string
	var reason, exploitHint, cveNote string
	isDangerous := false
	remediation := fmt.Sprintf("Review /etc/dbus-1/system.d/%s.conf and restrict allow rules to specific send_interface values", serviceName)

	switch {
	case hasDefaultOwn:
		// Any <allow own="..."/> inside <policy context="default"> lets any unprivileged user claim the bus name — HIGH
		ownTarget := firstOwnRuleTarget(allowRules, serviceName)
		riskLevel = "HIGH"
		isDangerous = true
		reason = fmt.Sprintf("D-Bus policy for '%s' allows default-context service ownership (own=%q inside <policy context=\"default\">) — unprivileged users can hijack the D-Bus service name and intercept or impersonate privileged calls.", serviceName, ownTarget)
		remediation = fmt.Sprintf("Restrict <allow own=%q/> to a specific <policy user=\"root\"> (or service account) block in %s", ownTarget, filePath)
		if isHighValue {
			exploitHint, cveNote = hvTarget.exploitHint, hvTarget.cveNote
		} else {
			exploitHint = fmt.Sprintf("dbus-send --system --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.RequestName string:%q uint32:0", ownTarget)
		}

	case hasWildcard && running:
		// Wildcard send_destination or own="*" with service running — HIGH
		riskLevel = "HIGH"
		isDangerous = true
		reason = fmt.Sprintf("D-Bus policy for '%s' contains a wildcard allow rule with no interface restriction. Service is running — unprivileged callers may invoke privileged methods.", serviceName)
		if isHighValue {
			exploitHint, cveNote = hvTarget.exploitHint, hvTarget.cveNote
		} else {
			exploitHint = fmt.Sprintf("dbus-send --system --dest=%s / --print-reply org.freedesktop.DBus.Introspectable.Introspect", serviceName)
		}

	case hasWildcard && !running:
		riskLevel = "INFO"
		reason = fmt.Sprintf("D-Bus policy for '%s' has a permissive wildcard allow rule but the service does not appear to be running.", serviceName)

	case isHighValue && running:
		riskLevel = "MEDIUM"
		reason = fmt.Sprintf("D-Bus policy for '%s' (%s) allows broad access. Service is running — Polkit gating status unconfirmed. Manual verification recommended.", serviceName, hvTarget.description)
		exploitHint, cveNote = hvTarget.exploitHint, hvTarget.cveNote

	case hasConsoleOnly:
		riskLevel = "INFO"
		reason = fmt.Sprintf("D-Bus policy for '%s' has at_console='true' allow rules — exploitable only from an active local/GUI session.", serviceName)

	default:
		riskLevel = "INFO"
		reason = fmt.Sprintf("D-Bus policy file '%s' contains permissive allow rules. Low confidence without service context.", filePath)
	}

	return DBusPolicyResult{
		ConfigFile:     filePath,
		ServiceName:    serviceName,
		RiskLevel:      riskLevel,
		IsDangerous:    isDangerous,
		ServiceRunning: running,
		AllowRules:     allowRules,
		ExploitHint:    exploitHint,
		CVENote:        cveNote,
		Reason:         reason,
		Remediation:    remediation,
		ComplianceTag:  "CIS-Linux-5.3.5 / NIST-CM-6 / MITRE-T1548",
	}
}

// auditDBusPolicyFile checks a single D-Bus policy file for writability (CRITICAL)
// or risky <allow .../> rules (default-context ownership or wildcard access).
func auditDBusPolicyFile(filePath, serviceName string, userCtx *UserContext, snap *ProcSnapshot) (DBusPolicyResult, bool) {
	info, err := os.Stat(filePath)
	if err != nil {
		return DBusPolicyResult{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return DBusPolicyResult{}, false
	}
	if userCtx != nil && userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
		return DBusPolicyResult{
			ConfigFile:     filePath,
			ServiceName:    serviceName,
			RiskLevel:      "CRITICAL",
			IsDangerous:    true,
			ServiceRunning: isDBusServiceRunning(snap, serviceName),
			Reason:         fmt.Sprintf("D-Bus policy file '%s' is writable by current user — can inject allow rules to gain unrestricted access to privileged service methods", filePath),
			Remediation:    fmt.Sprintf("chown root:root %s && chmod 0644 %s", filePath, filePath),
			ComplianceTag:  "CIS-Linux-5.3.5 / NIST-CM-6",
		}, true
	}

	parsed := parseDBusPolicyFile(filePath)
	if len(parsed.rules) == 0 || (!parsed.hasWildcard && !parsed.hasDefaultOwn) {
		return DBusPolicyResult{}, false
	}
	running := isDBusServiceRunning(snap, serviceName)
	return classifyDBusAllowPolicy(filePath, serviceName, parsed.rules, parsed.hasWildcard, parsed.hasDefaultOwn, parsed.consoleOnly, running), true
}

// auditDBusPolicyDir scans a single D-Bus policy directory for risky .conf files,
// skipping known noisy broker/polkit/systemd configs.
func auditDBusPolicyDir(dir string, userCtx *UserContext, snap *ProcSnapshot) []DBusPolicyResult {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	var results []DBusPolicyResult
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		serviceName := strings.TrimSuffix(entry.Name(), ".conf")
		if dbusNoisyNames[serviceName] {
			continue
		}
		filePath := dir + "/" + entry.Name()
		if res, ok := auditDBusPolicyFile(filePath, serviceName, userCtx, snap); ok {
			results = append(results, res)
		}
	}
	return results
}

var defaultDBusPolicyDirs = []string{"/etc/dbus-1/system.d", "/usr/share/dbus-1/system.d"}

// ScanDBusPolicy audits /etc/dbus-1/system.d/ and /usr/share/dbus-1/system.d/
// for overly permissive allow rules that expose privileged D-Bus interfaces to
// unprivileged callers. Uses a 4-tier severity model to minimise false positives:
//
//	CRITICAL — writable config file (direct policy injection vector)
//	HIGH     — wildcard allow rule + service confirmed running (ProcSnapshot)
//	MEDIUM   — permissive policy for a high-value name + service running (Polkit status unconfirmed)
//	INFO     — permissive policy but service not running, or console-only scope
func ScanDBusPolicy() ([]DBusPolicyResult, error) {
	return scanDBusPolicyInternal(defaultDBusPolicyDirs)
}

// scanDBusPolicyInternal audits the provided D-Bus policy directories for writable
// or overly permissive policy files.
func scanDBusPolicyInternal(policyDirs []string) ([]DBusPolicyResult, error) {
	var results []DBusPolicyResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	// Attempt to get a process snapshot for service liveness checks.
	// Failure is non-fatal: we fall back to marking services as "unknown running state".
	snap, _ := GetProcSnapshot()

	for _, dir := range policyDirs {
		if dir == "" {
			continue
		}
		results = append(results, auditDBusPolicyDir(dir, userCtx, snap)...)
	}

	return results, nil
}

type dbusPolicyScope int

const (
	dbusPolicyNone dbusPolicyScope = iota
	dbusPolicyDefault
	dbusPolicyConsole
	dbusPolicyScoped
)

type dbusPolicyParseResult struct {
	rules         []string
	hasWildcard   bool
	consoleOnly   bool
	hasDefaultOwn bool
}

// extractDBusAttr returns the first non-empty capture group matched by re in attrs.
func extractDBusAttr(re *regexp.Regexp, attrs string) string {
	m := re.FindStringSubmatch(attrs)
	for i := 1; i < len(m); i++ {
		if m[i] != "" {
			return m[i]
		}
	}
	return ""
}

// classifyDBusPolicyScope maps <policy ...> attributes to a dbusPolicyScope.
func classifyDBusPolicyScope(attrs string) dbusPolicyScope {
	user := extractDBusAttr(reDBusUser, attrs)
	group := extractDBusAttr(reDBusGroup, attrs)
	if (user != "" && user != "*") || (group != "" && group != "*") {
		return dbusPolicyScoped
	}
	ctx := strings.ToLower(extractDBusAttr(reDBusContext, attrs))
	if ctx == "default" || ctx == "mandatory" || user == "*" || group == "*" {
		return dbusPolicyDefault
	}
	if strings.EqualFold(extractDBusAttr(reDBusConsole, attrs), "true") {
		return dbusPolicyConsole
	}
	return dbusPolicyNone
}

// parseSingleDBusAllowAttr extracts a summary string, wildcard status, and
// at_console flag from the attribute slice of a single <allow .../> element.
func parseSingleDBusAllowAttr(attrs string) (summary string, isWild, isConsole bool) {
	if strings.TrimSpace(attrs) == "" {
		return "", false, false
	}

	isConsole = strings.Contains(attrs, "at_console=\"true\"") || strings.Contains(attrs, "at_console='true'")
	dest := extractDBusAttr(reDBusSendDest, attrs)
	own := extractDBusAttr(reDBusOwn, attrs)
	iface := extractDBusAttr(reDBusSendIface, attrs)

	// A wildcard is: send_destination="*" or own="*", AND no interface restriction
	isWild = (dest == "*" || own == "*") && iface == ""

	var parts []string
	if dest != "" {
		parts = append(parts, "send_destination="+dest)
	}
	if own != "" {
		parts = append(parts, "own="+own)
	}
	if iface != "" {
		parts = append(parts, "send_interface="+iface)
	}
	if isConsole {
		parts = append(parts, "at_console=true")
	}
	return strings.Join(parts, " "), isWild, isConsole
}

// parseDBusPolicyFromReader reads up to 1 MiB of D-Bus XML policy content from r,
// tracking <policy ...> context so scoped user/group blocks are ignored
// and default-context own="..." rules are flagged.
func parseDBusPolicyFromReader(r io.Reader) dbusPolicyParseResult {
	if r == nil {
		return dbusPolicyParseResult{}
	}

	var sb strings.Builder
	_, _ = io.Copy(&sb, io.LimitReader(r, 1<<20))

	matches := reDBusTag.FindAllStringSubmatch(sb.String(), -1)
	if len(matches) == 0 {
		return dbusPolicyParseResult{}
	}

	var res dbusPolicyParseResult
	scope := dbusPolicyNone
	allConsole := true
	for _, m := range matches {
		tag := m[0]
		if strings.HasPrefix(tag, "<!--") {
			continue
		}
		if len(tag) >= 2 && tag[1] == '/' {
			scope = dbusPolicyNone
			continue
		}
		if len(tag) >= 2 && (tag[1] == 'p' || tag[1] == 'P') {
			if !strings.HasSuffix(strings.TrimSpace(m[1]), "/") {
				scope = classifyDBusPolicyScope(m[1])
			}
			continue
		}
		if scope == dbusPolicyScoped {
			continue
		}
		attrs := m[2]
		if strings.TrimSpace(attrs) == "" {
			continue
		}
		summary, isWild, isConsole := parseSingleDBusAllowAttr(attrs)
		if scope == dbusPolicyConsole {
			isConsole = true
		}
		if !isConsole {
			allConsole = false
		}
		if isWild {
			res.hasWildcard = true
		}
		if scope == dbusPolicyDefault && extractDBusAttr(reDBusOwn, attrs) != "" {
			res.hasDefaultOwn = true
		}
		if summary != "" {
			res.rules = append(res.rules, summary)
		}
	}

	if len(res.rules) == 0 {
		return dbusPolicyParseResult{}
	}
	res.consoleOnly = allConsole
	return res
}

// parseDBusPolicyFile opens a D-Bus XML policy file and parses it with <policy> context tracking.
func parseDBusPolicyFile(filePath string) dbusPolicyParseResult {
	f, err := os.Open(filePath)
	if err != nil {
		return dbusPolicyParseResult{}
	}
	defer f.Close()
	return parseDBusPolicyFromReader(f)
}

// isDBusServiceRunning checks if a process matching the D-Bus service name
// is currently running, using the shared ProcSnapshot.
// Returns false (conservatively) if the snapshot is unavailable.
func isDBusServiceRunning(snap *ProcSnapshot, serviceName string) bool {
	if snap == nil {
		return false
	}
	// Derive likely process names from the D-Bus service name.
	// e.g. "org.freedesktop.PackageKit" → ["packagekitd", "packagekit"]
	parts := strings.Split(serviceName, ".")
	candidates := make(map[string]bool)
	if len(parts) > 0 {
		last := strings.ToLower(parts[len(parts)-1])
		candidates[last] = true
		candidates[last+"d"] = true
		candidates[last+"-daemon"] = true
	}
	// Also try the second-to-last component (e.g. "ubuntu" from "com.ubuntu.USBCreator")
	if len(parts) > 1 {
		second := strings.ToLower(parts[len(parts)-2])
		if second != "freedesktop" && second != "com" && second != "org" && second != "fi" {
			candidates[second] = true
		}
	}

	for i := range snap.Processes {
		comm := strings.ToLower(snap.Processes[i].Comm)
		cmdline := strings.ToLower(snap.Processes[i].Cmdline)
		if candidates[comm] {
			return true
		}
		// Fallback: check if the service name fragment appears in the full cmdline
		for c := range candidates {
			if len(c) > 4 && strings.Contains(cmdline, c) {
				return true
			}
		}
	}
	return false
}
