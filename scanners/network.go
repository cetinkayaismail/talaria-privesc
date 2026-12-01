package scanners

import (
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"talaria/models"
)

// NetworkConnectionResult stores details about local network listeners
type NetworkConnectionResult = models.NetworkConnectionResult

// netFileTarget pairs a proc-net table path with its protocol label.
type netFileTarget struct {
	path     string
	protocol string
}

var defaultNetFiles = []netFileTarget{
	{path: "/proc/net/tcp", protocol: "tcp"},
	{path: "/proc/net/tcp6", protocol: "tcp6"},
	{path: "/proc/net/udp", protocol: "udp"},
	{path: "/proc/net/udp6", protocol: "udp6"},
}

// ScanNetworkConnections reads /proc/net to find internal services
func ScanNetworkConnections() ([]NetworkConnectionResult, error) {
	return scanNetworkConnectionsInternal(defaultNetFiles, "/proc", os.Getenv, "/etc/hosts", "/etc/resolv.conf")
}

// scanNetworkConnectionsInternal audits the provided proc-net tables, procRoot for socket-to-PID
// resolution, and network environment configuration paths.
func scanNetworkConnectionsInternal(netFiles []netFileTarget, procRoot string, getenv func(string) string, hostsPath, resolvPath string) ([]NetworkConnectionResult, error) {
	var results []NetworkConnectionResult

	// Collect active connection inodes first to filter /proc exploration (O4)
	targetInodes := collectProcNetInodesFrom(netFiles)

	// Build inode -> process name/PID map filtered strictly to active connection inodes
	inodeMap := buildInodeMapFromProcRoot(targetInodes, procRoot)

	for _, nf := range netFiles {
		results = append(results, scanNetFile(nf.path, nf.protocol, inodeMap)...)
	}

	// Scan Network Context & Pivoting Primitives (Proxies, hosts, resolv.conf)
	results = append(results, scanNetworkEnvironmentInternal(getenv, hostsPath, resolvPath)...)

	return results, nil
}

var proxyEnvVars = []string{
	"http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy",
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
}

// ScanNetworkEnvironment audits environment variables and system configuration files for
// outbound proxies, internal host aliases (/etc/hosts), and internal search domains (/etc/resolv.conf).
func ScanNetworkEnvironment() []NetworkConnectionResult {
	return scanNetworkEnvironmentInternal(os.Getenv, "/etc/hosts", "/etc/resolv.conf")
}

// scanNetworkEnvironmentInternal audits proxy environment variables, hostsPath, and resolvPath.
func scanNetworkEnvironmentInternal(getenv func(string) string, hostsPath, resolvPath string) []NetworkConnectionResult {
	var results []NetworkConnectionResult
	results = append(results, parseProxyEnvironment(getenv)...)
	if hostsPath != "" {
		results = append(results, scanHostsFile(hostsPath)...)
	}
	if resolvPath != "" {
		results = append(results, scanResolvConf(resolvPath)...)
	}
	return results
}

// parseProxyEnvironment inspects environment variables using getenv and extracts configured outbound proxies.
func parseProxyEnvironment(getenv func(string) string) []NetworkConnectionResult {
	if getenv == nil {
		return nil
	}
	var results []NetworkConnectionResult
	seenProxies := make(map[string]bool)
	for _, v := range proxyEnvVars {
		val := getenv(v)
		if val != "" && !seenProxies[val] {
			seenProxies[val] = true
			results = append(results, NetworkConnectionResult{
				Protocol:      "proxy",
				LocalAddr:     v,
				ProcessName:   val,
				State:         "CONFIGURED",
				RiskLevel:     "INFO",
				IsDangerous:   false,
				Reason:        fmt.Sprintf("Outbound proxy environment variable '%s=%s' is active.", v, val),
				ComplianceTag: "CIS-Linux-3.4 / MITRE-T1090",
			})
		}
	}
	return results
}

// scanHostsFile reads a hosts file and extracts non-loopback host aliases.
func scanHostsFile(filePath string) []NetworkConnectionResult {
	hostsFile, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer hostsFile.Close()
	return parseHostAliases(hostsFile)
}

// isLoopbackOrMulticastIP returns true for IPv4/IPv6 loopback and multicast addresses.
func isLoopbackOrMulticastIP(ip string) bool {
	return ip == "127.0.0.1" || ip == "::1" || strings.HasPrefix(ip, "fe00::") || strings.HasPrefix(ip, "ff00::")
}

// parseHostAliases scans lines from an /etc/hosts format reader and returns non-loopback host mappings.
func parseHostAliases(r io.Reader) []NetworkConnectionResult {
	if r == nil {
		return nil
	}
	var results []NetworkConnectionResult
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			ip := fields[0]
			if isLoopbackOrMulticastIP(ip) {
				continue
			}
			hostnames := strings.Join(fields[1:], ", ")
			results = append(results, NetworkConnectionResult{
				Protocol:      "hosts",
				LocalAddr:     ip,
				ProcessName:   hostnames,
				State:         "HOST-ALIAS",
				RiskLevel:     "INFO",
				IsDangerous:   false,
				Reason:        fmt.Sprintf("Internal infrastructure host mapping: %s -> %s", ip, hostnames),
				ComplianceTag: "CIS-Linux-3.4 / MITRE-T1016",
			})
		}
	}
	return results
}

// scanResolvConf reads a resolv.conf file and extracts configured search domains.
func scanResolvConf(filePath string) []NetworkConnectionResult {
	resolvFile, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer resolvFile.Close()
	return parseResolvSearchDomains(resolvFile)
}

// parseResolvSearchDomains parses search and domain entries from an /etc/resolv.conf format reader.
func parseResolvSearchDomains(r io.Reader) []NetworkConnectionResult {
	if r == nil {
		return nil
	}
	var results []NetworkConnectionResult
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "search ") || strings.HasPrefix(line, "domain ") {
			domains := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "search"), "domain"))
			if domains != "" && domains != "local" {
				results = append(results, NetworkConnectionResult{
					Protocol:      "dns-search",
					LocalAddr:     "resolv.conf",
					ProcessName:   domains,
					State:         "SEARCH-DOMAIN",
					RiskLevel:     "INFO",
					IsDangerous:   false,
					Reason:        fmt.Sprintf("Internal corporate DNS search domain configured: %s", domains),
					ComplianceTag: "CIS-Linux-3.4 / MITRE-T1016",
				})
			}
		}
	}
	return results
}

// netPortInfo describes a well-known local service port and its base risk level.
type netPortInfo struct {
	name     string
	baseRisk string
}

// knownNetPortRisks maps well-known local service ports to likely service names and base risk levels.
var knownNetPortRisks = map[int]netPortInfo{
	// LPE Gold Mine — always CRITICAL regardless of scope
	3306:  {"MySQL", "CRITICAL"},
	5432:  {"PostgreSQL", "CRITICAL"},
	6379:  {"Redis", "CRITICAL"},
	27017: {"MongoDB", "CRITICAL"},
	2375:  {"Docker API (unauthenticated)", "CRITICAL"},
	2376:  {"Docker API (TLS)", "CRITICAL"},
	11211: {"Memcached", "CRITICAL"},
	9000:  {"PHP-FPM", "CRITICAL"},
	// HIGH base risk
	2049: {"NFS", "HIGH"},
	21:   {"FTP", "HIGH"},
	23:   {"Telnet", "HIGH"},
	512:  {"rexec", "HIGH"},
	513:  {"rlogin", "HIGH"},
	514:  {"rsh", "HIGH"},
	// MEDIUM base risk
	631:  {"CUPS (printing)", "MEDIUM"},
	139:  {"Samba/NetBIOS", "MEDIUM"},
	445:  {"SMB/Samba", "MEDIUM"},
	111:  {"RPC/portmapper", "MEDIUM"},
	25:   {"SMTP", "MEDIUM"},
	110:  {"POP3", "MEDIUM"},
	143:  {"IMAP", "MEDIUM"},
	389:  {"LDAP", "MEDIUM"},
	8080: {"HTTP Proxy/App", "MEDIUM"},
	8443: {"HTTPS App", "MEDIUM"},
	9090: {"Web App", "MEDIUM"},
	5900: {"VNC", "MEDIUM"},
	3389: {"RDP", "MEDIUM"},
}

// procNetEntry holds parsed fields from a single /proc/net/{tcp,tcp6,udp,udp6} line.
type procNetEntry struct {
	localIP    string
	localPort  int
	remoteIP   string
	remotePort int
	state      string
	uid        int
	inode      string
}

// scanNetFile opens a /proc/net/{tcp,tcp6,udp,udp6} file and parses its socket entries.
func scanNetFile(filePath string, protocol string, inodeMap map[string]socketProcessInfo) []NetworkConnectionResult {
	file, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer file.Close()
	return parseProcNetReader(file, protocol, inodeMap)
}

// parseProcNetReader streams /proc/net/{tcp,udp}* lines from r and returns graded connection findings.
func parseProcNetReader(r io.Reader, protocol string, inodeMap map[string]socketProcessInfo) []NetworkConnectionResult {
	if r == nil {
		return nil
	}
	var results []NetworkConnectionResult
	scanner := newLineScanner(r)
	isFirstLine := true
	for scanner.Scan() {
		if isFirstLine {
			isFirstLine = false
			continue
		}
		entry, ok := parseProcNetLine(scanner.Text(), protocol)
		if !ok {
			continue
		}
		if res, keep := classifyProcNetEntry(entry, protocol, inodeMap); keep {
			results = append(results, res)
		}
	}
	return results
}

// parseProcNetLine parses a single data line from /proc/net/{tcp,tcp6,udp,udp6}.
func parseProcNetLine(line, protocol string) (procNetEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return procNetEntry{}, false
	}
	localIP, localPort := parseAddr(fields[1], protocol)
	remoteIP, remotePort := parseAddr(fields[2], protocol)
	uid, _ := strconv.Atoi(fields[7])
	return procNetEntry{
		localIP:    localIP,
		localPort:  localPort,
		remoteIP:   remoteIP,
		remotePort: remotePort,
		state:      getConnectionState(fields[3]),
		uid:        uid,
		inode:      fields[9],
	}, true
}

// classifyProcNetEntry filters and risk-grades a parsed /proc/net socket entry.
func classifyProcNetEntry(entry procNetEntry, protocol string, inodeMap map[string]socketProcessInfo) (NetworkConnectionResult, bool) {
	if entry.state != "LISTEN" && entry.state != "ESTABLISHED" {
		return NetworkConnectionResult{}, false
	}
	// Skip outbound ephemeral client connections
	if entry.state == "ESTABLISHED" && entry.localPort >= 32768 {
		return NetworkConnectionResult{}, false
	}
	// Skip common benign ports and local loopback DNS stub resolvers (e.g. systemd-resolved on 127.0.0.53:53)
	if entry.localPort == 22 || entry.localPort == 80 || entry.localPort == 443 {
		return NetworkConnectionResult{}, false
	}
	if entry.localPort == 53 && (strings.HasPrefix(entry.localIP, "127.") || entry.localIP == "::1") {
		return NetworkConnectionResult{}, false
	}

	procName := "unknown"
	procPID := 0
	if info, ok := inodeMap[entry.inode]; ok {
		procName = info.Name
		procPID = info.PID
	}

	svc, known := knownNetPortRisks[entry.localPort]
	if known && procName == "unknown" {
		procName = fmt.Sprintf("unknown (likely: %s)", svc.name)
	}

	baseRisk := "INFO"
	if known {
		baseRisk = svc.baseRisk
	} else if entry.uid == 0 {
		baseRisk = "MEDIUM" // Unknown root service — default medium
	}

	isExposedAll := (entry.localIP == "0.0.0.0" || entry.localIP == "::") && entry.state == "LISTEN"
	isLocalhost := (strings.HasPrefix(entry.localIP, "127.") || entry.localIP == "::1") && entry.state == "LISTEN"

	// Ephemeral high ports on 0.0.0.0 → skip (dynamic RPC/NFS helper ports)
	if isExposedAll && entry.localPort >= 32768 {
		return NetworkConnectionResult{}, false
	}
	// Non-root, non-known-service, not exposed → skip (noise)
	if !known && entry.uid != 0 && !isExposedAll && !isLocalhost {
		return NetworkConnectionResult{}, false
	}

	finalRisk, reason, ok := gradeNetConnectionRisk(baseRisk, svc.name, entry.uid, isExposedAll, isLocalhost)
	if !ok {
		return NetworkConnectionResult{}, false
	}

	isDangerous := finalRisk == "CRITICAL" || finalRisk == "HIGH"
	remediation := ""
	if isDangerous || isExposedAll {
		remediation = fmt.Sprintf("Bind service on port %d to 127.0.0.1 or configure host firewall (iptables/nftables)", entry.localPort)
	}

	return NetworkConnectionResult{
		Protocol:      protocol,
		LocalAddr:     entry.localIP,
		LocalPort:     entry.localPort,
		RemoteAddr:    entry.remoteIP,
		RemotePort:    entry.remotePort,
		State:         entry.state,
		PID:           procPID,
		ProcessName:   procName,
		IsDangerous:   isDangerous,
		RiskLevel:     finalRisk,
		Reason:        reason,
		Remediation:   remediation,
		ComplianceTag: "CIS-Linux-2.1.1 / NIST-SC-7",
	}, true
}

// gradeNetConnectionRisk computes the final risk level and reason for a socket entry.
func gradeNetConnectionRisk(baseRisk, svcName string, uid int, isExposedAll, isLocalhost bool) (finalRisk, reason string, ok bool) {
	finalRisk = baseRisk
	switch baseRisk {
	case "CRITICAL":
		if isLocalhost {
			reason = fmt.Sprintf("LPE Gold Mine: %s on localhost contains credentials or exploitable logic.", svcName)
		} else {
			reason = fmt.Sprintf("EXPOSED LPE Gold Mine: %s exposed on all interfaces — credentials or exploitable logic accessible from network.", svcName)
		}
	case "HIGH":
		if isExposedAll {
			finalRisk = "CRITICAL" // HIGH service on all interfaces → promote to CRITICAL
			reason = fmt.Sprintf("High-risk service (%s) exposed on all interfaces — direct attack surface from network.", svcName)
		} else {
			reason = fmt.Sprintf("High-risk service (%s) listening locally.", svcName)
		}
	case "MEDIUM":
		if isExposedAll && uid == 0 {
			finalRisk = "HIGH" // MEDIUM root service on all interfaces → promote to HIGH
			reason = fmt.Sprintf("Root-owned service (%s) exposed on all interfaces — misconfig may enable lateral movement.", svcName)
		} else if isLocalhost && uid == 0 {
			reason = fmt.Sprintf("Root-owned %s on localhost — check for local exploitation or credential exposure.", svcName)
		} else {
			reason = fmt.Sprintf("Service (%s) listening — review configuration.", svcName)
		}
	default: // INFO / unknown
		if isExposedAll && uid == 0 {
			finalRisk = "MEDIUM"
			reason = "Unknown root service exposed on all interfaces — review manually."
		} else if isLocalhost && uid == 0 {
			finalRisk = "MEDIUM"
			reason = "Unknown root service on localhost — review manually."
		} else {
			// Not interesting enough — skip
			return "", "", false
		}
	}
	return finalRisk, reason, true
}

type socketProcessInfo struct {
	Name string
	PID  int
}

// collectProcNetInodes streams a /proc/net/* table and records active socket inodes.
func collectProcNetInodes(filePath string, targets map[string]bool) {
	file, err := os.Open(filePath)
	if err != nil {
		return
	}
	defer file.Close()

	scanner := newLineScanner(file)
	isFirstLine := true
	for scanner.Scan() {
		if isFirstLine {
			isFirstLine = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 10 && fields[9] != "0" {
			targets[fields[9]] = true
		}
	}
}

// collectProcNetInodesFrom reads network connection tables to extract active socket inodes.
func collectProcNetInodesFrom(netFiles []netFileTarget) map[string]bool {
	targets := make(map[string]bool)
	for _, nf := range netFiles {
		collectProcNetInodes(nf.path, targets)
	}
	return targets
}

// buildInodeMap scans /proc to map socket inodes to process names and PIDs,
// filtering exclusively against active connection inodes for performance.
func buildInodeMap(targetInodes map[string]bool) map[string]socketProcessInfo {
	return buildInodeMapFromProcRoot(targetInodes, "/proc")
}

// buildInodeMapFromProcRoot scans procRoot to map socket inodes to process names and PIDs,
// filtering exclusively against active connection inodes. Uses unified ProcSnapshot when
// scanning live /proc (OPT-04) with direct walk fallback.
func buildInodeMapFromProcRoot(targetInodes map[string]bool, procRoot string) map[string]socketProcessInfo {
	m := make(map[string]socketProcessInfo)
	if len(targetInodes) == 0 || procRoot == "" {
		return m
	}

	// 1. Resolve from unified ProcSnapshot if scanning live /proc (OPT-04)
	if procRoot == "/proc" {
		if snap, err := GetProcSnapshot(); err == nil && snap != nil {
			for inode := range targetInodes {
				if info, ok := snap.GetSocketProcessInfo(inode); ok {
					m[inode] = info
				}
			}
			return m
		}
	}

	// 2. Direct procRoot walk
	pDir, err := os.Open(procRoot)
	if err != nil {
		return m
	}
	defer pDir.Close()

	entries, _ := pDir.Readdirnames(-1)
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry)
		if err != nil {
			continue
		}

		fdPath := filepath.Join(procRoot, entry, "fd")
		fds, err := os.ReadDir(fdPath)
		if err != nil {
			continue
		}

		procName := ""
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdPath, fd.Name()))
			if err == nil && strings.HasPrefix(link, "socket:[") {
				inode := strings.TrimPrefix(strings.TrimSuffix(link, "]"), "socket:[")
				if targetInodes[inode] {
					if procName == "" {
						comm, _ := os.ReadFile(filepath.Join(procRoot, entry, "comm"))
						procName = strings.TrimSpace(string(comm))
						if procName == "" {
							procName = fmt.Sprintf("PID %d", pid)
						}
					}
					m[inode] = socketProcessInfo{Name: procName, PID: pid}
				}
			}
		}
	}
	return m
}

// parseAddr converts the hex strings in /proc/net/tcp to readable IP:Port
func parseAddr(hexStr string, protocol string) (string, int) {
	parts := strings.Split(hexStr, ":")
	if len(parts) != 2 {
		return "unknown", 0
	}

	port, _ := strconv.ParseInt(parts[1], 16, 32)
	ipHex, _ := hex.DecodeString(parts[0])

	// IPv4 is stored in little-endian in /proc/net/tcp
	if strings.HasSuffix(protocol, "6") {
		// Simplified IPv6 parsing using standard net.IP
		return net.IP(ipHex).String(), int(port)
	}

	// IPv4 Little-Endian to Big-Endian conversion
	if len(ipHex) == 4 {
		return fmt.Sprintf("%d.%d.%d.%d", ipHex[3], ipHex[2], ipHex[1], ipHex[0]), int(port)
	}

	return net.IP(ipHex).String(), int(port)
}

// getConnectionState maps the hex state code from /proc/net/tcp to a human-readable string
func getConnectionState(stateHex string) string {
	switch stateHex {
	case "01":
		return "ESTABLISHED"
	case "02":
		return "SYN_SENT"
	case "03":
		return "SYN_RECV"
	case "04":
		return "FIN_WAIT1"
	case "05":
		return "FIN_WAIT2"
	case "06":
		return "TIME_WAIT"
	case "07":
		return "CLOSE"
	case "08":
		return "CLOSE_WAIT"
	case "09":
		return "LAST_ACK"
	case "0A":
		return "LISTEN"
	case "0B":
		return "CLOSING"
	default:
		return "UNKNOWN"
	}
}
