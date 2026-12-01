package scanners

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"talaria/models"
)

const maxXinetdIncludeDepth = 8

// XinetdResult represents an audit finding for a vulnerable or writable xinetd service configuration or binary.
type XinetdResult = models.XinetdResult

// xinetdServiceConfig holds parsed directives extracted from an xinetd service configuration.
type xinetdServiceConfig struct {
	serviceName  string
	serverBinary string
	isDisabled   bool
}

// xinetdParsedFile holds all service blocks and includedir directives parsed from one xinetd config file.
type xinetdParsedFile struct {
	configs     []xinetdServiceConfig
	includeDirs []string
}

type xinetdParseState struct {
	inService    bool
	inDefaults   bool
	braceDepth   int
	sawOpenBrace bool
	current      xinetdServiceConfig
	loose        xinetdServiceConfig
	hasLoose     bool
}

// ScanXinetd audits /etc/xinetd.conf and /etc/xinetd.d/ configuration files and server binaries for writability.
func ScanXinetd() ([]XinetdResult, error) {
	return scanXinetdInternal("/etc/xinetd.conf", "/etc/xinetd.d")
}

// scanXinetdInternal scans one or more xinetd config files or directories for writable configs and server binaries.
func scanXinetdInternal(paths ...string) ([]XinetdResult, error) {
	var results []XinetdResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	visitedDirs := make(map[string]bool)
	visitedFiles := make(map[string]bool)
	for _, p := range paths {
		results = append(results, scanXinetdPath(p, userCtx, visitedDirs, visitedFiles, 0)...)
	}
	return results, nil
}

// scanXinetdPath dispatches either a single xinetd config file or a directory to the appropriate scanner.
func scanXinetdPath(path string, userCtx *UserContext, visitedDirs, visitedFiles map[string]bool, depth int) []XinetdResult {
	if path == "" || userCtx == nil || depth > maxXinetdIncludeDepth {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	if info.IsDir() {
		return scanXinetdDir(path, userCtx, visitedDirs, visitedFiles, depth)
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	return auditXinetdFile(path, info, userCtx, visitedDirs, visitedFiles, depth)
}

// scanXinetdDir scans an xinetd configuration directory while guarding against visited-directory cycles.
func scanXinetdDir(xinetdDir string, userCtx *UserContext, visitedDirs, visitedFiles map[string]bool, depth int) []XinetdResult {
	if depth > maxXinetdIncludeDepth || userCtx == nil {
		return nil
	}
	dirInfo, err := os.Stat(xinetdDir)
	if err != nil || !dirInfo.IsDir() {
		return nil
	}
	canon := canonicalXinetdPath(xinetdDir)
	if visitedDirs[canon] {
		return nil
	}
	visitedDirs[canon] = true

	var results []XinetdResult
	if dirInfo.IsDir() && isXinetdFileWritable(dirInfo, userCtx) {
		results = append(results, buildWritableXinetdDirResult(xinetdDir))
	}

	entries, err := os.ReadDir(xinetdDir)
	if err != nil {
		return results
	}

	for _, entry := range entries {
		results = append(results, auditXinetdEntry(xinetdDir, entry, userCtx, visitedDirs, visitedFiles, depth)...)
	}
	return results
}

// auditXinetdEntry filters directory entries and audits regular xinetd configuration files.
func auditXinetdEntry(xinetdDir string, entry os.DirEntry, userCtx *UserContext, visitedDirs, visitedFiles map[string]bool, depth int) []XinetdResult {
	if entry == nil || userCtx == nil {
		return nil
	}
	if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || strings.HasSuffix(entry.Name(), "~") {
		return nil
	}

	confPath := filepath.Join(xinetdDir, entry.Name())
	confInfo, err := os.Stat(confPath)
	if err != nil || !confInfo.Mode().IsRegular() {
		return nil
	}
	return auditXinetdFile(confPath, confInfo, userCtx, visitedDirs, visitedFiles, depth)
}

// auditXinetdFile evaluates writability of confPath, all enabled service server binaries, and included directories.
func auditXinetdFile(confPath string, confInfo os.FileInfo, userCtx *UserContext, visitedDirs, visitedFiles map[string]bool, depth int) []XinetdResult {
	canon := canonicalXinetdPath(confPath)
	if visitedFiles[canon] {
		return nil
	}
	visitedFiles[canon] = true

	defaultName := filepath.Base(confPath)
	parsed, ok := readXinetdConfigFile(confPath, defaultName)
	if !ok {
		return nil
	}

	var results []XinetdResult
	confWritable := isXinetdFileWritable(confInfo, userCtx)
	enabled := enabledXinetdConfigs(parsed.configs)

	if len(parsed.configs) == 0 {
		if confWritable {
			results = append(results, buildWritableXinetdConfigResult(confPath, defaultName, ""))
		}
	} else if len(enabled) > 0 {
		if confWritable {
			results = append(results, buildWritableXinetdConfigResult(confPath, enabled[0].serviceName, enabled[0].serverBinary))
		}
		seenBinaries := make(map[string]bool, len(enabled))
		for _, cfg := range enabled {
			if cfg.serverBinary == "" || seenBinaries[cfg.serverBinary] {
				continue
			}
			seenBinaries[cfg.serverBinary] = true
			if binInfo, bErr := os.Stat(cfg.serverBinary); bErr == nil && binInfo.Mode().IsRegular() && isXinetdFileWritable(binInfo, userCtx) {
				results = append(results, buildWritableXinetdServerResult(confPath, cfg.serviceName, cfg.serverBinary))
			}
		}
	}

	for _, incDir := range parsed.includeDirs {
		if !filepath.IsAbs(incDir) {
			incDir = filepath.Join(filepath.Dir(confPath), incDir)
		}
		results = append(results, scanXinetdDir(incDir, userCtx, visitedDirs, visitedFiles, depth+1)...)
	}
	return results
}

func enabledXinetdConfigs(configs []xinetdServiceConfig) []xinetdServiceConfig {
	var enabled []xinetdServiceConfig
	for _, cfg := range configs {
		if !cfg.isDisabled {
			enabled = append(enabled, cfg)
		}
	}
	return enabled
}

func canonicalXinetdPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = filepath.Clean(path)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	return abs
}

// readXinetdConfigFile opens confPath and parses all xinetd service blocks and includedir directives.
func readXinetdConfigFile(confPath, defaultName string) (xinetdParsedFile, bool) {
	f, err := os.Open(confPath)
	if err != nil {
		return xinetdParsedFile{}, false
	}
	defer f.Close()
	return parseXinetdFile(f, defaultName), true
}

// parseXinetdConfig parses the first/single xinetd service block from r, falling back to defaultName.
func parseXinetdConfig(r io.Reader, defaultName string) xinetdServiceConfig {
	cfgs := parseXinetdConfigs(r, defaultName)
	if len(cfgs) == 0 {
		return xinetdServiceConfig{serviceName: defaultName}
	}
	return cfgs[0]
}

// parseXinetdConfigs parses all xinetd service blocks from an xinetd configuration stream.
func parseXinetdConfigs(r io.Reader, defaultName string) []xinetdServiceConfig {
	return parseXinetdFile(r, defaultName).configs
}

// parseXinetdFile extracts service blocks and includedir directives from an xinetd configuration stream.
func parseXinetdFile(r io.Reader, defaultName string) xinetdParsedFile {
	var out xinetdParsedFile
	if r == nil {
		return out
	}

	var st xinetdParseState
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := cleanXinetdLine(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "includedir") {
			out.includeDirs = append(out.includeDirs, fields[1])
			continue
		}
		if handleXinetdBlockHeader(fields, line, defaultName, &st, &out) {
			continue
		}
		if st.inDefaults {
			st.updateBraces(line)
			if st.sawOpenBrace && st.braceDepth <= 0 {
				st.resetBlock()
			}
			continue
		}
		if st.inService {
			applyXinetdDirective(&st.current, line)
			st.updateBraces(line)
			if st.sawOpenBrace && st.braceDepth <= 0 {
				out.configs = append(out.configs, st.current)
				st.resetBlock()
			}
			continue
		}
		if applyXinetdDirective(&st.loose, line) {
			st.hasLoose = true
		}
	}

	if st.inService {
		out.configs = append(out.configs, st.current)
	} else if len(out.configs) == 0 && st.hasLoose {
		st.loose.serviceName = defaultName
		out.configs = append(out.configs, st.loose)
	}
	return out
}

func cleanXinetdLine(raw string) string {
	line := strings.TrimSpace(raw)
	line = strings.TrimPrefix(line, "\xef\xbb\xbf")
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = line[:idx]
	}
	return strings.TrimSpace(line)
}

func handleXinetdBlockHeader(fields []string, line, defaultName string, st *xinetdParseState, out *xinetdParsedFile) bool {
	if len(fields) == 0 {
		return false
	}
	firstLower := strings.ToLower(fields[0])
	if firstLower == "defaults" || strings.HasPrefix(firstLower, "defaults{") {
		if st.inService {
			out.configs = append(out.configs, st.current)
		}
		st.resetBlock()
		st.inDefaults = true
		st.updateBraces(line)
		if st.sawOpenBrace && st.braceDepth <= 0 {
			st.resetBlock()
		}
		return true
	}
	if firstLower == "service" && len(fields) >= 2 {
		if st.inService {
			out.configs = append(out.configs, st.current)
		}
		svcName := strings.TrimRight(fields[1], "{}")
		if svcName == "" {
			svcName = defaultName
		}
		st.resetBlock()
		st.inService = true
		st.current = xinetdServiceConfig{serviceName: svcName}
		if openIdx := strings.IndexByte(line, '{'); openIdx >= 0 {
			applyXinetdDirective(&st.current, line[openIdx+1:])
		}
		st.updateBraces(line)
		if st.sawOpenBrace && st.braceDepth <= 0 {
			out.configs = append(out.configs, st.current)
			st.resetBlock()
		}
		return true
	}
	return false
}

func (st *xinetdParseState) updateBraces(line string) {
	openCount := strings.Count(line, "{")
	closeCount := strings.Count(line, "}")
	if openCount > 0 {
		st.sawOpenBrace = true
	}
	st.braceDepth += openCount - closeCount
}

func (st *xinetdParseState) resetBlock() {
	st.inService = false
	st.inDefaults = false
	st.braceDepth = 0
	st.sawOpenBrace = false
	st.current = xinetdServiceConfig{}
}

func applyXinetdDirective(cfg *xinetdServiceConfig, line string) bool {
	cleaned := strings.TrimSpace(strings.Trim(line, "{}"))
	parts := strings.SplitN(cleaned, "=", 2)
	if len(parts) != 2 {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(parts[0]))
	val := strings.TrimSpace(parts[1])
	switch key {
	case "disable":
		if strings.EqualFold(val, "yes") {
			cfg.isDisabled = true
			return true
		}
		if strings.EqualFold(val, "no") {
			cfg.isDisabled = false
			return true
		}
	case "server":
		if val != "" {
			cfg.serverBinary = val
			return true
		}
	}
	return false
}

// isXinetdFileWritable checks whether a file is writable by userCtx (or group/world writable when running as UID 0).
func isXinetdFileWritable(info os.FileInfo, userCtx *UserContext) bool {
	if info == nil || userCtx == nil {
		return false
	}
	sys := info.Sys()
	if sys == nil {
		return false
	}
	stat, ok := sys.(*syscall.Stat_t)
	if !ok || stat == nil {
		return false
	}
	uid := int(stat.Uid)
	gid := int(stat.Gid)
	mode := uint32(info.Mode().Perm())
	if userCtx.UID != 0 {
		return userCtx.CanWrite(uid, gid, mode)
	}
	return (mode&syscall.S_IWOTH != 0) || (gid != 0 && (mode&syscall.S_IWGRP != 0))
}

// buildWritableXinetdConfigResult constructs a finding for a writable xinetd service configuration file.
func buildWritableXinetdConfigResult(confPath, serviceName, serverBinary string) XinetdResult {
	return XinetdResult{
		ConfigFile:    confPath,
		ServiceName:   serviceName,
		ServerBinary:  serverBinary,
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("xinetd service configuration file '%s' is writable by current user — attacker can modify 'server' directive to execute arbitrary root commands on network connection", confPath),
		ExploitHint:   fmt.Sprintf("sed -i 's|server.*|server = /tmp/rootshell|' %s", confPath),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0644 %s", confPath, confPath),
		ComplianceTag: "Legacy-Service-Hijack",
		IsDangerous:   true,
	}
}

// buildWritableXinetdServerResult constructs a finding for a writable xinetd server binary.
func buildWritableXinetdServerResult(confPath, serviceName, serverBinary string) XinetdResult {
	return XinetdResult{
		ConfigFile:    confPath,
		ServiceName:   serviceName,
		ServerBinary:  serverBinary,
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("Target server binary '%s' configured in xinetd service '%s' is writable by current user — replacing binary achieves root execution upon service trigger", serverBinary, serviceName),
		ExploitHint:   fmt.Sprintf("cp /tmp/rootshell %s", serverBinary),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", serverBinary, serverBinary),
		ComplianceTag: "Legacy-Service-Hijack",
		IsDangerous:   true,
	}
}

// buildWritableXinetdDirResult constructs a finding for a writable xinetd configuration or includedir directory.
func buildWritableXinetdDirResult(dirPath string) XinetdResult {
	return XinetdResult{
		ConfigFile:    dirPath,
		ServiceName:   "xinetd-includedir",
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("xinetd configuration directory '%s' is writable by current user — attacker can drop a new service config pointing 'server' to an arbitrary root-executed binary", dirPath),
		ExploitHint:   fmt.Sprintf("printf 'service pwn\\n{\\n    disable = no\\n    server = /tmp/rootshell\\n}\\n' > %s/pwn", dirPath),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", dirPath, dirPath),
		ComplianceTag: "Legacy-Service-Hijack",
		IsDangerous:   true,
	}
}
