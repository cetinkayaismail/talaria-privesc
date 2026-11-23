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

// XinetdResult represents an audit finding for a vulnerable or writable xinetd service configuration or binary.
type XinetdResult = models.XinetdResult

// xinetdServiceConfig holds parsed directives extracted from an xinetd service configuration.
type xinetdServiceConfig struct {
	serviceName  string
	serverBinary string
	isDisabled   bool
}

// ScanXinetd audits /etc/xinetd.d/ configuration files and target server binaries for unauthorized writability.
func ScanXinetd() ([]XinetdResult, error) {
	return scanXinetdInternal("/etc/xinetd.d")
}

// scanXinetdInternal scans an xinetd configuration directory for writable service configs and server binaries.
func scanXinetdInternal(xinetdDir string) ([]XinetdResult, error) {
	var results []XinetdResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	// 1. Early exit if directory does not exist (<0.1ms)
	dirInfo, err := os.Stat(xinetdDir)
	if err != nil || !dirInfo.IsDir() {
		return results, nil
	}

	entries, err := os.ReadDir(xinetdDir)
	if err != nil {
		return results, nil
	}

	for _, entry := range entries {
		results = append(results, auditXinetdEntry(xinetdDir, entry, userCtx)...)
	}

	return results, nil
}

// auditXinetdEntry inspects a single xinetd.d directory entry for config or server binary writability.
func auditXinetdEntry(xinetdDir string, entry os.DirEntry, userCtx *UserContext) []XinetdResult {
	if entry == nil || userCtx == nil {
		return nil
	}
	if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || strings.HasSuffix(entry.Name(), "~") {
		return nil
	}

	confPath := filepath.Join(xinetdDir, entry.Name())
	confInfo, err := entry.Info()
	if err != nil || !confInfo.Mode().IsRegular() {
		return nil
	}

	confWritable := isXinetdFileWritable(confInfo, userCtx)
	cfg, ok := readXinetdConfigFile(confPath, entry.Name())
	if !ok || cfg.isDisabled {
		return nil
	}

	var results []XinetdResult
	if confWritable {
		results = append(results, buildWritableXinetdConfigResult(confPath, cfg.serviceName, cfg.serverBinary))
	}

	if cfg.serverBinary != "" {
		if binInfo, bErr := os.Stat(cfg.serverBinary); bErr == nil && binInfo.Mode().IsRegular() && isXinetdFileWritable(binInfo, userCtx) {
			results = append(results, buildWritableXinetdServerResult(confPath, cfg.serviceName, cfg.serverBinary))
		}
	}

	return results
}

// readXinetdConfigFile opens confPath and parses its xinetd service directives, closing the file descriptor on return.
func readXinetdConfigFile(confPath, defaultName string) (xinetdServiceConfig, bool) {
	f, err := os.Open(confPath)
	if err != nil {
		return xinetdServiceConfig{}, false
	}
	defer f.Close()
	return parseXinetdConfig(f, defaultName), true
}

// parseXinetdConfig parses an xinetd service configuration stream into service name, server binary, and disabled state.
func parseXinetdConfig(r io.Reader, defaultName string) xinetdServiceConfig {
	cfg := xinetdServiceConfig{serviceName: defaultName}
	if r == nil {
		return cfg
	}

	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}

		if strings.HasPrefix(line, "service ") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				cfg.serviceName = parts[1]
			}
		}

		// Extract key and value split on '='
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			key := strings.ToLower(strings.TrimSpace(parts[0]))
			val := strings.TrimSpace(parts[1])
			// Strip trailing comments
			if cIdx := strings.Index(val, "#"); cIdx >= 0 {
				val = strings.TrimSpace(val[:cIdx])
			}
			if key == "disable" && strings.EqualFold(val, "yes") {
				cfg.isDisabled = true
			}
			if key == "server" && val != "" {
				cfg.serverBinary = val
			}
		}
	}
	return cfg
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
