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

// SystemdOverrideResult represents a misconfiguration or writable drop-in in systemd unit overrides.
type SystemdOverrideResult = models.SystemdOverrideResult

var systemdSearchPaths = []string{
	"/etc/systemd/system",
	"/lib/systemd/system",
	"/usr/lib/systemd/system",
}

// ScanSystemdOverrides audits systemd drop-in override directories (*.service.d) for
// writable directory permissions, writable .conf files, or ExecStart overrides pointing to writable binaries.
func ScanSystemdOverrides() ([]SystemdOverrideResult, error) {
	return scanSystemdOverridesInternal(systemdSearchPaths)
}

// scanSystemdOverridesInternal audits the given systemd search paths for writable
// drop-in override directories, .conf files, and ExecStart* executable targets.
func scanSystemdOverridesInternal(searchPaths []string) ([]SystemdOverrideResult, error) {
	var results []SystemdOverrideResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	for _, basePath := range searchPaths {
		entries, err := os.ReadDir(basePath)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			results = append(results, auditOverrideDir(basePath, entry, userCtx)...)
		}
	}

	return results, nil
}

// auditOverrideDir audits a single systemd drop-in override directory and its .conf files.
func auditOverrideDir(basePath string, entry os.DirEntry, userCtx *UserContext) []SystemdOverrideResult {
	if !entry.IsDir() {
		return nil
	}
	serviceName, ok := extractOverrideServiceName(entry.Name())
	if !ok {
		return nil
	}

	var results []SystemdOverrideResult
	dirPath := filepath.Join(basePath, entry.Name())
	if dirInfo, err := entry.Info(); err == nil && isFileInfoWritable(userCtx, dirInfo) {
		results = append(results, buildWritableOverrideDirResult(dirPath, serviceName))
	}

	confEntries, err := os.ReadDir(dirPath)
	if err != nil {
		return results
	}
	for _, confEntry := range confEntries {
		results = append(results, auditOverrideConfFile(dirPath, serviceName, confEntry, userCtx)...)
	}
	return results
}

// auditOverrideConfFile audits a single .conf file inside a systemd override directory.
func auditOverrideConfFile(dirPath, serviceName string, confEntry os.DirEntry, userCtx *UserContext) []SystemdOverrideResult {
	if confEntry.IsDir() || !strings.HasSuffix(confEntry.Name(), ".conf") {
		return nil
	}
	confPath := filepath.Join(dirPath, confEntry.Name())
	confInfo, err := confEntry.Info()
	if err != nil {
		return nil
	}

	var results []SystemdOverrideResult
	if isFileInfoWritable(userCtx, confInfo) {
		results = append(results, buildWritableOverrideConfResult(confPath, serviceName))
	}
	parseConfDirectives(confPath, serviceName, userCtx, &results)
	return results
}

// extractOverrideServiceName strips supported systemd drop-in directory suffixes and reports whether dirName is valid.
func extractOverrideServiceName(dirName string) (string, bool) {
	for _, suffix := range []string{".service.d", ".target.d", ".socket.d"} {
		if strings.HasSuffix(dirName, suffix) {
			return strings.TrimSuffix(dirName, suffix), true
		}
	}
	return "", false
}

// isFileInfoWritable evaluates POSIX DAC write permission for info against userCtx.
func isFileInfoWritable(userCtx *UserContext, info os.FileInfo) bool {
	if info == nil || userCtx == nil {
		return false
	}
	uid, gid := getSyscallOwnership(info)
	mode := uint32(info.Mode().Perm())
	return userCtx.CanWrite(uid, gid, mode)
}

// buildWritableOverrideDirResult constructs a finding for a writable systemd override directory.
func buildWritableOverrideDirResult(dirPath, serviceName string) SystemdOverrideResult {
	return SystemdOverrideResult{
		Path:          dirPath,
		ServiceName:   serviceName,
		Type:          "systemd_override_dir_writable",
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("Systemd override directory '%s' for service '%s' is writable by current user", dirPath, serviceName),
		ExploitHint:   fmt.Sprintf("echo -e '[Service]\\nExecStart=/tmp/rootbash\\n' > %s/evil.conf && systemctl daemon-reload", dirPath),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s && systemctl daemon-reload", dirPath, dirPath),
		ComplianceTag: "CIS-Linux-5.1.9 / NIST-CM-6",
		IsDangerous:   true,
	}
}

// buildWritableOverrideConfResult constructs a finding for a writable systemd drop-in .conf file.
func buildWritableOverrideConfResult(confPath, serviceName string) SystemdOverrideResult {
	return SystemdOverrideResult{
		Path:          confPath,
		ServiceName:   serviceName,
		Type:          "systemd_override_conf_writable",
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("Systemd drop-in override file '%s' (service '%s') is writable by current user", confPath, serviceName),
		ExploitHint:   fmt.Sprintf("echo -e '[Service]\\nExecStart=/tmp/rootshell\\n' >> %s && systemctl daemon-reload", confPath),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0644 %s && systemctl daemon-reload", confPath, confPath),
		ComplianceTag: "CIS-Linux-5.1.9 / NIST-CM-6",
		IsDangerous:   true,
	}
}

// buildWritableOverrideExecResult constructs a finding for a writable binary referenced in a systemd override file.
func buildWritableOverrideExecResult(targetBin, confPath, serviceName string) SystemdOverrideResult {
	return SystemdOverrideResult{
		Path:          targetBin,
		ServiceName:   serviceName,
		Type:          "systemd_override_exec_writable",
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("Executable '%s' referenced in systemd override '%s' is writable by current user", targetBin, confPath),
		ExploitHint:   fmt.Sprintf("Overwrite '%s' with payload -> root execution on service '%s' start", targetBin, serviceName),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", targetBin, targetBin),
		ComplianceTag: "CIS-Linux-5.1.9 / NIST-SI-7",
		IsDangerous:   true,
	}
}

func parseConfDirectives(confPath string, serviceName string, userCtx *UserContext, results *[]SystemdOverrideResult) {
	file, err := os.Open(confPath)
	if err != nil {
		return
	}
	defer file.Close()

	for _, targetBin := range parseSystemdExecTargets(file) {
		if binInfo, err := os.Stat(targetBin); err == nil && isFileInfoWritable(userCtx, binInfo) {
			*results = append(*results, buildWritableOverrideExecResult(targetBin, confPath, serviceName))
		}
	}
}

// parseSystemdExecTargets extracts absolute executable paths from systemd ExecStart* directives.
func parseSystemdExecTargets(r io.Reader) []string {
	if r == nil {
		return nil
	}
	var targets []string
	scanner := newLineScanner(r)
	firstLine := true
	for scanner.Scan() {
		text := scanner.Text()
		if firstLine {
			text = strings.TrimPrefix(text, "\uFEFF")
			firstLine = false
		}
		line := strings.TrimSpace(text)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "ExecStart=") &&
			!strings.HasPrefix(line, "ExecStartPre=") &&
			!strings.HasPrefix(line, "ExecStartPost=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		if target := extractSystemdExecBinary(parts[1]); target != "" {
			targets = append(targets, target)
		}
	}
	return targets
}

// extractSystemdExecBinary strips systemd command modifiers (-, @, +, !, !!) and
// extracts the first executable token (supporting double/single quotes and escaped spaces)
// if it resolves to an absolute path starting with "/".
func extractSystemdExecBinary(execCmd string) string {
	execCmd = strings.TrimSpace(execCmd)
	execCmd = strings.TrimLeft(execCmd, "-@+!")
	execCmd = strings.TrimSpace(execCmd)
	if execCmd == "" {
		return ""
	}

	var token string
	if execCmd[0] == '"' || execCmd[0] == '\'' {
		quote := execCmd[0]
		var b strings.Builder
		closed := false
		for i := 1; i < len(execCmd); i++ {
			c := execCmd[i]
			if c == '\\' && i+1 < len(execCmd) && (execCmd[i+1] == quote || execCmd[i+1] == '\\') {
				i++
				b.WriteByte(execCmd[i])
				continue
			}
			if c == quote {
				closed = true
				break
			}
			b.WriteByte(c)
		}
		if !closed {
			return ""
		}
		token = b.String()
	} else {
		var b strings.Builder
		for i := 0; i < len(execCmd); i++ {
			c := execCmd[i]
			if c == '\\' && i+1 < len(execCmd) {
				i++
				b.WriteByte(execCmd[i])
				continue
			}
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' {
				break
			}
			b.WriteByte(c)
		}
		token = b.String()
	}

	if strings.HasPrefix(token, "/") {
		return token
	}
	return ""
}

func getSyscallOwnership(info os.FileInfo) (int, int) {
	if sys := info.Sys(); sys != nil {
		if stat, ok := sys.(*syscall.Stat_t); ok {
			return int(stat.Uid), int(stat.Gid)
		}
	}
	return 0, 0
}
