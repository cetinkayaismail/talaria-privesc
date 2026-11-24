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

// PAMResult represents a vulnerability or misconfiguration found in PAM policies.
type PAMResult = models.PAMResult

// pamTargetKind identifies the category of target referenced in a PAM configuration line.
type pamTargetKind int

const (
	pamTargetExec pamTargetKind = iota
	pamTargetEnv
	pamTargetModule
)

// pamTargetRef represents a parsed executable, environment file, or module reference in a PAM line.
type pamTargetRef struct {
	kind  pamTargetKind
	value string
}

// pamParsedConfig holds all target references, @include paths, and nullok state parsed from a PAM file.
type pamParsedConfig struct {
	refs      []pamTargetRef
	includes  []string
	hasNullok bool
}

// maxPAMIncludeDepth bounds recursive @include traversal in PAM configuration files.
const maxPAMIncludeDepth = 8

// Security module search directories on Linux
var pamSecurityDirs = []string{
	"/lib/security",
	"/lib64/security",
	"/lib/x86_64-linux-gnu/security",
	"/usr/lib/security",
	"/usr/lib64/security",
	"/usr/lib/x86_64-linux-gnu/security",
}

// ScanPAM audits /etc/pam.d/ for writable PAM configuration files,
// writable pam_exec scripts, writable pam_env files, writable custom PAM modules (.so), and nullok usage.
func ScanPAM() ([]PAMResult, error) {
	return scanPAMInternal("/etc/pam.d")
}

// scanPAMInternal audits the given PAM configuration directory for writable policies and referenced targets.
func scanPAMInternal(pamDir string) ([]PAMResult, error) {
	var results []PAMResult
	userCtx := GetUserContext()

	entries, err := os.ReadDir(pamDir)
	if err != nil {
		return results, fmt.Errorf("pam: read directory %s: %w", pamDir, err)
	}

	visited := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		filePath := filepath.Join(pamDir, entry.Name())
		results = append(results, auditPAMFile(pamDir, filePath, userCtx, visited, 0)...)
	}

	return results, nil
}

// auditPAMFile inspects a single PAM configuration file and recursively audits @include targets with cycle and depth guarding.
func auditPAMFile(pamDir, filePath string, userCtx *UserContext, visited map[string]bool, depth int) []PAMResult {
	if depth > maxPAMIncludeDepth {
		return nil
	}
	cleanPath := filepath.Clean(filePath)
	if visited[cleanPath] || strings.HasPrefix(cleanPath, "/dev/") {
		return nil
	}
	visited[cleanPath] = true

	info, err := os.Stat(cleanPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(cleanPath); err == nil {
		if strings.HasPrefix(resolved, "/dev/") {
			return nil
		}
		if resInfo, statErr := os.Stat(resolved); statErr != nil || !resInfo.Mode().IsRegular() {
			return nil
		}
		if resolved != cleanPath {
			if visited[resolved] {
				return nil
			}
			visited[resolved] = true
		}
	}

	var results []PAMResult
	if isPAMFileInfoWritable(info, userCtx) {
		results = append(results, buildPAMConfigWritableResult(cleanPath))
	}

	file, err := os.Open(cleanPath)
	if err != nil {
		return results
	}
	cfg := parsePAMConfig(file)
	file.Close()

	entryName := filepath.Base(cleanPath)
	for _, ref := range cfg.refs {
		switch ref.kind {
		case pamTargetExec:
			if isPAMPathWritable(ref.value, userCtx) {
				results = append(results, buildPAMExecWritableResult(ref.value, entryName))
			}
		case pamTargetEnv:
			if isPAMPathWritable(ref.value, userCtx) {
				results = append(results, buildPAMEnvWritableResult(ref.value, entryName))
			}
		case pamTargetModule:
			if res, ok := auditPAMModuleRef(ref.value, entryName, userCtx); ok {
				results = append(results, res)
			}
		}
	}

	if cfg.hasNullok {
		results = append(results, buildPAMNullokResult(cleanPath))
	}

	for _, inc := range cfg.includes {
		incPath := inc
		if !filepath.IsAbs(incPath) {
			incPath = filepath.Join(pamDir, incPath)
		}
		results = append(results, auditPAMFile(pamDir, incPath, userCtx, visited, depth+1)...)
	}

	return results
}

// parsePAMConfig parses module/script/env refs, @include directives, and nullok usage from a PAM stream.
func parsePAMConfig(r io.Reader) pamParsedConfig {
	var cfg pamParsedConfig
	for _, line := range readPAMLogicalLines(r) {
		if inc, ok := parsePAMIncludeLine(line); ok {
			cfg.includes = append(cfg.includes, inc)
			continue
		}
		cfg.refs = append(cfg.refs, parsePAMLineRefs(line)...)
		if !cfg.hasNullok && hasPAMNullokToken(line) {
			cfg.hasNullok = true
		}
	}
	return cfg
}

// parsePAMConfigRefs reads a PAM configuration stream and extracts all target references line by line.
func parsePAMConfigRefs(r io.Reader) []pamTargetRef {
	if r == nil {
		return nil
	}

	var refs []pamTargetRef
	for _, line := range readPAMLogicalLines(r) {
		if _, ok := parsePAMIncludeLine(line); ok {
			continue
		}
		refs = append(refs, parsePAMLineRefs(line)...)
	}
	return refs
}

// readPAMLogicalLines reads a PAM stream, ignoring comment/blank lines and joining trailing '\' continuations.
func readPAMLogicalLines(r io.Reader) []string {
	if r == nil {
		return nil
	}

	var lines []string
	var pending strings.Builder
	flushPending := func() {
		if pending.Len() > 0 {
			lines = append(lines, pending.String())
			pending.Reset()
		}
	}

	scanner := newLineScanner(r)
	for scanner.Scan() {
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			flushPending()
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}

		rightTrimmed := strings.TrimRight(raw, " \t")
		continued := hasTrailingBackslashContinuation(rightTrimmed)
		part := rightTrimmed
		if continued {
			part = strings.TrimSuffix(rightTrimmed, "\\")
		}
		part = strings.TrimSpace(part)
		if part != "" {
			if pending.Len() > 0 {
				pending.WriteByte(' ')
			}
			pending.WriteString(part)
		}
		if !continued {
			flushPending()
		}
	}
	flushPending()
	return lines
}

// hasTrailingBackslashContinuation reports whether s ends with an unescaped backslash continuation.
func hasTrailingBackslashContinuation(s string) bool {
	count := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

// parsePAMIncludeLine extracts the target path from an '@include <target>' directive line.
func parsePAMIncludeLine(line string) (string, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "@include" {
		return "", false
	}
	if strings.HasPrefix(fields[1], "#") {
		return "", false
	}
	return fields[1], true
}

// hasPAMNullokToken reports whether an active PAM directive line contains the exact 'nullok' option token.
func hasPAMNullokToken(line string) bool {
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(f, "#") {
			break
		}
		if f == "nullok" {
			return true
		}
	}
	return false
}

// parsePAMLineRefs extracts pam_exec, pam_env, and .so module references from a single PAM directive line.
func parsePAMLineRefs(line string) []pamTargetRef {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil
	}

	fields := strings.Fields(line)
	var refs []pamTargetRef

	if strings.Contains(line, "pam_exec.so") {
		for _, f := range fields {
			if strings.HasPrefix(f, "/") {
				refs = append(refs, pamTargetRef{kind: pamTargetExec, value: f})
			}
		}
	}

	if strings.Contains(line, "pam_env.so") {
		for _, f := range fields {
			if strings.HasPrefix(f, "envfile=") || strings.HasPrefix(f, "user_envfile=") {
				parts := strings.SplitN(f, "=", 2)
				if len(parts) == 2 && strings.HasPrefix(parts[1], "/") {
					refs = append(refs, pamTargetRef{kind: pamTargetEnv, value: parts[1]})
				}
			}
		}
	}

	for _, f := range fields {
		if strings.HasSuffix(f, ".so") {
			refs = append(refs, pamTargetRef{kind: pamTargetModule, value: f})
		}
	}

	return refs
}

// auditPAMModuleRef resolves and checks writability for a relative or absolute PAM shared library reference.
func auditPAMModuleRef(modulePath, entryName string, userCtx *UserContext) (PAMResult, bool) {
	if !strings.HasPrefix(modulePath, "/") {
		for _, secDir := range pamSecurityDirs {
			fullPath := filepath.Join(secDir, modulePath)
			info, err := os.Stat(fullPath)
			if err != nil {
				continue
			}
			if isPAMFileInfoWritable(info, userCtx) {
				return buildPAMModuleWritableResult(fullPath, modulePath, entryName, true), true
			}
			break
		}
		return PAMResult{}, false
	}

	if isPAMPathWritable(modulePath, userCtx) {
		return buildPAMModuleWritableResult(modulePath, modulePath, entryName, false), true
	}
	return PAMResult{}, false
}

// isPAMPathWritable checks whether path exists and is writable by userCtx.
func isPAMPathWritable(path string, userCtx *UserContext) bool {
	if userCtx == nil {
		return false
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return isPAMFileInfoWritable(info, userCtx)
}

// isPAMFileInfoWritable checks whether the given file metadata is writable by userCtx.
func isPAMFileInfoWritable(info os.FileInfo, userCtx *UserContext) bool {
	if userCtx == nil || info == nil {
		return false
	}
	uid, gid := getFileOwnership(info)
	mode := uint32(info.Mode().Perm())
	return userCtx.CanWrite(uid, gid, mode)
}

// buildPAMConfigWritableResult constructs a finding for a writable PAM configuration file.
func buildPAMConfigWritableResult(filePath string) PAMResult {
	return PAMResult{
		Path:          filePath,
		Type:          "pam_config_writable",
		RiskLevel:     "CRITICAL",
		Reason:        "PAM configuration file is writable by current user (authentication bypass vector)",
		ExploitHint:   "echo 'auth sufficient pam_permit.so' >> " + filePath,
		Remediation:   "chown root:root " + filePath + " && chmod 0644 " + filePath,
		ComplianceTag: "CIS-Linux-5.3.3 / DISA-STIG-V-230360",
		IsDangerous:   true,
	}
}

// buildPAMNullokResult constructs a finding for a PAM configuration file permitting blank passwords via nullok.
func buildPAMNullokResult(filePath string) PAMResult {
	return PAMResult{
		Path:          filePath,
		Type:          "pam_nullok",
		RiskLevel:     "HIGH",
		Reason:        "PAM configuration permits empty passwords via 'nullok' option",
		ExploitHint:   "Authenticate to accounts with empty or blank passwords without providing credentials",
		Remediation:   "Remove 'nullok' from " + filePath + " (or run pam-auth-update)",
		ComplianceTag: "CIS-Linux-5.3.3.2.4 / DISA-STIG-V-230363",
		IsDangerous:   true,
	}
}

// buildPAMExecWritableResult constructs a finding for a writable script executed by pam_exec.
func buildPAMExecWritableResult(scriptPath, entryName string) PAMResult {
	return PAMResult{
		Path:          scriptPath,
		Type:          "pam_exec_writable",
		RiskLevel:     "CRITICAL",
		Reason:        "Script executed by pam_exec in " + entryName + " is writable",
		ExploitHint:   "echo 'chmod +s /bin/bash' >> " + scriptPath,
		Remediation:   "chown root:root " + scriptPath + " && chmod 0700 " + scriptPath,
		ComplianceTag: "CIS-Linux-5.3.3 / NIST-IA-2",
		IsDangerous:   true,
	}
}

// buildPAMEnvWritableResult constructs a finding for a writable environment file loaded by pam_env.
func buildPAMEnvWritableResult(envPath, entryName string) PAMResult {
	return PAMResult{
		Path:          envPath,
		Type:          "pam_env_writable",
		RiskLevel:     "HIGH",
		Reason:        "Environment file referenced by pam_env in " + entryName + " is writable",
		ExploitHint:   "echo 'LD_PRELOAD=/tmp/evil.so' >> " + envPath,
		Remediation:   "chown root:root " + envPath + " && chmod 0640 " + envPath,
		ComplianceTag: "CIS-Linux-5.3.3 / NIST-IA-5",
		IsDangerous:   true,
	}
}

// buildPAMModuleWritableResult constructs a finding for a writable relative or absolute PAM module.
func buildPAMModuleWritableResult(targetPath, moduleName, entryName string, isRelative bool) PAMResult {
	reason := "PAM module " + targetPath + " is writable by current user"
	exploitHint := "Overwrite " + targetPath + " with a malicious shared library"
	if isRelative {
		reason = "PAM module " + moduleName + " referenced in " + entryName + " is writable"
		exploitHint = "Overwrite " + targetPath + " with a custom malicious shared library"
	}

	return PAMResult{
		Path:          targetPath,
		Type:          "pam_module_writable",
		RiskLevel:     "CRITICAL",
		Reason:        reason,
		ExploitHint:   exploitHint,
		Remediation:   "chown root:root " + targetPath + " && chmod 0755 " + targetPath,
		ComplianceTag: "CIS-Linux-5.3.3 / NIST-SI-7",
		IsDangerous:   true,
	}
}

// Helper function to extract file UID/GID via syscall.Stat_t
func getFileOwnership(info os.FileInfo) (int, int) {
	if sys := info.Sys(); sys != nil {
		if stat, ok := sys.(*syscall.Stat_t); ok {
			return int(stat.Uid), int(stat.Gid)
		}
	}
	// Fallback stats reflect root ownership
	return 0, 0
}
