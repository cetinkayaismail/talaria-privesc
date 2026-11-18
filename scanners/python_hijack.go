package scanners

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"talaria/models"
)

// PythonHijackResult represents a detected Python library or path hijacking vulnerability.
type PythonHijackResult = models.PythonHijackResult

var commonHijackModules = []string{"os", "sys", "requests", "yaml", "json", "subprocess", "shutil", "urllib", "logging"}

// ScanPythonHijack audits system Python search paths and root-owned Python scripts for library hijacking vectors.
func ScanPythonHijack() ([]PythonHijackResult, error) {
	userCtx := GetUserContext()
	if userCtx == nil {
		return nil, nil
	}

	seen := make(map[string]bool)
	results := auditPythonSearchPaths(discoverPythonSearchPaths(), userCtx, seen)
	scriptResults := auditPythonScriptDirs(discoverRootPythonScripts(), userCtx, seen)
	results = append(results, scriptResults...)
	return results, nil
}

// auditPythonSearchPaths checks each directory in dirs for writability by userCtx and builds findings.
func auditPythonSearchPaths(dirs []string, userCtx *UserContext, seen map[string]bool) []PythonHijackResult {
	if userCtx == nil {
		return nil
	}
	if seen == nil {
		seen = make(map[string]bool)
	}

	var results []PythonHijackResult
	for _, dirPath := range dirs {
		info, err := os.Stat(dirPath)
		if err != nil || !info.IsDir() {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) || seen[dirPath] {
			continue
		}
		seen[dirPath] = true
		results = append(results, buildSearchPathFinding(dirPath))
	}
	return results
}

func buildSearchPathFinding(dirPath string) PythonHijackResult {
	return PythonHijackResult{
		Type:          "Writable Search Path",
		Path:          dirPath,
		RiskLevel:     "HIGH",
		Reason:        fmt.Sprintf("System-wide Python module path '%s' is writable by unprivileged user", dirPath),
		ExploitHint:   fmt.Sprintf("Plant a malicious '%s.py' in %s: echo 'import os; os.setuid(0); os.system(\"/bin/bash\")' > %s/requests.py", commonHijackModules[2], dirPath, dirPath),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", dirPath, dirPath),
		ComplianceTag: "CIS-Linux-6.2.8 / NIST-AC-6",
		IsDangerous:   true,
	}
}

// auditPythonScriptDirs checks each script's parent directory for writability by userCtx and builds findings.
func auditPythonScriptDirs(scripts []string, userCtx *UserContext, seen map[string]bool) []PythonHijackResult {
	if userCtx == nil {
		return nil
	}
	if seen == nil {
		seen = make(map[string]bool)
	}

	var results []PythonHijackResult
	for _, scriptPath := range scripts {
		if info, err := os.Stat(scriptPath); err != nil || info.IsDir() {
			continue
		}
		scriptDir := filepath.Dir(scriptPath)
		dirInfo, err := os.Stat(scriptDir)
		if err != nil || !dirInfo.IsDir() {
			continue
		}
		dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
		if !ok || !userCtx.CanWrite(int(dirStat.Uid), int(dirStat.Gid), dirStat.Mode) || seen["scriptdir:"+scriptDir] {
			continue
		}
		seen["scriptdir:"+scriptDir] = true
		results = append(results, buildScriptDirFinding(scriptPath, scriptDir))
	}
	return results
}

func buildScriptDirFinding(scriptPath, scriptDir string) PythonHijackResult {
	importedModule := extractFirstImport(scriptPath)
	if importedModule == "" {
		importedModule = "os"
	}
	return PythonHijackResult{
		Type:          "Writable Script Directory",
		Path:          scriptDir,
		ScriptName:    scriptPath,
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("Root-owned Python script '%s' resides in a user-writable directory '%s' (sys.path[0] library hijacking)", filepath.Base(scriptPath), scriptDir),
		ExploitHint:   fmt.Sprintf("Plant '%s.py' in %s: echo 'import os; os.setuid(0); os.system(\"/bin/bash\")' > %s/%s.py", importedModule, scriptDir, scriptDir, importedModule),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", scriptDir, scriptDir),
		ComplianceTag: "CIS-Linux-5.1.2 / NIST-AC-6",
		IsDangerous:   true,
	}
}

// discoverPythonSearchPaths collects common system Python library and package directories.
func discoverPythonSearchPaths() []string {
	var paths []string

	// Standard base directories
	prefixes := []string{"/usr/local/lib", "/usr/lib"}
	versions := []string{"python3", "python3.8", "python3.9", "python3.10", "python3.11", "python3.12", "python3.13", "python2.7"}

	for _, prefix := range prefixes {
		for _, ver := range versions {
			paths = append(paths, filepath.Join(prefix, ver, "dist-packages"))
			paths = append(paths, filepath.Join(prefix, ver, "site-packages"))
		}
	}

	// Environment / shared paths
	paths = append(paths, "/var/lib/python", "/opt/python", "/usr/share/python")
	return paths
}

// discoverRootPythonScripts inspects common automation locations for Python scripts.
func discoverRootPythonScripts() []string {
	var scripts []string
	seen := make(map[string]bool)

	// Check crontabs
	cronFiles := []string{"/etc/crontab"}
	if entries, err := os.ReadDir("/etc/cron.d"); err == nil {
		for _, e := range entries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				cronFiles = append(cronFiles, filepath.Join("/etc/cron.d", e.Name()))
			}
		}
	}
	for _, cFile := range cronFiles {
		if file, err := os.Open(cFile); err == nil {
			scripts = append(scripts, parseCronPythonScripts(file, seen)...)
			file.Close()
		}
	}

	// Check systemd services
	serviceDirs := []string{"/etc/systemd/system", "/lib/systemd/system"}
	for _, sDir := range serviceDirs {
		entries, err := os.ReadDir(sDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".service") {
				continue
			}
			if file, err := os.Open(filepath.Join(sDir, e.Name())); err == nil {
				scripts = append(scripts, parseServicePythonScripts(file, seen)...)
				file.Close()
			}
		}
	}

	return scripts
}

// parseCronPythonScripts extracts absolute .py paths from cron lines.
func parseCronPythonScripts(r io.Reader, seen map[string]bool) []string {
	if r == nil {
		return nil
	}
	if seen == nil {
		seen = make(map[string]bool)
	}

	var scripts []string
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimPrefix(strings.TrimSpace(scanner.Text()), "\ufeff")
		if strings.HasPrefix(line, "#") || line == "" || !strings.Contains(line, ".py") {
			continue
		}
		for _, part := range strings.Fields(line) {
			if strings.HasSuffix(part, ".py") && strings.HasPrefix(part, "/") && !seen[part] {
				seen[part] = true
				scripts = append(scripts, part)
			}
		}
	}
	return scripts
}

// parseServicePythonScripts extracts absolute .py paths from ExecStart= lines.
func parseServicePythonScripts(r io.Reader, seen map[string]bool) []string {
	if r == nil {
		return nil
	}
	if seen == nil {
		seen = make(map[string]bool)
	}

	var scripts []string
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimPrefix(strings.TrimSpace(scanner.Text()), "\ufeff")
		if !strings.HasPrefix(line, "ExecStart=") || !strings.Contains(line, ".py") {
			continue
		}
		for _, part := range strings.Fields(strings.TrimPrefix(line, "ExecStart=")) {
			if strings.HasSuffix(part, ".py") && strings.HasPrefix(part, "/") && !seen[part] {
				seen[part] = true
				scripts = append(scripts, part)
			}
		}
	}
	return scripts
}

var reImport = regexp.MustCompile(`(?m)^\s*(?:import|from)\s+([a-zA-Z0-9_]+)`)

// parseFirstImport returns the first non-__future__/non-sys module imported in r.
func parseFirstImport(r io.Reader) string {
	if r == nil {
		return ""
	}
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimPrefix(strings.TrimSpace(scanner.Text()), "\ufeff")
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if match := reImport.FindStringSubmatch(line); len(match) > 1 {
			mod := match[1]
			if mod != "__future__" && mod != "sys" {
				return mod
			}
		}
	}
	return ""
}

func extractFirstImport(scriptPath string) string {
	file, err := os.Open(scriptPath)
	if err != nil {
		return ""
	}
	defer file.Close()
	return parseFirstImport(file)
}
