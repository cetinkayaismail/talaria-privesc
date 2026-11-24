package scanners

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"talaria/models"
)

// ModprobeResult represents a modprobe configuration or hook finding.
type ModprobeResult = models.ModprobeResult

var modprobeDirs = []string{
	"/etc/modprobe.d",
	"/lib/modprobe.d",
	"/usr/lib/modprobe.d",
}

type modprobeInstallDirective struct {
	Directive string
	Target    string
}

// extractModprobeTargets extracts unique absolute target paths from directive command arguments.
func extractModprobeTargets(args []string) []string {
	var targets []string
	seen := make(map[string]bool)
	for _, arg := range args {
		if arg == "#" {
			break
		}
		parts := strings.FieldsFunc(arg, func(r rune) bool {
			return r == ';' || r == '&' || r == '|'
		})
		for _, part := range parts {
			candidate := strings.Trim(part, "\"'")
			if len(candidate) > 1 && strings.HasPrefix(candidate, "/") && !seen[candidate] {
				seen[candidate] = true
				targets = append(targets, candidate)
			}
		}
	}
	return targets
}

// parseModprobeInstallTargets extracts install and remove commands referencing absolute executable paths.
func parseModprobeInstallTargets(r io.Reader) []modprobeInstallDirective {
	if r == nil {
		return nil
	}
	var targets []modprobeInstallDirective
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\xef\xbb\xbf"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || (fields[0] != "install" && fields[0] != "remove") {
			continue
		}
		for _, target := range extractModprobeTargets(fields[2:]) {
			targets = append(targets, modprobeInstallDirective{
				Directive: line,
				Target:    target,
			})
		}
	}
	return targets
}

// scanModprobeInstallTargets audits absolute binaries invoked by install/remove directives in confPath.
func scanModprobeInstallTargets(confPath string, userCtx *UserContext) []ModprobeResult {
	file, err := os.Open(confPath)
	if err != nil {
		return nil
	}
	defer file.Close()

	directives := parseModprobeInstallTargets(file)
	var results []ModprobeResult
	for _, d := range directives {
		targetInfo, err := os.Stat(d.Target)
		if err != nil || !targetInfo.Mode().IsRegular() {
			continue
		}
		if isStatWritable(targetInfo, userCtx) {
			results = append(results, ModprobeResult{
				Path:          d.Target,
				Directive:     d.Directive,
				RiskLevel:     "CRITICAL",
				Reason:        fmt.Sprintf("Modprobe install command target '%s' (referenced in %s) is writable by current user", d.Target, confPath),
				ExploitHint:   fmt.Sprintf("Modify '%s' to insert your root payload", d.Target),
				Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", d.Target, d.Target),
				ComplianceTag: "CIS-Linux-1.1.1 / NIST-SI-7",
				IsDangerous:   true,
			})
		}
	}
	return results
}

// scanModprobeConfEntry audits a single directory entry within a modprobe directory.
func scanModprobeConfEntry(dir string, entry os.DirEntry, userCtx *UserContext) []ModprobeResult {
	if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
		return nil
	}

	confPath := filepath.Join(dir, entry.Name())
	fInfo, fErr := entry.Info()
	if fErr != nil {
		return nil
	}

	var results []ModprobeResult
	if isStatWritable(fInfo, userCtx) {
		results = append(results, ModprobeResult{
			Path:          confPath,
			RiskLevel:     "CRITICAL",
			Reason:        fmt.Sprintf("Modprobe configuration file '%s' is writable by current user", confPath),
			ExploitHint:   fmt.Sprintf("echo 'install dccp /tmp/payload.sh' >> %s", confPath),
			Remediation:   fmt.Sprintf("chown root:root %s && chmod 0644 %s", confPath, confPath),
			ComplianceTag: "CIS-Linux-1.1.1 / NIST-CM-7",
			IsDangerous:   true,
		})
	}

	results = append(results, scanModprobeInstallTargets(confPath, userCtx)...)
	return results
}

// ScanModprobeRules audits kernel module loading rules and custom install/remove directives.
func ScanModprobeRules() ([]ModprobeResult, error) {
	return scanModprobeRulesInternal(modprobeDirs)
}

// scanModprobeRulesInternal audits kernel module loading rules across the provided directories.
func scanModprobeRulesInternal(dirs []string) ([]ModprobeResult, error) {
	var results []ModprobeResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if err != nil {
			continue
		}

		if isStatWritable(info, userCtx) {
			results = append(results, ModprobeResult{
				Path:          dir,
				RiskLevel:     "CRITICAL",
				Reason:        fmt.Sprintf("Modprobe directory '%s' is writable by current user — dropping a custom config with 'install <module> <cmd>' grants root code execution upon socket/module trigger", dir),
				ExploitHint:   fmt.Sprintf("echo 'install bluetooth /tmp/payload.sh' > %s/evil.conf", dir),
				Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", dir, dir),
				ComplianceTag: "CIS-Linux-1.1.1 / NIST-CM-7",
				IsDangerous:   true,
			})
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}

		for _, entry := range entries {
			results = append(results, scanModprobeConfEntry(dir, entry, userCtx)...)
		}
	}

	return results, nil
}
