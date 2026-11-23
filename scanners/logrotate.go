package scanners

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"talaria/models"
)

// LogrotateResult holds findings from the logrotate configuration scanner (A3).
type LogrotateResult = models.LogrotateResult

// ScanLogrotate scans /etc/logrotate.d/ for writable configs and dangerous
// postrotate/prerotate script paths (A3).
func ScanLogrotate() ([]LogrotateResult, error) {
	ctx := GetUserContext()
	var results []LogrotateResult

	for _, cfgPath := range collectLogrotateConfigs() {
		if res, ok := auditLogrotateConfig(ctx, cfgPath); ok {
			results = append(results, res)
		}
	}

	return results, nil
}

// collectLogrotateConfigs collects /etc/logrotate.conf and non-directory files under /etc/logrotate.d.
func collectLogrotateConfigs() []string {
	configFiles := []string{}
	if _, err := os.Stat("/etc/logrotate.conf"); err == nil {
		configFiles = append(configFiles, "/etc/logrotate.conf")
	}
	entries, err := os.ReadDir("/etc/logrotate.d")
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				configFiles = append(configFiles, "/etc/logrotate.d/"+e.Name())
			}
		}
	}
	return configFiles
}

// auditLogrotateConfig evaluates a single logrotate config file and any referenced action scripts.
func auditLogrotateConfig(ctx *UserContext, cfgPath string) (LogrotateResult, bool) {
	isWritable := isFileWritable(ctx, cfgPath)
	postrotatePaths := extractPostrotateScripts(cfgPath)

	// Only report if this config is writable OR has a writable postrotate script.
	// A writable logrotate config is always dangerous because logrotate runs as root.
	if !isWritable && len(postrotatePaths) == 0 {
		return LogrotateResult{}, false
	}

	if isWritable {
		return buildWritableConfigResult(cfgPath, postrotatePaths), true
	}

	writableScripts := findWritableScripts(ctx, postrotatePaths)
	if len(writableScripts) == 0 {
		return LogrotateResult{}, false
	}
	return buildWritableScriptResult(cfgPath, postrotatePaths, writableScripts), true
}

// isFileWritable checks whether path exists and is writable by ctx according to POSIX DAC permissions.
func isFileWritable(ctx *UserContext, path string) bool {
	if ctx == nil {
		return false
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return ctx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode)
}

// findWritableScripts returns the subset of script paths that are writable by ctx.
func findWritableScripts(ctx *UserContext, paths []string) []string {
	var writable []string
	for _, scriptPath := range paths {
		if isFileWritable(ctx, scriptPath) {
			writable = append(writable, scriptPath)
		}
	}
	return writable
}

// buildWritableConfigResult constructs a CRITICAL finding for a writable logrotate configuration file.
func buildWritableConfigResult(cfgPath string, postrotatePaths []string) LogrotateResult {
	reason := fmt.Sprintf(
		"Logrotate config '%s' is writable. Injecting 'postrotate' commands causes them to execute as root during the next log rotation.",
		cfgPath,
	)
	if len(postrotatePaths) > 0 {
		reason += fmt.Sprintf(" Existing postrotate scripts: %s", strings.Join(postrotatePaths, ", "))
	}
	return LogrotateResult{
		ConfigPath:      cfgPath,
		IsWritable:      true,
		PostrotatePaths: postrotatePaths,
		RiskLevel:       "CRITICAL",
		Reason:          reason,
		Remediation:     fmt.Sprintf("chown root:root %s && chmod 0644 %s", cfgPath, cfgPath),
		ComplianceTag:   "CIS-Linux-4.2.1 / NIST-AU-9",
	}
}

// buildWritableScriptResult constructs a HIGH finding for a read-only config referencing writable scripts.
func buildWritableScriptResult(cfgPath string, postrotatePaths, writableScripts []string) LogrotateResult {
	return LogrotateResult{
		ConfigPath:      cfgPath,
		IsWritable:      false,
		PostrotatePaths: postrotatePaths,
		RiskLevel:       "HIGH",
		Reason: fmt.Sprintf(
			"Logrotate config '%s' references writable postrotate script(s): %s — modifying them causes code execution as root during log rotation.",
			cfgPath, strings.Join(writableScripts, ", "),
		),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", strings.Join(writableScripts, " "), strings.Join(writableScripts, " ")),
		ComplianceTag: "CIS-Linux-4.2.1 / NIST-SI-7",
	}
}

// extractPostrotateScripts opens cfgPath and extracts external script paths inside action blocks.
func extractPostrotateScripts(cfgPath string) []string {
	f, err := os.Open(cfgPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	return parsePostrotateScripts(f)
}

// parsePostrotateScripts parses a single logrotate config stream and returns
// any external script paths found inside postrotate/prerotate ... endscript blocks.
//
// Logrotate syntax for inline scripts:
//
//	postrotate
//	    /path/to/script.sh
//	endscript
//
// We only extract lines that look like an absolute path (starts with '/') and
// are not shell builtins or variable expansions. Inline shell snippets like
// "kill -HUP $(cat /run/foo.pid)" are skipped since they are not writable files.
func parsePostrotateScripts(r io.Reader) []string {
	if r == nil {
		return nil
	}
	var scripts []string
	inBlock := false
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		lower := strings.ToLower(line)

		// Enter a postrotate/prerotate block
		if lower == "postrotate" || lower == "prerotate" ||
			lower == "firstaction" || lower == "lastaction" {
			inBlock = true
			continue
		}
		// Exit the block
		if lower == "endscript" {
			inBlock = false
			continue
		}

		if inBlock {
			// Extract only simple absolute paths (no shell operators, no $(...))
			// This intentionally misses inline commands — those aren't writable files.
			fields := strings.Fields(line)
			if len(fields) > 0 && strings.HasPrefix(fields[0], "/") &&
				!strings.ContainsAny(line, "$|&;<>`") {
				scripts = append(scripts, fields[0])
			}
		}
	}
	return scripts
}
