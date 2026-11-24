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

// LogrotateResult holds findings from the logrotate configuration scanner (A3).
type LogrotateResult = models.LogrotateResult

// ScanLogrotate scans /etc/logrotate.conf and /etc/logrotate.d/ for writable
// configs and dangerous postrotate/prerotate script paths (A3).
func ScanLogrotate() ([]LogrotateResult, error) {
	return scanLogrotateInternal("/etc/logrotate.conf", "/etc/logrotate.d")
}

// scanLogrotateInternal audits the specified logrotate main config and drop-in directory.
func scanLogrotateInternal(confPath, confDir string) ([]LogrotateResult, error) {
	ctx := GetUserContext()
	var results []LogrotateResult

	for _, cfgPath := range collectLogrotateConfigsFrom(confPath, confDir) {
		if res, ok := auditLogrotateConfig(ctx, cfgPath); ok {
			results = append(results, res)
		}
	}

	return results, nil
}

// collectLogrotateConfigsFrom collects confPath (if present) and non-directory files under confDir.
func collectLogrotateConfigsFrom(confPath, confDir string) []string {
	configFiles := []string{}
	if confPath != "" {
		if _, err := os.Stat(confPath); err == nil {
			configFiles = append(configFiles, confPath)
		}
	}
	if confDir != "" {
		entries, err := os.ReadDir(confDir)
		if err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					configFiles = append(configFiles, filepath.Join(confDir, e.Name()))
				}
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
// any external script paths found inside postrotate/prerotate/firstaction/lastaction
// ... endscript blocks.
//
// It handles direct absolute paths (with or without flags/args), shell and
// interpreter wrapper invocations (e.g., sh, bash, env, python), backslash
// line continuations, and &&-chained commands while preserving negative
// boundaries for shell expansions/operators ($(), backticks, |, >, <, ;, &)
// and relative-only commands.
func parsePostrotateScripts(r io.Reader) []string {
	if r == nil {
		return nil
	}
	var scripts []string
	inBlock := false
	var pending string
	flushPending := func() {
		if pending != "" {
			scripts = append(scripts, extractScriptsFromCommandLine(pending, 0)...)
			pending = ""
		}
	}

	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			if inBlock {
				flushPending()
			}
			continue
		}
		if pending == "" && strings.HasPrefix(line, "#") {
			continue
		}

		lower := strings.ToLower(line)
		if lower == "postrotate" || lower == "prerotate" ||
			lower == "firstaction" || lower == "lastaction" {
			inBlock = true
			pending = ""
			continue
		}
		if lower == "endscript" {
			flushPending()
			inBlock = false
			continue
		}
		if !inBlock {
			continue
		}

		if hasLineContinuation(line) {
			part := strings.TrimSpace(line[:len(line)-1])
			if pending == "" {
				pending = part
			} else if part != "" {
				pending += " " + part
			}
			continue
		}

		cmd := line
		if pending != "" {
			cmd = pending + " " + line
			pending = ""
		}
		scripts = append(scripts, extractScriptsFromCommandLine(cmd, 0)...)
	}
	if inBlock {
		flushPending()
	}
	return scripts
}

// hasLineContinuation reports whether line ends with an unescaped trailing backslash.
func hasLineContinuation(line string) bool {
	count := 0
	for i := len(line) - 1; i >= 0 && line[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

// extractScriptsFromCommandLine extracts script paths from a single logical command line.
func extractScriptsFromCommandLine(cmd string, depth int) []string {
	if depth > 4 || cmd == "" {
		return nil
	}
	if strings.ContainsAny(cmd, "$|;<>`") {
		return nil
	}
	var scripts []string
	for _, seg := range splitAndAndOutsideQuotes(cmd) {
		seg = strings.TrimSpace(seg)
		if seg == "" || hasUnquotedAmpersand(seg) {
			continue
		}
		tokens := splitShellWords(seg)
		scripts = append(scripts, extractWrapperOrDirectScript(tokens, depth)...)
	}
	return scripts
}

// hasUnquotedAmpersand reports whether s contains '&' outside single/double quotes.
func hasUnquotedAmpersand(s string) bool {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '&':
			if !inSingle && !inDouble {
				return true
			}
		}
	}
	return false
}

// splitAndAndOutsideQuotes splits s on "&&" only when outside single/double quotes.
func splitAndAndOutsideQuotes(s string) []string {
	var parts []string
	inSingle, inDouble := false, false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '&':
			if !inSingle && !inDouble && i+1 < len(s) && s[i+1] == '&' {
				parts = append(parts, s[start:i])
				i++
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// splitShellWords splits a command segment into tokens while preserving quoted substrings.
func splitShellWords(s string) []string {
	var words []string
	var cur strings.Builder
	inSingle, inDouble, inToken := false, false, false

	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == '\'' && !inDouble {
			inSingle = !inSingle
			inToken = true
			continue
		}
		if b == '"' && !inSingle {
			inDouble = !inDouble
			inToken = true
			continue
		}
		if !inSingle && !inDouble && (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
			if inToken {
				words = append(words, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(b)
		inToken = true
	}
	if inSingle || inDouble {
		return strings.Fields(s)
	}
	if inToken {
		words = append(words, cur.String())
	}
	return words
}

// extractWrapperOrDirectScript resolves a tokenized command into referenced script path(s).
func extractWrapperOrDirectScript(tokens []string, depth int) []string {
	if len(tokens) == 0 || depth > 4 {
		return nil
	}
	base := filepath.Base(tokens[0])
	switch base {
	case "sh", "bash", "dash", "ash", "zsh", "ksh":
		return extractShellWrapperScript(tokens[1:], depth)
	case "env":
		return extractEnvWrapperScript(tokens[1:], depth)
	case "python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs", "awk", "gawk":
		return extractInterpreterScript(base, tokens[1:])
	}
	if strings.HasPrefix(tokens[0], "/") {
		return []string{tokens[0]}
	}
	return nil
}

// extractShellWrapperScript resolves script arguments or -c command strings passed to a shell.
func extractShellWrapperScript(args []string, depth int) []string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) && strings.HasPrefix(args[i+1], "/") {
				return []string{args[i+1]}
			}
			return nil
		}
		if arg == "-o" || arg == "+o" {
			i++
			continue
		}
		if arg == "-c" || (strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.ContainsRune(arg, 'c')) {
			if i+1 < len(args) {
				return extractScriptsFromCommandLine(args[i+1], depth+1)
			}
			return nil
		}
		if strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "+") {
			continue
		}
		if strings.HasPrefix(arg, "/") {
			return []string{arg}
		}
		return nil
	}
	return nil
}

// extractEnvWrapperScript unwraps flags and KEY=VALUE assignments passed to env.
func extractEnvWrapperScript(args []string, depth int) []string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return extractWrapperOrDirectScript(args[i+1:], depth+1)
			}
			return nil
		}
		if arg == "-u" || arg == "-C" || arg == "-S" ||
			arg == "--unset" || arg == "--chdir" || arg == "--split-string" {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if strings.Contains(arg, "=") && !strings.HasPrefix(arg, "/") {
			continue
		}
		return extractWrapperOrDirectScript(args[i:], depth+1)
	}
	return nil
}

// extractInterpreterScript extracts an external script path passed to an interpreter.
func extractInterpreterScript(interp string, args []string) []string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) && strings.HasPrefix(args[i+1], "/") {
				return []string{args[i+1]}
			}
			return nil
		}
		if (interp == "python" || interp == "python2" || interp == "python3") && (arg == "-c" || arg == "-m") {
			return nil
		}
		if (interp == "perl" || interp == "ruby" || interp == "php" || interp == "node" || interp == "nodejs") && (arg == "-e" || arg == "-r") {
			return nil
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if strings.HasPrefix(arg, "/") {
			return []string{arg}
		}
		return nil
	}
	return nil
}
