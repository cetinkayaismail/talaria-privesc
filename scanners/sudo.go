package scanners

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath" // Added missing import
	"strconv"
	"strings"
	"talaria/models"
	"time"
	"unicode"
)

// CriticalSudoCommands: Direct shell escape - these ALWAYS allow privesc without conditions see and take root
var CriticalSudoCommands = []string{
	"bash", "sh", "zsh", "ksh", "tcsh", // Shell interpreters
	"vim", "vi", "nano", "less", "more", "man", "pg", // Editors and pagers with shell escape (!bash)
	"ed", "python", "python3", "perl", "ruby", // Interpreters with shell capabilities
	"node", "php", // Runtime interpreters
	"cat", "awk", "sed", // Text tools with code execution
	"chmod", "chown", // Permission manipulation
	"visudo", "sudo", // Sudo itself
}

// ConditionalSudoCommands: Can enable privesc in exploitable combinations but also can be used for normal operations
var ConditionalSudoCommands = []string{
	"find",            // find -exec /bin/bash \;
	"docker",          // Container escape vectors
	"kubectl",         // Kubernetes cluster escape
	"mount", "umount", // Mount manipulation
}

type SudoPrivilegeResult = models.SudoPrivilegeResult

// LDPreloadEnvVars: If any of these appear in env_keep, a NOPASSWD sudo becomes instant root
var LDPreloadEnvVars = []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG"}

var sudoTags = []string{"NOPASSWD:", "SETENV:", "PASSWD:", "NOEXEC:", "EXEC:"}

const sudoComplianceTag = "CIS-Linux-5.3.4 / DISA-STIG-V-230534"

// ScanSudoPrivileges runs `sudo -l` and classifies the current user's sudo privileges.
func ScanSudoPrivileges(timeout time.Duration, password string) ([]SudoPrivilegeResult, error) {
	output, err := execSudoList(timeout, password)
	if err != nil {
		if len(output) > 0 {
			if partial := parseSudoListOutput(bytes.NewReader(output)); len(partial) > 0 {
				return partial, nil
			}
		}
		return nil, fmt.Errorf("sudo: exec list: %w", err)
	}
	return parseSudoListOutput(bytes.NewReader(output)), nil
}

// execSudoList executes `sudo -l` (non-interactively or via stdin password) with the given timeout.
func execSudoList(timeout time.Duration, password string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var cmd *exec.Cmd
	// -n is Non-interactive, -l is List
	if password != "" {
		cmd = exec.CommandContext(ctx, "sudo", "-S", "-l")
		cmd.Stdin = strings.NewReader(password + "\n")
	} else {
		cmd = exec.CommandContext(ctx, "sudo", "-n", "-l")
	}
	return cmd.CombinedOutput()
}

// parseSudoListOutput parses the output of `sudo -l` into classified privilege results.
func parseSudoListOutput(r io.Reader) []SudoPrivilegeResult {
	if r == nil {
		return nil
	}
	var lines []string
	scanner := newLineScanner(r)
	for scanner.Scan() {
		lines = append(lines, stripSudoPromptPrefix(scanner.Text()))
	}

	hasLDPreload := hasLDPreloadEnvKeep(lines)
	var results []SudoPrivilegeResult
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if isDefaultsLine(trimmed) {
			results = append(results, parseDefaultsFindings(trimmed)...)
			continue
		}
		runAs, cmdEntry, noPassword, hasSetEnv, ok := parseSudoCommandLine(line)
		if ok {
			results = append(results, classifySudoPrivilege(runAs, cmdEntry, noPassword, hasSetEnv, hasLDPreload))
			continue
		}
		results = append(results, parseDefaultsFindings(trimmed)...)
	}
	return results
}

// stripSudoPromptPrefix removes any merged `[sudo] password for <user>: ` prompt prefix.
func stripSudoPromptPrefix(line string) string {
	trimmed := strings.TrimSpace(line)
	for strings.HasPrefix(trimmed, "[sudo] password for ") {
		idx := strings.Index(trimmed, ":")
		if idx == -1 {
			break
		}
		trimmed = strings.TrimSpace(trimmed[idx+1:])
		line = trimmed
	}
	return line
}

// isDefaultsLine reports whether a trimmed line is an explicit sudoers Defaults directive.
func isDefaultsLine(trimmed string) bool {
	if strings.HasPrefix(trimmed, "Matching Defaults") {
		return true
	}
	if !strings.HasPrefix(trimmed, "Defaults") {
		return false
	}
	if len(trimmed) == len("Defaults") {
		return true
	}
	next := trimmed[len("Defaults")]
	return next == ' ' || next == '\t' || next == ':' || next == ','
}

// parseDefaultsFindings checks a Defaults line for !tty_tickets or excessive timestamp_timeout.
func parseDefaultsFindings(line string) []SudoPrivilegeResult {
	tokens := strings.FieldsFunc(line, func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';'
	})
	var findings []SudoPrivilegeResult
	hasBangTTYTickets := false
	for _, tok := range tokens {
		if tok == "!tty_tickets" {
			hasBangTTYTickets = true
			break
		}
	}
	if hasBangTTYTickets {
		findings = append(findings, SudoPrivilegeResult{
			Command:       "Defaults !tty_tickets",
			RunAs:         "Defaults",
			IsDangerous:   true,
			RiskLevel:     "HIGH",
			Reason:        "Defaults !tty_tickets disables per-TTY sudo caching, allowing cross-TTY credential reuse",
			Remediation:   "visudo -f /etc/sudoers (remove !tty_tickets and enable Defaults tty_tickets)",
			ComplianceTag: sudoComplianceTag,
		})
	}
	if timeoutVal, ok := parseTimestampTimeout(tokens); ok && (timeoutVal > 15 || timeoutVal < 0) {
		findings = append(findings, SudoPrivilegeResult{
			Command:       "Defaults timestamp_timeout=" + strconv.Itoa(timeoutVal),
			RunAs:         "Defaults",
			IsDangerous:   true,
			RiskLevel:     "HIGH",
			Reason:        "Defaults timestamp_timeout=" + strconv.Itoa(timeoutVal) + " allows excessive or infinite sudo credential caching",
			Remediation:   "visudo -f /etc/sudoers (set Defaults timestamp_timeout<=15, e.g. 5 or 0)",
			ComplianceTag: sudoComplianceTag,
		})
	}
	return findings
}

// parseTimestampTimeout extracts an integer timestamp_timeout=<N> value from tokenized Defaults fields.
func parseTimestampTimeout(tokens []string) (int, bool) {
	for i, tok := range tokens {
		var valStr string
		switch {
		case strings.HasPrefix(tok, "timestamp_timeout="):
			valStr = tok[len("timestamp_timeout="):]
		case tok == "timestamp_timeout" && i+2 < len(tokens) && tokens[i+1] == "=":
			valStr = tokens[i+2]
		case tok == "timestamp_timeout" && i+1 < len(tokens) && strings.HasPrefix(tokens[i+1], "="):
			valStr = tokens[i+1][1:]
		default:
			continue
		}
		valStr = strings.Trim(valStr, "\"'")
		val, err := strconv.Atoi(valStr)
		if err == nil {
			return val, true
		}
	}
	return 0, false
}

// hasLDPreloadEnvKeep reports whether any Defaults line preserves an LD_* variable in env_keep.
func hasLDPreloadEnvKeep(lines []string) bool {
	for _, line := range lines {
		if !strings.Contains(line, "env_keep") {
			continue
		}
		for _, v := range LDPreloadEnvVars {
			if strings.Contains(line, v) {
				return true
			}
		}
	}
	return false
}

// startsWithSudoTag reports whether line begins with any recognized sudo tag.
func startsWithSudoTag(line string) bool {
	for _, tag := range sudoTags {
		if strings.HasPrefix(line, tag) {
			return true
		}
	}
	return false
}

// stripSudoTags strips leading sudo tags in any order and reports detected NOPASSWD/SETENV flags.
func stripSudoTags(cmdEntry string) (cleaned string, noPassword, hasSetEnv bool) {
	for {
		cmdEntry = strings.TrimSpace(cmdEntry)
		matched := false
		for _, tag := range sudoTags {
			if strings.HasPrefix(cmdEntry, tag) {
				if tag == "NOPASSWD:" {
					noPassword = true
				} else if tag == "SETENV:" {
					hasSetEnv = true
				}
				cmdEntry = cmdEntry[len(tag):]
				matched = true
				break
			}
		}
		if !matched {
			break
		}
	}
	return strings.TrimSpace(cmdEntry), noPassword, hasSetEnv
}

// parseSudoCommandLine parses a single `sudo -l` privilege line into its runAs, command, and flags.
func parseSudoCommandLine(line string) (runAs, cmdEntry string, noPassword, hasSetEnv, ok bool) {
	line = strings.TrimSpace(stripSudoPromptPrefix(line))
	if line == "" || strings.HasPrefix(line, "#") || isDefaultsLine(line) {
		return "", "", false, false, false
	}
	if !strings.HasPrefix(line, "(") && !startsWithSudoTag(line) && !hasAllToken(line) {
		return "", "", false, false, false
	}

	runAs = "root"

	// Extract (runAs) if present
	if strings.HasPrefix(line, "(") {
		if endIdx := strings.Index(line, ")"); endIdx != -1 {
			runAs = line[1:endIdx]
		}
	}

	// Clean the command entry
	cmdEntry = line
	if idx := strings.Index(line, ")"); idx != -1 {
		cmdEntry = strings.TrimSpace(line[idx+1:])
	}
	cmdEntry, noPassword, hasSetEnv = stripSudoTags(cmdEntry)
	if strings.Contains(line, "NOPASSWD:") {
		noPassword = true
	}
	if strings.Contains(line, "SETENV:") {
		hasSetEnv = true
	}

	return runAs, cmdEntry, noPassword, hasSetEnv, true
}

// classifySudoPrivilege evaluates the risk level and metadata for a parsed sudo privilege entry.
func classifySudoPrivilege(runAs, cmdEntry string, noPassword, hasSetEnv, hasLDPreload bool) SudoPrivilegeResult {
	isDangerous := checkSudoDanger(cmdEntry)

	riskLevel := "LOW"
	reason := "Normal sudo privilege"
	remediation := ""

	if hasLDPreload {
		riskLevel = "CRITICAL"
		reason = "LD_PRELOAD in env_keep allows arbitrary code execution via shared library injection"
		remediation = "visudo -f /etc/sudoers (remove LD_PRELOAD from env_keep)"
	} else if isDangerous || hasSetEnv {
		riskLevel = "CRITICAL"
		reason = "Direct shell escape or SETENV privilege"
		remediation = "visudo -f /etc/sudoers (remove NOPASSWD/SETENV and restrict command arguments)"
	} else if noPassword {
		riskLevel = "HIGH"
		reason = "NOPASSWD entry without dangerous command — context-dependent"
		remediation = "visudo -f /etc/sudoers (require password authentication for privileged commands)"
	}

	return SudoPrivilegeResult{
		Command:       cmdEntry,
		RunAs:         runAs,
		NoPassword:    noPassword,
		IsDangerous:   isDangerous || hasSetEnv,
		HasSetEnv:     hasSetEnv,
		HasLDPreload:  hasLDPreload,
		RiskLevel:     riskLevel,
		Reason:        reason,
		Remediation:   remediation,
		ComplianceTag: sudoComplianceTag,
	}
}

// checkSudoDanger evaluates whether any command in a (possibly comma-separated) sudo command entry is dangerous.
func checkSudoDanger(command string) bool {
	// ALL is always a critical risk
	if hasAllToken(command) {
		return true
	}

	for _, subCmd := range strings.Split(command, ",") {
		if checkSingleSudoCommand(subCmd) {
			return true
		}
	}
	return false
}

// checkSingleSudoCommand checks one command segment from a sudoers command list for danger.
func checkSingleSudoCommand(subCmd string) bool {
	cleaned, _, _ := stripSudoTags(subCmd)
	parts := strings.Fields(cleaned)
	if len(parts) == 0 {
		return false
	}

	binary := filepath.Base(strings.Trim(parts[0], `,"'`))
	lowerCmd := strings.ToLower(cleaned)

	// --- CRITICAL: Direct shell escape commands ---
	for _, critical := range CriticalSudoCommands {
		if strings.EqualFold(binary, critical) {
			return true
		}
	}

	// --- CONDITIONAL: Commands dangerous with specific flags/args ---
	for _, conditional := range ConditionalSudoCommands {
		if strings.EqualFold(binary, conditional) {
			if strings.EqualFold(binary, "find") && strings.Contains(lowerCmd, "-exec") {
				return true
			}
			if strings.EqualFold(binary, "docker") || strings.EqualFold(binary, "kubectl") {
				return true
			}
		}
	}

	return false
}

// hasAllToken reports whether s contains a standalone "ALL" token delimited by
// whitespace or sudoers separators (parentheses, colons, or commas).
func hasAllToken(s string) bool {
	tokens := strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || r == '(' || r == ')' || r == ':' || r == ','
	})
	for _, tok := range tokens {
		if tok == "ALL" {
			return true
		}
	}
	return false
}
