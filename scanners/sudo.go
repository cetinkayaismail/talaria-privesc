package scanners

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"path/filepath" // Added missing import
	"strings"
	"talaria/models"
	"time"
	"unicode"
)

// CriticalSudoCommands: Direct shell escape - these ALWAYS allow privesc without conditions see and take root
var CriticalSudoCommands = []string{
	"bash", "sh", "zsh", "ksh", "tcsh", // Shell interpreters
	"vim", "vi", "nano", "less", "more", // Editors with shell escape (!bash)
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

// ScanSudoPrivileges runs `sudo -l` and classifies the current user's sudo privileges.
func ScanSudoPrivileges(timeout time.Duration, password string) ([]SudoPrivilegeResult, error) {
	output, err := execSudoList(timeout, password)
	if err != nil {
		return nil, err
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
		lines = append(lines, scanner.Text())
	}

	hasLDPreload := hasLDPreloadEnvKeep(lines)
	var results []SudoPrivilegeResult
	for _, line := range lines {
		runAs, cmdEntry, noPassword, hasSetEnv, ok := parseSudoCommandLine(line)
		if !ok {
			continue
		}
		results = append(results, classifySudoPrivilege(runAs, cmdEntry, noPassword, hasSetEnv, hasLDPreload))
	}
	return results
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

// parseSudoCommandLine parses a single `sudo -l` privilege line into its runAs, command, and flags.
func parseSudoCommandLine(line string) (runAs, cmdEntry string, noPassword, hasSetEnv, ok bool) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "(") && !strings.Contains(line, "NOPASSWD:") && !hasAllToken(line) {
		return "", "", false, false, false
	}

	noPassword = strings.Contains(line, "NOPASSWD:")
	hasSetEnv = strings.Contains(line, "SETENV:")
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
	cmdEntry = strings.TrimPrefix(cmdEntry, "NOPASSWD:")
	cmdEntry = strings.TrimPrefix(cmdEntry, "SETENV:")
	cmdEntry = strings.TrimSpace(cmdEntry)

	return runAs, cmdEntry, noPassword, hasSetEnv, true
}

// classifySudoPrivilege evaluates the risk level and metadata for a parsed sudo privilege entry.
func classifySudoPrivilege(runAs, cmdEntry string, noPassword, hasSetEnv, hasLDPreload bool) SudoPrivilegeResult {
	isDangerous := checkSudoDanger(cmdEntry)

	riskLevel := "LOW"
	reason := "Normal sudo privilege"
	remediation := ""
	complianceTag := "CIS-Linux-5.3.4 / DISA-STIG-V-230534"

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
		ComplianceTag: complianceTag,
	}
}

func checkSudoDanger(command string) bool {
	lowerCmd := strings.ToLower(command)

	// ALL is always a critical risk
	if hasAllToken(command) {
		return true
	}

	// Clean the command to get just the binary name
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return false
	}

	// Use filepath.Base to get "python" from "/usr/bin/python"
	binary := filepath.Base(parts[0])

	// --- CRITICAL: Direct shell escape commands ---
	for _, critical := range CriticalSudoCommands {
		if strings.EqualFold(binary, critical) {
			return true
		}
	}

	// --- CONDITIONAL: Commands dangerous with specific flags/args ---
	for _, conditional := range ConditionalSudoCommands {
		if strings.EqualFold(binary, conditional) {
			// find -exec: Always dangerous with sudo
			if strings.EqualFold(binary, "find") && strings.Contains(lowerCmd, "-exec") {
				return true
			}
			// docker/kubectl: Container escape vectors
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
