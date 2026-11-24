package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"talaria/models"
)

// HistorySecretResult holds a matched sensitive shell command finding
type HistorySecretResult = models.HistorySecretResult

// Pre-compiled regex patterns for shell history auditing
var (
	reAssign     = regexp.MustCompile(`(?i)(?:password|pass|secret|token|key|pwd)\s*(?:=|:)\s*['"]?([^'"\s&|;<>]+)['"]?`)
	reCliFlag    = regexp.MustCompile(`(?i)(?:-p|--password|--pass)\s*['"]?([^'"\s&|;<>]+)['"]?`)
	reConnection = regexp.MustCompile(`(?i)(?:mysql|postgresql|postgres|redis|mongodb)(?:://[^:]+:([^@]+)@|(?:\s+[^-\s]+)*\s+-p\s*([^-\s]+))`)
	reAWS        = regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`)
	reBearer     = regexp.MustCompile(`(?i)Authorization:\s+Bearer\s+([A-Za-z0-9\-._~+/]+=*)`)

	validHistoryPassTools = map[string]bool{
		"mysql": true, "mysqldump": true, "mysqladmin": true, "pg_dump": true,
		"psql": true, "redis-cli": true, "mongo": true, "mongodump": true,
		"sshpass": true, "7z": true, "7za": true, "unzip": true, "rar": true,
	}
)

// ScanHistoryFiles audits all local user shell histories for leaked credentials
func ScanHistoryFiles() ([]HistorySecretResult, error) {
	return scanHistoryFilesInternal(CachedSystemUsers())
}

func scanHistoryFilesInternal(users []SystemUserInfo) ([]HistorySecretResult, error) {
	var results []HistorySecretResult

	historyFiles := []string{
		".bash_history",
		".zsh_history",
		".sh_history",
		".nano_history",
	}

	for _, u := range users {
		for _, hFile := range historyFiles {
			path := filepath.Join(u.HomeDir, hFile)
			// Check if file exists and is regular
			info, err := os.Stat(path)
			if err != nil || info.IsDir() {
				continue
			}

			// Open and scan line-by-line (highly memory-safe)
			file, err := os.Open(path)
			if err != nil {
				continue // Gracefully skip unreadable history files
			}

			scanner := newLineScanner(file)
			lineNum := 0
			for scanner.Scan() {
				lineNum++
				line := scanner.Text()
				if line == "" {
					continue
				}

				if res := auditHistoryLine(line, u.Username, path, lineNum); res != nil {
					results = append(results, *res)
				}
			}
			file.Close()
		}
	}

	return results, nil
}

// stripZshExtendedPrefix strips valid zsh extended history prefixes (": <timestamp>:<elapsed>;<cmd>").
// Returns the trimmed command after ";", or the original line if it does not match.
func stripZshExtendedPrefix(line string) string {
	if !strings.HasPrefix(line, ": ") {
		return line
	}
	rest := line[2:]
	colonIdx := strings.IndexByte(rest, ':')
	if colonIdx <= 0 || !isASCIIDigits(rest[:colonIdx]) {
		return line
	}
	afterColon := rest[colonIdx+1:]
	semiIdx := strings.IndexByte(afterColon, ';')
	if semiIdx <= 0 || !isASCIIDigits(afterColon[:semiIdx]) {
		return line
	}
	return strings.TrimSpace(afterColon[semiIdx+1:])
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// auditHistoryLine checks a single history line for hardcoded credentials and masks them
func auditHistoryLine(line string, username string, path string, lineNum int) *HistorySecretResult {
	line = stripZshExtendedPrefix(line)
	trimmed := strings.TrimSpace(line)
	// Skip empty lines and comments (often templates or examples in history)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return nil
	}

	secretVal, matchType, reason, ok := matchHistorySecret(line)
	if !ok || isBenignHistoryMatch(line, secretVal, matchType) {
		return nil
	}

	return buildHistorySecretResult(line, username, path, lineNum, secretVal, reason)
}

func isNumericOrPort(val string) bool {
	if val == "" {
		return false
	}
	for _, char := range val {
		if (char < '0' || char > '9') && char != ':' {
			return false
		}
	}
	return true
}

func isAllowedCliPassContext(line, secretVal string) bool {
	// Checks if the CLI flag is likely a port/numeric assignment, or if the command itself
	// is not a tool that natively expects passwords/keys via CLI flag.
	if !strings.Contains(line, " -p ") && !strings.Contains(line, " -p") {
		return true
	}
	// 1. Skip numeric ports (e.g., -p 22, -p 8080) and port mappings (e.g., -p 80:80)
	if isNumericOrPort(secretVal) {
		return false
	}
	// 2. Only allow -p flags for known tools that accept passwords (mysql, pg_dump, etc.)
	fields := strings.Fields(strings.ToLower(line))
	if len(fields) > 0 {
		binaryName := filepath.Base(fields[0])
		if !validHistoryPassTools[binaryName] {
			return false
		}
	}
	return true
}

func matchHistorySecret(line string) (secretVal, matchType, reason string, ok bool) {
	if m := reAWS.FindStringSubmatch(line); len(m) > 1 {
		return m[1], "aws_key", "Discovered AWS Access Key ID in shell history", true
	}
	if m := reBearer.FindStringSubmatch(line); len(m) > 1 {
		return m[1], "bearer_token", "Discovered HTTP Bearer Token in shell history", true
	}
	if m := reAssign.FindStringSubmatch(line); len(m) > 1 {
		return m[1], "assignment", "Discovered hardcoded password or credential assignment in shell history", true
	}
	if m := reCliFlag.FindStringSubmatch(line); len(m) > 1 {
		if !isAllowedCliPassContext(line, m[1]) {
			return "", "", "", false
		}
		return m[1], "cli_flag", "Discovered credentials passed as CLI argument in shell history", true
	}
	if m := reConnection.FindStringSubmatch(line); len(m) > 1 {
		secret := m[1]
		if secret == "" && len(m) > 2 {
			secret = m[2]
		}
		return secret, "connection", "Discovered database credentials in command execution history", true
	}
	return "", "", "", false
}

func isBenignHistoryMatch(line, secretVal, matchType string) bool {
	// Avoid false positive matches of placeholders or empty strings
	if secretVal == "" || isFalsePositive(secretVal) {
		return true
	}
	// Extra FP protection for history: check if secret is just a variable evaluation
	if strings.HasPrefix(secretVal, "$") || strings.HasPrefix(secretVal, "\\$") {
		return true
	}
	// Extra FP protection for assignments (e.g. export PASS=...)
	if matchType == "assignment" && calculateEntropy(secretVal) < 2.5 && !strings.Contains(line, "mysql") {
		return true
	}
	return false
}

func buildHistorySecretResult(line, username, path string, lineNum int, secretVal, reason string) *HistorySecretResult {
	// In professional/audit mode mask the value; in CTF mode keep cleartext for direct use
	displayCmd := line
	if AuditCfg.MaskSecrets {
		displayCmd = maskCredentials(line, secretVal)
	}
	return &HistorySecretResult{
		User:          username,
		HistoryFile:   path,
		LineNumber:    lineNum,
		Command:       displayCmd,
		RiskLevel:     "CRITICAL",
		Reason:        reason,
		Remediation:   fmt.Sprintf("history -d %d (or clear history via 'history -c && rm %s')", lineNum, path),
		ComplianceTag: "CIS-Linux-5.4.3 / NIST-IA-5",
	}
}

// maskCredentials replaces cleartext secrets with masked representations
func maskCredentials(line string, secret string) string {
	if len(secret) <= 3 {
		return strings.ReplaceAll(line, secret, "****")
	}
	// Keep first 3 chars, mask the rest
	masked := secret[:3] + "********"
	return strings.ReplaceAll(line, secret, masked)
}
