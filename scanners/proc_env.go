package scanners

import (
	"fmt"
	"strings"
	"talaria/models"
)

// ProcEnvResult represents a sensitive token or password discovered in process environment variables.
type ProcEnvResult = models.ProcEnvResult

var sensitiveEnvKeys = []string{
	"AWS_SECRET_ACCESS_KEY",
	"AWS_ACCESS_KEY_ID",
	"VAULT_TOKEN",
	"DB_PASSWORD",
	"DATABASE_URL",
	"MYSQL_PWD",
	"PGPASSWORD",
	"GITHUB_TOKEN",
	"GH_TOKEN",
	"SLACK_TOKEN",
	"BEARER_TOKEN",
	"API_KEY",
	"SECRET_KEY",
	"PRIVATE_KEY",
	"PASSPHRASE",
	"AUTH_TOKEN",
}

// ScanProcEnvAuditor inspects readable process environment variables for exposed credentials using ProcSnapshot (OPT-04).
func ScanProcEnvAuditor(procResults []ProcessResult) ([]ProcEnvResult, error) {
	return scanProcEnvWithContext(procResults, GetUserContext())
}

// scanProcEnvWithContext inspects process environment variables, downgrading unprivileged self-owned processes to MEDIUM risk.
func scanProcEnvWithContext(procResults []ProcessResult, userCtx *UserContext) ([]ProcEnvResult, error) {
	procMap := make(map[int]string, len(procResults))
	for _, p := range procResults {
		procMap[p.PID] = p.Command
	}

	snap, err := GetProcSnapshot()
	if err != nil {
		return nil, fmt.Errorf("proc_env: get process snapshot: %w", err)
	}
	if snap == nil {
		return nil, nil
	}

	var results []ProcEnvResult
	for _, p := range snap.Processes {
		if len(p.EnvironRaw) == 0 {
			continue
		}
		procName := resolveProcDisplayName(p, procMap)
		parsed := parseProcEnviron(p.PID, procName, p.EnvironRaw, AuditCfg.MaskSecrets)
		if len(parsed) == 0 {
			continue
		}
		if isOwnUnprivilegedProcess(p.UID, userCtx) {
			applySelfUIDEnvRisk(parsed)
		}
		results = append(results, parsed...)
	}

	return results, nil
}

// isOwnUnprivilegedProcess returns true when running unprivileged and the target process belongs to the same UID.
func isOwnUnprivilegedProcess(procUID int, userCtx *UserContext) bool {
	return userCtx != nil && userCtx.UID != 0 && procUID >= 0 && procUID == userCtx.UID
}

// applySelfUIDEnvRisk downgrades same-UID environment secret findings from CRITICAL to MEDIUM while preserving IsDangerous.
func applySelfUIDEnvRisk(findings []ProcEnvResult) {
	for i := range findings {
		findings[i].RiskLevel = "MEDIUM"
		findings[i].Reason += " (accessible current-UID process environment; secret harvesting risk)"
	}
}

// resolveProcDisplayName resolves the process display name using procMap, Cmdline, Comm, or a PID fallback.
func resolveProcDisplayName(p ProcProcessEntry, procMap map[int]string) string {
	if name := procMap[p.PID]; name != "" {
		return name
	}
	if p.Cmdline != "" {
		return p.Cmdline
	}
	if p.Comm != "" {
		return p.Comm
	}
	return fmt.Sprintf("PID %d", p.PID)
}

var nonCredentialEnvSuffixes = []string{
	"_FILE",
	"_PATH",
	"_DIR",
	"_ENABLED",
	"_DISABLE",
	"_DISABLED",
	"_BANNER",
}

// isSensitiveEnvKey determines whether an environment variable key indicates a credential.
func isSensitiveEnvKey(keyUpper string) bool {
	for _, suffix := range nonCredentialEnvSuffixes {
		if strings.HasSuffix(keyUpper, suffix) {
			return false
		}
	}
	for _, sKey := range sensitiveEnvKeys {
		if keyUpper == sKey {
			return true
		}
	}
	return strings.Contains(keyUpper, "PASSWORD") ||
		isSecretTokenMatch(keyUpper) ||
		strings.Contains(keyUpper, "AUTH_TOKEN")
}

func isSecretTokenMatch(keyUpper string) bool {
	return keyUpper == "SECRET" ||
		strings.HasPrefix(keyUpper, "SECRET_") ||
		strings.HasSuffix(keyUpper, "_SECRET") ||
		strings.Contains(keyUpper, "_SECRET_")
}

// formatEnvValueSample formats the value sample preview, masking secrets or truncating to 16 runes.
func formatEnvValueSample(val string, maskSecrets bool) string {
	if maskSecrets {
		return maskSecretValue(val)
	}
	if len(val) > 16 {
		return val[:16] + "..."
	}
	return val
}

// parseProcEnviron parses a raw null-delimited process environment stream and returns sensitive findings.
func parseProcEnviron(pid int, procName string, environRaw []byte, maskSecrets bool) []ProcEnvResult {
	if len(environRaw) == 0 {
		return nil
	}

	var results []ProcEnvResult
	envVars := strings.Split(string(environRaw), "\x00")
	for _, envVar := range envVars {
		if envVar == "" {
			continue
		}

		parts := strings.SplitN(envVar, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key, val := parts[0], parts[1]
		keyUpper := strings.ToUpper(key)

		if isFalsePositiveEnvValue(val) || !isSensitiveEnvKey(keyUpper) {
			continue
		}

		results = append(results, ProcEnvResult{
			PID:           pid,
			ProcessName:   procName,
			Key:           key,
			ValueSample:   formatEnvValueSample(val, maskSecrets),
			RiskLevel:     "CRITICAL",
			Reason:        fmt.Sprintf("Process '%s' (PID %d) exposes sensitive environment variable '%s' in /proc/%d/environ", procName, pid, key, pid),
			ExploitHint:   fmt.Sprintf("cat /proc/%d/environ | tr '\\0' '\\n' | grep %s", pid, key),
			Remediation:   "mount -o remount,hidepid=2 /proc (and avoid passing credentials in env variables)",
			ComplianceTag: "NIST-SC-28 / DISA-STIG-V-230420",
			IsDangerous:   true,
		})
	}
	return results
}

var falsePositiveEnvNoise = [...]string{
	"null", "none", "false", "true", "0", "1", "undefined", "dummy", "placeholder", "xxx", "your_secret",
}

func isFalsePositiveEnvValue(val string) bool {
	vLower := strings.ToLower(val)
	if val == "" || len(val) < 3 {
		return true
	}
	for _, n := range falsePositiveEnvNoise {
		if vLower == n {
			return true
		}
	}
	return false
}
