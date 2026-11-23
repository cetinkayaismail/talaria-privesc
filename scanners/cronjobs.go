package scanners

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"talaria/models"

	"talaria/internal/walkpool"
)

// CronJobResult matches your main.go expectations
type CronJobResult = models.CronJobResult

type SystemdTimerResult = models.SystemdTimerResult

// cronMaintenanceSkipPatterns lists benign system maintenance cron jobs to skip.
var cronMaintenanceSkipPatterns = []string{
	"run-parts", "anacron", "popularity-contest", "checkarray",
	"ua-reboot", "ubuntu-advantage", "apt", "dpkg", "update-notifier",
}

// cronDangerousEnvVars lists crontab environment assignments capable of hijacking root cron execution.
var cronDangerousEnvVars = []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "PATH", "SHELL"}

// ScanCronJobs analyzes time-based execution for vulnerabilities
func ScanCronJobs() ([]CronJobResult, error) {
	var results []CronJobResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}
	uid := userCtx.UID

	// Search standard cron paths: /etc/crontab, /etc/cron.d,
	// Debian/Ubuntu (/var/spool/cron/crontabs), and RHEL/CentOS/Fedora (/var/spool/cron)
	cronPaths := []string{"/etc/crontab", "/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs"}
	seenFiles := make(map[string]bool)

	for _, path := range cronPaths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}

		if info.IsDir() {
			entries, _ := os.ReadDir(path)
			for _, entry := range entries {
				if !entry.IsDir() {
					targetPath := filepath.Join(path, entry.Name())
					if !seenFiles[targetPath] {
						seenFiles[targetPath] = true
						results = append(results, parseFile(targetPath, uid)...)
					}
				}
			}
		} else {
			if !seenFiles[path] {
				seenFiles[path] = true
				results = append(results, parseFile(path, uid)...)
			}
		}
	}
	return results, nil
}

func parseFile(filePath string, currentUID int) []CronJobResult {
	var results []CronJobResult
	file, err := os.Open(filePath)
	if err != nil {
		return results
	}
	defer file.Close()

	scanner := newLineScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// A1: Detect dangerous environment variable definitions in crontab files
		// instead of silently skipping them. LD_PRELOAD, LD_LIBRARY_PATH, PATH, SHELL
		// in a writable crontab can be abused to hijack root cron job execution.
		if strings.Contains(line, "=") {
			parts := strings.SplitN(line, "=", 2)
			envKey := strings.TrimSpace(parts[0])
			envVal := ""
			if len(parts) > 1 {
				envVal = strings.TrimSpace(parts[1])
			}
			for _, dangerous := range cronDangerousEnvVars {
				if strings.EqualFold(envKey, dangerous) {
					// Check if the crontab file itself is writable by the current user
					if info, statErr := os.Stat(filePath); statErr == nil {
						if stat, ok := info.Sys().(*syscall.Stat_t); ok {
							userCtx := GetUserContext()
							if userCtx != nil && userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
								results = append(results, CronJobResult{
									Owner:       "root",
									Schedule:    "env",
									Command:     line,
									IsRootJob:   true,
									IsDangerous: true,
									Reason:      fmt.Sprintf("Writable crontab sets dangerous env var %s=%s — can hijack root job execution", envKey, envVal),
									CronFile:    filePath,
								})
							}
						}
					}
					break
				}
			}
			continue
		}

		// Skip system maintenance cron jobs
		shouldSkip := false
		for _, pattern := range cronMaintenanceSkipPatterns {
			if strings.Contains(line, pattern) {
				shouldSkip = true
				break
			}
		}
		if shouldSkip {
			continue
		}

		res := analyzeCronLine(line, filePath, currentUID)
		if res != nil {
			results = append(results, *res)
		}
	}
	return results
}

type cronExtractedTarget struct {
	path       string
	workingDir string
	hasSudo    bool
}

// cronInterpreters lists script interpreters whose first non-flag argument is the target script.
var cronInterpreters = map[string]bool{
	"python": true, "python2": true, "python3": true,
	"bash": true, "sh": true, "dash": true, "zsh": true,
	"perl": true, "ruby": true, "php": true, "node": true,
}

// cronSuspiciousDirs lists non-standard or user-writable directories flagged in root cron jobs.
var cronSuspiciousDirs = []string{"/var/www", "/tmp", "/dev/shm", "/var/tmp", "/srv", "/home"}

// cronWildcardCmds lists commands vulnerable to wildcard argument injection.
var cronWildcardCmds = []string{"tar", "chown", "chmod", "rsync", "7z", "zip", "rar", "7zip"}

// stripCronWrappers skips leading environment assignments and command wrappers
// (sudo, env, nohup, nice) along with their flags, returning the command token index
// and whether sudo was invoked.
func stripCronWrappers(tokens []string) (idx int, hasSudo bool) {
	for idx < len(tokens) && strings.Contains(tokens[idx], "=") && !strings.HasPrefix(tokens[idx], "-") {
		idx++
	}
	if idx >= len(tokens) {
		return idx, false
	}

	for idx < len(tokens) {
		base := filepath.Base(tokens[idx])
		if base == "sudo" {
			hasSudo = true
			idx++
			for idx < len(tokens) && strings.HasPrefix(tokens[idx], "-") {
				if tokens[idx] == "-u" || tokens[idx] == "-g" {
					idx += 2
				} else {
					idx++
				}
			}
			continue
		}
		if base == "env" || base == "nohup" || base == "nice" {
			idx++
			for idx < len(tokens) && strings.HasPrefix(tokens[idx], "-") {
				idx++
			}
			continue
		}
		break
	}
	return idx, hasSudo
}

// extractCronSubCmdTarget parses a single subcommand from a cron job, updating workingDir
// for `cd` statements and returning the resolved execution target if present.
func extractCronSubCmdTarget(sub string, workingDir *string) (cronExtractedTarget, bool) {
	sub = strings.TrimSpace(sub)
	if sub == "" {
		return cronExtractedTarget{}, false
	}
	if strings.HasPrefix(sub, "cd ") {
		dir := strings.TrimSpace(strings.TrimPrefix(sub, "cd "))
		dir = strings.Trim(dir, "\"'")
		if dir != "" && workingDir != nil {
			*workingDir = dir
		}
		return cronExtractedTarget{}, false
	}

	tokens := strings.Fields(sub)
	if len(tokens) == 0 {
		return cronExtractedTarget{}, false
	}

	idx, hasSudo := stripCronWrappers(tokens)
	if idx >= len(tokens) {
		return cronExtractedTarget{}, false
	}

	execToken := tokens[idx]
	var targetPath string
	if cronInterpreters[filepath.Base(execToken)] {
		for a := idx + 1; a < len(tokens); a++ {
			if !strings.HasPrefix(tokens[a], "-") {
				targetPath = tokens[a]
				break
			}
		}
	} else {
		targetPath = execToken
	}
	if targetPath == "" {
		return cronExtractedTarget{}, false
	}

	targetPath = strings.Trim(targetPath, "\"'")
	resolved := targetPath
	wd := ""
	if workingDir != nil {
		wd = *workingDir
	}
	if !filepath.IsAbs(targetPath) && wd != "" {
		resolved = filepath.Join(wd, strings.TrimPrefix(targetPath, "./"))
	}
	return cronExtractedTarget{
		path:       resolved,
		workingDir: wd,
		hasSudo:    hasSudo,
	}, true
}

// extractCronTargets splits a cron command on shell chaining operators and extracts
// each subcommand's resolved target path, working directory, and sudo usage.
func extractCronTargets(command string) []cronExtractedTarget {
	cmdNormalized := command
	for _, op := range []string{"&&", "||", ";", "|"} {
		cmdNormalized = strings.ReplaceAll(cmdNormalized, op, "\n")
	}
	subCmds := strings.Split(cmdNormalized, "\n")

	var workingDir string
	var targets []cronExtractedTarget
	for _, sub := range subCmds {
		if tgt, ok := extractCronSubCmdTarget(sub, &workingDir); ok {
			targets = append(targets, tgt)
		}
	}
	return targets
}

// parseCronJobOwnerAndCommand extracts the job owner and command string from
// tokenized crontab fields, defaulting to root when field 6 is not a valid user.
func parseCronJobOwnerAndCommand(fields []string) (jobOwner, command string) {
	if _, err := user.Lookup(fields[5]); err == nil {
		return fields[5], strings.Join(fields[6:], " ")
	}
	return "root", strings.Join(fields[5:], " ")
}

// classifySuspiciousRootCron checks a root cron target for anomalous patterns
// (hidden script, non-standard/web directory, suspicious keywords, or sudo usage).
func classifySuspiciousRootCron(tgt cronExtractedTarget, command string) (string, bool) {
	target := tgt.path
	targetBase := filepath.Base(target)

	isSuspiciousLocation := false
	for _, suspiciousDir := range cronSuspiciousDirs {
		if strings.HasPrefix(target, suspiciousDir) || strings.HasPrefix(tgt.workingDir, suspiciousDir) {
			isSuspiciousLocation = true
			break
		}
	}

	isHidden := strings.HasPrefix(targetBase, ".")
	lowerCmd := strings.ToLower(command)
	lowerBase := strings.ToLower(targetBase)
	hasSecretKeyword := strings.Contains(lowerCmd, "secret") ||
		strings.Contains(lowerBase, "secret") ||
		strings.Contains(lowerBase, "backdoor") ||
		strings.Contains(lowerBase, "exploit")

	if !isHidden && !isSuspiciousLocation && !hasSecretKeyword && !tgt.hasSudo {
		return "", false
	}

	var details []string
	if isHidden {
		details = append(details, "hidden script execution")
	}
	if isSuspiciousLocation {
		loc := target
		if tgt.workingDir != "" {
			loc = tgt.workingDir
		}
		details = append(details, fmt.Sprintf("non-standard/web directory: %s", loc))
	}
	if hasSecretKeyword {
		details = append(details, "suspicious script keyword")
	}
	if tgt.hasSudo {
		details = append(details, "invokes sudo from root")
	}
	return fmt.Sprintf("Root cron executes anomalous task: %s", strings.Join(details, ", ")), true
}

// evaluateCronTargetRisk evaluates a single extracted cron target for writable files,
// unprivileged ownership under root, writable parent directories, and suspicious root heuristics.
func evaluateCronTargetRisk(tgt cronExtractedTarget, command string, isRoot bool, userCtx *UserContext) (riskLevel, reason string, dangerous bool) {
	target := tgt.path

	// 1. Check writability of target file
	if info, err := os.Stat(target); err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && userCtx != nil {
			if userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
				return "CRITICAL", fmt.Sprintf("Cron executes a WRITABLE target: %s", target), true
			}
			// If target is owned by non-root user (e.g. www-data, unprivileged user)
			if isRoot && stat.Uid != 0 {
				return "CRITICAL", fmt.Sprintf("Root cron executes target owned by unprivileged user (UID %d): %s", stat.Uid, target), true
			}
		}
	}

	// 2. Check writability of parent directory
	parentDir := filepath.Dir(target)
	if info, err := os.Stat(parentDir); err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && userCtx != nil && userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
			return "CRITICAL", fmt.Sprintf("Cron executes target in a WRITABLE directory: %s", parentDir), true
		}
	}

	// 3. Suspicious Root Cron heuristics (non-standard paths, hidden scripts, sudo)
	if isRoot {
		if suspReason, ok := classifySuspiciousRootCron(tgt, command); ok {
			return "CRITICAL", suspReason, true
		}
	}

	return "INFO", "", false
}

// detectCronWildcardInjection checks whether a cron command passes a wildcard (*)
// to an archive or permission command vulnerable to argument injection.
func detectCronWildcardInjection(command string) (string, bool) {
	for _, vulnerableCmd := range cronWildcardCmds {
		if strings.Contains(command, vulnerableCmd+" ") && strings.Contains(command, "*") {
			return "Cron executes '" + vulnerableCmd + "' with wildcard (*) - vulnerable to Wildcard Injection", true
		}
	}
	return "", false
}

// analyzeCronLine parses a single crontab job line, evaluates target and wildcard risks,
// and returns a CronJobResult for root or dangerous jobs.
func analyzeCronLine(line string, filePath string, currentUID int) *CronJobResult {
	fields := strings.Fields(line)
	if len(fields) < 6 {
		return nil
	}

	jobOwner, command := parseCronJobOwnerAndCommand(fields)
	isRoot := jobOwner == "root" || jobOwner == "0"
	isDangerous := false
	riskLevel := "INFO"
	reason := ""

	userCtx := GetUserContext()
	for _, tgt := range extractCronTargets(command) {
		if rl, rsn, dang := evaluateCronTargetRisk(tgt, command, isRoot, userCtx); dang {
			riskLevel = rl
			reason = rsn
			isDangerous = true
			break
		}
	}

	if !isDangerous {
		if rsn, ok := detectCronWildcardInjection(command); ok {
			isDangerous = true
			riskLevel = "CRITICAL"
			reason = rsn
		}
	}

	if !isRoot && !isDangerous {
		return nil
	}

	remediation := ""
	if isDangerous {
		remediation = fmt.Sprintf("chown root:root %s && chmod 0600 %s", filePath, filePath)
	}
	return &CronJobResult{
		Owner:           jobOwner,
		Schedule:        strings.Join(fields[0:5], " "),
		Command:         command,
		IsRootJob:       isRoot,
		IsPrivilegedJob: isRoot,
		IsDangerous:     isDangerous,
		RiskLevel:       riskLevel,
		Reason:          reason,
		CronFile:        filePath,
		Remediation:     remediation,
		ComplianceTag:   "CIS-Linux-5.1.2 / NIST-CM-6",
	}
}

// ScanAnacronWritability checks if /etc/anacrontab is writable (B4).
// Anacrontab defines delayed root jobs — writable file allows code execution as root.
func ScanAnacronWritability() ([]WriteableResult, error) {
	var results []WriteableResult
	ctx := GetUserContext()

	info, err := os.Stat("/etc/anacrontab")
	if err != nil {
		return results, nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return results, nil
	}
	if ctx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
		results = append(results, WriteableResult{
			Path:            "/etc/anacrontab",
			OwnerUID:        int(stat.Uid),
			CurrentUserOwns: ctx.UID == int(stat.Uid),
			IsExecutable:    false,
			IsDangerous:     true,
			Type:            "Writable Anacrontab",
			RiskLevel:       "CRITICAL",
			Reason:          "Anacrontab is writable. Inject or modify delayed root jobs for privilege escalation.",
		})
	}
	return results, nil
}

// isSystemdPathWritable checks whether fpath (following symlinks via os.Stat) is
// writable by userCtx and classifies the access as world-, owner-, or group-writeable.
func isSystemdPathWritable(fpath string, userCtx *UserContext) (bool, string) {
	if userCtx == nil {
		return false, ""
	}
	info, err := os.Stat(fpath) // Stat follows symlinks — gives us target perms
	if err != nil {
		return false, ""
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, ""
	}
	if userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
		if info.Mode()&0002 != 0 {
			return true, "world-writeable"
		}
		if int(stat.Uid) == userCtx.UID {
			return true, "owner-writeable"
		}
		return true, "group-writeable"
	}
	return false, ""
}

// parseSystemdUnitExecTargets extracts absolute executable paths from ExecStart*,
// stripping systemd command prefixes (-, @, +, !). Returns nil if r is nil.
func parseSystemdUnitExecTargets(r io.Reader) []string {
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
		var cmdLine string
		switch {
		case strings.HasPrefix(line, "ExecStartPre="):
			cmdLine = strings.TrimPrefix(line, "ExecStartPre=")
		case strings.HasPrefix(line, "ExecStartPost="):
			cmdLine = strings.TrimPrefix(line, "ExecStartPost=")
		case strings.HasPrefix(line, "ExecStart="):
			cmdLine = strings.TrimPrefix(line, "ExecStart=")
		default:
			continue
		}

		// Strip systemd modifiers (- ignore error, @ change argv0, + full privs, ! capabilities)
		cmdLine = strings.TrimLeft(strings.TrimSpace(cmdLine), "-@+!")
		fields := strings.Fields(cmdLine)
		if len(fields) > 0 && strings.HasPrefix(fields[0], "/") {
			targets = append(targets, fields[0])
		}
	}
	return targets
}

// auditSystemdUnitEntry checks a single .timer or .service directory entry for
// writable unit files, writable symlink targets, and writable ExecStart* binaries.
func auditSystemdUnitEntry(p string, d os.DirEntry, userCtx *UserContext) []SystemdTimerResult {
	if userCtx == nil || (!strings.HasSuffix(d.Name(), ".timer") && !strings.HasSuffix(d.Name(), ".service")) {
		return nil
	}
	info, err := d.Info()
	if err != nil {
		return nil
	}

	var results []SystemdTimerResult
	if (info.Mode() & os.ModeSymlink) != 0 {
		// Linux symlink permission bits are always 0777; check the resolved target instead.
		targetPath, err := filepath.EvalSymlinks(p)
		if err == nil && targetPath != p && targetPath != "/dev/null" {
			if writable, reason := isSystemdPathWritable(targetPath, userCtx); writable {
				results = append(results, SystemdTimerResult{
					Path:          p,
					IsDangerous:   true,
					Reason:        fmt.Sprintf("Systemd symlink target is writable: %s (%s)", targetPath, reason),
					Remediation:   fmt.Sprintf("chown root:root %s && chmod 0644 %s", targetPath, targetPath),
					ComplianceTag: "CIS-Linux-5.1.9 / NIST-CM-6",
				})
			}
		}
	} else if writable, reason := isSystemdPathWritable(p, userCtx); writable {
		results = append(results, SystemdTimerResult{
			Path:          p,
			IsDangerous:   true,
			Reason:        fmt.Sprintf("Writable systemd unit file (%s)", reason),
			Remediation:   fmt.Sprintf("chown root:root %s && chmod 0644 %s && systemctl daemon-reload", p, p),
			ComplianceTag: "CIS-Linux-5.1.9 / NIST-CM-6",
		})
	}

	// Deep Service Analysis: check ExecStart* targets even when the unit file itself is read-only.
	file, err := os.Open(p)
	if err != nil {
		return results
	}
	defer file.Close()

	for _, execPath := range parseSystemdUnitExecTargets(file) {
		if writable, reason := isSystemdPathWritable(execPath, userCtx); writable {
			results = append(results, SystemdTimerResult{
				Path:          p,
				IsDangerous:   true,
				Reason:        fmt.Sprintf("Service executes a writable script/binary: %s (%s)", execPath, reason),
				Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", execPath, execPath),
				ComplianceTag: "CIS-Linux-5.1.9 / NIST-SI-7",
			})
		}
	}
	return results
}

// scanSystemdTimersInternal scans the given systemd unit directories for writable
// unit files, writable symlink targets, and writable service executables.
func scanSystemdTimersInternal(systemdPaths []string) ([]SystemdTimerResult, error) {
	var results []SystemdTimerResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	for _, path := range systemdPaths {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		for entry := range walkpool.Walk(context.Background(), path, poolWorkers(), nil) {
			results = append(results, auditSystemdUnitEntry(entry.Path, entry.Entry, userCtx)...)
		}
	}
	return results, nil
}

// ScanSystemdTimers checks for writeable systemd timer or service files this might lead direct root
func ScanSystemdTimers() ([]SystemdTimerResult, error) {
	return scanSystemdTimersInternal([]string{
		"/etc/systemd/system",
		"/run/systemd/system",
		"/lib/systemd/system",
		"/usr/lib/systemd/system",
	})
}
