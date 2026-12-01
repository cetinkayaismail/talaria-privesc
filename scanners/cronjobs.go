package scanners

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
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
	// Search standard cron paths: /etc/crontab, /etc/cron.d,
	// Debian/Ubuntu (/var/spool/cron/crontabs), and RHEL/CentOS/Fedora (/var/spool/cron)
	return scanCronJobsInternal([]string{
		"/etc/crontab",
		"/etc/cron.d",
		"/var/spool/cron",
		"/var/spool/cron/crontabs",
	})
}

// scanCronJobsInternal scans the given crontab files and directories for dangerous
// or root-owned cron jobs.
func scanCronJobsInternal(cronPaths []string) ([]CronJobResult, error) {
	var results []CronJobResult
	if GetUserContext() == nil {
		return results, nil
	}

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
						results = append(results, parseFile(targetPath)...)
					}
				}
			}
		} else {
			if !seenFiles[path] {
				seenFiles[path] = true
				results = append(results, parseFile(path)...)
			}
		}
	}
	return results, nil
}

func parseFile(filePath string) []CronJobResult {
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
							envOwner := "root"
							envIsRoot := true
							if isUserCrontabPath(filePath) {
								envOwner = userCrontabOwner(filePath)
								envIsRoot = envOwner == "root" || envOwner == "0"
							}
							if userCtx != nil && userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) && !isSameUnprivCronUser(envOwner, envIsRoot, userCtx) {
								results = append(results, CronJobResult{
									Owner:       envOwner,
									Schedule:    "env",
									Command:     line,
									IsRootJob:   envIsRoot,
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

		res := analyzeCronLine(line, filePath)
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

// cronWildcardCmdSet lists commands vulnerable to wildcard argument injection.
var cronWildcardCmdSet = map[string]bool{
	"tar":   true,
	"chown": true,
	"chmod": true,
	"rsync": true,
	"7z":    true,
	"zip":   true,
	"rar":   true,
	"7zip":  true,
}

type shellToken struct {
	value           string
	hasUnquotedStar bool
}

// splitShellTokens splits a single shell subcommand into tokens while preserving
// quote boundaries and recording whether each token contains an unquoted '*'.
func splitShellTokens(sub string) []shellToken {
	var tokens []shellToken
	var cur strings.Builder
	inToken, inSingle, inDouble, hasStar := false, false, false, false

	flush := func() {
		if inToken {
			tokens = append(tokens, shellToken{value: cur.String(), hasUnquotedStar: hasStar})
			cur.Reset()
			inToken, hasStar = false, false
		}
	}

	for i := 0; i < len(sub); i++ {
		c := sub[i]
		if !inSingle && !inDouble {
			if c == ' ' || c == '\t' {
				flush()
				continue
			}
			inToken = true
			if c == '\\' && i+1 < len(sub) {
				cur.WriteByte(sub[i+1])
				i++
				continue
			}
			if c == '\'' {
				inSingle = true
				continue
			}
			if c == '"' {
				inDouble = true
				continue
			}
			if c == '*' {
				hasStar = true
			}
			cur.WriteByte(c)
			continue
		}
		inToken = true
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '\\' && i+1 < len(sub) {
			cur.WriteByte(sub[i+1])
			i++
			continue
		}
		if c == '"' {
			inDouble = false
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return tokens
}

// splitShellTokenValues returns only the unquoted string values from splitShellTokens.
func splitShellTokenValues(sub string) []string {
	raw := splitShellTokens(sub)
	vals := make([]string, len(raw))
	for i, tok := range raw {
		vals[i] = tok.value
	}
	return vals
}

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

// updateCronWorkingDir handles `cd` subcommands and updates workingDir if applicable.
func updateCronWorkingDir(tokens []string, workingDir *string, defaultDir string) bool {
	if len(tokens) == 0 || tokens[0] != "cd" {
		return false
	}
	if workingDir == nil {
		return true
	}
	if len(tokens) == 1 || tokens[1] == "~" {
		*workingDir = defaultDir
		return true
	}
	dir := tokens[1]
	if dir == "" || dir == "." {
		return true
	}
	if filepath.IsAbs(dir) {
		*workingDir = filepath.Clean(dir)
	} else if *workingDir != "" {
		*workingDir = filepath.Clean(filepath.Join(*workingDir, dir))
	} else {
		*workingDir = dir
	}
	return true
}

// resolveCronInterpreterTarget extracts the script target for interpreter or `.` commands.
// Returns (targetPath, inlineTargets, handled).
func resolveCronInterpreterTarget(execToken string, tokens []string, idx int, workingDir string, depth int, hasSudo bool) (string, []cronExtractedTarget, bool) {
	if execToken == "." {
		for a := idx + 1; a < len(tokens); a++ {
			if !strings.HasPrefix(tokens[a], "-") {
				return tokens[a], nil, true
			}
		}
		return "", nil, true
	}
	base := filepath.Base(execToken)
	if !cronInterpreters[base] {
		return execToken, nil, true
	}
	isInline := false
	for a := idx + 1; a < len(tokens); a++ {
		if strings.HasPrefix(tokens[a], "-") {
			if tokens[a] == "-c" || ((base == "perl" || base == "ruby" || base == "node") && tokens[a] == "-e") || (base == "php" && tokens[a] == "-r") {
				isInline = true
			}
			continue
		}
		if isInline {
			if (base == "sh" || base == "bash" || base == "dash" || base == "zsh") && depth < 2 {
				return "", extractCronTargetsDepth(tokens[a], workingDir, depth+1, hasSudo), true
			}
			return "", nil, true
		}
		return tokens[a], nil, true
	}
	return "", nil, true
}

// extractCronSubCmdTargets parses a single subcommand from a cron job, updating workingDir
// for `cd` statements and returning resolved execution targets if present.
func extractCronSubCmdTargets(sub string, workingDir *string, depth int, inheritedSudo bool) []cronExtractedTarget {
	sub = strings.TrimSpace(sub)
	if sub == "" {
		return nil
	}
	tokens := splitShellTokenValues(sub)
	if len(tokens) == 0 || updateCronWorkingDir(tokens, workingDir, "") {
		return nil
	}

	idx, hasSudo := stripCronWrappers(tokens)
	hasSudo = hasSudo || inheritedSudo
	if idx >= len(tokens) {
		return nil
	}

	execToken := strings.Trim(tokens[idx], "\"'")
	if execToken == "" || execToken == ".." {
		return nil
	}
	wd := ""
	if workingDir != nil {
		wd = *workingDir
	}
	targetPath, inlineTargets, _ := resolveCronInterpreterTarget(execToken, tokens, idx, wd, depth, hasSudo)
	if inlineTargets != nil {
		return inlineTargets
	}

	targetPath = strings.Trim(targetPath, "\"'")
	if targetPath == "" || targetPath == "." || targetPath == ".." {
		return nil
	}
	resolved := targetPath
	if !filepath.IsAbs(targetPath) && wd != "" {
		resolved = filepath.Clean(filepath.Join(wd, strings.TrimPrefix(targetPath, "./")))
	}
	if resolved == "." || resolved == ".." {
		return nil
	}
	return []cronExtractedTarget{{
		path:       resolved,
		workingDir: wd,
		hasSudo:    hasSudo,
	}}
}

// stripCronStdinData truncates a cron command at the first unescaped '%' (which
// begins stdin data in cron) and unescapes '\%' sequences to literal '%'.
func stripCronStdinData(command string) string {
	if !strings.ContainsRune(command, '%') {
		return command
	}
	var b strings.Builder
	b.Grow(len(command))
	for i := 0; i < len(command); i++ {
		if command[i] == '\\' && i+1 < len(command) && command[i+1] == '%' {
			b.WriteByte('%')
			i++
			continue
		}
		if command[i] == '%' {
			break
		}
		b.WriteByte(command[i])
	}
	return b.String()
}

// splitCronSubCommands normalizes stdin '%' and splits a cron command on shell operators.
func splitCronSubCommands(command string) []string {
	cmdNormalized := stripCronStdinData(command)
	for _, op := range []string{"&&", "||", ";", "|"} {
		cmdNormalized = strings.ReplaceAll(cmdNormalized, op, "\n")
	}
	return strings.Split(cmdNormalized, "\n")
}

func extractCronTargetsDepth(command, initWorkingDir string, depth int, inheritedSudo bool) []cronExtractedTarget {
	workingDir := initWorkingDir
	var targets []cronExtractedTarget
	for _, sub := range splitCronSubCommands(command) {
		targets = append(targets, extractCronSubCmdTargets(sub, &workingDir, depth, inheritedSudo)...)
	}
	return targets
}

// extractCronTargets splits a cron command on shell chaining operators and extracts
// each subcommand's resolved target path, working directory, and sudo usage.
func extractCronTargets(command string) []cronExtractedTarget {
	return extractCronTargetsDepth(command, "", 0, false)
}

// cronSpecialSchedules lists Vixie/POSIX cron special schedule nicknames.
var cronSpecialSchedules = map[string]bool{
	"@reboot":   true,
	"@yearly":   true,
	"@annually": true,
	"@monthly":  true,
	"@weekly":   true,
	"@daily":    true,
	"@midnight": true,
	"@hourly":   true,
}

// isUserCrontabPath reports whether filePath resides under a user crontab spool directory.
func isUserCrontabPath(filePath string) bool {
	slashed := filepath.ToSlash(filePath)
	return strings.HasPrefix(slashed, "/var/spool/cron/") || strings.Contains(slashed, "/var/spool/cron/")
}

// userCrontabOwner derives the owner username from a spool crontab file path.
func userCrontabOwner(filePath string) string {
	owner := filepath.Base(filePath)
	if owner == "" || owner == "." || owner == "/" {
		return "root"
	}
	return owner
}

// isSameUnprivCronUser reports whether jobOwner matches the current non-root user.
func isSameUnprivCronUser(jobOwner string, isRoot bool, userCtx *UserContext) bool {
	if userCtx == nil || userCtx.UID == 0 || isRoot {
		return false
	}
	return (userCtx.Username != "" && jobOwner == userCtx.Username) || jobOwner == strconv.Itoa(userCtx.UID)
}

// parseCronJobOwnerAndCommand extracts the job owner and command string from
// tokenized crontab fields, defaulting to root when field 6 is not a valid user.
func parseCronJobOwnerAndCommand(fields []string) (jobOwner, command string) {
	if _, err := user.Lookup(fields[5]); err == nil {
		return fields[5], strings.Join(fields[6:], " ")
	}
	return "root", strings.Join(fields[5:], " ")
}

// parseCronScheduleAndCommand parses either a special @schedule line or a standard
// 5-field cron line into schedule, jobOwner, and command.
func parseCronScheduleAndCommand(fields []string, filePath string) (schedule, jobOwner, command string, ok bool) {
	if len(fields) == 0 {
		return "", "", "", false
	}
	isUserSpool := isUserCrontabPath(filePath)
	if cronSpecialSchedules[strings.ToLower(fields[0])] {
		if isUserSpool {
			if len(fields) < 2 {
				return "", "", "", false
			}
			return fields[0], userCrontabOwner(filePath), strings.Join(fields[1:], " "), true
		}
		if len(fields) < 3 {
			return "", "", "", false
		}
		return fields[0], fields[1], strings.Join(fields[2:], " "), true
	}
	if len(fields) < 6 {
		return "", "", "", false
	}
	if isUserSpool {
		return strings.Join(fields[0:5], " "), userCrontabOwner(filePath), strings.Join(fields[5:], " "), true
	}
	jobOwner, command = parseCronJobOwnerAndCommand(fields)
	return strings.Join(fields[0:5], " "), jobOwner, command, true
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

	// Only stat absolute paths (or relative paths resolved against an explicit absolute `cd`).
	// Never call os.Stat(".") or os.Stat(relative) against Talaria's own working directory.
	if filepath.IsAbs(target) {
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
		if filepath.IsAbs(parentDir) && parentDir != "." {
			if info, err := os.Stat(parentDir); err == nil {
				if stat, ok := info.Sys().(*syscall.Stat_t); ok && userCtx != nil && userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
					return "CRITICAL", fmt.Sprintf("Cron executes target in a WRITABLE directory: %s", parentDir), true
				}
			}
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

// isCronDirWritable reports whether dir exists as a directory and is writable by userCtx.
func isCronDirWritable(dir string, userCtx *UserContext) bool {
	if userCtx == nil || !filepath.IsAbs(dir) || dir == "." {
		return false
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode)
}

// defaultCronWorkingDir returns the effective initial working directory for cron jobs
// owned by jobOwner when no `cd` is present (user's home directory or "/"), never ".".
func defaultCronWorkingDir(jobOwner string) string {
	if jobOwner != "" {
		if u, err := user.Lookup(jobOwner); err == nil && filepath.IsAbs(u.HomeDir) {
			return u.HomeDir
		}
	}
	if jobOwner == "root" || jobOwner == "0" {
		return "/root"
	}
	return "/"
}

// detectCronWildcardInjection checks whether a cron command passes an unquoted wildcard (*)
// argument to an archive/permission command whose target directory is writable by userCtx.
func detectCronWildcardInjection(command, jobOwner string, isRoot bool, userCtx *UserContext) (string, bool) {
	if userCtx == nil || isSameUnprivCronUser(jobOwner, isRoot, userCtx) {
		return "", false
	}
	defaultDir := defaultCronWorkingDir(jobOwner)
	workingDir := defaultDir

	for _, sub := range splitCronSubCommands(command) {
		sub = strings.TrimSpace(sub)
		if sub == "" {
			continue
		}
		tokens := splitShellTokens(sub)
		if len(tokens) == 0 {
			continue
		}
		strs := make([]string, len(tokens))
		for i, tok := range tokens {
			strs[i] = tok.value
		}
		if updateCronWorkingDir(strs, &workingDir, defaultDir) {
			continue
		}
		idx, _ := stripCronWrappers(strs)
		if idx >= len(tokens) {
			continue
		}
		cmdBase := filepath.Base(strs[idx])
		if !cronWildcardCmdSet[cmdBase] {
			continue
		}
		for _, arg := range tokens[idx+1:] {
			if !arg.hasUnquotedStar || strings.HasPrefix(arg.value, "-") {
				continue
			}
			globDir := workingDir
			if filepath.IsAbs(arg.value) {
				globDir = filepath.Dir(arg.value)
			} else if d := filepath.Dir(arg.value); d != "." {
				globDir = filepath.Clean(filepath.Join(workingDir, d))
			}
			if isCronDirWritable(globDir, userCtx) {
				return "Cron executes '" + cmdBase + "' with wildcard (*) - vulnerable to Wildcard Injection", true
			}
		}
	}
	return "", false
}

// analyzeCronLine parses a single crontab job line, evaluates target and wildcard risks,
// and returns a CronJobResult for root or dangerous jobs.
func analyzeCronLine(line string, filePath string) *CronJobResult {
	fields := strings.Fields(line)
	schedule, jobOwner, command, ok := parseCronScheduleAndCommand(fields, filePath)
	if !ok {
		return nil
	}

	isRoot := jobOwner == "root" || jobOwner == "0"
	userCtx := GetUserContext()
	if isSameUnprivCronUser(jobOwner, isRoot, userCtx) {
		return nil
	}

	isDangerous := false
	riskLevel := "INFO"
	reason := ""

	execCmd := stripCronStdinData(command)
	for _, tgt := range extractCronTargets(command) {
		if rl, rsn, dang := evaluateCronTargetRisk(tgt, execCmd, isRoot, userCtx); dang {
			riskLevel = rl
			reason = rsn
			isDangerous = true
			break
		}
	}

	if !isDangerous {
		if rsn, ok := detectCronWildcardInjection(execCmd, jobOwner, isRoot, userCtx); ok {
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
		Schedule:        schedule,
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

// scanAnacronWritabilityInternal checks whether the given anacrontab file is writable.
func scanAnacronWritabilityInternal(anacronPath string) []WriteableResult {
	var results []WriteableResult
	ctx := GetUserContext()
	if ctx == nil {
		return results
	}

	info, err := os.Stat(anacronPath)
	if err != nil {
		return results
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return results
	}
	if ctx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
		results = append(results, WriteableResult{
			Path:            anacronPath,
			OwnerUID:        int(stat.Uid),
			CurrentUserOwns: ctx.UID == int(stat.Uid),
			IsExecutable:    false,
			IsDangerous:     true,
			Type:            "Writable Anacrontab",
			RiskLevel:       "CRITICAL",
			Reason:          "Anacrontab is writable. Inject or modify delayed root jobs for privilege escalation.",
		})
	}
	return results
}

// ScanAnacronWritability checks if /etc/anacrontab is writable (B4).
// Anacrontab defines delayed root jobs — writable file allows code execution as root.
func ScanAnacronWritability() ([]WriteableResult, error) {
	return scanAnacronWritabilityInternal("/etc/anacrontab"), nil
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

// extractFirstExecToken extracts the first command token from a systemd ExecStart*
// command line after modifiers have been stripped, supporting quoted paths with spaces.
func extractFirstExecToken(cmdLine string) string {
	cmdLine = strings.TrimSpace(cmdLine)
	if cmdLine == "" {
		return ""
	}
	if cmdLine[0] == '"' || cmdLine[0] == '\'' {
		quote := cmdLine[0]
		if end := strings.IndexByte(cmdLine[1:], quote); end >= 0 {
			return cmdLine[1 : 1+end]
		}
		return strings.TrimLeft(cmdLine, string(quote))
	}
	if fields := strings.Fields(cmdLine); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// parseSystemdUnitInfo extracts the [Service] User= directive (defaulting to "root")
// and absolute executable paths from ExecStart*, stripping systemd command prefixes.
func parseSystemdUnitInfo(r io.Reader) (serviceUser string, targets []string) {
	serviceUser = "root"
	if r == nil {
		return serviceUser, nil
	}
	scanner := newLineScanner(r)
	firstLine := true
	inService := true
	for scanner.Scan() {
		text := scanner.Text()
		if firstLine {
			text = strings.TrimPrefix(text, "\uFEFF")
			firstLine = false
		}
		line := strings.TrimSpace(text)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inService = strings.EqualFold(line, "[Service]")
			continue
		}
		if inService {
			if k, v, found := strings.Cut(line, "="); found && strings.TrimSpace(k) == "User" {
				u := strings.Trim(strings.TrimSpace(v), "\"'")
				if u != "" {
					serviceUser = u
				} else {
					serviceUser = "root"
				}
				continue
			}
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
		if execTarget := extractFirstExecToken(cmdLine); strings.HasPrefix(execTarget, "/") {
			targets = append(targets, execTarget)
		}
	}
	return serviceUser, targets
}

// isSystemdSameUnprivUser reports whether a .service User= matches the current non-root user.
func isSystemdSameUnprivUser(serviceUser string, userCtx *UserContext) bool {
	if userCtx == nil || userCtx.UID == 0 || serviceUser == "" || serviceUser == "root" || serviceUser == "0" {
		return false
	}
	return (userCtx.Username != "" && serviceUser == userCtx.Username) || serviceUser == strconv.Itoa(userCtx.UID)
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

	serviceUser, execTargets := parseSystemdUnitInfo(file)
	if strings.HasSuffix(d.Name(), ".service") && isSystemdSameUnprivUser(serviceUser, userCtx) {
		return results
	}
	for _, execPath := range execTargets {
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

// timerSkipDirNames lists heavy VCS/dependency/cache directory names pruned during timer walks.
var timerSkipDirNames = map[string]bool{
	".git":         true,
	".svn":         true,
	".hg":          true,
	"node_modules": true,
	"__pycache__":  true,
	".cache":       true,
	".venv":        true,
	"venv":         true,
}

// shouldSkipTimerSubdir prunes heavy irrelevant directories during systemd unit
// traversal while preserving /run and /run/systemd/system subdirectories.
func shouldSkipTimerSubdir(p string) bool {
	if timerSkipDirNames[filepath.Base(p)] {
		return true
	}
	for _, ignore := range GlobalIgnoreDirs {
		if ignore == "/run" {
			continue
		}
		if p == ignore || strings.HasPrefix(p, ignore+"/") {
			return true
		}
	}
	return false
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
		for entry := range walkpool.Walk(context.Background(), path, poolWorkers(), shouldSkipTimerSubdir) {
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
