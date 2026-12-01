package scanners

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"talaria/models"
)

// ShellRCResult represents an audit finding for a writable shell initialization or environment file.
type ShellRCResult = models.ShellRCResult

// shellRCTarget describes a root, peer-user, or system-wide shell startup or environment file to audit.
type shellRCTarget struct {
	path             string
	isRoot           bool
	isCreatableCheck bool
	peerUser         string
	peerHome         string
}

const maxShellRCSourceDepth = 4

var defaultSystemShellRCTargets = []string{
	"/etc/bash.bashrc",
	"/etc/profile",
	"/etc/environment",
}

var peerUserShellRCFiles = []string{
	".bashrc",
	".bash_profile",
	".profile",
	".zshrc",
	".zprofile",
}

// buildShellRCTargets returns the ordered list of root and system shell startup targets.
func buildShellRCTargets(rootHome string, systemTargets []string) []shellRCTarget {
	targets := []shellRCTarget{
		// Root personal shell startup files
		{path: filepath.Join(rootHome, ".bashrc"), isRoot: true, isCreatableCheck: true},
		{path: filepath.Join(rootHome, ".bash_profile"), isRoot: true, isCreatableCheck: false},
		{path: filepath.Join(rootHome, ".profile"), isRoot: true, isCreatableCheck: false},
		{path: filepath.Join(rootHome, ".bash_login"), isRoot: true, isCreatableCheck: false},
		{path: filepath.Join(rootHome, ".zshrc"), isRoot: true, isCreatableCheck: false},
	}
	for _, sysPath := range systemTargets {
		if sysPath == "" {
			continue
		}
		targets = append(targets, shellRCTarget{
			path:             sysPath,
			isRoot:           false,
			isCreatableCheck: false,
		})
	}
	return targets
}

// parseRootHomeFromPasswd parses passwd-formatted lines from r to find UID 0's home directory, defaulting to /root.
func parseRootHomeFromPasswd(r io.Reader) string {
	if r == nil {
		return "/root"
	}
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		parts := strings.Split(line, ":")
		// username:password:uid:gid:gecos:home:shell
		if len(parts) >= 6 && parts[2] == "0" {
			if parts[5] != "" {
				return filepath.Clean(parts[5])
			}
		}
	}
	return "/root"
}

// resolveRootHome parses /etc/passwd to find UID 0 user's home directory, defaulting to /root.
func resolveRootHome(passwdPath string) string {
	f, err := os.Open(passwdPath)
	if err != nil {
		return "/root"
	}
	defer f.Close()
	return parseRootHomeFromPasswd(f)
}

// isShellRCWritable checks whether info permits writes by userCtx (or group/world writes when running as UID 0).
func isShellRCWritable(info os.FileInfo, userCtx *UserContext) bool {
	if info == nil || userCtx == nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return false
	}
	uid := int(stat.Uid)
	gid := int(stat.Gid)
	mode := uint32(info.Mode().Perm())
	if userCtx.UID != 0 {
		return userCtx.CanWrite(uid, gid, mode)
	}
	return (mode&syscall.S_IWOTH != 0) || (gid != 0 && (mode&syscall.S_IWGRP != 0))
}

// isParentDirCreatable checks if targetPath's parent directory is writable by userCtx and not yet checked.
func isParentDirCreatable(targetPath string, checkedDirs map[string]bool, userCtx *UserContext) (string, bool) {
	if userCtx == nil {
		return "", false
	}
	parentDir := filepath.Dir(targetPath)
	if checkedDirs != nil {
		if checkedDirs[parentDir] {
			return "", false
		}
		checkedDirs[parentDir] = true
	}
	pInfo, pErr := os.Stat(parentDir)
	if pErr != nil || !isShellRCWritable(pInfo, userCtx) {
		return "", false
	}
	return parentDir, true
}

// checkCreatableShellRC checks whether a missing target can be created inside a writable parent directory.
func checkCreatableShellRC(target shellRCTarget, checkedDirs map[string]bool, userCtx *UserContext) (ShellRCResult, bool) {
	if !target.isCreatableCheck {
		return ShellRCResult{}, false
	}
	parentDir, ok := isParentDirCreatable(target.path, checkedDirs, userCtx)
	if !ok {
		return ShellRCResult{}, false
	}
	return ShellRCResult{
		Path:          target.path,
		RiskLevel:     "CRITICAL",
		Reason:        fmt.Sprintf("Root initialization file '%s' does not exist but directory '%s' is writable — attacker can create malicious startup script", target.path, parentDir),
		ExploitHint:   fmt.Sprintf("echo 'chmod +s /bin/bash' > %s", target.path),
		Remediation:   fmt.Sprintf("chmod 0700 %s", parentDir),
		ComplianceTag: "CIS-Linux-5.4.4",
		IsDangerous:   true,
	}, true
}

// resolveShellRCFile resolves symlinks for targetPath and verifies the target is a regular, non-device file.
func resolveShellRCFile(targetPath string, lstat os.FileInfo) (string, os.FileInfo, bool) {
	if lstat == nil {
		return "", nil, false
	}
	resolvedPath := targetPath
	// Handle symlinks
	if lstat.Mode()&os.ModeSymlink != 0 {
		targetLink, evalErr := filepath.EvalSymlinks(targetPath)
		if evalErr != nil {
			return "", nil, false
		}
		// Skip /dev/null or non-regular files
		if targetLink == "/dev/null" || strings.HasPrefix(targetLink, "/dev/") {
			return "", nil, false
		}
		resolvedPath = targetLink
	}

	info, err := os.Stat(resolvedPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, false
	}
	return resolvedPath, info, true
}

// classifyWritableShellRC builds the ShellRCResult finding for a writable shell startup or environment file.
func classifyWritableShellRC(target shellRCTarget, resolvedPath string) ShellRCResult {
	risk := "HIGH"
	reason := fmt.Sprintf("System startup file '%s' is writable by current user — executes commands on user or administrator interactive shell sessions", resolvedPath)
	exploit := fmt.Sprintf("echo 'echo \"hacked\"' >> %s", resolvedPath)
	remediation := fmt.Sprintf("chown root:root %s && chmod 0644 %s", resolvedPath, resolvedPath)

	if target.isRoot {
		risk = "CRITICAL"
		reason = fmt.Sprintf("Root shell startup script '%s' is writable by current user — payload executes as root on next root interactive shell or su/sudo session", resolvedPath)
		exploit = fmt.Sprintf("echo 'chmod +s /bin/bash' >> %s", resolvedPath)
	} else if target.path == "/etc/environment" {
		risk = "HIGH"
		reason = "System-wide /etc/environment file is writable — can inject malicious environment variables (e.g., PATH manipulation or LD_PRELOAD) during login"
		exploit = fmt.Sprintf("echo 'PATH=/tmp/evil:$PATH' >> %s", resolvedPath)
	} else if target.peerUser != "" {
		risk = "HIGH"
		reason = fmt.Sprintf("User '%s' shell startup script '%s' is writable by current user — payload executes as '%s' on next interactive shell session", target.peerUser, resolvedPath, target.peerUser)
		exploit = fmt.Sprintf("echo 'id > /tmp/pwned' >> %s", resolvedPath)
		remediation = fmt.Sprintf("chown %s %s && chmod 0644 %s", target.peerUser, resolvedPath, resolvedPath)
	}

	return ShellRCResult{
		Path:          resolvedPath,
		RiskLevel:     risk,
		Reason:        reason,
		ExploitHint:   exploit,
		Remediation:   remediation,
		ComplianceTag: "CIS-Linux-5.4.4 / DISA-STIG-V-230356",
		IsDangerous:   true,
	}
}

// classifyWritableSourcedShellRC builds the ShellRCResult finding for a writable sourced script.
func classifyWritableSourcedShellRC(parentPath, resolvedPath string, isRoot bool) ShellRCResult {
	risk := "HIGH"
	reason := fmt.Sprintf("System startup file '%s' sources writable script '%s' — executes commands on user or administrator interactive shell sessions", parentPath, resolvedPath)
	exploit := fmt.Sprintf("echo 'echo \"hacked\"' >> %s", resolvedPath)
	if isRoot {
		risk = "CRITICAL"
		reason = fmt.Sprintf("Root shell startup script '%s' sources writable script '%s' — payload executes as root on next root interactive shell or su/sudo session", parentPath, resolvedPath)
		exploit = fmt.Sprintf("echo 'chmod +s /bin/bash' >> %s", resolvedPath)
	}
	return ShellRCResult{
		Path:          resolvedPath,
		RiskLevel:     risk,
		Reason:        reason,
		ExploitHint:   exploit,
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0644 %s", resolvedPath, resolvedPath),
		ComplianceTag: "CIS-Linux-5.4.4 / DISA-STIG-V-230356",
		IsDangerous:   true,
	}
}

// classifyCreatableSourcedShellRC builds the ShellRCResult finding for a missing sourced script in a writable directory.
func classifyCreatableSourcedShellRC(parentPath, sourcedPath, parentDir string, isRoot bool) ShellRCResult {
	risk := "HIGH"
	exploit := fmt.Sprintf("echo 'echo \"hacked\"' > %s", sourcedPath)
	remediation := fmt.Sprintf("chmod 0755 %s", parentDir)
	if isRoot {
		risk = "CRITICAL"
		exploit = fmt.Sprintf("echo 'chmod +s /bin/bash' > %s", sourcedPath)
		remediation = fmt.Sprintf("chmod 0700 %s", parentDir)
	}
	return ShellRCResult{
		Path:          sourcedPath,
		RiskLevel:     risk,
		Reason:        fmt.Sprintf("Shell startup script '%s' sources missing file '%s' inside writable directory '%s' — attacker can create malicious script", parentPath, sourcedPath, parentDir),
		ExploitHint:   exploit,
		Remediation:   remediation,
		ComplianceTag: "CIS-Linux-5.4.4",
		IsDangerous:   true,
	}
}

type parsedShellWord struct {
	text  string
	valid bool
}

func isShellVarChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func matchHomeVar(s string, idx int) (int, bool) {
	if strings.HasPrefix(s[idx:], "${HOME}") {
		return len("${HOME}"), true
	}
	if strings.HasPrefix(s[idx:], "$HOME") {
		next := idx + len("$HOME")
		if next == len(s) || !isShellVarChar(s[next]) {
			return len("$HOME"), true
		}
	}
	return 0, false
}

func skipSubshell(s string, start int) int {
	i := start + 2
	depth := 1
	inSingle, inDouble := false, false
	for i < len(s) && depth > 0 {
		ch := s[i]
		if !inSingle && ch == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if !inDouble && ch == '\'' {
			inSingle = !inSingle
		} else if !inSingle && ch == '"' {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			if ch == '(' {
				depth++
			} else if ch == ')' {
				depth--
			}
		}
		i++
	}
	return i
}

func skipBacktick(s string, start int) int {
	i := start + 1
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '`' {
			return i + 1
		}
		i++
	}
	return i
}

func handleShellDollar(line string, idx int, homeDir string, sb *strings.Builder) (int, bool) {
	if idx+1 < len(line) && line[idx+1] == '(' {
		return skipSubshell(line, idx), false
	}
	if consumed, ok := matchHomeVar(line, idx); ok {
		if homeDir == "" {
			return idx + consumed, false
		}
		sb.WriteString(strings.TrimRight(homeDir, "/"))
		return idx + consumed, true
	}
	return idx + 1, false
}

func readShellSingleQuoted(line string, start int, sb *strings.Builder) (int, bool, bool) {
	i, valid := start, true
	for i < len(line) {
		ch := line[i]
		if ch == '\'' {
			return i + 1, valid, true
		}
		if ch == '$' || ch == '`' {
			valid = false
		}
		sb.WriteByte(ch)
		i++
	}
	return i, false, false
}

func readShellDoubleQuoted(line string, start int, homeDir string, sb *strings.Builder) (int, bool, bool) {
	i, valid := start, true
	for i < len(line) {
		ch := line[i]
		if ch == '"' {
			return i + 1, valid, true
		}
		if ch == '\\' && i+1 < len(line) {
			sb.WriteByte(line[i+1])
			i += 2
			continue
		}
		if ch == '`' {
			i = skipBacktick(line, i)
			valid = false
		} else if ch == '$' {
			nextI, ok := handleShellDollar(line, i, homeDir, sb)
			valid = valid && ok
			i = nextI
		} else {
			sb.WriteByte(ch)
			i++
		}
	}
	return i, false, false
}

func readShellWord(line string, start int, homeDir string) (parsedShellWord, int, bool) {
	var sb strings.Builder
	i, valid, atStart := start, true, true
	for i < len(line) {
		ch := line[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '&' || ch == '|' || ch == '<' || ch == '>' {
			break
		}
		if ch == '#' && atStart {
			return parsedShellWord{}, len(line), true
		}
		switch {
		case ch == '\\' && i+1 < len(line):
			sb.WriteByte(line[i+1])
			i += 2
		case ch == '\'':
			nextI, segValid, closed := readShellSingleQuoted(line, i+1, &sb)
			if !closed {
				return parsedShellWord{}, nextI, false
			}
			valid = valid && segValid
			i = nextI
		case ch == '"':
			nextI, segValid, closed := readShellDoubleQuoted(line, i+1, homeDir, &sb)
			if !closed {
				return parsedShellWord{}, nextI, false
			}
			valid = valid && segValid
			i = nextI
		case ch == '`':
			i = skipBacktick(line, i)
			valid = false
		case ch == '$':
			nextI, ok := handleShellDollar(line, i, homeDir, &sb)
			valid = valid && ok
			i = nextI
		case atStart && strings.HasPrefix(line[i:], "~/"):
			if homeDir == "" {
				valid = false
			} else {
				sb.WriteString(strings.TrimRight(homeDir, "/"))
			}
			sb.WriteByte('/')
			i += 2
		default:
			sb.WriteByte(ch)
			i++
		}
		atStart = false
	}
	return parsedShellWord{text: sb.String(), valid: valid}, i, true
}

func splitShellSegments(line, homeDir string) [][]parsedShellWord {
	var segments [][]parsedShellWord
	var current []parsedShellWord
	i := 0
	for i < len(line) {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r' || line[i] == '\n') {
			i++
		}
		if i >= len(line) || line[i] == '#' {
			break
		}
		if line[i] == ';' || line[i] == '&' || line[i] == '|' {
			if len(current) > 0 {
				segments = append(segments, current)
				current = nil
			}
			for i < len(line) && (line[i] == ';' || line[i] == '&' || line[i] == '|') {
				i++
			}
			continue
		}
		if line[i] == '<' || line[i] == '>' {
			for i < len(line) && (line[i] == '<' || line[i] == '>') {
				i++
			}
			for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
				i++
			}
			if i < len(line) {
				_, nextI, ok := readShellWord(line, i, homeDir)
				if !ok {
					return segments
				}
				i = nextI
			}
			continue
		}
		word, nextI, ok := readShellWord(line, i, homeDir)
		if !ok {
			return segments
		}
		if word.text != "" || !word.valid {
			current = append(current, word)
		}
		i = nextI
	}
	if len(current) > 0 {
		segments = append(segments, current)
	}
	return segments
}

func extractSourcedPathsFromLine(line, homeDir string) []string {
	var paths []string
	for _, seg := range splitShellSegments(line, homeDir) {
		for len(seg) > 0 && (seg[0].text == "then" || seg[0].text == "else" || seg[0].text == "do" || seg[0].text == "builtin") {
			seg = seg[1:]
		}
		if len(seg) < 2 {
			continue
		}
		if seg[0].text != "source" && seg[0].text != "." {
			continue
		}
		arg := seg[1]
		if !arg.valid || arg.text == "" || strings.ContainsAny(arg.text, "*?") {
			continue
		}
		if !filepath.IsAbs(arg.text) {
			continue
		}
		paths = append(paths, filepath.Clean(arg.text))
	}
	return paths
}

func extractSourcedPathsFromFile(filePath, homeDir string) []string {
	f, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var sourced []string
	scanner := newLineScanner(f)
	for scanner.Scan() {
		sourced = append(sourced, extractSourcedPathsFromLine(scanner.Text(), homeDir)...)
	}
	return sourced
}

func scanRCSourcedFiles(parentPath string, isRoot bool, rootHome string, depth int, userCtx *UserContext, visited, reported, checkedDirs map[string]bool, results *[]ShellRCResult) {
	if depth >= maxShellRCSourceDepth || visited[parentPath] {
		return
	}
	visited[parentPath] = true

	for _, sourcedPath := range extractSourcedPathsFromFile(parentPath, rootHome) {
		lstat, err := os.Lstat(sourcedPath)
		if err != nil {
			if os.IsNotExist(err) && !reported[sourcedPath] {
				if parentDir, ok := isParentDirCreatable(sourcedPath, checkedDirs, userCtx); ok {
					*results = append(*results, classifyCreatableSourcedShellRC(parentPath, sourcedPath, parentDir, isRoot))
					reported[sourcedPath] = true
				}
			}
			continue
		}
		resolvedPath, info, ok := resolveShellRCFile(sourcedPath, lstat)
		if !ok {
			continue
		}
		if isShellRCWritable(info, userCtx) && !reported[resolvedPath] {
			*results = append(*results, classifyWritableSourcedShellRC(parentPath, resolvedPath, isRoot))
			reported[resolvedPath] = true
		}
		scanRCSourcedFiles(resolvedPath, isRoot, rootHome, depth+1, userCtx, visited, reported, checkedDirs, results)
	}
}

type readableShellRC struct {
	path    string
	isRoot  bool
	homeDir string
}

// isNonLoginShell reports whether shell is empty or a standard non-interactive/service shell.
func isNonLoginShell(shell string) bool {
	shell = strings.TrimSpace(shell)
	if shell == "" {
		return true
	}
	base := filepath.Base(shell)
	switch base {
	case "nologin", "false", "sync", "halt", "shutdown":
		return true
	}
	return strings.Contains(shell, "nologin")
}

// collectPeerUserRCTargets parses passwdPath for non-root, non-current-user login accounts
// and returns existing-only shell startup targets in their home directories.
func collectPeerUserRCTargets(passwdPath string, userCtx *UserContext) []shellRCTarget {
	f, err := os.Open(passwdPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var targets []shellRCTarget
	seenHomes := make(map[string]bool)
	scanner := newLineScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		username := strings.TrimSpace(parts[0])
		uid, err := strconv.Atoi(strings.TrimSpace(parts[2]))
		if username == "" || err != nil || uid <= 0 || (userCtx != nil && uid == userCtx.UID) {
			continue
		}
		homeDir := strings.TrimSpace(parts[5])
		if homeDir == "" {
			continue
		}
		homeDir = filepath.Clean(homeDir)
		if homeDir == "/" || !filepath.IsAbs(homeDir) || isNonLoginShell(parts[6]) || seenHomes[homeDir] {
			continue
		}
		seenHomes[homeDir] = true
		for _, rcFile := range peerUserShellRCFiles {
			targets = append(targets, shellRCTarget{
				path:             filepath.Join(homeDir, rcFile),
				isRoot:           false,
				isCreatableCheck: false,
				peerUser:         username,
				peerHome:         homeDir,
			})
		}
	}
	return targets
}

// ScanShellRC audits root shell startup scripts and system-wide environment files for unauthorized writability.
func ScanShellRC() ([]ShellRCResult, error) {
	return scanShellRCInternal("/etc/passwd", "", defaultSystemShellRCTargets)
}

// scanShellRCInternal audits root, peer-user, and system-wide shell startup files using passwdPath, optional customRootHome, and systemTargets.
func scanShellRCInternal(passwdPath string, customRootHome string, systemTargets []string) ([]ShellRCResult, error) {
	var results []ShellRCResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	rootHome := customRootHome
	if rootHome == "" {
		rootHome = resolveRootHome(passwdPath)
	}

	targets := buildShellRCTargets(rootHome, systemTargets)
	targets = append(targets, collectPeerUserRCTargets(passwdPath, userCtx)...)
	checkedDirs := make(map[string]bool)
	reported := make(map[string]bool)
	visited := make(map[string]bool)
	var readableRCs []readableShellRC

	for _, target := range targets {
		lstat, err := os.Lstat(target.path)
		if err != nil {
			if finding, ok := checkCreatableShellRC(target, checkedDirs, userCtx); ok && !reported[finding.Path] {
				results = append(results, finding)
				reported[finding.Path] = true
			}
			continue
		}

		resolvedPath, info, ok := resolveShellRCFile(target.path, lstat)
		if !ok {
			continue
		}

		if isShellRCWritable(info, userCtx) && !reported[resolvedPath] {
			results = append(results, classifyWritableShellRC(target, resolvedPath))
			reported[resolvedPath] = true
		}
		if filepath.Base(target.path) != "environment" {
			rcHome := rootHome
			if target.peerHome != "" {
				rcHome = target.peerHome
			}
			readableRCs = append(readableRCs, readableShellRC{path: resolvedPath, isRoot: target.isRoot, homeDir: rcHome})
		}
	}

	for _, rc := range readableRCs {
		scanRCSourcedFiles(rc.path, rc.isRoot, rc.homeDir, 0, userCtx, visited, reported, checkedDirs, &results)
	}

	return results, nil
}
