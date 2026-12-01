package scanners

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"talaria/models"

	"talaria/internal/walkpool"
)

// D3: sync.Pool for header buffers to reduce GC pressure during large scans
var headerPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, 512)
		return &buf
	},
}

// SensitiveFileResult represents a file that matches sensitive patterns
type SensitiveFileResult = models.SensitiveFileResult

// SensitiveContentResult represents a specific credential found inside a file
type SensitiveContentResult = models.SensitiveContentResult

// nonKeyDocExts lists non-key documentation/text/backup extensions that should not trigger
// filename-only CRITICAL alerts for SSH private key name substrings.
var nonKeyDocExts = map[string]bool{
	".txt": true, ".md": true, ".rst": true, ".doc": true,
	".pdf": true, ".bak": true, ".pub": true, ".log": true,
	".json": true, ".yaml": true, ".yml": true,
}

// matchCriticalPattern checks if a file matches high-value secret patterns with exact or path-suffix matching.
func matchCriticalPattern(fileName, path string) (bool, string) {
	// 1. Path suffix matches for files located inside specific directories
	pathSuffixes := []string{
		"/.aws/credentials", "/.kube/config",
		"/.docker/config.json", "/.gnupg/secring.gpg",
		"/.local/share/keyrings",
	}
	for _, ps := range pathSuffixes {
		if strings.HasSuffix(path, ps) {
			return true, filepath.Base(ps)
		}
	}

	// 2. Exact matches for critical system and user secret files (avoids box-shadow.css matching 'shadow')
	exactFiles := []string{
		"shadow", "gshadow", "sudoers", "shadow-", "gshadow-",
		".netrc", "application_default_credentials.json",
		"logins.json", "cookies", "login data", "web data", "cookies.sqlite",
		"key4.db", "key3.db", "cert9.db",
	}
	for _, ef := range exactFiles {
		if fileName == ef {
			return true, ef
		}
	}

	// 3. Cryptographic key and password database patterns (contained in filename)
	// Guard: public keys (.pub) are NOT secrets — skip them before checking private key patterns.
	if strings.HasSuffix(fileName, ".pub") {
		return false, ""
	}
	if !nonKeyDocExts[filepath.Ext(fileName)] {
		sshKeyPatterns := []string{"id_rsa", "id_dsa", "id_ed25519", "id_ecdsa"}
		for _, kp := range sshKeyPatterns {
			if strings.Contains(fileName, kp) {
				return true, kp
			}
		}
	}
	storePatterns := []string{".p12", ".pfx", ".kdbx", ".kdb", ".keyring"}
	for _, sp := range storePatterns {
		if strings.Contains(fileName, sp) {
			return true, sp
		}
	}

	return false, ""
}

// matchMediumPattern checks if a file is a configuration or credential store requiring content inspection.
func matchMediumPattern(fileName string) (bool, string) {
	exactMedium := []string{
		".env", "config.php", "settings.py", "database.yml", "database.yaml",
		".tfvars", "terraform.tfvars", "docker-compose.yml", "docker-compose.yaml",
		"auth.txt", "credentials.txt", "creds.txt", "my.cnf", ".my.cnf",
		"wp-config.php", ".htpasswd", "filezilla.xml", "recentservers.xml",
		"places.sqlite",
	}
	for _, em := range exactMedium {
		if fileName == em {
			return true, em
		}
	}
	if strings.HasSuffix(fileName, ".ovpn") {
		return true, ".ovpn"
	}
	if strings.HasPrefix(fileName, ".env.") {
		for _, tmplExt := range []string{".example", ".sample", ".template", ".dist"} {
			if strings.HasSuffix(fileName, tmplExt) {
				return false, ""
			}
		}
		return true, ".env.*"
	}
	return false, ""
}

// Regexes compiled once at package init
var (
	// High-confidence specific patterns
	awsKeyRegex       = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	googleApiKeyRegex = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)
	privateKeyRegex   = regexp.MustCompile(`-----BEGIN (?:(?:RSA|DSA|EC|PGP|OPENSSH) )?PRIVATE KEY-----`)
	dbConnURIRegex    = regexp.MustCompile(`(?i)(?:mysql|postgres|postgresql|mongodb|redis|amqp)://[^:\s/"']+:([^@\s"']+)@`)
	dockerAuthRegex   = regexp.MustCompile(`"auth"\s*:\s*"([A-Za-z0-9+/]{20,}={0,2})"`)
	gitCredRegex      = regexp.MustCompile(`https?://[^:]+:([^@\s]+)@`)
	netrcPassRegex    = regexp.MustCompile(`(?i)password\s+(\S{6,})`)

	// Assignment regex — supports BOTH quoted and unquoted values
	assignmentRegex = regexp.MustCompile(
		`(?i)(?:password|passwd|pass|pwd|secret[_-]?(?:access[_-]?)?key|secret|api[_-]?key|private[_-]?key|preshared[_-]?key|token|credential|auth)[^a-z0-9]{0,5}` +
			`(?:[=:]\s*)` +
			`(?:"([^"]{6,})"|'([^']{6,})'|([^\s;#"']{6,}))`,
	)

	// OpenVPN auth-user-pass points to a credentials file
	ovpnAuthRegex = regexp.MustCompile(`(?i)^\s*auth-user-pass\s*(\S+)?`)

	// IRSSI connect_password (unquoted, ends with semicolon)
	irssiPassRegex = regexp.MustCompile(`(?i)(?:connect_)?password\s*=\s*"?([^";\s]+)"?;?`)

	// Key name extractor regex
	keyExtractRegex = regexp.MustCompile(`(?i)([\w_-]+)\s*[=:]`)
)

// buildCriticalSecretFinding builds paired file and content findings for readable Tier 1 critical files.
func buildCriticalSecretFinding(path, resultType, snippet string) (SensitiveFileResult, SensitiveContentResult) {
	remediation := "chmod 0600 " + path
	const tag = "CIS-Linux-5.4.3 / NIST-IA-5(1)"
	return SensitiveFileResult{
			Path:          path,
			Type:          resultType,
			RiskLevel:     "CRITICAL",
			Remediation:   remediation,
			ComplianceTag: tag,
		}, SensitiveContentResult{
			Path:          path,
			Snippet:       "Preview: " + snippet,
			Remediation:   remediation,
			ComplianceTag: tag,
		}
}

// ScanSecrets walks the given root path searching for credentials and sensitive files.
// It uses tiered detection: critical filenames → known config filenames → content analysis.
// Directory traversal is performed by walkpool.Walk (D1) for parallel I/O.
func ScanSecrets(rootPath string) ([]SensitiveFileResult, []SensitiveContentResult) {
	var fileResults []SensitiveFileResult
	var contentResults []SensitiveContentResult

	// walkpool.Walk handles ShouldIgnore at the dispatcher level (SkipDir semantics).
	// Entries are delivered one at a time on the channel; we consume them
	// single-threaded, so no mutex is needed on fileResults / contentResults.
	for entry := range walkpool.Walk(context.Background(), rootPath, poolWorkers(), ShouldIgnore) {
		fRes, cRes := processSecretWalkEntry(entry)
		fileResults = append(fileResults, fRes...)
		contentResults = append(contentResults, cRes...)
	}

	return fileResults, contentResults
}

// isUnderCurrentUserSSHDir reports whether path resides inside the current user's ~/.ssh directory.
func isUnderCurrentUserSSHDir(path string, userCtx *UserContext) bool {
	cleanPath := filepath.Clean(path)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		sshDir := filepath.Join(filepath.Clean(home), ".ssh") + string(filepath.Separator)
		if strings.HasPrefix(cleanPath, sshDir) {
			return true
		}
	}
	if userCtx.Username != "" && !strings.HasPrefix(userCtx.Username, "uid:") {
		sshDir := filepath.Join("/home", userCtx.Username, ".ssh") + string(filepath.Separator)
		if strings.HasPrefix(cleanPath, sshDir) {
			return true
		}
	}
	return false
}

// isOwnPersonalSSHFile reports whether entry is a file inside the current non-root user's ~/.ssh
// owned by the current user, avoiding false positives on the operator's own SSH keys.
func isOwnPersonalSSHFile(path string, d fs.DirEntry) bool {
	userCtx := GetUserContext()
	if userCtx == nil || userCtx.UID == 0 {
		return false
	}
	if !isUnderCurrentUserSSHDir(path, userCtx) {
		return false
	}
	info, err := d.Info()
	if err != nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat != nil && stat.Uid == uint32(userCtx.UID)
}

// isSSHPrivateKeyPattern reports whether pattern is an SSH private key filename pattern.
func isSSHPrivateKeyPattern(pattern string) bool {
	switch pattern {
	case "id_rsa", "id_dsa", "id_ed25519", "id_ecdsa":
		return true
	default:
		return false
	}
}

// verifyCriticalSecretPreview reads a critical file's preview and requires PEM header confirmation for SSH keys.
func verifyCriticalSecretPreview(path, pattern string) string {
	snippet := previewFirstLine(path)
	if snippet == "" {
		return ""
	}
	if isSSHPrivateKeyPattern(pattern) && !strings.HasPrefix(snippet, "-----BEGIN") {
		return ""
	}
	return snippet
}

// processSecretWalkEntry applies tiered secret detection (critical -> medium -> content) to one walked entry.
func processSecretWalkEntry(entry walkpool.WalkEntry) ([]SensitiveFileResult, []SensitiveContentResult) {
	path := entry.Path
	d := entry.Entry

	// Don't follow symlinks
	if d.Type()&os.ModeSymlink != 0 {
		return nil, nil
	}
	if isOwnPersonalSSHFile(path, d) {
		return nil, nil
	}

	fileName := strings.ToLower(d.Name())

	// --- TIER 1: Critical filenames — flag based on readability ---
	if isCrit, pattern := matchCriticalPattern(fileName, path); isCrit {
		// Verify the file is actually readable before flagging as CRITICAL.
		// Files like /etc/shadow exist on every system but are only a finding
		// if the current user can read them.
		if snippet := verifyCriticalSecretPreview(path, pattern); snippet != "" {
			fRes, cRes := buildCriticalSecretFinding(path, "Critical File ("+pattern+")", snippet)
			return []SensitiveFileResult{fRes}, []SensitiveContentResult{cRes}
		}
		return nil, nil
	}

	var fileResults []SensitiveFileResult
	isInteresting := false

	// --- TIER 2: Medium-risk filenames — flag + do content scan ---
	if isMed, pattern := matchMediumPattern(fileName); isMed {
		fileResults = append(fileResults, SensitiveFileResult{
			Path:          path,
			Type:          "Config File (" + pattern + ")",
			RiskLevel:     "MEDIUM",
			Remediation:   "chmod 0600 " + path,
			ComplianceTag: "CIS-Linux-5.4.3 / NIST-SC-28",
		})
		isInteresting = true
	}

	// --- TIER 3: Content scan ---
	t3Files, t3Contents := auditTier3SecretContent(path, fileName, d, isInteresting)
	fileResults = append(fileResults, t3Files...)
	return fileResults, t3Contents
}

// auditTier3SecretContent performs bounded content inspection on non-binary files up to 500 KB.
func auditTier3SecretContent(path, fileName string, d fs.DirEntry, alreadyFlagged bool) ([]SensitiveFileResult, []SensitiveContentResult) {
	info, err := d.Info()
	if err != nil {
		return nil, nil
	}
	// Skip large files and binaries
	if info.Size() > 500000 || isBinary(fileName) {
		return nil, nil
	}

	snippet := analyzeFileContent(path, fileName)
	if snippet == "" {
		return nil, nil
	}

	contentResults := []SensitiveContentResult{{
		Path:          path,
		Snippet:       snippet,
		Remediation:   "chmod 0600 " + path,
		ComplianceTag: "CIS-Linux-5.4.3 / NIST-IA-5(1)",
	}}
	if alreadyFlagged {
		return nil, contentResults
	}
	fileResults := []SensitiveFileResult{{
		Path:          path,
		Type:          "Content Match",
		RiskLevel:     "HIGH",
		Remediation:   "chmod 0600 " + path,
		ComplianceTag: "CIS-Linux-5.4.3 / NIST-SC-28",
	}}
	return fileResults, contentResults
}

// resolveRootSecretDirs resolves the high-risk hidden directories to audit under / or a custom root.
func resolveRootSecretDirs(customRoot ...string) []string {
	root := "/"
	if len(customRoot) > 0 && customRoot[0] != "" {
		root = customRoot[0]
	}
	if root == "/" {
		return []string{
			"/.ssh", "/.aws", "/.kube", "/.docker",
			"/.backup", "/.backups", "/.config", "/.secret", "/.secrets",
			"/root/.ssh", "/root/.aws", "/root/.kube", "/root/.docker",
			"/root/.local", "/root/.config", // App tokens, stored credentials
		}
	}
	subDirs := []string{
		".ssh", ".aws", ".kube", ".docker",
		".backup", ".backups", ".config", ".secret", ".secrets",
		"root/.ssh", "root/.aws", "root/.kube", "root/.docker",
		"root/.local", "root/.config",
	}
	targetDirs := make([]string, 0, len(subDirs))
	for _, sub := range subDirs {
		targetDirs = append(targetDirs, filepath.Join(root, sub))
	}
	return targetDirs
}

// auditRootSecretDir performs a non-recursive secret audit of one high-risk hidden directory.
func auditRootSecretDir(dir string) ([]SensitiveFileResult, []SensitiveContentResult) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil // Skip if directory doesn't exist or isn't readable
	}

	var fileResults []SensitiveFileResult
	var contentResults []SensitiveContentResult

	for _, entry := range entries {
		if entry.IsDir() {
			continue // Targeted scan is non-recursive to maintain speed
		}
		path := filepath.Join(dir, entry.Name())
		fileName := strings.ToLower(entry.Name())

		// Check if filename matches critical patterns
		isCritical := false
		if isCrit, pattern := matchCriticalPattern(fileName, path); isCrit {
			// Verify the file is actually readable before flagging as CRITICAL (FP-01)
			if snippet := verifyCriticalSecretPreview(path, pattern); snippet != "" {
				fRes, cRes := buildCriticalSecretFinding(path, "Root Hidden Secret ("+pattern+")", snippet)
				fileResults = append(fileResults, fRes)
				contentResults = append(contentResults, cRes)
				isCritical = true
			}
		}

		// Analyze content even for critical files so credential details are also surfaced
		if snippet := analyzeFileContent(path, fileName); snippet != "" {
			contentResults = append(contentResults, SensitiveContentResult{
				Path:          path,
				Snippet:       snippet,
				Remediation:   "chmod 0600 " + path,
				ComplianceTag: "CIS-Linux-5.4.3 / NIST-IA-5(1)",
			})
			if !isCritical {
				fileResults = append(fileResults, SensitiveFileResult{
					Path:          path,
					Type:          "Root Hidden Content Match",
					RiskLevel:     "HIGH",
					Remediation:   "chmod 0600 " + path,
					ComplianceTag: "CIS-Linux-5.4.3 / NIST-SC-28",
				})
			}
		}
	}

	return fileResults, contentResults
}

// ScanRootSecrets performs a targeted, non-recursive scan of high-risk hidden directories in /.
// This catches unusual misconfigurations like /.ssh/root_key without walking the entire / filesystem.
// If customRoot is provided and != "/", targets are scoped strictly relative to customRoot.
func ScanRootSecrets(customRoot ...string) ([]SensitiveFileResult, []SensitiveContentResult) {
	var fileResults []SensitiveFileResult
	var contentResults []SensitiveContentResult

	for _, dir := range resolveRootSecretDirs(customRoot...) {
		fRes, cRes := auditRootSecretDir(dir)
		fileResults = append(fileResults, fRes...)
		contentResults = append(contentResults, cRes...)
	}

	return fileResults, contentResults
}

// analyzeFileContent performs deep content analysis on a single file.
// Returns a human-readable snippet describing what was found, or "".
func analyzeFileContent(path, fileName string) string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}

	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	// Binary check via file header (Magic Bytes + Null Bytes) — D3: uses sync.Pool
	headerPtr := headerPool.Get().(*[]byte)
	defer headerPool.Put(headerPtr)
	header := *headerPtr
	n, err := f.Read(header)
	if err == nil && n > 0 && isBinaryContent(header[:n]) {
		return ""
	}
	f.Seek(0, 0)

	// --- Special-case parsers for specific file types ---
	// OpenVPN .ovpn files
	if strings.HasSuffix(fileName, ".ovpn") {
		return analyzeOVPN(f, path)
	}

	// IRSSI config
	if strings.Contains(path, ".irssi") || fileName == "config" {
		if result := analyzeIRSSI(f); result != "" {
			return result
		}
		f.Seek(0, 0)
	}

	// MySQL .my.cnf
	if strings.Contains(fileName, "my.cnf") {
		if result := analyzeMySQL(f); result != "" {
			return result
		}
		f.Seek(0, 0)
	}

	// auth.txt (OpenVPN-style: line1=user, line2=pass)
	if strings.Contains(fileName, "auth") && strings.HasSuffix(fileName, ".txt") {
		if result := analyzeAuthTxt(f); result != "" {
			return result
		}
		f.Seek(0, 0)
	}

	// Docker config.json (base64 encoded auth)
	if fileName == "config.json" && strings.Contains(path, ".docker") {
		if result := analyzeDockerConfig(f); result != "" {
			return result
		}
		f.Seek(0, 0)
	}

	// fstab mount table
	if strings.Contains(fileName, "fstab") {
		if result := analyzeFstab(f); result != "" {
			return result
		}
		f.Seek(0, 0)
	}

	// Git config (embedded credentials in URL)
	if fileName == "config" && strings.Contains(path, ".git") {
		if result := analyzeGitConfig(f); result != "" {
			return result
		}
		f.Seek(0, 0)
	}

	// --- Generic content scan (max 500 lines) ---
	return genericContentScan(f, path)
}

// readOVPNCredentials streams at most 2 lines from an OpenVPN credential file.
func readOVPNCredentials(credFile string) (string, string, bool) {
	f, err := os.Open(credFile)
	if err != nil {
		return "", "", false
	}
	defer f.Close()

	scanner := newLineScanner(f)
	lines := make([]string, 0, 2)
	for len(lines) < 2 && scanner.Scan() {
		lines = append(lines, strings.TrimSpace(scanner.Text()))
	}
	if len(lines) < 2 || lines[0] == "" || lines[1] == "" {
		return "", "", false
	}
	return lines[0], lines[1], true
}

// analyzeOVPN reads an OpenVPN config and checks for auth-user-pass directive.
// If it points to a file, it tries to read that file to get credentials.
func analyzeOVPN(f *os.File, ovpnPath string) string {
	scanner := newLineScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if m := ovpnAuthRegex.FindStringSubmatch(line); len(m) > 0 {
			credFile := strings.TrimSpace(m[1])
			if credFile == "" {
				return "OpenVPN: auth-user-pass directive found (inline credentials)"
			}
			// Resolve relative paths
			if !filepath.IsAbs(credFile) {
				credFile = filepath.Join(filepath.Dir(ovpnPath), credFile)
			}
			if user, pass, ok := readOVPNCredentials(credFile); ok {
				return "OpenVPN Credentials → User: " + user + " | Password: " + pass + " (from " + credFile + ")"
			}
			return "OpenVPN: auth-user-pass → " + credFile + " (could not read credential file)"
		}
	}
	return ""
}

// analyzeIRSSI extracts passwords from IRSSI config format
func analyzeIRSSI(f *os.File) string {
	scanner := newLineScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if m := irssiPassRegex.FindStringSubmatch(line); len(m) > 1 {
			pass := strings.TrimSpace(m[1])
			if !isFalsePositive(pass) {
				return "IRSSI Password: " + pass
			}
		}
	}
	return ""
}

// analyzeMySQL extracts passwords from .my.cnf format
func analyzeMySQL(f *os.File) string {
	scanner := newLineScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(strings.ToLower(line), "password") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				pass := strings.Trim(strings.TrimSpace(parts[1]), "\"'")
				if pass != "" && !isFalsePositive(pass) {
					return "MySQL Password: " + pass
				}
			}
		}
	}
	return ""
}

// analyzeAuthTxt handles OpenVPN-style auth files (line1=user, line2=pass)
func analyzeAuthTxt(f *os.File) string {
	scanner := newLineScanner(f)
	lines := []string{}
	for scanner.Scan() && len(lines) < 5 {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	// OpenVPN auth format: exactly 2 non-comment lines
	if len(lines) == 2 {
		return "Plaintext Credentials → User: " + lines[0] + " | Password: " + lines[1]
	}
	// Also check if only password is listed
	if len(lines) == 1 && len(lines[0]) >= 6 {
		return "Plaintext Secret: " + lines[0]
	}
	return ""
}

// analyzeDockerConfig extracts auth from ~/.docker/config.json
func analyzeDockerConfig(f *os.File) string {
	scanner := newLineScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if m := dockerAuthRegex.FindStringSubmatch(line); len(m) > 1 {
			// The auth value is base64(user:pass) — we return it as-is
			return "Docker Registry Auth (base64): " + m[1] + " → decode with: echo " + m[1] + " | base64 -d"
		}
	}
	return ""
}

// analyzeGitConfig detects embedded credentials in git remote URLs
func analyzeGitConfig(f *os.File) string {
	scanner := newLineScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if m := gitCredRegex.FindStringSubmatch(line); len(m) > 1 {
			return "Git Embedded Credential in URL → Password: " + m[1]
		}
	}
	return ""
}

// analyzeFstab inspects mount table files for network shares or hardcoded credentials
func analyzeFstab(f *os.File) string {
	scanner := newLineScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "cifs") || strings.Contains(lower, "smb") || strings.Contains(lower, "nfs") ||
			strings.Contains(lower, "password") || strings.Contains(lower, "credentials=") || strings.Contains(lower, "pass=") ||
			strings.Contains(lower, "username=") || strings.Contains(lower, "user=") {
			return "fstab Network/Credential Mount: " + line
		}
	}
	return ""
}

// genericContentScan is the fallback scanner for unknown file types.
// Scans up to 500 lines for high-confidence patterns and secret assignments.
func genericContentScan(f *os.File, path string) string {
	if f == nil {
		return ""
	}
	return scanGenericContent(f, path)
}

// scanGenericContent parses up to 500 lines from r for high-confidence keys, comments, and secret assignments.
func scanGenericContent(r io.Reader, path string) string {
	if r == nil {
		return ""
	}
	scanner := newLineScanner(r)
	lineNum := 0
	fileName := strings.ToLower(filepath.Base(path))
	isScript := strings.HasSuffix(fileName, ".sh") || strings.HasSuffix(fileName, ".py") || strings.HasSuffix(fileName, ".pl")

	for scanner.Scan() && lineNum < 500 {
		lineNum++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "//") {
			if match := matchDBConnURI(trimmed); match != "" {
				return match
			}
			if match := scanCommentCredential(trimmed); match != "" {
				return match
			}
			continue
		}

		cleanLine := stripInlineComment(line)
		if match := matchHighConfidenceLine(cleanLine, fileName); match != "" {
			return match
		}
		if match := matchAssignmentSecret(cleanLine, path, isScript); match != "" {
			return match
		}
	}
	return ""
}

// scanCommentCredential checks a comment line for dual user+password signals to avoid single-signal FPs.
func scanCommentCredential(trimmed string) string {
	// Dual-signal check: only parse comment if it contains BOTH a user indicator
	// AND a password indicator — this catches plaintext creds in comments
	// (e.g. "#mysql credential user:root & pass:root") with near-zero FP risk.
	lower := strings.ToLower(trimmed)
	hasUserSignal := strings.Contains(lower, "user:") || strings.Contains(lower, "username:") ||
		strings.Contains(lower, "login:") || strings.Contains(lower, "credential")
	hasPassSignal := strings.Contains(lower, "pass:") || strings.Contains(lower, "password:") ||
		strings.Contains(lower, "pwd:") || strings.Contains(lower, "passwd:")
	if !hasUserSignal || !hasPassSignal {
		return ""
	}
	// Strip comment marker and try to extract the value
	stripped := strings.TrimLeft(trimmed, "#;/")
	if m := assignmentRegex.FindStringSubmatch(stripped); len(m) > 1 {
		for _, v := range m[1:] {
			if v != "" && !isFalsePositive(v) {
				return "Credential in comment: " + strings.TrimSpace(stripped)
			}
		}
	}
	// Even without regex match, report the whole stripped line — it has 2 signals
	return "Credential in comment: " + strings.TrimSpace(stripped)
}

// stripInlineComment heuristically strips trailing unquoted inline comments (#, //, ;).
func stripInlineComment(line string) string {
	earliest := len(line)
	for _, marker := range []string{"#", "//", ";"} {
		searchFrom := 0
		for searchFrom < len(line) {
			rel := strings.Index(line[searchFrom:], marker)
			if rel < 0 {
				break
			}
			idx := searchFrom + rel
			// Preserve URL scheme separators like "mysql://" or "https://".
			if marker == "//" && idx > 0 && line[idx-1] == ':' {
				searchFrom = idx + len(marker)
				continue
			}
			prefix := line[:idx]
			// If quotes before the marker are even, the marker is an inline comment
			if strings.Count(prefix, "\"")%2 == 0 && strings.Count(prefix, "'")%2 == 0 {
				if idx < earliest {
					earliest = idx
				}
				break
			}
			searchFrom = idx + len(marker)
		}
	}
	return line[:earliest]
}

// isTemplatePlaceholder reports whether val is a template/placeholder token such as ${VAR}, {{SECRET}}, or <PASSWORD>.
func isTemplatePlaceholder(val string) bool {
	valTrim := strings.TrimSpace(val)
	return strings.HasPrefix(valTrim, "${") ||
		strings.HasPrefix(valTrim, "{{") ||
		strings.Contains(valTrim, "$(") ||
		(strings.HasPrefix(valTrim, "<") && strings.HasSuffix(valTrim, ">")) ||
		(strings.HasPrefix(valTrim, "__") && strings.HasSuffix(valTrim, "__"))
}

// isFilePathValue reports whether val looks like a filesystem path rather than a secret value.
func isFilePathValue(val string) bool {
	return strings.HasPrefix(val, "/") ||
		strings.HasPrefix(val, "./") ||
		strings.HasPrefix(val, "../") ||
		strings.HasPrefix(val, "~/")
}

// matchDBConnURI detects database connection URIs containing non-placeholder embedded credentials.
func matchDBConnURI(line string) string {
	if !strings.Contains(line, "://") {
		return ""
	}
	m := dbConnURIRegex.FindStringSubmatch(line)
	if len(m) <= 1 {
		return ""
	}
	pass := m[1]
	if isFalsePositive(pass) || isTemplatePlaceholder(pass) {
		return ""
	}
	return "Database URI Credential → Password: " + pass
}

// matchHighConfidenceLine checks a cleaned line for high-confidence provider keys, private key headers, DB URIs, or netrc passwords.
func matchHighConfidenceLine(cleanLine, fileName string) string {
	if strings.Contains(cleanLine, "AKIA") {
		if key := awsKeyRegex.FindString(cleanLine); key != "" {
			return "AWS Access Key ID: " + key
		}
	}
	if strings.Contains(cleanLine, "AIza") {
		if key := googleApiKeyRegex.FindString(cleanLine); key != "" {
			return "Google API Key: " + key
		}
	}
	if strings.Contains(cleanLine, "-----BEGIN") && privateKeyRegex.MatchString(cleanLine) {
		return "Private Key Header detected"
	}
	if match := matchDBConnURI(cleanLine); match != "" {
		return match
	}
	// Netrc check: ONLY apply if the filename actually is a netrc file.
	if fileName == ".netrc" || fileName == "_netrc" || fileName == "netrc" {
		if m := netrcPassRegex.FindStringSubmatch(cleanLine); len(m) > 1 && !isFalsePositive(m[1]) {
			return "Netrc Password: " + m[1]
		}
	}
	return ""
}

// matchAssignmentSecret extracts key=value secret assignments after filtering placeholders, templates, and low entropy.
func matchAssignmentSecret(cleanLine, path string, isScript bool) string {
	if !strings.ContainsAny(cleanLine, "=:") {
		return ""
	}
	m := assignmentRegex.FindStringSubmatch(cleanLine)
	if len(m) <= 1 {
		return ""
	}
	value := ""
	quoted := false
	for i, candidate := range m[1:] {
		if candidate != "" {
			value = candidate
			if i < 2 { // Group 1 and 2 are quoted
				quoted = true
			}
			break
		}
	}
	if value == "" || isFalsePositive(value) || isFilePathValue(value) {
		return ""
	}

	keyName := extractKeyName(cleanLine)
	// 1. Skip if value is just the key name (template)
	if strings.EqualFold(value, keyName) {
		return ""
	}
	// 2. Skip template variables like ${VARIABLE}, {{SECRET}}, <PASSWORD> or __PLACEHOLDER__
	if isTemplatePlaceholder(value) {
		return ""
	}
	// 3. Skip if unquoted and contains multiple spaces (likely a description/sentence)
	if !quoted && strings.Contains(value, "  ") {
		return ""
	}

	// Stricter logic for example files or scripts
	isExample := strings.Contains(path, "example") || strings.Contains(path, "sample")
	entropyThreshold := 2.8
	if (isScript || isExample) && !quoted {
		entropyThreshold = 3.5
	}
	if calculateEntropy(value) > entropyThreshold {
		return keyName + ": " + value
	}
	return ""
}

// extractKeyName finds the variable name before the assignment operator
func extractKeyName(line string) string {
	if m := keyExtractRegex.FindStringSubmatch(line); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return "Secret"
}

// previewFirstLine returns the first non-empty line of a file (for private key confirmation)
// or a descriptive preview string for binary credential stores (e.g. .kdbx, keyrings).
func previewFirstLine(path string) string {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".kdbx") || strings.HasSuffix(lower, ".kdb") || strings.HasSuffix(lower, ".keyring") || strings.HasSuffix(lower, ".sqlite") || strings.HasSuffix(lower, ".db") {
		f, err := os.Open(path)
		if err != nil {
			return ""
		}
		f.Close()
		return "[Binary Credential Store / Keyring Database]"
	}

	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	// Bound reading to at most 4KB to avoid memory exhaustion on large files
	scanner := newLineScanner(io.LimitReader(f, 4096))
	linesRead := 0
	for scanner.Scan() && linesRead < 10 {
		line := strings.TrimSpace(scanner.Text())
		linesRead++
		if line != "" {
			return line
		}
	}
	return ""
}

// resolveMailSpoolDirs returns mail spool directories under / or a custom root.
func resolveMailSpoolDirs(customRoot ...string) []string {
	root := "/"
	if len(customRoot) > 0 && customRoot[0] != "" {
		root = customRoot[0]
	}
	if root == "/" {
		return []string{"/var/mail", "/var/spool/mail"}
	}
	subs := []string{"var/mail", "var/spool/mail", "mail"}
	mailDirs := make([]string, 0, len(subs))
	for _, sub := range subs {
		mailDirs = append(mailDirs, filepath.Join(root, sub))
	}
	return mailDirs
}

// readMailSpoolSnippet reads up to 100 lines of a mailbox spool, returning any matching credential line and whether the file was readable.
func readMailSpoolSnippet(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()

	// Bounded read (max 100 lines) looking for credentials or delivery failures
	scanner := newLineScanner(f)
	lineCount := 0
	for scanner.Scan() && lineCount < 100 {
		lineCount++
		line := scanner.Text()
		lowerLine := strings.ToLower(line)
		if strings.Contains(lowerLine, "password") ||
			strings.Contains(lowerLine, "passwd") ||
			strings.Contains(lowerLine, "secret") ||
			strings.Contains(lowerLine, "token") {
			return strings.TrimSpace(line), true
		}
	}
	return "", true
}

// buildMailSpoolFinding constructs paired file and content findings for a readable mailbox spool.
func buildMailSpoolFinding(path, name, foundSnippet string, hasPass bool) (SensitiveFileResult, SensitiveContentResult) {
	riskLevel := "MEDIUM"
	if hasPass || strings.EqualFold(name, "root") {
		riskLevel = "CRITICAL"
	}
	snippet := "Readable mailbox spool owned by " + name
	if foundSnippet != "" {
		snippet = "Preview: " + foundSnippet
	}
	remediation := "chmod 0600 " + path
	const tag = "CIS-Linux-5.4.3 / NIST-IA-5(1)"
	return SensitiveFileResult{
			Path:          path,
			Type:          "Mailbox Spool (" + name + ")",
			RiskLevel:     riskLevel,
			Remediation:   remediation,
			ComplianceTag: tag,
		}, SensitiveContentResult{
			Path:          path,
			Snippet:       snippet,
			Remediation:   remediation,
			ComplianceTag: tag,
		}
}

// auditMailSpoolDir audits all non-empty readable mailbox files inside a single mail spool directory.
func auditMailSpoolDir(mDir string) ([]SensitiveFileResult, []SensitiveContentResult) {
	entries, err := os.ReadDir(mDir)
	if err != nil {
		return nil, nil
	}
	var fileResults []SensitiveFileResult
	var contentResults []SensitiveContentResult

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(mDir, e.Name())
		info, err := e.Info()
		if err != nil || info.Size() == 0 {
			continue
		}
		foundSnippet, readable := readMailSpoolSnippet(path)
		if !readable {
			continue
		}
		fRes, cRes := buildMailSpoolFinding(path, e.Name(), foundSnippet, foundSnippet != "")
		fileResults = append(fileResults, fRes)
		contentResults = append(contentResults, cRes)
	}
	return fileResults, contentResults
}

// ScanMailSpools audits /var/mail and /var/spool/mail for readable user mailboxes.
// If customRoot is provided and != "/", targets are scoped strictly relative to customRoot.
func ScanMailSpools(customRoot ...string) ([]SensitiveFileResult, []SensitiveContentResult) {
	var fileResults []SensitiveFileResult
	var contentResults []SensitiveContentResult

	for _, mDir := range resolveMailSpoolDirs(customRoot...) {
		fRes, cRes := auditMailSpoolDir(mDir)
		fileResults = append(fileResults, fRes...)
		contentResults = append(contentResults, cRes...)
	}
	return fileResults, contentResults
}

// isFalsePositive filters out obvious placeholder values and common documentation words
func isFalsePositive(val string) bool {
	if len(val) < 4 {
		return true
	}
	valLower := strings.ToLower(val)

	// 1. Exact matches for common noise/placeholder words
	exactNoise := []string{
		"password", "passw0rd", "secret", "mypassword", "your_secret",
		"changeme", "placeholder", "dummy", "default", "test", "none",
		"null", "true", "false", "your", "sample", "template", "example",
		"changes", "updating", "without", "expires", "cracker", "authentication",
		"generic", "nothing", "undefined", "required", "hashes", "binary",
		"version", "installed", "disabled", "enabled", "checked", "modified",
		"sha512", "yescrypt", "obscure", "blowfish", "optional", "try_first_pass",
		"use_authtok", "changeit",
	}
	for _, w := range exactNoise {
		if valLower == w || valLower == w+"." || valLower == w+"," {
			return true
		}
	}

	// 2. "Contains" matches for obvious placeholders and script variables/colors
	placeholderPatterns := []string{
		"your_secret", "enter_pass", "password_here", "xxxxxx", "yyyyyy",
		"[success=", "[default=", "requisite", "sufficient", "required", "pam_", // PAM module noise
		"minlen=", "rounds=",
	}
	for _, p := range placeholderPatterns {
		if strings.Contains(valLower, p) {
			return true
		}
	}

	// 3. Bash/Shell specific noise (variables, color codes)
	// No human password will start with a bash variable indicator or color escape
	if strings.Contains(val, "$") && (strings.HasPrefix(val, "$") || strings.Contains(val, "${")) {
		return true // It's a bash variable, e.g. $readpasswd
	}
	if strings.Contains(val, `\e[`) || strings.Contains(val, `\033[`) {
		return true // It's a terminal color code
	}

	return false
}

// calculateEntropy calculates the Shannon entropy of a string
func calculateEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	m := make(map[rune]int)
	for _, r := range s {
		m[r]++
	}
	var entropy float64
	for _, count := range m {
		p := float64(count) / float64(len(s))
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// isBinary checks filename extension for known binary types
func isBinary(name string) bool {
	ext := filepath.Ext(name)
	binExts := map[string]bool{
		".so": true, ".exe": true, ".bin": true, ".pyc": true,
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
		".zip": true, ".gz": true, ".tar": true, ".bz2": true,
		".pdf": true, ".mp4": true, ".mp3": true, ".avi": true,
		".deb": true, ".rpm": true, ".img": true, ".iso": true,
	}
	return binExts[ext]
}

// isBinaryContent checks for common binary file signatures and null bytes
func isBinaryContent(data []byte) bool {
	// Check magic numbers
	magicSignatures := [][]byte{
		{0x7F, 'E', 'L', 'F'},    // ELF
		{'M', 'Z'},               // PE (Windows)
		{0xCA, 0xFE, 0xBA, 0xBE}, // Mach-O (macOS)
		{0xCF, 0xFA, 0xED, 0xFE}, // Mach-O 64-bit
		{0x50, 0x4B, 0x03, 0x04}, // ZIP / JAR / APK
		{0x25, 0x50, 0x44, 0x46}, // PDF
	}
	for _, sig := range magicSignatures {
		if len(data) >= len(sig) && bytes.HasPrefix(data, sig) {
			return true
		}
	}

	// Fallback: Check for null bytes
	for _, b := range data {
		if b == 0 {
			return true
		}
	}
	return false
}
