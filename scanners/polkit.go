package scanners

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"talaria/models"
)

// PolkitRuleResult represents a parsed Polkit rule finding
type PolkitRuleResult = models.PolkitRuleResult

var (
	defaultPolkitRulesDirs = []string{
		"/etc/polkit-1/rules.d",
		"/usr/share/polkit-1/rules.d",
	}
	defaultPolkitPKLADirs = []string{
		"/etc/polkit-1/localauthority",
		"/var/lib/polkit-1/localauthority",
	}
)

// Pre-compiled regex patterns for polkit rule parsing
var (
	actionPattern   = regexp.MustCompile(`action\.id\s*(?:==|===|=~)\s*"([^"]+)"`)
	actionPatternSq = regexp.MustCompile(`action\.id\s*(?:==|===|=~)\s*'([^']+)'`)
	groupPattern    = regexp.MustCompile(`subject\.isInGroup\s*\(\s*"([^"]+)"\s*\)`)
	groupPatternSq  = regexp.MustCompile(`subject\.isInGroup\s*\(\s*'([^']+)'\s*\)`)
	userPattern     = regexp.MustCompile(`subject\.user\s*(?:==|===)\s*"([^"]+)"`)
	userPatternSq   = regexp.MustCompile(`subject\.user\s*(?:==|===)\s*'([^']+)'`)
	reSingleComment = regexp.MustCompile(`//.*`)
	reMultiComment  = regexp.MustCompile(`/\*[\s\S]*?\*/`)
)

// standardPrivilegedGroups lists standard administrative groups whose passwordless rules are expected.
var standardPrivilegedGroups = map[string]bool{
	"root":            true,
	"sudo":            true,
	"wheel":           true,
	"admin":           true,
	"systemd-journal": true,
	"adm":             true,
}

// ScanPolkitRules audits Polkit JS rules and legacy .pkla local authority files.
func ScanPolkitRules() ([]PolkitRuleResult, error) {
	return scanPolkitRulesInternal(defaultPolkitRulesDirs, defaultPolkitPKLADirs)
}

// scanPolkitRulesInternal scans the provided Polkit .rules and .pkla directories.
func scanPolkitRulesInternal(rulesDirs, pklaDirs []string) ([]PolkitRuleResult, error) {
	var results []PolkitRuleResult
	userCtx := GetUserContext()
	seen := make(map[string]bool)

	for _, dir := range rulesDirs {
		cleanDir := filepath.Clean(dir)
		if seen[cleanDir] {
			continue
		}
		seen[cleanDir] = true
		results = append(results, scanPolkitRulesDir(cleanDir, userCtx)...)
	}

	for _, dir := range pklaDirs {
		cleanDir := filepath.Clean(dir)
		if seen[cleanDir] {
			continue
		}
		seen[cleanDir] = true
		results = append(results, scanPolkitPKLADir(cleanDir, userCtx)...)
	}

	return results, nil
}

// scanPolkitRulesDir audits a single Polkit JS rules.d directory and its .rules files.
func scanPolkitRulesDir(rulesDir string, userCtx *UserContext) []PolkitRuleResult {
	dirInfo, err := os.Stat(rulesDir)
	if err != nil || !dirInfo.IsDir() {
		return nil
	}

	var results []PolkitRuleResult
	if w := checkPolkitPathWritable(rulesDir, dirInfo, userCtx, true); w != nil {
		results = append(results, *w)
	}

	files, err := os.ReadDir(rulesDir)
	if err != nil {
		return results
	}

	for _, entry := range files {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".rules") {
			continue
		}
		path := filepath.Join(rulesDir, entry.Name())
		fInfo, sErr := os.Stat(path)
		if sErr != nil || !fInfo.Mode().IsRegular() {
			continue
		}
		if w := checkPolkitPathWritable(path, fInfo, userCtx, false); w != nil {
			results = append(results, *w)
		}
		data, rErr := os.ReadFile(path)
		if rErr != nil {
			continue // Gracefully skip unreadable files
		}
		results = append(results, parsePolkitContent(string(data), path)...)
	}

	return results
}

// scanPolkitPKLADir walks a localauthority directory up to 2 levels for .pkla files.
func scanPolkitPKLADir(pklaDir string, userCtx *UserContext) []PolkitRuleResult {
	dirInfo, err := os.Stat(pklaDir)
	if err != nil || !dirInfo.IsDir() {
		return nil
	}

	var results []PolkitRuleResult
	if w := checkPolkitPathWritable(pklaDir, dirInfo, userCtx, true); w != nil {
		results = append(results, *w)
	}

	entries, err := os.ReadDir(pklaDir)
	if err != nil {
		return results
	}

	for _, entry := range entries {
		entryPath := filepath.Join(pklaDir, entry.Name())
		info, sErr := os.Stat(entryPath)
		if sErr != nil {
			continue
		}
		if info.IsDir() {
			results = append(results, scanPolkitPKLASubdir(entryPath, info, userCtx)...)
			continue
		}
		if strings.HasSuffix(entry.Name(), ".pkla") {
			results = append(results, auditPKLAFile(entryPath, info, userCtx)...)
		}
	}

	return results
}

// scanPolkitPKLASubdir audits a depth-2 subdirectory (e.g., 50-local.d) for .pkla files.
func scanPolkitPKLASubdir(subDir string, subInfo os.FileInfo, userCtx *UserContext) []PolkitRuleResult {
	var results []PolkitRuleResult
	if w := checkPolkitPathWritable(subDir, subInfo, userCtx, true); w != nil {
		results = append(results, *w)
	}

	entries, err := os.ReadDir(subDir)
	if err != nil {
		return results
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pkla") {
			continue
		}
		filePath := filepath.Join(subDir, entry.Name())
		info, sErr := os.Stat(filePath)
		if sErr != nil || !info.Mode().IsRegular() {
			continue
		}
		results = append(results, auditPKLAFile(filePath, info, userCtx)...)
	}

	return results
}

// auditPKLAFile checks writability and streams INI sections from a single .pkla file.
func auditPKLAFile(filePath string, info os.FileInfo, userCtx *UserContext) []PolkitRuleResult {
	if info == nil || !info.Mode().IsRegular() {
		return nil
	}
	var results []PolkitRuleResult
	if w := checkPolkitPathWritable(filePath, info, userCtx, false); w != nil {
		results = append(results, *w)
	}

	f, err := os.Open(filePath)
	if err != nil {
		return results
	}
	defer f.Close()

	return append(results, parsePKLAReader(f, filePath, userCtx)...)
}

// checkPolkitPathWritable returns a finding if a Polkit file or directory is writable by userCtx.
func checkPolkitPathWritable(path string, info os.FileInfo, userCtx *UserContext, isDir bool) *PolkitRuleResult {
	if userCtx == nil || info == nil || !isStatWritable(info, userCtx) {
		return nil
	}
	kind := "rule file"
	remMode := "0644"
	if isDir {
		kind = "rules directory"
		remMode = "0755"
	}
	return &PolkitRuleResult{
		FilePath:      path,
		Action:        "Any Action",
		Authorized:    "User: " + userCtx.Username,
		IsDangerous:   true,
		Reason:        fmt.Sprintf("CRITICAL: Polkit %s '%s' is writable by current user (%s), allowing arbitrary rule injection", kind, path, userCtx.Username),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod %s %s", path, remMode, path),
		ComplianceTag: "CIS-Linux-5.3.5 / NIST-AC-6",
	}
}

type pklaSection struct {
	name           string
	identity       string
	action         string
	resultAny      string
	resultInactive string
	resultActive   string
}

// parsePKLAReader streams INI sections from a .pkla reader using newLineScanner.
func parsePKLAReader(r io.Reader, filePath string, userCtx *UserContext) []PolkitRuleResult {
	var results []PolkitRuleResult
	var cur pklaSection
	inSection := false

	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && len(line) >= 2 {
			if inSection {
				if res := evaluatePKLASection(cur, filePath, userCtx); res != nil {
					results = append(results, *res)
				}
			}
			name := strings.TrimSpace(line[1 : len(line)-1])
			if name == "" {
				name = "Unnamed Section"
			}
			cur = pklaSection{name: name}
			inSection = true
			continue
		}
		if !inSection {
			continue
		}
		assignPKLAKey(&cur, line)
	}

	if inSection {
		if res := evaluatePKLASection(cur, filePath, userCtx); res != nil {
			results = append(results, *res)
		}
	}
	return results
}

// assignPKLAKey parses a single Key=Value line into a pklaSection.
func assignPKLAKey(sec *pklaSection, line string) {
	eqIdx := strings.IndexByte(line, '=')
	if eqIdx <= 0 {
		return
	}
	key := strings.ToLower(strings.TrimSpace(line[:eqIdx]))
	val := strings.TrimSpace(line[eqIdx+1:])
	switch key {
	case "identity":
		sec.identity = val
	case "action":
		sec.action = val
	case "resultany":
		sec.resultAny = val
	case "resultinactive":
		sec.resultInactive = val
	case "resultactive":
		sec.resultActive = val
	}
}

// analyzePKLAIdentities classifies semicolon-separated .pkla Identity tokens.
func analyzePKLAIdentities(raw string, userCtx *UserContext) (isWildcard, matchesCurrent, rootOnly bool, tokens []string) {
	for _, part := range strings.Split(raw, ";") {
		tok := strings.TrimSpace(part)
		if tok != "" {
			tokens = append(tokens, tok)
		}
	}
	if len(tokens) == 0 {
		return true, false, false, nil
	}

	rootOnly = true
	for _, tok := range tokens {
		lower := strings.ToLower(tok)
		if lower != "unix-user:root" && lower != "unix-group:root" {
			rootOnly = false
		}
		if lower == "*" || lower == "unix-user:*" || lower == "unix-group:*" {
			isWildcard = true
		}
		if userCtx != nil && userCtx.Username != "" && tok == "unix-user:"+userCtx.Username {
			matchesCurrent = true
		}
	}
	return isWildcard, matchesCurrent, rootOnly, tokens
}

// evaluatePKLASection audits a parsed .pkla INI section for passwordless authorization.
func evaluatePKLASection(sec pklaSection, filePath string, userCtx *UserContext) *PolkitRuleResult {
	var grants []string
	if strings.EqualFold(sec.resultAny, "yes") {
		grants = append(grants, "ResultAny")
	}
	if strings.EqualFold(sec.resultActive, "yes") {
		grants = append(grants, "ResultActive")
	}
	if strings.EqualFold(sec.resultInactive, "yes") {
		grants = append(grants, "ResultInactive")
	}
	if len(grants) == 0 {
		return nil
	}

	isWildcard, matchesCurrent, rootOnly, tokens := analyzePKLAIdentities(sec.identity, userCtx)
	if rootOnly {
		return nil
	}

	action := strings.TrimSpace(sec.action)
	if action == "" {
		action = "Any Action"
	}

	authorized := "Any User"
	if !isWildcard && len(tokens) > 0 {
		authorized = strings.Join(tokens, "; ")
	}

	grantStr := strings.Join(grants, "/")
	reason := fmt.Sprintf("HIGH: Polkit .pkla rule [%s] grants %s=yes (%s) for: %s", sec.name, grantStr, authorized, action)
	if isWildcard {
		reason = fmt.Sprintf("CRITICAL: Polkit .pkla rule [%s] grants %s=yes to any user for: %s", sec.name, grantStr, action)
	} else if matchesCurrent {
		reason = fmt.Sprintf("CRITICAL: Polkit .pkla rule [%s] grants %s=yes to current user (%s) for: %s", sec.name, grantStr, userCtx.Username, action)
	}

	return &PolkitRuleResult{
		FilePath:      filePath,
		Action:        action,
		Authorized:    authorized,
		IsDangerous:   true,
		Reason:        reason,
		Remediation:   fmt.Sprintf("chmod 0644 %s && replace %s=yes with auth_admin in section [%s]", filePath, grants[0], sec.name),
		ComplianceTag: "CIS-Linux-5.3.5 / NIST-AC-6",
	}
}

// parsePolkitContent parses JavaScript rule contents into structural findings
func parsePolkitContent(content string, filePath string) []PolkitRuleResult {
	var results []PolkitRuleResult

	// 1. Strip comments to avoid matching commented-out rules
	content = stripComments(content)

	// 2. Loop and find polkit.addRule declarations
	idx := 0
	for {
		startIdx := strings.Index(content[idx:], "polkit.addRule")
		if startIdx == -1 {
			break
		}
		startIdx += idx

		// Find opening parenthesis
		parenStart := strings.Index(content[startIdx:], "(")
		if parenStart == -1 {
			idx = startIdx + 14
			continue
		}
		parenStart += startIdx

		// Extract function body block using brace/parenthesis matching (extremely robust)
		block, nextIdx := extractJavaScriptBlock(content, parenStart)
		if block == "" {
			idx = startIdx + 14
			continue
		}
		idx = nextIdx

		// Audit the isolated block
		res := auditRuleBlock(block, filePath)
		if res != nil {
			results = append(results, *res)
		}
	}

	return results
}

// extractJavaScriptBlock balances braces and parentheses to extract a JS statement safely
func extractJavaScriptBlock(content string, start int) (string, int) {
	parenCount := 0
	braceCount := 0
	end := start

	for i := start; i < len(content); i++ {
		char := content[i]
		if char == '(' {
			parenCount++
		} else if char == ')' {
			parenCount--
			if parenCount == 0 && braceCount == 0 {
				end = i
				return content[start : end+1], i + 1
			}
		} else if char == '{' {
			braceCount++
		} else if char == '}' {
			braceCount--
		}
	}
	return "", start + 1
}

// extractPolkitAction extracts the action ID from a Polkit rule block, defaulting to "Any Action".
func extractPolkitAction(block string) string {
	if m := actionPattern.FindStringSubmatch(block); len(m) > 1 {
		return m[1]
	}
	if mSq := actionPatternSq.FindStringSubmatch(block); len(mSq) > 1 {
		return mSq[1]
	}
	return "Any Action"
}

// extractPolkitMatches collects capture group 1 values across patterns in order.
func extractPolkitMatches(block string, patterns ...*regexp.Regexp) []string {
	var matches []string
	for _, pat := range patterns {
		for _, m := range pat.FindAllStringSubmatch(block, -1) {
			if len(m) > 1 {
				matches = append(matches, m[1])
			}
		}
	}
	return matches
}

// isPrivilegedPolkitSubject reports whether all matched subjects are standard administrative accounts.
func isPrivilegedPolkitSubject(groups, users []string) bool {
	if len(groups) == 0 && len(users) == 0 {
		return false
	}
	for _, g := range groups {
		if !standardPrivilegedGroups[strings.ToLower(g)] {
			return false
		}
	}
	for _, u := range users {
		if u != "root" {
			return false
		}
	}
	return true
}

// formatPolkitAuthorized builds the human-readable authorized subject summary.
func formatPolkitAuthorized(groups, users []string) string {
	if len(groups) == 0 && len(users) == 0 {
		return "Any User"
	}
	auths := make([]string, 0, len(groups)+len(users))
	for _, g := range groups {
		auths = append(auths, "Group: "+g)
	}
	for _, u := range users {
		auths = append(auths, "User: "+u)
	}
	return strings.Join(auths, ", ")
}

// buildPolkitRuleResult constructs a PolkitRuleResult finding with reason and remediation.
func buildPolkitRuleResult(filePath, action, authorized string) *PolkitRuleResult {
	reason := "Allows passwordless authorization to action: " + action
	if authorized == "Any User" {
		reason = "CRITICAL: Unconditional root/action authorization granted to any user for: " + action
	}
	return &PolkitRuleResult{
		FilePath:      filePath,
		Action:        action,
		Authorized:    authorized,
		IsDangerous:   true,
		Reason:        reason,
		Remediation:   fmt.Sprintf("chmod 0644 %s && replace polkit.Result.YES with polkit.Result.AUTH_ADMIN", filePath),
		ComplianceTag: "CIS-Linux-5.3.5 / NIST-AC-6",
	}
}

// auditRuleBlock evaluates an isolated callback function block for security flaws
func auditRuleBlock(block string, filePath string) *PolkitRuleResult {
	// Look for yes/auth resolutions.
	// If it doesn't return YES or AUTH_SELF_KEEP, it's not granting privilege
	if !strings.Contains(block, "polkit.Result.YES") && !strings.Contains(block, "polkit.Result.AUTH_SELF_KEEP") {
		return nil
	}

	action := extractPolkitAction(block)
	groups := extractPolkitMatches(block, groupPattern, groupPatternSq)
	users := extractPolkitMatches(block, userPattern, userPatternSq)

	if isPrivilegedPolkitSubject(groups, users) {
		return nil // Perfectly normal administrative authorization, skip to avoid FPs
	}

	authorized := formatPolkitAuthorized(groups, users)
	return buildPolkitRuleResult(filePath, action, authorized)
}

// stripComments removes JavaScript single and multi-line comments
func stripComments(content string) string {
	content = reSingleComment.ReplaceAllString(content, "")
	content = reMultiComment.ReplaceAllString(content, "")
	return content
}
