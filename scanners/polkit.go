package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"talaria/models"
)

// PolkitRuleResult represents a parsed Polkit rule finding
type PolkitRuleResult = models.PolkitRuleResult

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

// ScanPolkitRules audits custom rules in /etc/polkit-1/rules.d/
func ScanPolkitRules() ([]PolkitRuleResult, error) {
	var results []PolkitRuleResult

	rulesDir := "/etc/polkit-1/rules.d"
	// Check if directory exists
	if _, err := os.Stat(rulesDir); os.IsNotExist(err) {
		return nil, nil // Return empty, no error
	}

	files, err := os.ReadDir(rulesDir)
	if err != nil {
		return nil, err
	}

	for _, entry := range files {
		if entry.IsDir() {
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".rules") {
			continue
		}

		path := filepath.Join(rulesDir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue // Gracefully skip unreadable files
		}

		res := parsePolkitContent(string(data), path)
		if len(res) > 0 {
			results = append(results, res...)
		}
	}

	return results, nil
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
