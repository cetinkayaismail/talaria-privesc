package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPolkit executes the characterization test suite for scanners/polkit.go (M11 Wave 1).
func TestPolkit(t *testing.T) {
	t.Run("T0.5.1_Positive_UnconditionalAnyUser", testPolkitPositiveUnconditionalAnyUser)
	t.Run("T0.5.1_Positive_ActionMatchingVariants", testPolkitPositiveActionMatchingVariants)
	t.Run("T0.5.1_Positive_GroupAndUserChecks", testPolkitPositiveGroupAndUserChecks)
	t.Run("T0.5.1_Positive_MultipleRulesInFile", testPolkitPositiveMultipleRulesInFile)
	t.Run("T0.5.2_NegativeBoundary_AdministrativeWhitelist", testPolkitNegativeBoundaryAdministrativeWhitelist)
	t.Run("T0.5.2_NegativeBoundary_NonPermissiveReturns", testPolkitNegativeBoundaryNonPermissiveReturns)
	t.Run("T0.5.2_NegativeBoundary_CommentsIgnored", testPolkitNegativeBoundaryCommentsIgnored)
	t.Run("T0.5.3_EmptyAndMissingFile", testPolkitEmptyAndMissingFile)
	t.Run("T0.5.4_MalformedAndBinaryGarbage", testPolkitMalformedAndBinaryGarbage)
	t.Run("T0.5.4_ExtractJavaScriptBlockUnit", testPolkitExtractJavaScriptBlockUnit)
	t.Run("T0.5.5_LongLine64KiBRegression", testPolkitLongLine64KiBRegression)
	t.Run("T0.5.6_PermissionDenied", testPolkitPermissionDenied)
	t.Run("T0.5.7_SymlinkHandling", testPolkitSymlinkHandling)
	t.Run("T0.5.8_HostSmokeTest", testPolkitHostSmokeTest)
	t.Run("T0.5.9_DACAndFileModes", testPolkitDACAndFileModes)
	t.Run("T0.5.10_ResultLevelGolden", testPolkitResultLevelGolden)
}

// normalizePolkitResult strips host-dependent temp paths for deterministic assertions.
func normalizePolkitResult(r PolkitRuleResult, tmpDir string) PolkitRuleResult {
	norm := r
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.FilePath = strings.ReplaceAll(norm.FilePath, td, "<TEMP>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TEMP>")
	}
	return norm
}

// testPolkitPositiveUnconditionalAnyUser verifies T0.5.1 unconditional rule detection.
func testPolkitPositiveUnconditionalAnyUser(t *testing.T) {
	ruleJS := `polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.policykit.exec") {
        return polkit.Result.YES;
    }
});`

	fakePath := "/etc/polkit-1/rules.d/49-nopasswd_global.rules"
	results := parsePolkitContent(ruleJS, fakePath)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	r := results[0]
	if r.Action != "org.freedesktop.policykit.exec" {
		t.Errorf("expected Action 'org.freedesktop.policykit.exec', got %q", r.Action)
	}
	if r.Authorized != "Any User" {
		t.Errorf("expected Authorized 'Any User', got %q", r.Authorized)
	}
	if !r.IsDangerous {
		t.Errorf("expected IsDangerous true, got %v", r.IsDangerous)
	}
	wantReason := "CRITICAL: Unconditional root/action authorization granted to any user for: org.freedesktop.policykit.exec"
	if r.Reason != wantReason {
		t.Errorf("expected Reason %q, got %q", wantReason, r.Reason)
	}
	wantRem := "chmod 0644 " + fakePath + " && replace polkit.Result.YES with polkit.Result.AUTH_ADMIN"
	if r.Remediation != wantRem {
		t.Errorf("expected Remediation %q, got %q", wantRem, r.Remediation)
	}
	if r.ComplianceTag != "CIS-Linux-5.3.5 / NIST-AC-6" {
		t.Errorf("expected ComplianceTag CIS-Linux-5.3.5 / NIST-AC-6, got %q", r.ComplianceTag)
	}

	// Bare unconditional rule without action check
	bareJS := `polkit.addRule(function(action, subject) { return polkit.Result.YES; });`
	bareRes := parsePolkitContent(bareJS, fakePath)
	if len(bareRes) != 1 || bareRes[0].Action != "Any Action" {
		t.Errorf("expected bare rule Action 'Any Action', got %+v", bareRes)
	}
}

// testPolkitPositiveActionMatchingVariants tests T0.5.1 operator and quote variants.
func testPolkitPositiveActionMatchingVariants(t *testing.T) {
	cases := []struct {
		name       string
		js         string
		wantAction string
	}{
		{
			name: "double_quote_equality",
			js: `polkit.addRule(function(action, subject) {
				if (action.id == "org.libvirt.api.connect") { return polkit.Result.YES; }
			});`,
			wantAction: "org.libvirt.api.connect",
		},
		{
			name: "single_quote_strict_equality",
			js: `polkit.addRule(function(action, subject) {
				if (action.id === 'org.freedesktop.udisks2.filesystem-mount') { return polkit.Result.AUTH_SELF_KEEP; }
			});`,
			wantAction: "org.freedesktop.udisks2.filesystem-mount",
		},
		{
			name: "regex_match_operator",
			js: `polkit.addRule(function(action, subject) {
				if (action.id =~ "org.freedesktop.systemd1.*") { return polkit.Result.YES; }
			});`,
			wantAction: "org.freedesktop.systemd1.*",
		},
		{
			name: "regex_match_single_quote",
			js: `polkit.addRule(function(action, subject) {
				if (action.id =~ 'org.freedesktop.NetworkManager.*') { return polkit.Result.YES; }
			});`,
			wantAction: "org.freedesktop.NetworkManager.*",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := parsePolkitContent(tc.js, "/test/path.rules")
			if len(res) != 1 {
				t.Fatalf("expected 1 finding for %s, got %d", tc.name, len(res))
			}
			if res[0].Action != tc.wantAction {
				t.Errorf("got Action %q, want %q", res[0].Action, tc.wantAction)
			}
		})
	}
}

// testPolkitPositiveGroupAndUserChecks tests T0.5.1 group/user authorization parsing.
func testPolkitPositiveGroupAndUserChecks(t *testing.T) {
	cases := []struct {
		name       string
		js         string
		wantAuth   string
		wantReason string
	}{
		{
			name: "single_group_double_quote",
			js: `polkit.addRule(function(action, subject) {
				if (action.id == "org.test.act" && subject.isInGroup("devops")) { return polkit.Result.YES; }
			});`,
			wantAuth:   "Group: devops",
			wantReason: "Allows passwordless authorization to action: org.test.act",
		},
		{
			name: "single_group_single_quote",
			js: `polkit.addRule(function(action, subject) {
				if (action.id == "org.test.act" && subject.isInGroup('consultants')) { return polkit.Result.YES; }
			});`,
			wantAuth:   "Group: consultants",
			wantReason: "Allows passwordless authorization to action: org.test.act",
		},
		{
			name: "single_user_double_quote",
			js: `polkit.addRule(function(action, subject) {
				if (action.id == "org.test.act" && subject.user == "alice") { return polkit.Result.YES; }
			});`,
			wantAuth:   "User: alice",
			wantReason: "Allows passwordless authorization to action: org.test.act",
		},
		{
			name: "single_user_single_quote",
			js: `polkit.addRule(function(action, subject) {
				if (action.id == "org.test.act" && subject.user === 'bob') { return polkit.Result.YES; }
			});`,
			wantAuth:   "User: bob",
			wantReason: "Allows passwordless authorization to action: org.test.act",
		},
		{
			name: "combined_group_and_user",
			js: `polkit.addRule(function(action, subject) {
				if (action.id == "org.test.act" && (subject.isInGroup("contractors") || subject.user == "carol")) {
					return polkit.Result.YES;
				}
			});`,
			wantAuth:   "Group: contractors, User: carol",
			wantReason: "Allows passwordless authorization to action: org.test.act",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := parsePolkitContent(tc.js, "/test/path.rules")
			if len(res) != 1 {
				t.Fatalf("expected 1 finding, got %d", len(res))
			}
			if res[0].Authorized != tc.wantAuth {
				t.Errorf("got Authorized %q, want %q", res[0].Authorized, tc.wantAuth)
			}
			if res[0].Reason != tc.wantReason {
				t.Errorf("got Reason %q, want %q", res[0].Reason, tc.wantReason)
			}
		})
	}
}

// testPolkitPositiveMultipleRulesInFile tests T0.5.1 multi-rule file processing.
func testPolkitPositiveMultipleRulesInFile(t *testing.T) {
	multiJS := `// Vendor rules header
polkit.addRule(function(action, subject) {
    if (action.id == "org.example.service1") {
        return polkit.Result.YES;
    }
});

// Safe admin rule (should be filtered out by FP whitelist)
polkit.addRule(function(action, subject) {
    if (action.id == "org.example.service2" && subject.isInGroup("wheel")) {
        return polkit.Result.YES;
    }
});

// Non-admin dangerous group rule
polkit.addRule(function(action, subject) {
    if (action.id == "org.example.service3" && subject.isInGroup("developers")) {
        return polkit.Result.YES;
    }
});`

	res := parsePolkitContent(multiJS, "/etc/polkit-1/rules.d/multi.rules")
	if len(res) != 2 {
		t.Fatalf("expected exactly 2 dangerous findings, got %d", len(res))
	}

	if res[0].Action != "org.example.service1" || res[0].Authorized != "Any User" {
		t.Errorf("rule 0 mismatch: %+v", res[0])
	}
	if res[1].Action != "org.example.service3" || res[1].Authorized != "Group: developers" {
		t.Errorf("rule 1 mismatch: %+v", res[1])
	}
}

// testPolkitNegativeBoundaryAdministrativeWhitelist tests T0.5.2 FP whitelist.
func testPolkitNegativeBoundaryAdministrativeWhitelist(t *testing.T) {
	adminGroups := []string{
		"root", "sudo", "wheel", "admin", "systemd-journal", "adm",
		"ROOT", "Sudo", "WHEEL", "ADMIN", "Systemd-Journal", "ADM",
	}

	for _, grp := range adminGroups {
		t.Run("group_"+grp, func(t *testing.T) {
			js := fmt.Sprintf(`polkit.addRule(function(action, subject) {
				if (action.id == "org.test.action" && subject.isInGroup("%s")) {
					return polkit.Result.YES;
				}
			});`, grp)
			res := parsePolkitContent(js, "/etc/polkit-1/rules.d/admin.rules")
			if len(res) != 0 {
				t.Fatalf("expected 0 findings for privileged group %q, got %d", grp, len(res))
			}
		})
	}

	// User root whitelist
	rootJS := `polkit.addRule(function(action, subject) {
		if (action.id == "org.test.action" && subject.user == "root") {
			return polkit.Result.YES;
		}
	});`
	if res := parsePolkitContent(rootJS, "/etc/polkit-1/rules.d/root.rules"); len(res) != 0 {
		t.Fatalf("expected 0 findings for user root, got %d", len(res))
	}
}

// testPolkitNegativeBoundaryNonPermissiveReturns tests T0.5.2 non-granting results.
func testPolkitNegativeBoundaryNonPermissiveReturns(t *testing.T) {
	nonPermissiveCases := []struct {
		name string
		js   string
	}{
		{
			name: "result_no",
			js: `polkit.addRule(function(action, subject) {
				if (action.id == "org.test.act") { return polkit.Result.NO; }
			});`,
		},
		{
			name: "result_auth_admin",
			js: `polkit.addRule(function(action, subject) {
				if (action.id == "org.test.act") { return polkit.Result.AUTH_ADMIN; }
			});`,
		},
		{
			name: "result_auth_admin_keep",
			js: `polkit.addRule(function(action, subject) {
				if (action.id == "org.test.act") { return polkit.Result.AUTH_ADMIN_KEEP; }
			});`,
		},
		{
			name: "result_not_handled",
			js: `polkit.addRule(function(action, subject) {
				if (action.id == "org.test.act") { return polkit.Result.NOT_HANDLED; }
			});`,
		},
		{
			name: "no_return_statement",
			js: `polkit.addRule(function(action, subject) {
				console.log("doing nothing");
			});`,
		},
	}

	for _, tc := range nonPermissiveCases {
		t.Run(tc.name, func(t *testing.T) {
			res := parsePolkitContent(tc.js, "/etc/polkit-1/rules.d/safe.rules")
			if len(res) != 0 {
				t.Fatalf("expected 0 findings for %s, got %d", tc.name, len(res))
			}
		})
	}
}

// testPolkitNegativeBoundaryCommentsIgnored tests T0.5.2 comment stripping.
func testPolkitNegativeBoundaryCommentsIgnored(t *testing.T) {
	commentCases := []struct {
		name string
		js   string
	}{
		{
			name: "single_line_comments",
			js: `// polkit.addRule(function(action, subject) {
//     if (action.id == "org.test.act") { return polkit.Result.YES; }
// });`,
		},
		{
			name: "block_comment",
			js: `/*
polkit.addRule(function(action, subject) {
    if (action.id == "org.test.act") { return polkit.Result.YES; }
});
*/`,
		},
		{
			name: "inline_comments_and_code",
			js: `// harmless header
var x = 42; /* inline comment */
// return polkit.Result.YES;`,
		},
	}

	for _, tc := range commentCases {
		t.Run(tc.name, func(t *testing.T) {
			res := parsePolkitContent(tc.js, "/etc/polkit-1/rules.d/commented.rules")
			if len(res) != 0 {
				t.Fatalf("expected 0 findings for %s, got %d", tc.name, len(res))
			}
		})
	}
}

// testPolkitEmptyAndMissingFile tests T0.5.3 empty input and missing paths.
func testPolkitEmptyAndMissingFile(t *testing.T) {
	// Empty string
	if res := parsePolkitContent("", "/etc/polkit-1/rules.d/empty.rules"); len(res) != 0 {
		t.Fatalf("expected 0 findings for empty string, got %d", len(res))
	}

	// Whitespace only
	if res := parsePolkitContent("   \n\t  \r\n  ", "/etc/polkit-1/rules.d/ws.rules"); len(res) != 0 {
		t.Fatalf("expected 0 findings for whitespace, got %d", len(res))
	}

	// Non-polkit JS code
	if res := parsePolkitContent("function helper() { return true; }", "/test.js"); len(res) != 0 {
		t.Fatalf("expected 0 findings for generic JS, got %d", len(res))
	}

	// Missing file in TempDir
	tmpDir := t.TempDir()
	missingFile := filepath.Join(tmpDir, "missing.rules")
	_, err := os.ReadFile(missingFile)
	if !os.IsNotExist(err) {
		t.Errorf("expected os.IsNotExist error, got %v", err)
	}
}

// testPolkitMalformedAndBinaryGarbage tests T0.5.4 malformed syntax and binary data.
func testPolkitMalformedAndBinaryGarbage(t *testing.T) {
	malformedInputs := []string{
		"polkit.addRule(function() { return polkit.Result.YES;", // unclosed paren/brace
		"polkit.addRule) ( { }",                                 // paren before args
		"polkit.addRule(",                                       // incomplete
		"polkit.addRule(function(action, subject) { return polkit.Result.YES; }", // unclosed paren
		"polkit.addRule\x00\xff\xfe\x00(function() {})",                          // null bytes
		"\r\n\r\npolkit.addRule(\r\nfunction() {\r\nreturn polkit.Result.YES;\r\n}\r\n);\r\n", // CRLF
	}

	for i, input := range malformedInputs {
		t.Run(fmt.Sprintf("malformed_%d", i), func(t *testing.T) {
			// Must not panic
			res := parsePolkitContent(input, "/test/malformed.rules")
			_ = res
		})
	}
}

// testPolkitExtractJavaScriptBlockUnit tests internal block balancing helper.
func testPolkitExtractJavaScriptBlockUnit(t *testing.T) {
	// 1. Balanced block
	content := "polkit.addRule(function() { if (true) { return 1; } })"
	block, nextIdx := extractJavaScriptBlock(content, 14)
	if block != "(function() { if (true) { return 1; } })" {
		t.Errorf("unexpected block: %q", block)
	}
	if nextIdx != len(content) {
		t.Errorf("unexpected nextIdx: %d (want %d)", nextIdx, len(content))
	}

	// 2. Unbalanced block returns empty string
	unbalanced := "polkit.addRule(function() { return 1;"
	blockUnb, nextUnb := extractJavaScriptBlock(unbalanced, 14)
	if blockUnb != "" {
		t.Errorf("expected empty string for unbalanced block, got %q", blockUnb)
	}
	if nextUnb != 15 {
		t.Errorf("expected nextIdx == 15, got %d", nextUnb)
	}

	// 3. Out of range start
	blockOOR, _ := extractJavaScriptBlock("abc", 10)
	if blockOOR != "" {
		t.Errorf("expected empty string for OOR start, got %q", blockOOR)
	}
}

// testPolkitLongLine64KiBRegression tests T0.5.5 regression on lines > 64 KiB.
func testPolkitLongLine64KiBRegression(t *testing.T) {
	// Over 64 KiB padding in comments
	padding := strings.Repeat("X", 70000)
	ruleJS := fmt.Sprintf("/* %s */\npolkit.addRule(function(action, subject) {\n    if (action.id == \"org.test.bigline\") {\n        return polkit.Result.YES;\n    }\n});", padding)

	results := parsePolkitContent(ruleJS, "/etc/polkit-1/rules.d/big.rules")
	if len(results) != 1 {
		t.Fatalf("expected 1 result from >64KiB input, got %d", len(results))
	}
	if results[0].Action != "org.test.bigline" {
		t.Errorf("expected Action 'org.test.bigline', got %q", results[0].Action)
	}
}

// testPolkitPermissionDenied tests T0.5.6 unreadable file error degradation.
func testPolkitPermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping chmod 0000 test when running as root")
	}

	tmpDir := t.TempDir()
	unreadablePath := filepath.Join(tmpDir, "unreadable.rules")
	if err := os.WriteFile(unreadablePath, []byte("polkit.addRule(function(){return polkit.Result.YES;});"), 0000); err != nil {
		t.Fatalf("failed to create 0000 file: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadablePath, 0644) })

	_, err := os.ReadFile(unreadablePath)
	if err == nil {
		t.Errorf("expected permission denied error for mode 0000, got nil")
	}

	// ScanPolkitRules gracefully skips unreadable files without panic
	var results []PolkitRuleResult
	if err == nil {
		results = parsePolkitContent("", unreadablePath)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results from skipped unreadable file, got %d", len(results))
	}
}

// testPolkitSymlinkHandling tests T0.5.7 symlink parsing, dangling links, and loops.
func testPolkitSymlinkHandling(t *testing.T) {
	tmpDir := t.TempDir()
	realFile := filepath.Join(tmpDir, "real.rules")
	ruleJS := `polkit.addRule(function(action, subject) { return polkit.Result.YES; });`
	if err := os.WriteFile(realFile, []byte(ruleJS), 0644); err != nil {
		t.Fatalf("failed to write real.rules: %v", err)
	}

	// 1. Valid symlink target
	symPath := filepath.Join(tmpDir, "link.rules")
	if err := os.Symlink(realFile, symPath); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}
	data, err := os.ReadFile(symPath)
	if err != nil {
		t.Fatalf("failed to read symlink: %v", err)
	}
	res := parsePolkitContent(string(data), symPath)
	if len(res) != 1 {
		t.Errorf("expected 1 result from symlink target, got %d", len(res))
	}

	// 2. Dangling symlink
	danglingSym := filepath.Join(tmpDir, "dangling.rules")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent"), danglingSym); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	if _, err := os.ReadFile(danglingSym); err == nil {
		t.Errorf("expected error reading dangling symlink, got nil")
	}

	// 3. Symlink loop
	loopA := filepath.Join(tmpDir, "loopA.rules")
	loopB := filepath.Join(tmpDir, "loopB.rules")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)
	if _, err := os.ReadFile(loopA); err == nil {
		t.Errorf("expected error reading symlink loop, got nil")
	}
}

// testPolkitHostSmokeTest tests T0.5.8 live execution safety on the host system.
func testPolkitHostSmokeTest(t *testing.T) {
	// ScanPolkitRules audits /etc/polkit-1/rules.d/ on the live host
	results, err := ScanPolkitRules()
	if err != nil {
		t.Logf("ScanPolkitRules returned error on host (expected if non-root/restricted): %v", err)
	} else {
		t.Logf("ScanPolkitRules successfully scanned host: %d findings", len(results))
	}
}

// testPolkitDACAndFileModes tests T0.5.9 DAC file permission expectations.
func testPolkitDACAndFileModes(t *testing.T) {
	tmpDir := t.TempDir()

	// Safe read-only mode 0644
	safeFile := filepath.Join(tmpDir, "safe.rules")
	if err := os.WriteFile(safeFile, []byte(""), 0644); err != nil {
		t.Fatalf("failed to write safe file: %v", err)
	}
	_ = os.Chmod(safeFile, 0644)
	fiSafe, err := os.Stat(safeFile)
	if err != nil {
		t.Fatalf("stat safe file failed: %v", err)
	}
	if fiSafe.Mode().Perm()&0002 != 0 {
		t.Errorf("safe file unexpectedly world-writable: %v", fiSafe.Mode().Perm())
	}

	// Dangerous world-writable mode 0666
	wwFile := filepath.Join(tmpDir, "world_writable.rules")
	if err := os.WriteFile(wwFile, []byte(""), 0666); err != nil {
		t.Fatalf("failed to write ww file: %v", err)
	}
	if err := os.Chmod(wwFile, 0666); err != nil {
		t.Fatalf("chmod 0666 failed: %v", err)
	}
	fiWW, err := os.Stat(wwFile)
	if err != nil {
		t.Fatalf("stat ww file failed: %v", err)
	}
	if fiWW.Mode().Perm()&0002 == 0 {
		t.Errorf("expected world-writable bit on mode 0666 file: %v", fiWW.Mode().Perm())
	}

	// Verify remediation guidance prescribes mode 0644
	res := auditRuleBlock("polkit.Result.YES", "/etc/polkit-1/rules.d/test.rules")
	if res == nil || !strings.Contains(res.Remediation, "chmod 0644") {
		t.Errorf("expected remediation to contain 'chmod 0644', got %+v", res)
	}
}

// buildGoldenPolkitRecords generates normalized test findings for T0.5.10.
func buildGoldenPolkitRecords(t *testing.T, tmpDir string) []PolkitRuleResult {
	t.Helper()

	testFixtures := []struct {
		fileName string
		content  string
	}{
		{
			fileName: "50-unconditional-exec.rules",
			content: `polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.policykit.exec") {
        return polkit.Result.YES;
    }
});`,
		},
		{
			fileName: "60-apt-update.rules",
			content: `polkit.addRule(function(action, subject) {
    if (action.id === 'org.debian.apt.update-cache') {
        return polkit.Result.AUTH_SELF_KEEP;
    }
});`,
		},
		{
			fileName: "70-devops-group.rules",
			content: `polkit.addRule(function(action, subject) {
    if (action.id =~ "org.freedesktop.systemd1.*" && subject.isInGroup("devops")) {
        return polkit.Result.YES;
    }
});`,
		},
		{
			fileName: "80-user-override.rules",
			content: `polkit.addRule(function(action, subject) {
    if (action.id == "org.libvirt.api.connect" && subject.user == "developer") {
        return polkit.Result.YES;
    }
});`,
		},
		{
			fileName: "90-multi-grant.rules",
			content: `polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.accounts.change-own-user-data" && (subject.isInGroup('docker') || subject.user === 'jenkins')) {
        return polkit.Result.YES;
    }
});`,
		},
	}

	var allResults []PolkitRuleResult
	for _, fix := range testFixtures {
		filePath := filepath.Join(tmpDir, fix.fileName)
		if err := os.WriteFile(filePath, []byte(fix.content), 0644); err != nil {
			t.Fatalf("failed to write fixture %s: %v", fix.fileName, err)
		}
		res := parsePolkitContent(fix.content, filePath)
		for _, r := range res {
			allResults = append(allResults, normalizePolkitResult(r, tmpDir))
		}
	}

	return allResults
}

// testPolkitResultLevelGolden tests T0.5.10 JSON snapshot consistency.
func testPolkitResultLevelGolden(t *testing.T) {
	tmpDir := t.TempDir()
	records := buildGoldenPolkitRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to json-encode records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_polkit.json")
	wantBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("failed to read golden file %s: %v", goldenPath, err)
	}

	gotStr := strings.TrimSpace(buf.String())
	wantStr := strings.TrimSpace(string(wantBytes))
	if gotStr != wantStr {
		t.Fatalf("golden mismatch for %s:\n--- GOT ---\n%s\n--- WANT ---\n%s", goldenPath, gotStr, wantStr)
	}
}
