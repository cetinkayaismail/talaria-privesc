package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestSubUID executes characterization tests for scanners/subuid.go (M11 Wave 2).
func TestSubUID(t *testing.T) {
	t.Run("T0.5.1_Positive", testSubUIDPositive)
	t.Run("T0.5.2_NegativeBoundary", testSubUIDNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testSubUIDEmptyMissing)
	t.Run("T0.5.4_Malformed", testSubUIDMalformed)
	t.Run("T0.5.5_LongLine", testSubUIDLongLine)
	t.Run("T0.5.6_PermissionDenied", testSubUIDPermissionDenied)
	t.Run("T0.5.7_SymlinkAndCircular", testSubUIDSymlinkAndCircular)
	t.Run("T0.5.8_HostExecution", testSubUIDHostExecution)
	t.Run("T0.5.9_ContextSensitivity", testSubUIDContextSensitivity)
	t.Run("T0.5.10_GoldenJSON", testSubUIDGoldenJSON)
}

func setTestUserContext(t *testing.T, ctx *UserContext) {
	t.Helper()
	InitUserContext()
	origCtx := cachedUserCtx
	cachedUserCtx = ctx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})
}

func writeSubIDFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write %s: %v", path, err)
	}
}

func normalizeSubUIDResult(r SubUIDResult, tmpDir string) SubUIDResult {
	norm := r
	cleanTmp := filepath.Clean(tmpDir)
	for _, td := range []string{tmpDir, cleanTmp} {
		norm.Reason = strings.ReplaceAll(norm.Reason, td, "<TMPDIR>")
		norm.ExploitHint = strings.ReplaceAll(norm.ExploitHint, td, "<TMPDIR>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TMPDIR>")
	}
	return norm
}

func testSubUIDPositive(t *testing.T) {
	t.Run("AliceSubUID", testSubUIDPositiveAliceSubUID)
	t.Run("AliceSubGID", testSubUIDPositiveAliceSubGID)
	t.Run("MultipleAllocations", testSubUIDPositiveMultipleAllocations)
}

func testSubUIDPositiveAliceSubUID(t *testing.T) {
	tmpDir := t.TempDir()
	subuidPath := filepath.Join(tmpDir, "subuid")
	writeSubIDFile(t, subuidPath, "alice:100000:65536\n")

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(subuidPath, "subuid", &results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	r := results[0]
	if r.Type != "subuid_allocation" || r.TargetUser != "alice" {
		t.Errorf("unexpected Type/TargetUser: %+v", r)
	}
	if r.StartID != 100000 || r.Count != 65536 {
		t.Errorf("unexpected range: %+v", r)
	}
	if r.RiskLevel != "MEDIUM" || !r.IsDangerous {
		t.Errorf("expected MEDIUM and dangerous=true: %+v", r)
	}
	wantReason := "Current user 'alice' possesses subuid range allocation (65536 IDs starting at 100000) — enables rootless container mapping"
	if r.Reason != wantReason {
		t.Errorf("got Reason %q, want %q", r.Reason, wantReason)
	}
	if !strings.Contains(r.ExploitHint, "unshare -U -m -r") {
		t.Errorf("expected exploit hint to contain unshare command: %q", r.ExploitHint)
	}
	if !strings.Contains(r.Remediation, "Remove user 'alice'") {
		t.Errorf("expected remediation to contain user removal: %q", r.Remediation)
	}
	if r.ComplianceTag != "CIS-Linux-1.5.3 / NIST-AC-6" {
		t.Errorf("unexpected compliance tag: %q", r.ComplianceTag)
	}
}

func testSubUIDPositiveAliceSubGID(t *testing.T) {
	tmpDir := t.TempDir()
	subgidPath := filepath.Join(tmpDir, "subgid")
	writeSubIDFile(t, subgidPath, "alice:100000:65536\n")

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(subgidPath, "subgid", &results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	r := results[0]
	if r.Type != "subgid_allocation" || r.TargetUser != "alice" {
		t.Errorf("unexpected Type/TargetUser: %+v", r)
	}
	if r.RiskLevel != "MEDIUM" || !r.IsDangerous {
		t.Errorf("expected MEDIUM and dangerous=true: %+v", r)
	}
	wantReason := "Current user 'alice' possesses subgid range allocation (65536 IDs starting at 100000) — enables rootless container mapping"
	if r.Reason != wantReason {
		t.Errorf("got Reason %q, want %q", r.Reason, wantReason)
	}
	if !strings.Contains(r.ExploitHint, "unshare -U -m -r") {
		t.Errorf("expected exploit hint to contain unshare command: %q", r.ExploitHint)
	}
	if !strings.Contains(r.Remediation, "Remove user 'alice'") {
		t.Errorf("expected remediation to contain user removal: %q", r.Remediation)
	}
}

func testSubUIDPositiveMultipleAllocations(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "subuid")
	writeSubIDFile(t, path, "alice:100000:65536\nalice:200000:10000\n")

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(path, "subuid", &results)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	for i, r := range results {
		if r.TargetUser != "alice" || r.RiskLevel != "MEDIUM" || !r.IsDangerous {
			t.Errorf("result %d unexpected: %+v", i, r)
		}
	}
	if results[0].StartID != 100000 || results[0].Count != 65536 {
		t.Errorf("result 0 range mismatch: %+v", results[0])
	}
	if results[1].StartID != 200000 || results[1].Count != 10000 {
		t.Errorf("result 1 range mismatch: %+v", results[1])
	}
}

func testSubUIDNegativeBoundary(t *testing.T) {
	t.Run("OtherUser", testSubUIDNegativeOtherUser)
	t.Run("LookalikeUsernames", testSubUIDNegativeLookalikeUsernames)
	t.Run("CommentsAndEmptyContext", testSubUIDNegativeCommentsAndEmptyContext)
}

func testSubUIDNegativeOtherUser(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "subuid")
	writeSubIDFile(t, path, "bob:165536:65536\n")

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(path, "subuid", &results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	r := results[0]
	if r.Type != "subuid_allocation" || r.TargetUser != "bob" {
		t.Errorf("unexpected Type/TargetUser: %+v", r)
	}
	if r.StartID != 165536 || r.Count != 65536 {
		t.Errorf("unexpected range: %+v", r)
	}
	if r.RiskLevel != "INFO" || r.IsDangerous {
		t.Errorf("expected INFO and dangerous=false: %+v", r)
	}
	if r.ExploitHint != "" || r.Remediation != "" {
		t.Errorf("expected empty exploit hint and remediation for other user: %+v", r)
	}
	wantReason := fmt.Sprintf("Allocated subuid range 165536-231071 (65536 IDs) in %s", path)
	if r.Reason != wantReason {
		t.Errorf("got Reason %q, want %q", r.Reason, wantReason)
	}
	if r.ComplianceTag != "CIS-Linux-1.5.3 / NIST-AC-6" {
		t.Errorf("unexpected compliance tag: %q", r.ComplianceTag)
	}
}

func testSubUIDNegativeLookalikeUsernames(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "subuid")
	content := "alice2:100000:65536\nALICE:100000:65536\nsub_alice:100000:65536\n"
	writeSubIDFile(t, path, content)

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(path, "subuid", &results)
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}

	for i, r := range results {
		if r.RiskLevel != "INFO" || r.IsDangerous {
			t.Errorf("result %d: expected INFO and not dangerous, got %+v", i, r)
		}
		if r.ExploitHint != "" || r.Remediation != "" {
			t.Errorf("result %d: expected empty hint and remediation, got %+v", i, r)
		}
	}
}

func testSubUIDNegativeCommentsAndEmptyContext(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "subuid")
	content := "#alice:100000:65536\n   # alice:100000:65536\n\t# comment\n"
	writeSubIDFile(t, path, content)

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(path, "subuid", &results)
	if len(results) != 0 {
		t.Errorf("expected 0 results for commented lines, got %d", len(results))
	}

	emptyUserPath := filepath.Join(tmpDir, "empty_user_subuid")
	writeSubIDFile(t, emptyUserPath, ":100000:65536\n")

	setTestUserContext(t, &UserContext{UID: 1000, Username: ""})
	results = nil
	parseSubIDFile(emptyUserPath, "subuid", &results)
	if len(results) != 1 || results[0].RiskLevel != "INFO" || results[0].IsDangerous {
		t.Errorf("expected 1 INFO finding for empty username context, got %+v", results)
	}

	setTestUserContext(t, nil)
	results = nil
	parseSubIDFile(emptyUserPath, "subuid", &results)
	if len(results) != 1 || results[0].RiskLevel != "INFO" || results[0].IsDangerous {
		t.Errorf("expected 1 INFO finding for nil context, got %+v", results)
	}
}

func testSubUIDEmptyMissing(t *testing.T) {
	var results []SubUIDResult
	parseSubIDFile("/nonexistent/file/path/char_subuid", "subuid", &results)
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for nonexistent file, got %d", len(results))
	}

	tmpDir := t.TempDir()
	emptyPath := filepath.Join(tmpDir, "empty")
	writeSubIDFile(t, emptyPath, "")
	parseSubIDFile(emptyPath, "subuid", &results)
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for empty file, got %d", len(results))
	}

	wsPath := filepath.Join(tmpDir, "whitespace")
	writeSubIDFile(t, wsPath, "   \n\t  \r\n \n")
	parseSubIDFile(wsPath, "subuid", &results)
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for whitespace file, got %d", len(results))
	}

	commPath := filepath.Join(tmpDir, "comments_only")
	writeSubIDFile(t, commPath, "# file comment\n# another comment\n")
	parseSubIDFile(commPath, "subuid", &results)
	if len(results) != 0 {
		t.Fatalf("expected 0 findings for comment-only file, got %d", len(results))
	}
}

func testSubUIDMalformed(t *testing.T) {
	t.Run("FewerFields", testSubUIDMalformedFewerFields)
	t.Run("NonNumeric", testSubUIDMalformedNonNumeric)
	t.Run("ExtraFields", testSubUIDMalformedExtraFields)
	t.Run("NegativeAndCRLF", testSubUIDMalformedNegativeAndCRLF)
}

func testSubUIDMalformedFewerFields(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "fewer_fields")
	content := "alice\nalice:100000\n::\n"
	writeSubIDFile(t, path, content)

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(path, "subuid", &results)
	if len(results) != 0 {
		t.Fatalf("expected 0 results for fewer fields or non-numeric colons, got %d", len(results))
	}
}

func testSubUIDMalformedNonNumeric(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "non_numeric")
	content := "alice:abc:65536\nalice:100000:xyz\nalice:100000:65536 # inline comment\n"
	writeSubIDFile(t, path, content)

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(path, "subuid", &results)
	if len(results) != 0 {
		t.Fatalf("expected 0 results for non-numeric fields, got %d", len(results))
	}
}

func testSubUIDMalformedExtraFields(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "extra_fields")
	content := "alice:100000:65536:extra:fields:ignored\n"
	writeSubIDFile(t, path, content)

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(path, "subuid", &results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result for line with extra colon-separated fields, got %d", len(results))
	}

	r := results[0]
	if r.TargetUser != "alice" || r.StartID != 100000 || r.Count != 65536 {
		t.Errorf("unexpected parsed values from extra fields line: %+v", r)
	}
	if r.RiskLevel != "MEDIUM" || !r.IsDangerous {
		t.Errorf("expected MEDIUM and dangerous=true: %+v", r)
	}
}

func testSubUIDMalformedNegativeAndCRLF(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "negative_and_crlf")
	content := "alice:0:0\r\nalice:-100:50\r\n\x00\x01\x02:garbage:garbage\r\n"
	writeSubIDFile(t, path, content)

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(path, "subuid", &results)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	if results[0].StartID != 0 || results[0].Count != 0 {
		t.Errorf("result 0 mismatch: %+v", results[0])
	}
	if results[1].StartID != -100 || results[1].Count != 50 {
		t.Errorf("result 1 mismatch: %+v", results[1])
	}
}

func testSubUIDLongLine(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "long_line_subuid")

	longComment := "# " + strings.Repeat("A", 70000) + "\n"
	longLine := "alice:100000:65536:" + strings.Repeat("B", 70000) + "\n"
	normalLine := "bob:200000:65536\n"
	writeSubIDFile(t, path, longComment+longLine+normalLine)

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(path, "subuid", &results)
	if len(results) != 2 {
		t.Fatalf("expected 2 results without truncation failure, got %d", len(results))
	}

	if results[0].TargetUser != "alice" || results[0].RiskLevel != "MEDIUM" {
		t.Errorf("unexpected result 0: %+v", results[0])
	}
	if results[1].TargetUser != "bob" || results[1].RiskLevel != "INFO" {
		t.Errorf("unexpected result 1: %+v", results[1])
	}
}

func testSubUIDPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping unreadable file test as root")
	}

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "unreadable_subuid")
	writeSubIDFile(t, path, "alice:100000:65536\n")

	if err := os.Chmod(path, 0000); err != nil {
		t.Fatalf("failed to chmod 0000: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(path, 0644)
	})

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(path, "subuid", &results)
	if len(results) != 0 {
		t.Fatalf("expected 0 results on unreadable file, got %d", len(results))
	}
}

func testSubUIDSymlinkAndCircular(t *testing.T) {
	tmpDir := t.TempDir()
	targetPath := filepath.Join(tmpDir, "real_subuid")
	writeSubIDFile(t, targetPath, "alice:100000:65536\n")

	symlinkPath := filepath.Join(tmpDir, "symlink_subuid")
	if err := os.Symlink(targetPath, symlinkPath); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(symlinkPath, "subuid", &results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result from valid symlink, got %d", len(results))
	}

	danglingPath := filepath.Join(tmpDir, "dangling_symlink")
	if err := os.Symlink(filepath.Join(tmpDir, "no_such_target"), danglingPath); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}
	results = nil
	parseSubIDFile(danglingPath, "subuid", &results)
	if len(results) != 0 {
		t.Fatalf("expected 0 results from dangling symlink, got %d", len(results))
	}

	circularPath := filepath.Join(tmpDir, "circular_symlink")
	if err := os.Symlink(circularPath, circularPath); err != nil {
		t.Fatalf("failed to create circular symlink: %v", err)
	}
	results = nil
	parseSubIDFile(circularPath, "subuid", &results)
	if len(results) != 0 {
		t.Fatalf("expected 0 results from circular symlink, got %d", len(results))
	}
}

func testSubUIDHostExecution(t *testing.T) {
	t.Run("SysctlParity", testSubUIDHostSysctl)
	t.Run("ScanSubUIDAuditor", testSubUIDHostAuditor)
}

func testSubUIDHostSysctl(t *testing.T) {
	var results []SubUIDResult
	checkUserNamespaceSysctl(&results)

	dataClone, errClone := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone")
	if errClone == nil && strings.TrimSpace(string(dataClone)) == "1" {
		found := false
		for _, r := range results {
			if r.Type == "userns_unprivileged_enabled" && r.RiskLevel == "MEDIUM" && r.IsDangerous {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected userns_unprivileged_enabled finding from /proc/sys/kernel/unprivileged_userns_clone=1")
		}
	}

	dataMax, errMax := os.ReadFile("/proc/sys/user/max_user_namespaces")
	if errMax == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(dataMax)), 10, 64); err == nil && n > 0 {
			found := false
			for _, r := range results {
				if r.Type == "userns_max_allowed" && r.Count == n && r.RiskLevel == "INFO" && !r.IsDangerous {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("expected userns_max_allowed finding matching max_user_namespaces=%d", n)
			}
		}
	}
}

func testSubUIDHostAuditor(t *testing.T) {
	results, err := ScanSubUIDAuditor()
	if err != nil {
		t.Fatalf("ScanSubUIDAuditor failed: %v", err)
	}

	for i, r := range results {
		if r.Type == "" {
			t.Errorf("result %d missing Type: %+v", i, r)
		}
		if r.RiskLevel != "MEDIUM" && r.RiskLevel != "INFO" {
			t.Errorf("result %d unexpected RiskLevel: %q", i, r.RiskLevel)
		}
		if r.Reason == "" {
			t.Errorf("result %d missing Reason: %+v", i, r)
		}
	}
}

func testSubUIDContextSensitivity(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "subuid")
	writeSubIDFile(t, path, "alice:100000:65536\nbob:200000:65536\n")

	testCases := []struct {
		name       string
		userCtx    *UserContext
		wantAliceM bool
		wantBobM   bool
	}{
		{"AliceActive", &UserContext{UID: 1000, Username: "alice"}, true, false},
		{"BobActive", &UserContext{UID: 1001, Username: "bob"}, false, true},
		{"EmptyUsername", &UserContext{UID: 1000, Username: ""}, false, false},
		{"NilContext", nil, false, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setTestUserContext(t, tc.userCtx)
			var results []SubUIDResult
			parseSubIDFile(path, "subuid", &results)
			if len(results) != 2 {
				t.Fatalf("expected 2 results, got %d", len(results))
			}
			if tc.wantAliceM && (results[0].RiskLevel != "MEDIUM" || !results[0].IsDangerous) {
				t.Errorf("expected Alice MEDIUM, got %+v", results[0])
			}
			if !tc.wantAliceM && (results[0].RiskLevel != "INFO" || results[0].IsDangerous) {
				t.Errorf("expected Alice INFO, got %+v", results[0])
			}
			if tc.wantBobM && (results[1].RiskLevel != "MEDIUM" || !results[1].IsDangerous) {
				t.Errorf("expected Bob MEDIUM, got %+v", results[1])
			}
			if !tc.wantBobM && (results[1].RiskLevel != "INFO" || results[1].IsDangerous) {
				t.Errorf("expected Bob INFO, got %+v", results[1])
			}
		})
	}
}

func testSubUIDGoldenJSON(t *testing.T) {
	tmpDir := t.TempDir()
	subuidPath := filepath.Join(tmpDir, "subuid")
	subgidPath := filepath.Join(tmpDir, "subgid")

	subuidContent := "alice:100000:65536\nbob:165536:65536\ncarol:231072:65536:extra:fields\n"
	subgidContent := "alice:100000:65536\nstaff:200000:1000\n"
	writeSubIDFile(t, subuidPath, subuidContent)
	writeSubIDFile(t, subgidPath, subgidContent)

	setTestUserContext(t, &UserContext{UID: 1000, Username: "alice"})

	var results []SubUIDResult
	parseSubIDFile(subuidPath, "subuid", &results)
	parseSubIDFile(subgidPath, "subgid", &results)

	var normResults []SubUIDResult
	for _, r := range results {
		normResults = append(normResults, normalizeSubUIDResult(r, tmpDir))
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(normResults); err != nil {
		t.Fatalf("failed to encode normalized results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_subuid.json")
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
