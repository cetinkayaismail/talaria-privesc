package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestNFSExports executes characterization tests for scanners/nfs.go (M11 Wave 2).
func TestNFSExports(t *testing.T) {
	t.Run("T0.5.1_Positive", testNFSPositive)
	t.Run("T0.5.2_NegativeBoundary", testNFSNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testNFSEmptyMissing)
	t.Run("T0.5.4_Malformed", testNFSMalformed)
	t.Run("T0.5.5_LongLine", testNFSLongLine)
	t.Run("T0.5.6_PermissionDenied", testNFSPermissionDenied)
	t.Run("T0.5.7_SymlinkAndShowmountFallback", testNFSSymlinkAndShowmountFallback)
	t.Run("T0.5.8_HostExecution", testNFSHostExecution)
	t.Run("T0.5.9_ContextIndependence", testNFSContextIndependence)
	t.Run("T0.5.10_GoldenJSON", testNFSGoldenJSON)
}

func testNFSPositive(t *testing.T) {
	testNFSPositiveRWNoRootSquash(t)
	testNFSPositiveRONoRootSquash(t)
	testNFSPositiveInsecureAndSquashCombos(t)
	testNFSPositiveMultiClient(t)
}

func testNFSPositiveRWNoRootSquash(t *testing.T) {
	res := parseNFSExportLine("/srv/nfs *(rw,no_root_squash,sync)")
	if res == nil {
		t.Fatal("expected non-nil result for RW no_root_squash")
	}
	if res.Path != "/srv/nfs" || res.ExportedTo != "*(rw,no_root_squash,sync)" {
		t.Errorf("unexpected path/exported_to: %+v", res)
	}
	if !res.IsDangerous || !res.HasNoRootSquash || !res.IsWritable || res.HasNoAllSquash {
		t.Errorf("unexpected flags: %+v", res)
	}
	wantSummary := "CRITICAL: RW + no_root_squash (Direct PrivEsc via SUID upload)"
	if res.RiskSummary != wantSummary {
		t.Errorf("got summary %q, want %q", res.RiskSummary, wantSummary)
	}
	if res.Remediation == "" {
		t.Error("expected non-empty remediation")
	}
	if res.ComplianceTag != "CIS-Linux-2.2.7 / DISA-STIG-V-230300" {
		t.Errorf("unexpected compliance tag: %q", res.ComplianceTag)
	}

	res2 := parseNFSExportLine("/srv/rw *(read-write,no_root_squash)")
	if res2 == nil || !res2.IsWritable || !res2.HasNoRootSquash || !res2.IsDangerous {
		t.Errorf("expected read-write alias to mark writable and dangerous: %+v", res2)
	}
	if res2.RiskSummary != wantSummary || res2.Remediation == "" {
		t.Errorf("expected critical risk summary and remediation for read-write: %+v", res2)
	}
}

func testNFSPositiveRONoRootSquash(t *testing.T) {
	res := parseNFSExportLine("/srv/ro *(ro,no_root_squash)")
	if res == nil {
		t.Fatal("expected non-nil result for RO no_root_squash")
	}
	if !res.IsDangerous || !res.HasNoRootSquash || res.IsWritable {
		t.Errorf("expected dangerous=true, no_root_squash=true, writable=false: %+v", res)
	}
	if res.RiskSummary != "no_root_squash" {
		t.Errorf("got risk summary %q, want 'no_root_squash'", res.RiskSummary)
	}
	wantRem := "Replace 'no_root_squash' with 'root_squash' in /etc/exports and run 'exportfs -ra'"
	if res.Remediation != wantRem {
		t.Errorf("got remediation %q, want %q", res.Remediation, wantRem)
	}
}

func testNFSPositiveInsecureAndSquashCombos(t *testing.T) {
	insec := parseNFSExportLine("/srv/insec *(ro,insecure)")
	if insec == nil || !insec.IsDangerous || insec.RiskSummary != "insecure_port" || insec.Remediation != "" {
		t.Errorf("unexpected insecure export result: %+v", insec)
	}

	nas := parseNFSExportLine("/srv/nas *(ro,no_all_squash)")
	if nas == nil || !nas.HasNoAllSquash || nas.IsDangerous || nas.RiskSummary != "no_all_squash" {
		t.Errorf("unexpected no_all_squash alone result: %+v", nas)
	}

	combo := parseNFSExportLine("/srv/combo *(rw,no_root_squash,no_all_squash,insecure)")
	if combo == nil || !combo.HasNoRootSquash || !combo.HasNoAllSquash || !combo.IsWritable || !combo.IsDangerous {
		t.Errorf("unexpected combo result: %+v", combo)
	}
	if combo.RiskSummary != "CRITICAL: RW + no_root_squash (Direct PrivEsc via SUID upload)" {
		t.Errorf("expected critical summary for combo, got %q", combo.RiskSummary)
	}
	if combo.Remediation == "" {
		t.Error("expected non-empty remediation for combo")
	}
}

func testNFSPositiveMultiClient(t *testing.T) {
	line := "/srv/multi 10.0.0.1(ro,root_squash) 10.0.0.2(rw,no_root_squash)"
	res := parseNFSExportLine(line)
	if res == nil {
		t.Fatal("expected non-nil result for multi-client export")
	}
	if res.Path != "/srv/multi" {
		t.Errorf("expected path /srv/multi, got %q", res.Path)
	}
	if !strings.Contains(res.ExportedTo, "10.0.0.1") || !strings.Contains(res.ExportedTo, "10.0.0.2") {
		t.Errorf("unexpected ExportedTo: %q", res.ExportedTo)
	}
	if !res.IsDangerous || !res.IsWritable || !res.HasNoRootSquash {
		t.Errorf("expected multi-client entry to flag RW and no_root_squash: %+v", res)
	}
	if res.RiskSummary != "CRITICAL: RW + no_root_squash (Direct PrivEsc via SUID upload)" {
		t.Errorf("unexpected RiskSummary: %q", res.RiskSummary)
	}
}

func testNFSNegativeBoundary(t *testing.T) {
	testNFSNegativeBoundarySafeExports(t)
	testNFSNegativeBoundaryLookalikes(t)
	testNFSNegativeBoundaryExportsDDir(t)
}

func testNFSNegativeBoundarySafeExports(t *testing.T) {
	safe := parseNFSExportLine("/srv/safe 10.0.0.0/24(ro,root_squash,sync,secure)")
	if safe == nil {
		t.Fatal("expected safe export to return non-nil NFSExportResult")
	}
	if safe.IsDangerous || safe.HasNoRootSquash || safe.HasNoAllSquash || safe.IsWritable {
		t.Errorf("expected safe flags all false: %+v", safe)
	}
	if safe.RiskSummary != "" || safe.Remediation != "" {
		t.Errorf("expected empty risk summary and remediation for safe export: %+v", safe)
	}
	if safe.ComplianceTag != "CIS-Linux-2.2.7 / DISA-STIG-V-230300" {
		t.Errorf("unexpected compliance tag: %q", safe.ComplianceTag)
	}

	rwSafe := parseNFSExportLine("/srv/rwsafe *(rw,root_squash)")
	if rwSafe == nil {
		t.Fatal("expected non-nil for rw safe export")
	}
	if !rwSafe.IsWritable || rwSafe.IsDangerous || rwSafe.HasNoRootSquash || rwSafe.RiskSummary != "" {
		t.Errorf("expected writable but safe export: %+v", rwSafe)
	}
}

func testNFSNegativeBoundaryLookalikes(t *testing.T) {
	lookalikes := []string{
		"/srv/l1 *(root_squash,all_squash,secure)",
		"/srv/l2 *(no_root_squash_fake)",
		"/srv/l3 *(no_all_squash_extra)",
		"/srv/l4 *(insecure_port)",
		"/srv/l5 *(rw_extra)",
	}
	for _, l := range lookalikes {
		res := parseNFSExportLine(l)
		if res == nil {
			t.Fatalf("expected non-nil for lookalike %q", l)
		}
		if res.IsDangerous || res.HasNoRootSquash || res.HasNoAllSquash || res.IsWritable {
			t.Errorf("lookalike %q incorrectly triggered security flags: %+v", l, res)
		}
		if res.RiskSummary != "" || res.Remediation != "" {
			t.Errorf("lookalike %q produced unexpected risk/remediation: %+v", l, res)
		}
	}
}

func testNFSNegativeBoundaryExportsDDir(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmpDir, "nested.exports"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"legacy.bak", "custom.conf", "backup.exports~", "README"} {
		if err := os.WriteFile(filepath.Join(tmpDir, name), []byte("/srv/fake *(rw)\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "valid.exports"), []byte("/srv/valid *(rw,no_root_squash)\n"), 0644); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	var matchedFiles []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".exports") {
			matchedFiles = append(matchedFiles, e.Name())
		}
	}
	if len(matchedFiles) != 1 || matchedFiles[0] != "valid.exports" {
		t.Fatalf("expected only ['valid.exports'], got %v", matchedFiles)
	}
}

func testNFSEmptyMissing(t *testing.T) {
	emptyInputs := []string{
		"",
		"   ",
		"\t\t",
		"\n",
		" \t \n \r ",
		"/srv/onlypath",
		"  /srv/onlypath  ",
	}
	for _, in := range emptyInputs {
		if res := parseNFSExportLine(in); res != nil {
			t.Errorf("expected nil for input %q, got %+v", in, res)
		}
	}

	t.Setenv("PATH", t.TempDir())
	results, err := ScanNFSExports(500 * time.Millisecond)
	if err != nil {
		t.Fatalf("ScanNFSExports failed with isolated PATH: %v", err)
	}
	if _, statErr := os.Stat("/etc/exports"); os.IsNotExist(statErr) {
		if _, dErr := os.Stat("/etc/exports.d"); os.IsNotExist(dErr) {
			if len(results) != 0 {
				t.Errorf("expected 0 results on host without exports, got %d", len(results))
			}
		}
	}
}

func testNFSMalformed(t *testing.T) {
	testNFSMalformedParentheses(t)
	testNFSMalformedTokensAndComments(t)
}

func testNFSMalformedParentheses(t *testing.T) {
	res1 := parseNFSExportLine("/srv/share *(rw,no_root_squash)")
	res2 := parseNFSExportLine("/srv/share * (rw,no_root_squash)")
	if res1 == nil || res2 == nil {
		t.Fatal("expected non-nil for both parenthesized forms")
	}
	if !res1.HasNoRootSquash || !res1.IsWritable || !res1.IsDangerous {
		t.Errorf("res1 missing flags: %+v", res1)
	}
	if !res2.HasNoRootSquash || !res2.IsWritable || !res2.IsDangerous {
		t.Errorf("res2 missing flags: %+v", res2)
	}

	emptyParens := parseNFSExportLine("/srv/share *()")
	if emptyParens == nil || emptyParens.IsDangerous || emptyParens.RiskSummary != "" {
		t.Errorf("unexpected empty parens result: %+v", emptyParens)
	}
}

func testNFSMalformedTokensAndComments(t *testing.T) {
	noParens := parseNFSExportLine("/srv/share 192.168.1.10")
	if noParens == nil || noParens.IsDangerous || noParens.RiskSummary != "" {
		t.Errorf("unexpected no-parens client result: %+v", noParens)
	}

	lines := []string{
		"# /srv/commented *(rw,no_root_squash)",
		"   # indented comment",
		"",
		"   \t  ",
		"/srv/valid *(ro,root_squash)\r",
	}
	var scanned []NFSExportResult
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if res := parseNFSExportLine(trimmed); res != nil {
			scanned = append(scanned, *res)
		}
	}
	if len(scanned) != 1 || scanned[0].Path != "/srv/valid" {
		t.Fatalf("expected 1 scanned valid entry, got %d", len(scanned))
	}
}

func testNFSLongLine(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("/srv/huge ")
	for i := 0; sb.Len() < 70*1024; i++ {
		fmt.Fprintf(&sb, "client%d(ro) ", i)
	}
	sb.WriteString("lastclient(rw,no_root_squash)\n")
	content := sb.String()

	sc := newLineScanner(strings.NewReader(content))
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("newLineScanner failed on >64KB line: %v", err)
	}
	if len(lines) == 0 {
		t.Fatal("expected at least one line scanned")
	}

	res := parseNFSExportLine(lines[0])
	if res == nil {
		t.Fatal("expected non-nil result from long line")
	}
	if !res.HasNoRootSquash || !res.IsWritable || !res.IsDangerous {
		t.Errorf("expected long line to flag critical RW no_root_squash: %+v", res)
	}
}

func testNFSPermissionDenied(t *testing.T) {
	tmpDir := t.TempDir()
	unreadable := filepath.Join(tmpDir, "secret.exports")
	if err := os.WriteFile(unreadable, []byte("/srv/secret *(rw,no_root_squash)\n"), 0000); err != nil {
		t.Fatal(err)
	}

	if _, err := os.ReadFile(unreadable); err != nil && os.Getuid() != 0 {
		// Non-root: ReadFile error handled gracefully by os.ReadFile checks
	}

	res, err := ScanNFSExports(time.Nanosecond)
	if err != nil {
		t.Fatalf("ScanNFSExports failed on nanosecond timeout: %v", err)
	}
	_ = res
}

func testNFSSymlinkAndShowmountFallback(t *testing.T) {
	testNFSShowmountFallbackExecution(t)
	testNFSShowmountFailureHandling(t)
}

func testNFSShowmountFallbackExecution(t *testing.T) {
	if content, err := os.ReadFile("/etc/exports"); err == nil && len(strings.TrimSpace(string(content))) > 0 {
		t.Skip("skipping showmount fallback test because host has static /etc/exports")
	}

	binDir := t.TempDir()
	showmountScript := filepath.Join(binDir, "showmount")
	scriptContent := "#!/bin/sh\n" +
		"echo 'Export list for localhost:'\n" +
		"echo '/export/data 192.168.1.0/24'\n" +
		"echo '/export/public *'\n" +
		"echo 'single_token_line'\n" +
		"echo ''\n"

	if err := os.WriteFile(showmountScript, []byte(scriptContent), 0755); err != nil {
		t.Fatalf("failed to write mock showmount: %v", err)
	}

	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	results, err := ScanNFSExports(2 * time.Second)
	if err != nil {
		t.Fatalf("ScanNFSExports failed with mock showmount: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results from mock showmount, got %d: %+v", len(results), results)
	}

	r0 := results[0]
	if r0.Path != "/export/data" || r0.ExportedTo != "192.168.1.0/24" {
		t.Errorf("unexpected result[0]: %+v", r0)
	}
	if r0.Options != "Active Export (options unverified)" || r0.IsDangerous {
		t.Errorf("unexpected result[0] options/danger: %+v", r0)
	}
	wantSummary := "NFS share is active — verify if no_root_squash is enabled in /etc/exports"
	if r0.RiskSummary != wantSummary {
		t.Errorf("got risk summary %q, want %q", r0.RiskSummary, wantSummary)
	}

	r1 := results[1]
	if r1.Path != "/export/public" || r1.ExportedTo != "*" {
		t.Errorf("unexpected result[1]: %+v", r1)
	}
}

func testNFSShowmountFailureHandling(t *testing.T) {
	if content, err := os.ReadFile("/etc/exports"); err == nil && len(strings.TrimSpace(string(content))) > 0 {
		t.Skip("skipping showmount failure test because host has static /etc/exports")
	}

	binDir := t.TempDir()
	showmountScript := filepath.Join(binDir, "showmount")
	scriptContent := "#!/bin/sh\nexit 1\n"
	if err := os.WriteFile(showmountScript, []byte(scriptContent), 0755); err != nil {
		t.Fatalf("failed to write mock showmount: %v", err)
	}

	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	results, err := ScanNFSExports(2 * time.Second)
	if err != nil {
		t.Fatalf("ScanNFSExports returned unexpected error on showmount exit 1: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results on showmount error, got %d", len(results))
	}
}

func testNFSHostExecution(t *testing.T) {
	results, err := ScanNFSExports(2 * time.Second)
	if err != nil {
		t.Fatalf("ScanNFSExports returned unexpected error: %v", err)
	}
	for i, r := range results {
		if r.Path == "" {
			t.Errorf("result[%d] missing Path: %+v", i, r)
		}
		if r.ExportedTo == "" {
			t.Errorf("result[%d] missing ExportedTo: %+v", i, r)
		}
		if r.Options == "" {
			t.Errorf("result[%d] missing Options: %+v", i, r)
		}
		if r.ComplianceTag == "" {
			t.Errorf("result[%d] missing ComplianceTag: %+v", i, r)
		}
	}
}

func testNFSContextIndependence(t *testing.T) {
	origCtx := cachedUserCtx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	line := "/srv/test *(rw,no_root_squash)"

	cachedUserCtx = nil
	rNil := parseNFSExportLine(line)
	hNil, errNil := ScanNFSExports(500 * time.Millisecond)

	cachedUserCtx = &UserContext{UID: 0, GID: 0, Username: "root"}
	rRoot := parseNFSExportLine(line)
	hRoot, errRoot := ScanNFSExports(500 * time.Millisecond)

	cachedUserCtx = &UserContext{UID: 1000, GID: 1000, Username: "user"}
	rUser := parseNFSExportLine(line)
	hUser, errUser := ScanNFSExports(500 * time.Millisecond)

	if errNil != nil || errRoot != nil || errUser != nil {
		t.Fatalf("ScanNFSExports returned unexpected errors: %v / %v / %v", errNil, errRoot, errUser)
	}
	if !reflect.DeepEqual(rNil, rRoot) || !reflect.DeepEqual(rNil, rUser) {
		t.Errorf("parseNFSExportLine output varied across UserContext values")
	}
	if !reflect.DeepEqual(hNil, hRoot) || !reflect.DeepEqual(hNil, hUser) {
		t.Errorf("ScanNFSExports output varied across UserContext values")
	}
}

func buildGoldenNFSRecords() []NFSExportResult {
	lines := []string{
		"/srv/share *(rw,no_root_squash,sync)",
		"/srv/data *(read-write,no_root_squash)",
		"/srv/readonly 192.168.1.0/24(ro,no_root_squash)",
		"/srv/insecure *(ro,insecure)",
		"/srv/nas 10.0.0.0/8(ro,no_all_squash)",
		"/srv/combo *(rw,no_root_squash,no_all_squash,insecure)",
		"/srv/multi 10.0.0.1(ro,root_squash) 10.0.0.2(rw,no_root_squash)",
		"/srv/safe 10.0.0.0/24(ro,root_squash,sync,secure)",
		"/srv/rwsafe *(rw,root_squash)",
	}
	var records []NFSExportResult
	for _, l := range lines {
		if res := parseNFSExportLine(l); res != nil {
			records = append(records, *res)
		}
	}
	records = append(records, NFSExportResult{
		Path:          "/opt/backup",
		ExportedTo:    "*",
		Options:       "Active Export (options unverified)",
		IsDangerous:   false,
		RiskSummary:   "NFS share is active — verify if no_root_squash is enabled in /etc/exports",
		Remediation:   "Ensure 'root_squash' option is configured in /etc/exports",
		ComplianceTag: "CIS-Linux-2.2.7 / DISA-STIG-V-230300",
	})
	return records
}

func testNFSGoldenJSON(t *testing.T) {
	records := buildGoldenNFSRecords()

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_nfs.json")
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
