package models_test

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"talaria/internal/testutil"
	"talaria/models"
)

// TestT1_2_3_OrderedFieldsDeterminism100x verifies that NormalizedFinding.Fields is an ordered
// slice of FindingField (never a Go map) and that field order and JSON serialization are identical
// across 100 iterations (T1.2.3, R3).
func TestT1_2_3_OrderedFieldsDeterminism100x(t *testing.T) {
	rt := reflect.TypeOf(models.NormalizedFinding{})
	fieldsStructField, ok := rt.FieldByName("Fields")
	if !ok {
		t.Fatal("T1.2.3: NormalizedFinding is missing Fields attribute")
	}
	if fieldsStructField.Type.Kind() != reflect.Slice || fieldsStructField.Type.Elem() != reflect.TypeOf(models.FindingField{}) {
		t.Fatalf("T1.2.3: expected Fields to be []models.FindingField (never a map), got %v", fieldsStructField.Type)
	}

	buildSample := func() models.NormalizedFinding {
		nf := models.NewNormalizedFinding("Secrets", "CRITICAL", true)
		nf.Title = "Sensitive File"
		nf.Path = "/home/tester/.aws/credentials"
		nf.Reason = "Exposed AWS credentials"
		nf.AddField("Type", "AWS Credentials")
		nf.AddField("Owner", "tester")
		nf.AddField("Permissions", "0644")
		nf.AddField("SkippedEmpty", "")
		nf.AddFieldAlways("ExplicitEmpty", "")
		nf.AddField("ComplianceTag", "CIS-6.2.10")
		return nf
	}

	baseline := buildSample()
	if len(baseline.Fields) != 5 {
		t.Fatalf("T1.2.3: expected 5 ordered fields (SkippedEmpty omitted), got %d", len(baseline.Fields))
	}
	if v, ok := baseline.FieldValue("Owner"); !ok || v != "tester" {
		t.Fatalf("T1.2.3: FieldValue(Owner) = (%q, %v), want (\"tester\", true)", v, ok)
	}
	if _, ok := baseline.FieldValue("NonExistent"); ok {
		t.Fatal("T1.2.3: expected FieldValue(NonExistent) to return false")
	}

	wantJSON, err := json.Marshal(baseline)
	if err != nil {
		t.Fatalf("T1.2.3: json.Marshal failed: %v", err)
	}

	for i := 0; i < 100; i++ {
		got := buildSample()
		if !reflect.DeepEqual(got.Fields, baseline.Fields) {
			t.Fatalf("T1.2.3: field order drifted on iteration %d: %+v vs %+v", i, got.Fields, baseline.Fields)
		}
		gotJSON, marshalErr := json.Marshal(got)
		if marshalErr != nil {
			t.Fatalf("T1.2.3: json.Marshal failed on iteration %d: %v", i, marshalErr)
		}
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Fatalf("T1.2.3: serialized JSON drifted on iteration %d", i)
		}
	}
}

// TestT1_2_9_ContractSeverityEnumWiring verifies that NewNormalizedFinding wires case and
// whitespace severity variants to the canonical M03 Severity enum while preserving the raw string,
// and that SummaryBucket respects CountInSummary (T1.2.9).
func TestT1_2_9_ContractSeverityEnumWiring(t *testing.T) {
	cases := []struct {
		raw        string
		countInSum bool
		wantSev    models.Severity
		wantBucket models.Severity
	}{
		{"CRITICAL", true, models.SeverityCritical, models.SeverityCritical},
		{"  critical (exploitable) ", true, models.SeverityCritical, models.SeverityCritical},
		{"HIGH", true, models.SeverityHigh, models.SeverityHigh},
		{"high", true, models.SeverityHigh, models.SeverityHigh},
		{"HIGH (confirmed)", true, models.SeverityHigh, models.SeverityHigh},
		{"HIGH (confirmed)", false, models.SeverityHigh, models.SeverityUnknown},
		{"MEDIUM", true, models.SeverityMedium, models.SeverityMedium},
		{"medium", true, models.SeverityMedium, models.SeverityMedium},
		{"LOW", true, models.SeverityLow, models.SeverityUnknown},
		{"INFO", true, models.SeverityInfo, models.SeverityUnknown},
		{"NOT HIGH", true, models.SeverityUnknown, models.SeverityUnknown},
		{"", true, models.SeverityUnknown, models.SeverityUnknown},
		{"unknown", true, models.SeverityUnknown, models.SeverityUnknown},
	}

	for _, tc := range cases {
		nf := models.NewNormalizedFinding("TestSection", tc.raw, tc.countInSum)
		if nf.Severity != tc.wantSev {
			t.Errorf("T1.2.9: NewNormalizedFinding(%q).Severity = %v, want %v", tc.raw, nf.Severity, tc.wantSev)
		}
		if nf.RawSeverity != tc.raw {
			t.Errorf("T1.2.9: NewNormalizedFinding(%q).RawSeverity = %q, want verbatim %q", tc.raw, nf.RawSeverity, tc.raw)
		}
		if gotBucket := nf.SummaryBucket(); gotBucket != tc.wantBucket {
			t.Errorf("T1.2.9: NewNormalizedFinding(%q, count=%v).SummaryBucket() = %v, want %v",
				tc.raw, tc.countInSum, gotBucket, tc.wantBucket)
		}
	}

	boolCrit := models.NewNormalizedFindingWithSeverity("SUID", models.SeverityCritical, "", true)
	if boolCrit.Severity != models.SeverityCritical || boolCrit.RawSeverity != "CRITICAL" || boolCrit.SummaryBucket() != models.SeverityCritical {
		t.Fatalf("T1.2.9: unexpected NewNormalizedFindingWithSeverity result: %+v", boolCrit)
	}
}

// TestT1_2_10_RawPayloadsPreservedInNormalizedFinding verifies that ANSI escape sequences,
// control characters, Unicode, and 10kB strings are preserved verbatim in NormalizedFinding
// without premature truncation or mutation (sanitization occurs only at output boundaries) (T1.2.10).
func TestT1_2_10_RawPayloadsPreservedInNormalizedFinding(t *testing.T) {
	nf := models.NewNormalizedFinding("Secrets", "HIGH", true)
	nf.Path = "/tmp/" + testutil.EdgeANSI
	nf.Reason = testutil.EdgeControl
	nf.Remediation = testutil.EdgeUnicode
	nf.ExploitHint = testutil.EdgeLong10K
	nf.AddField("ANSI", testutil.EdgeANSI)
	nf.AddField("Control", testutil.EdgeControl)
	nf.AddField("Unicode", testutil.EdgeUnicode)
	nf.AddField("Long10K", testutil.EdgeLong10K)

	if nf.Path != "/tmp/"+testutil.EdgeANSI || nf.Reason != testutil.EdgeControl || nf.Remediation != testutil.EdgeUnicode || len(nf.ExploitHint) != 10000 {
		t.Fatal("T1.2.10: primary NormalizedFinding string fields were mutated or truncated")
	}
	for _, want := range []struct{ k, v string }{
		{"ANSI", testutil.EdgeANSI},
		{"Control", testutil.EdgeControl},
		{"Unicode", testutil.EdgeUnicode},
		{"Long10K", testutil.EdgeLong10K},
	} {
		if got, ok := nf.FieldValue(want.k); !ok || got != want.v {
			t.Errorf("T1.2.10: FieldValue(%q) mutated (len=%d, want len=%d)", want.k, len(got), len(want.v))
		}
	}
}

// TestT1_2_7_IntelligenceAndGraphNeverConsumeReportingContract parses core/intelligence*.go
// and core/graph*.go via go/ast and verifies that attack chains and graph building never
// reference reporting contract types (T1.2.7, R4).
func TestT1_2_7_IntelligenceAndGraphNeverConsumeReportingContract(t *testing.T) {
	coreDir := filepath.Join(testutil.RepoRoot(t), "core")
	patterns := []string{"intelligence*.go", "graph*.go"}
	forbiddenSymbols := map[string]bool{
		"NormalizedFinding":                true,
		"FindingField":                     true,
		"SARIFRuleMeta":                    true,
		"SectionDescriptor":                true,
		"NewNormalizedFinding":             true,
		"NewNormalizedFindingWithSeverity": true,
	}

	fset := token.NewFileSet()
	checkedFiles := 0
	for _, pat := range patterns {
		matches, err := filepath.Glob(filepath.Join(coreDir, pat))
		if err != nil {
			t.Fatalf("T1.2.7: Glob(%s) failed: %v", pat, err)
		}
		for _, fullPath := range matches {
			if strings.HasSuffix(fullPath, "_test.go") {
				continue
			}
			checkedFiles++
			node, parseErr := parser.ParseFile(fset, fullPath, nil, 0)
			if parseErr != nil {
				t.Fatalf("T1.2.7: ParseFile(%s) failed: %v", fullPath, parseErr)
			}
			ast.Inspect(node, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if forbiddenSymbols[sel.Sel.Name] {
					t.Errorf("T1.2.7: %s references reporting-only contract symbol %s (R4 violation)",
						filepath.Base(fullPath), sel.Sel.Name)
				}
				return true
			})
		}
	}
	if checkedFiles < 2 {
		t.Fatalf("T1.2.7: expected at least 2 core engine/graph files, checked %d", checkedFiles)
	}
}

// TestT1_2_2_ZeroFindingsSectionContributesNothing verifies that a registered SectionDescriptor
// with zero findings contributes no NormalizedFinding items and emits an empty string (no header)
// in RenderSectionText (T1.2.2).
func TestT1_2_2_ZeroFindingsSectionContributesNothing(t *testing.T) {
	const testKey = "SyntheticZeroSection_T1_2_2"
	models.RegisterSectionDescriptor(models.SectionDescriptor{
		Key:    testKey,
		Domain: "test",
		Title:  "SYNTHETIC ZERO SECTION",
		Extract: func(r *models.ScanReport) []models.NormalizedFinding {
			if len(r.SUID) == 0 {
				return nil
			}
			nf := models.NewNormalizedFindingWithSeverity(testKey, models.SeverityCritical, "CRITICAL", true)
			nf.Path = r.SUID[0].Path
			nf.Reason = r.SUID[0].Reason
			nf.AddField("Hint", r.SUID[0].ExploitHint)
			return []models.NormalizedFinding{nf}
		},
	})
	defer models.UnregisterSectionDescriptor(testKey)

	desc, ok := models.LookupSectionDescriptor(testKey)
	if !ok {
		t.Fatalf("T1.2.2: expected %s to be registered", testKey)
	}

	emptyReport := &models.ScanReport{}
	if got := emptyReport.NormalizedFindingsForSection(testKey); len(got) != 0 {
		t.Fatalf("T1.2.2: expected 0 findings on empty section, got %d", len(got))
	}
	if txt := models.RenderSectionText(emptyReport, desc); txt != "" {
		t.Fatalf("T1.2.2: expected empty rendered text (no header) for zero findings, got %q", txt)
	}

	populatedReport := &models.ScanReport{
		SUID: []models.SUIDResult{{Path: "/usr/bin/find", IsDangerous: true, Reason: "GTFOBins", ExploitHint: "find -exec"}},
	}
	if got := populatedReport.NormalizedFindingsForSection(testKey); len(got) != 1 {
		t.Fatalf("T1.2.2: expected 1 finding on populated section, got %d", len(got))
	}
	if txt := models.RenderSectionText(populatedReport, desc); !strings.Contains(txt, "--- SYNTHETIC ZERO SECTION (1) ---") {
		t.Fatalf("T1.2.2: expected rendered section header when populated, got %q", txt)
	}
}

// TestT1_2_6_CompletenessGuardDetectsMissingSectionDescriptor verifies that
// VerifySectionRegistryCompleteness detects any ScanReport section that is neither registered
// nor on the pending allowlist, and detects stale allowlist entries once registered (T1.2.6).
func TestT1_2_6_CompletenessGuardDetectsMissingSectionDescriptor(t *testing.T) {
	suidDesc, suidRegistered := models.LookupSectionDescriptor("SUID")
	if !suidRegistered {
		t.Fatal("T1.2.6: expected SUID section descriptor to be registered")
	}

	// Temporarily unregister SUID to verify missing detection.
	models.UnregisterSectionDescriptor("SUID")
	missing, _ := models.VerifySectionRegistryCompleteness(nil)
	models.RegisterSectionDescriptor(suidDesc)

	foundSUID := false
	for _, m := range missing {
		if m == "SUID" {
			foundSUID = true
			break
		}
	}
	if !foundSUID {
		t.Fatal("T1.2.6: expected VerifySectionRegistryCompleteness(nil) to report unregistered SUID section")
	}

	// With SUID registered, keeping it in allowedPending must report a stale entry.
	_, stale := models.VerifySectionRegistryCompleteness(map[string]bool{"SUID": true})
	if len(stale) != 1 || stale[0] != "SUID" {
		t.Fatalf("T1.2.6: expected VerifySectionRegistryCompleteness to flag stale SUID entry, got %v", stale)
	}
}

// TestT1_2_1_NormalizedFindingsMatchLegacyAcrossRegisteredSections verifies that every registered
// SectionDescriptor produces exact 1:1 finding counts, non-empty titles/paths/reasons, and Decision D3
// SARIF rules on testutil.NewDeterministicReport() (T1.2.1, D3).
func TestT1_2_1_NormalizedFindingsMatchLegacyAcrossRegisteredSections(t *testing.T) {
	rep := testutil.NewDeterministicReport()
	descriptors := models.RegisteredSectionDescriptors()
	if len(descriptors) != 57 {
		t.Fatalf("T1.2.1: expected all 57 registered SectionDescriptors, got %d", len(descriptors))
	}
	missing, stale := models.VerifySectionRegistryCompleteness(nil)
	if len(missing) != 0 || len(stale) != 0 {
		t.Fatalf("T1.2.1/T1.2.6: expected 0 missing and 0 stale descriptors, got missing=%v stale=%v", missing, stale)
	}
	wantC, wantH, wantM := models.CountFindingsBySeverity(rep)
	gotC, gotH, gotM := rep.CountBySeverityFromRegistry()
	if gotC != wantC || gotH != wantH || gotM != wantM {
		t.Fatalf("T1.2.1: CountBySeverityFromRegistry() = (%d, %d, %d), want (%d, %d, %d) matching CountFindingsBySeverity()",
			gotC, gotH, gotM, wantC, wantH, wantM)
	}

	expectedFsSARIF := map[string]string{
		"SUID":         "TAL-SUID-001",
		"SGID":         "TAL-SGID-001",
		"Capabilities": "TAL-CAP-001",
		"Writeable":    "TAL-WRIT-001",
		"Wildcards":    "TAL-WILD-001",
		"PythonHijack": "TAL-PYTH-001",
		"TmpfilesD":    "TAL-TMPF-001",
	}
	expectedSystemSARIF := map[string]string{
		"CronJobs":       "TAL-CRON-001",
		"CronDirResults": "TAL-CRON-002",
		"EnvFileResults": "TAL-ENVF-001",
		"Logrotate":      "TAL-LOGR-001",
	}
	expectedNetSARIF := map[string]string{
		"NFSExports": "TAL-NFS-001",
	}
	expectedCredsSARIF := map[string]string{
		"Secrets":        "TAL-SEC-001",
		"SecretContent":  "TAL-SEC-002",
		"SudoPrivileges": "TAL-SUDO-001",
		"SudoTokens":     "TAL-SUDO-002",
		"ProcEnvResults": "TAL-PROC-001",
	}
	expectedContainersSARIF := map[string]string{
		"ContainerEscape": "TAL-CONT-001",
		"DockerSockets":   "TAL-DOCKER-001",
	}

	sarifCount := 0
	for _, desc := range descriptors {
		if desc.Key == "" || desc.Domain == "" || desc.Title == "" || desc.Extract == nil {
			t.Fatalf("T1.2.1: incomplete SectionDescriptor %+v", desc)
		}
		if desc.SARIFRule != nil {
			sarifCount++
		}
		items := desc.Extract(rep)
		if len(items) == 0 {
			t.Errorf("T1.2.1: registered section %q produced 0 NormalizedFindings on deterministic fixture", desc.Key)
			continue
		}
		for i, item := range items {
			if item.SectionKey != desc.Key {
				t.Errorf("T1.2.1: %s[%d].SectionKey = %q, want %q", desc.Key, i, item.SectionKey, desc.Key)
			}
			if item.Path == "" && item.Reason == "" {
				t.Errorf("T1.2.1: %s[%d] has both empty Path and empty Reason", desc.Key, i)
			}
			if len(item.Fields) == 0 {
				t.Errorf("T1.2.1: %s[%d] produced 0 FindingFields", desc.Key, i)
			}
		}
		if desc.Domain == "fs" {
			wantRule, hasSARIF := expectedFsSARIF[desc.Key]
			if hasSARIF {
				if desc.SARIFRule == nil || desc.SARIFRule.ID != wantRule {
					t.Errorf("T1.2.1: fs section %q SARIFRule = %+v, want ID=%q (D3)", desc.Key, desc.SARIFRule, wantRule)
				}
			} else if desc.SARIFRule != nil {
				t.Errorf("T1.2.1: fs section %q must have nil SARIFRule per D3, got %+v", desc.Key, desc.SARIFRule)
			}
		}
		if desc.Domain == "system" {
			wantRule, hasSARIF := expectedSystemSARIF[desc.Key]
			if hasSARIF {
				if desc.SARIFRule == nil || desc.SARIFRule.ID != wantRule {
					t.Errorf("T1.2.1: system section %q SARIFRule = %+v, want ID=%q (D3)", desc.Key, desc.SARIFRule, wantRule)
				}
			} else if desc.SARIFRule != nil {
				t.Errorf("T1.2.1: system section %q must have nil SARIFRule per D3, got %+v", desc.Key, desc.SARIFRule)
			}
		}
		if desc.Domain == "net" {
			wantRule, hasSARIF := expectedNetSARIF[desc.Key]
			if hasSARIF {
				if desc.SARIFRule == nil || desc.SARIFRule.ID != wantRule {
					t.Errorf("T1.2.1: net section %q SARIFRule = %+v, want ID=%q (D3)", desc.Key, desc.SARIFRule, wantRule)
				}
			} else if desc.SARIFRule != nil {
				t.Errorf("T1.2.1: net section %q must have nil SARIFRule per D3, got %+v", desc.Key, desc.SARIFRule)
			}
		}
		if desc.Domain == "creds" {
			wantRule, hasSARIF := expectedCredsSARIF[desc.Key]
			if hasSARIF {
				if desc.SARIFRule == nil || desc.SARIFRule.ID != wantRule {
					t.Errorf("T1.2.1: creds section %q SARIFRule = %+v, want ID=%q (D3)", desc.Key, desc.SARIFRule, wantRule)
				}
			} else if desc.SARIFRule != nil {
				t.Errorf("T1.2.1: creds section %q must have nil SARIFRule per D3, got %+v", desc.Key, desc.SARIFRule)
			}
		}
		if desc.Domain == "containers" {
			wantRule, hasSARIF := expectedContainersSARIF[desc.Key]
			if hasSARIF {
				if desc.SARIFRule == nil || desc.SARIFRule.ID != wantRule {
					t.Errorf("T1.2.1: containers section %q SARIFRule = %+v, want ID=%q (D3)", desc.Key, desc.SARIFRule, wantRule)
				}
			} else if desc.SARIFRule != nil {
				t.Errorf("T1.2.1: containers section %q must have nil SARIFRule per D3, got %+v", desc.Key, desc.SARIFRule)
			}
		}
		rendered := models.RenderSectionText(rep, desc)
		if !strings.Contains(rendered, desc.Title) {
			t.Errorf("T1.2.1: RenderSectionText(%q) missing section title %q", desc.Key, desc.Title)
		}
	}
	if sarifCount != 19 {
		t.Fatalf("T1.2.1: expected exactly 19 D3 SARIF sections across all 57 descriptors, got %d", sarifCount)
	}
}

// TestT1_2_4_PointerSectionPtraceScopeNilVsPopulated verifies that the pointer-based
// PtraceScope section produces zero NormalizedFindings when nil and exactly 1 finding
// when non-nil (with CountInSummary matching IsDangerous) (T1.2.4, R18).
func TestT1_2_4_PointerSectionPtraceScopeNilVsPopulated(t *testing.T) {
	nilReport := &models.ScanReport{PtraceScope: nil}
	if got := nilReport.NormalizedFindingsForSection("PtraceScope"); len(got) != 0 {
		t.Fatalf("T1.2.4: expected 0 findings for nil PtraceScope, got %d", len(got))
	}

	safeReport := &models.ScanReport{
		PtraceScope: &models.PtraceScopeResult{Scope: 1, IsDangerous: false, Reason: "Restricted ptrace"},
	}
	safeItems := safeReport.NormalizedFindingsForSection("PtraceScope")
	if len(safeItems) != 1 || safeItems[0].CountInSummary || safeItems[0].SummaryBucket() != models.SeverityUnknown {
		t.Fatalf("T1.2.4: unexpected safe PtraceScope normalization: %+v", safeItems)
	}

	dangReport := &models.ScanReport{
		PtraceScope: &models.PtraceScopeResult{Scope: 0, IsDangerous: true, Reason: "Classic ptrace permissions"},
	}
	dangItems := dangReport.NormalizedFindingsForSection("PtraceScope")
	if len(dangItems) != 1 || !dangItems[0].CountInSummary || dangItems[0].SummaryBucket() != models.SeverityCritical {
		t.Fatalf("T1.2.4: unexpected dangerous PtraceScope normalization: %+v", dangItems)
	}
}

// TestT1_2_5_SyntheticSectionRegistrationWiresTextSARIFAndSummary verifies that adding a
// test-only synthetic section via RegisterSectionDescriptor automatically wires text rendering,
// SARIF extraction, and summary counting without touching any generator code (T1.2.5).
func TestT1_2_5_SyntheticSectionRegistrationWiresTextSARIFAndSummary(t *testing.T) {
	const synthKey = "SyntheticScanner_T1_2_5"
	synthRule := &models.SARIFRuleMeta{
		ID:               "TAL-SYNTH-001",
		Name:             "SyntheticPrivilegeVector",
		ShortDescription: "Synthetic privilege escalation vector for T1.2.5",
		Tags:             []string{"security", "test"},
	}

	rep := testutil.NewDeterministicReport()
	baseC, baseH, baseM := rep.CountBySeverityFromRegistry()
	baseSARIF := len(rep.NormalizedSARIFFindings())

	models.RegisterSectionDescriptor(models.SectionDescriptor{
		Key:       synthKey,
		Domain:    "test",
		Title:     "SYNTHETIC PRIVILEGE VECTOR",
		SARIFRule: synthRule,
		Extract: func(r *models.ScanReport) []models.NormalizedFinding {
			nf := models.NewNormalizedFinding(synthKey, "CRITICAL", true)
			nf.Title = "Synthetic Vector"
			nf.Path = "/etc/synthetic_vuln.conf"
			nf.Reason = "Writable synthetic configuration"
			nf.IsDangerous = true
			nf.AddField("Owner", "root")
			nf.SARIFRule = synthRule
			nf.SARIFMessage = "Synthetic vector triggered on /etc/synthetic_vuln.conf"
			return []models.NormalizedFinding{nf}
		},
	})
	defer models.UnregisterSectionDescriptor(synthKey)

	allText := rep.RenderAllSectionsText()
	if !strings.Contains(allText, "--- SYNTHETIC PRIVILEGE VECTOR (1) ---") || !strings.Contains(allText, "/etc/synthetic_vuln.conf") {
		t.Fatalf("T1.2.5: synthetic section missing from RenderAllSectionsText()")
	}

	sarifItems := rep.NormalizedSARIFFindings()
	if len(sarifItems) != baseSARIF+1 {
		t.Fatalf("T1.2.5: expected %d SARIF findings after synthetic registration, got %d", baseSARIF+1, len(sarifItems))
	}
	lastSARIF := sarifItems[len(sarifItems)-1]
	if lastSARIF.SARIFRule == nil || lastSARIF.SARIFRule.ID != "TAL-SYNTH-001" {
		t.Fatalf("T1.2.5: expected synthetic SARIF rule TAL-SYNTH-001, got %+v", lastSARIF.SARIFRule)
	}

	gotC, gotH, gotM := rep.CountBySeverityFromRegistry()
	if gotC != baseC+1 || gotH != baseH || gotM != baseM {
		t.Fatalf("T1.2.5: CountBySeverityFromRegistry() = (%d, %d, %d), want (%d, %d, %d)",
			gotC, gotH, gotM, baseC+1, baseH, baseM)
	}
}

// TestT0_4_3_AddAScannerChecklistVerification verifies the "Add-a-scanner" architecture contract:
// registering a SectionDescriptor automatically wires text, SARIF, and summary counters while
// VerifySectionRegistryCompleteness guards all 57 real ScanReport sections (T0.4.3).
func TestT0_4_3_AddAScannerChecklistVerification(t *testing.T) {
	missing, stale := models.VerifySectionRegistryCompleteness(nil)
	if len(missing) != 0 || len(stale) != 0 {
		t.Fatalf("T0.4.3: VerifySectionRegistryCompleteness failed: missing=%v stale=%v", missing, stale)
	}

	const checklistKey = "ChecklistScanner_T0_4_3"
	rule := &models.SARIFRuleMeta{
		ID:               "TAL-CHK-001",
		Name:             "ChecklistScannerRule",
		ShortDescription: "Checklist verification rule",
	}
	models.RegisterSectionDescriptor(models.SectionDescriptor{
		Key:       checklistKey,
		Domain:    "test",
		Title:     "ADD A SCANNER CHECKLIST",
		SARIFRule: rule,
		Extract: func(r *models.ScanReport) []models.NormalizedFinding {
			if r.TargetUser == "" {
				return nil
			}
			nf := models.NewNormalizedFinding(checklistKey, "HIGH", true)
			nf.Path = "/opt/checklist/bin"
			nf.Reason = "Checklist scanner finding"
			nf.AddField("TargetUser", r.TargetUser)
			nf.SARIFRule = rule
			nf.SARIFMessage = "Checklist scanner triggered"
			return []models.NormalizedFinding{nf}
		},
	})

	rep := &models.ScanReport{TargetUser: "tester"}
	if txt := rep.RenderAllSectionsText(); !strings.Contains(txt, "ADD A SCANNER CHECKLIST") {
		t.Fatalf("T0.4.3: checklist section did not wire into text rendering: %q", txt)
	}
	if sarif := rep.NormalizedSARIFFindings(); len(sarif) != 1 || sarif[0].SARIFRule.ID != "TAL-CHK-001" {
		t.Fatalf("T0.4.3: checklist section did not wire into SARIF extraction: %+v", sarif)
	}
	if c, h, m := rep.CountBySeverityFromRegistry(); c != 0 || h != 1 || m != 0 {
		t.Fatalf("T0.4.3: checklist section did not wire into summary counter: got (%d, %d, %d), want (0, 1, 0)", c, h, m)
	}

	models.UnregisterSectionDescriptor(checklistKey)
	if _, ok := models.LookupSectionDescriptor(checklistKey); ok {
		t.Fatalf("T0.4.3: expected %s to be unregistered", checklistKey)
	}
}

func BenchmarkT1_2_8_NormalizeFindings50k(b *testing.B) {
	report := testutil.NewLargeSyntheticReport(testutil.DefaultLargeSyntheticFindings)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if items := report.NormalizedFindings(); len(items) != testutil.DefaultLargeSyntheticFindings {
			b.Fatalf("expected %d normalized findings, got %d", testutil.DefaultLargeSyntheticFindings, len(items))
		}
	}
}

// TestT1_2_8_Normalization50kBenchmarkWithinD5Budget verifies that normalizing 50,000 findings
// via pre-sized SectionDescriptor extractors stays within the Decision D5 <= +10% time/allocs
// budget vs the T0.6.2 50k report baseline medians (T1.2.8, D5).
func TestT1_2_8_Normalization50kBenchmarkWithinD5Budget(t *testing.T) {
	baselinePath := filepath.Join(testutil.RepoRoot(t), "testdata", "benchmarks_baseline.json")
	suite, err := testutil.LoadBenchSuiteBaseline(baselinePath)
	if err != nil {
		t.Fatalf("T1.2.8: failed to load %s: %v", baselinePath, err)
	}
	textBase, ok := suite.Metrics["T0.6.2_TextReport50k"]
	if !ok {
		t.Fatalf("T1.2.8: missing T0.6.2_TextReport50k in %s", baselinePath)
	}
	sarifBase, ok := suite.Metrics["T0.6.2_SARIFReport50k"]
	if !ok {
		t.Fatalf("T1.2.8: missing T0.6.2_SARIFReport50k in %s", baselinePath)
	}

	largeReport := testutil.NewLargeSyntheticReport(testutil.DefaultLargeSyntheticFindings)
	if testutil.RaceEnabled || os.Getenv("CI") != "" {
		items := largeReport.NormalizedFindings()
		if len(items) != testutil.DefaultLargeSyntheticFindings {
			t.Fatalf("T1.2.8: expected %d normalized findings, got %d", testutil.DefaultLargeSyntheticFindings, len(items))
		}
		t.Log("T1.2.8: skipping wall-clock/alloc D5 perf gate under -race or CI")
		return
	}
	var normalizedCount int
	cand := testutil.MeasureBenchmarkMedians("T1.2.8_NormalizeFindings50k", 11, 1, func() {
		items := largeReport.NormalizedFindings()
		normalizedCount = len(items)
	})
	if normalizedCount != testutil.DefaultLargeSyntheticFindings {
		t.Fatalf("T1.2.8: expected %d normalized findings, got %d", testutil.DefaultLargeSyntheticFindings, normalizedCount)
	}
	if err := testutil.CheckPerfBudget(sarifBase, cand, testutil.DefaultPerfBudgetMaxDelta); err != nil {
		t.Fatalf("T1.2.8: 50k normalization exceeded D5 budget vs T0.6.2_SARIFReport50k: %v (candidate=%+v)", err, cand)
	}
	textMemBase := textBase
	textMemBase.MedianNsPerOp = 0 // Wall-clock ns/op is checked against sarifBase above so -race instrumentation does not skew non-race textBase ns/op
	if err := testutil.CheckPerfBudget(textMemBase, cand, testutil.DefaultPerfBudgetMaxDelta); err != nil {
		t.Fatalf("T1.2.8: 50k normalization exceeded D5 memory/alloc budget vs T0.6.2_TextReport50k: %v (candidate=%+v)", err, cand)
	}
}
