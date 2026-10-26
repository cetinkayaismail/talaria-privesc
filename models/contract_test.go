package models_test

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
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
		"NormalizedFinding":             true,
		"FindingField":                  true,
		"SARIFRuleMeta":                 true,
		"SectionDescriptor":             true,
		"NewNormalizedFinding":          true,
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
