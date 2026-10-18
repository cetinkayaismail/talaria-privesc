package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"talaria/core"
	"talaria/internal/testutil"
)

func goldenFilePath(t testing.TB, name string) string {
	t.Helper()
	return filepath.Join(testutil.RepoRoot(t), "testdata", "golden", name)
}

// TestT0_2_1_GoldenJSONReport verifies that JSON serialization of the deterministic
// 57-section ScanReport fixture is byte-identical to the committed golden file (T0.2.1).
func TestT0_2_1_GoldenJSONReport(t *testing.T) {
	report := testutil.NewDeterministicReport()

	got, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatalf("T0.2.1: json.MarshalIndent failed: %v", err)
	}

	goldenPath := goldenFilePath(t, "report.golden.json")
	testutil.AssertGoldenBytes(t, goldenPath, got)

	tmpOut := filepath.Join(t.TempDir(), "out.json")
	if err := SaveReport(report, tmpOut, "json", ""); err != nil {
		t.Fatalf("T0.2.1: SaveReport(json) failed: %v", err)
	}
	saved, err := os.ReadFile(tmpOut)
	if err != nil {
		t.Fatalf("T0.2.1: ReadFile(out.json) failed: %v", err)
	}
	if !bytes.Equal(saved, got) {
		t.Fatalf("T0.2.1: SaveReport(json) output differs from json.MarshalIndent")
	}
}

// TestT0_2_2_GoldenSARIFReportAndSchema verifies that SARIF generation from the
// deterministic fixture is byte-identical to the golden file and conforms to SARIF 2.1.0 shape (T0.2.2).
func TestT0_2_2_GoldenSARIFReportAndSchema(t *testing.T) {
	report := testutil.NewDeterministicReport()

	got, err := core.GenerateSARIFReport(report)
	if err != nil {
		t.Fatalf("T0.2.2: GenerateSARIFReport failed: %v", err)
	}

	goldenPath := goldenFilePath(t, "report.golden.sarif")
	testutil.AssertGoldenBytes(t, goldenPath, got)

	validateSARIF210Shape(t, got)
}

func validateSARIF210Shape(t *testing.T, data []byte) {
	t.Helper()

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("T0.2.2: SARIF is not valid JSON: %v", err)
	}
	for _, reqKey := range []string{"$schema", "version", "runs"} {
		if _, ok := raw[reqKey]; !ok {
			t.Errorf("T0.2.2: top-level SARIF JSON missing required key %q", reqKey)
		}
	}

	var logDoc core.SARIFLog
	if err := json.Unmarshal(data, &logDoc); err != nil {
		t.Fatalf("T0.2.2: failed to unmarshal into core.SARIFLog: %v", err)
	}
	if logDoc.Version != "2.1.0" {
		t.Errorf("T0.2.2: expected version 2.1.0, got %q", logDoc.Version)
	}
	if logDoc.Schema == "" {
		t.Error("T0.2.2: expected non-empty $schema URI")
	}
	if len(logDoc.Runs) != 1 {
		t.Fatalf("T0.2.2: expected exactly 1 SARIF run, got %d", len(logDoc.Runs))
	}

	run := logDoc.Runs[0]
	if run.Tool.Driver.Name != "Talaria" || run.Tool.Driver.Version == "" || run.Tool.Driver.InformationURI == "" {
		t.Errorf("T0.2.2: incomplete tool.driver metadata: %+v", run.Tool.Driver)
	}
	if len(run.Tool.Driver.Rules) == 0 {
		t.Fatal("T0.2.2: expected non-empty tool.driver.rules catalog")
	}
	if len(run.Results) == 0 {
		t.Fatal("T0.2.2: expected non-empty SARIF results slice")
	}

	validateSARIFRulesAndResults(t, run)
}

func validateSARIFRulesAndResults(t *testing.T, run core.SARIFRun) {
	t.Helper()

	validLevels := map[string]bool{"error": true, "warning": true, "note": true, "none": true}
	for i, rule := range run.Tool.Driver.Rules {
		if rule.ID == "" || rule.Name == "" || rule.ShortDescription.Text == "" {
			t.Errorf("T0.2.2: rule[%d] missing required id/name/shortDescription: %+v", i, rule)
		}
		if !validLevels[rule.DefaultConfiguration.Level] {
			t.Errorf("T0.2.2: rule[%d] (%s) has invalid default level %q", i, rule.ID, rule.DefaultConfiguration.Level)
		}
	}

	for i, res := range run.Results {
		if res.RuleID == "" || res.Message.Text == "" {
			t.Errorf("T0.2.2: result[%d] missing ruleId or message.text", i)
		}
		if !validLevels[res.Level] {
			t.Errorf("T0.2.2: result[%d] (%s) has invalid level %q", i, res.RuleID, res.Level)
		}
		if res.RuleIndex < 0 || res.RuleIndex >= len(run.Tool.Driver.Rules) {
			t.Fatalf("T0.2.2: result[%d] ruleIndex %d out of bounds (rules len %d)", i, res.RuleIndex, len(run.Tool.Driver.Rules))
		}
		if gotID := run.Tool.Driver.Rules[res.RuleIndex].ID; gotID != res.RuleID {
			t.Errorf("T0.2.2: result[%d] ruleIndex %d maps to %q, want %q", i, res.RuleIndex, gotID, res.RuleID)
		}
	}

	if len(run.Invocations) != 1 || !run.Invocations[0].ExecutionSuccessful {
		t.Errorf("T0.2.2: expected 1 successful invocation, got %+v", run.Invocations)
	}
	for _, prop := range []string{"criticalFindings", "highFindings", "mediumFindings", "lowFindings", "totalFindings"} {
		if _, ok := run.Invocations[0].Properties[prop]; !ok {
			t.Errorf("T0.2.2: invocation properties missing %q", prop)
		}
	}
}

// TestT0_2_3_GoldenTextReport verifies that the human-readable text report generated
// from the deterministic 57-section ScanReport fixture is byte-identical to the golden file (T0.2.3).
func TestT0_2_3_GoldenTextReport(t *testing.T) {
	report := testutil.NewDeterministicReport()
	got := []byte(GenerateTextReport(report))

	goldenPath := goldenFilePath(t, "report.golden.txt")
	testutil.AssertGoldenBytes(t, goldenPath, got)

	tmpOut := filepath.Join(t.TempDir(), "out.txt")
	if err := SaveReport(report, tmpOut, "text", ""); err != nil {
		t.Fatalf("T0.2.3: SaveReport(text) failed: %v", err)
	}
	saved, err := os.ReadFile(tmpOut)
	if err != nil {
		t.Fatalf("T0.2.3: ReadFile(out.txt) failed: %v", err)
	}
	if !bytes.Equal(saved, got) {
		t.Fatalf("T0.2.3: SaveReport(text) output differs from GenerateTextReport")
	}
}

// TestT0_2_5_ReportGeneratorsDeterministic20x runs JSON, SARIF, and text report
// generators 20 times and asserts byte-identical output across every iteration (T0.2.5).
func TestT0_2_5_ReportGeneratorsDeterministic20x(t *testing.T) {
	const iterations = 20

	baseReport := testutil.NewDeterministicReport()
	wantJSON, err := json.MarshalIndent(baseReport, "", "  ")
	if err != nil {
		t.Fatalf("T0.2.5: baseline JSON failed: %v", err)
	}
	wantSARIF, err := core.GenerateSARIFReport(baseReport)
	if err != nil {
		t.Fatalf("T0.2.5: baseline SARIF failed: %v", err)
	}
	wantText := GenerateTextReport(baseReport)

	for i := 1; i < iterations; i++ {
		r := testutil.NewDeterministicReport()

		gotJSON, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			t.Fatalf("T0.2.5 (iter %d): JSON failed: %v", i, err)
		}
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Fatalf("T0.2.5 (iter %d): JSON output drifted from baseline", i)
		}

		gotSARIF, err := core.GenerateSARIFReport(r)
		if err != nil {
			t.Fatalf("T0.2.5 (iter %d): SARIF failed: %v", i, err)
		}
		if !bytes.Equal(gotSARIF, wantSARIF) {
			t.Fatalf("T0.2.5 (iter %d): SARIF output drifted from baseline", i)
		}

		if gotText := GenerateTextReport(r); gotText != wantText {
			t.Fatalf("T0.2.5 (iter %d): text output drifted from baseline", i)
		}
	}
}
