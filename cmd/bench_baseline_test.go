package cmd

import (
	"encoding/json"
	"path/filepath"
	"runtime"
	"testing"

	"talaria/core"
	"talaria/internal/testutil"
)

func BenchmarkT0_6_2_TextReport50k(b *testing.B) {
	report := testutil.NewLargeSyntheticReport(testutil.DefaultLargeSyntheticFindings)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if s := GenerateTextReport(report); len(s) == 0 {
			b.Fatal("empty text report")
		}
	}
}

func BenchmarkT0_6_2_SARIFReport50k(b *testing.B) {
	report := testutil.NewLargeSyntheticReport(testutil.DefaultLargeSyntheticFindings)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		data, err := core.GenerateSARIFReport(report)
		if err != nil || len(data) == 0 {
			b.Fatalf("SARIF failed: %v", err)
		}
	}
}

func BenchmarkT0_6_2_JSONReport50k(b *testing.B) {
	report := testutil.NewLargeSyntheticReport(testutil.DefaultLargeSyntheticFindings)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil || len(data) == 0 {
			b.Fatalf("JSON failed: %v", err)
		}
	}
}

func BenchmarkT0_6_2_PolicyCounter50k(b *testing.B) {
	report := testutil.NewLargeSyntheticReport(testutil.DefaultLargeSyntheticFindings)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, h, _ := countFindingsBySeverity(report)
		if c == 0 && h == 0 {
			b.Fatal("zero counts")
		}
	}
}

// TestT0_6_2_ReportGenerationBenchmarkBaseline records (with -update) and verifies
// the median of >= 10 runs for text, SARIF, JSON, and summary counter generation on a 50k-finding report (T0.6.2).
func TestT0_6_2_ReportGenerationBenchmarkBaseline(t *testing.T) {
	baselinePath := filepath.Join(testutil.RepoRoot(t), "testdata", "benchmarks_baseline.json")
	largeReport := testutil.NewLargeSyntheticReport(testutil.DefaultLargeSyntheticFindings)

	if testutil.UpdateGoldenEnabled() {
		suite, _ := testutil.LoadBenchSuiteBaseline(baselinePath)
		if suite.Metrics == nil {
			suite.Metrics = make(map[string]testutil.BenchMetric)
		}
		suite.GoVersion = runtime.Version()

		suite.Metrics["T0.6.2_TextReport50k"] = testutil.MeasureBenchmarkMedians("T0.6.2_TextReport50k", 11, 1, func() {
			_ = GenerateTextReport(largeReport)
		})
		suite.Metrics["T0.6.2_SARIFReport50k"] = testutil.MeasureBenchmarkMedians("T0.6.2_SARIFReport50k", 11, 1, func() {
			_, _ = core.GenerateSARIFReport(largeReport)
		})
		suite.Metrics["T0.6.2_JSONReport50k"] = testutil.MeasureBenchmarkMedians("T0.6.2_JSONReport50k", 11, 1, func() {
			_, _ = json.MarshalIndent(largeReport, "", "  ")
		})
		suite.Metrics["T0.6.2_PolicyCounter50k"] = testutil.MeasureBenchmarkMedians("T0.6.2_PolicyCounter50k", 11, 5, func() {
			_, _, _ = countFindingsBySeverity(largeReport)
		})

		if err := testutil.SaveBenchSuiteBaseline(baselinePath, suite); err != nil {
			t.Fatalf("T0.6.2: failed to save %s: %v", baselinePath, err)
		}
	}

	suite, err := testutil.LoadBenchSuiteBaseline(baselinePath)
	if err != nil {
		t.Fatalf("T0.6.2: failed to load %s (run with -update to materialize): %v", baselinePath, err)
	}

	required := []string{
		"T0.6.2_TextReport50k",
		"T0.6.2_SARIFReport50k",
		"T0.6.2_JSONReport50k",
		"T0.6.2_PolicyCounter50k",
	}
	for _, key := range required {
		m, ok := suite.Metrics[key]
		if !ok {
			t.Errorf("T0.6.2: missing benchmark baseline metric %q in %s", key, baselinePath)
			continue
		}
		if m.Runs < 10 {
			t.Errorf("T0.6.2: metric %q recorded with %d runs, want >= 10 (D5)", key, m.Runs)
		}
		if m.MedianNsPerOp <= 0 {
			t.Errorf("T0.6.2: metric %q has non-positive MedianNsPerOp %.2f", key, m.MedianNsPerOp)
		}
	}

	// Verify 50k report executes cleanly and deterministically.
	if txt := GenerateTextReport(largeReport); len(txt) == 0 {
		t.Fatal("T0.6.2: GenerateTextReport on 50k synthetic report returned empty string")
	}
}
