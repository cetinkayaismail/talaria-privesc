package core

import (
	"path/filepath"
	"runtime"
	"testing"

	"talaria/internal/testutil"
	"talaria/models"
)

func evaluateRegisteredChains(report *models.ScanReport) int {
	total := 0
	for _, c := range registeredChains {
		res := evaluateChainDeterministic(c, report)
		for i := range res {
			enrichTriggerAndMitre(&res[i])
		}
		total += len(res)
	}
	return total
}

func BenchmarkT0_6_3_GraphBuildFixture(b *testing.B) {
	report := testutil.NewDeterministicReport()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g := BuildIntelligenceGraph(report)
		if len(g.Nodes) == 0 {
			b.Fatal("empty graph")
		}
	}
}

func BenchmarkT0_6_3_ChainsFixture(b *testing.B) {
	report := testutil.NewDeterministicReport()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if n := evaluateRegisteredChains(report); n == 0 {
			b.Fatal("zero chains")
		}
	}
}

func BenchmarkT0_6_3_GraphAndChains50k(b *testing.B) {
	report := testutil.NewLargeSyntheticReport(testutil.DefaultLargeSyntheticFindings)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g := BuildIntelligenceGraph(report)
		n := evaluateRegisteredChains(report)
		if len(g.Nodes) == 0 && n == 0 {
			b.Fatal("empty graph and chains")
		}
	}
}

// TestT0_6_3_IntelligenceAndGraphBenchmarkBaseline records (with -update) and verifies
// the median of >= 10 runs for intelligence chain evaluation and graph construction
// on both the 57-section fixture and the 50k synthetic report (T0.6.3).
func TestT0_6_3_IntelligenceAndGraphBenchmarkBaseline(t *testing.T) {
	baselinePath := filepath.Join(testutil.RepoRoot(t), "testdata", "benchmarks_baseline.json")
	fixtureReport := testutil.NewDeterministicReport()
	largeReport := testutil.NewLargeSyntheticReport(testutil.DefaultLargeSyntheticFindings)

	if testutil.UpdateGoldenEnabled() {
		suite, _ := testutil.LoadBenchSuiteBaseline(baselinePath)
		if suite.Metrics == nil {
			suite.Metrics = make(map[string]testutil.BenchMetric)
		}
		suite.GoVersion = runtime.Version()

		suite.Metrics["T0.6.3_GraphBuildFixture"] = testutil.MeasureBenchmarkMedians("T0.6.3_GraphBuildFixture", 11, 5, func() {
			_ = BuildIntelligenceGraph(fixtureReport)
		})
		suite.Metrics["T0.6.3_ChainsFixture"] = testutil.MeasureBenchmarkMedians("T0.6.3_ChainsFixture", 11, 5, func() {
			_ = evaluateRegisteredChains(fixtureReport)
		})
		suite.Metrics["T0.6.3_GraphAndChains50k"] = testutil.MeasureBenchmarkMedians("T0.6.3_GraphAndChains50k", 11, 1, func() {
			_ = BuildIntelligenceGraph(largeReport)
			_ = evaluateRegisteredChains(largeReport)
		})

		if err := testutil.SaveBenchSuiteBaseline(baselinePath, suite); err != nil {
			t.Fatalf("T0.6.3: failed to save %s: %v", baselinePath, err)
		}
	}

	suite, err := testutil.LoadBenchSuiteBaseline(baselinePath)
	if err != nil {
		t.Fatalf("T0.6.3: failed to load %s (run with -update to materialize): %v", baselinePath, err)
	}

	required := []string{
		"T0.6.3_GraphBuildFixture",
		"T0.6.3_ChainsFixture",
		"T0.6.3_GraphAndChains50k",
	}
	for _, key := range required {
		m, ok := suite.Metrics[key]
		if !ok {
			t.Errorf("T0.6.3: missing benchmark baseline metric %q in %s", key, baselinePath)
			continue
		}
		if m.Runs < 10 {
			t.Errorf("T0.6.3: metric %q recorded with %d runs, want >= 10 (D5)", key, m.Runs)
		}
		if m.MedianNsPerOp <= 0 {
			t.Errorf("T0.6.3: metric %q has non-positive MedianNsPerOp %.2f", key, m.MedianNsPerOp)
		}
	}
}
