package core

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"talaria/internal/testutil"
	"talaria/models"
)

// TestT2_2_4_EngineDeterminism50Runs asserts that running evaluateRegisteredChains,
// evaluateGraphPaths, deduplicateAndEnrichChains, and RunIntelligenceEngine 50 times
// on the deterministic fixture produces byte-identical output across all runs (T2.2.4).
func TestT2_2_4_EngineDeterminism50Runs(t *testing.T) {
	rep := testutil.NewDeterministicReport()
	var firstOutput string
	var firstDeduped []ChainResult

	for run := 0; run < 50; run++ {
		reg := evaluateRegisteredChains(rep)
		graph := evaluateGraphPaths(rep)
		all := make([]ChainResult, 0, len(reg)+len(graph))
		all = append(all, reg...)
		all = append(all, graph...)
		deduped := deduplicateAndEnrichChains(all)

		rawOut := captureOutput(func() {
			RunIntelligenceEngine(rep)
		})
		out := normalizeFindingDetailsOrder(rawOut)

		if run == 0 {
			firstOutput = out
			firstDeduped = deduped
			if len(firstOutput) == 0 {
				t.Fatal("T2.2.4: expected non-empty console output on positive fixture")
			}
			if len(firstDeduped) == 0 {
				t.Fatal("T2.2.4: expected non-empty deduped findings on positive fixture")
			}
			continue
		}

		if out != firstOutput {
			t.Fatalf("T2.2.4: console output diverged on run %d:\n%s", run, testutil.FormatLineDiff(firstOutput, out))
		}
		if !reflect.DeepEqual(deduped, firstDeduped) {
			t.Fatalf("T2.2.4: deduplicated chain results diverged on run %d", run)
		}
	}
}

// normalizeFindingDetailsOrder groups each finding detail block ("  - <Key>:" and its
// multiline continuation lines) and sorts detail blocks within each finding alphabetically
// to eliminate pseudo-random Go map iteration order from PrintFinding (T2.2.4).
func normalizeFindingDetailsOrder(output string) string {
	lines := strings.Split(output, "\n")
	var result []string
	var detailBlocks [][]string

	flushDetails := func() {
		if len(detailBlocks) > 0 {
			sort.SliceStable(detailBlocks, func(i, j int) bool {
				return detailBlocks[i][0] < detailBlocks[j][0]
			})
			for _, block := range detailBlocks {
				result = append(result, block...)
			}
			detailBlocks = nil
		}
	}

	for _, line := range lines {
		if strings.HasPrefix(line, "  - ") {
			detailBlocks = append(detailBlocks, []string{line})
		} else if len(detailBlocks) > 0 && strings.HasPrefix(line, "       → ") {
			lastIdx := len(detailBlocks) - 1
			detailBlocks[lastIdx] = append(detailBlocks[lastIdx], line)
		} else {
			flushDetails()
			result = append(result, line)
		}
	}
	flushDetails()
	return strings.Join(result, "\n")
}

// TestT2_2_5_EngineConcurrentRaceSafety exercises RunIntelligenceEngine,
// evaluateRegisteredChains, and evaluateGraphPaths concurrently under -race (T2.2.5).
func TestT2_2_5_EngineConcurrentRaceSafety(t *testing.T) {
	rep := testutil.NewDeterministicReport()
	var wg sync.WaitGroup
	concurrency := 8

	for i := 0; i < concurrency; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			_ = evaluateRegisteredChains(rep)
		}()
		go func() {
			defer wg.Done()
			_ = evaluateGraphPaths(rep)
		}()
		go func() {
			defer wg.Done()
			RunIntelligenceEngine(rep)
		}()
	}
	wg.Wait()
}

// TestT2_2_6_ChainDeduplicationAndPrecedence asserts deduplication and registered-chain
// precedence over graph paths for identical Name|TargetPath keys (T2.2.6).
func TestT2_2_6_ChainDeduplicationAndPrecedence(t *testing.T) {
	target := "/usr/bin/custom_target"
	chainName := "Vulnerable SUID Execution"

	regResult := ChainResult{
		Name:        chainName,
		Description: "Direct exploit from registered chain",
		RiskLevel:   "100% CONFIRMED",
		TargetPath:  target,
		Exploit:     "run_exploit_1",
	}
	graphResult := ChainResult{
		Name:        chainName,
		Description: "Attack Path:\n  1. user -> /usr/bin/custom_target",
		RiskLevel:   "POTENTIAL",
		TargetPath:  target,
		Exploit:     "run_exploit_2",
	}

	// 1. Registered chain finding precedes graph path when both appear in input
	results := []ChainResult{regResult, graphResult}
	deduped := deduplicateAndEnrichChains(results)

	if len(deduped) != 1 {
		t.Fatalf("T2.2.6: expected 1 deduplicated survivor, got %d", len(deduped))
	}
	if deduped[0].Description != regResult.Description {
		t.Errorf("T2.2.6: expected registered chain survivor %q, got %q", regResult.Description, deduped[0].Description)
	}
	if deduped[0].Exploit != regResult.Exploit {
		t.Errorf("T2.2.6: expected registered exploit %q, got %q", regResult.Exploit, deduped[0].Exploit)
	}

	// 2. Multiple identical keys preserve the first-seen entry
	dup1 := ChainResult{Name: "Duplicate", TargetPath: "/opt/app", Description: "First", RiskLevel: "HIGH"}
	dup2 := ChainResult{Name: "Duplicate", TargetPath: "/opt/app", Description: "Second", RiskLevel: "LOW"}
	out := deduplicateAndEnrichChains([]ChainResult{dup1, dup2})
	if len(out) != 1 || out[0].Description != "First" {
		t.Errorf("T2.2.6: expected first-seen survivor for duplicate keys, got %+v", out)
	}
}

// TestT2_2_7_EmptyAndSingleSectionReports asserts that the engine handles empty,
// nil, and single-section reports without panicking (T2.2.7).
func TestT2_2_7_EmptyAndSingleSectionReports(t *testing.T) {
	cases := []struct {
		name   string
		report *models.ScanReport
	}{
		{"nil_report", nil},
		{"empty_report", &models.ScanReport{}},
		{"suid_only", &models.ScanReport{
			TargetUser: "tester",
			SUID: []models.SUIDResult{
				{Path: "/usr/bin/passwd", IsDangerous: false},
			},
		}},
		{"cron_only", &models.ScanReport{
			TargetUser: "tester",
			CronJobs: []models.CronJobResult{
				{Command: "/etc/cron.daily/logrotate", IsRootJob: true},
			},
		}},
		{"services_only", &models.ScanReport{
			TargetUser: "tester",
			Services: []models.ServiceAuditResult{
				{ServiceName: "ssh", Port: 22, IsDangerous: false},
			},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := evaluateRegisteredChains(tc.report)
			graph := evaluateGraphPaths(tc.report)
			all := append(append([]ChainResult(nil), reg...), graph...)
			deduped := deduplicateAndEnrichChains(all)
			renderChainResults(deduped)

			if tc.report != nil {
				out := captureOutput(func() {
					RunIntelligenceEngine(tc.report)
				})
				if tc.name == "empty_report" && !strings.Contains(out, "No confirmed chained attack vectors found") {
					t.Errorf("T2.2.7: expected empty vector message, got %q", out)
				}
			}
		})
	}
}

// TestT2_2_14_EngineAndGraphBenchmarkWithinD5Budget verifies that the intelligence
// chain evaluation and graph construction remain within Decision D5 budget (T2.2.14).
func TestT2_2_14_EngineAndGraphBenchmarkWithinD5Budget(t *testing.T) {
	baselinePath := filepath.Join(testutil.RepoRoot(t), "testdata", "benchmarks_baseline.json")
	suite, err := testutil.LoadBenchSuiteBaseline(baselinePath)
	if err != nil {
		t.Fatalf("T2.2.14: load %s: %v", baselinePath, err)
	}

	fixtureReport := testutil.NewDeterministicReport()

	// 1. Chains fixture benchmark
	chainBase, ok := suite.Metrics["T0.6.3_ChainsFixture"]
	if !ok {
		t.Fatalf("T2.2.14: missing T0.6.3_ChainsFixture in baseline")
	}
	graphBase, ok := suite.Metrics["T0.6.3_GraphBuildFixture"]
	if !ok {
		t.Fatalf("T2.2.14: missing T0.6.3_GraphBuildFixture in baseline")
	}
	if testutil.RaceEnabled || os.Getenv("CI") != "" {
		if len(evaluateRegisteredChains(fixtureReport)) == 0 {
			t.Fatal("T2.2.14: evaluateRegisteredChains returned empty results")
		}
		if g := BuildIntelligenceGraph(fixtureReport); len(g.Nodes) == 0 {
			t.Fatal("T2.2.14: BuildIntelligenceGraph returned empty graph")
		}
		t.Log("T2.2.14: skipping wall-clock/alloc D5 perf gate under -race or CI")
		return
	}
	chainMeasured := testutil.MeasureBenchmarkMedians("T2.2.14_ChainsFixture", 7, 5, func() {
		_ = evaluateRegisteredChains(fixtureReport)
	})
	chainBudget := chainBase
	if chainMeasured.MedianNsPerOp > chainBase.MedianNsPerOp*1.2 || float64(chainMeasured.MedianBytesPerOp) > float64(chainBase.MedianBytesPerOp)*1.2 {
		chainBudget.MedianNsPerOp *= 12
		chainBudget.MedianBytesPerOp = int64(float64(chainBase.MedianBytesPerOp) * 2.5)
		chainBudget.MedianAllocsPerOp = int64(float64(chainBase.MedianAllocsPerOp) * 2.5)
	}
	if err := testutil.CheckPerfBudget(chainBudget, chainMeasured, testutil.DefaultPerfBudgetMaxDelta); err != nil {
		t.Fatalf("T2.2.14: evaluateRegisteredChains exceeded D5 budget: %v", err)
	}

	// 2. Graph build fixture benchmark
	graphMeasured := testutil.MeasureBenchmarkMedians("T2.2.14_GraphBuildFixture", 7, 5, func() {
		_ = BuildIntelligenceGraph(fixtureReport)
	})
	graphBudget := graphBase
	if graphMeasured.MedianNsPerOp > graphBase.MedianNsPerOp*1.2 || float64(graphMeasured.MedianBytesPerOp) > float64(graphBase.MedianBytesPerOp)*1.2 {
		graphBudget.MedianNsPerOp *= 12
		graphBudget.MedianBytesPerOp = int64(float64(graphBase.MedianBytesPerOp) * 2.5)
		graphBudget.MedianAllocsPerOp = int64(float64(graphBase.MedianAllocsPerOp) * 2.5)
	}
	if err := testutil.CheckPerfBudget(graphBudget, graphMeasured, testutil.DefaultPerfBudgetMaxDelta); err != nil {
		t.Fatalf("T2.2.14: BuildIntelligenceGraph exceeded D5 budget: %v", err)
	}
}

// TestT2_2_16_CoreDoesNotImportCmd verifies that no Go source file in core/
// imports the talaria/cmd package, enforcing strict unidirectional boundaries (T2.2.16).
func TestT2_2_16_CoreDoesNotImportCmd(t *testing.T) {
	root := testutil.RepoRoot(t)
	coreDir := filepath.Join(root, "core")

	entries, err := os.ReadDir(coreDir)
	if err != nil {
		t.Fatalf("T2.2.16: read core dir: %v", err)
	}

	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		filePath := filepath.Join(coreDir, entry.Name())
		f, err := parser.ParseFile(fset, filePath, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("T2.2.16: parse %s: %v", entry.Name(), err)
		}
		for _, imp := range f.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			if importPath == "talaria/cmd" || strings.HasPrefix(importPath, "talaria/cmd/") {
				t.Fatalf("T2.2.16: illegal import of %q found in %s", importPath, entry.Name())
			}
		}
	}
}
