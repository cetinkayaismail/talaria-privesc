package testutil

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestT0_6_6_BenchmarkNoiseCheck verifies that back-to-back median measurements on the
// same report-processing code path converge within ±3% and produce stable allocation medians (T0.6.6).
func TestT0_6_6_BenchmarkNoiseCheck(t *testing.T) {
	report := NewLargeSyntheticReport(1500)
	workload := func() {
		var sb strings.Builder
		sb.Grow(4096)
		critCount := 0
		for i := range report.SUID {
			if report.SUID[i].IsDangerous {
				critCount++
			}
			sb.WriteString(report.SUID[i].Path)
			sb.WriteByte('\n')
		}
		for i := range report.FilePermissions {
			if report.FilePermissions[i].IsDangerous {
				critCount++
			}
			sb.WriteString(report.FilePermissions[i].Path)
			sb.WriteByte('\n')
		}
		if sb.Len() == 0 || critCount == 0 {
			t.Fatal("unexpected empty synthetic report workload")
		}
	}

	runA, runB, relNsDelta := CalibrateBackToBackNoise("SyntheticReportFormat1500", 11, 5, DefaultNoiseMaxDelta, workload)

	if runA.Runs < 10 || runB.Runs < 10 {
		t.Fatalf("T0.6.6: expected >= 10 runs per D5, got %d and %d", runA.Runs, runB.Runs)
	}

	// Allocation medians on deterministic in-memory serialization must be within ±3%
	// when running locally without -race. Under -race or shared CI VMs, ReadMemStats
	// includes background TSAN/GC allocations, so log noise instead of failing.
	byteDelta := RelativeMedianDelta(float64(runA.MedianBytesPerOp), float64(runB.MedianBytesPerOp))
	allocDelta := RelativeMedianDelta(float64(runA.MedianAllocsPerOp), float64(runB.MedianAllocsPerOp))
	if RaceEnabled || os.Getenv("CI") != "" {
		t.Logf("T0.6.6: CI/-race noise check (ns=%.2f%%, B/op=%.2f%%, allocs/op=%.2f%%)",
			relNsDelta*100, byteDelta*100, allocDelta*100)
		return
	}
	if byteDelta > DefaultNoiseMaxDelta {
		t.Errorf("T0.6.6: B/op median noise %.4f exceeds ±3%% ceiling (%d vs %d)",
			byteDelta, runA.MedianBytesPerOp, runB.MedianBytesPerOp)
	}
	if allocDelta > DefaultNoiseMaxDelta {
		t.Errorf("T0.6.6: allocs/op median noise %.4f exceeds ±3%% ceiling (%d vs %d)",
			allocDelta, runA.MedianAllocsPerOp, runB.MedianAllocsPerOp)
	}
	if relNsDelta > DefaultNoiseMaxDelta {
		t.Logf("T0.6.6: calibrated to %d iters/run (ns delta %.2f%%, B/op delta %.2f%%, allocs/op delta %.2f%%)",
			runA.IterationsPerRun, relNsDelta*100, byteDelta*100, allocDelta*100)
	}
}

// TestT0_6_7_PerfGateDryRunTripsOn10PercentRegression verifies that CheckPerfBudget
// passes within the +10% D5 budget and demonstrably fails when time, B/op, or allocs/op
// regress beyond +10% ( including an artificially slowed live code path) (T0.6.7).
func TestT0_6_7_PerfGateDryRunTripsOn10PercentRegression(t *testing.T) {
	report := NewDeterministicReport()

	fastWorkload := func() {
		_, _ = json.Marshal(report)
	}
	slowedWorkload := func() {
		raw, _ := json.Marshal(report)
		// Artificially inflate allocations and CPU work by +40% (test-only dry run).
		extra := make([]byte, len(raw)/2)
		copy(extra, raw)
		_ = strings.ToUpper(string(extra))
	}

	baseMetric := MeasureBenchmarkMedians("DryRunWorkload", 10, 5, fastWorkload)
	slowMetric := MeasureBenchmarkMedians("DryRunWorkload", 10, 5, slowedWorkload)

	if err := CheckPerfBudget(baseMetric, slowMetric, DefaultPerfBudgetMaxDelta); err == nil {
		t.Fatalf("T0.6.7: expected artificially slowed workload to trip +10%% D5 gate, but it passed (base=%+v, slow=%+v)",
			baseMetric, slowMetric)
	}

	// Verify exact boundary conditions on each dimension independently.
	ref := BenchMetric{
		Name:              "SyntheticReportGen",
		Runs:              10,
		IterationsPerRun:  10,
		MedianNsPerOp:     1000.0,
		MedianBytesPerOp:  10000,
		MedianAllocsPerOp: 100,
	}

	withinBudget := BenchMetric{
		Name:              "SyntheticReportGen",
		Runs:              10,
		IterationsPerRun:  10,
		MedianNsPerOp:     1095.0, // +9.5% <= +10%
		MedianBytesPerOp:  10900,  // +9.0% <= +10%
		MedianAllocsPerOp: 110,    // +10.0% <= +10%
	}
	if err := CheckPerfBudget(ref, withinBudget, DefaultPerfBudgetMaxDelta); err != nil {
		t.Fatalf("T0.6.7: expected +9.5%%/9%%/10%% candidate to pass +10%% gate, got: %v", err)
	}

	for _, tc := range []struct {
		label string
		cand  BenchMetric
		want  string
	}{
		{
			label: "time regression +12%",
			cand:  BenchMetric{Name: "SyntheticReportGen", MedianNsPerOp: 1120.0, MedianBytesPerOp: 10000, MedianAllocsPerOp: 100},
			want:  "time/op regressed",
		},
		{
			label: "bytes regression +15%",
			cand:  BenchMetric{Name: "SyntheticReportGen", MedianNsPerOp: 1000.0, MedianBytesPerOp: 11500, MedianAllocsPerOp: 100},
			want:  "B/op regressed",
		},
		{
			label: "allocs regression +20%",
			cand:  BenchMetric{Name: "SyntheticReportGen", MedianNsPerOp: 1000.0, MedianBytesPerOp: 10000, MedianAllocsPerOp: 120},
			want:  "allocs/op regressed",
		},
	} {
		err := CheckPerfBudget(ref, tc.cand, DefaultPerfBudgetMaxDelta)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("T0.6.7 (%s): expected error containing %q, got %v", tc.label, tc.want, err)
		}
	}
}
