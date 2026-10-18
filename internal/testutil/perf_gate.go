package testutil

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"strconv"
	"time"

	"talaria/models"
	"talaria/scanners"
)

const (
	// DefaultLargeSyntheticFindings is the 50,000-finding stress corpus size for T0.6.2.
	DefaultLargeSyntheticFindings = 50000
	// DefaultPerfBudgetMaxDelta is the D5 +10% regression ceiling for report generation.
	DefaultPerfBudgetMaxDelta = 0.10
	// DefaultNoiseMaxDelta is the T0.6.6 ±3% back-to-back median stability ceiling.
	DefaultNoiseMaxDelta = 0.03
)

// BenchMetric holds median performance measurements across repeated runs (D5).
type BenchMetric struct {
	Name              string  `json:"name"`
	Runs              int     `json:"runs"`
	IterationsPerRun  int     `json:"iterations_per_run"`
	MedianNsPerOp     float64 `json:"median_ns_per_op"`
	MedianBytesPerOp  int64   `json:"median_bytes_per_op"`
	MedianAllocsPerOp int64   `json:"median_allocs_per_op"`
}

// BenchSuiteBaseline stores the recorded T0.6.2 and T0.6.3 benchmark medians.
type BenchSuiteBaseline struct {
	GoVersion string                 `json:"go_version"`
	Metrics   map[string]BenchMetric `json:"metrics"`
}

// NewLargeSyntheticReport constructs a deterministic ScanReport with totalFindings
// distributed evenly across SUID, FilePermissions, and Secrets (T0.6.2 / R18).
func NewLargeSyntheticReport(totalFindings int) *models.ScanReport {
	if totalFindings <= 0 {
		totalFindings = DefaultLargeSyntheticFindings
	}
	suidCount := totalFindings / 3
	permCount := totalFindings / 3
	secCount := totalFindings - suidCount - permCount

	r := &models.ScanReport{
		ScanTime:        "2026-01-01T00:00:00Z",
		TargetUser:      "tester",
		TargetScanPath:  "/fixture/root",
		AuditMode:       false,
		SUID:            make([]scanners.SUIDResult, suidCount),
		FilePermissions: make([]scanners.FilePermissionResult, permCount),
		Secrets:         make([]scanners.SensitiveFileResult, secCount),
	}

	for i := 0; i < suidCount; i++ {
		idx := strconv.Itoa(i)
		r.SUID[i] = scanners.SUIDResult{
			Path:          "/usr/local/bin/synth_suid_" + idx,
			IsDangerous:   i%10 == 0,
			Reason:        "Synthetic SUID binary #" + idx,
			ExploitHint:   "/usr/local/bin/synth_suid_" + idx + " -p",
			Remediation:   "chmod u-s /usr/local/bin/synth_suid_" + idx,
			ComplianceTag: "CIS-6.1.13",
		}
	}

	for i := 0; i < permCount; i++ {
		idx := strconv.Itoa(i)
		r.FilePermissions[i] = scanners.FilePermissionResult{
			Path:            "/etc/synth_conf_" + idx + ".conf",
			Permissions:     "-rw-rw-rw-",
			CanWrite:        true,
			IsWorldWritable: true,
			IsDangerous:     true,
			Remediation:     "chmod 0644 /etc/synth_conf_" + idx + ".conf",
			ComplianceTag:   "CIS-6.1.2",
		}
	}

	for i := 0; i < secCount; i++ {
		idx := strconv.Itoa(i)
		risk := "HIGH"
		if i%5 == 0 {
			risk = "CRITICAL"
		}
		r.Secrets[i] = scanners.SensitiveFileResult{
			Path:          "/opt/app/secrets/key_" + idx + ".pem",
			Type:          "Private Key Material",
			RiskLevel:     risk,
			Remediation:   "chmod 0600 /opt/app/secrets/key_" + idx + ".pem",
			ComplianceTag: "CIS-5.2.4",
		}
	}

	return r
}

// MeasureBenchmarkMedians runs fn across `runs` independent batches (minimum 10 per D5)
// of `itersPerRun` iterations and returns the median ns/op, B/op, and allocs/op.
func MeasureBenchmarkMedians(name string, runs int, itersPerRun int, fn func()) BenchMetric {
	if runs < 10 {
		runs = 10
	}
	if itersPerRun < 1 {
		itersPerRun = 1
	}

	// Single GC + warmup before sampling so allocator and sync.Pool state are warm and steady.
	runtime.GC()
	for w := 0; w < 2; w++ {
		fn()
	}

	nsSamples := make([]float64, runs)
	byteSamples := make([]int64, runs)
	allocSamples := make([]int64, runs)

	var mBefore, mAfter runtime.MemStats
	for r := 0; r < runs; r++ {
		runtime.ReadMemStats(&mBefore)
		start := time.Now()
		for i := 0; i < itersPerRun; i++ {
			fn()
		}
		elapsed := time.Since(start)
		runtime.ReadMemStats(&mAfter)

		nsSamples[r] = float64(elapsed.Nanoseconds()) / float64(itersPerRun)
		totalBytes := mAfter.TotalAlloc - mBefore.TotalAlloc
		totalAllocs := mAfter.Mallocs - mBefore.Mallocs
		byteSamples[r] = int64(totalBytes / uint64(itersPerRun))
		allocSamples[r] = int64(totalAllocs / uint64(itersPerRun))
	}

	sort.Float64s(nsSamples)
	sort.Slice(byteSamples, func(i, j int) bool { return byteSamples[i] < byteSamples[j] })
	sort.Slice(allocSamples, func(i, j int) bool { return allocSamples[i] < allocSamples[j] })

	mid := runs / 2
	return BenchMetric{
		Name:              name,
		Runs:              runs,
		IterationsPerRun:  itersPerRun,
		MedianNsPerOp:     math.Round(nsSamples[mid]*100) / 100,
		MedianBytesPerOp:  byteSamples[mid],
		MedianAllocsPerOp: allocSamples[mid],
	}
}

// CalibrateBackToBackNoise runs MeasureBenchmarkMedians twice back-to-back,
// doubling itersPerRun if needed until the relative difference in medians is within maxRelDelta (T0.6.6).
func CalibrateBackToBackNoise(name string, runs int, initialIters int, maxRelDelta float64, fn func()) (BenchMetric, BenchMetric, float64) {
	iters := initialIters
	if iters < 1 {
		iters = 1
	}
	var runA, runB BenchMetric
	var relDiff float64
	for attempt := 0; attempt < 4; attempt++ {
		runA = MeasureBenchmarkMedians(name, runs, iters, fn)
		runB = MeasureBenchmarkMedians(name, runs, iters, fn)
		relDiff = RelativeMedianDelta(runA.MedianNsPerOp, runB.MedianNsPerOp)
		byteDiff := RelativeMedianDelta(float64(runA.MedianBytesPerOp), float64(runB.MedianBytesPerOp))
		allocDiff := RelativeMedianDelta(float64(runA.MedianAllocsPerOp), float64(runB.MedianAllocsPerOp))
		if relDiff <= maxRelDelta && byteDiff <= maxRelDelta && allocDiff <= maxRelDelta {
			return runA, runB, relDiff
		}
		iters *= 2
	}
	return runA, runB, relDiff
}

// RelativeMedianDelta returns |a - b| / max(min(a, b), 1).
func RelativeMedianDelta(a, b float64) float64 {
	denom := math.Min(a, b)
	if denom <= 0 {
		denom = 1
	}
	return math.Abs(a-b) / denom
}

// CheckPerfBudget verifies that candidate does not exceed baseline by more than maxRelDelta
// (e.g. 0.10 for +10% per Decision D5) on ns/op, B/op, or allocs/op (T0.6.7).
func CheckPerfBudget(baseline, candidate BenchMetric, maxRelDelta float64) error {
	if maxRelDelta <= 0 {
		maxRelDelta = DefaultPerfBudgetMaxDelta
	}

	if baseline.MedianNsPerOp > 0 {
		nsRatio := (candidate.MedianNsPerOp - baseline.MedianNsPerOp) / baseline.MedianNsPerOp
		if nsRatio > maxRelDelta {
			return fmt.Errorf("D5 perf gate failed for %s: time/op regressed by +%.2f%% (baseline %.1f ns/op, candidate %.1f ns/op, limit +%.1f%%)",
				baseline.Name, nsRatio*100, baseline.MedianNsPerOp, candidate.MedianNsPerOp, maxRelDelta*100)
		}
	}

	if baseline.MedianBytesPerOp > 0 {
		byteRatio := float64(candidate.MedianBytesPerOp-baseline.MedianBytesPerOp) / float64(baseline.MedianBytesPerOp)
		if byteRatio > maxRelDelta {
			return fmt.Errorf("D5 perf gate failed for %s: B/op regressed by +%.2f%% (baseline %d B/op, candidate %d B/op, limit +%.1f%%)",
				baseline.Name, byteRatio*100, baseline.MedianBytesPerOp, candidate.MedianBytesPerOp, maxRelDelta*100)
		}
	}

	if baseline.MedianAllocsPerOp > 0 {
		allocRatio := float64(candidate.MedianAllocsPerOp-baseline.MedianAllocsPerOp) / float64(baseline.MedianAllocsPerOp)
		if allocRatio > maxRelDelta {
			return fmt.Errorf("D5 perf gate failed for %s: allocs/op regressed by +%.2f%% (baseline %d allocs/op, candidate %d allocs/op, limit +%.1f%%)",
				baseline.Name, allocRatio*100, baseline.MedianAllocsPerOp, candidate.MedianAllocsPerOp, maxRelDelta*100)
		}
	}

	return nil
}

// LoadBenchSuiteBaseline loads testdata/benchmarks_baseline.json from disk.
func LoadBenchSuiteBaseline(path string) (BenchSuiteBaseline, error) {
	var suite BenchSuiteBaseline
	raw, err := os.ReadFile(path)
	if err != nil {
		return suite, err
	}
	err = json.Unmarshal(raw, &suite)
	return suite, err
}

// SaveBenchSuiteBaseline writes testdata/benchmarks_baseline.json with 0600 permissions.
func SaveBenchSuiteBaseline(path string, suite BenchSuiteBaseline) error {
	raw, err := json.MarshalIndent(suite, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0600)
}
