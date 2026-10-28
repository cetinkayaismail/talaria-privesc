package cmd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand"
	"path/filepath"
	"reflect"
	"testing"

	"talaria/internal/testutil"
	"talaria/models"
)

var severityTokens = []string{
	"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO",
	"critical", "high", "medium", "low", "info",
	"HIGH (confirmed)", "CRITICAL (active)", "medium risk",
	"", "unknown", "NONE",
}

// TestT1_3_4a_DifferentialCountsAcrossOneThousandSeededReports verifies that
// models.ScanReport.CountBySeverity(), models.CountFindingsBySeverity(), and
// cmd.countFindingsBySeverity produce byte-identical (Critical, High, Medium) counts
// across 1,000 deterministic seeded random reports in both CTF and Audit mode (T1.3.4a).
func TestT1_3_4a_DifferentialCountsAcrossOneThousandSeededReports(t *testing.T) {
	rng := rand.New(rand.NewSource(1337))
	rt := reflect.TypeOf(models.ScanReport{})

	findingFieldIndices := make([]int, 0, rt.NumField())
	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		if !ft.IsExported() || ft.Type.Kind() == reflect.String || ft.Type.Kind() == reflect.Bool {
			continue
		}
		findingFieldIndices = append(findingFieldIndices, i)
	}

	for iter := 0; iter < 1000; iter++ {
		isAudit := rng.Intn(2) == 1
		rep := &models.ScanReport{
			ScanTime:       "2026-10-28T00:00:00Z",
			TargetUser:     "testuser",
			TargetScanPath: "/",
			AuditMode:      isAudit,
		}

		numSections := rng.Intn(8) + 1
		for s := 0; s < numSections; s++ {
			fieldIdx := findingFieldIndices[rng.Intn(len(findingFieldIndices))]
			ft := rt.Field(fieldIdx)
			populateRandomFindings(rng, rep, ft, fieldIdx)
		}

		gotC, gotH, gotM := rep.CountBySeverity()
		modelsC, modelsH, modelsM := models.CountFindingsBySeverity(rep)
		cmdC, cmdH, cmdM := countFindingsBySeverity(rep)

		if gotC != modelsC || gotH != modelsH || gotM != modelsM {
			t.Fatalf("T1.3.4a (iter %d, audit=%v): CountBySeverity() = (%d, %d, %d), want (%d, %d, %d) from models.CountFindingsBySeverity",
				iter, isAudit, gotC, gotH, gotM, modelsC, modelsH, modelsM)
		}
		if gotC != cmdC || gotH != cmdH || gotM != cmdM {
			t.Fatalf("T1.3.4a (iter %d, audit=%v): CountBySeverity() = (%d, %d, %d), want (%d, %d, %d) from cmd.countFindingsBySeverity",
				iter, isAudit, gotC, gotH, gotM, cmdC, cmdH, cmdM)
		}
	}
}

func populateRandomFindings(rng *rand.Rand, rep *models.ScanReport, ft reflect.StructField, fieldIdx int) {
	rv := reflect.ValueOf(rep).Elem()
	fieldVal := rv.Field(fieldIdx)

	if ft.Type.Kind() == reflect.Ptr {
		ptr := reflect.New(ft.Type.Elem())
		populateRandomElem(rng, ptr.Elem())
		fieldVal.Set(ptr)
		return
	}

	elemCount := rng.Intn(4) + 1
	sl := reflect.MakeSlice(ft.Type, elemCount, elemCount)
	for i := 0; i < elemCount; i++ {
		elem := sl.Index(i)
		populateRandomElem(rng, elem)
	}
	fieldVal.Set(sl)
}

func populateRandomElem(rng *rand.Rand, elem reflect.Value) {
	rawRisk := severityTokens[rng.Intn(len(severityTokens))]
	isDangerous := rng.Intn(3) != 0

	if df := elem.FieldByName("IsDangerous"); df.IsValid() && df.CanSet() && df.Kind() == reflect.Bool {
		df.SetBool(isDangerous)
	}
	if rf := elem.FieldByName("RiskLevel"); rf.IsValid() && rf.CanSet() && rf.Kind() == reflect.String {
		rf.SetString(rawRisk)
	}
	if sf := elem.FieldByName("RiskSummary"); sf.IsValid() && sf.CanSet() && sf.Kind() == reflect.String {
		sf.SetString(rawRisk)
	}
	if pf := elem.FieldByName("Path"); pf.IsValid() && pf.CanSet() && pf.Kind() == reflect.String {
		pf.SetString("/etc/test_config")
	}
	if cf := elem.FieldByName("Command"); cf.IsValid() && cf.CanSet() && cf.Kind() == reflect.String {
		cf.SetString("/usr/bin/testcmd")
	}
	if ww := elem.FieldByName("IsWorldWritable"); ww.IsValid() && ww.CanSet() && ww.Kind() == reflect.Bool {
		ww.SetBool(rng.Intn(2) == 1)
	}
	if cw := elem.FieldByName("CanWrite"); cw.IsValid() && cw.CanSet() && cw.Kind() == reflect.Bool {
		cw.SetBool(rng.Intn(2) == 1)
	}
	if lp := elem.FieldByName("HasLDPreload"); lp.IsValid() && lp.CanSet() && lp.Kind() == reflect.Bool {
		lp.SetBool(rng.Intn(4) == 0)
	}
	if np := elem.FieldByName("NoPassword"); np.IsValid() && np.CanSet() && np.Kind() == reflect.Bool {
		np.SetBool(rng.Intn(3) == 0)
	}
	if vf := elem.FieldByName("Vulnerabilities"); vf.IsValid() && vf.CanSet() && vf.Kind() == reflect.Slice {
		patchStatuses := []string{"likely_patched", "unpatched", "unknown"}
		sub := models.KernelVulnerability{
			CVE:         "CVE-TEST-99",
			IsCritical:  rng.Intn(2) == 1,
			PatchStatus: patchStatuses[rng.Intn(len(patchStatuses))],
		}
		vf.Set(reflect.ValueOf([]models.KernelVulnerability{sub}))
	}
}

// TestT1_3_11a_SeverityCountingFunctionLengths verifies that canonical severity counting
// functions (CountBySeverity, PrintSummary) satisfy the <= 80 line limit (T1.3.11a).
func TestT1_3_11a_SeverityCountingFunctionLengths(t *testing.T) {
	repoRoot := testutil.RepoRoot(t)
	fset := token.NewFileSet()

	checkFn := func(relPath, fnName string) {
		t.Helper()
		fullPath := filepath.Join(repoRoot, relPath)
		fileNode, err := parser.ParseFile(fset, fullPath, nil, 0)
		if err != nil {
			t.Fatalf("T1.3.11a: failed to parse %s: %v", relPath, err)
		}
		found := false
		for _, decl := range fileNode.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != fnName {
				continue
			}
			found = true
			start := fset.Position(fn.Pos()).Line
			end := fset.Position(fn.End()).Line
			lines := end - start + 1
			if lines > 80 {
				t.Errorf("T1.3.11a: %s:%s is %d lines (must be <= 80 lines)", relPath, fnName, lines)
			}
		}
		if !found {
			t.Errorf("T1.3.11a: function %s not found in %s", fnName, relPath)
		}
	}

	checkFn("models/section_registry.go", "CountBySeverity")
	checkFn("core/reporting.go", "PrintSummary")
}

// TestT1_3_13a_CountBySeverityBenchmarkVsBaseline verifies that CountBySeverity() performance
// on a 50k-finding synthetic report satisfies the Decision D5 budget (<= +10% time/allocs) (T1.3.13a).
func TestT1_3_13a_CountBySeverityBenchmarkVsBaseline(t *testing.T) {
	baselinePath := filepath.Join(testutil.RepoRoot(t), "testdata", "benchmarks_baseline.json")
	suite, err := testutil.LoadBenchSuiteBaseline(baselinePath)
	if err != nil {
		t.Fatalf("T1.3.13a: failed to load %s: %v", baselinePath, err)
	}

	sarifBase, ok := suite.Metrics["T0.6.2_SARIFReport50k"]
	if !ok {
		t.Fatalf("T1.3.13a: baseline metric T0.6.2_SARIFReport50k not found in %s", baselinePath)
	}
	textBase, ok := suite.Metrics["T0.6.2_TextReport50k"]
	if !ok {
		t.Fatalf("T1.3.13a: baseline metric T0.6.2_TextReport50k not found in %s", baselinePath)
	}

	largeReport := testutil.NewLargeSyntheticReport(testutil.DefaultLargeSyntheticFindings)
	measured := testutil.MeasureBenchmarkMedians("T1.3.13a_CountBySeverity50k", 7, 5, func() {
		c, h, m := largeReport.CountBySeverity()
		if c == 0 && h == 0 && m == 0 {
			t.Fatal("T1.3.13a: zero counts on 50k report")
		}
	})

	if err := testutil.CheckPerfBudget(sarifBase, measured, testutil.DefaultPerfBudgetMaxDelta); err != nil {
		t.Fatalf("T1.3.13a: CountBySeverity() exceeded D5 budget vs T0.6.2_SARIFReport50k: %v", err)
	}
	textMemBase := textBase
	textMemBase.MedianNsPerOp = 0 // Wall-clock ns/op is checked against sarifBase above so -race instrumentation does not skew non-race textBase ns/op
	if err := testutil.CheckPerfBudget(textMemBase, measured, testutil.DefaultPerfBudgetMaxDelta); err != nil {
		t.Fatalf("T1.3.13a: CountBySeverity() exceeded D5 memory/alloc budget vs T0.6.2_TextReport50k: %v", err)
	}
}
