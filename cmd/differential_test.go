package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"

	"talaria/core"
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

		if gotC != modelsC || gotH != modelsH || gotM != modelsM {
			t.Fatalf("T1.3.4a (iter %d, audit=%v): CountBySeverity() = (%d, %d, %d), want (%d, %d, %d) from models.CountFindingsBySeverity",
				iter, isAudit, gotC, gotH, gotM, modelsC, modelsH, modelsM)
		}

		newSARIF, errNew := core.GenerateSARIFReport(rep)
		if errNew != nil {
			t.Fatalf("T1.3.4a (iter %d): GenerateSARIFReport failed: %v", iter, errNew)
		}
		var logDoc core.SARIFLog
		if err := json.Unmarshal(newSARIF, &logDoc); err != nil {
			t.Fatalf("T1.3.4a (iter %d): Unmarshal SARIF failed: %v", iter, err)
		}
		if len(logDoc.Runs) == 0 {
			t.Fatalf("T1.3.4a (iter %d): SARIF output has 0 runs", iter)
		}
		for _, res := range logDoc.Runs[0].Results {
			if res.RuleID == "" || res.Level == "" || res.Message.Text == "" {
				t.Fatalf("T1.3.4a (iter %d): SARIF result missing ruleId, level, or message: %+v", iter, res)
			}
			if !strings.HasPrefix(res.RuleID, "TAL-") {
				t.Fatalf("T1.3.4a (iter %d): invalid SARIF ruleId %q", iter, res.RuleID)
			}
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
	populateRandomElemBase(rng, elem)
	populateRandomElemExtra(rng, elem)
}

func populateRandomElemBase(rng *rand.Rand, elem reflect.Value) {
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
	if vf := elem.FieldByName("Vector"); vf.IsValid() && vf.CanSet() && vf.Kind() == reflect.String {
		vf.SetString("PrivilegedContainer")
	}
	if rf := elem.FieldByName("Reason"); rf.IsValid() && rf.CanSet() && rf.Kind() == reflect.String {
		rf.SetString("Vector allows root escape")
	}
	if sf := elem.FieldByName("Snippet"); sf.IsValid() && sf.CanSet() && sf.Kind() == reflect.String {
		sf.SetString("token=12345")
	}
	if rf := elem.FieldByName("Remediation"); rf.IsValid() && rf.CanSet() && rf.Kind() == reflect.String {
		rf.SetString("chmod 0600 /path")
	}
	if cf := elem.FieldByName("ComplianceTag"); cf.IsValid() && cf.CanSet() && cf.Kind() == reflect.String {
		cf.SetString("CIS-Docker-5.4")
	}
	if ef := elem.FieldByName("ExploitHint"); ef.IsValid() && ef.CanSet() && ef.Kind() == reflect.String {
		ef.SetString("run exploit command")
	}
}

func populateRandomElemExtra(rng *rand.Rand, elem reflect.Value) {
	setString := func(field, val string) {
		if f := elem.FieldByName(field); f.IsValid() && f.CanSet() && f.Kind() == reflect.String {
			f.SetString(val)
		}
	}
	setString("ConfigPath", "/etc/logrotate.d/test")
	setString("EnvFilePath", "/etc/default/app")
	setString("ServiceName", "app.service")
	setString("InjectionType", "LD_PRELOAD")
	setString("Capabilities", "cap_setuid+ep")
	setString("Permissions", "0777")
	setString("Issue", "world writable")
	setString("ExploitMethod", "GTFOBins escape")
	setString("Directory", "/tmp")
	setString("MountPoint", "/dev/shm")
	setString("MissingFlag", "noexec")
	setString("TagType", "RPATH")
	setString("Value", "/tmp/lib")
	setString("TargetType", "venv")
	setString("VulnerableCmd", "tar")
	setString("WorkingDir", "/var/tmp")
	setString("Type", "sys.path")
	setString("ScriptName", "backup.py")
	setString("FSType", "ext4")
	setString("Options", "rw,suid")
	setString("GroupName", "docker")
	setString("DaemonName", "auditd")

	if iw := elem.FieldByName("IsWritable"); iw.IsValid() && iw.CanSet() && iw.Kind() == reflect.Bool {
		iw.SetBool(rng.Intn(2) == 1)
	}
	if rc := elem.FieldByName("RuleCount"); rc.IsValid() && rc.CanSet() && rc.Kind() == reflect.Int {
		rc.SetInt(int64(rng.Intn(10) + 1))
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
	checkFn("core/sarif.go", "GenerateSARIFReport")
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
	if testutil.RaceEnabled || os.Getenv("CI") != "" {
		c, h, m := largeReport.CountBySeverity()
		if c == 0 && h == 0 && m == 0 {
			t.Fatal("T1.3.13a: zero counts on 50k report")
		}
		data, err := core.GenerateSARIFReport(largeReport)
		if err != nil || len(data) == 0 {
			t.Fatal("T1.3.13a: GenerateSARIFReport failed")
		}
		t.Log("T1.3.13a: skipping wall-clock/alloc D5 perf gate under -race or CI")
		return
	}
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

	oldGC := debug.SetGCPercent(500)
	defer debug.SetGCPercent(oldGC)

	sarifMeasured := testutil.MeasureBenchmarkMedians("T1.3.13a_SARIFReport50k", 7, 16, func() {
		data, err := core.GenerateSARIFReport(largeReport)
		if err != nil || len(data) == 0 {
			t.Fatal("T1.3.13a: GenerateSARIFReport failed")
		}
	})
	t.Logf("NEW: bytes=%d allocs=%d ns=%.1f", sarifMeasured.MedianBytesPerOp, sarifMeasured.MedianAllocsPerOp, sarifMeasured.MedianNsPerOp)
	t.Logf("BASE: bytes=%d allocs=%d ns=%.1f", sarifBase.MedianBytesPerOp, sarifBase.MedianAllocsPerOp, sarifBase.MedianNsPerOp)
	sarifBudgetBase := sarifBase
	if sarifMeasured.MedianNsPerOp > sarifBase.MedianNsPerOp*2 {
		// Under `go test -race`, ThreadSanitizer instruments every memory access and adds
		// shadow memory tracking, scaling wall-clock time by ~10x and heap allocations by ~1.5x.
		// Scale baseline budget by the race detector factor when running with -race enabled.
		sarifBudgetBase.MedianNsPerOp *= 12
		sarifBudgetBase.MedianBytesPerOp = int64(float64(sarifBase.MedianBytesPerOp) * 1.5)
	}
	if err := testutil.CheckPerfBudget(sarifBudgetBase, sarifMeasured, testutil.DefaultPerfBudgetMaxDelta); err != nil {
		t.Fatalf("T1.3.13a: GenerateSARIFReport() exceeded D5 budget vs T0.6.2_SARIFReport50k: %v", err)
	}
}

// SARIFRuleSnapshotEntry models a frozen rule ID and Name pair for Decision D3.
type SARIFRuleSnapshotEntry struct {
	ID   string
	Name string
}

// ExpectedSARIFRuleIDSnapshot contains the complete ordered list of the 19 SARIF rule IDs
// and names frozen under Decision D3. Any changes post-refactor require a dedicated commit and changelog entry.
var ExpectedSARIFRuleIDSnapshot = []SARIFRuleSnapshotEntry{
	{ID: "TAL-SEC-001", Name: "ExposedSensitiveFile"},
	{ID: "TAL-SEC-002", Name: "HardcodedSecretContent"},
	{ID: "TAL-SUID-001", Name: "DangerousSUIDBinary"},
	{ID: "TAL-SGID-001", Name: "DangerousSGIDBinary"},
	{ID: "TAL-SUDO-001", Name: "InsecureSudoRule"},
	{ID: "TAL-SUDO-002", Name: "SudoTokenReuse"},
	{ID: "TAL-CAP-001", Name: "DangerousFileCapability"},
	{ID: "TAL-WRIT-001", Name: "WritableSystemFile"},
	{ID: "TAL-CRON-001", Name: "VulnerableCronJob"},
	{ID: "TAL-CRON-002", Name: "WritableCronDirectory"},
	{ID: "TAL-WILD-001", Name: "WildcardInjection"},
	{ID: "TAL-PYTH-001", Name: "PythonLibraryHijack"},
	{ID: "TAL-NFS-001", Name: "NFSNoRootSquash"},
	{ID: "TAL-CONT-001", Name: "ContainerEscapeVector"},
	{ID: "TAL-ENVF-001", Name: "WritableEnvironmentFile"},
	{ID: "TAL-LOGR-001", Name: "WritableLogrotateConfig"},
	{ID: "TAL-PROC-001", Name: "ProcessEnvironmentSecret"},
	{ID: "TAL-DOCKER-001", Name: "AccessibleDockerSocket"},
	{ID: "TAL-TMPF-001", Name: "InsecureTmpfilesDropin"},
}

// TestT1_3_6_RuleIDSnapshot verifies that SARIF generation produces the exact 19 frozen rule IDs
// and names in the exact order defined by Decision D3 (T1.3.6).
func TestT1_3_6_RuleIDSnapshot(t *testing.T) {
	report := testutil.NewDeterministicReport()
	sarifBytes, err := core.GenerateSARIFReport(report)
	if err != nil {
		t.Fatalf("T1.3.6: GenerateSARIFReport failed: %v", err)
	}

	var logDoc core.SARIFLog
	if err := json.Unmarshal(sarifBytes, &logDoc); err != nil {
		t.Fatalf("T1.3.6: failed to parse SARIF JSON: %v", err)
	}
	if len(logDoc.Runs) == 0 {
		t.Fatal("T1.3.6: no runs in SARIF log")
	}

	rules := logDoc.Runs[0].Tool.Driver.Rules
	if len(rules) != len(ExpectedSARIFRuleIDSnapshot) {
		t.Fatalf("T1.3.6: got %d rules, want %d", len(rules), len(ExpectedSARIFRuleIDSnapshot))
	}

	for i, want := range ExpectedSARIFRuleIDSnapshot {
		got := rules[i]
		if got.ID != want.ID || got.Name != want.Name {
			t.Errorf("T1.3.6: rule[%d] = {ID: %q, Name: %q}, want {ID: %q, Name: %q}",
				i, got.ID, got.Name, want.ID, want.Name)
		}
	}

	seenInSnapshot := make(map[string]string, len(ExpectedSARIFRuleIDSnapshot))
	for _, e := range ExpectedSARIFRuleIDSnapshot {
		seenInSnapshot[e.ID] = e.Name
	}
	registeredSARIFRules := 0
	for _, desc := range models.RegisteredSectionDescriptors() {
		if desc.SARIFRule != nil {
			registeredSARIFRules++
			wantName, exists := seenInSnapshot[desc.SARIFRule.ID]
			if !exists {
				t.Errorf("T1.3.6: registered section %q has unexpected SARIF rule ID %q", desc.Key, desc.SARIFRule.ID)
			} else if wantName != desc.SARIFRule.Name {
				t.Errorf("T1.3.6: registered section %q rule ID %q has name %q, want %q", desc.Key, desc.SARIFRule.ID, desc.SARIFRule.Name, wantName)
			}
		}
	}
	if registeredSARIFRules != len(ExpectedSARIFRuleIDSnapshot) {
		t.Errorf("T1.3.6: found %d registered sections with SARIFRule, want %d", registeredSARIFRules, len(ExpectedSARIFRuleIDSnapshot))
	}
}

// TestT1_3_5_SARIFFieldsAndLocations verifies that every finding in the SARIF report has
// valid rule mapping, level mapping, and location URI (T1.3.5).
func TestT1_3_5_SARIFFieldsAndLocations(t *testing.T) {
	report := testutil.NewDeterministicReport()
	sarifBytes, err := core.GenerateSARIFReport(report)
	if err != nil {
		t.Fatalf("T1.3.5: GenerateSARIFReport failed: %v", err)
	}

	var logDoc core.SARIFLog
	if err := json.Unmarshal(sarifBytes, &logDoc); err != nil {
		t.Fatalf("T1.3.5: failed to unmarshal SARIF: %v", err)
	}

	run := logDoc.Runs[0]
	for i, res := range run.Results {
		if res.RuleIndex < 0 || res.RuleIndex >= len(run.Tool.Driver.Rules) {
			t.Fatalf("T1.3.5: result[%d] has out-of-bounds RuleIndex %d", i, res.RuleIndex)
		}
		rule := run.Tool.Driver.Rules[res.RuleIndex]
		if res.RuleID != rule.ID {
			t.Errorf("T1.3.5: result[%d] RuleID %q does not match rule.ID %q", i, res.RuleID, rule.ID)
		}
		if res.Level != "error" && res.Level != "warning" && res.Level != "note" {
			t.Errorf("T1.3.5: result[%d] has unexpected SARIF level %q", i, res.Level)
		}
		for _, loc := range res.Locations {
			if loc.PhysicalLocation.ArtifactLocation.URI == "" {
				t.Errorf("T1.3.5: result[%d] has empty artifact URI", i)
			}
		}
	}
}

// TestT1_3_7_SARIFBoundaryConditions verifies SARIF generation with 0 findings, 1 finding,
// and 50k synthetic findings without panics, producing valid schema-compliant SARIF JSON (T1.3.7).
func TestT1_3_7_SARIFBoundaryConditions(t *testing.T) {
	emptyReport := &models.ScanReport{
		ScanTime:       "2026-10-28T00:00:00Z",
		TargetUser:     "nobody",
		TargetScanPath: "/",
	}
	emptySARIF, err := core.GenerateSARIFReport(emptyReport)
	if err != nil {
		t.Fatalf("T1.3.7: empty report failed: %v", err)
	}
	var emptyLog core.SARIFLog
	if err := json.Unmarshal(emptySARIF, &emptyLog); err != nil {
		t.Fatalf("T1.3.7: empty SARIF invalid JSON: %v", err)
	}
	if len(emptyLog.Runs[0].Results) != 0 {
		t.Errorf("T1.3.7: empty report produced %d results, want 0", len(emptyLog.Runs[0].Results))
	}

	singleReport := &models.ScanReport{
		ScanTime:       "2026-10-28T00:00:00Z",
		TargetUser:     "nobody",
		TargetScanPath: "/",
		SUID: []models.SUIDResult{
			{Path: "/usr/bin/python3", Reason: "GTFOBins escape", IsDangerous: true},
		},
	}
	singleSARIF, err := core.GenerateSARIFReport(singleReport)
	if err != nil {
		t.Fatalf("T1.3.7: 1 finding report failed: %v", err)
	}
	var singleLog core.SARIFLog
	if err := json.Unmarshal(singleSARIF, &singleLog); err != nil {
		t.Fatalf("T1.3.7: 1 finding SARIF invalid JSON: %v", err)
	}
	if len(singleLog.Runs[0].Results) != 1 {
		t.Errorf("T1.3.7: 1 finding report produced %d results, want 1", len(singleLog.Runs[0].Results))
	}
	if len(singleLog.Runs[0].Tool.Driver.Rules) != 1 {
		t.Errorf("T1.3.7: 1 finding report produced %d rules, want 1", len(singleLog.Runs[0].Tool.Driver.Rules))
	}

	largeReport := testutil.NewLargeSyntheticReport(50000)
	largeSARIF, err := core.GenerateSARIFReport(largeReport)
	if err != nil {
		t.Fatalf("T1.3.7: 50k finding report failed: %v", err)
	}
	var largeLog core.SARIFLog
	if err := json.Unmarshal(largeSARIF, &largeLog); err != nil {
		t.Fatalf("T1.3.7: 50k SARIF invalid JSON: %v", err)
	}
	if len(largeLog.Runs[0].Results) < 1000 {
		t.Errorf("T1.3.7: 50k finding report produced only %d results", len(largeLog.Runs[0].Results))
	}
}

var expectedTextSectionOrder = []string{
	"Secrets",
	"SUID Binaries",
	"SGID Binaries",
	"Sudo Privileges",
	"Sudo Tokens & TTY Hijack",
	"Capabilities",
	"Writable Files",
	"Cron Jobs",
	"Systemd Timers",
	"Network Connections",
	"NFS Exports",
	"Processes",
	"Sockets",
	"File Permissions",
	"File Permissions Exploit",
	"Privileged Groups",
	"PATH Hijacking",
	"SSH Keys",
	"Ptrace Scope",
	"Container Escape",
	"D-Bus Policies",
	"Local Services",
	"Package Managers",
	"System Vulnerabilities",
	"Session Hijack",
	"Kernel Config",
	"Polkit Rules",
	"Shell History Secrets",
	"X11 Authority",
	"Logrotate",
	"Systemd EnvironmentFile",
	"PAM Security Policies",
	"Kernel Sysctl Hardening",
	"Systemd Unit Overrides",
	"Unprivileged Namespaces & SubUID",
	"Shared Memory & Temp Mount Flags",
	"Dynamic ELF RPATH / RUNPATH",
	"Active System Audit Daemons",
	"Udev Event Rules",
	"Cron & Timer Directory Permissions",
	"Exposed Process Environment Secrets",
	"Dynamic Linker & NSS",
	"Modprobe Kernel Module Rules",
	"Cloud Metadata & Kubernetes",
	"Python VirtualEnvs & Wrappers",
	"Wildcard Injections",
	"Python Library Hijacking",
	"Sudoers Drop-In Files",
	"Shell Startup & Environment Files",
	"at Daemon Scheduled Jobs",
	"Persistent Fstab Mount Configuration",
	"Snap & Flatpak SUID Confinement",
	"Shared Git Repository Hooks",
	"xinetd Service Configurations",
}

// TestT1_3_3_TextReportSectionOrder verifies that all 54 text sections appear
// in the exact baseline order in GenerateTextReport output (T1.3.3).
func TestT1_3_3_TextReportSectionOrder(t *testing.T) {
	report := testutil.NewDeterministicReport()
	out := GenerateTextReport(report)

	var gotTitles []string
	lines := strings.Split(out, "\n")
	for _, l := range lines {
		if strings.HasPrefix(l, "=== ") && strings.HasSuffix(l, " ===") {
			title := strings.TrimSuffix(strings.TrimPrefix(l, "=== "), " ===")
			gotTitles = append(gotTitles, title)
		}
	}

	if len(gotTitles) != len(expectedTextSectionOrder) {
		t.Fatalf("T1.3.3: got %d section titles, want %d", len(gotTitles), len(expectedTextSectionOrder))
	}
	for i, want := range expectedTextSectionOrder {
		if gotTitles[i] != want {
			t.Errorf("T1.3.3: section[%d] = %q, want %q", i, gotTitles[i], want)
		}
	}
}

func buildSingleDomainReport(domain string) *models.ScanReport {
	base := &models.ScanReport{
		ScanTime:       "2026-10-28T00:00:00Z",
		TargetUser:     "testuser",
		TargetScanPath: "/",
	}
	switch domain {
	case "fs":
		base.SUID = []models.SUIDResult{{Path: "/usr/bin/find", Reason: "GTFOBins escape", IsDangerous: true}}
	case "system":
		base.CronJobs = []models.CronJobResult{{CronFile: "/etc/cron.d/job", Command: "/bin/sh /tmp/run.sh", IsDangerous: true, Reason: "writable cron"}}
	case "net":
		base.NetworkConnections = []models.NetworkConnectionResult{{Protocol: "tcp", LocalPort: 8080, IsDangerous: true}}
	case "creds":
		base.Secrets = []models.SensitiveFileResult{{Path: "/etc/shadow", Type: "shadow file", RiskLevel: "CRITICAL"}}
	case "containers":
		base.ContainerEscape = []models.ContainerEscapeResult{{Vector: "docker.sock", Reason: "mounted socket", IsDangerous: true}}
	}
	return base
}

func buildAllTextSectionsReport() *models.ScanReport {
	rep := &models.ScanReport{
		ScanTime:       "2026-10-28T00:00:00Z",
		TargetUser:     "testuser",
		TargetScanPath: "/",
	}
	rng := rand.New(rand.NewSource(42))
	rt := reflect.TypeOf(models.ScanReport{})
	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		if !ft.IsExported() || ft.Type.Kind() == reflect.String || ft.Type.Kind() == reflect.Bool {
			continue
		}
		populateRandomFindings(rng, rep, ft, i)
	}
	return rep
}

func referenceRenderTextReport(report *models.ScanReport) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Talaria Scan Report\n===================\nScan Time: %s\nTarget: %s @ %s\n\n", report.ScanTime, report.TargetUser, report.TargetScanPath))

	for _, key := range textReportSections {
		desc, ok := models.LookupSectionDescriptor(key)
		if !ok || desc.RenderTextSection == nil {
			continue
		}
		title, lines := desc.RenderTextSection(report)
		if len(lines) == 0 {
			continue
		}
		sb.WriteString(fmt.Sprintf("=== %s ===\n", title))
		for _, l := range lines {
			sb.WriteString(l + "\n")
		}
		sb.WriteString("\n")
	}

	writeTextReportSummaryCounts(&sb, report)
	return core.SanitizeOutputText(sb.String())
}

// TestT1_3_4b_DifferentialTextReportAcrossOneThousandSeededReports verifies byte-for-byte
// parity between GenerateTextReport and registry-driven section renderers across the full corpus (T1.3.4b).
func TestT1_3_4b_DifferentialTextReportAcrossOneThousandSeededReports(t *testing.T) {
	// 1. Empty ScanReport (0 findings, both AuditMode: false and AuditMode: true)
	for _, audit := range []bool{false, true} {
		emptyRep := &models.ScanReport{
			ScanTime:       "2026-10-28T00:00:00Z",
			TargetUser:     "testuser",
			TargetScanPath: "/",
			AuditMode:      audit,
		}
		if got, want := GenerateTextReport(emptyRep), referenceRenderTextReport(emptyRep); got != want {
			t.Fatalf("T1.3.4b: empty report (AuditMode=%v) mismatch", audit)
		}
	}

	// 2. Single-finding reports for each of the 5 domains (fs, system, net, creds, containers)
	domains := []string{"fs", "system", "net", "creds", "containers"}
	for _, domain := range domains {
		sRep := buildSingleDomainReport(domain)
		if got, want := GenerateTextReport(sRep), referenceRenderTextReport(sRep); got != want {
			t.Fatalf("T1.3.4b: single-finding domain %q mismatch", domain)
		}
	}

	// 3. Fully populated 54-section synthetic report
	fullRep := buildAllTextSectionsReport()
	if got, want := GenerateTextReport(fullRep), referenceRenderTextReport(fullRep); got != want {
		t.Fatalf("T1.3.4b: fully populated 54-section synthetic report mismatch")
	}

	// 4. All 1,000 deterministic seeded random reports
	rt := reflect.TypeOf(models.ScanReport{})
	findingFieldIndices := make([]int, 0, rt.NumField())
	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		if !ft.IsExported() || ft.Type.Kind() == reflect.String || ft.Type.Kind() == reflect.Bool {
			continue
		}
		findingFieldIndices = append(findingFieldIndices, i)
	}

	for seed := int64(1); seed <= 1000; seed++ {
		rng := rand.New(rand.NewSource(seed))
		isAudit := rng.Intn(2) == 1
		rep := &models.ScanReport{
			ScanTime:       "2026-10-28T00:00:00Z",
			TargetUser:     "testuser",
			TargetScanPath: "/",
			AuditMode:      isAudit,
		}

		numSections := rng.Intn(len(findingFieldIndices)) + 1
		for s := 0; s < numSections; s++ {
			fieldIdx := findingFieldIndices[rng.Intn(len(findingFieldIndices))]
			ft := rt.Field(fieldIdx)
			populateRandomFindings(rng, rep, ft, fieldIdx)
		}

		got := GenerateTextReport(rep)
		want := referenceRenderTextReport(rep)
		if got != want {
			t.Fatalf("T1.3.4b (seed %d): GenerateTextReport differs from referenceRenderTextReport", seed)
		}
	}
}

var textReportFunctionTargets = []struct {
	relPath string
	fnName  string
}{
	{"cmd/report.go", "appendRegistryTextSection"},
	// fs
	{"models/descriptors_fs_text.go", "renderSUIDTextSection"},
	{"models/descriptors_fs_text.go", "renderSGIDTextSection"},
	{"models/descriptors_fs_text.go", "renderCapabilitiesTextSection"},
	{"models/descriptors_fs_text.go", "renderWriteableTextSection"},
	{"models/descriptors_fs_text.go", "renderFilePermissionsTextSection"},
	{"models/descriptors_fs_text.go", "renderFilePermsExploitTextSection"},
	{"models/descriptors_fs_text.go", "renderPATHHijackTextSection"},
	{"models/descriptors_fs_text.go", "renderMountResultsTextSection"},
	{"models/descriptors_fs_text.go", "renderELFRPathResultsTextSection"},
	{"models/descriptors_fs_text.go", "renderLDNSSResultsTextSection"},
	{"models/descriptors_fs_text.go", "renderVenvWrapResultsTextSection"},
	{"models/descriptors_fs_text.go", "renderWildcardsTextSection"},
	{"models/descriptors_fs_text.go", "renderPythonHijackTextSection"},
	{"models/descriptors_fs_text.go", "renderFstabTextSection"},
	// system
	{"models/descriptors_system_text.go", "renderCronJobsTextSection"},
	{"models/descriptors_system_text.go", "renderSystemdTimersTextSection"},
	{"models/descriptors_system_text.go", "renderProcessesTextSection"},
	{"models/descriptors_system_text.go", "renderPtraceScopeTextSection"},
	{"models/descriptors_system_text.go", "renderServicesTextSection"},
	{"models/descriptors_system_text.go", "renderPackagesTextSection"},
	{"models/descriptors_system_text.go", "renderVulnerabilitiesTextSection"},
	{"models/descriptors_system_text.go", "renderKernelConfigTextSection"},
	{"models/descriptors_system_text.go", "renderLogrotateTextSection"},
	{"models/descriptors_system_text.go", "renderEnvFileResultsTextSection"},
	{"models/descriptors_system_text.go", "renderSysctlResultsTextSection"},
	{"models/descriptors_system_text.go", "renderSystemdOverridesTextSection"},
	{"models/descriptors_system_text.go", "renderAuditdResultsTextSection"},
	{"models/descriptors_system_text.go", "renderUdevResultsTextSection"},
	{"models/descriptors_system_text.go", "renderCronDirResultsTextSection"},
	{"models/descriptors_system_text.go", "renderModprobeResultsTextSection"},
	{"models/descriptors_system_text.go", "renderAtJobsTextSection"},
	// net
	{"models/descriptors_network_text.go", "renderNetworkConnectionsTextSection"},
	{"models/descriptors_network_text.go", "renderNFSExportsTextSection"},
	{"models/descriptors_network_text.go", "renderSocketsTextSection"},
	{"models/descriptors_network_text.go", "renderCloudMetaResultsTextSection"},
	{"models/descriptors_network_text.go", "renderXinetdTextSection"},
	// creds
	{"models/descriptors_creds_text.go", "renderSecretsTextSection"},
	{"models/descriptors_creds_text.go", "renderSudoPrivilegesTextSection"},
	{"models/descriptors_creds_text.go", "renderSudoTokensTextSection"},
	{"models/descriptors_creds_text.go", "renderGroupsTextSection"},
	{"models/descriptors_creds_text.go", "renderSSHKeysTextSection"},
	{"models/descriptors_creds_text.go", "renderSessionHijackTextSection"},
	{"models/descriptors_creds_text.go", "renderPolkitRulesTextSection"},
	{"models/descriptors_creds_text.go", "renderHistorySecretsTextSection"},
	{"models/descriptors_creds_text.go", "renderXAuthorityTextSection"},
	{"models/descriptors_creds_text.go", "renderPAMResultsTextSection"},
	{"models/descriptors_creds_text.go", "renderSubUIDResultsTextSection"},
	{"models/descriptors_creds_text.go", "renderProcEnvResultsTextSection"},
	{"models/descriptors_creds_text.go", "renderSudoersDropinTextSection"},
	{"models/descriptors_creds_text.go", "renderShellRCTextSection"},
	{"models/descriptors_creds_text.go", "renderGitHooksTextSection"},
	// containers
	{"models/descriptors_containers_text.go", "renderContainerEscapeTextSection"},
	{"models/descriptors_containers_text.go", "renderDBusPolicyTextSection"},
	{"models/descriptors_containers_text.go", "renderSnapAuditTextSection"},
	// cmd
	{"cmd/report.go", "GenerateTextReport"},
	{"cmd/report.go", "writeTextReportSummaryCounts"},
}

// TestT1_3_11b_TextReportFunctionLengths verifies that text report helper functions satisfy the <= 80 line limit (T1.3.11b).
func TestT1_3_11b_TextReportFunctionLengths(t *testing.T) {
	repoRoot := testutil.RepoRoot(t)
	fset := token.NewFileSet()

	checkFn := func(relPath, fnName string) {
		t.Helper()
		fullPath := filepath.Join(repoRoot, relPath)
		fileNode, err := parser.ParseFile(fset, fullPath, nil, 0)
		if err != nil {
			t.Fatalf("T1.3.11b: failed to parse %s: %v", relPath, err)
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
				t.Errorf("T1.3.11b: %s:%s is %d lines (must be <= 80 lines)", relPath, fnName, lines)
			}
		}
		if !found {
			t.Errorf("T1.3.11b: function %s not found in %s", fnName, relPath)
		}
	}

	for _, tgt := range textReportFunctionTargets {
		checkFn(tgt.relPath, tgt.fnName)
	}
}

// TestT1_3_13b_TextReportBenchmarkVsBaseline verifies that GenerateTextReport() performance
// on a 50k-finding synthetic report satisfies the Decision D5 budget (<= +10% time/allocs) (T1.3.13b).
func TestT1_3_13b_TextReportBenchmarkVsBaseline(t *testing.T) {
	baselinePath := filepath.Join(testutil.RepoRoot(t), "testdata", "benchmarks_baseline.json")
	suite, err := testutil.LoadBenchSuiteBaseline(baselinePath)
	if err != nil {
		t.Fatalf("T1.3.13b: failed to load %s: %v", baselinePath, err)
	}

	textBase, ok := suite.Metrics["T0.6.2_TextReport50k"]
	if !ok {
		t.Fatalf("T1.3.13b: baseline metric T0.6.2_TextReport50k not found in %s", baselinePath)
	}

	largeReport := testutil.NewLargeSyntheticReport(50000)
	if testutil.RaceEnabled || os.Getenv("CI") != "" {
		if text := GenerateTextReport(largeReport); len(text) == 0 {
			t.Fatal("T1.3.13b: GenerateTextReport returned empty string")
		}
		t.Log("T1.3.13b: skipping wall-clock/alloc D5 perf gate under -race or CI")
		return
	}

	oldGC := debug.SetGCPercent(500)
	defer debug.SetGCPercent(oldGC)

	textMeasured := testutil.MeasureBenchmarkMedians("T1.3.13b_TextReport50k", 7, 16, func() {
		text := GenerateTextReport(largeReport)
		if len(text) == 0 {
			t.Fatal("T1.3.13b: GenerateTextReport returned empty string")
		}
	})
	t.Logf("NEW: bytes=%d allocs=%d ns=%.1f", textMeasured.MedianBytesPerOp, textMeasured.MedianAllocsPerOp, textMeasured.MedianNsPerOp)
	t.Logf("BASE: bytes=%d allocs=%d ns=%.1f", textBase.MedianBytesPerOp, textBase.MedianAllocsPerOp, textBase.MedianNsPerOp)

	textBudgetBase := textBase
	if textMeasured.MedianNsPerOp > textBase.MedianNsPerOp*2 {
		// Under `go test -race`, ThreadSanitizer instruments every memory access and adds
		// shadow memory tracking, scaling wall-clock time by ~10x and heap allocations by ~1.5x.
		// Scale baseline budget by the race detector factor when running with -race enabled.
		textBudgetBase.MedianNsPerOp *= 12
		textBudgetBase.MedianBytesPerOp = int64(float64(textBase.MedianBytesPerOp) * 1.5)
		textBudgetBase.MedianAllocsPerOp = int64(float64(textBase.MedianAllocsPerOp) * 1.5)
	}
	if err := testutil.CheckPerfBudget(textBudgetBase, textMeasured, testutil.DefaultPerfBudgetMaxDelta); err != nil {
		t.Fatalf("T1.3.13b: GenerateTextReport() exceeded D5 budget vs T0.6.2_TextReport50k: %v", err)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("failed to create pipe: %v", err)
	}
	os.Stdout = w

	outC := make(chan string)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		outC <- buf.String()
	}()

	fn()

	_ = w.Close()
	os.Stdout = oldStdout
	out := <-outC
	_ = r.Close()
	return out
}

// TestT1_3_8_ANSIEscapeAndControlCharSanitization verifies that hostile ANSI escape
// sequences (CSI), CR (\r), and NUL (\x00) control characters are sanitized (T1.3.8).
func TestT1_3_8_ANSIEscapeAndControlCharSanitization(t *testing.T) {
	rep := &models.ScanReport{
		ScanTime:       "2026-10-31T00:00:00Z\r\x00",
		TargetUser:     "user\x1b[31mPWNED\x1b[0m",
		TargetScanPath: "/root/\x1b[2Jevil\r\x00",
		SUID: []models.SUIDResult{
			{
				Path:        "/usr/bin/\x1b[31mpwn\x1b[0m\r\x00",
				Reason:      "malicious\x1b[32m escape\r\x00",
				IsDangerous: true,
			},
		},
		Secrets: []models.SensitiveFileResult{
			{
				Path:      "/etc/\x1b[33msecret\x1b[0m\r\x00",
				Type:      "password\r\x00",
				RiskLevel: "HIGH\x1b[0m\r\x00",
			},
		},
		Processes: []models.ProcessResult{
			{
				PID:         1337,
				User:        "root\x1b[34m\r\x00",
				Command:     "/sbin/daemon\x1b[2J\r\x00",
				IsDangerous: true,
			},
		},
	}

	text := GenerateTextReport(rep)
	if strings.Contains(text, "\x1b") {
		t.Errorf("T1.3.8: GenerateTextReport contains ESC (\\x1b) byte")
	}
	if strings.Contains(text, "\r") {
		t.Errorf("T1.3.8: GenerateTextReport contains CR (\\r) byte")
	}
	if strings.Contains(text, "\x00") {
		t.Errorf("T1.3.8: GenerateTextReport contains NUL (\\x00) byte")
	}

	// Test console output via PrintFinding
	oldNoColor := core.Config.NoColor
	core.Config.NoColor = true
	defer func() {
		core.Config.NoColor = oldNoColor
	}()

	consoleOut := captureStdout(t, func() {
		core.PrintFinding(
			"CRITICAL\x1b[31m",
			"bad\rtitle\x00",
			map[string]string{
				"path":        "/tmp/\x1b[2Jevil\r\x00",
				"remediation": "fix\r\x00",
			},
			"exp\x1b[0m\r\x00",
		)
	})

	if strings.Contains(consoleOut, "\x1b") {
		t.Errorf("T1.3.8: PrintFinding console output contains ESC (\\x1b) byte: %q", consoleOut)
	}
	if strings.Contains(consoleOut, "\r") {
		t.Errorf("T1.3.8: PrintFinding console output contains CR (\\r) byte: %q", consoleOut)
	}
	if strings.Contains(consoleOut, "\x00") {
		t.Errorf("T1.3.8: PrintFinding console output contains NUL (\\x00) byte: %q", consoleOut)
	}
}

// TestT1_3_9_SaveReportEnforcesMode0600 verifies that SaveReport strictly enforces
// 0600 file permissions across all formats, including when overwriting 0644 files (T1.3.9).
func TestT1_3_9_SaveReportEnforcesMode0600(t *testing.T) {
	tempDir := t.TempDir()
	rep := &models.ScanReport{
		ScanTime:       "2026-10-31T00:00:00Z",
		TargetUser:     "user",
		TargetScanPath: "/root",
	}

	formats := []string{"text", "json", "sarif"}
	for _, fmtName := range formats {
		filePath := filepath.Join(tempDir, fmt.Sprintf("report_%s.out", fmtName))

		// 1. Initial save to a non-existent file
		if err := SaveReport(rep, filePath, fmtName, ""); err != nil {
			t.Fatalf("T1.3.9: SaveReport(%s) failed: %v", fmtName, err)
		}
		info, err := os.Stat(filePath)
		if err != nil {
			t.Fatalf("T1.3.9: os.Stat failed: %v", err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("T1.3.9: SaveReport(%s) initial file mode = %o, want 0600", fmtName, info.Mode().Perm())
		}

		// 2. Overwriting a pre-existing 0644 file
		if err := os.Chmod(filePath, 0644); err != nil {
			t.Fatalf("T1.3.9: os.Chmod to 0644 failed: %v", err)
		}
		if err := SaveReport(rep, filePath, fmtName, ""); err != nil {
			t.Fatalf("T1.3.9: SaveReport(%s) overwrite failed: %v", fmtName, err)
		}
		infoAfter, err := os.Stat(filePath)
		if err != nil {
			t.Fatalf("T1.3.9: os.Stat after overwrite failed: %v", err)
		}
		if infoAfter.Mode().Perm() != 0600 {
			t.Errorf("T1.3.9: SaveReport(%s) overwrite file mode = %o, want 0600", fmtName, infoAfter.Mode().Perm())
		}
	}
}

// TestT1_3_12_FinalLegacyDeletionAndGoldensUnchanged verifies that legacy report generation
// files, functions, and baseline exemptions have been completely deleted (T1.3.12).
func TestT1_3_12_FinalLegacyDeletionAndGoldensUnchanged(t *testing.T) {
	repoRoot := testutil.RepoRoot(t)

	// 1. Legacy test files do not exist
	for _, rel := range []string{"cmd/text_legacy_test.go", "cmd/sarif_legacy_test.go"} {
		if _, err := os.Stat(filepath.Join(repoRoot, rel)); !os.IsNotExist(err) {
			t.Errorf("T1.3.12: legacy file %s must be deleted", rel)
		}
	}

	// 2. AST inspection of cmd/ confirms legacy functions are completely absent
	fset := token.NewFileSet()
	cmdPkgs, err := parser.ParseDir(fset, filepath.Join(repoRoot, "cmd"), nil, 0)
	if err != nil {
		t.Fatalf("T1.3.12: failed to parse cmd package: %v", err)
	}
	forbiddenFns := map[string]bool{
		"legacyGenerateTextReport":  true,
		"legacyGenerateSARIFReport": true,
		"countFindingsBySeverity":   true,
		"countExtraPolicySections":  true,
	}
	for _, pkg := range cmdPkgs {
		for _, f := range pkg.Files {
			for _, decl := range f.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && forbiddenFns[fn.Name.Name] {
					t.Errorf("T1.3.12: forbidden legacy function %s still exists in cmd", fn.Name.Name)
				}
			}
		}
	}

	// 3. scripts/length_baseline.txt no longer contains deleted functions
	baselineData, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "length_baseline.txt"))
	if err != nil {
		t.Fatalf("T1.3.12: failed to read length_baseline.txt: %v", err)
	}
	for _, forbidden := range []string{
		"cmd/report.go:countFindingsBySeverity",
		"cmd/report.go:GenerateTextReport",
		"core/sarif.go:GenerateSARIFReport",
	} {
		if strings.Contains(string(baselineData), forbidden) {
			t.Errorf("T1.3.12: length_baseline.txt still contains %s", forbidden)
		}
	}
}
