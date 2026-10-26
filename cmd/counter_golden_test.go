package cmd

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"talaria/core"
	"talaria/internal/testutil"
	"talaria/models"
)

var summaryCountsRe = regexp.MustCompile(`Findings:\s*(\d+)\s*Critical,\s*(\d+)\s*High,\s*(\d+)\s*Medium`)

type severityTally struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
}

type sectionSeverityTally struct {
	Section  string        `json:"section"`
	CTF      severityTally `json:"ctf"`
	Audit    severityTally `json:"audit"`
}

type counterGoldenSnapshot struct {
	CounterName       string                 `json:"counter_name"`
	TotalCTF          severityTally          `json:"total_ctf"`
	TotalAudit        severityTally          `json:"total_audit"`
	RenderedCTFText   string                 `json:"rendered_ctf_text,omitempty"`
	RenderedAuditText string                 `json:"rendered_audit_text,omitempty"`
	Sections          []sectionSeverityTally `json:"sections"`
}

func isolateSingleSectionReport(full *models.ScanReport, fieldIndex int, auditMode bool) *models.ScanReport {
	isolated := &models.ScanReport{
		ScanTime:       full.ScanTime,
		TargetUser:     full.TargetUser,
		TargetScanPath: full.TargetScanPath,
		AuditMode:      auditMode,
	}
	srcVal := reflect.ValueOf(full).Elem()
	dstVal := reflect.ValueOf(isolated).Elem()
	dstVal.Field(fieldIndex).Set(srcVal.Field(fieldIndex))
	return isolated
}

func buildCmdPolicyCounterSnapshot() counterGoldenSnapshot {
	ctfReport := testutil.NewDeterministicReport()
	ctfReport.AuditMode = false
	cCrit, cHigh, cMed := countFindingsBySeverity(ctfReport)

	auditReport := testutil.NewDeterministicReport()
	auditReport.AuditMode = true
	aCrit, aHigh, aMed := countFindingsBySeverity(auditReport)

	rt := reflect.TypeOf(*ctfReport)
	var sections []sectionSeverityTally
	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		if !ft.IsExported() || ft.Type.Kind() == reflect.String || ft.Type.Kind() == reflect.Bool {
			continue
		}
		sc, sh, sm := countFindingsBySeverity(isolateSingleSectionReport(ctfReport, i, false))
		ac, ah, am := countFindingsBySeverity(isolateSingleSectionReport(auditReport, i, true))
		sections = append(sections, sectionSeverityTally{
			Section: ft.Name,
			CTF:     severityTally{Critical: sc, High: sh, Medium: sm},
			Audit:   severityTally{Critical: ac, High: ah, Medium: am},
		})
	}

	return counterGoldenSnapshot{
		CounterName: "cmd.countFindingsBySeverity",
		TotalCTF:    severityTally{Critical: cCrit, High: cHigh, Medium: cMed},
		TotalAudit:  severityTally{Critical: aCrit, High: aHigh, Medium: aMed},
		Sections:    sections,
	}
}

func runCorePrintSummary(t testing.TB, report *models.ScanReport, mode core.EngineMode) (severityTally, string) {
	t.Helper()

	prevMode := core.Config.Mode
	prevNoColor := core.Config.NoColor
	prevUI := core.Config.EnableUI
	core.Config.Mode = mode
	core.Config.NoColor = true
	core.Config.EnableUI = false
	defer func() {
		core.Config.Mode = prevMode
		core.Config.NoColor = prevNoColor
		core.Config.EnableUI = prevUI
	}()

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe failed: %v", err)
	}
	oldStdout := os.Stdout
	os.Stdout = wPipe

	core.PrintSummary(report, "10ms")

	_ = wPipe.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, rPipe)
	_ = rPipe.Close()
	out := buf.String()

	m := summaryCountsRe.FindStringSubmatch(out)
	if len(m) != 4 {
		t.Fatalf("failed to parse Findings line from PrintSummary output:\n%s", out)
	}
	var tally severityTally
	_, _ = fmt.Sscanf(m[1]+" "+m[2]+" "+m[3], "%d %d %d", &tally.Critical, &tally.High, &tally.Medium)
	return tally, out
}

func buildCoreSummaryCounterSnapshot(t testing.TB) counterGoldenSnapshot {
	t.Helper()

	base := testutil.NewDeterministicReport()
	totalCTF, txtCTF := runCorePrintSummary(t, base, core.ModeCTF)
	totalAudit, txtAudit := runCorePrintSummary(t, base, core.ModeAudit)

	rt := reflect.TypeOf(*base)
	var sections []sectionSeverityTally
	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		if !ft.IsExported() || ft.Type.Kind() == reflect.String || ft.Type.Kind() == reflect.Bool {
			continue
		}
		ctfTally, _ := runCorePrintSummary(t, isolateSingleSectionReport(base, i, false), core.ModeCTF)
		auditTally, _ := runCorePrintSummary(t, isolateSingleSectionReport(base, i, true), core.ModeAudit)
		sections = append(sections, sectionSeverityTally{
			Section: ft.Name,
			CTF:     ctfTally,
			Audit:   auditTally,
		})
	}

	return counterGoldenSnapshot{
		CounterName:       "core.PrintSummary",
		TotalCTF:          totalCTF,
		TotalAudit:        totalAudit,
		RenderedCTFText:   txtCTF,
		RenderedAuditText: txtAudit,
		Sections:          sections,
	}
}

// TestT0_2_4_SeparateLegacySeverityCounterGoldens verifies countFindingsBySeverity (cmd)
// and PrintSummary (core) counter goldens, which collapse to identical canonical D1 counts after M03 (T0.2.4).
func TestT0_2_4_SeparateLegacySeverityCounterGoldens(t *testing.T) {
	cmdSnap := buildCmdPolicyCounterSnapshot()
	coreSnap := buildCoreSummaryCounterSnapshot(t)

	cmdGolden := goldenFilePath(t, "counts_cmd_policy.golden.json")
	coreGolden := goldenFilePath(t, "counts_core_summary.golden.json")

	testutil.AssertGoldenJSON(t, cmdGolden, cmdSnap)
	testutil.AssertGoldenJSON(t, coreGolden, coreSnap)

	if cmdSnap.TotalCTF != coreSnap.TotalCTF || cmdSnap.TotalAudit != coreSnap.TotalAudit {
		t.Fatalf("T0.2.4: expected reconciled counters to agree after M03: cmd=(%v, %v) vs core=(%v, %v)",
			cmdSnap.TotalCTF, cmdSnap.TotalAudit, coreSnap.TotalCTF, coreSnap.TotalAudit)
	}

	// Verify 20x determinism of both counters (T0.2.5 extension).
	for i := 0; i < 20; i++ {
		r := testutil.NewDeterministicReport()
		c1, h1, m1 := countFindingsBySeverity(r)
		if (severityTally{c1, h1, m1}) != cmdSnap.TotalCTF {
			t.Fatalf("T0.2.5: countFindingsBySeverity drifted on iteration %d", i)
		}
		coreTally, _ := runCorePrintSummary(t, r, core.ModeCTF)
		if coreTally != coreSnap.TotalCTF {
			t.Fatalf("T0.2.5: PrintSummary counter drifted on iteration %d", i)
		}
	}
}

// TestT1_0_2_ReconciledSeverityCountersEqualAcrossCmdCoreAndModels verifies that
// cmd.countFindingsBySeverity (called by EvaluatePolicyGate), core.PrintSummary, and
// models.CountFindingsBySeverity produce identical counts across the full fixture and every section (T1.0.2).
func TestT1_0_2_ReconciledSeverityCountersEqualAcrossCmdCoreAndModels(t *testing.T) {
	cmdSnap := buildCmdPolicyCounterSnapshot()
	coreSnap := buildCoreSummaryCounterSnapshot(t)

	if cmdSnap.TotalCTF != (severityTally{101, 76, 3}) || cmdSnap.TotalAudit != (severityTally{100, 76, 3}) {
		t.Fatalf("T1.0.2: unexpected canonical totals: CTF=%+v Audit=%+v", cmdSnap.TotalCTF, cmdSnap.TotalAudit)
	}
	if !reflect.DeepEqual(cmdSnap.Sections, coreSnap.Sections) {
		t.Fatalf("T1.0.2: cmd vs core section tallies differ after M03 reconciliation")
	}

	ctfReport := testutil.NewDeterministicReport()
	ctfReport.AuditMode = false
	mC, mH, mM := models.CountFindingsBySeverity(ctfReport)
	if (severityTally{mC, mH, mM}) != cmdSnap.TotalCTF {
		t.Fatalf("T1.0.2: models.CountFindingsBySeverity CTF=%d/%d/%d != %+v", mC, mH, mM, cmdSnap.TotalCTF)
	}

	auditReport := testutil.NewDeterministicReport()
	auditReport.AuditMode = true
	aC, aH, aM := models.CountFindingsBySeverity(auditReport)
	if (severityTally{aC, aH, aM}) != cmdSnap.TotalAudit {
		t.Fatalf("T1.0.2: models.CountFindingsBySeverity Audit=%d/%d/%d != %+v", aC, aH, aM, cmdSnap.TotalAudit)
	}

	// Verify EvaluatePolicy reflects the reconciled count including DockerSockets/TmpfilesD.
	onlyDocker := &models.ScanReport{}
	onlyDocker.DockerSockets = ctfReport.DockerSockets
	failed, msg := EvaluatePolicy(onlyDocker, "critical")
	if !failed || !strings.Contains(msg, "2 CRITICAL findings detected (threshold: CRITICAL)") {
		t.Fatalf("T1.0.2: expected EvaluatePolicy to fail on DockerSockets CRITICAL findings, got failed=%v msg=%q", failed, msg)
	}
}

// TestT1_0_10_ChangelogDocumentsEveryReconciledSectionDelta verifies that CHANGELOG.md
// explicitly documents the M03.3 behavior change and lists every section whose count changed
// vs. legacy cmd and legacy core (T1.0.10).
func TestT1_0_10_ChangelogDocumentsEveryReconciledSectionDelta(t *testing.T) {
	changelogPath := filepath.Join(testutil.RepoRoot(t), "CHANGELOG.md")
	raw, err := os.ReadFile(changelogPath)
	if err != nil {
		t.Fatalf("T1.0.10: failed to read CHANGELOG.md: %v", err)
	}
	txt := string(raw)
	requiredTokens := []string{
		"M03.3", "behavior change",
		"DockerSockets", "TmpfilesD",
		"Secrets", "SudoPrivileges", "SudoTokens", "Writeable",
		"Vulnerabilities", "FilePermissions", "KernelConfig",
		"101/76/3", "100/76/3",
	}
	for _, tok := range requiredTokens {
		if !strings.Contains(txt, tok) {
			t.Errorf("T1.0.10: CHANGELOG.md is missing required M03.3 delta token %q", tok)
		}
	}
}

