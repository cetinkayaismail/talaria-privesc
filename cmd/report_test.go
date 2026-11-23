package cmd

import (
	"encoding/json"
	"os"
	"testing"

	"talaria/core"
	"talaria/internal/testutil"
	"talaria/models"
	"talaria/scanners"
)

func TestSaveReportSARIF(t *testing.T) {
	report := &models.ScanReport{
		ScanTime:       "2026-09-07T10:00:00Z",
		TargetUser:     "root",
		TargetScanPath: "/",
		AuditMode:      true,
		SUID: []scanners.SUIDResult{
			{Path: "/usr/bin/find", IsDangerous: true, Reason: "GTFOBins"},
		},
	}

	tmpFile := t.TempDir() + "/report.sarif"
	if err := SaveReport(report, tmpFile, "sarif", ""); err != nil {
		t.Fatalf("SaveReport failed with format 'sarif': %v", err)
	}

	content, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("Failed to read generated SARIF file: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal(content, &parsed); err != nil {
		t.Fatalf("Generated SARIF file is not valid JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Errorf("Expected version '2.1.0', got %v", parsed["version"])
	}
}

func TestT0_1_2_RenderNilAndPopulatedPtraceScope(t *testing.T) {
	pop := testutil.NewDeterministicReport()
	nilPtrace := testutil.NewNilPtraceReport()

	for name, r := range map[string]*models.ScanReport{"populated": pop, "nil_ptrace": nilPtrace} {
		txt := GenerateTextReport(r)
		if txt == "" {
			t.Errorf("T0.1.2 (%s): empty text report", name)
		}
		if _, err := core.GenerateSARIFReport(r); err != nil {
			t.Errorf("T0.1.2 (%s): SARIF generation failed: %v", name, err)
		}
		_, _, _ = r.CountBySeverity()
	}
}

func TestT0_1_3_RenderEmptyVsNilSlices(t *testing.T) {
	nilRep := testutil.NewNilSlicesReport()
	emptyRep := testutil.NewEmptySlicesReport()

	if GenerateTextReport(nilRep) != GenerateTextReport(emptyRep) {
		t.Errorf("T0.1.3: text report differs between nil slices and empty slices")
	}
	bNil, err1 := json.Marshal(nilRep)
	bEmpty, err2 := json.Marshal(emptyRep)
	if err1 != nil || err2 != nil || string(bNil) != string(bEmpty) {
		t.Errorf("T0.1.3: JSON differs between nil slices and empty slices")
	}
}

