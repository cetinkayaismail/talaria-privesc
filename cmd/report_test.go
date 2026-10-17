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

func TestEvaluatePolicy(t *testing.T) {
	reportWithCritical := &models.ScanReport{
		SUID: []scanners.SUIDResult{
			{Path: "/usr/bin/bash", IsDangerous: true},
		},
	}

	reportWithHigh := &models.ScanReport{
		Writeable: []scanners.WriteableResult{
			{Path: "/etc/cron.daily/job", IsDangerous: true, RiskLevel: "HIGH"},
		},
	}

	reportClean := &models.ScanReport{}

	// Test 1: Critical threshold against critical finding -> should fail (violation)
	failed, msg := EvaluatePolicy(reportWithCritical, "CRITICAL")
	if !failed {
		t.Fatalf("Expected policy failure on CRITICAL finding, got passed (%s)", msg)
	}

	// Test 2: Critical threshold against clean report -> should pass
	failed, _ = EvaluatePolicy(reportClean, "CRITICAL")
	if failed {
		t.Fatalf("Expected policy pass on clean report, got failure")
	}

	// Test 3: Critical threshold against HIGH only finding -> should pass
	failed, _ = EvaluatePolicy(reportWithHigh, "CRITICAL")
	if failed {
		t.Fatalf("Expected policy pass for --fail-on=CRITICAL with only HIGH findings")
	}

	// Test 4: High threshold against HIGH finding -> should fail
	failed, _ = EvaluatePolicy(reportWithHigh, "HIGH")
	if !failed {
		t.Fatalf("Expected policy failure for --fail-on=HIGH with HIGH finding")
	}
}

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

func TestEvaluatePolicyKernelVulnerabilityInAuditMode(t *testing.T) {
	// In audit mode (default CI/CD), kernel findings are advisory and must NOT trigger CRITICAL gate
	reportAudit := &models.ScanReport{
		AuditMode: true,
		Vulnerabilities: []scanners.VersionInfo{
			{
				Software:    "Kernel",
				Version:     "5.10.0-generic",
				IsDangerous: true,
				Vulnerabilities: []scanners.KernelVulnerability{
					{
						CVE:         "CVE-2022-0847",
						Name:        "Dirty Pipe",
						IsCritical:  true,
						Confidence:  "advisory_unverified",
						Severity:    "INFO",
						ExploitHint: "./dirtypipe",
					},
				},
			},
		},
	}

	failedAudit, msgAudit := EvaluatePolicy(reportAudit, "CRITICAL")
	if failedAudit {
		t.Fatalf("Expected policy PASS in audit mode for kernel finding, got failure: %s", msgAudit)
	}

	// In offensive / CTF mode (AuditMode: false), critical kernel finding counts towards policy gate
	reportCTF := &models.ScanReport{
		AuditMode: false,
		Vulnerabilities: []scanners.VersionInfo{
			{
				Software:    "Kernel",
				Version:     "5.10.0-generic",
				IsDangerous: true,
				Vulnerabilities: []scanners.KernelVulnerability{
					{
						CVE:         "CVE-2022-0847",
						Name:        "Dirty Pipe",
						IsCritical:  true,
						ExploitHint: "./dirtypipe",
					},
				},
			},
		},
	}

	failedCTF, _ := EvaluatePolicy(reportCTF, "CRITICAL")
	if !failedCTF {
		t.Fatalf("Expected policy FAIL in CTF mode for critical kernel finding")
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
		_, _, _ = countFindingsBySeverity(r)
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

