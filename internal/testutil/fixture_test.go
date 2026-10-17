package testutil

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// TestT0_1_1_FixtureCoversEveryExportedScanReportField verifies that every exported
// section on ScanReport has at least one populated entry (T0.1.1).
func TestT0_1_1_FixtureCoversEveryExportedScanReportField(t *testing.T) {
	r := NewDeterministicReport()
	v := reflect.ValueOf(r).Elem()
	rt := v.Type()

	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		ft := rt.Field(i)
		if !ft.IsExported() {
			continue
		}
		switch f.Kind() {
		case reflect.Slice:
			if f.Len() == 0 {
				t.Errorf("T0.1.1: ScanReport.%s slice has 0 entries; must have >= 1", ft.Name)
			}
		case reflect.Ptr:
			if f.IsNil() {
				t.Errorf("T0.1.1: ScanReport.%s pointer is nil in populated fixture", ft.Name)
			}
		case reflect.String:
			if f.String() == "" {
				t.Errorf("T0.1.1: ScanReport.%s string is empty", ft.Name)
			}
		}
	}
}

// TestT0_1_2_NilAndPopulatedPtraceScopeVariants verifies both nil and populated PtraceScope
// variants serialize and inspect cleanly without panic (T0.1.2).
func TestT0_1_2_NilAndPopulatedPtraceScopeVariants(t *testing.T) {
	pop := NewDeterministicReport()
	if pop.PtraceScope == nil {
		t.Fatal("T0.1.2: expected populated PtraceScope to be non-nil")
	}
	if _, err := json.Marshal(pop); err != nil {
		t.Fatalf("T0.1.2: failed to marshal populated PtraceScope report: %v", err)
	}

	nilPtrace := NewNilPtraceReport()
	if nilPtrace.PtraceScope != nil {
		t.Fatal("T0.1.2: expected nil PtraceScope variant to be nil")
	}
	data, err := json.Marshal(nilPtrace)
	if err != nil {
		t.Fatalf("T0.1.2: failed to marshal nil PtraceScope report: %v", err)
	}
	if strings.Contains(string(data), `"ptrace_scope"`) {
		t.Errorf("T0.1.2: expected nil PtraceScope to be omitted from JSON")
	}
}

// TestT0_1_3_EmptySliceVsNilSliceIdenticalJSON verifies that empty non-nil slices and nil
// slices produce byte-identical JSON output due to omitempty tags (T0.1.3).
func TestT0_1_3_EmptySliceVsNilSliceIdenticalJSON(t *testing.T) {
	nilRep := NewNilSlicesReport()
	emptyRep := NewEmptySlicesReport()

	bNil, err := json.MarshalIndent(nilRep, "", "  ")
	if err != nil {
		t.Fatalf("T0.1.3: marshal nilRep failed: %v", err)
	}
	bEmpty, err := json.MarshalIndent(emptyRep, "", "  ")
	if err != nil {
		t.Fatalf("T0.1.3: marshal emptyRep failed: %v", err)
	}
	if string(bNil) != string(bEmpty) {
		t.Errorf("T0.1.3: JSON mismatch between nil slices and empty slices:\nnil:\n%s\nempty:\n%s", string(bNil), string(bEmpty))
	}
}

// TestT0_1_4_FindingStringsContainEdgeCases verifies that ANSI escapes, newlines, tabs,
// unicode, and 10k-char strings are present in the deterministic fixture (T0.1.4).
func TestT0_1_4_FindingStringsContainEdgeCases(t *testing.T) {
	r := NewDeterministicReport()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("T0.1.4: marshal failed: %v", err)
	}
	raw := string(b)

	var hasANSI, hasControl, hasUnicode, has10K bool
	for _, s := range r.Secrets {
		if strings.Contains(s.Path, "\x1b[31m") {
			hasANSI = true
		}
		if strings.Contains(s.Type, "\n") && strings.Contains(s.Type, "\t") {
			hasControl = true
		}
		if strings.Contains(s.Remediation, "प्रमाणीकरण") && strings.Contains(s.Remediation, "🔥") {
			hasUnicode = true
		}
		if len(s.Type) >= 10000 {
			has10K = true
		}
	}
	if !hasANSI || !hasControl || !hasUnicode || !has10K || len(raw) < 10000 {
		t.Errorf("T0.1.4: missing edge cases (ANSI=%v, Control=%v, Unicode=%v, 10K=%v)", hasANSI, hasControl, hasUnicode, has10K)
	}
}

// TestT0_1_5_SeverityBoundaryVariantsPresentForEveryRiskSection verifies that every risk-bearing
// section on ScanReport includes all required severity boundary strings (T0.1.5).
func TestT0_1_5_SeverityBoundaryVariantsPresentForEveryRiskSection(t *testing.T) {
	r := NewDeterministicReport()
	v := reflect.ValueOf(r).Elem()
	rt := v.Type()

	checkedSections := 0
	for i := 0; i < v.NumField(); i++ {
		sf := v.Field(i)
		ft := rt.Field(i)
		if sf.Kind() != reflect.Slice || sf.Len() == 0 {
			continue
		}
		elemType := sf.Type().Elem()
		riskField := ""
		if _, ok := elemType.FieldByName("RiskLevel"); ok {
			riskField = "RiskLevel"
		} else if _, ok := elemType.FieldByName("RiskSummary"); ok {
			riskField = "RiskSummary"
		}
		if riskField == "" {
			continue
		}
		checkedSections++
		seen := make(map[string]bool)
		for j := 0; j < sf.Len(); j++ {
			seen[sf.Index(j).FieldByName(riskField).String()] = true
		}
		for _, want := range SeverityBoundaryVariants {
			if !seen[want] {
				t.Errorf("T0.1.5: section %s missing severity boundary variant %q", ft.Name, want)
			}
		}
	}
	if checkedSections < 30 {
		t.Errorf("T0.1.5: expected >= 30 risk-bearing sections, got %d", checkedSections)
	}
}
