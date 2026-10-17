package testutil

import (
	"reflect"
	"strings"

	"talaria/models"
)

// SeverityBoundaryVariants defines the required severity edge-case strings (T0.1.5).
var SeverityBoundaryVariants = []string{
	"high",
	"HIGH (confirmed)",
	"Critical",
	"",
	"unknown",
}

// Edge-case payload constants for T0.1.4 sanitization and boundary testing.
var (
	EdgeANSI    = "\x1b[31mANSI_ESCAPE_PAYLOAD\x1b[0m"
	EdgeControl = "multi-line\npayload\twith\rcarriage-return"
	EdgeUnicode = "unicode-payload-प्रमाणीकरण-🔥-тест"
	EdgeLong10K = strings.Repeat("X", 10000)
)

// NewDeterministicReport constructs a deterministic ScanReport covering all 57 sections,
// edge-case strings (T0.1.4), and severity boundary variants (T0.1.5).
func NewDeterministicReport() *models.ScanReport {
	r := &models.ScanReport{
		ScanTime:       "2026-01-01T00:00:00Z",
		TargetUser:     "tester",
		TargetScanPath: "/tmp/talaria-fixture",
		AuditMode:      false,
	}
	populateFilesystem(r)
	populateSystem(r)
	populateNetwork(r)
	populateCredentials(r)
	populateContainers(r)
	injectEdgeCaseStrings(r)
	appendSeverityVariants(r)
	return r
}

// NewNilPtraceReport returns a deterministic report with PtraceScope set to nil (T0.1.2).
func NewNilPtraceReport() *models.ScanReport {
	r := NewDeterministicReport()
	r.PtraceScope = nil
	return r
}

// NewNilSlicesReport returns a report with metadata only and all slice fields nil (T0.1.3).
func NewNilSlicesReport() *models.ScanReport {
	return &models.ScanReport{
		ScanTime:       "2026-01-01T00:00:00Z",
		TargetUser:     "tester",
		TargetScanPath: "/tmp/talaria-fixture",
		AuditMode:      false,
	}
}

// NewEmptySlicesReport returns a report where every slice section is an allocated 0-len slice (T0.1.3).
func NewEmptySlicesReport() *models.ScanReport {
	r := NewNilSlicesReport()
	v := reflect.ValueOf(r).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() == reflect.Slice {
			f.Set(reflect.MakeSlice(f.Type(), 0, 0))
		}
	}
	return r
}

// appendSeverityVariants appends clones of element 0 with each SeverityBoundaryVariants string
// for every slice field on ScanReport whose element struct carries RiskLevel or RiskSummary (T0.1.5).
func appendSeverityVariants(r *models.ScanReport) {
	v := reflect.ValueOf(r).Elem()
	for i := 0; i < v.NumField(); i++ {
		sf := v.Field(i)
		if sf.Kind() != reflect.Slice || sf.Len() == 0 {
			continue
		}
		elemType := sf.Type().Elem()
		if elemType.Kind() != reflect.Struct {
			continue
		}
		riskField := ""
		if _, ok := elemType.FieldByName("RiskLevel"); ok {
			riskField = "RiskLevel"
		} else if _, ok := elemType.FieldByName("RiskSummary"); ok {
			riskField = "RiskSummary"
		}
		if riskField == "" {
			continue
		}
		baseElem := sf.Index(0)
		for _, variant := range SeverityBoundaryVariants {
			clone := reflect.New(elemType).Elem()
			clone.Set(baseElem)
			clone.FieldByName(riskField).SetString(variant)
			sf.Set(reflect.Append(sf, clone))
		}
	}
}
