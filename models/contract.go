package models

// FindingField represents a single ordered key/value attribute of a normalized finding.
// Using an ordered slice of FindingField instead of map[string]string guarantees deterministic output (R3).
type FindingField struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// SARIFRuleMeta holds the frozen SARIF v2.1.0 rule catalog metadata for a section (Decision D3).
// Only the 19 existing SARIF-emitting sections populate SARIFRuleMeta during the refactor;
// the remaining 38 sections leave SARIFRule == nil so SARIF output stays 100% byte-identical.
type SARIFRuleMeta struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	ShortDescription string   `json:"short_description"`
	FullDescription  string   `json:"full_description,omitempty"`
	Tags             []string `json:"tags,omitempty"`
}

// NormalizedFinding is the reporting-only representation of a single finding item.
// Attack chains (core/intelligence.go) and the graph builder (core/graph.go) MUST NOT consume
// NormalizedFinding; they operate strictly on typed ScanReport structs (R4, T1.2.7).
type NormalizedFinding struct {
	SectionKey     string         `json:"section_key"`
	Title          string         `json:"title,omitempty"`
	Path           string         `json:"path,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	SARIFMessage   string         `json:"sarif_message,omitempty"`
	RawSeverity    string         `json:"raw_severity,omitempty"`
	Remediation    string         `json:"remediation,omitempty"`
	ComplianceTag  string         `json:"compliance_tag,omitempty"`
	ExploitHint    string         `json:"exploit_hint,omitempty"`
	Fields         []FindingField `json:"fields,omitempty"`
	SARIFRule      *SARIFRuleMeta `json:"sarif_rule,omitempty"`
	Severity       Severity       `json:"severity"`
	IsDangerous    bool           `json:"is_dangerous"`
	CountInSummary bool           `json:"count_in_summary"`
}

// NewNormalizedFinding constructs a NormalizedFinding with its Severity enum wired from rawSeverity
// via NormalizeSeverity (Decision D1) while preserving rawSeverity verbatim.
func NewNormalizedFinding(sectionKey, rawSeverity string, countInSummary bool) NormalizedFinding {
	return NormalizedFinding{
		SectionKey:     sectionKey,
		Severity:       NormalizeSeverity(rawSeverity),
		RawSeverity:    rawSeverity,
		CountInSummary: countInSummary,
	}
}

// NewNormalizedFindingWithSeverity constructs a NormalizedFinding when the canonical Severity enum
// is derived from boolean flags (e.g. IsDangerous -> SeverityCritical) alongside an optional rawSeverity string.
func NewNormalizedFindingWithSeverity(sectionKey string, sev Severity, rawSeverity string, countInSummary bool) NormalizedFinding {
	if rawSeverity == "" && sev != SeverityUnknown {
		rawSeverity = sev.String()
	}
	return NormalizedFinding{
		SectionKey:     sectionKey,
		Severity:       sev,
		RawSeverity:    rawSeverity,
		CountInSummary: countInSummary,
	}
}

// AddField appends a key/value pair to Fields in deterministic insertion order if value is non-empty.
func (f *NormalizedFinding) AddField(key, value string) {
	if value == "" {
		return
	}
	f.Fields = append(f.Fields, FindingField{Key: key, Value: value})
}

// AddFieldAlways appends a key/value pair to Fields in deterministic insertion order even if value is empty.
func (f *NormalizedFinding) AddFieldAlways(key, value string) {
	f.Fields = append(f.Fields, FindingField{Key: key, Value: value})
}

// FieldValue looks up the first FindingField matching key in deterministic insertion order.
func (f NormalizedFinding) FieldValue(key string) (string, bool) {
	for _, kv := range f.Fields {
		if kv.Key == key {
			return kv.Value, true
		}
	}
	return "", false
}

// SummaryBucket returns the canonical M03 summary counter bucket (SeverityCritical, SeverityHigh,
// or SeverityMedium) if CountInSummary is true, or SeverityUnknown if not counted.
func (f NormalizedFinding) SummaryBucket() Severity {
	if !f.CountInSummary {
		return SeverityUnknown
	}
	switch f.Severity {
	case SeverityCritical, SeverityHigh, SeverityMedium:
		return f.Severity
	default:
		return SeverityUnknown
	}
}
