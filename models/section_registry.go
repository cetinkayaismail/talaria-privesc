package models

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
)

// SectionDescriptor defines the self-registering reporting metadata and extractors for one
// ScanReport section (or a synthetic test section). Each domain registers its descriptors
// alongside its finding structs so no central 57-way switch is needed (R5).
type SectionDescriptor struct {
	Key               string
	Domain            string
	Title             string
	SARIFRule         *SARIFRuleMeta // Non-nil only for the 19 D3 SARIF sections; nil for the other 38.
	Extract           func(r *ScanReport) []NormalizedFinding
	ExtractSARIF      func(r *ScanReport, emit func(f *NormalizedFinding)) // Optional streaming zero-alloc SARIF extractor
	RenderText        func(r *ScanReport, findings []NormalizedFinding) string
	RenderTextSection func(r *ScanReport) (title string, lines []string)
}

var (
	sectionRegistryMu      sync.RWMutex
	sectionDescriptors     []SectionDescriptor
	sectionDescriptorIndex = make(map[string]int)
	textSectionRenderers   = make(map[string]func(r *ScanReport) (title string, lines []string))
	scalarReportFields     = map[string]bool{
		"ScanTime":       true,
		"TargetUser":     true,
		"TargetScanPath": true,
		"AuditMode":      true,
	}
)

// RegisterTextSectionRenderer associates a RenderTextSection hook with a section key.
func RegisterTextSectionRenderer(key string, fn func(r *ScanReport) (title string, lines []string)) {
	sectionRegistryMu.Lock()
	defer sectionRegistryMu.Unlock()

	textSectionRenderers[key] = fn
	if idx, exists := sectionDescriptorIndex[key]; exists {
		sectionDescriptors[idx].RenderTextSection = fn
	}
}

// RegisterSectionDescriptor registers or updates a SectionDescriptor in deterministic order.
func RegisterSectionDescriptor(desc SectionDescriptor) {
	if desc.Key == "" {
		panic("models.RegisterSectionDescriptor: empty SectionDescriptor.Key")
	}
	if desc.Extract == nil {
		panic("models.RegisterSectionDescriptor: nil SectionDescriptor.Extract for " + desc.Key)
	}
	sectionRegistryMu.Lock()
	defer sectionRegistryMu.Unlock()

	if desc.RenderTextSection == nil {
		desc.RenderTextSection = textSectionRenderers[desc.Key]
	}

	if idx, exists := sectionDescriptorIndex[desc.Key]; exists {
		if desc.RenderTextSection == nil && sectionDescriptors[idx].RenderTextSection != nil {
			desc.RenderTextSection = sectionDescriptors[idx].RenderTextSection
		}
		sectionDescriptors[idx] = desc
		return
	}
	sectionDescriptorIndex[desc.Key] = len(sectionDescriptors)
	sectionDescriptors = append(sectionDescriptors, desc)
}

// UnregisterSectionDescriptor removes a section descriptor by key (used by tests for synthetic sections).
func UnregisterSectionDescriptor(key string) bool {
	sectionRegistryMu.Lock()
	defer sectionRegistryMu.Unlock()

	idx, exists := sectionDescriptorIndex[key]
	if !exists {
		return false
	}
	sectionDescriptors = append(sectionDescriptors[:idx], sectionDescriptors[idx+1:]...)
	delete(sectionDescriptorIndex, key)
	for i := idx; i < len(sectionDescriptors); i++ {
		sectionDescriptorIndex[sectionDescriptors[i].Key] = i
	}
	return true
}

// LookupSectionDescriptor returns the registered SectionDescriptor for key, if present.
func LookupSectionDescriptor(key string) (SectionDescriptor, bool) {
	sectionRegistryMu.RLock()
	defer sectionRegistryMu.RUnlock()

	idx, exists := sectionDescriptorIndex[key]
	if !exists {
		return SectionDescriptor{}, false
	}
	desc := sectionDescriptors[idx]
	if desc.RenderTextSection == nil {
		desc.RenderTextSection = textSectionRenderers[key]
	}
	return desc, true
}

// RegisteredSectionDescriptors returns a snapshot copy of all registered SectionDescriptors in registration order.
func RegisteredSectionDescriptors() []SectionDescriptor {
	sectionRegistryMu.RLock()
	defer sectionRegistryMu.RUnlock()

	out := make([]SectionDescriptor, len(sectionDescriptors))
	for i := range sectionDescriptors {
		out[i] = sectionDescriptors[i]
		if out[i].RenderTextSection == nil {
			out[i].RenderTextSection = textSectionRenderers[out[i].Key]
		}
	}
	return out
}

// NormalizedFindings extracts all NormalizedFinding items across all registered SectionDescriptors
// with pre-sized output slice capacity (T1.2.8).
func (r *ScanReport) NormalizedFindings() []NormalizedFinding {
	if r == nil {
		return nil
	}
	descs := RegisteredSectionDescriptors()
	chunks := make([][]NormalizedFinding, 0, len(descs))
	total := 0
	for _, d := range descs {
		items := d.Extract(r)
		if len(items) > 0 {
			chunks = append(chunks, items)
			total += len(items)
		}
	}
	if total == 0 {
		return nil
	}
	if len(chunks) == 1 {
		return chunks[0]
	}
	out := make([]NormalizedFinding, 0, total)
	for _, c := range chunks {
		out = append(out, c...)
	}
	return out
}

// NormalizedSARIFFindings extracts all NormalizedFinding items from registered sections
// that carry non-nil Decision D3 SARIFRule metadata (T1.2.5, D3).
func (r *ScanReport) NormalizedSARIFFindings() []NormalizedFinding {
	if r == nil {
		return nil
	}
	var out []NormalizedFinding
	for _, d := range RegisteredSectionDescriptors() {
		if d.SARIFRule == nil {
			continue
		}
		for _, f := range d.Extract(r) {
			if f.SARIFRule != nil {
				out = append(out, f)
			}
		}
	}
	return out
}

// RenderAllSectionsText renders the concatenated text blocks for all registered SectionDescriptors
// that have at least one finding (T1.2.2, T1.2.5).
func (r *ScanReport) RenderAllSectionsText() string {
	if r == nil {
		return ""
	}
	var sb strings.Builder
	for _, d := range RegisteredSectionDescriptors() {
		block := RenderSectionText(r, d)
		if block != "" {
			if sb.Len() > 0 {
				sb.WriteString("\n")
			}
			sb.WriteString(block)
		}
	}
	return sb.String()
}

// NormalizedFindingsForSection extracts NormalizedFinding items for a single registered section key.
func (r *ScanReport) NormalizedFindingsForSection(key string) []NormalizedFinding {
	if r == nil {
		return nil
	}
	desc, ok := LookupSectionDescriptor(key)
	if !ok || desc.Extract == nil {
		return nil
	}
	return desc.Extract(r)
}

// EachSARIFFinding invokes emit for every finding in sectionKey that carries a SARIF rule.
// When ExtractSARIF is defined on the descriptor, it streams directly with zero intermediate slice allocations.
func (r *ScanReport) EachSARIFFinding(sectionKey string, emit func(f *NormalizedFinding)) {
	if r == nil || emit == nil {
		return
	}
	desc, ok := LookupSectionDescriptor(sectionKey)
	if !ok || desc.SARIFRule == nil {
		return
	}
	if desc.ExtractSARIF != nil {
		desc.ExtractSARIF(r, emit)
		return
	}
	if desc.Extract != nil {
		items := desc.Extract(r)
		for i := range items {
			if items[i].SARIFRule != nil {
				emit(&items[i])
			}
		}
	}
}

// CountNormalizedBySeverity tallies (Critical, High, Medium) over a slice of NormalizedFinding
// using the canonical M03 SummaryBucket rule.
func CountNormalizedBySeverity(findings []NormalizedFinding) (int, int, int) {
	critical, high, medium := 0, 0, 0
	for _, f := range findings {
		switch f.SummaryBucket() {
		case SeverityCritical:
			critical++
		case SeverityHigh:
			high++
		case SeverityMedium:
			medium++
		}
	}
	return critical, high, medium
}

// CountBySeverityFromRegistry computes (Critical, High, Medium) across all registered section descriptors.
func (r *ScanReport) CountBySeverityFromRegistry() (int, int, int) {
	if r == nil {
		return 0, 0, 0
	}
	critical, high, medium := 0, 0, 0
	for _, d := range RegisteredSectionDescriptors() {
		c, h, m := CountNormalizedBySeverity(d.Extract(r))
		critical += c
		high += h
		medium += m
	}
	return critical, high, medium
}

// CountBySeverity computes (Critical, High, Medium) across all registered section descriptors.
// It is the canonical severity counter for ScanReport (Decision D1, M06).
func (r *ScanReport) CountBySeverity() (int, int, int) {
	return r.CountBySeverityFromRegistry()
}

// CountBySeverity computes (Critical, High, Medium) for report across all registered section descriptors.
func CountBySeverity(report *ScanReport) (int, int, int) {
	if report == nil {
		return 0, 0, 0
	}
	return report.CountBySeverity()
}

// RenderSectionText renders the text report block for a single SectionDescriptor.
// Sections with zero findings return "" and emit no header (T1.2.2).
func RenderSectionText(r *ScanReport, desc SectionDescriptor) string {
	if r == nil || desc.Extract == nil {
		return ""
	}
	findings := desc.Extract(r)
	if desc.RenderText != nil {
		return desc.RenderText(r, findings)
	}
	if len(findings) == 0 {
		return ""
	}
	var sb strings.Builder
	title := desc.Title
	if title == "" {
		title = desc.Key
	}
	sb.WriteString(fmt.Sprintf("--- %s (%d) ---\n", title, len(findings)))
	for _, f := range findings {
		sb.WriteString(fmt.Sprintf("[%s] %s: %s\n", f.Severity.String(), f.Path, f.Reason))
		for _, kv := range f.Fields {
			sb.WriteString(fmt.Sprintf("  %s: %s\n", kv.Key, kv.Value))
		}
	}
	return sb.String()
}

// VerifySectionRegistryCompleteness checks via reflection over ScanReport that every finding section
// is either registered via RegisterSectionDescriptor or listed in allowedPending.
// It returns (missingUnallowed, stalePending) for T0.4.1 / T1.2.6 completeness verification.
func VerifySectionRegistryCompleteness(allowedPending map[string]bool) ([]string, []string) {
	rt := reflect.TypeOf(ScanReport{})
	var missing []string
	var stale []string

	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		if !ft.IsExported() || scalarReportFields[ft.Name] {
			continue
		}
		_, registered := LookupSectionDescriptor(ft.Name)
		inPending := allowedPending[ft.Name]
		if !registered && !inPending {
			missing = append(missing, ft.Name)
		} else if registered && inPending {
			stale = append(stale, ft.Name)
		}
	}
	return missing, stale
}
