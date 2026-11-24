package testutil

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"talaria/models"
)

const (
	// DefaultWallTimeMaxDelta is the ±5% scan wall-time sanity tolerance (Decision D5, T0.6.4).
	DefaultWallTimeMaxDelta = 0.05
	// NormalizedKernelRelease is the canonical host kernel release token substituted in E2E reports.
	NormalizedKernelRelease = "<KERNEL_RELEASE>"
	// NormalizedMaxUserNamespaces is the canonical max_user_namespaces token substituted in E2E reports.
	NormalizedMaxUserNamespaces = "<MAX_USER_NAMESPACES>"
)

var (
	kernelReleaseRe       = regexp.MustCompile(`\d+\.\d+\.\d+[^\s"]*`)
	textKernelVulnRe      = regexp.MustCompile(`(\(Kernel\s+)\d+\.\d+\.\d+[^\s)]*(\))`)
	maxUserNSReasonRe     = regexp.MustCompile(`(max_user_namespaces=)\d+`)
	textMaxUserNSReasonRe = regexp.MustCompile(`(\(max_user_namespaces=)\d+(\))`)
)

// LabWallTimeBaseline stores the 3-run median full-scan wall time in the Docker lab (T0.6.4).
type LabWallTimeBaseline struct {
	Runs           int       `json:"runs"`
	RunSeconds     []float64 `json:"run_seconds"`
	MedianSeconds  float64   `json:"median_seconds"`
	ToleranceRatio float64   `json:"tolerance_ratio"`
}

// DefaultLabNormalizeOptions returns the canonical NormalizeOptions for Docker lab E2E runs.
func DefaultLabNormalizeOptions() NormalizeOptions {
	return NormalizeOptions{
		Hostnames:     []string{"talaria-lab"},
		NormalizePIDs: true,
	}
}

// NormalizeE2EJSON unmarshals a raw JSON report, normalizes nondeterministic fields,
// deterministically sorts all finding slices, and returns canonical 2-space indented JSON.
func NormalizeE2EJSON(raw []byte, opts ...NormalizeOptions) ([]byte, error) {
	if len(opts) == 0 {
		opts = []NormalizeOptions{DefaultLabNormalizeOptions()}
	}
	scrubbed := NormalizeBytes(raw, opts...)
	var report models.ScanReport
	if err := json.Unmarshal(scrubbed, &report); err != nil {
		return nil, fmt.Errorf("unmarshal lab JSON report: %w", err)
	}
	report.ScanTime = NormalizedScanTime
	normalizeHostEnvReport(&report)
	sortAllReportSlices(&report)
	out, err := json.MarshalIndent(&report, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal normalized lab JSON report: %w", err)
	}
	return append(out, '\n'), nil
}

func normalizeHostEnvReport(report *models.ScanReport) {
	for i := range report.Vulnerabilities {
		if report.Vulnerabilities[i].Software != "Kernel" {
			continue
		}
		report.Vulnerabilities[i].Version = kernelReleaseRe.ReplaceAllString(
			report.Vulnerabilities[i].Version, NormalizedKernelRelease,
		)
		if report.Vulnerabilities[i].FullOutput != "" {
			report.Vulnerabilities[i].FullOutput = kernelReleaseRe.ReplaceAllString(
				report.Vulnerabilities[i].FullOutput, NormalizedKernelRelease,
			)
		}
	}
	for i := range report.SubUIDResults {
		if report.SubUIDResults[i].Type != "userns_max_allowed" {
			continue
		}
		report.SubUIDResults[i].Count = 0
		report.SubUIDResults[i].Reason = maxUserNSReasonRe.ReplaceAllString(
			report.SubUIDResults[i].Reason, "${1}"+NormalizedMaxUserNamespaces,
		)
	}
}

func sortAllReportSlices(report *models.ScanReport) {
	v := reflect.ValueOf(report).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() != reflect.Slice || f.Len() <= 1 {
			continue
		}
		keys := make([]string, f.Len())
		elems := make([]reflect.Value, f.Len())
		for j := 0; j < f.Len(); j++ {
			elems[j] = reflect.New(f.Type().Elem()).Elem()
			elems[j].Set(f.Index(j))
			b, _ := json.Marshal(elems[j].Interface())
			keys[j] = string(b)
		}
		idx := make([]int, f.Len())
		for j := range idx {
			idx[j] = j
		}
		sort.SliceStable(idx, func(a, b int) bool {
			return keys[idx[a]] < keys[idx[b]]
		})
		for j, k := range idx {
			f.Index(j).Set(elems[k])
		}
	}
}

type e2eSARIFLog struct {
	Schema  string        `json:"$schema"`
	Version string        `json:"version"`
	Runs    []e2eSARIFRun `json:"runs"`
}

type e2eSARIFRun struct {
	Tool        json.RawMessage   `json:"tool"`
	Invocations json.RawMessage   `json:"invocations,omitempty"`
	Results     []json.RawMessage `json:"results"`
}

// NormalizeE2ESARIF scrubs nondeterministic tokens and deterministically sorts SARIF results.
func NormalizeE2ESARIF(raw []byte, opts ...NormalizeOptions) ([]byte, error) {
	if len(opts) == 0 {
		opts = []NormalizeOptions{DefaultLabNormalizeOptions()}
	}
	scrubbed := NormalizeBytes(raw, opts...)
	var doc e2eSARIFLog
	if err := json.Unmarshal(scrubbed, &doc); err != nil {
		return nil, fmt.Errorf("unmarshal lab SARIF report: %w", err)
	}
	for i := range doc.Runs {
		results := doc.Runs[i].Results
		keys := make([]string, len(results))
		for j, r := range results {
			keys[j] = strings.TrimSpace(string(r))
		}
		idx := make([]int, len(results))
		for j := range idx {
			idx[j] = j
		}
		sort.SliceStable(idx, func(a, b int) bool {
			return keys[idx[a]] < keys[idx[b]]
		})
		sorted := make([]json.RawMessage, len(results))
		for j, k := range idx {
			sorted[j] = results[k]
		}
		doc.Runs[i].Results = sorted
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal normalized lab SARIF report: %w", err)
	}
	return append(out, '\n'), nil
}

// NormalizeE2EText scrubs nondeterministic tokens and sorts multi-line finding blocks
// within each `=== <Section> ===` block of a text report.
func NormalizeE2EText(raw string, opts ...NormalizeOptions) string {
	if len(opts) == 0 {
		opts = []NormalizeOptions{DefaultLabNormalizeOptions()}
	}
	scrubbed := normalizeHostEnvText(NormalizeText(raw, opts...))
	lines := strings.Split(scrubbed, "\n")
	var out []string
	for i := 0; i < len(lines); {
		line := lines[i]
		if strings.HasPrefix(line, "=== ") && strings.HasSuffix(line, " ===") {
			out = append(out, line)
			i++
			var body []string
			for i < len(lines) && lines[i] != "" {
				body = append(body, lines[i])
				i++
			}
			out = append(out, sortTextSectionEntries(body)...)
			continue
		}
		out = append(out, line)
		i++
	}
	return strings.Join(out, "\n")
}

func normalizeHostEnvText(s string) string {
	if strings.Contains(s, "(Kernel ") {
		s = textKernelVulnRe.ReplaceAllString(s, "${1}"+NormalizedKernelRelease+"${2}")
	}
	if strings.Contains(s, "(max_user_namespaces=") {
		s = textMaxUserNSReasonRe.ReplaceAllString(s, "${1}"+NormalizedMaxUserNamespaces+"${2}")
	}
	return s
}

func sortTextSectionEntries(body []string) []string {
	if len(body) <= 1 {
		return body
	}
	var entries []string
	var cur []string
	for _, line := range body {
		if strings.HasPrefix(line, "  ") && len(cur) > 0 {
			cur = append(cur, line)
		} else {
			if len(cur) > 0 {
				entries = append(entries, strings.Join(cur, "\n"))
			}
			cur = []string{line}
		}
	}
	if len(cur) > 0 {
		entries = append(entries, strings.Join(cur, "\n"))
	}
	sort.Strings(entries)
	var flattened []string
	for _, e := range entries {
		flattened = append(flattened, strings.Split(e, "\n")...)
	}
	return flattened
}

// ComputeWallTimeBaseline computes the median of runSeconds and returns a LabWallTimeBaseline.
func ComputeWallTimeBaseline(runSeconds []float64) LabWallTimeBaseline {
	cp := make([]float64, len(runSeconds))
	copy(cp, runSeconds)
	sort.Float64s(cp)
	var med float64
	if len(cp) > 0 {
		med = math.Round(cp[len(cp)/2]*1000) / 1000
	}
	rounded := make([]float64, len(runSeconds))
	for i, v := range runSeconds {
		rounded[i] = math.Round(v*1000) / 1000
	}
	return LabWallTimeBaseline{
		Runs:           len(runSeconds),
		RunSeconds:     rounded,
		MedianSeconds:  med,
		ToleranceRatio: DefaultWallTimeMaxDelta,
	}
}

// SaveLabWallTimeBaseline writes a LabWallTimeBaseline JSON file with 0600 permissions.
func SaveLabWallTimeBaseline(path string, b LabWallTimeBaseline) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0600)
}

// LoadLabWallTimeBaseline reads a LabWallTimeBaseline JSON file from disk.
func LoadLabWallTimeBaseline(path string) (LabWallTimeBaseline, error) {
	var b LabWallTimeBaseline
	raw, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	err = json.Unmarshal(raw, &b)
	return b, err
}
