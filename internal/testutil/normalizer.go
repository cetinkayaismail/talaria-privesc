// Package testutil provides deterministic fixtures and helpers for refactoring verification.
package testutil

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"talaria/models"
)

const (
	// NormalizedScanTime is the canonical RFC3339 timestamp substituted by the normalizer.
	NormalizedScanTime = "2026-01-01T00:00:00Z"
	// NormalizedHostname is the canonical hostname token substituted by the normalizer.
	NormalizedHostname = "<HOSTNAME>"
	// NormalizedDuration is the canonical scan duration token substituted by the normalizer.
	NormalizedDuration = "<DURATION>"
	// NormalizedTempRoot is the canonical root path substituted for ephemeral test directories.
	NormalizedTempRoot = "/fixture/root"
)

var (
	rfc3339Re       = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b`)
	streamDurRe     = regexp.MustCompile(`(\[✓\] Scan completed in )[^\r\n]+`)
	boxDurRe        = regexp.MustCompile(`(\|\s*Execution Time\s*:\s*)(\S+)(\s*\|)`)
	ephemeralRootRe = regexp.MustCompile(`(?i)(?:/[^\s"'\x00|]+)?/\.git/talaria-(?:empty|fixture)-root-[A-Za-z0-9_-]+|/tmp/Test[A-Za-z0-9_-]+/\d+`)
	textPIDRe       = regexp.MustCompile(`\b(PID:\s*)\d+\b`)
	jsonPIDRe       = regexp.MustCompile(`(?i)("pid"\s*:\s*)\d+`)
	procPIDRe       = regexp.MustCompile(`/proc/\d+\b`)
)

// NormalizeOptions configures nondeterministic field scrubbing for reports and text outputs.
type NormalizeOptions struct {
	TempRoots     []string
	Hostnames     []string
	NormalizePIDs bool
}

func resolveOptions(opts []NormalizeOptions) NormalizeOptions {
	var cfg NormalizeOptions
	if len(opts) > 0 {
		cfg = opts[0]
	}
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		cfg.Hostnames = append(cfg.Hostnames, strings.TrimSpace(host))
	}
	cfg.TempRoots = cleanSortedPrefixes(cfg.TempRoots)
	cfg.Hostnames = cleanSortedPrefixes(cfg.Hostnames)
	return cfg
}

func cleanSortedPrefixes(items []string) []string {
	seen := make(map[string]bool, len(items))
	var out []string
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || trimmed == "/" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	sort.Slice(out, func(i, j int) bool {
		return len(out[i]) > len(out[j])
	})
	return out
}

// NormalizeText scrubs nondeterministic timestamps, durations, hostnames, temp paths,
// and optional PIDs from text, console, JSON, or SARIF output strings.
func NormalizeText(input string, opts ...NormalizeOptions) string {
	cfg := resolveOptions(opts)
	return normalizeStringValue(input, cfg, true)
}

// NormalizeBytes scrubs nondeterministic fields from raw byte slices (JSON, SARIF, text).
func NormalizeBytes(input []byte, opts ...NormalizeOptions) []byte {
	if input == nil {
		return nil
	}
	return []byte(NormalizeText(string(input), opts...))
}

func normalizeStringValue(s string, cfg NormalizeOptions, includeSummaryDur bool) string {
	if s == "" {
		return s
	}
	for _, root := range cfg.TempRoots {
		clean := filepath.Clean(root)
		s = strings.ReplaceAll(s, clean, NormalizedTempRoot)
	}
	if strings.Contains(s, "talaria-") || strings.Contains(s, "TALARIA-") || strings.Contains(s, "/tmp/Test") {
		s = ephemeralRootRe.ReplaceAllString(s, NormalizedTempRoot)
	}
	if strings.Contains(s, "T") && strings.Contains(s, ":") {
		s = rfc3339Re.ReplaceAllString(s, NormalizedScanTime)
	}

	if includeSummaryDur {
		if strings.Contains(s, "Scan completed in ") {
			s = streamDurRe.ReplaceAllString(s, "${1}"+NormalizedDuration)
		}
		if strings.Contains(s, "Execution Time") {
			s = boxDurRe.ReplaceAllStringFunc(s, func(m string) string {
				sub := boxDurRe.FindStringSubmatch(m)
				if len(sub) != 4 {
					return m
				}
				totalFieldWidth := len(sub[2]) + len(sub[3]) - 1
				pad := totalFieldWidth - len(NormalizedDuration)
				if pad < 1 {
					pad = 1
				}
				return sub[1] + NormalizedDuration + strings.Repeat(" ", pad) + "|"
			})
		}
	}

	for _, host := range cfg.Hostnames {
		s = strings.ReplaceAll(s, host, NormalizedHostname)
	}
	if cfg.NormalizePIDs {
		if strings.Contains(s, "PID:") {
			s = textPIDRe.ReplaceAllString(s, "${1}0")
		}
		if strings.Contains(s, "pid") || strings.Contains(s, "PID") {
			s = jsonPIDRe.ReplaceAllString(s, "${1}0")
		}
		if strings.Contains(s, "/proc/") {
			s = procPIDRe.ReplaceAllString(s, "/proc/<PID>")
		}
	}
	return s
}

// NormalizeReport returns a deep copy of report with nondeterministic fields
// (ScanTime, temp root prefixes, hostnames, and optional PIDs) normalized.
func NormalizeReport(report *models.ScanReport, opts ...NormalizeOptions) *models.ScanReport {
	if report == nil {
		return nil
	}
	cfg := resolveOptions(opts)
	cloned := cloneValue(reflect.ValueOf(report), cfg).Interface().(*models.ScanReport)
	cloned.ScanTime = NormalizedScanTime
	if cloned.TargetScanPath != "" && cloned.TargetScanPath != "/" {
		cloned.TargetScanPath = normalizeStringValue(cloned.TargetScanPath, cfg, false)
	}
	if cfg.NormalizePIDs {
		sortProcessSlices(cloned)
	}
	return cloned
}

func cloneValue(v reflect.Value, cfg NormalizeOptions) reflect.Value {
	if !v.IsValid() {
		return v
	}
	switch v.Kind() {
	case reflect.Ptr:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		ptr := reflect.New(v.Type().Elem())
		ptr.Elem().Set(cloneValue(v.Elem(), cfg))
		return ptr
	case reflect.Struct:
		st := reflect.New(v.Type()).Elem()
		for i := 0; i < v.NumField(); i++ {
			if !st.Field(i).CanSet() {
				continue
			}
			fieldName := v.Type().Field(i).Name
			fv := v.Field(i)
			if cfg.NormalizePIDs && fieldName == "PID" && fv.Kind() == reflect.Int {
				st.Field(i).SetInt(0)
				continue
			}
			st.Field(i).Set(cloneValue(fv, cfg))
		}
		return st
	case reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		sl := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			sl.Index(i).Set(cloneValue(v.Index(i), cfg))
		}
		return sl
	case reflect.String:
		return reflect.ValueOf(normalizeStringValue(v.String(), cfg, false))
	default:
		return v
	}
}

func sortProcessSlices(r *models.ScanReport) {
	sort.SliceStable(r.Processes, func(i, j int) bool {
		if r.Processes[i].User != r.Processes[j].User {
			return r.Processes[i].User < r.Processes[j].User
		}
		return r.Processes[i].Command < r.Processes[j].Command
	})
	sort.SliceStable(r.ProcEnvResults, func(i, j int) bool {
		if r.ProcEnvResults[i].ProcessName != r.ProcEnvResults[j].ProcessName {
			return r.ProcEnvResults[i].ProcessName < r.ProcEnvResults[j].ProcessName
		}
		return r.ProcEnvResults[i].Key < r.ProcEnvResults[j].Key
	})
}
