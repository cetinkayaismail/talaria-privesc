package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"talaria/core"
	"talaria/internal/testutil"
	"talaria/models"
)

var (
	reportSelectorRe = regexp.MustCompile(`\breport\.([A-Z][A-Za-z0-9_]*)\b`)
	scannerStructRe  = regexp.MustCompile(`(?m)^type\s+([A-Z][A-Za-z0-9_]*)\s+(?:struct\b|=\s*models\.[A-Z][A-Za-z0-9_]*\b)`)
)

type sectionWiringEntry struct {
	Field           string   `json:"field"`
	JSONTag         string   `json:"json_tag"`
	ElementType     string   `json:"element_type"`
	InTextReport    bool     `json:"in_text_report"`
	InPolicyCounter bool     `json:"in_policy_counter"`
	InCoreSummary   bool     `json:"in_core_summary"`
	InGraphBuilder  bool     `json:"in_graph_builder"`
	SARIFEmitted    bool     `json:"sarif_emitted"`
	SARIFRuleIDs    []string `json:"sarif_rule_ids,omitempty"`
}

type completenessGoldenSnapshot struct {
	TotalFindingSections int                  `json:"total_finding_sections"`
	SARIFEmittedCount    int                  `json:"sarif_emitted_count"`
	SARIFNilRuleCount    int                  `json:"sarif_nil_rule_count"`
	ReachableStructTypes []string             `json:"reachable_struct_types"`
	Sections             []sectionWiringEntry `json:"sections"`
}

var scalarMetadataFields = map[string]bool{
	"ScanTime":       true,
	"TargetUser":     true,
	"TargetScanPath": true,
	"AuditMode":      true,
}

// Explicit documented consumer exclusions prior to M03/M07 reconciliation.
var (
	textReportKnownExclusions = map[string]bool{
		"SecretContent": true, // Raw secret snippets; intentionally omitted from text report
		"DockerSockets": true, // F4/M07 gap: currently printed live in dispatch, added to text report in M07
		"TmpfilesD":     true, // F4/M07 gap: currently printed live in dispatch, added to text report in M07
	}
	policyCounterKnownExclusions = map[string]bool{
		"SecretContent": true,
		"DockerSockets": true, // F4: missing in cmd/report.go:countFindingsBySeverity until M03
		"TmpfilesD":     true, // F4: missing in cmd/report.go:countFindingsBySeverity until M03
	}
	coreSummaryKnownExclusions = map[string]bool{
		"SecretContent": true,
	}
	graphKnownExclusions = map[string]bool{
		"SecretContent":      true,
		"NetworkConnections": true,
		"Processes":          true,
		"Services":           true,
		"KernelConfig":       true,
		"AuditdResults":      true,
	}
	// D3: 38 sections have SARIFRule == nil during refactor so the 19-section SARIF output stays byte-identical.
	sarifExplicitNilRuleSections = map[string]bool{
		"FilePermissions": true, "FilePermsExploit": true, "NetworkConnections": true,
		"Processes": true, "Sockets": true, "Vulnerabilities": true, "SystemdTimers": true,
		"Groups": true, "PATHHijack": true, "SSHKeys": true, "PtraceScope": true,
		"DBusPolicy": true, "Services": true, "Packages": true, "SessionHijack": true,
		"KernelConfig": true, "PolkitRules": true, "HistorySecrets": true, "XAuthority": true,
		"PAMResults": true, "SysctlResults": true, "SystemdOverrides": true,
		"SubUIDResults": true, "MountResults": true, "ELFRPathResults": true,
		"AuditdResults": true, "UdevResults": true, "LDNSSResults": true,
		"ModprobeResults": true, "CloudMetaResults": true, "VenvWrapResults": true,
		"SudoersDropin": true, "ShellRC": true, "AtJobs": true, "Fstab": true,
		"SnapAudit": true, "GitHooks": true, "Xinetd": true,
	}
	// M05.2/T1.2.6: Pending section descriptors shrink domain-by-domain across M05.3 (fs -> system -> net -> creds -> containers).
	descriptorPendingSections = map[string]bool{
		// Domain 1: fs (15)
		"SUID": true, "SGID": true, "Capabilities": true, "Writeable": true,
		"FilePermissions": true, "FilePermsExploit": true, "ELFRPathResults": true, "Fstab": true,
		"MountResults": true, "TmpfilesD": true, "PATHHijack": true, "Wildcards": true,
		"PythonHijack": true, "VenvWrapResults": true, "GitHooks": true,
		// Domain 2: system (20)
		"CronJobs": true, "CronDirResults": true, "SystemdTimers": true, "SystemdOverrides": true,
		"Services": true, "Packages": true, "AtJobs": true, "Logrotate": true,
		"EnvFileResults": true, "Xinetd": true, "UdevResults": true, "AuditdResults": true,
		"PolkitRules": true, "Processes": true, "PtraceScope": true, "Vulnerabilities": true,
		"KernelConfig": true, "SysctlResults": true, "LDNSSResults": true, "ModprobeResults": true,
		// Domain 3: net (4)
		"NetworkConnections": true, "NFSExports": true, "Sockets": true, "CloudMetaResults": true,
		// Domain 4: creds (13)
		"Secrets": true, "SecretContent": true, "SudoPrivileges": true, "SudoTokens": true,
		"SudoersDropin": true, "SSHKeys": true, "HistorySecrets": true, "PAMResults": true,
		"Groups": true, "SessionHijack": true, "XAuthority": true, "ProcEnvResults": true,
		"ShellRC": true,
		// Domain 5: containers (5)
		"ContainerEscape": true, "DBusPolicy": true, "SubUIDResults": true, "SnapAudit": true,
		"DockerSockets": true,
	}
)

func extractReportFieldSelectors(t testing.TB, relPath string, funcName string) map[string]bool {
	t.Helper()
	fullPath := filepath.Join(testutil.RepoRoot(t), relPath)
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", fullPath, err)
	}
	src := string(raw)
	if funcName != "" {
		marker := "\nfunc " + funcName + "("
		start := strings.Index(src, marker)
		if start == -1 {
			t.Fatalf("function %s not found in %s", funcName, relPath)
		}
		src = src[start+len(marker):]
		if nextFn := strings.Index(src, "\nfunc "); nextFn != -1 {
			src = src[:nextFn]
		}
	}

	selectors := make(map[string]bool)
	for _, m := range reportSelectorRe.FindAllStringSubmatch(src, -1) {
		selectors[m[1]] = true
	}
	return selectors
}

func probeSectionSARIFRules(t testing.TB, full *models.ScanReport, fieldIndex int) []string {
	t.Helper()
	isolated := isolateSingleSectionReport(full, fieldIndex, false)
	data, err := core.GenerateSARIFReport(isolated)
	if err != nil {
		t.Fatalf("GenerateSARIFReport failed on field %d: %v", fieldIndex, err)
	}
	var logDoc core.SARIFLog
	if err := json.Unmarshal(data, &logDoc); err != nil {
		t.Fatalf("Unmarshal SARIF failed: %v", err)
	}
	if len(logDoc.Runs) == 0 {
		return nil
	}
	var ids []string
	for _, r := range logDoc.Runs[0].Tool.Driver.Rules {
		ids = append(ids, r.ID)
	}
	return ids
}

// TestT0_4_1_ScanReportSectionCompleteness verifies via reflection and AST inspection
// that every finding section on ScanReport is wired into text report, summary, graph builder,
// and SARIF (19 emitted sections + 38 explicit SARIFRule == nil per D3) (T0.4.1).
func TestT0_4_1_ScanReportSectionCompleteness(t *testing.T) {
	fullFixture := testutil.NewDeterministicReport()
	emptyReport := &models.ScanReport{
		ScanTime:       fullFixture.ScanTime,
		TargetUser:     fullFixture.TargetUser,
		TargetScanPath: fullFixture.TargetScanPath,
	}
	emptyText := GenerateTextReport(emptyReport)

	textSel := extractReportFieldSelectors(t, "cmd/report.go", "GenerateTextReport")
	policySel := extractReportFieldSelectors(t, "cmd/report.go", "countFindingsBySeverity")
	summarySel := extractReportFieldSelectors(t, "core/reporting.go", "PrintSummary")
	graphSel := extractReportFieldSelectors(t, "core/graph.go", "BuildIntelligenceGraph")
	sarifSel := extractReportFieldSelectors(t, "core/sarif.go", "GenerateSARIFReport")

	rt := reflect.TypeOf(models.ScanReport{})
	var sections []sectionWiringEntry
	emittedCount, nilRuleCount := 0, 0

	for i := 0; i < rt.NumField(); i++ {
		ft := rt.Field(i)
		if !ft.IsExported() || scalarMetadataFields[ft.Name] {
			continue
		}

		isolated := isolateSingleSectionReport(fullFixture, i, false)
		rendersText := GenerateTextReport(isolated) != emptyText
		inText := textSel[ft.Name] && rendersText
		if !inText && !textReportKnownExclusions[ft.Name] {
			t.Errorf("T0.4.1: ScanReport.%s is not wired into GenerateTextReport", ft.Name)
		}

		inPolicy := policySel[ft.Name]
		if !inPolicy && !policyCounterKnownExclusions[ft.Name] {
			t.Errorf("T0.4.1: ScanReport.%s is not wired into countFindingsBySeverity", ft.Name)
		}

		inSummary := summarySel[ft.Name]
		if !inSummary && !coreSummaryKnownExclusions[ft.Name] {
			t.Errorf("T0.4.1: ScanReport.%s is not wired into core.PrintSummary", ft.Name)
		}

		inGraph := graphSel[ft.Name]
		if !inGraph && !graphKnownExclusions[ft.Name] {
			t.Errorf("T0.4.1: ScanReport.%s is not wired into core.BuildIntelligenceGraph", ft.Name)
		}

		ruleIDs := probeSectionSARIFRules(t, fullFixture, i)
		inSARIF := sarifSel[ft.Name] && len(ruleIDs) > 0
		if inSARIF {
			emittedCount++
			if sarifExplicitNilRuleSections[ft.Name] {
				t.Errorf("T0.4.1: ScanReport.%s emitted SARIF rules %v but is marked SARIFRule == nil", ft.Name, ruleIDs)
			}
		} else {
			nilRuleCount++
			if !sarifExplicitNilRuleSections[ft.Name] {
				t.Errorf("T0.4.1: ScanReport.%s is missing from SARIF and not listed in D3 SARIFRule == nil set", ft.Name)
			}
		}

		elemType := ft.Type
		if elemType.Kind() == reflect.Slice || elemType.Kind() == reflect.Ptr {
			elemType = elemType.Elem()
		}

		sections = append(sections, sectionWiringEntry{
			Field:           ft.Name,
			JSONTag:         strings.Split(ft.Tag.Get("json"), ",")[0],
			ElementType:     elemType.Name(),
			InTextReport:    inText,
			InPolicyCounter: inPolicy,
			InCoreSummary:   inSummary,
			InGraphBuilder:  inGraph,
			SARIFEmitted:    inSARIF,
			SARIFRuleIDs:    ruleIDs,
		})
	}

	if len(sections) != 57 || emittedCount != 19 || nilRuleCount != 38 {
		t.Fatalf("T0.4.1: expected 57 sections (19 SARIF emitted + 38 nil), got %d (%d + %d)",
			len(sections), emittedCount, nilRuleCount)
	}

	missingDesc, staleDesc := models.VerifySectionRegistryCompleteness(descriptorPendingSections)
	for _, m := range missingDesc {
		t.Errorf("T0.4.1/T1.2.6: ScanReport.%s is missing a registered SectionDescriptor", m)
	}
	for _, s := range staleDesc {
		t.Errorf("T0.4.1/T1.2.6: ScanReport.%s is now registered; remove it from descriptorPendingSections", s)
	}

	snap := completenessGoldenSnapshot{
		TotalFindingSections: len(sections),
		SARIFEmittedCount:    emittedCount,
		SARIFNilRuleCount:    nilRuleCount,
		ReachableStructTypes: collectReachableScannerStructs(rt),
		Sections:             sections,
	}
	testutil.AssertGoldenJSON(t, goldenFilePath(t, "section_wiring_completeness.golden.json"), snap)
}

func collectReachableScannerStructs(rt reflect.Type) []string {
	visited := make(map[string]bool)
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Slice || t.Kind() == reflect.Ptr {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			return
		}
		if (strings.HasSuffix(t.PkgPath(), "/scanners") || strings.HasSuffix(t.PkgPath(), "/models")) && t.Name() != "" && t.Name() != "ScanReport" {
			if visited[t.Name()] {
				return
			}
			visited[t.Name()] = true
		}
		for i := 0; i < t.NumField(); i++ {
			walk(t.Field(i).Type)
		}
	}
	walk(rt)

	out := make([]string, 0, len(visited))
	for name := range visited {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// TestT0_4_2_EveryScannerResultTypeReachableFromScanReport verifies that every exported
// *Result struct in scanners/ (plus VersionInfo and nested KernelVulnerability) is reachable from ScanReport (T0.4.2).
func TestT0_4_2_EveryScannerResultTypeReachableFromScanReport(t *testing.T) {
	reachable := collectReachableScannerStructs(reflect.TypeOf(models.ScanReport{}))
	reachableSet := make(map[string]bool, len(reachable))
	for _, name := range reachable {
		reachableSet[name] = true
	}

	scannersDir := filepath.Join(testutil.RepoRoot(t), "scanners")
	entries, err := os.ReadDir(scannersDir)
	if err != nil {
		t.Fatalf("T0.4.2: ReadDir(%s) failed: %v", scannersDir, err)
	}

	declaredResultTypes := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		fullPath := filepath.Join(scannersDir, name)
		raw, readErr := os.ReadFile(fullPath)
		if readErr != nil {
			t.Fatalf("T0.4.2: failed to read %s: %v", fullPath, readErr)
		}
		for _, m := range scannerStructRe.FindAllStringSubmatch(string(raw), -1) {
			typeName := m[1]
			if strings.HasSuffix(typeName, "Result") || typeName == "VersionInfo" || typeName == "KernelVulnerability" {
				declaredResultTypes[typeName] = name
			}
		}
	}

	if len(declaredResultTypes) != 58 || len(reachable) != 58 {
		t.Fatalf("T0.4.2: expected 58 result structs (57 ScanReport section types + 1 nested KernelVulnerability), found declared=%d reachable=%d",
			len(declaredResultTypes), len(reachable))
	}

	for typeName, file := range declaredResultTypes {
		if !reachableSet[typeName] {
			t.Errorf("T0.4.2: scanners.%s (declared in scanners/%s) is not reachable from models.ScanReport", typeName, file)
		}
	}
}
