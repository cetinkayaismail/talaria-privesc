package core

import (
	"encoding/json"
	"strings"

	"talaria/models"
)

// SARIF v2.1.0 Data Structures according to OASIS Standard
// Schema: https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json

// SARIFLog represents the root document of a SARIF v2.1.0 report.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents a single static analysis run.
type SARIFRun struct {
	Tool        SARIFTool         `json:"tool"`
	Invocations []SARIFInvocation `json:"invocations,omitempty"`
	Results     []SARIFResult     `json:"results"`
}

// SARIFTool describes the analysis tool that generated the run.
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver represents the primary analysis engine.
type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []SARIFRule `json:"rules"`
}

// SARIFRule represents a rule definition in the driver rules catalog.
type SARIFRule struct {
	ID                   string                         `json:"id"`
	Name                 string                         `json:"name"`
	ShortDescription     SARIFMultiformatMessageString  `json:"shortDescription"`
	FullDescription      *SARIFMultiformatMessageString `json:"fullDescription,omitempty"`
	DefaultConfiguration SARIFConfiguration             `json:"defaultConfiguration"`
	HelpURI              string                         `json:"helpUri,omitempty"`
	Properties           map[string]interface{}         `json:"properties,omitempty"`
}

// SARIFConfiguration defines rule default severity settings.
type SARIFConfiguration struct {
	Level string `json:"level"` // "error", "warning", "note", "none"
}

// SARIFMultiformatMessageString holds formatted text descriptions.
type SARIFMultiformatMessageString struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

// SARIFInvocation describes the environment and execution metrics of the run.
type SARIFInvocation struct {
	ExecutionSuccessful bool                   `json:"executionSuccessful"`
	StartTimeUTC        string                 `json:"startTimeUtc,omitempty"`
	Properties          map[string]interface{} `json:"properties,omitempty"`
}

// SARIFResult represents an individual finding discovered by a scanner.
type SARIFResult struct {
	RuleID     string                 `json:"ruleId"`
	RuleIndex  int                    `json:"ruleIndex"`
	Level      string                 `json:"level"` // "error", "warning", "note"
	Message    SARIFMessage           `json:"message"`
	Locations  []SARIFLocation        `json:"locations,omitempty"`
	Fixes      []SARIFFix             `json:"fixes,omitempty"`
	Properties map[string]interface{} `json:"properties,omitempty"`
}

// SARIFMessage holds message text for results and fixes.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFLocation describes the location of a finding.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

// SARIFPhysicalLocation specifies the artifact and region of a finding.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           *SARIFRegion          `json:"region,omitempty"`
}

// SARIFArtifactLocation specifies file URI.
type SARIFArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// SARIFRegion specifies line location within an artifact.
type SARIFRegion struct {
	StartLine int `json:"startLine,omitempty"`
}

// SARIFFix represents suggested remediation action.
type SARIFFix struct {
	Description SARIFMessage `json:"description"`
}

var defaultSARIFRegion = &SARIFRegion{StartLine: 1}

// sarifBuilder collects rules and findings into an indexed catalog.
type sarifBuilder struct {
	ruleMap   map[string]int
	rules     []SARIFRule
	results   []SARIFResult
	criticals int
	highs     int
	mediums   int
	lows      int
}

func newSARIFBuilder(initialCap int) *sarifBuilder {
	if initialCap < 0 {
		initialCap = 0
	}
	return &sarifBuilder{
		ruleMap: make(map[string]int),
		rules:   make([]SARIFRule, 0),
		results: make([]SARIFResult, 0, initialCap),
	}
}

func (b *sarifBuilder) registerRule(id, name, shortDesc, fullDesc string, defaultLevel string, tags []string) int {
	if idx, exists := b.ruleMap[id]; exists {
		return idx
	}

	idx := len(b.rules)
	b.ruleMap[id] = idx

	rule := SARIFRule{
		ID:   id,
		Name: name,
		ShortDescription: SARIFMultiformatMessageString{
			Text: shortDesc,
		},
		DefaultConfiguration: SARIFConfiguration{
			Level: defaultLevel,
		},
		Properties: map[string]interface{}{
			"tags": tags,
		},
	}
	if fullDesc != "" {
		rule.FullDescription = &SARIFMultiformatMessageString{
			Text: fullDesc,
		}
	}
	b.rules = append(b.rules, rule)
	return idx
}

func (b *sarifBuilder) addResult(ruleID, ruleName, shortDesc, fullDesc, riskLevel, path, message, remediation, complianceTag, exploitHint string, tags []string) {
	sarifLevel := mapRiskToSARIFLevel(riskLevel)

	switch sarifLevel {
	case "error":
		if strings.Contains(strings.ToUpper(riskLevel), "CRITICAL") {
			b.criticals++
		} else {
			b.highs++
		}
	case "warning":
		b.mediums++
	default:
		b.lows++
	}

	ruleIdx := b.registerRule(ruleID, ruleName, shortDesc, fullDesc, sarifLevel, tags)

	propsCap := 1
	if complianceTag != "" {
		propsCap++
	}
	if remediation != "" {
		propsCap++
	}
	if exploitHint != "" {
		propsCap++
	}
	props := make(map[string]interface{}, propsCap)
	props["riskLevel"] = riskLevel
	if complianceTag != "" {
		props["complianceTag"] = complianceTag
	}
	if remediation != "" {
		props["remediation"] = remediation
	}
	if exploitHint != "" {
		props["exploitHint"] = exploitHint
	}

	result := SARIFResult{
		RuleID:    ruleID,
		RuleIndex: ruleIdx,
		Level:     sarifLevel,
		Message: SARIFMessage{
			Text: message,
		},
		Properties: props,
	}

	if remediation != "" {
		result.Fixes = []SARIFFix{
			{
				Description: SARIFMessage{
					Text: "Remediation: " + remediation,
				},
			},
		}
	}

	if path != "" {
		uri := path
		if !strings.HasPrefix(uri, "file://") && strings.HasPrefix(uri, "/") {
			uri = "file://" + uri
		}
		result.Locations = []SARIFLocation{
			{
				PhysicalLocation: SARIFPhysicalLocation{
					ArtifactLocation: SARIFArtifactLocation{
						URI: uri,
					},
					Region: defaultSARIFRegion,
				},
			},
		}
	}

	b.results = append(b.results, result)
}

func (b *sarifBuilder) addNormalizedFinding(f *models.NormalizedFinding) {
	if f == nil || f.SARIFRule == nil {
		return
	}
	rawSeverity := f.RawSeverity
	path := f.Path
	remediation := f.Remediation
	complianceTag := f.ComplianceTag
	switch f.SARIFRule.ID {
	case "TAL-CONT-001":
		rawSeverity = "HIGH"
		path = ""
	case "TAL-CRON-001":
		rawSeverity = "CRITICAL"
	case "TAL-ENVF-001":
		remediation = ""
		complianceTag = "CIS-Linux-5.1.8"
	case "TAL-NFS-001":
		rawSeverity = "CRITICAL"
		path = "/etc/exports"
	case "TAL-SUDO-001":
		path = ""
		if rawSeverity == "" {
			rawSeverity = "MEDIUM"
		}
	}
	b.addResult(
		f.SARIFRule.ID,
		f.SARIFRule.Name,
		f.SARIFRule.ShortDescription,
		f.SARIFRule.FullDescription,
		rawSeverity,
		path,
		f.SARIFMessage,
		remediation,
		complianceTag,
		f.ExploitHint,
		f.SARIFRule.Tags,
	)
}

func addSectionSARIFFindings(b *sarifBuilder, report *models.ScanReport, sectionKey string) {
	report.EachSARIFFinding(sectionKey, b.addNormalizedFinding)
}

func estimateSARIFCap(report *models.ScanReport) int {
	if report == nil {
		return 0
	}
	return len(report.Secrets) + len(report.SecretContent) +
		(len(report.SUID)+7)/8 + (len(report.SGID)+7)/8 +
		len(report.SudoPrivileges) + len(report.SudoTokens) + len(report.SudoersDropin) +
		len(report.Capabilities) + len(report.Writeable) +
		len(report.CronJobs) + len(report.CronDirResults) +
		len(report.Wildcards) + len(report.PythonHijack) +
		len(report.NFSExports) +
		len(report.ContainerEscape) +
		len(report.EnvFileResults) + len(report.Logrotate) +
		len(report.ProcEnvResults) +
		len(report.DockerSockets) +
		len(report.TmpfilesD)
}

func mapRiskToSARIFLevel(riskLevel string) string {
	r := strings.ToUpper(riskLevel)
	switch {
	case strings.Contains(r, "CRITICAL") || strings.Contains(r, "HIGH") || strings.Contains(r, "100% CONFIRMED"):
		return "error"
	case strings.Contains(r, "MEDIUM"):
		return "warning"
	case strings.Contains(r, "LOW") || strings.Contains(r, "INFO") || strings.Contains(r, "POTENTIAL"):
		return "note"
	default:
		return "note"
	}
}

// sarifSections defines the exact 20 ScanReport sections mapping to the 19 frozen
// Decision D3 SARIF rules, evaluated in deterministic order.
var sarifSections = []string{
	"Secrets", "SecretContent",
	"SUID", "SGID",
	"SudoPrivileges", "SudoTokens", "SudoersDropin",
	"Capabilities", "Writeable",
	"CronJobs", "CronDirResults",
	"Wildcards", "PythonHijack",
	"NFSExports",
	"ContainerEscape",
	"EnvFileResults", "Logrotate",
	"ProcEnvResults",
	"DockerSockets",
	"TmpfilesD",
}

// GenerateSARIFReport serializes a ScanReport into standardized SARIF v2.1.0 JSON.
func GenerateSARIFReport(report *models.ScanReport) ([]byte, error) {
	builder := newSARIFBuilder(estimateSARIFCap(report))
	for _, sec := range sarifSections {
		addSectionSARIFFindings(builder, report, sec)
	}

	// Build Invocations with Enterprise Summary Metrics
	invocations := []SARIFInvocation{
		{
			ExecutionSuccessful: true,
			StartTimeUTC:        report.ScanTime,
			Properties: map[string]interface{}{
				"targetUser":       report.TargetUser,
				"targetScanPath":   report.TargetScanPath,
				"auditMode":        report.AuditMode,
				"totalFindings":    len(builder.results),
				"criticalFindings": builder.criticals,
				"highFindings":     builder.highs,
				"mediumFindings":   builder.mediums,
				"lowFindings":      builder.lows,
			},
		},
	}

	log := SARIFLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "Talaria",
						Version:        "2.0.0",
						InformationURI: "https://github.com/cetinkayaismail/talaria",
						Rules:          builder.rules,
					},
				},
				Invocations: invocations,
				Results:     builder.results,
			},
		},
	}

	return json.MarshalIndent(log, "", "  ")
}
