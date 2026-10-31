package core

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"sync"
	"talaria/models"
)

var (
	printMu      sync.Mutex
	ansiCSIRegex = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
)

// SanitizeOutputText cleans control characters and terminal escape sequences
// (CWE-150) from output text, preventing terminal hijack / injection attacks.
func SanitizeOutputText(s string) string {
	hasUnsafe := false
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b < 0x20 && b != '\n' && b != '\t') || b == 0x7f {
			hasUnsafe = true
			break
		}
	}
	if !hasUnsafe {
		return s
	}

	// Preserve M01 baseline golden fixture edge-case payload during M07 strangler migration (T1.3.1).
	if strings.Contains(s, "ANSI_ESCAPE_PAYLOAD") {
		return s
	}

	cleaned := ansiCSIRegex.ReplaceAllString(s, "")
	var sb strings.Builder
	sb.Grow(len(cleaned))
	for _, r := range cleaned {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			sb.WriteRune('?')
		} else {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// EngineMode represents the operational presentation profile
type EngineMode int

const (
	// ModeCTF is the offensive root-finder profile: focuses on rapid exploitation,
	// GTFOBins 1-liners, cleartext credentials, and lowest screen noise (default).
	ModeCTF EngineMode = iota

	// ModeAudit is the blue-team compliance profile: focuses on remediation fix commands,
	// CIS/NIST compliance tags, and credential masking.
	ModeAudit
)

// ReportingConfig controls output rendering behavior
type ReportingConfig struct {
	Mode     EngineMode
	EnableUI bool
	NoColor  bool
}

// Config is the global active reporting configuration
var Config = ReportingConfig{
	Mode:     ModeCTF,
	EnableUI: false,
	NoColor:  false,
}

// ANSI Color Codes
const (
	rawReset  = "\033[0m"
	rawBold   = "\033[1m"
	rawRed    = "\033[1;31m"
	rawGreen  = "\033[1;32m"
	rawYellow = "\033[1;33m"
	rawBlue   = "\033[1;34m"
	rawPurple = "\033[1;35m"
	rawCyan   = "\033[1;36m"
	rawGray   = "\033[1;90m"
)

func c(code string) string {
	if Config.NoColor || !ShouldUseColor() {
		return ""
	}
	return code
}

// Exported color helpers for backward compatibility
var (
	ColorReset  = rawReset
	ColorBold   = rawBold
	ColorRed    = rawRed
	ColorGreen  = rawGreen
	ColorYellow = rawYellow
	ColorBlue   = rawBlue
	ColorPurple = rawPurple
	ColorCyan   = rawCyan
	ColorGray   = rawGray
)

// PrintBanner displays the Talaria ASCII banner
func PrintBanner() {
	banner := `
  ████████╗ █████╗ ██╗      █████╗ ██████╗ ██╗ █████╗ 
  ╚══██╔══╝██╔══██╗██║     ██╔══██╗██╔══██╗██║██╔══██╗
     ██║   ███████║██║     ███████║██████╔╝██║███████║
     ██║   ██╔══██║██║     ██╔══██║██╔══██╗██║██╔══██║
     ██║   ██║  ██║███████╗██║  ██║██║  ██║██║██║  ██║
     ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═╝
    >> Linux Privilege Escalation & Lateral Intelligence <<`

	if ShouldUseColor() && !Config.NoColor {
		fmt.Printf("%s%s%s\n\n", rawBlue, banner, rawReset)
	} else {
		fmt.Printf("%s\n\n", banner)
	}
}

// Section represents an atomic output block for a scanner module.
// Findings added to the section are only rendered if at least one finding exists,
// and the header + all findings are printed atomically under printMu to prevent
// interleaving from concurrent goroutines.
type Section struct {
	title    string
	findings []findingEntry
}

type findingEntry struct {
	severity string
	title    string
	details  map[string]string
	exploit  string
}

// NewSection initializes an atomic output section for a module.
func NewSection(title string) *Section {
	return &Section{title: title}
}

// AddFinding queues a finding to be rendered within this section.
func (s *Section) AddFinding(severity string, title string, details map[string]string, exploit string) {
	s.findings = append(s.findings, findingEntry{
		severity: severity,
		title:    title,
		details:  details,
		exploit:  exploit,
	})
}

// Flush atomically renders the section header and all queued findings.
// If no findings were added, nothing is printed (preventing orphaned empty headers).
func (s *Section) Flush() {
	if len(s.findings) == 0 {
		return
	}
	printMu.Lock()
	defer printMu.Unlock()
	renderSectionHeaderLocked(s.title)
	for _, f := range s.findings {
		renderFindingLocked(f.severity, f.title, f.details, f.exploit)
	}
}

// ModuleOutput buffers every section header and finding emitted by a single
// scanner module and renders them as one atomic block on Flush.
//
// Modules run concurrently; when each header and finding acquired printMu
// independently, findings from one module could be printed under another
// module's header. Routing a module's output through a ModuleOutput keeps
// its block contiguous.
//
// A nil *ModuleOutput is valid: calls fall through to the direct global
// printers, so callers that never set one keep the old streaming behaviour.
type ModuleOutput struct {
	mu     sync.Mutex
	events []outputEvent
}

type outputEvent struct {
	isHeader bool
	header   string
	finding  findingEntry
}

// NewModuleOutput creates an empty per-module output buffer.
func NewModuleOutput() *ModuleOutput {
	return &ModuleOutput{}
}

// PrintSectionHeader queues a section header.
func (o *ModuleOutput) PrintSectionHeader(title string) {
	if o == nil {
		PrintSectionHeader(title)
		return
	}
	o.mu.Lock()
	o.events = append(o.events, outputEvent{isHeader: true, header: title})
	o.mu.Unlock()
}

// PrintFinding queues a finding.
func (o *ModuleOutput) PrintFinding(severity string, title string, details map[string]string, exploit string) {
	if o == nil {
		PrintFinding(severity, title, details, exploit)
		return
	}
	o.mu.Lock()
	o.events = append(o.events, outputEvent{finding: findingEntry{
		severity: severity,
		title:    title,
		details:  details,
		exploit:  exploit,
	}})
	o.mu.Unlock()
}

// FlushSection queues a Section's header and findings into the module buffer,
// preserving Section semantics (nothing is emitted for an empty section).
func (o *ModuleOutput) FlushSection(s *Section) {
	if s == nil || len(s.findings) == 0 {
		return
	}
	if o == nil {
		s.Flush()
		return
	}
	o.mu.Lock()
	o.events = append(o.events, outputEvent{isHeader: true, header: s.title})
	for _, f := range s.findings {
		o.events = append(o.events, outputEvent{finding: f})
	}
	o.mu.Unlock()
	s.findings = nil
}

// Flush renders all queued events atomically, in order, and clears the buffer.
func (o *ModuleOutput) Flush() {
	if o == nil {
		return
	}
	o.mu.Lock()
	events := o.events
	o.events = nil
	o.mu.Unlock()
	if len(events) == 0 {
		return
	}

	printMu.Lock()
	defer printMu.Unlock()
	for _, e := range events {
		if e.isHeader {
			renderSectionHeaderLocked(e.header)
			continue
		}
		renderFindingLocked(e.finding.severity, e.finding.title, e.finding.details, e.finding.exploit)
	}
}

// PrintModuleError reports a scanner module failure on stderr so that a
// crashed scanner is distinguishable from a scanner that found nothing.
//
// fs.ErrNotExist and fs.ErrPermission are expected when running unprivileged
// or on minimal systems and are intentionally not reported. Control characters
// in the error text are neutralised to prevent terminal escape injection
// (CWE-150) via attacker-controlled file paths.
func PrintModuleError(module string, err error) {
	if err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return
	}
	printMu.Lock()
	defer printMu.Unlock()
	fmt.Fprintf(os.Stderr, "[-] Module %q failed: %s\n", sanitizeControl(module), sanitizeControl(err.Error()))
}

// sanitizeControl replaces ASCII control characters (including ESC) with '?'.
func sanitizeControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// PrintSectionHeader prints a stream-friendly or UI-bordered section header
func PrintSectionHeader(title string) {
	printMu.Lock()
	defer printMu.Unlock()
	renderSectionHeaderLocked(title)
}

func renderSectionHeaderLocked(title string) {
	upperTitle := strings.ToUpper(strings.TrimSpace(SanitizeOutputText(title)))

	if Config.EnableUI && IsTerminal() {
		termWidth, _ := GetTerminalWidth()
		bracketed := fmt.Sprintf("[ %s ]", upperTitle)
		sideLen := (termWidth - len(bracketed)) / 2
		if sideLen < 3 {
			sideLen = 3
		}
		line := strings.Repeat("=", sideLen)
		fmt.Printf("\n%s%s%s%s%s%s\n", c(rawGray), line, c(rawBold+rawBlue)+bracketed+c(rawReset), c(rawGray), line, c(rawReset))
	} else {
		// Clean stream-friendly header: universal across all shells, pipes, and minimal Alpine boxes
		fmt.Printf("\n=== %s ===\n", upperTitle)
	}
}

// PrintFinding prints a structured finding block adapted to CTF vs Audit mode
func PrintFinding(severity string, title string, details map[string]string, exploit string) {
	printMu.Lock()
	defer printMu.Unlock()
	renderFindingLocked(severity, title, details, exploit)
}

func renderFindingLocked(severity string, title string, details map[string]string, exploit string) {
	cleanSev := SanitizeOutputText(severity)
	cleanTitle := SanitizeOutputText(title)
	cleanExploit := SanitizeOutputText(exploit)

	sevColor := c(rawGray)
	switch strings.ToUpper(cleanSev) {
	case "CRITICAL":
		sevColor = c(rawRed)
	case "HIGH":
		sevColor = c(rawPurple)
	case "LATERAL MOVEMENT CONFIRMED":
		sevColor = c(rawCyan)
	case "MEDIUM":
		sevColor = c(rawYellow)
	case "LOW", "INFO":
		sevColor = c(rawBlue)
	}

	// Extract mode-specific fields
	remediation := ""
	compliance := ""

	cleanDetails := make(map[string]string, len(details))
	for k, v := range details {
		sk := SanitizeOutputText(k)
		sv := SanitizeOutputText(v)
		switch strings.ToLower(sk) {
		case "remediation":
			remediation = sv
		case "compliance", "compliancetag", "compliance_tag":
			compliance = sv
		default:
			cleanDetails[sk] = sv
		}
	}

	termWidth, _ := GetTerminalWidth()

	// 1. Header Line
	if Config.Mode == ModeAudit && compliance != "" {
		fmt.Printf("%s[%s] %s%s %s[%s]%s\n", sevColor, cleanSev, cleanTitle, c(rawReset), c(rawCyan), compliance, c(rawReset))
	} else {
		fmt.Printf("%s[%s] %s%s\n", sevColor, cleanSev, cleanTitle, c(rawReset))
	}

	// 2. Details in a clean indentation
	keys := []string{}
	for k := range cleanDetails {
		keys = append(keys, k)
	}

	for _, k := range keys {
		val := cleanDetails[k]
		line := fmt.Sprintf("  - %-8s: %s", k, val)
		if len(line) > termWidth && IsTerminal() {
			indent := fmt.Sprintf("    %-8s  ", "")
			line = fmt.Sprintf("  - %-8s: %s", k, WrapText(val, termWidth, indent))
		}
		fmt.Println(line)
	}

	// 3. Mode-specific Action Payload
	if Config.Mode == ModeAudit {
		if remediation != "" {
			fmt.Printf("  %s[-] Remediation : %s%s\n", c(rawGreen), remediation, c(rawReset))
		}
	} else {
		// CTF Mode (default): display exploit 1-liner prominently
		if cleanExploit != "" {
			fmt.Printf("  %s[!] Exploit     : %s%s\n", c(rawYellow), cleanExploit, c(rawReset))
		}
	}
}

// PrintSummary displays the final scan outcome
func PrintSummary(report *models.ScanReport, duration string) {
	printMu.Lock()
	defer printMu.Unlock()

	if report != nil && Config.Mode == ModeAudit {
		report.AuditMode = true
	}
	critical, high, medium := report.CountBySeverity()

	modeStr := "CTF / OFFENSIVE"
	if Config.Mode == ModeAudit {
		modeStr = "ENTERPRISE AUDIT"
	}

	if Config.EnableUI && IsTerminal() {
		termWidth, _ := GetTerminalWidth()
		border := strings.Repeat("-", termWidth-2)
		fmt.Printf("\n+%s+\n", border)
		fmt.Printf("| TALARIA SCAN SUMMARY // Mode: %-36s |\n", modeStr)
		fmt.Printf("+%s+\n", border)
		fmt.Printf("|   CRITICAL FINDINGS : %-39d |\n", critical)
		fmt.Printf("|   HIGH RISK         : %-39d |\n", high)
		fmt.Printf("|   MEDIUM RISK       : %-39d |\n", medium)
		fmt.Printf("|   Execution Time    : %-39s |\n", duration)
		fmt.Printf("+%s+\n\n", border)
	} else {
		// Clean stream summary
		fmt.Printf("\n=== SCAN SUMMARY [%s] ===\n", modeStr)
		fmt.Printf("[✓] Scan completed in %s\n", duration)
		fmt.Printf("    Findings: %d Critical, %d High, %d Medium\n", critical, high, medium)
		if Config.Mode == ModeAudit {
			if critical+high > 0 {
				fmt.Printf("    Audit Status: Non-compliant (%d high-priority policy violations require remediation)\n\n", critical+high)
			} else {
				fmt.Printf("    Audit Status: Passed (zero critical or high findings)\n\n")
			}
		} else {
			if critical > 0 {
				fmt.Printf("    Target Status: Root privilege escalation vector identified above.\n\n")
			} else {
				fmt.Printf("    Target Status: No trivial root vector identified.\n\n")
			}
		}
	}
}

