package scanners

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"talaria/models"
	"time"
)

// SnapAuditResult represents an audit finding for a vulnerable or misconfigured snapd/flatpak component.
type SnapAuditResult = models.SnapAuditResult

var snapConfineCandidatePaths = []string{
	"/usr/lib/snapd/snap-confine",
	"/usr/libexec/snapd/snap-confine",
}

// readSnapdVersion runs `snapd --version` or `snap --version` to extract the snapd version.
func readSnapdVersion() string {
	for _, cmdName := range []string{"snapd", "snap"} {
		path, err := exec.LookPath(cmdName)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		cmd := exec.CommandContext(ctx, path, "--version")
		out, err := cmd.Output()
		cancel()
		if err != nil {
			continue
		}
		scanner := newLineScanner(strings.NewReader(string(out)))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "snapd ") {
				return strings.TrimSpace(strings.TrimPrefix(line, "snapd "))
			}
		}
	}
	return ""
}

// readFlatpakVersion runs `flatpak --version` to extract flatpak version.
func readFlatpakVersion() string {
	path, err := exec.LookPath("flatpak")
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(out))
	if strings.HasPrefix(line, "Flatpak ") {
		return strings.TrimSpace(strings.TrimPrefix(line, "Flatpak "))
	}
	return ""
}

// ScanSnapAudit audits snap-confine, snapd, flatpak helpers, and snap package confinement modes.
func ScanSnapAudit() ([]SnapAuditResult, error) {
	snapdVer := readSnapdVersion()
	flatpakVer := readFlatpakVersion()
	return scanSnapAuditInternal(snapConfineCandidatePaths, snapdVer, flatpakVer, "/snap", true)
}

// classifySnapConfineVersion maps a snapd version to a known snap-confine CVE finding, if vulnerable.
func classifySnapConfineVersion(confinePath, snapdVer string) (SnapAuditResult, bool) {
	if snapdVer == "" {
		return SnapAuditResult{}, false
	}
	var cve, reason, hint string
	switch {
	case compareDistroVersions(snapdVer, "2.54.3") < 0:
		// CVE-2021-44731: snap-confine race condition sandbox escape (fixed in 2.54.3)
		cve = "CVE-2021-44731"
		reason = fmt.Sprintf("snap-confine has SUID bit set and snapd version '%s' is vulnerable to CVE-2021-44731 (race condition root escape)", snapdVer)
		hint = "Public exploit available: local race condition in snap-confine grants root shell"
	case compareDistroVersions(snapdVer, "2.57.6") < 0:
		// CVE-2022-3328: multipathd symlink & snap-confine race
		cve = "CVE-2022-3328"
		reason = fmt.Sprintf("snap-confine has SUID bit set and snapd version '%s' is vulnerable to CVE-2022-3328 (snap-confine race condition)", snapdVer)
		hint = "Public exploit available: Qualys Advisory CVE-2022-3328"
	default:
		return SnapAuditResult{}, false
	}
	return SnapAuditResult{
		Path:          confinePath,
		Binary:        "snap-confine",
		Version:       snapdVer,
		RiskLevel:     "CRITICAL",
		Reason:        reason,
		CVE:           cve,
		ExploitHint:   hint,
		Remediation:   "apt-get update && apt-get install --only-upgrade snapd",
		ComplianceTag: cve,
		IsDangerous:   true,
	}, true
}

// classifyFlatpakVersion maps a flatpak version to CVE-2021-41133 if vulnerable (< 1.10.4).
func classifyFlatpakVersion(flatpakPath, flatpakVer string) (SnapAuditResult, bool) {
	if flatpakVer == "" || compareDistroVersions(flatpakVer, "1.10.4") >= 0 {
		return SnapAuditResult{}, false
	}
	return SnapAuditResult{
		Path:          flatpakPath,
		Binary:        "flatpak",
		Version:       flatpakVer,
		RiskLevel:     "HIGH",
		Reason:        fmt.Sprintf("Flatpak version '%s' is vulnerable to CVE-2021-41133 (unprivileged portal sandbox bypass)", flatpakVer),
		CVE:           "CVE-2021-41133",
		ExploitHint:   "Sandbox escape via portal interface allows arbitrary command execution outside container",
		Remediation:   "Upgrade flatpak to >= 1.10.4",
		ComplianceTag: "CVE-2021-41133",
		IsDangerous:   false,
	}, true
}

// parseSnapDevmode parses a snap.yaml stream and reports whether confinement is set to devmode.
func parseSnapDevmode(r io.Reader) bool {
	if r == nil {
		return false
	}
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(scanner.Text()), "\ufeff"))
		if strings.HasPrefix(line, "confinement:") && strings.Contains(line, "devmode") {
			return true
		}
	}
	return false
}

// buildSnapDevmodeResult constructs a finding for a snap package configured with devmode confinement.
func buildSnapDevmodeResult(metaPath, snapName string) SnapAuditResult {
	return SnapAuditResult{
		Path:          metaPath,
		Binary:        snapName,
		RiskLevel:     "MEDIUM",
		Reason:        fmt.Sprintf("Snap package '%s' is configured with 'confinement: devmode' — runs with full host system access and bypasses AppArmor sandboxing", snapName),
		Remediation:   fmt.Sprintf("Reinstall snap '%s' in strict mode: snap refresh %s --jailmode", snapName, snapName),
		ComplianceTag: "AppArmor-Snap-Confinement",
		IsDangerous:   false,
	}
}

// auditSnapConfinePaths checks candidate snap-confine binaries for SUID exposure on vulnerable snapd versions.
func auditSnapConfinePaths(confinePaths []string, snapdVer string, checkSUID bool) []SnapAuditResult {
	var results []SnapAuditResult
	for _, confinePath := range confinePaths {
		info, err := os.Stat(confinePath)
		if err != nil {
			continue
		}
		// Pre-condition: Is SUID bit set?
		if checkSUID && (info.Mode()&os.ModeSetuid == 0) {
			// SUID bit was removed/mitigated -> do not flag as critical SUID vulnerability
			continue
		}
		if res, ok := classifySnapConfineVersion(confinePath, snapdVer); ok {
			results = append(results, res)
		}
	}
	return results
}

// auditFlatpakVersion resolves the flatpak binary path and classifies the given flatpak version.
func auditFlatpakVersion(flatpakVer string) (SnapAuditResult, bool) {
	if flatpakVer == "" {
		return SnapAuditResult{}, false
	}
	flatpakPath := "/usr/bin/flatpak"
	if lp, err := exec.LookPath("flatpak"); err == nil {
		flatpakPath = lp
	}
	return classifyFlatpakVersion(flatpakPath, flatpakVer)
}

func isSnapDevmodeFile(metaPath string) bool {
	f, err := os.Open(metaPath)
	if err != nil {
		return false
	}
	defer f.Close()
	return parseSnapDevmode(f)
}

// auditSnapDevmodePackages scans installed snap metadata under snapDir for devmode confinement.
func auditSnapDevmodePackages(snapDir string) []SnapAuditResult {
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		return nil
	}
	var results []SnapAuditResult
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == "bin" {
			continue
		}
		metaPath := filepath.Join(snapDir, entry.Name(), "current", "meta", "snap.yaml")
		if isSnapDevmodeFile(metaPath) {
			results = append(results, buildSnapDevmodeResult(metaPath, entry.Name()))
		}
	}
	return results
}

func scanSnapAuditInternal(confinePaths []string, snapdVer, flatpakVer, snapDir string, checkSUID bool) ([]SnapAuditResult, error) {
	results := auditSnapConfinePaths(confinePaths, snapdVer, checkSUID)
	if res, ok := auditFlatpakVersion(flatpakVer); ok {
		results = append(results, res)
	}
	results = append(results, auditSnapDevmodePackages(snapDir)...)
	return results, nil
}
