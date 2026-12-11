package scanners

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"talaria/models"
	"time"
)

const defaultFlatpakGlobalOverridePath = "/var/lib/flatpak/overrides/global"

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

// matchDangerousFlatpakOverride returns a canonical override token if key/item weakens Flatpak sandboxing.
func matchDangerousFlatpakOverride(key, item string) (string, bool) {
	switch key {
	case "filesystems":
		if item == "host" || strings.HasPrefix(item, "host:") {
			return "filesystems=" + item, true
		}
		if item == "home" || strings.HasPrefix(item, "home:") {
			return "filesystems=" + item, true
		}
	case "shared":
		if item == "network" {
			return "shared=network", true
		}
	case "sockets":
		if item == "session-bus" || item == "system-bus" {
			return key + "=" + item, true
		}
	case "devices":
		if item == "all" {
			return "devices=all", true
		}
	}
	return "", false
}

// parseFlatpakOverrides scans a Flatpak override stream and returns unique dangerous override tokens.
func parseFlatpakOverrides(r io.Reader) []string {
	if r == nil {
		return nil
	}
	var found []string
	seen := make(map[string]bool)
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(scanner.Text()), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		for _, rawItem := range strings.Split(val, ";") {
			item := strings.TrimSpace(rawItem)
			if item == "" || strings.HasPrefix(item, "!") {
				continue
			}
			if token, dangerous := matchDangerousFlatpakOverride(key, item); dangerous && !seen[token] {
				seen[token] = true
				found = append(found, token)
			}
		}
	}
	return found
}

// isFlatpakOverrideWritable evaluates whether globalOverridePath is writable by userCtx (safe when UID == 0).
func isFlatpakOverrideWritable(userCtx *UserContext, info os.FileInfo) bool {
	if info == nil || userCtx == nil {
		return false
	}
	uid, gid := getSyscallOwnership(info)
	mode := uint32(info.Mode().Perm())
	if userCtx.UID != 0 {
		return userCtx.CanWrite(uid, gid, mode)
	}
	return (mode&syscall.S_IWOTH != 0) || (gid != 0 && (mode&syscall.S_IWGRP != 0))
}

// buildFlatpakOverrideResult constructs a SnapAuditResult for a writable or permissive Flatpak global override file.
func buildFlatpakOverrideResult(globalOverridePath string, writable bool, dangerous []string) SnapAuditResult {
	risk := "HIGH"
	var reason, hint string
	if writable {
		risk = "CRITICAL"
		hint = fmt.Sprintf("echo -e '[Context]\\nfilesystems=host;' >> %s && flatpak run <app> # Escape sandbox with host access", globalOverridePath)
		if len(dangerous) > 0 {
			reason = fmt.Sprintf("Flatpak global override '%s' is writable by current user and grants dangerous overrides (%s)", globalOverridePath, strings.Join(dangerous, ", "))
		} else {
			reason = fmt.Sprintf("Flatpak global override '%s' is writable by current user — allows granting host filesystem/bus access to all Flatpak apps", globalOverridePath)
		}
	} else {
		reason = fmt.Sprintf("Flatpak global override '%s' grants dangerous sandbox-weakening permissions (%s) to all Flatpak apps", globalOverridePath, strings.Join(dangerous, ", "))
		hint = "Any installed Flatpak application inherits global overrides and can abuse exposed host filesystem, D-Bus, or device access"
	}
	return SnapAuditResult{
		Path:          globalOverridePath,
		Binary:        "flatpak",
		RiskLevel:     risk,
		Reason:        reason,
		ExploitHint:   hint,
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0644 %s; remove broad global overrides (use per-app overrides instead)", globalOverridePath, globalOverridePath),
		ComplianceTag: "Flatpak-Sandbox-Confinement",
		IsDangerous:   true,
	}
}

// auditFlatpakOverrides audits the Flatpak global overrides file directly without directory traversal.
func auditFlatpakOverrides(globalOverridePath string, userCtx *UserContext) []SnapAuditResult {
	if globalOverridePath == "" {
		globalOverridePath = defaultFlatpakGlobalOverridePath
	}
	info, err := os.Stat(globalOverridePath)
	if err != nil || info.IsDir() {
		return nil
	}
	writable := isFlatpakOverrideWritable(userCtx, info)
	var dangerous []string
	if f, openErr := os.Open(globalOverridePath); openErr == nil {
		dangerous = parseFlatpakOverrides(f)
		_ = f.Close()
	}
	if !writable && len(dangerous) == 0 {
		return nil
	}
	return []SnapAuditResult{buildFlatpakOverrideResult(globalOverridePath, writable, dangerous)}
}

var flatpakGlobalOverridePath = defaultFlatpakGlobalOverridePath

func scanSnapAuditInternal(confinePaths []string, snapdVer, flatpakVer, snapDir string, checkSUID bool) ([]SnapAuditResult, error) {
	results := auditSnapConfinePaths(confinePaths, snapdVer, checkSUID)
	if res, ok := auditFlatpakVersion(flatpakVer); ok {
		results = append(results, res)
	}
	results = append(results, auditSnapDevmodePackages(snapDir)...)
	results = append(results, auditFlatpakOverrides(flatpakGlobalOverridePath, GetUserContext())...)
	return results, nil
}
