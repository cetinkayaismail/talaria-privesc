package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"talaria/models"
)

// VenvWrapResult represents a vulnerable virtualenv or wrapper script finding.
type VenvWrapResult = models.VenvWrapResult

var venvSearchDirs = []string{
	"/opt",
	"/var/www",
	"/usr/local",
	"/srv",
}

// ScanVirtualEnvsAndWrappers audits Python/Node virtual environments and executable wrapper scripts.
func ScanVirtualEnvsAndWrappers() ([]VenvWrapResult, error) {
	var results []VenvWrapResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	// 1. Audit /usr/local/bin and /usr/local/sbin wrapper scripts
	wrapperDirs := []string{"/usr/local/bin", "/usr/local/sbin"}
	for _, dir := range wrapperDirs {
		results = append(results, auditWrapperDir(dir, userCtx)...)
	}

	// 2. Scan virtual environments in common application paths
	for _, baseDir := range venvSearchDirs {
		results = append(results, auditVenvBaseDir(baseDir, userCtx)...)
	}

	return results, nil
}

// auditWrapperDir scans non-directory entries in a wrapper directory for writable scripts.
func auditWrapperDir(dir string, userCtx *UserContext) []VenvWrapResult {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	var results []VenvWrapResult
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		scriptPath := filepath.Join(dir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if isStatWritable(info, userCtx) {
			results = append(results, buildVenvWrapResult("WrapperScript", scriptPath))
		}
	}
	return results
}

// auditVenvBaseDir iterates subdirectories under a base search path and audits each as a venv.
func auditVenvBaseDir(baseDir string, userCtx *UserContext) []VenvWrapResult {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return nil
	}

	var results []VenvWrapResult
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		subPath := filepath.Join(baseDir, entry.Name())
		results = append(results, auditVenvPath(subPath, userCtx)...)
	}
	return results
}

// auditVenvPath checks a candidate venv directory for a writable bin/activate and site-packages.
func auditVenvPath(subPath string, userCtx *UserContext) []VenvWrapResult {
	activatePath := filepath.Join(subPath, "bin", "activate")
	actInfo, err := os.Stat(activatePath)
	if err != nil {
		return nil
	}

	var results []VenvWrapResult
	if isStatWritable(actInfo, userCtx) {
		results = append(results, buildVenvWrapResult("VirtualEnv", activatePath))
	}
	results = append(results, auditVenvSitePackages(subPath, userCtx)...)
	return results
}

// auditVenvSitePackages checks python* subdirectories under lib/ for writable site-packages directories.
func auditVenvSitePackages(subPath string, userCtx *UserContext) []VenvWrapResult {
	libDir := filepath.Join(subPath, "lib")
	pyDirs, err := os.ReadDir(libDir)
	if err != nil {
		return nil
	}

	var results []VenvWrapResult
	for _, pyDir := range pyDirs {
		if !strings.HasPrefix(pyDir.Name(), "python") {
			continue
		}
		spPath := filepath.Join(libDir, pyDir.Name(), "site-packages")
		if spInfo, err := os.Stat(spPath); err == nil && isStatWritable(spInfo, userCtx) {
			results = append(results, buildVenvWrapResult("SitePackages", spPath))
		}
	}
	return results
}

// buildVenvWrapResult constructs a standardized finding for a writable wrapper script, venv activate, or site-packages path.
func buildVenvWrapResult(targetType, path string) VenvWrapResult {
	res := VenvWrapResult{
		Path:          path,
		TargetType:    targetType,
		RiskLevel:     "CRITICAL",
		ComplianceTag: "CIS-Linux-5.4.4 / NIST-SI-7",
		IsDangerous:   true,
	}

	switch targetType {
	case "WrapperScript":
		res.Reason = fmt.Sprintf("Wrapper executable '%s' is writable by current user — if executed by root or admin users, grants code execution", path)
		res.ExploitHint = fmt.Sprintf("echo 'cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash' >> %s", path)
		res.Remediation = fmt.Sprintf("chown root:root %s && chmod 0755 %s", path, path)
	case "VirtualEnv":
		res.Reason = fmt.Sprintf("Virtualenv activation script '%s' is writable by current user", path)
		res.ExploitHint = fmt.Sprintf("echo '/tmp/payload.sh' >> %s", path)
		res.Remediation = fmt.Sprintf("chown root:root %s && chmod 0644 %s", path, path)
	case "SitePackages":
		res.Reason = fmt.Sprintf("Python site-packages directory '%s' is writable — poisoning packages executed by root services yields root execution", path)
		res.ExploitHint = fmt.Sprintf("Inject malicious payload into any module under %s", path)
		res.Remediation = fmt.Sprintf("chown -R root:root %s && chmod -R 0755 %s", path, path)
	}

	return res
}
