package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

const maxVenvWalkDepth = 3

type dirVisitKey struct {
	hasInode bool
	dev      uint64
	ino      uint64
	path     string
}

type venvWalkState struct {
	userCtx           *UserContext
	visitedDirs       map[dirVisitKey]bool
	visitedContainers map[dirVisitKey]bool
	visitedPackages   map[dirVisitKey]bool
}

// getDirVisitKey computes a canonical identity for a directory to prevent symlink loops and duplicate scans.
func getDirVisitKey(path string, info os.FileInfo) dirVisitKey {
	if info != nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat != nil && stat.Ino != 0 {
			return dirVisitKey{
				hasInode: true,
				dev:      uint64(stat.Dev),
				ino:      uint64(stat.Ino),
			}
		}
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return dirVisitKey{path: resolved}
	}
	return dirVisitKey{path: filepath.Clean(path)}
}

// ScanVirtualEnvsAndWrappers audits Python/Node virtual environments and executable wrapper scripts.
func ScanVirtualEnvsAndWrappers() ([]VenvWrapResult, error) {
	wrapperDirs := []string{"/usr/local/bin", "/usr/local/sbin"}
	return scanVirtualEnvsAndWrappersInternal(wrapperDirs, venvSearchDirs)
}

// scanVirtualEnvsAndWrappersInternal audits the provided wrapper and virtualenv search directories.
func scanVirtualEnvsAndWrappersInternal(wrapperDirs, venvDirs []string) ([]VenvWrapResult, error) {
	var results []VenvWrapResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	seenWrapperDirs := make(map[dirVisitKey]bool, len(wrapperDirs))
	for _, dir := range wrapperDirs {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		key := getDirVisitKey(dir, info)
		if seenWrapperDirs[key] {
			continue
		}
		seenWrapperDirs[key] = true
		results = append(results, auditWrapperDir(dir, userCtx)...)
	}

	seenVenvDirs := make(map[dirVisitKey]bool, len(venvDirs))
	for _, baseDir := range venvDirs {
		info, err := os.Stat(baseDir)
		if err != nil || !info.IsDir() {
			continue
		}
		key := getDirVisitKey(baseDir, info)
		if seenVenvDirs[key] {
			continue
		}
		seenVenvDirs[key] = true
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

// auditVenvBaseDir recursively audits subdirectories up to maxVenvWalkDepth under a base search path.
func auditVenvBaseDir(baseDir string, userCtx *UserContext) []VenvWrapResult {
	if userCtx == nil {
		return nil
	}
	baseInfo, err := os.Stat(baseDir)
	if err != nil || !baseInfo.IsDir() {
		return nil
	}

	state := &venvWalkState{
		userCtx: userCtx,
		visitedDirs: map[dirVisitKey]bool{
			getDirVisitKey(baseDir, baseInfo): true,
		},
		visitedContainers: make(map[dirVisitKey]bool),
		visitedPackages:   make(map[dirVisitKey]bool),
	}
	return walkVenvDir(baseDir, 0, state)
}

// walkVenvDir walks subdirectories up to maxVenvWalkDepth, pruning ignored subtrees and venv/package roots.
func walkVenvDir(dir string, depth int, state *venvWalkState) []VenvWrapResult {
	if depth >= maxVenvWalkDepth {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	var results []VenvWrapResult
	for _, entry := range entries {
		name := entry.Name()
		subPath := filepath.Join(dir, name)
		if isPrunedVenvSubdir(subPath, name) {
			continue
		}
		subInfo, err := os.Stat(subPath)
		if err != nil || !subInfo.IsDir() {
			continue
		}
		key := getDirVisitKey(subPath, subInfo)
		if state.visitedDirs[key] {
			continue
		}
		state.visitedDirs[key] = true

		results = append(results, auditVenvPathWithVisited(subPath, state.userCtx, state.visitedContainers, state.visitedPackages)...)
		if depth+1 < maxVenvWalkDepth && !shouldStopVenvRecursion(subPath) {
			results = append(results, walkVenvDir(subPath, depth+1, state)...)
		}
	}
	return results
}

// isPrunedVenvSubdir reports whether a subdirectory should be skipped during virtualenv discovery.
func isPrunedVenvSubdir(path, name string) bool {
	if ShouldIgnore(path) {
		return true
	}
	switch name {
	case ".git", "node_modules", "__pycache__", ".cache", "vendor", ".svn":
		return true
	}
	return false
}

// shouldStopVenvRecursion reports whether dir is a venv or package container whose subtree should not be walked further.
func shouldStopVenvRecursion(dir string) bool {
	switch filepath.Base(dir) {
	case "site-packages", "dist-packages", "lib", "lib64":
		return true
	}
	actInfo, err := os.Stat(filepath.Join(dir, "bin", "activate"))
	return err == nil && !actInfo.IsDir()
}

// auditVenvPathWithVisited checks a candidate directory using shared container/package deduplication maps.
func auditVenvPathWithVisited(subPath string, userCtx *UserContext, visitedContainers, visitedPackages map[dirVisitKey]bool) []VenvWrapResult {
	if userCtx == nil {
		return nil
	}

	var results []VenvWrapResult
	activatePath := filepath.Join(subPath, "bin", "activate")
	if actInfo, err := os.Stat(activatePath); err == nil && !actInfo.IsDir() && isStatWritable(actInfo, userCtx) {
		results = append(results, buildVenvWrapResult("VirtualEnv", activatePath))
	}

	results = append(results, auditVenvSitePackagesWithVisited(subPath, userCtx, visitedContainers, visitedPackages)...)
	return results
}

// auditVenvSitePackagesWithVisited checks lib/lib64 python* and standalone site/dist-packages using shared visited maps.
func auditVenvSitePackagesWithVisited(subPath string, userCtx *UserContext, visitedContainers, visitedPackages map[dirVisitKey]bool) []VenvWrapResult {
	if userCtx == nil {
		return nil
	}

	var results []VenvWrapResult
	base := filepath.Base(subPath)
	if base == "site-packages" || base == "dist-packages" {
		results = append(results, checkSitePackageDir(subPath, userCtx, visitedPackages)...)
	}

	for _, libName := range []string{"lib", "lib64"} {
		results = append(results, auditPythonContainerDir(filepath.Join(subPath, libName), userCtx, visitedContainers, visitedPackages)...)
	}

	results = append(results, auditPythonContainerDir(subPath, userCtx, visitedContainers, visitedPackages)...)

	for _, pkgName := range []string{"site-packages", "dist-packages"} {
		results = append(results, checkSitePackageDir(filepath.Join(subPath, pkgName), userCtx, visitedPackages)...)
	}

	return results
}

// auditPythonContainerDir scans python* subdirectories within a container dir for writable site/dist-packages.
func auditPythonContainerDir(containerDir string, userCtx *UserContext, visitedContainers, visitedPackages map[dirVisitKey]bool) []VenvWrapResult {
	info, err := os.Stat(containerDir)
	if err != nil || !info.IsDir() {
		return nil
	}
	key := getDirVisitKey(containerDir, info)
	if visitedContainers[key] {
		return nil
	}
	visitedContainers[key] = true

	entries, err := os.ReadDir(containerDir)
	if err != nil {
		return nil
	}

	var results []VenvWrapResult
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "python") {
			continue
		}
		pyPath := filepath.Join(containerDir, entry.Name())
		for _, pkgName := range []string{"site-packages", "dist-packages"} {
			results = append(results, checkSitePackageDir(filepath.Join(pyPath, pkgName), userCtx, visitedPackages)...)
		}
	}
	return results
}

// checkSitePackageDir checks whether a single site-packages/dist-packages directory exists, is unvisited, and is writable.
func checkSitePackageDir(pkgPath string, userCtx *UserContext, visited map[dirVisitKey]bool) []VenvWrapResult {
	info, err := os.Stat(pkgPath)
	if err != nil || !info.IsDir() {
		return nil
	}
	key := getDirVisitKey(pkgPath, info)
	if visited[key] {
		return nil
	}
	visited[key] = true

	if isStatWritable(info, userCtx) {
		return []VenvWrapResult{buildVenvWrapResult("SitePackages", pkgPath)}
	}
	return nil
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
