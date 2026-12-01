package scanners

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"talaria/models"

	"talaria/internal/walkpool"
)

// WriteableResult aliases the shared writable-file finding model.
type WriteableResult = models.WriteableResult

// writeableDangerousBinaries lists binary basenames that elevate writable-file risk to HIGH.
var writeableDangerousBinaries = []string{"bash", "python", "perl", "vim", "find", "cp", "mv"}

// writeableTempDirs lists world-writable temp prefixes where current-user files are filtered as noise.
var writeableTempDirs = []string{"/tmp", "/var/tmp", "/dev/shm"}

// writeableSensitiveRootFiles lists critical root-owned system files flagged as CRITICAL when writable.
var writeableSensitiveRootFiles = []string{"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/crontab", "/etc/hosts", "/etc/ld.so.preload"}

// motdHijackTarget describes a login-script directory audited by ScanMotdProfiledHijack.
type motdHijackTarget struct {
	path       string
	dirType    string
	fileType   string
	dirReason  string
	fileReason string
}

// defaultMotdHijackTargets lists standard profile.d and update-motd.d directories checked for hijack vectors.
var defaultMotdHijackTargets = []motdHijackTarget{
	{
		path:       "/etc/profile.d",
		dirType:    "Writable profile.d Directory",
		fileType:   "Writable profile.d Script",
		dirReason:  "The profile.d directory is writable. Attackers can plant a new script to execute automatically when any user logs in.",
		fileReason: "A profile.d script is writable. Attackers can modify it to execute malicious commands when any user logs in.",
	},
	{
		path:       "/etc/update-motd.d",
		dirType:    "Writable update-motd.d Directory",
		fileType:   "Writable update-motd.d Script",
		dirReason:  "The update-motd.d directory is writable. Attackers can plant a new script to execute automatically as root on login.",
		fileReason: "An update-motd.d script is writable. Attackers can modify it to execute malicious commands as root on login.",
	},
}

// isUserOwnedTempPath reports whether path is owned by currentUID inside a standard temp directory.
func isUserOwnedTempPath(path string, ownerUID, currentUID int) bool {
	if ownerUID != currentUID {
		return false
	}
	for _, tempDir := range writeableTempDirs {
		if strings.HasPrefix(path, tempDir+"/") {
			return true
		}
	}
	return false
}

// isWriteableExecutable checks execute bits and downgrades non-SUID scratch/empty files lacking a shebang.
func isWriteableExecutable(path string, info os.FileInfo, isSUID bool) bool {
	isExecutable := info.Mode()&0111 != 0
	if !isExecutable || isSUID {
		return isExecutable
	}

	fileName := filepath.Base(path)
	ext := strings.ToLower(filepath.Ext(fileName))
	if info.Size() == 0 || ext == ".lock" || ext == ".pid" || ext == ".sock" || ext == ".socket" || ext == ".log" || ext == ".tmp" || strings.HasPrefix(fileName, ".") {
		// Verify if it has a shebang before assuming it's executable code
		return hasShebang(path)
	}
	return true
}

// classifyWritableSUID builds a CRITICAL WriteableResult for a writable SUID binary.
func classifyWritableSUID(path string, ownerUID int, currentUserOwns, isExecutable bool) WriteableResult {
	return WriteableResult{
		Path:            path,
		OwnerUID:        ownerUID,
		CurrentUserOwns: currentUserOwns,
		IsExecutable:    isExecutable,
		IsDangerous:     true,
		Type:            "SUID Writable",
		RiskLevel:       "CRITICAL",
		Reason:          "SUID binary is writable. Attackers can overwrite it to gain immediate root access.",
		Remediation:     fmt.Sprintf("chmod o-w,g-w %s && chmod u-s %s", path, path),
		ComplianceTag:   "CIS-Linux-6.1.13 / NIST-AC-6(1)",
	}
}

// classifyWritableOtherUser builds a WriteableResult for a writable file owned by another non-root user.
func classifyWritableOtherUser(path string, ownerUID int, isExecutable bool) WriteableResult {
	isDangerous := false
	riskLevel := "MEDIUM"

	if isExecutable {
		isDangerous = true
		riskLevel = "HIGH"
	}

	lowerFileName := strings.ToLower(filepath.Base(path))
	for _, bin := range writeableDangerousBinaries {
		if strings.Contains(lowerFileName, bin) {
			isDangerous = true
			riskLevel = "HIGH"
			break
		}
	}

	reason := "Writable file owned by another user. Can be modified for lateral movement."
	if isExecutable {
		reason = "Writable executable owned by another user. High risk of lateral movement."
	}

	return WriteableResult{
		Path:            path,
		OwnerUID:        ownerUID,
		CurrentUserOwns: false,
		IsExecutable:    isExecutable,
		IsDangerous:     isDangerous,
		Type:            "Writable (Other User)",
		RiskLevel:       riskLevel,
		Reason:          reason,
		Remediation:     fmt.Sprintf("chmod o-w,g-w %s", path),
		ComplianceTag:   "CIS-Linux-6.2.11 / NIST-AC-6",
	}
}

// classifyWritableRootFile classifies a writable root-owned non-SUID file, returning false if benign.
func classifyWritableRootFile(path string, isExecutable bool) (WriteableResult, bool) {
	isDangerous := false
	riskLevel := "MEDIUM"
	resultType := "Writable (Root)"
	remediation := fmt.Sprintf("chmod o-w,g-w %s && chown root:root %s", path, path)

	if isExecutable {
		isDangerous = true
		riskLevel = "CRITICAL"
	}

	for _, sf := range writeableSensitiveRootFiles {
		if path == sf {
			isDangerous = true
			riskLevel = "CRITICAL"
		}
	}
	if strings.HasPrefix(path, "/etc/sudoers.d/") {
		isDangerous = true
		riskLevel = "CRITICAL"
	}

	lowerFileName := strings.ToLower(filepath.Base(path))
	for _, bin := range writeableDangerousBinaries {
		if strings.Contains(lowerFileName, bin) && isExecutable {
			isDangerous = true
			riskLevel = "HIGH"
			break
		}
	}

	if !isDangerous && !isExecutable && strings.HasPrefix(path, "/etc/") && path != "/etc/mtab" {
		isDangerous = true
		riskLevel = "HIGH"
		resultType = "Writable /etc Config (Root)"
		remediation = fmt.Sprintf("chmod 0644 %s", path)
	}

	if !isDangerous {
		return WriteableResult{}, false
	}

	reason := "Root-owned file is writable. Can be abused for privilege escalation."
	if isExecutable {
		reason = "Root-owned executable is writable. Critical privilege escalation vector."
	} else if riskLevel == "CRITICAL" {
		reason = "Critical system file is world-writable. High risk of system compromise."
	} else if resultType == "Writable /etc Config (Root)" {
		reason = "Root-owned /etc configuration file is writable. Can be abused for privilege escalation."
	}

	return WriteableResult{
		Path:            path,
		OwnerUID:        0,
		CurrentUserOwns: false,
		IsExecutable:    isExecutable,
		IsDangerous:     true,
		Type:            resultType,
		RiskLevel:       riskLevel,
		Reason:          reason,
		Remediation:     remediation,
		ComplianceTag:   "CIS-Linux-6.2.11 / NIST-CM-6",
	}, true
}

// evaluateWriteableDir flags world-writable directories lacking the sticky bit outside ignored paths.
func evaluateWriteableDir(path string, info os.FileInfo, ownerUID, currentUID int) []WriteableResult {
	if ShouldIgnore(filepath.Clean(path)) {
		return nil
	}
	if info.Mode().Perm()&0002 == 0 || info.Mode()&os.ModeSticky != 0 {
		return nil
	}
	return []WriteableResult{{
		Path:            path,
		OwnerUID:        ownerUID,
		CurrentUserOwns: ownerUID == currentUID,
		IsExecutable:    false,
		IsDangerous:     true,
		Type:            "World-Writable Directory (No Sticky Bit)",
		RiskLevel:       "HIGH",
		Reason:          "World-writable directory lacks the sticky bit. Any local user can rename or delete files inside it.",
		Remediation:     fmt.Sprintf("chmod +t,o-w %s", path),
		ComplianceTag:   "CIS-Linux-1.1.21 / NIST-AC-6",
	}}
}

// evaluateWriteableDirInfo checks a directory FileInfo for world-writable missing sticky bit findings.
func evaluateWriteableDirInfo(path string, info os.FileInfo, userCtx *UserContext) []WriteableResult {
	if userCtx == nil || info == nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	if ShouldIgnore(filepath.Clean(path)) {
		return nil
	}
	if info.Mode().Perm()&0002 == 0 || info.Mode()&os.ModeSticky != 0 {
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	ownerUID := int(stat.Uid)
	if !userCtx.CanWrite(ownerUID, int(stat.Gid), stat.Mode) {
		return nil
	}
	if isUserOwnedTempPath(path, ownerUID, userCtx.UID) {
		return nil
	}
	return evaluateWriteableDir(path, info, ownerUID, userCtx.UID)
}

// evaluateWriteableEntry inspects a single directory entry and returns any applicable writable-file findings.
func evaluateWriteableEntry(path string, d os.DirEntry, userCtx *UserContext) []WriteableResult {
	if userCtx == nil || d.Type()&os.ModeSymlink != 0 {
		return nil
	}

	info, err := d.Info()
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	if info.IsDir() {
		return evaluateWriteableDirInfo(path, info, userCtx)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if !userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
		return nil
	}

	ownerUID := int(stat.Uid)
	// C1: Skip current-user-owned files in temp directories (noise reduction).
	// Root-owned or other-user-owned writable files in /tmp are kept — they can be
	// real vectors (race conditions, symlink attacks).
	if isUserOwnedTempPath(path, ownerUID, userCtx.UID) {
		return nil
	}

	isSUID := info.Mode()&os.ModeSetuid != 0
	isExecutable := isWriteableExecutable(path, info, isSUID)
	isRootOwned := stat.Uid == 0
	currentUserOwns := userCtx.UID == ownerUID
	isOtherUserOwned := !currentUserOwns && !isRootOwned && stat.Uid != 0

	var results []WriteableResult
	if isSUID {
		results = append(results, classifyWritableSUID(path, ownerUID, currentUserOwns, isExecutable))
	}
	if isOtherUserOwned {
		results = append(results, classifyWritableOtherUser(path, ownerUID, isExecutable))
	}
	if isRootOwned && !isSUID && !currentUserOwns {
		if res, ok := classifyWritableRootFile(path, isExecutable); ok {
			results = append(results, res)
		}
	}
	return results
}

// ScanWriteable walks root to detect writable SUID binaries, other-user files, root-owned files, and unsafe world-writable directories.
func ScanWriteable(root string) ([]WriteableResult, error) {
	var results []WriteableResult
	userCtx := GetUserContext()

	if rootInfo, err := os.Lstat(root); err == nil && rootInfo.IsDir() {
		results = append(results, evaluateWriteableDirInfo(root, rootInfo, userCtx)...)
	}

	var mu sync.Mutex
	var dirResults []WriteableResult
	skipOrAuditDir := func(dirPath string) bool {
		if ShouldIgnore(dirPath) {
			return true
		}
		if info, err := os.Lstat(dirPath); err == nil {
			if found := evaluateWriteableDirInfo(dirPath, info, userCtx); len(found) > 0 {
				mu.Lock()
				dirResults = append(dirResults, found...)
				mu.Unlock()
			}
		}
		return false
	}

	for entry := range walkpool.Walk(context.Background(), root, poolWorkers(), skipOrAuditDir) {
		results = append(results, evaluateWriteableEntry(entry.Path, entry.Entry, userCtx)...)
	}
	results = append(results, dirResults...)
	return results, nil
}

// defaultSystemdGeneratorPaths lists standard systemd generator directories audited for writability.
var defaultSystemdGeneratorPaths = []string{
	"/lib/systemd/system-generators",
	"/usr/lib/systemd/system-generators",
	"/etc/systemd/system-generators",
	"/run/systemd/system-generators",
	"/lib/systemd/user-generators",
	"/usr/lib/systemd/user-generators",
	"/etc/systemd/user-generators",
	"/run/systemd/user-generators",
}

// auxWriteableSkipBasenames lists VCS, dependency, and cache directory names pruned in auxiliary writable walks.
var auxWriteableSkipBasenames = map[string]bool{
	".git":         true,
	".svn":         true,
	".hg":          true,
	"node_modules": true,
	"__pycache__":  true,
	".cache":       true,
	"vendor":       true,
}

// shouldSkipAuxWriteableSubdir reports whether an auxiliary writable-path walk should prune dirPath.
func shouldSkipAuxWriteableSubdir(dirPath string) bool {
	if dirPath == "" {
		return false
	}
	if auxWriteableSkipBasenames[filepath.Base(dirPath)] {
		return true
	}
	cleanPath := filepath.Clean(dirPath)
	for _, ignore := range GlobalIgnoreDirs {
		// Exclude /etc and /run prefixes so /etc/systemd/system, /etc/profile.d,
		// /etc/update-motd.d, and /run/systemd/... remain auditable.
		if ignore == "" || ignore == "/etc" || strings.HasPrefix(ignore, "/etc/") || ignore == "/run" || strings.HasPrefix(ignore, "/run/") {
			continue
		}
		if cleanPath == ignore || strings.HasPrefix(cleanPath, ignore+"/") {
			return true
		}
	}
	return false
}

// scanSystemdGeneratorsInternal checks the provided systemd generator directories for writability.
func scanSystemdGeneratorsInternal(generatorPaths []string) []WriteableResult {
	var results []WriteableResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results
	}
	uid := userCtx.UID

	for _, path := range generatorPaths {
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
			results = append(results, WriteableResult{
				Path:            path,
				OwnerUID:        int(stat.Uid),
				CurrentUserOwns: uid == int(stat.Uid),
				IsExecutable:    true,
				IsDangerous:     true,
				Type:            "Systemd Generator Writable",
				RiskLevel:       "CRITICAL",
				Reason:          "Systemd generator directory is writable. Attackers can plant a script to be executed as root.",
			})
		}
	}

	return results
}

// ScanSystemdGenerators checks for writeable directories in systemd generator paths.
func ScanSystemdGenerators() ([]WriteableResult, error) {
	return scanSystemdGeneratorsInternal(defaultSystemdGeneratorPaths), nil
}

// checkWritableServiceRoot walks root and returns findings for writable non-symlink .service files.
func checkWritableServiceRoot(root string, userCtx *UserContext) []WriteableResult {
	if _, err := os.Stat(root); err != nil {
		return nil
	}

	var results []WriteableResult
	uid := userCtx.UID
	for entry := range walkpool.Walk(context.Background(), root, poolWorkers(), shouldSkipAuxWriteableSubdir) {
		path := entry.Path
		d := entry.Entry

		// Only check .service files
		if !strings.HasSuffix(path, ".service") {
			continue
		}
		// Skip symlinks
		if d.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := d.Info()
		if err != nil {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
			results = append(results, WriteableResult{
				Path:            path,
				OwnerUID:        int(stat.Uid),
				CurrentUserOwns: uid == int(stat.Uid),
				IsExecutable:    false,
				IsDangerous:     true,
				Type:            "Writable Systemd Service",
				RiskLevel:       "CRITICAL",
				Reason:          "Systemd service unit file is writable. Modify ExecStart to execute code as root on restart.",
			})
		}
	}
	return results
}

// scanWritableServicesInternal checks the provided systemd service roots for writable .service unit files.
func scanWritableServicesInternal(serviceRoots []string) []WriteableResult {
	var results []WriteableResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results
	}
	for _, root := range serviceRoots {
		results = append(results, checkWritableServiceRoot(root, userCtx)...)
	}
	return results
}

// ScanWritableServices checks for writable systemd service unit files in /etc/systemd/system
func ScanWritableServices() ([]WriteableResult, error) {
	serviceRoots := []string{"/etc/systemd/system"}
	sysdDirs, _ := filepath.Glob("/etc/systemd/system/*.d")
	serviceRoots = append(serviceRoots, sysdDirs...)
	return scanWritableServicesInternal(serviceRoots), nil
}

// checkMotdHijackPath checks whether a single MOTD/profile.d directory or script path is writable.
func checkMotdHijackPath(path string, isDir bool, target motdHijackTarget, userCtx *UserContext) (WriteableResult, bool) {
	if userCtx == nil {
		return WriteableResult{}, false
	}

	info, err := os.Stat(path)
	if err != nil {
		return WriteableResult{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return WriteableResult{}, false
	}
	if !userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
		return WriteableResult{}, false
	}

	typeName := target.fileType
	reason := target.fileReason
	if isDir {
		typeName = target.dirType
		reason = target.dirReason
	}

	return WriteableResult{
		Path:            path,
		OwnerUID:        int(stat.Uid),
		CurrentUserOwns: userCtx.UID == int(stat.Uid),
		IsExecutable:    !isDir && (info.Mode()&0111 != 0),
		IsDangerous:     true,
		Type:            typeName,
		RiskLevel:       "CRITICAL",
		Reason:          reason,
	}, true
}

// auditMotdHijackTarget checks a login-script directory and its non-symlink entries for writability.
func auditMotdHijackTarget(target motdHijackTarget, userCtx *UserContext) []WriteableResult {
	if _, err := os.Stat(target.path); err != nil {
		return nil
	}

	var results []WriteableResult
	if res, ok := checkMotdHijackPath(target.path, true, target, userCtx); ok {
		results = append(results, res)
	}

	for entry := range walkpool.Walk(context.Background(), target.path, poolWorkers(), shouldSkipAuxWriteableSubdir) {
		// Skip Symlinks
		if entry.Entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if res, ok := checkMotdHijackPath(entry.Path, false, target, userCtx); ok {
			results = append(results, res)
		}
	}
	return results
}

// checkWritableEtcProfile checks whether the global profile script path is writable by userCtx.
func checkWritableEtcProfile(profilePath string, userCtx *UserContext) (WriteableResult, bool) {
	if userCtx == nil {
		return WriteableResult{}, false
	}

	info, err := os.Stat(profilePath)
	if err != nil {
		return WriteableResult{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return WriteableResult{}, false
	}
	if !userCtx.CanWrite(int(stat.Uid), int(stat.Gid), stat.Mode) {
		return WriteableResult{}, false
	}

	return WriteableResult{
		Path:            profilePath,
		OwnerUID:        int(stat.Uid),
		CurrentUserOwns: userCtx.UID == int(stat.Uid),
		IsExecutable:    false,
		IsDangerous:     true,
		Type:            "Writable /etc/profile",
		RiskLevel:       "CRITICAL",
		Reason:          "The /etc/profile file is writable. Attackers can append malicious commands to execute when any user logs in.",
	}, true
}

// scanMotdProfiledHijackInternal audits the configured login-script directories and global profile file.
func scanMotdProfiledHijackInternal(targets []motdHijackTarget, profilePath string) ([]WriteableResult, error) {
	var results []WriteableResult
	userCtx := GetUserContext()

	for _, target := range targets {
		results = append(results, auditMotdHijackTarget(target, userCtx)...)
	}
	if res, ok := checkWritableEtcProfile(profilePath, userCtx); ok {
		results = append(results, res)
	}
	return results, nil
}

// ScanMotdProfiledHijack checks for writable files/directories in profile.d and update-motd.d paths, and /etc/profile itself.
func ScanMotdProfiledHijack() ([]WriteableResult, error) {
	return scanMotdProfiledHijackInternal(defaultMotdHijackTargets, "/etc/profile")
}

// hasShebang checks if a file starts with '#!' (script execution header)
func hasShebang(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	buf := make([]byte, 2)
	n, err := f.Read(buf)
	if err != nil || n < 2 {
		return false
	}
	return buf[0] == '#' && buf[1] == '!'
}
