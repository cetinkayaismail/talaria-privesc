package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"talaria/models"
)

// FilePermissionResult must be a match for report headers this important for json reports
type FilePermissionResult = models.FilePermissionResult

// CriticalFiles defines standard system files and their safe permission configuratiosn
// This list is not exhaustive, but it covers the most common and critical system files that should be protected
var CriticalFiles = []struct {
	Path          string
	ExpectedPerms os.FileMode
	Description   string
}{
	{"/etc/passwd", 0644, "User account info"},
	{"/etc/shadow", 0600, "Password hashes"},
	{"/etc/sudoers", 0440, "Sudo config"},
	{"/etc/ssh/sshd_config", 0600, "SSH config"},
	{"/etc/crontab", 0644, "System crontab"},
	{"/etc/ld.so.conf", 0644, "Shared library config"},
	{"/etc/ld.so.preload", 0644, "Shared library preload config"},
	{"/etc/logrotate.conf", 0644, "Logrotate config"},
	{"/etc/fstab", 0644, "Filesystem mount table"},
}

type criticalFileSpec = struct {
	Path          string
	ExpectedPerms os.FileMode
	Description   string
}

type writableConfigDirSpec struct {
	Dir           string
	Expected      os.FileMode
	FormatIssue   func(string) string
	ChmodStr      string
	ComplianceTag string
}

type filePermissionsConfig struct {
	CriticalFiles []criticalFileSpec
	EtcDir        string
	WWPaths       []string
	ShadowPath    string
	ConfigDirs    []writableConfigDirSpec
}

// ScanFilePermissions checks for misconfigurations in system files and common writable areas
func ScanFilePermissions() ([]FilePermissionResult, error) {
	return scanFilePermissionsInternal(filePermissionsConfig{
		CriticalFiles: CriticalFiles,
		EtcDir:        "/etc",
		WWPaths:       []string{"/tmp", "/var/tmp", "/dev/shm", "/var/run", "/opt"},
		ShadowPath:    "/etc/shadow",
		ConfigDirs: []writableConfigDirSpec{
			{
				Dir:      "/etc/ld.so.conf.d",
				Expected: 0644,
				FormatIssue: func(_ string) string {
					return "Writable ld.so.conf.d entry: inject a malicious shared library path to hijack privileged binary loads"
				},
				ChmodStr:      "0644",
				ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
			},
			{
				Dir:      "/etc/logrotate.d",
				Expected: 0644,
				FormatIssue: func(p string) string {
					return fmt.Sprintf("Writable logrotate config: %s — inject 'postrotate' commands to execute as root during log rotation", p)
				},
				ChmodStr:      "0644",
				ComplianceTag: "CIS-Linux-4.2.1 / NIST-AU-9",
			},
			{
				Dir:      "/etc/sudoers.d",
				Expected: 0440,
				FormatIssue: func(p string) string {
					return fmt.Sprintf("Writable sudoers drop-in: %s — add 'ALL=(ALL) NOPASSWD: ALL' to gain instant root", p)
				},
				ChmodStr:      "0440",
				ComplianceTag: "CIS-Linux-5.3.4 / DISA-STIG-V-230534",
			},
		},
	})
}

// scanFilePermissionsInternal runs file permission checks against the supplied paths and config dirs.
func scanFilePermissionsInternal(cfg filePermissionsConfig) ([]FilePermissionResult, error) {
	ctx := GetUserContext()
	var results []FilePermissionResult

	results = append(results, scanCriticalSystemFilesList(ctx, cfg.CriticalFiles)...)
	if backups := collectEtcBackupFiles(cfg.EtcDir, cfg.CriticalFiles); len(backups) > 0 {
		results = append(results, scanCriticalSystemFilesList(ctx, backups)...)
	}
	results = append(results, scanWorldWritableDirsList(ctx, cfg.WWPaths)...)

	if shadow := checkShadowReadablePath(cfg.ShadowPath); shadow != nil {
		results = append(results, *shadow)
	}

	for _, cd := range cfg.ConfigDirs {
		results = append(results, scanWritableConfigDir(
			cd.Dir, cd.Expected, ctx, cd.FormatIssue, cd.ChmodStr, cd.ComplianceTag,
		)...)
	}

	return results, nil
}

// collectEtcBackupFiles discovers shadow* and sudoers* backup files in etcDir,
// skipping directories (such as sudoers.d) and deduplicating against existing specs.
func collectEtcBackupFiles(etcDir string, existing []criticalFileSpec) []criticalFileSpec {
	if etcDir == "" {
		return nil
	}
	seen := make(map[string]struct{}, len(existing))
	for _, cf := range existing {
		seen[filepath.Clean(cf.Path)] = struct{}{}
	}
	patterns := []struct {
		glob     string
		expected os.FileMode
		desc     string
	}{
		{"shadow*", 0600, "Shadow backup file"},
		{"sudoers*", 0440, "Sudoers backup file"},
	}
	var backups []criticalFileSpec
	for _, pat := range patterns {
		matches, err := filepath.Glob(filepath.Join(etcDir, pat.glob))
		if err != nil {
			continue
		}
		for _, m := range matches {
			clean := filepath.Clean(m)
			if _, ok := seen[clean]; ok {
				continue
			}
			info, err := os.Stat(clean)
			if err != nil || info.IsDir() {
				continue
			}
			seen[clean] = struct{}{}
			backups = append(backups, criticalFileSpec{
				Path:          clean,
				ExpectedPerms: pat.expected,
				Description:   pat.desc,
			})
		}
	}
	return backups
}

func scanCriticalSystemFilesList(ctx *UserContext, files []criticalFileSpec) []FilePermissionResult {
	var results []FilePermissionResult
	for _, cf := range files {
		res := checkSingleFile(cf.Path, cf.ExpectedPerms, ctx)
		if res != nil {
			if res.Issue == "" {
				res.Issue = fmt.Sprintf("%s — permissions match expected (%04o), no immediate write access detected", cf.Description, cf.ExpectedPerms)
			}
			results = append(results, *res)
		}
	}
	return results
}

func scanWorldWritableDirs(ctx *UserContext) []FilePermissionResult {
	return scanWorldWritableDirsList(ctx, []string{"/tmp", "/var/tmp", "/dev/shm", "/var/run", "/opt"})
}

func scanWorldWritableDirsList(ctx *UserContext, wwPaths []string) []FilePermissionResult {
	var results []FilePermissionResult
	for _, p := range wwPaths {
		res := checkSingleFile(p, 0, ctx)
		if res != nil && res.IsWorldWritable {
			res.Issue = "World-writable directory detected"
			res.Remediation = "chmod 1777 " + p
			res.ComplianceTag = "CIS-Linux-1.1.2 / NIST-CM-6"
			results = append(results, *res)
		}
	}
	return results
}

func checkShadowReadable() *FilePermissionResult {
	return checkShadowReadablePath("/etc/shadow")
}

func checkShadowReadablePath(shadowPath string) *FilePermissionResult {
	if shadowPath == "" {
		return nil
	}
	if f, err := os.Open(shadowPath); err == nil {
		f.Close()
		return &FilePermissionResult{
			Path:            shadowPath,
			Permissions:     "readable",
			IsWorldReadable: true,
			IsDangerous:     true,
			Issue:           fmt.Sprintf("CONFIRMED: %s is readable by current user — extract and crack hashes offline", shadowPath),
			Remediation:     "chmod 0640 /etc/shadow && chown root:shadow /etc/shadow",
			ComplianceTag:   "CIS-Linux-6.2.2 / DISA-STIG-V-230280",
		}
	}
	return nil
}

func scanWritableConfigDir(dir string, expected os.FileMode, ctx *UserContext, formatIssue func(string) string, chmodStr, complianceTag string) []FilePermissionResult {
	var results []FilePermissionResult
	entries, err := os.ReadDir(dir)
	if err != nil {
		return results
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if res := checkSingleFile(p, expected, ctx); res != nil && res.CanWrite {
			res.IsDangerous = true
			if formatIssue != nil {
				res.Issue = formatIssue(p)
			}
			res.Remediation = "chown root:root " + p + " && chmod " + chmodStr + " " + p
			res.ComplianceTag = complianceTag
			results = append(results, *res)
		}
	}
	return results
}

func defaultLookupOwner(uid int) string {
	return CachedUserName(uid)
}

func checkSingleFile(path string, expected os.FileMode, ctx *UserContext) *FilePermissionResult {
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}

	return evaluateFileMode(path, info.Mode(), int(stat.Uid), int(stat.Gid), expected, ctx, defaultLookupOwner)
}

func evaluateFileMode(
	path string,
	mode os.FileMode,
	uid, gid int,
	expected os.FileMode,
	ctx *UserContext,
	lookupOwner func(int) string,
) *FilePermissionResult {
	perms := mode.Perm()
	isSticky := (mode & os.ModeSticky) != 0

	isWorldWritable := (perms&0o002) != 0 && !isSticky
	isGroupWritable := (perms & 0o020) != 0
	isWorldReadable := (perms & 0o004) != 0

	canWrite := false
	if ctx != nil {
		canWrite = ctx.CanWrite(uid, gid, uint32(mode))
	}

	isDangerous, issue, remediation, complianceTag := applySensitiveFileRules(
		path, isWorldWritable, isWorldReadable, canWrite,
	)

	if isDangerous || canWrite || isWorldWritable || isGroupWritable {
		if lookupOwner == nil {
			lookupOwner = defaultLookupOwner
		}
		ownerName := lookupOwner(uid)

		if remediation == "" && expected > 0 {
			remediation = fmt.Sprintf("chmod %04o %s && chown root:root %s", expected, path, path)
		}

		return &FilePermissionResult{
			Path:            path,
			Permissions:     fmt.Sprintf("%04o", perms),
			Owner:           ownerName,
			OwnerUID:        uid,
			IsWorldWritable: isWorldWritable,
			IsGroupWritable: isGroupWritable,
			IsWorldReadable: isWorldReadable,
			CanWrite:        canWrite,
			IsDangerous:     isDangerous,
			Issue:           issue,
			Remediation:     remediation,
			ComplianceTag:   complianceTag,
		}
	}

	return nil
}

func applySensitiveFileRules(path string, isWorldWritable, isWorldReadable, canWrite bool) (bool, string, string, string) {
	isDangerous := false
	issue := ""
	remediation := ""
	complianceTag := "CIS-Linux-6.2.1 / NIST-CM-6"

	// Logic: If it's a critical /etc file and it's world-writable, it's a critical finding
	if strings.HasPrefix(path, "/etc") && isWorldWritable {
		isDangerous = true
		issue = "Critical system file is world-writable!"
		remediation = fmt.Sprintf("chmod o-w %s && chown root:root %s", path, path)
	}

	if filepath.Base(path) == "ld.so.preload" && (canWrite || isWorldWritable) {
		isDangerous = true
		if issue == "" {
			issue = "Critical system file /etc/ld.so.preload is writable — hijack shared library loading for privilege escalation!"
			remediation = fmt.Sprintf("chmod 0644 %s && chown root:root %s", path, path)
		}
		complianceTag = "CIS-Linux-5.4.2 / NIST-SI-7"
	}

	// Logic: If shadow or sudoers is world-readable
	if (strings.Contains(path, "shadow") || strings.Contains(path, "sudoers")) && isWorldReadable {
		isDangerous = true
		issue = "Sensitive file is world-readable!"
		if strings.Contains(path, "shadow") {
			remediation = "chmod 0640 /etc/shadow && chown root:shadow /etc/shadow"
			complianceTag = "CIS-Linux-6.2.2 / DISA-STIG-V-230280"
		} else {
			remediation = "chmod 0440 /etc/sudoers && chown root:root /etc/sudoers"
			complianceTag = "CIS-Linux-5.3.4 / DISA-STIG-V-230534"
		}
	}

	return isDangerous, issue, remediation, complianceTag
}
