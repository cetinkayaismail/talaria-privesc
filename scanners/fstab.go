package scanners

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"talaria/models"
)

// FstabResult represents a security misconfiguration finding within /etc/fstab persistent mount configuration.
type FstabResult = models.FstabResult

// System partitions that legitimately require SUID and execution binaries
var systemFstabSkipMounts = map[string]bool{
	"/":     true,
	"/boot": true,
	"/usr":  true,
	"/var":  true,
	"none":  true,
	"swap":  true,
}

// ScanFstab parses /etc/fstab to detect insecure persistent mount options and user-mountable partitions.
func ScanFstab() ([]FstabResult, error) {
	return scanFstabInternal("/etc/fstab")
}

// fstabEntry represents a parsed, non-skipped /etc/fstab mount entry.
type fstabEntry struct {
	device     string
	mountPoint string
	fsType     string
	rawOptions string
	opts       map[string]bool
}

// parseFstabLine parses a single fstab line into an entry, returning false for comments,
// blank/malformed lines, swap/non-filesystems, or system mounts.
func parseFstabLine(line string) (fstabEntry, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return fstabEntry{}, false
	}

	fields := strings.Fields(trimmed)
	if len(fields) < 4 {
		return fstabEntry{}, false // Malformed line
	}

	mountPoint := filepath.Clean(fields[1])
	fsType := fields[2]
	if fsType == "swap" || mountPoint == "none" || mountPoint == "swap" {
		return fstabEntry{}, false
	}
	if systemFstabSkipMounts[mountPoint] {
		return fstabEntry{}, false
	}

	rawOptions := fields[3]
	optMap := make(map[string]bool)
	for _, o := range strings.Split(rawOptions, ",") {
		optMap[strings.TrimSpace(o)] = true
	}

	return fstabEntry{
		device:     fields[0],
		mountPoint: mountPoint,
		fsType:     fsType,
		rawOptions: rawOptions,
		opts:       optMap,
	}, true
}

// parseFstabEntries reads fstab lines from r and returns all auditable mount entries.
func parseFstabEntries(r io.Reader) []fstabEntry {
	if r == nil {
		return nil
	}
	var entries []fstabEntry
	scanner := newLineScanner(r)
	for scanner.Scan() {
		if entry, ok := parseFstabLine(scanner.Text()); ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

// classifyUserMountOption builds a finding for entries allowing unprivileged user/users mounting.
func classifyUserMountOption(entry fstabEntry, fstabPath string) FstabResult {
	risk := "HIGH"
	reason := fmt.Sprintf("Partition '%s' has '%s' mount option — unprivileged users can mount/remount this filesystem", entry.mountPoint, entry.rawOptions)
	exploit := fmt.Sprintf("mount %s (or remount with attacker-crafted media containing SUID root binaries)", entry.mountPoint)
	isDangerous := false

	if !entry.opts["nosuid"] {
		risk = "CRITICAL"
		reason = fmt.Sprintf("Partition '%s' permits unprivileged user mounting WITHOUT 'nosuid' — attacker can mount custom image containing SUID root shell", entry.mountPoint)
		exploit = fmt.Sprintf("Prepare disk image with SUID bash, mount to %s, execute root shell", entry.mountPoint)
		isDangerous = true
	}

	return FstabResult{
		Device:        entry.device,
		MountPoint:    entry.mountPoint,
		FSType:        entry.fsType,
		Options:       entry.rawOptions,
		RiskLevel:     risk,
		Reason:        reason,
		ExploitHint:   exploit,
		Remediation:   fmt.Sprintf("Add 'nosuid,nodev,noexec' to options in %s for %s", fstabPath, entry.mountPoint),
		ComplianceTag: "CIS-Linux-1.1.2 - 1.1.8",
		IsDangerous:   isDangerous,
	}
}

// classifyMissingNoSuid reports non-system partitions or NFS mounts missing the nosuid option.
func classifyMissingNoSuid(entry fstabEntry, fstabPath string) (FstabResult, bool) {
	isUserMount := entry.opts["user"] || entry.opts["users"]
	if entry.opts["nosuid"] || isUserMount {
		return FstabResult{}, false
	}

	switch {
	case entry.mountPoint == "/home",
		entry.mountPoint == "/tmp",
		entry.mountPoint == "/var/tmp",
		entry.mountPoint == "/dev/shm",
		entry.fsType == "nfs",
		entry.fsType == "nfs4":
		return FstabResult{
			Device:        entry.device,
			MountPoint:    entry.mountPoint,
			FSType:        entry.fsType,
			Options:       entry.rawOptions,
			RiskLevel:     "HIGH",
			Reason:        fmt.Sprintf("Partition '%s' is missing 'nosuid' mount option — SUID binaries placed here can be executed with elevated privileges", entry.mountPoint),
			ExploitHint:   fmt.Sprintf("Deploy SUID binary on %s to retain root execution", entry.mountPoint),
			Remediation:   fmt.Sprintf("Add 'nosuid' option to %s entry in %s", entry.mountPoint, fstabPath),
			ComplianceTag: "CIS-Linux-1.1.3",
			IsDangerous:   false,
		}, true
	default:
		return FstabResult{}, false
	}
}

// auditBindMountSource checks whether a bind mount's source directory is writable by userCtx.
func auditBindMountSource(entry fstabEntry, userCtx *UserContext) (FstabResult, bool) {
	if !entry.opts["bind"] || userCtx == nil {
		return FstabResult{}, false
	}
	sourcePath := entry.device
	sInfo, sErr := os.Stat(sourcePath)
	if sErr != nil || !sInfo.IsDir() {
		return FstabResult{}, false
	}
	stat, ok := sInfo.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return FstabResult{}, false
	}
	if !userCtx.CanWrite(int(stat.Uid), int(stat.Gid), uint32(sInfo.Mode().Perm())) {
		return FstabResult{}, false
	}

	return FstabResult{
		Device:        entry.device,
		MountPoint:    entry.mountPoint,
		FSType:        entry.fsType,
		Options:       entry.rawOptions,
		RiskLevel:     "HIGH",
		Reason:        fmt.Sprintf("Bind mount source '%s' (mounted to '%s') is writable by current user — files placed in source immediately reflect in privileged target", sourcePath, entry.mountPoint),
		ExploitHint:   fmt.Sprintf("cp /tmp/evil %s/ -> reflected in %s", sourcePath, entry.mountPoint),
		Remediation:   fmt.Sprintf("chown root:root %s && chmod 0755 %s", sourcePath, sourcePath),
		ComplianceTag: "CIS-Linux-1.1.1",
		IsDangerous:   true,
	}, true
}

// evaluateFstabEntry runs all mount-option and bind-source checks on a single parsed fstab entry.
func evaluateFstabEntry(entry fstabEntry, fstabPath string, userCtx *UserContext) []FstabResult {
	var results []FstabResult
	if entry.opts["user"] || entry.opts["users"] {
		results = append(results, classifyUserMountOption(entry, fstabPath))
	}
	if finding, ok := classifyMissingNoSuid(entry, fstabPath); ok {
		results = append(results, finding)
	}
	if finding, ok := auditBindMountSource(entry, userCtx); ok {
		results = append(results, finding)
	}
	return results
}

func scanFstabInternal(fstabPath string) ([]FstabResult, error) {
	var results []FstabResult
	userCtx := GetUserContext()

	f, err := os.Open(fstabPath)
	if err != nil {
		return results, nil
	}
	defer f.Close()

	for _, entry := range parseFstabEntries(f) {
		results = append(results, evaluateFstabEntry(entry, fstabPath, userCtx)...)
	}

	return results, nil
}
