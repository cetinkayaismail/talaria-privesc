package scanners

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"talaria/models"

	"talaria/internal/walkpool"
)

type SocketResult = models.SocketResult

// Optimized list for dangerous socket patterns looking for these in ctf's will give us a big lead most of the time direct path to root
// This list is not exhaustive and can be expanded to include more dangerous sockets
// It is also important to note that some of these sockets may not be dangerous and may be used for legitimate purposes
// safeSystemSockets are standard system sockets present on every Linux system.
// These are not exploitable through normal write access and should not be flagged as dangerous.
var safeSystemSockets = map[string]bool{
	"dev-log":                true, // journald log socket
	"socket":                 true, // journald socket
	"stdout":                 true, // journald stdout
	"syslog":                 true, // syslog compat socket
	"notify":                 true, // systemd notification
	"private":                true, // systemd internal control
	"io.systemd.Resolve":     true, // DNS resolver
	"io.systemd.DynamicUser": true, // userdb
	"io.system.ManagedOOM":   true, // OOM manager
	"system_bus_socket":      true, // D-Bus (policy-controlled)
	"request":                true, // uuidd
}

var dangerousSockets = []string{
	"docker.sock", "docker", "podman.sock", "podman",
	"containerd.sock", "containerd", "kubernetes", "k8s",
	"cri.sock", "crio.sock", "mysql", "postgres",
	"redis", "mongodb", "lxd", "snapd",
}

func classifySocketName(fileName string) (service string, isCritical, isSafeSystem bool) {
	if safeSystemSockets[fileName] {
		return "Unknown", false, true
	}
	lower := strings.ToLower(fileName)
	for _, pattern := range dangerousSockets {
		if strings.Contains(lower, pattern) {
			return pattern, true, false
		}
	}
	return "Unknown", false, false
}

func shouldReportSocket(path string, uid, gid int, mode uint32, permStr string, userCtx *UserContext) (SocketResult, bool) {
	if userCtx == nil || !userCtx.CanWrite(uid, gid, mode) {
		return SocketResult{}, false
	}

	fileName := filepath.Base(path)
	service, isCritical, isSafeSystem := classifySocketName(fileName)
	if isSafeSystem {
		return SocketResult{}, false
	}

	if uid == userCtx.UID && !isCritical {
		return SocketResult{}, false
	}

	return SocketResult{
		Path:          path,
		Owner:         CachedUserName(uid),
		OwnerUID:      uid,
		Permissions:   permStr,
		IsWritable:    true,
		IsDangerous:   isCritical,
		Service:       service,
		Remediation:   fmt.Sprintf("chmod 0660 %s", path),
		ComplianceTag: "CIS-Linux-5.4.1 / NIST-AC-3",
	}, true
}

func markSocketSeen(path string, seenRealPaths map[string]bool) bool {
	target := path
	if realPath, err := filepath.EvalSymlinks(path); err == nil {
		target = realPath
	}
	if seenRealPaths[target] {
		return true
	}
	seenRealPaths[target] = true
	return false
}

var defaultSocketSearchPaths = []string{"/var/run", "/run", "/tmp", "/var/tmp", "/var/lib", "/home"}

var socketSkipDirNames = map[string]bool{
	".git":         true,
	".svn":         true,
	".hg":          true,
	"node_modules": true,
	"__pycache__":  true,
	".cache":       true,
	"vendor":       true,
	".venv":        true,
	"venv":         true,
}

func shouldSkipSocketDir(dirPath string) bool {
	clean := filepath.Clean(dirPath)
	if socketSkipDirNames[filepath.Base(clean)] {
		return true
	}
	if clean == ".local/share/Trash" || strings.HasSuffix(clean, "/.local/share/Trash") ||
		strings.Contains(clean, "/.local/share/Trash/") || strings.HasPrefix(clean, ".local/share/Trash/") {
		return true
	}
	if clean != "/run" && !strings.HasPrefix(clean, "/run/") && ShouldIgnore(clean) {
		return true
	}
	return false
}

func ScanUnixDomainSockets() ([]SocketResult, error) {
	return scanUnixDomainSocketsInternal(defaultSocketSearchPaths)
}

func scanUnixDomainSocketsInternal(searchPaths []string) ([]SocketResult, error) {
	var results []SocketResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	seenRealPaths := make(map[string]bool)

	for _, basePath := range searchPaths {
		for entry := range walkpool.Walk(context.Background(), basePath, poolWorkers(), shouldSkipSocketDir) {
			path := entry.Path
			d := entry.Entry

			// 2. Only check Socket files
			if d.Type() != 0 && (d.Type()&os.ModeSocket) == 0 {
				continue
			}
			info, err := d.Info()
			if err != nil || (info.Mode()&os.ModeSocket) == 0 {
				continue
			}

			// Deduplicate sockets across symlinked directories (e.g. /var/run -> /run)
			if markSocketSeen(path, seenRealPaths) {
				continue
			}

			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				continue
			}

			// Permission Check and Service/Danger Classification
			if res, ok := shouldReportSocket(path, int(stat.Uid), int(stat.Gid), stat.Mode, info.Mode().Perm().String(), userCtx); ok {
				results = append(results, res)
			}
		}
	}

	return results, nil
}
