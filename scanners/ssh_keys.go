package scanners

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"talaria/models"
)

// SSHKeyResult holds findings related to SSH key theft and injection vectors
type SSHKeyResult = models.SSHKeyResult

// privateKeyNames are exact filenames that are always SSH private keys
var privateKeyNames = []string{
	"id_rsa", "id_dsa", "id_ed25519", "id_ecdsa",
	"id_rsa.pub", // Reveal username/host info
	"id_ed25519.pub",
}

// ScanSSHKeys checks:
//  1. Readable private keys in any user's ~/.ssh/ → key theft vector
//  2. Writable authorized_keys or .ssh dir → key injection vector
//  3. Host private keys in /etc/ssh/ that are world-readable → host impersonation
func ScanSSHKeys() ([]SSHKeyResult, error) {
	return scanSSHKeysInternal("/root/.ssh", "/home", "/etc/ssh", os.Getenv("SSH_AUTH_SOCK"))
}

// scanSSHKeysInternal scans the given SSH directories, host key directory, and agent socket path.
func scanSSHKeysInternal(rootSSHDir, homeRoot, hostKeyDir, authSock string) ([]SSHKeyResult, error) {
	userCtx := GetUserContext()
	if userCtx == nil {
		return nil, nil
	}

	var results []SSHKeyResult
	for _, sshDir := range collectSSHUserDirs(rootSSHDir, homeRoot) {
		results = append(results, auditUserSSHDir(sshDir, userCtx)...)
	}

	results = append(results, scanSSHHostKeys(hostKeyDir)...)

	if res, ok := scanSSHAgentSocket(authSock, userCtx); ok {
		results = append(results, res)
	}

	return results, nil
}

// collectSSHUserDirs returns candidate .ssh directory paths starting with rootSSHDir and all homeRoot subdirectories.
func collectSSHUserDirs(rootSSHDir, homeRoot string) []string {
	var sshDirs []string
	if rootSSHDir != "" {
		sshDirs = append(sshDirs, rootSSHDir)
	}
	if homeRoot == "" {
		return sshDirs
	}
	entries, err := os.ReadDir(homeRoot)
	if err != nil {
		return sshDirs
	}
	for _, e := range entries {
		if e.IsDir() {
			sshDirs = append(sshDirs, filepath.Join(homeRoot, e.Name(), ".ssh"))
		}
	}
	return sshDirs
}

// resolveSSHDirOwner extracts the owner UID and username from a directory's FileInfo.
func resolveSSHDirOwner(dirInfo os.FileInfo) (ownerUID int, targetUser string, ok bool) {
	if dirInfo == nil {
		return 0, "", false
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || dirStat == nil {
		return 0, "", false
	}
	ownerUID = int(dirStat.Uid)
	return ownerUID, CachedUserName(ownerUID), true
}

// parsePrivateKeyHeader reads the first line from r and returns it if it starts with a PEM/OpenSSH header.
func parsePrivateKeyHeader(r io.Reader) string {
	if r == nil {
		return ""
	}
	scanner := newLineScanner(r)
	if scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "-----BEGIN") {
			return line
		}
	}
	return ""
}

// countAuthorizedKeys counts lines in r representing valid OpenSSH authorized_keys entries.
func countAuthorizedKeys(r io.Reader) int {
	if r == nil {
		return 0
	}
	count := 0
	scanner := newLineScanner(r)
	for scanner.Scan() {
		if isAuthorizedKeyLine(scanner.Text()) {
			count++
		}
	}
	return count
}

// isAuthorizedKeyLine reports whether line is a valid OpenSSH authorized_keys entry
// (with optional leading options field) for supported key types.
func isAuthorizedKeyLine(line string) bool {
	trimmed := strings.TrimLeft(line, " \t")
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return false
	}
	if !hasAuthorizedKeyPrefix(trimmed) {
		rest, ok := skipAuthorizedKeyOptions(trimmed)
		if !ok {
			return false
		}
		trimmed = strings.TrimLeft(rest, " \t")
	}
	if !hasAuthorizedKeyPrefix(trimmed) {
		return false
	}
	sep := strings.IndexAny(trimmed, " \t")
	if sep < 0 {
		return false
	}
	return strings.TrimSpace(trimmed[sep:]) != ""
}

// hasAuthorizedKeyPrefix reports whether s starts with a supported SSH public key type prefix.
func hasAuthorizedKeyPrefix(s string) bool {
	return strings.HasPrefix(s, "ssh-") ||
		strings.HasPrefix(s, "ecdsa-") ||
		strings.HasPrefix(s, "sk-ssh-") ||
		strings.HasPrefix(s, "sk-ecdsa-")
}

// skipAuthorizedKeyOptions skips a leading authorized_keys options field,
// respecting double-quoted strings with backslash escapes, and returns the remainder.
func skipAuthorizedKeyOptions(s string) (string, bool) {
	inQuotes := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuotes {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuotes = false
			}
			continue
		}
		if c == '"' {
			inQuotes = true
			continue
		}
		if c == ' ' || c == '\t' {
			return s[i:], true
		}
	}
	return "", false
}

// isPrivateKeyFileName reports whether fileName matches a known SSH private key filename.
func isPrivateKeyFileName(fileName string) bool {
	for _, keyName := range privateKeyNames {
		if strings.EqualFold(fileName, keyName) {
			return true
		}
	}
	return false
}

// auditSSHPrivateKey inspects a candidate private key file and returns a finding if its filename matches.
func auditSSHPrivateKey(filePath, fileName, targetUser string) (SSHKeyResult, bool) {
	if !isPrivateKeyFileName(fileName) {
		return SSHKeyResult{}, false
	}

	preview := ""
	if f, err := os.Open(filePath); err == nil {
		defer f.Close()
		preview = parsePrivateKeyHeader(f)
	}

	isDangerous := false
	reason := "Private key found for '" + targetUser + "' but not readable (check permissions)"
	if preview != "" {
		isDangerous = true
		reason = "Readable private key belonging to '" + targetUser + "' → copy to attacker: chmod 400 id_rsa && ssh -i id_rsa " + targetUser + "@<target>"
	}

	return SSHKeyResult{
		Path:          filePath,
		Type:          "private_key",
		TargetUser:    targetUser,
		IsDangerous:   isDangerous,
		Reason:        reason,
		Preview:       preview,
		Remediation:   fmt.Sprintf("chmod 0600 %s", filePath),
		ComplianceTag: "CIS-Linux-5.2.20 / DISA-STIG-V-230400",
	}, true
}

// auditSSHAuthorizedKeys inspects a non-owned authorized_keys file for write access and counts existing keys.
func auditSSHAuthorizedKeys(filePath, targetUser string, fileInfo os.FileInfo, userCtx *UserContext) (SSHKeyResult, bool) {
	if fileInfo == nil || !isWritableBy(fileInfo, userCtx) {
		return SSHKeyResult{}, false
	}

	preview := ""
	if f, err := os.Open(filePath); err == nil {
		defer f.Close()
		if count := countAuthorizedKeys(f); count > 0 {
			preview = strconv.Itoa(count) + " existing key(s)"
		}
	}

	return SSHKeyResult{
		Path:          filePath,
		Type:          "authorized_keys",
		TargetUser:    targetUser,
		IsDangerous:   true,
		Reason:        "Writable authorized_keys for '" + targetUser + "' → append your pubkey → ssh " + targetUser + "@localhost",
		Preview:       preview,
		Remediation:   fmt.Sprintf("chmod 0600 %s", filePath),
		ComplianceTag: "CIS-Linux-6.2.8 / DISA-STIG-V-230400",
	}, true
}

// auditUserSSHDir checks a single user's .ssh directory for writable directory, readable keys, and writable authorized_keys.
func auditUserSSHDir(sshDir string, userCtx *UserContext) []SSHKeyResult {
	if userCtx == nil {
		return nil
	}
	dirInfo, err := os.Stat(sshDir)
	if err != nil {
		return nil
	}
	ownerUID, targetUser, ok := resolveSSHDirOwner(dirInfo)
	if !ok || ownerUID == userCtx.UID {
		return nil
	}

	var results []SSHKeyResult
	if isWritableBy(dirInfo, userCtx) {
		results = append(results, SSHKeyResult{
			Path:          sshDir,
			Type:          ".ssh directory",
			TargetUser:    targetUser,
			IsDangerous:   true,
			Reason:        "Writable .ssh/ dir → create authorized_keys with your pubkey → ssh " + targetUser + "@localhost",
			Remediation:   fmt.Sprintf("chmod 0700 %s", sshDir),
			ComplianceTag: "CIS-Linux-6.2.7 / DISA-STIG-V-230400",
		})
	}

	entries, err := os.ReadDir(sshDir)
	if err != nil {
		return results
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		fileName := entry.Name()
		if isPrivateKeyFileName(fileName) {
			filePath := filepath.Join(sshDir, fileName)
			if res, ok := auditSSHPrivateKey(filePath, fileName, targetUser); ok {
				results = append(results, res)
			}
			continue
		}
		if fileName == "authorized_keys" {
			filePath := filepath.Join(sshDir, fileName)
			fileInfo, err := os.Stat(filePath)
			if err != nil {
				continue
			}
			if res, ok := auditSSHAuthorizedKeys(filePath, targetUser, fileInfo, userCtx); ok {
				results = append(results, res)
			}
		}
	}
	return results
}

// scanSSHHostKeys checks hostKeyDir for world-readable SSH host private keys.
func scanSSHHostKeys(hostKeyDir string) []SSHKeyResult {
	if hostKeyDir == "" {
		return nil
	}
	entries, err := os.ReadDir(hostKeyDir)
	if err != nil {
		return nil
	}

	var results []SSHKeyResult
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "ssh_host_") || strings.HasSuffix(name, ".pub") {
			continue
		}
		filePath := filepath.Join(hostKeyDir, name)
		fileInfo, err := os.Stat(filePath)
		if err != nil {
			continue
		}
		fStat, ok := fileInfo.Sys().(*syscall.Stat_t)
		if !ok || fStat.Mode&syscall.S_IROTH == 0 {
			continue
		}
		results = append(results, SSHKeyResult{
			Path:          filePath,
			Type:          "host_key",
			TargetUser:    "root",
			IsDangerous:   true,
			Reason:        "SSH host private key is world-readable → attacker can impersonate this server (MITM)",
			Remediation:   fmt.Sprintf("chmod 0600 %s && chown root:root %s", filePath, filePath),
			ComplianceTag: "CIS-Linux-5.2.3 / DISA-STIG-V-230400",
		})
	}
	return results
}

// scanSSHAgentSocket checks if an SSH agent socket path is writable by the current user.
func scanSSHAgentSocket(sock string, userCtx *UserContext) (SSHKeyResult, bool) {
	if sock == "" || userCtx == nil {
		return SSHKeyResult{}, false
	}
	info, err := os.Stat(sock)
	if err != nil || !isWritableBy(info, userCtx) {
		return SSHKeyResult{}, false
	}
	return SSHKeyResult{
		Path:          sock,
		Type:          "ssh_agent_socket",
		TargetUser:    "active_session",
		IsDangerous:   true,
		Reason:        "Active SSH Agent socket found and writable → hijack via: ssh-add -l",
		Remediation:   fmt.Sprintf("chmod 0700 $(dirname %s)", sock),
		ComplianceTag: "CIS-Linux-5.2.20 / NIST-AC-17",
	}, true
}

// isWritableBy returns true if the given file/dir is writable by userCtx under POSIX DAC precedence.
func isWritableBy(info os.FileInfo, userCtx *UserContext) bool {
	if info == nil || userCtx == nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return false
	}
	mode := uint32(stat.Mode)
	if mode == 0 {
		mode = uint32(info.Mode())
	}
	return userCtx.CanWrite(int(stat.Uid), int(stat.Gid), mode)
}
