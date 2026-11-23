package scanners

import (
	"fmt"
	"io"
	"os"
	"os/user"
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
		results = append(results, auditUserSSHDir(sshDir, userCtx.UID, userCtx.GIDs)...)
	}

	results = append(results, scanSSHHostKeys(hostKeyDir)...)

	if res, ok := scanSSHAgentSocket(authSock, userCtx.UID, userCtx.GIDs); ok {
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
	if !ok {
		return 0, "", false
	}
	ownerUID = int(dirStat.Uid)
	targetUser = "unknown"
	if u, err := user.LookupId(strconv.Itoa(ownerUID)); err == nil {
		targetUser = u.Username
	}
	return ownerUID, targetUser, true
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

// countAuthorizedKeys counts lines in r beginning with an SSH public key type prefix.
func countAuthorizedKeys(r io.Reader) int {
	if r == nil {
		return 0
	}
	count := 0
	scanner := newLineScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "ssh-") || strings.HasPrefix(line, "ecdsa-") {
			count++
		}
	}
	return count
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
func auditSSHAuthorizedKeys(filePath, targetUser string, fileInfo os.FileInfo, currentUID int, userGids map[int]bool) (SSHKeyResult, bool) {
	if fileInfo == nil || !isWritableBy(fileInfo, currentUID, userGids) {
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
func auditUserSSHDir(sshDir string, currentUID int, userGids map[int]bool) []SSHKeyResult {
	dirInfo, err := os.Stat(sshDir)
	if err != nil {
		return nil
	}
	ownerUID, targetUser, ok := resolveSSHDirOwner(dirInfo)
	if !ok || ownerUID == currentUID {
		return nil
	}

	var results []SSHKeyResult
	if isWritableBy(dirInfo, currentUID, userGids) {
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
		filePath := filepath.Join(sshDir, fileName)
		fileInfo, err := os.Stat(filePath)
		if err != nil {
			continue
		}
		if res, ok := auditSSHPrivateKey(filePath, fileName, targetUser); ok {
			results = append(results, res)
		}
		if fileName == "authorized_keys" {
			if res, ok := auditSSHAuthorizedKeys(filePath, targetUser, fileInfo, currentUID, userGids); ok {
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
func scanSSHAgentSocket(sock string, currentUID int, userGids map[int]bool) (SSHKeyResult, bool) {
	if sock == "" {
		return SSHKeyResult{}, false
	}
	info, err := os.Stat(sock)
	if err != nil || !isWritableBy(info, currentUID, userGids) {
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

// isWritableBy returns true if the given file/dir is writable by the user with uid/gids
func isWritableBy(info os.FileInfo, uid int, gids map[int]bool) bool {
	if info == nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	mode := stat.Mode
	if uid == int(stat.Uid) && (mode&syscall.S_IWUSR != 0) {
		return true
	}
	if gids[int(stat.Gid)] && (mode&syscall.S_IWGRP != 0) {
		return true
	}
	if mode&syscall.S_IWOTH != 0 {
		return true
	}
	return false
}
