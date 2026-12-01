package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"talaria/models"
)

// XAuthorityResult holds findings about readable .Xauthority files belonging to other users (A4).
type XAuthorityResult = models.XAuthorityResult

// ScanXAuthority checks for readable .Xauthority files of other users for X11 session hijacking.
func ScanXAuthority() ([]XAuthorityResult, error) {
	return scanXAuthorityInternal("/", GetUserContext(), os.Getenv("XAUTHORITY"))
}

func scanXAuthorityInternal(rootDir string, ctx *UserContext, xauthEnv string) ([]XAuthorityResult, error) {
	var results []XAuthorityResult
	if ctx == nil {
		ctx = GetUserContext()
	}
	if ctx == nil {
		return results, nil
	}

	_, socketErr := os.Stat(filepath.Join(rootDir, "tmp/.X11-unix"))
	x11SocketExists := socketErr == nil

	uidToUser := make(map[int]string)
	seenPaths := make(map[string]bool)

	if f, err := os.Open(filepath.Join(rootDir, "etc/passwd")); err == nil {
		defer f.Close()
		scanner := newLineScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			parts := strings.Split(strings.TrimSpace(line), ":")
			if len(parts) < 7 || strings.HasPrefix(line, "#") {
				continue
			}
			username := parts[0]
			homeDir := parts[5]
			uid, uidErr := strconv.Atoi(parts[2])
			if uidErr == nil {
				uidToUser[uid] = username
				if uid == ctx.UID {
					continue
				}
			}
			if username == ctx.Username {
				continue
			}
			if !strings.HasPrefix(homeDir, "/home/") && homeDir != "/root" {
				continue
			}

			xauthPath := filepath.Join(homeDir, ".Xauthority")
			actualPath := filepath.Join(rootDir, homeDir, ".Xauthority")
			if _, ok := statForeignReadableXAuth(actualPath, ctx); ok {
				seenPaths[filepath.Clean(xauthPath)] = true
				results = append(results, newXAuthResult(xauthPath, username, x11SocketExists))
			}
		}
	}

	if res, ok := auditXAuthEnv(rootDir, xauthEnv, ctx, uidToUser, seenPaths, x11SocketExists); ok {
		results = append(results, res)
	}

	return results, nil
}

func statForeignReadableXAuth(actualPath string, ctx *UserContext) (int, bool) {
	info, err := os.Stat(actualPath)
	if err != nil {
		return 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	fileUID := int(stat.Uid)
	if ctx == nil || fileUID == ctx.UID {
		return 0, false
	}
	if !ctx.CanRead(fileUID, int(stat.Gid), stat.Mode) {
		return 0, false
	}
	return fileUID, true
}

func auditXAuthEnv(rootDir, xauthEnv string, ctx *UserContext, uidToUser map[int]string, seenPaths map[string]bool, x11SocketExists bool) (XAuthorityResult, bool) {
	if xauthEnv == "" || seenPaths[filepath.Clean(xauthEnv)] {
		return XAuthorityResult{}, false
	}
	actualPath := xauthEnv
	if rootDir != "" && rootDir != "/" {
		actualPath = filepath.Join(rootDir, xauthEnv)
	}
	fileUID, ok := statForeignReadableXAuth(actualPath, ctx)
	if !ok {
		return XAuthorityResult{}, false
	}
	targetUser := uidToUser[fileUID]
	if targetUser == "" {
		targetUser = CachedUserName(fileUID)
	}
	return newXAuthResult(xauthEnv, targetUser, x11SocketExists), true
}

func newXAuthResult(displayPath, targetUser string, x11SocketExists bool) XAuthorityResult {
	reason := fmt.Sprintf("X11 authority file readable for user '%s'. Enables session hijacking (keylogging, screenshot capture via xwd/xdpyinfo).", targetUser)
	if !x11SocketExists {
		reason = fmt.Sprintf("X11 authority file readable for user '%s' (X11 socket /tmp/.X11-unix not present; cookie remains exposed if X11 starts or via remote X11). Enables session hijacking (keylogging, screenshot capture via xwd/xdpyinfo).", targetUser)
	}
	return XAuthorityResult{
		Path:          displayPath,
		TargetUser:    targetUser,
		IsDangerous:   true,
		Reason:        reason,
		Remediation:   fmt.Sprintf("chmod 0600 %s", displayPath),
		ComplianceTag: "NIST-AC-3 / NIST-SC-28",
	}
}
