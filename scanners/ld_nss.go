package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"talaria/models"
)

// LDNSSResult represents a Dynamic Linker or NSS configuration security finding.
type LDNSSResult = models.LDNSSResult

// ScanLDNSSConfiguration audits dynamic linker search paths and NSS configuration.
func ScanLDNSSConfiguration() ([]LDNSSResult, error) {
	return scanLDNSSConfigurationInternal(
		"/etc/ld.so.preload",
		"/etc/ld.so.conf",
		"/etc/ld.so.conf.d",
		"/etc/nsswitch.conf",
	)
}

func scanLDNSSConfigurationInternal(ldPreloadPath, ldSoConfPath, ldSoConfDDir, nsswitchPath string) ([]LDNSSResult, error) {
	var results []LDNSSResult
	userCtx := GetUserContext()
	if userCtx == nil {
		return results, nil
	}

	// 1. Audit /etc/ld.so.preload and its referenced shared libraries
	results = append(results, scanLDPreloadFile(ldPreloadPath, userCtx)...)

	// 2. Check /etc/ld.so.conf.d/ directory itself
	if res, ok := checkWritableLDTarget(
		ldSoConfDDir,
		userCtx,
		fmt.Sprintf("%s directory is writable by current user — dropping a custom .conf file hijacks shared library loading for all system binaries", ldSoConfDDir),
		fmt.Sprintf("echo '/tmp/evil_libs' > %s/00_evil.conf && ldconfig", ldSoConfDDir),
		fmt.Sprintf("chown root:root %s && chmod 0755 %s", ldSoConfDDir, ldSoConfDDir),
	); ok {
		results = append(results, res)
	}

	// 3. Check /etc/ld.so.conf file itself
	if res, ok := checkWritableLDTarget(
		ldSoConfPath,
		userCtx,
		fmt.Sprintf("%s is writable by current user — appending a writable library directory allows global shared library injection", ldSoConfPath),
		fmt.Sprintf("echo '/tmp/evil_libs' >> %s && ldconfig", ldSoConfPath),
		fmt.Sprintf("chown root:root %s && chmod 0644 %s", ldSoConfPath, ldSoConfPath),
	); ok {
		results = append(results, res)
	}

	// 4. Parse /etc/ld.so.conf and /etc/ld.so.conf.d/*.conf for referenced library directories
	if ldSoConfPath != "" {
		for _, dir := range collectLdDirs(ldSoConfPath) {
			if res, ok := checkWritableLDTarget(
				dir,
				userCtx,
				fmt.Sprintf("Dynamic linker search directory '%s' is writable by current user — planting a malicious shared library (.so) hijacks privileged binaries", dir),
				fmt.Sprintf("Place a malicious compiled shared object (e.g. libc.so.6 or libssl.so) in %s", dir),
				fmt.Sprintf("chown root:root %s && chmod 0755 %s && ldconfig", dir, dir),
			); ok {
				results = append(results, res)
			}
		}
	}

	// 5. Audit /etc/nsswitch.conf
	if res, ok := checkWritableLDTarget(
		nsswitchPath,
		userCtx,
		fmt.Sprintf("%s is writable by current user — modifying NSS service mappings allows redirecting password/group lookups to custom libraries", nsswitchPath),
		fmt.Sprintf("Add 'passwd: files evil_nss' in %s to load custom libnss_evil_nss.so.2", nsswitchPath),
		fmt.Sprintf("chown root:root %s && chmod 0644 %s", nsswitchPath, nsswitchPath),
	); ok {
		results = append(results, res)
	}

	return results, nil
}

func checkWritableLDTarget(path string, userCtx *UserContext, reason, exploitHint, remediation string) (LDNSSResult, bool) {
	if path == "" || userCtx == nil {
		return LDNSSResult{}, false
	}
	info, err := os.Stat(path)
	if err != nil || !isStatWritable(info, userCtx) {
		return LDNSSResult{}, false
	}
	return LDNSSResult{
		Path:          path,
		RiskLevel:     "CRITICAL",
		Reason:        reason,
		ExploitHint:   exploitHint,
		Remediation:   remediation,
		ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
		IsDangerous:   true,
	}, true
}

func scanLDPreloadFile(ldPreloadPath string, userCtx *UserContext) []LDNSSResult {
	if ldPreloadPath == "" || userCtx == nil {
		return nil
	}
	info, err := os.Stat(ldPreloadPath)
	if err != nil {
		return nil
	}

	var results []LDNSSResult
	if isStatWritable(info, userCtx) {
		results = append(results, LDNSSResult{
			Path:          ldPreloadPath,
			RiskLevel:     "CRITICAL",
			Reason:        fmt.Sprintf("%s is writable by current user — adding a malicious shared library path injects code into every dynamically linked binary including SUID/root processes", ldPreloadPath),
			ExploitHint:   fmt.Sprintf("echo '/tmp/evil.so' >> %s", ldPreloadPath),
			Remediation:   fmt.Sprintf("chown root:root %s && chmod 0644 %s", ldPreloadPath, ldPreloadPath),
			ComplianceTag: "CIS-Linux-5.4.2 / NIST-SI-7",
			IsDangerous:   true,
		})
	}

	if !info.IsDir() {
		results = append(results, scanLDPreloadEntries(ldPreloadPath, userCtx)...)
	}
	return results
}

func scanLDPreloadEntries(ldPreloadPath string, userCtx *UserContext) []LDNSSResult {
	file, err := os.Open(ldPreloadPath)
	if err != nil {
		return nil
	}
	defer file.Close()

	var results []LDNSSResult
	seenLibs := make(map[string]bool)
	seenDirs := make(map[string]bool)

	scanner := newLineScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		for _, libPath := range strings.Fields(line) {
			if !filepath.IsAbs(libPath) {
				continue
			}
			if !seenLibs[libPath] {
				seenLibs[libPath] = true
				if res, ok := checkWritableLDTarget(
					libPath,
					userCtx,
					fmt.Sprintf("Preloaded shared library '%s' (referenced in %s) is writable by current user — overwriting it injects arbitrary code into dynamically linked processes", libPath, ldPreloadPath),
					fmt.Sprintf("Compile and overwrite %s with a malicious shared object containing a constructor function", libPath),
					fmt.Sprintf("chown root:root %s && chmod 0755 %s", libPath, libPath),
				); ok {
					results = append(results, res)
				}
			}
			parentDir := filepath.Dir(libPath)
			if !seenDirs[parentDir] {
				seenDirs[parentDir] = true
				if res, ok := checkWritableLDTarget(
					parentDir,
					userCtx,
					fmt.Sprintf("Parent directory '%s' of preloaded shared library '%s' (referenced in %s) is writable by current user — planting or replacing the .so hijacks dynamically linked processes", parentDir, libPath, ldPreloadPath),
					fmt.Sprintf("Plant or replace %s with a malicious shared object", libPath),
					fmt.Sprintf("chown root:root %s && chmod 0755 %s", parentDir, parentDir),
				); ok {
					results = append(results, res)
				}
			}
		}
	}
	return results
}

func collectLdDirs(confPath string) []string {
	var dirs []string
	visited := make(map[string]bool)

	var parseFile func(path string)
	parseFile = func(path string) {
		if visited[path] {
			return
		}
		visited[path] = true

		file, err := os.Open(path)
		if err != nil {
			return
		}
		defer file.Close()

		scanner := newLineScanner(file)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}

			if strings.HasPrefix(line, "include ") {
				pattern := strings.TrimSpace(strings.TrimPrefix(line, "include "))
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(filepath.Dir(path), pattern)
				}
				matches, err := filepath.Glob(pattern)
				if err == nil {
					for _, m := range matches {
						parseFile(m)
					}
				}
				continue
			}

			// It's a directory path
			cleanDir := strings.TrimSpace(line)
			if filepath.IsAbs(cleanDir) {
				dirs = append(dirs, cleanDir)
			}
		}
	}

	parseFile(confPath)
	return dirs
}
