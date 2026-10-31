package cmd

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"talaria/core"
	"talaria/models"
	"talaria/scanners"
)

// Execute acts as the central command orchestrator for the Talaria application.
// Returns an exit code: 0 for success/compliant, 1 for CI/CD policy violation, 2 for CLI usage errors.
func Execute() int {
	startTime := time.Now()

	cfg, err := ParseFlags(os.Args[1:])
	if err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		fmt.Fprintf(os.Stderr, "[-] Argument error: %v\n", err)
		return 2
	}

	configurePresentation(cfg)
	ctx := setupDispatchContext(cfg, startTime)
	DispatchRegistry(ctx, BuildModuleRegistry())
	return postScanReportingAndPolicy(cfg, ctx.Report, startTime)
}

func configurePresentation(cfg *Config) {
	core.Config.NoColor = cfg.NoColor
	core.Config.EnableUI = cfg.ShowUI
	if cfg.AuditMode {
		core.Config.Mode = core.ModeAudit
		scanners.AuditCfg.MaskSecrets = true
	} else {
		core.Config.Mode = core.ModeCTF
		scanners.AuditCfg.MaskSecrets = false
	}

	if !cfg.QuietMode {
		core.PrintBanner()
	}
}

func parseModuleFilters(scanMods, excludeMods string) (map[string]bool, map[string]bool, bool) {
	selected := make(map[string]bool)
	runAll := false
	if strings.ToLower(scanMods) == "all" {
		runAll = true
	} else {
		for _, mod := range strings.Split(scanMods, ",") {
			m := strings.TrimSpace(strings.ToLower(mod))
			if m != "" {
				selected[m] = true
			}
		}
	}

	excluded := make(map[string]bool)
	if excludeMods != "" {
		for _, mod := range strings.Split(excludeMods, ",") {
			m := strings.TrimSpace(strings.ToLower(mod))
			if m != "" {
				excluded[m] = true
			}
		}
	}
	return selected, excluded, runAll
}

func setupDispatchContext(cfg *Config, startTime time.Time) *DispatchContext {
	scanners.InitUserContext()
	targetUser := "unknown"
	if u := scanners.GetUserContext(); u != nil && u.Username != "" {
		targetUser = u.Username
	}

	ioConcurrency := determineIOConcurrency(cfg.IOLimit)
	if !cfg.QuietMode {
		fmt.Printf("[io] I/O concurrency limit: %d (based on RLIMIT_NOFILE=%d)\n", ioConcurrency, getAvailableFileDescriptors())
		fmt.Printf("[!] Talaria Assessment Started\n\n")
	}

	selected, excluded, runAll := parseModuleFilters(cfg.ScanModules, cfg.ExcludeModules)

	rep := &models.ScanReport{
		ScanTime:       startTime.Format(time.RFC3339),
		TargetUser:     targetUser,
		TargetScanPath: cfg.RootPath,
		AuditMode:      cfg.AuditMode,
	}

	var mu sync.Mutex
	return &DispatchContext{
		Report:          rep,
		Mu:              &mu,
		Config:          cfg,
		Timeout:         15 * time.Second,
		IOSemaphore:     make(chan struct{}, ioConcurrency),
		SelectedModules: selected,
		ExcludedModules: excluded,
		RunAll:          runAll,
	}
}

func postScanReportingAndPolicy(cfg *Config, rep *models.ScanReport, startTime time.Time) int {
	core.RunIntelligenceEngine(rep)
	core.PrintSummary(rep, time.Since(startTime).String())

	if cfg.OutputFile != "" {
		if err := SaveReport(rep, cfg.OutputFile, cfg.OutputFormat, cfg.EncryptKey); err != nil {
			fmt.Fprintf(os.Stderr, "[-] Failed to save report: %v\n", err)
		}
	}

	if cfg.FailOn != "" {
		failed, msg := EvaluatePolicy(rep, cfg.FailOn)
		if failed {
			fmt.Fprintf(os.Stderr, "\n\033[1;31m[-] %s\033[0m\n", msg)
			return 1
		}
		if !cfg.QuietMode {
			fmt.Printf("\n\033[1;32m[+] %s\033[0m\n", msg)
		}
	}
	return 0
}

func determineIOConcurrency(requested int) int {
	if requested > 0 {
		return requested
	}
	rlimit := getAvailableFileDescriptors()
	limit := int(rlimit / 64)
	if limit < 2 {
		limit = 2
	}
	if limit > 64 {
		limit = 64
	}
	return limit
}

func getAvailableFileDescriptors() uint64 {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err == nil {
		return rl.Cur
	}
	return 1024
}
