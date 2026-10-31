package cmd

import (
	"os"

	"talaria/core"
	"talaria/models"
	"talaria/scanners"
)

// WithReport executes fn with ctx.Report under ctx.Mu mutex lock.
func (ctx *DispatchContext) WithReport(fn func(r *models.ScanReport)) {
	if ctx == nil || ctx.Report == nil || fn == nil {
		return
	}
	if ctx.Mu != nil {
		ctx.Mu.Lock()
		defer ctx.Mu.Unlock()
	}
	fn(ctx.Report)
}

// RootPath returns the target root scan path, defaulting to "/" if unset.
func (ctx *DispatchContext) RootPath() string {
	if ctx != nil && ctx.Config != nil && ctx.Config.RootPath != "" {
		return ctx.Config.RootPath
	}
	return "/"
}

// AuditMode returns whether audit mode compliance profile is active.
func (ctx *DispatchContext) AuditMode() bool {
	return ctx != nil && ctx.Config != nil && ctx.Config.AuditMode
}

// DeepELF returns whether deep ELF inspection is enabled.
func (ctx *DispatchContext) DeepELF() bool {
	return ctx != nil && ctx.Config != nil && ctx.Config.DeepELF
}

// ExploitHint returns hint when in CTF mode, or empty string in audit mode.
func (ctx *DispatchContext) ExploitHint(hint string) string {
	if ctx.AuditMode() {
		return ""
	}
	return hint
}

// SUIDSnapshot safely copies ctx.Report.SUID under mutex lock for Phase-2 scanners.
func (ctx *DispatchContext) SUIDSnapshot() []scanners.SUIDResult {
	if ctx == nil || ctx.Report == nil {
		return nil
	}
	if ctx.Mu != nil {
		ctx.Mu.Lock()
		defer ctx.Mu.Unlock()
	}
	if len(ctx.Report.SUID) == 0 {
		return nil
	}
	snap := make([]scanners.SUIDResult, len(ctx.Report.SUID))
	copy(snap, ctx.Report.SUID)
	return snap
}

// ProcessesSnapshot safely copies ctx.Report.Processes under mutex lock for Phase-2 scanners.
func (ctx *DispatchContext) ProcessesSnapshot() []scanners.ProcessResult {
	if ctx == nil || ctx.Report == nil {
		return nil
	}
	if ctx.Mu != nil {
		ctx.Mu.Lock()
		defer ctx.Mu.Unlock()
	}
	if len(ctx.Report.Processes) == 0 {
		return nil
	}
	snap := make([]scanners.ProcessResult, len(ctx.Report.Processes))
	copy(snap, ctx.Report.Processes)
	return snap
}

// SecretsTargetPaths computes target search directories for secrets scanning (#115).
func (ctx *DispatchContext) SecretsTargetPaths() []string {
	root := ctx.RootPath()
	if root != "/" {
		return []string{root}
	}
	ctfPaths := []string{
		"/home", "/var/www", "/opt", "/srv", "/etc",
		"/etc/openvpn", "/etc/vpn", "/etc/irssi",
		"/var/www/html", "/opt/app", "/srv/app",
		"/var/backups", "/tmp", "/dev/shm",
	}
	if _, err := os.Stat("/root"); err == nil {
		ctfPaths = append(ctfPaths, "/root")
	}
	return ctfPaths
}

// PrintSectionHeader renders a section header via ctx.Out buffer or directly to core.
func (ctx *DispatchContext) PrintSectionHeader(title string) {
	if ctx != nil && ctx.Out != nil {
		ctx.Out.PrintSectionHeader(title)
		return
	}
	core.PrintSectionHeader(title)
}

// PrintFinding renders a structured finding via ctx.Out buffer or directly to core.
func (ctx *DispatchContext) PrintFinding(severity, title string, details map[string]string, exploit string) {
	if ctx != nil && ctx.Out != nil {
		ctx.Out.PrintFinding(severity, title, details, exploit)
		return
	}
	core.PrintFinding(severity, title, details, exploit)
}
