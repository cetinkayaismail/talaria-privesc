package cmd

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"talaria/core"
	"talaria/internal/testutil"
	"talaria/models"
	"talaria/scanners"
)

type moduleDescriptorSnapshot struct {
	Index   int      `json:"index"`
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
	Phase   int      `json:"phase"`
	NeedsIO bool     `json:"needs_io"`
}

type moduleRegistryGolden struct {
	TotalModules int                        `json:"total_modules"`
	Phase1Count  int                        `json:"phase1_count"`
	Phase2Count  int                        `json:"phase2_count"`
	Modules      []moduleDescriptorSnapshot `json:"modules"`
}

func captureStdoutRun(t testing.TB, fn func()) string {
	t.Helper()
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe failed: %v", err)
	}
	oldStdout := os.Stdout
	os.Stdout = wPipe

	fn()

	_ = wPipe.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, rPipe)
	_ = rPipe.Close()
	return buf.String()
}

// canonicalizeModuleStream sorts map-order detail lines ("  - ") within each finding
// and sorts findings within each section so concurrent walkpool order cannot flap.
func canonicalizeModuleStream(raw string, tempRoot string) string {
	norm := testutil.NormalizeText(raw, testutil.NormalizeOptions{
		TempRoots: []string{tempRoot, strings.ToUpper(tempRoot)},
	})
	lines := strings.Split(strings.TrimRight(norm, "\n"), "\n")

	var outSections []string
	var curHeader string
	var curFindings []string
	var curFindingHeader string
	var curDetails []string
	var curAction string

	flushFinding := func() {
		if curFindingHeader == "" {
			return
		}
		sort.Strings(curDetails)
		var fb strings.Builder
		fb.WriteString(curFindingHeader)
		fb.WriteByte('\n')
		for _, d := range curDetails {
			fb.WriteString(d)
			fb.WriteByte('\n')
		}
		if curAction != "" {
			fb.WriteString(curAction)
			fb.WriteByte('\n')
		}
		curFindings = append(curFindings, fb.String())
		curFindingHeader = ""
		curDetails = nil
		curAction = ""
	}

	flushSection := func() {
		flushFinding()
		if curHeader == "" && len(curFindings) == 0 {
			return
		}
		sort.Strings(curFindings)
		var sb strings.Builder
		if curHeader != "" {
			sb.WriteString(curHeader)
			sb.WriteByte('\n')
		}
		for _, f := range curFindings {
			sb.WriteString(f)
		}
		outSections = append(outSections, sb.String())
		curHeader = ""
		curFindings = nil
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "=== ") && strings.HasSuffix(trimmed, " ===") {
			flushSection()
			curHeader = line
		} else if strings.HasPrefix(line, "[") {
			flushFinding()
			curFindingHeader = line
		} else if strings.HasPrefix(line, "  - ") {
			curDetails = append(curDetails, line)
		} else if strings.HasPrefix(line, "  [!] ") || strings.HasPrefix(line, "  [-] ") {
			curAction = line
		}
	}
	flushSection()
	return strings.Join(outSections, "\n") + "\n"
}

// TestT0_2_9_GoldenPerModuleConsoleOutput pins the live ctx.Out console output produced by
// BuildModuleRegistry runners against the materialized RootPath fixture in CTF and Audit modes (T0.2.9).
func TestT0_2_9_GoldenPerModuleConsoleOutput(t *testing.T) {
	scanners.InitUserContext()
	root := testutil.MaterializeFixtureRoot(t)
	registry := BuildModuleRegistry()

	prevMode := core.Config.Mode
	prevNoColor := core.Config.NoColor
	prevUI := core.Config.EnableUI
	prevMask := scanners.AuditCfg.MaskSecrets
	defer func() {
		core.Config.Mode = prevMode
		core.Config.NoColor = prevNoColor
		core.Config.EnableUI = prevUI
		scanners.AuditCfg.MaskSecrets = prevMask
	}()

	core.Config.NoColor = true
	core.Config.EnableUI = false

	modulesToRun := []string{"secrets", "suid", "sgid", "capabilities"}
	var combined strings.Builder

	for _, modeInfo := range []struct {
		label string
		mode  core.EngineMode
		audit bool
	}{
		{label: "CTF_MODE", mode: core.ModeCTF, audit: false},
		{label: "AUDIT_MODE", mode: core.ModeAudit, audit: true},
	} {
		core.Config.Mode = modeInfo.mode
		scanners.AuditCfg.MaskSecrets = modeInfo.audit
		fmt.Fprintf(&combined, "### PROFILE: %s ###\n", modeInfo.label)

		for _, modName := range modulesToRun {
			var mu sync.Mutex
			ctx := &DispatchContext{
				Report:          &models.ScanReport{AuditMode: modeInfo.audit},
				Mu:              &mu,
				Config:          &Config{RootPath: root, AuditMode: modeInfo.audit},
				Timeout:         5 * time.Second,
				SelectedModules: map[string]bool{modName: true},
				ExcludedModules: map[string]bool{},
				RunAll:          false,
			}
			rawOut := captureStdoutRun(t, func() {
				DispatchRegistry(ctx, registry)
			})
			fmt.Fprintf(&combined, "--- module: %s ---\n%s", modName, canonicalizeModuleStream(rawOut, root))
		}
	}

	goldenPath := goldenFilePath(t, "module_console_out.golden.txt")
	testutil.AssertGoldenBytes(t, goldenPath, []byte(combined.String()))
}

// TestT0_3_1_ModuleRegistrySnapshot pins the ordered list of Name, Aliases, Phase,
// and NeedsIO across all descriptors in BuildModuleRegistry (T0.3.1).
func TestT0_3_1_ModuleRegistrySnapshot(t *testing.T) {
	registry := BuildModuleRegistry()
	var snap moduleRegistryGolden
	snap.TotalModules = len(registry)

	for i, m := range registry {
		if m.Phase == 1 {
			snap.Phase1Count++
		} else if m.Phase == 2 {
			snap.Phase2Count++
		}
		snap.Modules = append(snap.Modules, moduleDescriptorSnapshot{
			Index:   i,
			Name:    m.Name,
			Aliases: m.Aliases,
			Phase:   m.Phase,
			NeedsIO: m.NeedsIO,
		})
	}

	goldenPath := goldenFilePath(t, "module_registry.golden.json")
	testutil.AssertGoldenJSON(t, goldenPath, snap)
}

// TestT0_3_2_ModuleNamesAndAliasesUniqueLowercaseNonEmpty verifies that all module
// names and aliases in BuildModuleRegistry are non-empty, lower-case, and globally unique (T0.3.2).
func TestT0_3_2_ModuleNamesAndAliasesUniqueLowercaseNonEmpty(t *testing.T) {
	registry := BuildModuleRegistry()
	seen := make(map[string]string)

	for i, mod := range registry {
		if mod.Name == "" {
			t.Errorf("T0.3.2: descriptor[%d] has empty Name", i)
		}
		if mod.Name != strings.ToLower(strings.TrimSpace(mod.Name)) {
			t.Errorf("T0.3.2: descriptor[%d] Name %q is not trimmed lowercase", i, mod.Name)
		}
		if prev, exists := seen[mod.Name]; exists {
			t.Errorf("T0.3.2: module Name %q collides with %s", mod.Name, prev)
		}
		seen[mod.Name] = fmt.Sprintf("module[%d].Name(%s)", i, mod.Name)

		for _, alias := range mod.Aliases {
			if alias == "" {
				t.Errorf("T0.3.2: module %q has empty alias", mod.Name)
			}
			if alias != strings.ToLower(strings.TrimSpace(alias)) {
				t.Errorf("T0.3.2: module %q alias %q is not trimmed lowercase", mod.Name, alias)
			}
			if prev, exists := seen[alias]; exists {
				t.Errorf("T0.3.2: module %q alias %q collides with %s", mod.Name, alias, prev)
			}
			seen[alias] = fmt.Sprintf("module[%d](%s).Alias(%s)", i, mod.Name, alias)
		}
	}
}

// TestT0_3_3_EveryModuleAndAliasResolvesToSingleDescriptor verifies that selecting or
// excluding any module name or alias via DispatchRegistry resolves to exactly one descriptor (T0.3.3).
func TestT0_3_3_EveryModuleAndAliasResolvesToSingleDescriptor(t *testing.T) {
	realRegistry := BuildModuleRegistry()

	for targetIdx, targetMod := range realRegistry {
		tokens := append([]string{targetMod.Name}, targetMod.Aliases...)
		for _, tok := range tokens {
			var ranIndices []int
			var mu sync.Mutex

			probeRegistry := make([]ModuleDescriptor, len(realRegistry))
			for i, m := range realRegistry {
				idx := i
				probeRegistry[i] = ModuleDescriptor{
					Name:    m.Name,
					Aliases: m.Aliases,
					Phase:   m.Phase,
					NeedsIO: false,
					Run: func(_ *DispatchContext) error {
						mu.Lock()
						ranIndices = append(ranIndices, idx)
						mu.Unlock()
						return nil
					},
				}
			}

			ctx := &DispatchContext{
				Report:          &models.ScanReport{},
				Mu:              &mu,
				Timeout:         time.Second,
				SelectedModules: map[string]bool{tok: true},
				ExcludedModules: map[string]bool{},
				RunAll:          false,
			}
			DispatchRegistry(ctx, probeRegistry)

			if len(ranIndices) != 1 || ranIndices[0] != targetIdx {
				t.Fatalf("T0.3.3: token %q resolved to %v, want [%d] (%s)",
					tok, ranIndices, targetIdx, targetMod.Name)
			}
		}
	}
}
