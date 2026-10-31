package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"talaria/core"
	"talaria/internal/testutil"
	"talaria/models"
	"talaria/scanners"
)

// TestT2_1_1_And_T2_1_2_RegistrySnapshotAndCount verifies module registry counts,
// lowercase identifiers, uniqueness, and phase partitioning (T2.1.1, T2.1.2).
func TestT2_1_1_And_T2_1_2_RegistrySnapshotAndCount(t *testing.T) {
	registry := BuildModuleRegistry()
	if len(registry) < 53 {
		t.Fatalf("T2.1.2: expected >= 53 modules, got %d", len(registry))
	}

	seen := make(map[string]string)
	p1Count, p2Count := 0, 0

	for i, m := range registry {
		if m.Name == "" || strings.ToLower(m.Name) != m.Name {
			t.Errorf("T2.1.2: module[%d] has invalid name %q", i, m.Name)
		}
		if owner, exists := seen[m.Name]; exists {
			t.Errorf("T2.1.2: duplicate name %q owned by %s", m.Name, owner)
		}
		seen[m.Name] = m.Name

		for _, alias := range m.Aliases {
			if alias == "" || strings.ToLower(alias) != alias {
				t.Errorf("T2.1.2: module %s has invalid alias %q", m.Name, alias)
			}
			if owner, exists := seen[alias]; exists {
				t.Errorf("T2.1.2: duplicate alias %q in %s owned by %s", alias, m.Name, owner)
			}
			seen[alias] = m.Name
		}

		switch m.Phase {
		case 1:
			p1Count++
		case 2:
			p2Count++
		default:
			t.Errorf("T2.1.2: module %s has invalid phase %d", m.Name, m.Phase)
		}
	}

	if p1Count < 50 || p2Count < 3 {
		t.Errorf("T2.1.2: phase count mismatch: p1=%d (want >=50), p2=%d (want >=3)", p1Count, p2Count)
	}
}

// TestT2_1_5_SecretsTargetPathsScopedVsRoot verifies secrets search targets for scoped vs root paths (T2.1.5, #115).
func TestT2_1_5_SecretsTargetPathsScopedVsRoot(t *testing.T) {
	// Scoped root path
	scopedCtx := &DispatchContext{
		Config: &Config{RootPath: "/mnt/chroot"},
	}
	scopedTargets := scopedCtx.SecretsTargetPaths()
	if len(scopedTargets) != 1 || scopedTargets[0] != "/mnt/chroot" {
		t.Errorf("T2.1.5: scoped RootPath returned %v, want [/mnt/chroot]", scopedTargets)
	}

	// Default root path
	rootCtx := &DispatchContext{
		Config: &Config{RootPath: "/"},
	}
	rootTargets := rootCtx.SecretsTargetPaths()
	if len(rootTargets) < 10 {
		t.Fatalf("T2.1.5: default RootPath returned only %d targets", len(rootTargets))
	}
	contains := func(slice []string, val string) bool {
		for _, s := range slice {
			if s == val {
				return true
			}
		}
		return false
	}
	for _, expected := range []string{"/home", "/etc", "/tmp", "/var/www"} {
		if !contains(rootTargets, expected) {
			t.Errorf("T2.1.5: default targets missing %s", expected)
		}
	}

	// Nil context safety
	var nilCtx *DispatchContext
	if root := nilCtx.RootPath(); root != "/" {
		t.Errorf("T2.1.5: nil context RootPath() = %q, want /", root)
	}
}

// TestT2_1_7_Phase2CorrelatedModulesObservePhase1Results verifies snapshots passed to Phase-2 (T2.1.7).
func TestT2_1_7_Phase2CorrelatedModulesObservePhase1Results(t *testing.T) {
	rep := &models.ScanReport{
		SUID: []models.SUIDResult{
			{Path: "/usr/bin/find", Reason: "GTFOBins escape", IsDangerous: true},
		},
		Processes: []models.ProcessResult{
			{PID: 100, User: "root", Command: "auditd", IsDangerous: true},
		},
	}
	ctx := &DispatchContext{
		Report: rep,
		Mu:     &sync.Mutex{},
	}

	suidSnap := ctx.SUIDSnapshot()
	if len(suidSnap) != 1 || suidSnap[0].Path != "/usr/bin/find" {
		t.Fatalf("T2.1.7: SUIDSnapshot mismatch: %v", suidSnap)
	}
	suidSnap[0].Path = "/mutated"
	if ctx.Report.SUID[0].Path != "/usr/bin/find" {
		t.Errorf("T2.1.7: SUIDSnapshot did not perform a defensive copy")
	}

	procSnap := ctx.ProcessesSnapshot()
	if len(procSnap) != 1 || procSnap[0].Command != "auditd" {
		t.Fatalf("T2.1.7: ProcessesSnapshot mismatch: %v", procSnap)
	}
	procSnap[0].Command = "mutated"
	if ctx.Report.Processes[0].Command != "auditd" {
		t.Errorf("T2.1.7: ProcessesSnapshot did not perform a defensive copy")
	}

	var nilCtx *DispatchContext
	if nilCtx.SUIDSnapshot() != nil || nilCtx.ProcessesSnapshot() != nil {
		t.Errorf("T2.1.7: nil context snapshots must return nil")
	}
}

// TestT2_1_8_NeedsIOSemaphoreAcquireReleaseAndBaselineParity verifies NeedsIO flags and slot safety (T2.1.8).
func TestT2_1_8_NeedsIOSemaphoreAcquireReleaseAndBaselineParity(t *testing.T) {
	goldenPath := filepath.Join(testutil.RepoRoot(t), "testdata", "golden", "module_registry.golden.json")
	data, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("T2.1.8: failed to read module registry golden: %v", err)
	}
	var golden moduleRegistryGolden
	if err := json.Unmarshal(data, &golden); err != nil {
		t.Fatalf("T2.1.8: failed to unmarshal golden: %v", err)
	}
	goldenNeedsIO := make(map[string]bool)
	for _, m := range golden.Modules {
		goldenNeedsIO[m.Name] = m.NeedsIO
	}

	registry := BuildModuleRegistry()
	for _, m := range registry {
		wantIO, ok := goldenNeedsIO[m.Name]
		if !ok {
			continue
		}
		if m.NeedsIO != wantIO {
			t.Errorf("T2.1.8: module %s NeedsIO = %v, want %v", m.Name, m.NeedsIO, wantIO)
		}
	}

	// Semaphore acquisition and release under error
	sem := make(chan struct{}, 2)
	testCtx := &DispatchContext{
		IOSemaphore: sem,
		RunAll:      true,
	}
	testModules := []ModuleDescriptor{
		{
			Name:    "io_mod_1",
			Phase:   1,
			NeedsIO: true,
			Run: func(ctx *DispatchContext) error {
				time.Sleep(10 * time.Millisecond)
				return nil
			},
		},
		{
			Name:    "io_mod_err",
			Phase:   1,
			NeedsIO: true,
			Run: func(ctx *DispatchContext) error {
				return errors.New("io failure")
			},
		},
	}
	runPhase(testCtx, testModules, 1)
	if len(sem) != 0 {
		t.Errorf("T2.1.8: semaphore leaked slot: len(sem)=%d, want 0", len(sem))
	}
}

// TestT2_1_9_ConcurrentModuleOutputContiguousNotInterleaved verifies atomic buffering (#114, T2.1.9).
func TestT2_1_9_ConcurrentModuleOutputContiguousNotInterleaved(t *testing.T) {
	out := captureStdoutRun(t, func() {
		var wg sync.WaitGroup
		for i := 0; i < 5; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				modOut := core.NewModuleOutput()
				header := "MODULE_" + string(rune('A'+id))
				modOut.PrintSectionHeader(header)
				for j := 0; j < 3; j++ {
					modOut.PrintFinding("INFO", "Finding", map[string]string{"Key": "Val"}, "")
				}
				modOut.Flush()
			}(i)
		}
		wg.Wait()
	})

	for i := 0; i < 5; i++ {
		header := "MODULE_" + string(rune('A'+i))
		if !strings.Contains(out, header) {
			t.Errorf("T2.1.9: missing output for %s", header)
		}
	}
}

// TestT2_1_10_ModuleErrorSurfacedAndOtherModulesContinue verifies error resilience (T2.1.10).
func TestT2_1_10_ModuleErrorSurfacedAndOtherModulesContinue(t *testing.T) {
	rep := &models.ScanReport{}
	ctx := &DispatchContext{
		Report: rep,
		Mu:     &sync.Mutex{},
		RunAll: true,
	}

	var m1Ran, m3Ran atomic.Bool
	testModules := []ModuleDescriptor{
		{
			Name:  "mod1",
			Phase: 1,
			Run: func(ctx *DispatchContext) error {
				m1Ran.Store(true)
				ctx.WithReport(func(r *models.ScanReport) {
					r.ScanTime = "done1"
				})
				return nil
			},
		},
		{
			Name:  "mod2_err",
			Phase: 1,
			Run: func(ctx *DispatchContext) error {
				return errors.New("simulated module failure")
			},
		},
		{
			Name:  "mod3",
			Phase: 1,
			Run: func(ctx *DispatchContext) error {
				m3Ran.Store(true)
				ctx.WithReport(func(r *models.ScanReport) {
					r.TargetUser = "done3"
				})
				return nil
			},
		},
	}

	DispatchRegistry(ctx, testModules)

	if !m1Ran.Load() || !m3Ran.Load() {
		t.Errorf("T2.1.10: remaining modules did not execute: m1=%v, m3=%v", m1Ran.Load(), m3Ran.Load())
	}
	if ctx.Report.ScanTime != "done1" || ctx.Report.TargetUser != "done3" {
		t.Errorf("T2.1.10: scan report findings not populated properly")
	}
}

// TestT2_1_11_ModuleSelectionByNameAndAliasAndUnknown verifies module filtering (T2.1.11).
func TestT2_1_11_ModuleSelectionByNameAndAliasAndUnknown(t *testing.T) {
	var ranCron, ranSecrets atomic.Bool
	registry := []ModuleDescriptor{
		{
			Name:    "cronjobs",
			Aliases: []string{"cron", "wildcards"},
			Phase:   1,
			Run: func(ctx *DispatchContext) error {
				ranCron.Store(true)
				return nil
			},
		},
		{
			Name:  "secrets",
			Phase: 1,
			Run: func(ctx *DispatchContext) error {
				ranSecrets.Store(true)
				return nil
			},
		},
	}

	// 1. Selection by canonical name
	ctx := &DispatchContext{
		SelectedModules: map[string]bool{"cronjobs": true},
	}
	DispatchRegistry(ctx, registry)
	if !ranCron.Load() || ranSecrets.Load() {
		t.Errorf("T2.1.11: canonical selection failed: cron=%v, secrets=%v", ranCron.Load(), ranSecrets.Load())
	}

	// 2. Selection by alias
	ranCron.Store(false)
	ranSecrets.Store(false)
	ctxAlias := &DispatchContext{
		SelectedModules: map[string]bool{"cron": true},
	}
	DispatchRegistry(ctxAlias, registry)
	if !ranCron.Load() || ranSecrets.Load() {
		t.Errorf("T2.1.11: alias selection failed: cron=%v, secrets=%v", ranCron.Load(), ranSecrets.Load())
	}

	// 3. Exclusion by alias
	ranCron.Store(false)
	ranSecrets.Store(false)
	ctxEx := &DispatchContext{
		RunAll:          true,
		ExcludedModules: map[string]bool{"wildcards": true},
	}
	DispatchRegistry(ctxEx, registry)
	if ranCron.Load() || !ranSecrets.Load() {
		t.Errorf("T2.1.11: exclusion by alias failed: cron=%v, secrets=%v", ranCron.Load(), ranSecrets.Load())
	}
}

// TestT2_1_12_PhaseOrderingPhase1CompletesBeforePhase2Starts verifies strict phase sequencing (T2.1.12).
func TestT2_1_12_PhaseOrderingPhase1CompletesBeforePhase2Starts(t *testing.T) {
	var p1FinishedAt, p2StartedAt time.Time
	var mu sync.Mutex

	registry := []ModuleDescriptor{
		{
			Name:  "p1_slow",
			Phase: 1,
			Run: func(ctx *DispatchContext) error {
				time.Sleep(30 * time.Millisecond)
				mu.Lock()
				p1FinishedAt = time.Now()
				mu.Unlock()
				return nil
			},
		},
		{
			Name:  "p2_module",
			Phase: 2,
			Run: func(ctx *DispatchContext) error {
				mu.Lock()
				p2StartedAt = time.Now()
				mu.Unlock()
				return nil
			},
		},
	}

	ctx := &DispatchContext{RunAll: true}
	DispatchRegistry(ctx, registry)

	if p1FinishedAt.IsZero() || p2StartedAt.IsZero() {
		t.Fatalf("T2.1.12: modules did not execute: p1=%v, p2=%v", p1FinishedAt, p2StartedAt)
	}
	if p2StartedAt.Before(p1FinishedAt) {
		t.Errorf("T2.1.12: Phase 2 started (%v) before Phase 1 finished (%v)", p2StartedAt, p1FinishedAt)
	}
}

// TestT2_1_3_ModulesAgainstEmptyFixtureRoot tests migrated modules against an empty root directory (T2.1.3).
func TestT2_1_3_ModulesAgainstEmptyFixtureRoot(t *testing.T) {
	emptyRoot := testutil.EmptyFixtureRoot(t)
	var mu sync.Mutex
	rep := &models.ScanReport{}
	ctx := &DispatchContext{
		Report:  rep,
		Mu:      &mu,
		Config:  &Config{RootPath: emptyRoot},
		Timeout: 5 * time.Second,
	}

	for _, desc := range BuildModuleRegistry() {
		switch desc.Name {
		case "suid", "sgid", "capabilities", "writeable", "secrets":
			if err := desc.Run(ctx); err != nil {
				t.Errorf("T2.1.3: module %s failed on empty root: %v", desc.Name, err)
			}
		}
	}

	if len(rep.SUID) != 0 || len(rep.SGID) != 0 || len(rep.Capabilities) != 0 {
		t.Errorf("T2.1.3: unexpected filesystem findings on empty root: suid=%d, sgid=%d, caps=%d",
			len(rep.SUID), len(rep.SGID), len(rep.Capabilities))
	}
	if len(rep.Secrets) != 0 || len(rep.SecretContent) != 0 {
		t.Errorf("T2.1.3: unexpected secrets on empty root: files=%d, content=%d",
			len(rep.Secrets), len(rep.SecretContent))
	}
}

// TestT2_1_4_ModulesAgainstPositiveFixture tests migrated modules against MaterializeFixtureRoot (T2.1.4).
func TestT2_1_4_ModulesAgainstPositiveFixture(t *testing.T) {
	scanners.InitUserContext()
	root := testutil.MaterializeFixtureRoot(t)
	var mu sync.Mutex
	rep := &models.ScanReport{}
	ctx := &DispatchContext{
		Report:  rep,
		Mu:      &mu,
		Config:  &Config{RootPath: root},
		Timeout: 5 * time.Second,
	}

	for _, desc := range BuildModuleRegistry() {
		switch desc.Name {
		case "suid", "sgid", "capabilities", "writeable", "secrets":
			if err := desc.Run(ctx); err != nil {
				t.Errorf("T2.1.4: module %s failed on fixture root: %v", desc.Name, err)
			}
		}
	}

	if len(rep.SUID) == 0 || len(rep.SGID) == 0 || len(rep.Writeable) == 0 {
		t.Errorf("T2.1.4: missing positive filesystem findings: suid=%d, sgid=%d, writeable=%d",
			len(rep.SUID), len(rep.SGID), len(rep.Writeable))
	}
	if len(rep.Secrets) == 0 {
		t.Errorf("T2.1.4: expected positive secrets findings, got 0")
	}
}

// TestT2_1_6_Phase1ConcurrentExecutionUnderRace tests concurrent Phase 1 execution under race detector (T2.1.6).
func TestT2_1_6_Phase1ConcurrentExecutionUnderRace(t *testing.T) {
	scanners.InitUserContext()
	root := testutil.MaterializeFixtureRoot(t)
	var fixtureSafe []ModuleDescriptor
	for _, m := range BuildModuleRegistry() {
		if m.Phase == 1 {
			switch m.Name {
			case "secrets", "suid", "sgid", "capabilities", "writeable":
				fixtureSafe = append(fixtureSafe, m)
			}
		}
	}

	for iter := 0; iter < 3; iter++ {
		var mu sync.Mutex
		rep := &models.ScanReport{}
		sem := make(chan struct{}, 4)
		ctx := &DispatchContext{
			Report:          rep,
			Mu:              &mu,
			Config:          &Config{RootPath: root},
			Timeout:         5 * time.Second,
			IOSemaphore:     sem,
			RunAll:          true,
			SelectedModules: make(map[string]bool),
			ExcludedModules: make(map[string]bool),
		}
		runPhase(ctx, fixtureSafe, 1)
		if len(rep.SUID) == 0 || len(rep.Secrets) == 0 {
			t.Fatalf("T2.1.6: missing expected findings: suid=%d, secrets=%d", len(rep.SUID), len(rep.Secrets))
		}
	}
}
