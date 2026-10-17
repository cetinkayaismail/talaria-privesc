// Package testutil provides deterministic fixtures and helpers for refactoring verification.
package testutil

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// RepoRoot locates the repository root directory by walking upward from this source file.
func RepoRoot(tb testing.TB) string {
	tb.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		tb.Fatal("runtime.Caller failed to resolve source path")
	}
	dir := filepath.Dir(file)
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	tb.Fatalf("could not find go.mod above %s", file)
	return ""
}

// StaticFixtureRoot returns the path to the committed testdata/fixture_root tree.
func StaticFixtureRoot(tb testing.TB) string {
	tb.Helper()
	root := filepath.Join(RepoRoot(tb), "testdata", "fixture_root")
	if _, err := os.Stat(root); err != nil {
		tb.Fatalf("static fixture root missing at %s: %v", root, err)
	}
	return root
}

// EmptyFixtureRoot creates an empty directory outside /tmp (so ScanWriteable temp filters
// do not skew results) and registers automatic cleanup when the test finishes.
func EmptyFixtureRoot(tb testing.TB) string {
	tb.Helper()
	stageBase := filepath.Join(RepoRoot(tb), ".git")
	dir, err := os.MkdirTemp(stageBase, "talaria-empty-root-*")
	if err != nil {
		dir = tb.TempDir()
	} else {
		tb.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	return dir
}

// MaterializeFixtureRoot copies testdata/fixture_root into an isolated directory outside /tmp
// and applies POSIX special mode bits (SUID/SGID/writable) that Git does not preserve.
func MaterializeFixtureRoot(tb testing.TB) string {
	tb.Helper()
	srcRoot := StaticFixtureRoot(tb)
	dstRoot := EmptyFixtureRoot(tb)

	err := filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dstRoot, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0644)
	})
	if err != nil {
		tb.Fatalf("failed to materialize fixture root: %v", err)
	}

	suidBin := filepath.Join(dstRoot, "usr", "local", "bin", "find")
	if err := os.Chmod(suidBin, os.ModeSetuid|os.ModeSetgid|0775); err != nil {
		tb.Fatalf("failed to set SUID/SGID mode on %s: %v", suidBin, err)
	}
	return dstRoot
}
