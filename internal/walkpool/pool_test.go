package walkpool

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWalkTraversal(t *testing.T) {
	tempDir := t.TempDir()

	// Create test directory tree:
	// tempDir/
	//   file1.txt
	//   sub1/
	//     file2.txt
	//   sub2/
	//     skip_me/
	//       file3.txt
	//     file4.txt

	if err := os.WriteFile(filepath.Join(tempDir, "file1.txt"), []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	sub1 := filepath.Join(tempDir, "sub1")
	if err := os.Mkdir(sub1, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub1, "file2.txt"), []byte("2"), 0600); err != nil {
		t.Fatal(err)
	}

	sub2 := filepath.Join(tempDir, "sub2")
	if err := os.Mkdir(sub2, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub2, "file4.txt"), []byte("4"), 0600); err != nil {
		t.Fatal(err)
	}

	skipDir := filepath.Join(sub2, "skip_me")
	if err := os.Mkdir(skipDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skipDir, "file3.txt"), []byte("3"), 0600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	skipFn := func(p string) bool {
		return filepath.Base(p) == "skip_me"
	}

	ch := Walk(ctx, tempDir, 2, skipFn)

	foundFiles := make(map[string]bool)
	for entry := range ch {
		foundFiles[entry.Entry.Name()] = true
	}

	if !foundFiles["file1.txt"] {
		t.Error("file1.txt not found")
	}
	if !foundFiles["file2.txt"] {
		t.Error("file2.txt not found")
	}
	if !foundFiles["file4.txt"] {
		t.Error("file4.txt not found")
	}
	if foundFiles["file3.txt"] {
		t.Error("file3.txt was found but should have been skipped by skipDir")
	}
}

func TestWalkContextCancellation(t *testing.T) {
	tempDir := t.TempDir()

	for i := 0; i < 20; i++ {
		p := filepath.Join(tempDir, filepath.Join("dir", "subdir"))
		_ = os.MkdirAll(p, 0750)
		_ = os.WriteFile(filepath.Join(p, "f.txt"), []byte("a"), 0600)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
	defer cancel()

	ch := Walk(ctx, tempDir, 4, nil)
	for range ch {
		// drain
	}
	// Channel should close cleanly without deadlock or hanging
}

func TestWalkNonExistentRoot(t *testing.T) {
	ctx := context.Background()
	ch := Walk(ctx, "/non/existent/path/talaria_test", 2, nil)

	count := 0
	for range ch {
		count++
	}
	if count != 0 {
		t.Errorf("Expected 0 entries for non-existent root, got %d", count)
	}
}

func TestWalkEmptyDir(t *testing.T) {
	tempDir := t.TempDir()
	ctx := context.Background()
	ch := Walk(ctx, tempDir, 2, nil)

	count := 0
	for range ch {
		count++
	}
	if count != 0 {
		t.Errorf("Expected 0 entries for empty dir, got %d", count)
	}
}

func TestWalkSingleFile(t *testing.T) {
	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "single.txt")
	if err := os.WriteFile(filePath, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}

	ch := Walk(context.Background(), tempDir, 2, nil)
	var collected []string
	for entry := range ch {
		collected = append(collected, entry.Path)
	}
	if len(collected) != 1 || collected[0] != filePath {
		t.Errorf("Expected [%s], got %v", filePath, collected)
	}
}

func TestWalkDefaultWorkers(t *testing.T) {
	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "test.txt")
	if err := os.WriteFile(filePath, []byte("content"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, workers := range []int{0, -1, -10} {
		ch := Walk(context.Background(), tempDir, workers, nil)
		count := 0
		for range ch {
			count++
		}
		if count != 1 {
			t.Errorf("workers=%d: expected 1 entry, got %d", workers, count)
		}
	}
}

func TestWalkSkipDirPruning(t *testing.T) {
	tempDir := t.TempDir()

	keepDir := filepath.Join(tempDir, "keep")
	_ = os.MkdirAll(keepDir, 0750)
	_ = os.WriteFile(filepath.Join(keepDir, "f1.txt"), []byte("1"), 0600)

	skipDir1 := filepath.Join(tempDir, "skip")
	_ = os.MkdirAll(filepath.Join(skipDir1, "nested"), 0750)
	_ = os.WriteFile(filepath.Join(skipDir1, "f2.txt"), []byte("2"), 0600)
	_ = os.WriteFile(filepath.Join(skipDir1, "nested", "f3.txt"), []byte("3"), 0600)

	skipDir2 := filepath.Join(tempDir, "skip2")
	_ = os.MkdirAll(skipDir2, 0750)
	_ = os.WriteFile(filepath.Join(skipDir2, "f4.txt"), []byte("4"), 0600)

	skipFn := func(p string) bool {
		base := filepath.Base(p)
		return base == "skip" || base == "skip2"
	}

	ch := Walk(context.Background(), tempDir, 2, skipFn)
	found := make(map[string]bool)
	for entry := range ch {
		found[entry.Entry.Name()] = true
	}

	if !found["f1.txt"] {
		t.Error("f1.txt should have been found")
	}
	if found["f2.txt"] || found["f3.txt"] || found["f4.txt"] {
		t.Errorf("Found pruned files in results: %v", found)
	}
}

func TestWalkUnreadableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping unreadable dir test when running as root")
	}

	tempDir := t.TempDir()
	readable := filepath.Join(tempDir, "readable")
	_ = os.MkdirAll(readable, 0750)
	_ = os.WriteFile(filepath.Join(readable, "ok.txt"), []byte("ok"), 0600)

	unreadable := filepath.Join(tempDir, "unreadable")
	_ = os.MkdirAll(unreadable, 0750)
	_ = os.WriteFile(filepath.Join(unreadable, "secret.txt"), []byte("secret"), 0600)

	if err := os.Chmod(unreadable, 0000); err != nil {
		t.Skip("failed to chmod 0000, skipping")
	}
	defer func() {
		_ = os.Chmod(unreadable, 0750)
	}()

	ch := Walk(context.Background(), tempDir, 2, nil)
	found := make(map[string]bool)
	for entry := range ch {
		found[entry.Entry.Name()] = true
	}

	if !found["ok.txt"] {
		t.Error("ok.txt in readable dir was not found")
	}
	if found["secret.txt"] {
		t.Error("secret.txt in unreadable dir should not have been found")
	}
}

func TestWalkEarlyCancellationManySubdirs(t *testing.T) {
	tempDir := t.TempDir()
	for i := 0; i < 30; i++ {
		d := filepath.Join(tempDir, filepath.Join("sub", "dir", "nest", string(rune('a'+i))))
		_ = os.MkdirAll(d, 0750)
		_ = os.WriteFile(filepath.Join(d, "file.txt"), []byte("abc"), 0600)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ch := Walk(ctx, tempDir, 4, nil)

	// Cancel immediately upon first received entry or immediately if none
	received := 0
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		for range ch {
			received++
			if received == 1 {
				cancel()
			}
		}
	}()

	select {
	case <-doneCh:
		// Clean exit without hang or deadlock
	case <-time.After(3 * time.Second):
		t.Fatal("Walk hung on early cancellation with many subdirs")
	}
}

func TestWalkOrderIndependence(t *testing.T) {
	tempDir := t.TempDir()
	expected := make(map[string]bool)

	for i := 0; i < 5; i++ {
		dir := filepath.Join(tempDir, string(rune('a'+i)))
		_ = os.MkdirAll(dir, 0750)
		for j := 0; j < 5; j++ {
			name := string(rune('a'+i)) + "_" + string(rune('0'+j)) + ".txt"
			p := filepath.Join(dir, name)
			_ = os.WriteFile(p, []byte("data"), 0600)
			expected[p] = true
		}
	}

	ch := Walk(context.Background(), tempDir, 4, nil)
	received := make(map[string]bool)
	for entry := range ch {
		received[entry.Path] = true
	}

	if len(received) != len(expected) {
		t.Fatalf("Expected %d entries, received %d", len(expected), len(received))
	}
	for path := range expected {
		if !received[path] {
			t.Errorf("Missing expected path: %s", path)
		}
	}
}

func TestWalkManyFiles(t *testing.T) {
	tempDir := t.TempDir()
	const numDirs = 40
	const filesPerDir = 50
	expected := make(map[string]bool, numDirs*filesPerDir)

	for i := 0; i < numDirs; i++ {
		dir := filepath.Join(tempDir, fmt.Sprintf("sub_%02d", i))
		if err := os.MkdirAll(dir, 0750); err != nil {
			t.Fatal(err)
		}
		for j := 0; j < filesPerDir; j++ {
			p := filepath.Join(dir, fmt.Sprintf("file_%02d.txt", j))
			if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
			expected[p] = true
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ch := Walk(ctx, tempDir, 8, nil)
	received := make(map[string]bool, len(expected))
	for entry := range ch {
		received[entry.Path] = true
	}

	if err := ctx.Err(); err != nil {
		t.Fatalf("Walk timed out or cancelled unexpectedly: %v", err)
	}
	if len(received) != len(expected) {
		t.Fatalf("Expected %d files, received %d", len(expected), len(received))
	}
	for path := range expected {
		if !received[path] {
			t.Errorf("Missing expected path: %s", path)
		}
	}
}
