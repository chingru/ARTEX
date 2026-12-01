package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveChatUploadSuffixesCollisions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "note-1.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	got, err := saveChatUpload(root, "note.txt", strings.NewReader("uploaded"))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "note-2.txt" {
		t.Fatalf("got %s", got)
	}
}

func TestSaveChatUploadStopsOnUnstorableName(t *testing.T) {
	dir := t.TempDir()
	name := strings.Repeat("a", 300) + ".txt"
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := saveChatUpload(root, name, strings.NewReader("uploaded")); err == nil {
		t.Fatal("an overlong file name must not be searched forever")
	}
}

func TestOpenUploadDirRefusesSymlinkComponents(t *testing.T) {
	workspace := t.TempDir()
	outside := t.TempDir()
	otherTask := filepath.Join(workspace, "other-task")
	if err := os.MkdirAll(filepath.Join(workspace, "sessions", "chat"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(otherTask, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ link, target, uploadDir string }{
		{"sessions/chat/uploads", outside, "sessions/chat/uploads"},
		{"sessions/alias", otherTask, "sessions/alias/uploads"},
	} {
		if err := os.Symlink(tc.target, filepath.Join(workspace, tc.link)); err != nil {
			t.Skipf("symlink: %v", err)
		}
		root, err := os.OpenRoot(workspace)
		if err != nil {
			t.Fatal(err)
		}
		dir, err := openUploadDir(root, filepath.FromSlash(tc.uploadDir))
		root.Close()
		if err == nil {
			dir.Close()
			t.Fatalf("opened upload directory through %s", tc.link)
		}
		entries, err := os.ReadDir(tc.target)
		if err != nil || len(entries) != 0 {
			t.Fatalf("symlink destination changed: %v, %v", entries, err)
		}
	}
}
