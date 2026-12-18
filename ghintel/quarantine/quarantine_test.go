package quarantine

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPutGetEntryAndMetaOnDisk(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	content := []byte("third-party poc body\n")
	meta := Meta{Repo: "acme/poc", Path: "exploit.py", Ref: "main", URL: "https://github.invalid/acme/poc/blob/main/exploit.py"}

	entry, err := store.Put(content, meta)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	sum := sha256.Sum256(content)
	wantSHA := hex.EncodeToString(sum[:])
	if entry.SHA != wantSHA {
		t.Fatalf("SHA = %q, want %q", entry.SHA, wantSHA)
	}
	if entry.Meta.SHA != wantSHA {
		t.Fatalf("meta.SHA = %q, want %q", entry.Meta.SHA, wantSHA)
	}
	if entry.Size != int64(len(content)) {
		t.Fatalf("size = %d, want %d", entry.Size, len(content))
	}
	if entry.CreatedAt.IsZero() {
		t.Fatal("CreatedAt is zero")
	}

	got, err := store.Get(wantSHA)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != string(content) {
		t.Fatalf("Get = %q, want %q", got, content)
	}
	stored, err := store.Entry(wantSHA)
	if err != nil {
		t.Fatalf("Entry: %v", err)
	}
	if stored.SHA != entry.SHA || stored.Meta.Repo != meta.Repo || stored.Size != entry.Size {
		t.Fatalf("Entry mismatch: %+v vs %+v", stored, entry)
	}

	raw, err := os.ReadFile(filepath.Join(entry.Dir, "meta.json"))
	if err != nil {
		t.Fatalf("read meta.json: %v", err)
	}
	for _, want := range []string{"acme/poc", "exploit.py", wantSHA, "created_at"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("meta.json missing %q: %s", want, raw)
		}
	}

	again, err := store.Put(content, meta)
	if err != nil {
		t.Fatalf("repeat Put: %v", err)
	}
	if again.SHA != entry.SHA || again.CreatedAt != entry.CreatedAt {
		t.Fatalf("repeat Put changed entry: %+v vs %+v", again, entry)
	}

	if runtime.GOOS == "windows" {
		return
	}
	checkMode := func(path string, want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Fatalf("mode %s = %o, want %o", path, got, want)
		}
	}
	checkMode(dir, 0o700)
	checkMode(entry.Dir, 0o700)
	checkMode(filepath.Join(entry.Dir, "content"), 0o600)
	checkMode(filepath.Join(entry.Dir, "meta.json"), 0o600)
}

func TestPutRejectsOversize(t *testing.T) {
	store := New(t.TempDir())
	_, err := store.Put(make([]byte, MaxEntryBytes+1), Meta{Repo: "acme/poc"})
	if err == nil || !strings.Contains(err.Error(), "超过") {
		t.Fatalf("oversize Put error = %v", err)
	}
}

func TestRejectTraversalSHA(t *testing.T) {
	store := New(t.TempDir())
	for _, sha := range []string{"../../secret", "..\\..\\secret", strings.Repeat("A", 64), strings.Repeat("a", 63), ""} {
		if _, err := store.Get(sha); err == nil {
			t.Fatalf("Get(%q) accepted", sha)
		}
		if _, err := store.Entry(sha); err == nil {
			t.Fatalf("Entry(%q) accepted", sha)
		}
	}
	if _, err := store.Put([]byte("x"), Meta{Repo: "acme/poc", SHA: "../../secret"}); err == nil {
		t.Fatal("Put accepted traversal SHA in metadata")
	}
}

func TestSymlinksAreNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation may require elevated privileges on Windows")
	}
	dir := t.TempDir()
	store := New(dir)
	entry, err := store.Put([]byte("safe"), Meta{Repo: "acme/poc"})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("safe"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}

	contentPath := filepath.Join(entry.Dir, "content")
	if err := os.Remove(contentPath); err != nil {
		t.Fatalf("remove content: %v", err)
	}
	if err := os.Symlink(outside, contentPath); err != nil {
		t.Fatalf("symlink content: %v", err)
	}
	if _, err := store.Get(entry.SHA); err == nil {
		t.Fatal("Get followed a content symlink")
	}
	if _, err := store.Entry(entry.SHA); err == nil {
		t.Fatal("Entry followed a content symlink")
	}

	shaDir := strings.Repeat("b", 64)
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, shaDir)); err != nil {
		t.Fatalf("symlink entry dir: %v", err)
	}
	if _, err := store.Get(shaDir); err == nil {
		t.Fatal("Get followed an entry symlink")
	}
	if _, err := store.Entry(shaDir); err == nil {
		t.Fatal("Entry followed an entry symlink")
	}
}
