package openstack

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestUnitNewTokenCache(t *testing.T) {
	for kind, want := range map[string]any{
		"":        keyringTokenCache{},
		"keyring": keyringTokenCache{},
		"none":    nil,
	} {
		cache, err := newTokenCache(kind)
		if err != nil {
			t.Fatalf("%q: %v", kind, err)
		}

		if cache != want {
			t.Errorf("%q: expected %#v, got %#v", kind, want, cache)
		}
	}

	cache, err := newTokenCache("file")
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := cache.(fileTokenCache); !ok {
		t.Errorf("expected a file cache, got %#v", cache)
	}

	if _, err := newTokenCache("memory"); err == nil {
		t.Error("expected an error for an unknown kind")
	}
}

func TestUnitFileTokenCache(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tokens")
	cache := fileTokenCache{dir: dir}

	// Nothing is there yet, not even the directory.
	value, err := cache.Get("key")
	if err != nil || value != "" {
		t.Fatalf("expected no value, got %q, %v", value, err)
	}

	if err := cache.Delete("key"); err != nil {
		t.Fatalf("deleting a missing key: %v", err)
	}

	if err := cache.Set("key", "first"); err != nil {
		t.Fatal(err)
	}

	if err := cache.Set("key", "second"); err != nil {
		t.Fatal(err)
	}

	value, err = cache.Get("key")
	if err != nil || value != "second" {
		t.Fatalf("expected the second value, got %q, %v", value, err)
	}

	if runtime.GOOS != "windows" {
		for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "key"): 0o600} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}

			if got := info.Mode().Perm(); got != want {
				t.Errorf("%s: expected mode %o, got %o", path, want, got)
			}
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 1 {
		t.Errorf("expected only the token file, got %v", entries)
	}

	if err := cache.Delete("key"); err != nil {
		t.Fatal(err)
	}

	value, err = cache.Get("key")
	if err != nil || value != "" {
		t.Fatalf("expected no value after the delete, got %q, %v", value, err)
	}
}

func TestUnitFileTokenCacheRefusesPaths(t *testing.T) {
	dir := t.TempDir()
	cache := fileTokenCache{dir: filepath.Join(dir, "tokens")}

	for _, key := range []string{"", ".", "..", "../outside", "a/b", `a\b`} {
		if err := cache.Set(key, "value"); err == nil {
			t.Errorf("Set(%q): expected an error", key)
		}

		if _, err := cache.Get(key); err == nil {
			t.Errorf("Get(%q): expected an error", key)
		}

		if err := cache.Delete(key); err == nil {
			t.Errorf("Delete(%q): expected an error", key)
		}
	}

	if _, err := os.Stat(filepath.Join(dir, "outside")); err == nil {
		t.Error("a file was written outside the cache directory")
	}
}
