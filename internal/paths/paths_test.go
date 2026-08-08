package paths_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/paths"
)

func TestCacheDir_EnvOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", dir)
	got, err := paths.CacheDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != dir {
		t.Errorf("got %q, want %q", got, dir)
	}
}

func TestCacheDir_Default(t *testing.T) {
	// Ensure LLM_PROXY_CACHE_DIR is unset so the OS default is used.
	t.Setenv("LLM_PROXY_CACHE_DIR", "")
	// Restore actual env after this test so we don't trip the empty-string path.
	os.Unsetenv("LLM_PROXY_CACHE_DIR") //nolint:errcheck
	got, err := paths.CacheDir()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(got, "llm-proxy") {
		t.Errorf("unexpected cache dir %q", got)
	}
}

// TestCacheDir_Darwin verifies that on macOS the default cache directory is
// ~/.cache/llm-proxy, not ~/Library/Caches/llm-proxy.
func TestCacheDir_Darwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only")
	}
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	os.Unsetenv("LLM_PROXY_CACHE_DIR") //nolint:errcheck

	got, err := paths.CacheDir()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(tmp, ".cache", "llm-proxy")
	if got != want {
		t.Errorf("CacheDir() = %q, want %q", got, want)
	}
	// Must not resolve to ~/Library/Caches or ~/.config on darwin.
	if strings.Contains(got, "Library/Caches") {
		t.Errorf("CacheDir() routed through ~/Library/Caches on darwin: %q", got)
	}
	if strings.Contains(got, ".config") {
		t.Errorf("CacheDir() routed through ~/.config on darwin: %q", got)
	}
}

func TestConfigDir_EnvOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LLM_PROXY_CONFIG_DIR", dir)
	got, err := paths.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != dir {
		t.Errorf("got %q, want %q", got, dir)
	}
}

func TestWriteSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.json")
	data := []byte(`{"key":"value"}`)

	if err := paths.WriteSecret(path, data); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(data) {
		t.Errorf("got %q, want %q", got, data)
	}

	// Check file mode.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestWriteSecret_OverwritesExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.json")

	if err := paths.WriteSecret(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := paths.WriteSecret(path, []byte("second")); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != "second" {
		t.Errorf("got %q, want second", got)
	}
}

func TestConfigDir_Default(t *testing.T) {
	os.Unsetenv("LLM_PROXY_CONFIG_DIR") //nolint:errcheck
	got, err := paths.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if got == "" {
		t.Error("expected non-empty config dir")
	}
}

func TestWriteSecret_MkdirFails(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can always mkdir")
	}
	// Create a file where we want a dir.
	f := filepath.Join(t.TempDir(), "notadir")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Try to write a secret inside a directory that is actually a file.
	err := paths.WriteSecret(filepath.Join(f, "sub", "secret.json"), []byte("data"))
	if err == nil {
		t.Fatal("expected error when parent is a file")
	}
}
