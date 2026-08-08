package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makeJWTKey returns a JWT-shaped string whose payload is valid JSON.
func makeJWTKey() string {
	payload := `{"sub":"test","iat":1700000000}`
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return "header." + encoded + ".sig"
}

// synthBundle creates a synthetic bob bundle for testing.
// Layout mirrors the real npm package: <pkg>/dist/bob.js + <pkg>/package.json.
func synthBundle(t *testing.T, version, plaintext string) string {
	t.Helper()
	pkgDir := t.TempDir()
	distDir := filepath.Join(pkgDir, "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prefix := "some content\n"
	suffix := "\nmore content\n"
	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte(suffix))
	key := h.Sum(nil)
	iv := []byte("0123456789ABCDEF")
	ct, _ := aesCBCEncrypt([]byte(plaintext), key, iv)
	ivData := make([]int, len(iv))
	for i, b := range iv {
		ivData[i] = int(b)
	}
	marker := map[string]any{
		"BUILD_TIME_HMAC_SECRET": map[string]any{
			"iv":        map[string]any{"type": "Buffer", "data": ivData},
			"encrypted": hex.EncodeToString(ct),
		},
	}
	body, _ := json.Marshal(marker)
	bundle := prefix + "/* fe5f39cc-5de4-4123-b4b6-e5fc51deefbd:" + string(body) + " */" + suffix
	path := filepath.Join(distDir, "bob.js")
	if err := os.WriteFile(path, []byte(bundle), 0o600); err != nil {
		t.Fatal(err)
	}
	pkgJSON, _ := json.Marshal(map[string]string{"version": version, "name": "bobshell"})
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), pkgJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func aesCBCEncrypt(plain, key, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	bs := aes.BlockSize
	padLen := bs - (len(plain) % bs)
	padded := make([]byte, len(plain)+padLen)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

func TestParseToolFlag(t *testing.T) {
	cases := []struct {
		argv     []string
		wantTool string
		wantArgs []string
	}{
		{[]string{"--tool", "extract", "/path/bob"}, "extract", []string{"/path/bob"}},
		{[]string{"--tool=login", "--browser"}, "login", []string{"--browser"}},
		{[]string{"serve"}, "", nil},
		{[]string{}, "", nil},
		{[]string{"--tool"}, "", nil}, // --tool with no value
	}
	for _, tc := range cases {
		name, args := parseToolFlag(tc.argv)
		if name != tc.wantTool {
			t.Errorf("argv=%v: tool = %q, want %q", tc.argv, name, tc.wantTool)
		}
		if tc.wantArgs == nil && len(args) != 0 {
			t.Errorf("argv=%v: args = %v, want empty", tc.argv, args)
		}
		if len(tc.wantArgs) > 0 && len(args) > 0 && args[0] != tc.wantArgs[0] {
			t.Errorf("argv=%v: args[0] = %q, want %q", tc.argv, args[0], tc.wantArgs[0])
		}
	}
}

func TestResolvePort_EnvVar(t *testing.T) {
	t.Setenv("LLM_PROXY_PLUGIN_PORT", "9999")
	p, err := resolvePort()
	if err != nil {
		t.Fatal(err)
	}
	if p != 9999 {
		t.Errorf("port = %d, want 9999", p)
	}
}

func TestResolvePort_Default(t *testing.T) {
	os.Unsetenv("LLM_PROXY_PLUGIN_PORT") //nolint:errcheck
	p, err := resolvePort()
	if err != nil {
		t.Fatal(err)
	}
	if p != 9001 {
		t.Errorf("port = %d, want 9001 (default)", p)
	}
}

func TestResolvePort_Invalid(t *testing.T) {
	t.Setenv("LLM_PROXY_PLUGIN_PORT", "not-a-port")
	_, err := resolvePort()
	if err == nil {
		t.Fatal("expected error for invalid port")
	}
}

func TestConfigFromEnv_NilWhenEmpty(t *testing.T) {
	os.Unsetenv("IBMBOB_API_KEY")     //nolint:errcheck
	os.Unsetenv("IBMBOB_HMAC_SECRET") //nolint:errcheck
	cfg := configFromEnv()
	if cfg != nil {
		t.Errorf("expected nil config when env vars not set, got %+v", cfg)
	}
}

func TestConfigFromEnv_APIKeySet(t *testing.T) {
	jwt := makeJWTKey()
	t.Setenv("IBMBOB_API_KEY", jwt)
	t.Setenv("IBMBOB_HMAC_SECRET", "")
	cfg := configFromEnv()
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.APIKey != jwt {
		t.Errorf("APIKey = %q", cfg.APIKey)
	}
}

func TestConfigFromEnv_ModelsCSV(t *testing.T) {
	t.Setenv("IBMBOB_API_KEY", makeJWTKey())
	t.Setenv("IBMBOB_MODELS", "premium, basic , ")
	defer os.Unsetenv("IBMBOB_MODELS") //nolint:errcheck
	cfg := configFromEnv()
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if len(cfg.Models) != 2 || cfg.Models[0] != "premium" || cfg.Models[1] != "basic" {
		t.Errorf("Models = %v", cfg.Models)
	}
}

func TestConfigFromEnv_DefaultName(t *testing.T) {
	t.Setenv("IBMBOB_API_KEY", makeJWTKey())
	os.Unsetenv("IBMBOB_NAME") //nolint:errcheck
	cfg := configFromEnv()
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.Name != "bob" {
		t.Errorf("Name = %q, want bob", cfg.Name)
	}
}

// TestRun_ToolMode verifies that run() with --tool extract exits cleanly.
func TestRun_ToolMode(t *testing.T) {
	path := synthBundle(t, "1.0.4", "run-mode-secret")
	// Set up the args so run() sees --tool extract <path>.
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"llm-proxy-provider-ibmbob", "--tool", "extract", path}

	// run() should not error in extract mode.
	if err := run(); err != nil {
		t.Fatalf("run() with --tool extract: %v", err)
	}
}

// TestRun_NilConfig verifies that run() without config env vars returns an error.
func TestRun_NilConfig(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"llm-proxy-provider-ibmbob"}
	// Ensure no config env.
	os.Unsetenv("IBMBOB_API_KEY")     //nolint:errcheck
	os.Unsetenv("IBMBOB_HMAC_SECRET") //nolint:errcheck

	err := run()
	if err == nil {
		t.Fatal("expected error when no config")
	}
	if !strings.Contains(err.Error(), "no configuration") {
		t.Errorf("unexpected error: %v", err)
	}
}

// TestRun_InvalidPort verifies that an invalid port env causes run() to error.
func TestRun_InvalidPort(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"llm-proxy-provider-ibmbob"}
	t.Setenv("LLM_PROXY_PLUGIN_PORT", "bad")
	t.Setenv("IBMBOB_API_KEY", makeJWTKey())

	err := run()
	if err == nil {
		t.Fatal("expected error for invalid port")
	}
}

// TestConfigFromEnv_HMACSecretOnly verifies that providing only IBMBOB_HMAC_SECRET
// (SSO mode) returns a non-nil config.
func TestConfigFromEnv_HMACSecretOnly(t *testing.T) {
	os.Unsetenv("IBMBOB_API_KEY") //nolint:errcheck
	t.Setenv("IBMBOB_HMAC_SECRET", "s3cr3t")
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	cfg := configFromEnv()
	if cfg == nil {
		t.Fatal("expected non-nil config for SSO mode (hmac_secret only)")
	}
	if cfg.HMACSecret != "s3cr3t" {
		t.Errorf("HMACSecret = %q", cfg.HMACSecret)
	}
	if cfg.TokenPath == "" {
		t.Error("TokenPath should be set in SSO mode")
	}
}
