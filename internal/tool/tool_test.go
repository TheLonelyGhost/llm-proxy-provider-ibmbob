package tool_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/tool"
)

// synthBundle creates a minimal bob bundle containing an AES-encrypted
// BUILD_TIME_HMAC_SECRET, and a sibling package.json with the version.
// The layout mirrors the real npm package: <pkg>/dist/bob.js + <pkg>/package.json.
func synthBundle(t *testing.T, version, plaintext string) string {
	t.Helper()
	pkgDir := t.TempDir()
	distDir := filepath.Join(pkgDir, "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}

	prefix := "// fake bob bundle\nsome other content here\n"
	suffix := "\n// trailing content\n"

	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte(suffix))
	key := h.Sum(nil)
	iv := []byte("0123456789ABCDEF")
	ct, err := aesCBCEncrypt([]byte(plaintext), key, iv)
	if err != nil {
		t.Fatal(err)
	}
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

func TestRunTool_Extract_JSONOutput(t *testing.T) {
	path := synthBundle(t, "1.0.4", "test-secret-value")
	var buf bytes.Buffer
	err := tool.RunTool(context.Background(), &buf, io.Discard, nil, "extract", []string{path})
	if err != nil {
		t.Fatalf("RunTool extract: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, `"build_time_hmac_secret"`) {
		t.Errorf("unexpected output: %s", out)
	}
	if !strings.Contains(out, "test-secret-value") {
		t.Errorf("secret not in output: %s", out)
	}
	if !strings.Contains(out, "1.0.4") {
		t.Errorf("version not in output: %s", out)
	}
}

func TestRunTool_Extract_EnvFormat(t *testing.T) {
	path := synthBundle(t, "2.0.0", "env-secret")
	var buf bytes.Buffer
	err := tool.RunTool(context.Background(), &buf, io.Discard, nil, "extract", []string{"--env", path})
	if err != nil {
		t.Fatalf("RunTool extract --env: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "export BOB_HMAC_SECRET=") {
		t.Errorf("unexpected output: %s", out)
	}
	if !strings.Contains(out, "env-secret") {
		t.Errorf("secret not in --env output: %s", out)
	}
}

func TestRunTool_Extract_OutputFile(t *testing.T) {
	path := synthBundle(t, "1.0.1", "file-secret")
	outPath := filepath.Join(t.TempDir(), "out.json")
	var buf bytes.Buffer
	err := tool.RunTool(context.Background(), &buf, io.Discard, nil, "extract", []string{"-o", outPath, path})
	if err != nil {
		t.Fatalf("RunTool extract -o: %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "file-secret") {
		t.Errorf("output file missing secret: %s", data)
	}
	// Check mode 0600.
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat %s: %v", outPath, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestRunTool_Extract_MissingFile(t *testing.T) {
	var buf bytes.Buffer
	err := tool.RunTool(context.Background(), &buf, io.Discard, nil, "extract", []string{"/nonexistent/path/bob"})
	if err == nil {
		t.Fatal("expected error for nonexistent path")
	}
}

func TestRunTool_UnknownTool(t *testing.T) {
	var buf bytes.Buffer
	err := tool.RunTool(context.Background(), &buf, io.Discard, nil, "nonexistent", nil)
	if err == nil {
		t.Fatal("expected error for unknown tool name")
	}
}
