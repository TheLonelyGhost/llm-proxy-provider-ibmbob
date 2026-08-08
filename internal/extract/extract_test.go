package extract_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/extract"
)

// synthBundle constructs a fake bob bundle that the extractor can decrypt.
// It mirrors the real layout: the JS bundle lives at <dir>/dist/bob.js and the
// version is stored in <dir>/package.json (not embedded in the JS).
func synthBundle(t *testing.T, version, plaintext string) (path string) {
	t.Helper()
	// Create the pkg/dist/ directory structure.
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
	ciphertext, err := aesCBCEncrypt([]byte(plaintext), key, iv)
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
			"encrypted": hex.EncodeToString(ciphertext),
		},
	}
	body, err := json.Marshal(marker)
	if err != nil {
		t.Fatal(err)
	}
	bundle := prefix + "/* fe5f39cc-5de4-4123-b4b6-e5fc51deefbd:" + string(body) + " */" + suffix

	path = filepath.Join(distDir, "bob.js")
	if err := os.WriteFile(path, []byte(bundle), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write package.json at the package root (one level above dist/).
	pkgJSON, err := json.Marshal(map[string]string{"version": version, "name": "bobshell"})
	if err != nil {
		t.Fatal(err)
	}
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

func TestExtract_RoundTrip(t *testing.T) {
	wantSecret := "c102b927-013e-42e4-bc65-16625f35807a"
	wantVersion := "1.0.4"
	path := synthBundle(t, wantVersion, wantSecret)

	got, err := extract.Extract(path)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if got.Version != wantVersion {
		t.Errorf("Version = %q, want %q", got.Version, wantVersion)
	}
	if got.BuildTimeHMACSecret != wantSecret {
		t.Errorf("Secret = %q, want %q", got.BuildTimeHMACSecret, wantSecret)
	}
}

func TestExtract_FollowsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks are awkward on windows runners")
	}
	path := synthBundle(t, "1.0.0", "secret")
	link := filepath.Join(t.TempDir(), "bob")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	got, err := extract.Extract(link)
	if err != nil {
		t.Fatal(err)
	}
	if got.BuildTimeHMACSecret != "secret" {
		t.Errorf("secret = %q", got.BuildTimeHMACSecret)
	}
}

func TestExtract_PicksLastMarker(t *testing.T) {
	wantSecret := "real-secret"
	wantVersion := "9.9.9"
	decoy := "/* aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:" + `{"bogus":1}` + " */"
	prefix := decoy + "\nmiddle\n"
	suffix := "\nend\n"

	pkgDir := t.TempDir()
	distDir := filepath.Join(pkgDir, "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}

	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte(suffix))
	key := h.Sum(nil)
	iv := []byte("ABCDEFGHIJKLMNOP")
	ct, err := aesCBCEncrypt([]byte(wantSecret), key, iv)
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
	pkgJSON, _ := json.Marshal(map[string]string{"version": wantVersion, "name": "bobshell"})
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), pkgJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := extract.Extract(path)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if got.BuildTimeHMACSecret != wantSecret {
		t.Errorf("secret = %q, want %q", got.BuildTimeHMACSecret, wantSecret)
	}
}

func TestExtract_MinifiedJSStringEscaped(t *testing.T) {
	wantSecret := "esc-secret"
	pkgDir := t.TempDir()
	distDir := filepath.Join(pkgDir, "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}

	prefix := "stuff\n"
	suffix := "\nmore\n"

	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte(suffix))
	key := h.Sum(nil)
	iv := []byte("0000000000000000")
	ct, err := aesCBCEncrypt([]byte(wantSecret), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	ivData := make([]int, len(iv))
	for i, b := range iv {
		ivData[i] = int(b)
	}
	inner := map[string]any{
		"BUILD_TIME_HMAC_SECRET": map[string]any{
			"iv":        map[string]any{"type": "Buffer", "data": ivData},
			"encrypted": hex.EncodeToString(ct),
		},
	}
	innerJSON, _ := json.Marshal(inner)
	escapedBody := strings.ReplaceAll(string(innerJSON), `"`, `\"`)
	bundle := prefix + "/* fe5f39cc-5de4-4123-b4b6-e5fc51deefbd:" + escapedBody + " */" + suffix

	path := filepath.Join(distDir, "bob.js")
	if err := os.WriteFile(path, []byte(bundle), 0o600); err != nil {
		t.Fatal(err)
	}
	pkgJSON, _ := json.Marshal(map[string]string{"version": "1.2.3", "name": "bobshell"})
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), pkgJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := extract.Extract(path)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if got.BuildTimeHMACSecret != wantSecret {
		t.Errorf("secret = %q, want %q", got.BuildTimeHMACSecret, wantSecret)
	}
}

func TestExtract_BareArrayIV(t *testing.T) {
	wantSecret := "bare-iv-secret"
	pkgDir := t.TempDir()
	distDir := filepath.Join(pkgDir, "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}

	prefix := "content\n"
	suffix := "\nend\n"

	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte(suffix))
	key := h.Sum(nil)
	iv := []byte("ABCDEFGHIJKLMNOP")
	ct, err := aesCBCEncrypt([]byte(wantSecret), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	ivData := make([]int, len(iv))
	for i, b := range iv {
		ivData[i] = int(b)
	}
	entry := map[string]any{
		"BUILD_TIME_HMAC_SECRET": map[string]any{
			"iv":        ivData,
			"encrypted": hex.EncodeToString(ct),
		},
	}
	body, _ := json.Marshal(entry)
	bundle := prefix + "/* fe5f39cc-5de4-4123-b4b6-e5fc51deefbd:" + string(body) + " */" + suffix
	path := filepath.Join(distDir, "bob.js")
	if err := os.WriteFile(path, []byte(bundle), 0o600); err != nil {
		t.Fatal(err)
	}
	pkgJSON, _ := json.Marshal(map[string]string{"version": "2.0.0", "name": "bobshell"})
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), pkgJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := extract.Extract(path)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if got.BuildTimeHMACSecret != wantSecret {
		t.Errorf("secret = %q, want %q", got.BuildTimeHMACSecret, wantSecret)
	}
}

func TestExtract_Errors(t *testing.T) {
	t.Run("nonexistent path", func(t *testing.T) {
		_, err := extract.Extract(filepath.Join(t.TempDir(), "missing"))
		if err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("missing version", func(t *testing.T) {
		// bundle is at <dir>/dist/bob.js but there is no package.json at <dir>/
		pkgDir := t.TempDir()
		distDir := filepath.Join(pkgDir, "dist")
		if err := os.MkdirAll(distDir, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(distDir, "bob.js")
		if err := os.WriteFile(p, []byte("no version here"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := extract.Extract(p)
		if !errors.Is(err, extract.ErrVersionMissing) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing marker", func(t *testing.T) {
		pkgDir := t.TempDir()
		distDir := filepath.Join(pkgDir, "dist")
		if err := os.MkdirAll(distDir, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(distDir, "bob.js")
		if err := os.WriteFile(p, []byte("but no marker"), 0o600); err != nil {
			t.Fatal(err)
		}
		pkgJSON, _ := json.Marshal(map[string]string{"version": "1.0.0", "name": "bobshell"})
		if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), pkgJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := extract.Extract(p)
		if !errors.Is(err, extract.ErrMarkerMissing) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("unterminated marker", func(t *testing.T) {
		pkgDir := t.TempDir()
		distDir := filepath.Join(pkgDir, "dist")
		if err := os.MkdirAll(distDir, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(distDir, "bob.js")
		body := "/* fe5f39cc-5de4-4123-b4b6-e5fc51deefbd:{}"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		pkgJSON, _ := json.Marshal(map[string]string{"version": "1.0.0", "name": "bobshell"})
		if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), pkgJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := extract.Extract(p)
		if !errors.Is(err, extract.ErrMarkerMissing) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("bad iv length", func(t *testing.T) {
		pkgDir := t.TempDir()
		distDir := filepath.Join(pkgDir, "dist")
		if err := os.MkdirAll(distDir, 0o755); err != nil {
			t.Fatal(err)
		}
		prefix := ""
		suffix := "\n"
		entry := map[string]any{
			"BUILD_TIME_HMAC_SECRET": map[string]any{
				"iv":        map[string]any{"type": "Buffer", "data": []int{1, 2, 3}},
				"encrypted": "00",
			},
		}
		body, _ := json.Marshal(entry)
		bundle := prefix + "/* fe5f39cc-5de4-4123-b4b6-e5fc51deefbd:" + string(body) + " */" + suffix
		p := filepath.Join(distDir, "bob.js")
		if err := os.WriteFile(p, []byte(bundle), 0o600); err != nil {
			t.Fatal(err)
		}
		pkgJSON, _ := json.Marshal(map[string]string{"version": "1.0.0", "name": "bobshell"})
		if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), pkgJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := extract.Extract(p)
		if err == nil || !strings.Contains(err.Error(), "iv.data length") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestExtract_Determinism(t *testing.T) {
	path := synthBundle(t, "1.0.4", "deterministic-secret")
	a, err := extract.Extract(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := extract.Extract(path)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Errorf("nondeterministic extract: %+v vs %+v", a, b)
	}
	js, _ := json.Marshal(a)
	var c extract.Secrets
	if err := json.Unmarshal(js, &c); err != nil {
		t.Fatal(err)
	}
	if c != a {
		t.Errorf("json round-trip mismatch")
	}
	if !strings.Contains(string(js), `"build_time_hmac_secret"`) || !strings.Contains(string(js), `"version"`) {
		t.Errorf("unexpected JSON shape: %s", string(js))
	}
	_ = fmt.Sprintf
}
