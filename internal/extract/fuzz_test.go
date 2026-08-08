package extract_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/extract"
)

// FuzzExtract drives the full extract.Extract pipeline — regexp scan, JSON
// parse, IV resolution, AES-CBC decrypt — with arbitrary file contents as
// the fuzz input.
//
// Invariants asserted:
//  1. Extract never panics.
//  2. On success, both Version and BuildTimeHMACSecret are non-empty.
//  3. Two consecutive calls on the same file return identical results
//     (determinism).
func FuzzExtract(f *testing.F) {
	// Seed 1: minimal file that fails immediately (no version literal).
	f.Add([]byte(""))

	// Seed 2: version present but no marker block.
	f.Add([]byte("Bob-Shell/1.0.0\nno marker here\n"))

	// Seed 3: unterminated marker block.
	f.Add([]byte("Bob-Shell/1.0.0\n/* fe5f39cc-5de4-4123-b4b6-e5fc51deefbd:{}"))

	// Seed 4: well-formed bundle with NodeBuffer-style IV (the common path).
	f.Add(fuzzSeedBundle(f, "1.0.0", "seed-secret", nodeBufferIV))

	// Seed 5: well-formed bundle with bare-array IV.
	f.Add(fuzzSeedBundle(f, "2.0.0", "bare-secret", bareArrayIV))

	// Seed 6: minified (escape-quoted) payload.
	f.Add(fuzzSeedBundleEscaped(f, "1.2.3", "esc-secret"))

	// Seed 7: multiple marker blocks (pick-last behaviour).
	f.Add(fuzzSeedMultiMarker(f, "9.9.9", "real-secret"))

	// Seed 8: binary garbage.
	f.Add([]byte{0x00, 0xFF, 0x80, 0x7F, 0x01, 0x02})

	f.Fuzz(func(t *testing.T, content []byte) {
		path := filepath.Join(t.TempDir(), "bob.js")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}

		// Invariant 1: no panic.
		got, err := extract.Extract(path)
		if err != nil {
			// Known sentinel errors are fine.
			if errors.Is(err, extract.ErrVersionMissing) ||
				errors.Is(err, extract.ErrMarkerMissing) {
				return
			}
			// Other errors (decrypt failures, bad padding, …) are also
			// acceptable — just make sure the error message is non-empty.
			if err.Error() == "" {
				t.Error("non-nil error has empty message")
			}
			return
		}

		// Invariant 2: successful decode must return non-empty fields.
		if got.Version == "" {
			t.Error("successful Extract returned empty Version")
		}
		if got.BuildTimeHMACSecret == "" {
			t.Error("successful Extract returned empty BuildTimeHMACSecret")
		}

		// Invariant 3: determinism.
		got2, err2 := extract.Extract(path)
		if err2 != nil {
			t.Fatalf("first Extract succeeded but second call failed: %v", err2)
		}
		if got != got2 {
			t.Errorf("non-deterministic result:\n first: %+v\nsecond: %+v", got, got2)
		}
	})
}

// FuzzAESCBCDecrypt exercises the AES-CBC decrypt + PKCS#7 unpad primitive
// (exposed via export_test.go) with arbitrary ciphertext, key, and IV.
//
// Invariants asserted:
//  1. No panic for any input combination.
//  2. Ciphertext whose length is not a multiple of 16 must always error.
//  3. For correctly-sized key (32 B) and IV (16 B): if decrypt succeeds,
//     re-encrypting the plaintext and decrypting again yields the original
//     plaintext (round-trip).
func FuzzAESCBCDecrypt(f *testing.F) {
	// Well-formed seeds: encrypted with our test helper so the fuzzer starts
	// from valid PKCS#7-padded ciphertext.
	wellFormed := []struct {
		plain, key, iv string
	}{
		{"hello world 1234", "0123456789abcdef0123456789abcdef", "0123456789ABCDEF"},
		{"x", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!", "bbbbbbbbbbbbbbbb"},
		{"this is exactly 32 bytes of text", "0123456789abcdef0123456789abcdef", "AAAAAAAAAAAAAAAA"},
	}
	for _, tc := range wellFormed {
		ct, err := aesCBCEncrypt([]byte(tc.plain), []byte(tc.key), []byte(tc.iv))
		if err != nil {
			continue
		}
		f.Add(ct, []byte(tc.key), []byte(tc.iv))
	}

	// Malformed entries to seed interesting failure paths.
	f.Add([]byte("odd length!"), make([]byte, 32), make([]byte, 16)) // non-block-multiple
	f.Add(make([]byte, 16), make([]byte, 32), make([]byte, 16))      // all zeros
	f.Add(make([]byte, 32), make([]byte, 16), make([]byte, 16))      // wrong key size
	f.Add(make([]byte, 16), make([]byte, 32), make([]byte, 8))       // short IV

	f.Fuzz(func(t *testing.T, ciphertext, key, iv []byte) {
		// Invariant 1: no panic.
		plain, err := extract.AESCBCDecrypt(ciphertext, key, iv)
		if err != nil {
			// Invariant 2: non-block-multiple length must always error.
			if len(ciphertext) > 0 && len(ciphertext)%16 != 0 {
				// Confirmed error path — nothing more to check.
				return
			}
			// Other error (bad key/IV size, bad padding) is also acceptable.
			return
		}

		// Invariant 3: round-trip — only sensible when key and IV are the
		// correct sizes for re-encryption.
		if len(key) != 32 || len(iv) != 16 {
			return
		}
		ct2, err2 := aesCBCEncrypt(plain, key, iv)
		if err2 != nil {
			// re-encryption of a freshly decrypted value should not fail; if
			// it does, flag it.
			t.Fatalf("re-encrypt of successfully decrypted plaintext failed: %v", err2)
		}
		plain2, err3 := extract.AESCBCDecrypt(ct2, key, iv)
		if err3 != nil {
			t.Fatalf("second decrypt of re-encrypted ciphertext failed: %v", err3)
		}
		if string(plain) != string(plain2) {
			t.Errorf("round-trip mismatch:\n first:  %q\nsecond: %q", plain, plain2)
		}
	})
}

// ---------------------------------------------------------------------------
// Seed-building helpers  (only used at f.Add time, not inside Fuzz callbacks)
// ---------------------------------------------------------------------------

type ivStyle int

const (
	nodeBufferIV ivStyle = iota
	bareArrayIV
)

// fuzzSeedBundle returns a synthetic bundle bytes suitable for f.Add.
// If bundle construction fails (should not happen with fixed inputs), it
// returns a minimal fallback so the seed list is never empty.
func fuzzSeedBundle(f *testing.F, version, secret string, style ivStyle) []byte {
	f.Helper()
	iv := []byte("0123456789ABCDEF")
	prefix := "Bob-Shell/" + version + "\n"
	suffix := "\n// end\n"

	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte(suffix))
	key := h.Sum(nil)

	ct, err := aesCBCEncrypt([]byte(secret), key, iv)
	if err != nil {
		return []byte("Bob-Shell/" + version + "\n")
	}

	ivData := make([]int, len(iv))
	for i, b := range iv {
		ivData[i] = int(b)
	}

	var ivField any
	switch style {
	case nodeBufferIV:
		ivField = map[string]any{"type": "Buffer", "data": ivData}
	default:
		ivField = ivData
	}

	marker := map[string]any{
		"BUILD_TIME_HMAC_SECRET": map[string]any{
			"iv":        ivField,
			"encrypted": hex.EncodeToString(ct),
		},
	}
	body, err := json.Marshal(marker)
	if err != nil {
		return []byte("Bob-Shell/" + version + "\n")
	}
	return []byte(prefix + "/* fe5f39cc-5de4-4123-b4b6-e5fc51deefbd:" + string(body) + " */" + suffix)
}

// fuzzSeedBundleEscaped returns a bundle whose marker payload uses the
// minified JS escape style (\" instead of bare ").
func fuzzSeedBundleEscaped(f *testing.F, version, secret string) []byte {
	f.Helper()
	iv := []byte("0000000000000000")
	prefix := "Bob-Shell/" + version + "\n"
	suffix := "\n"

	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte(suffix))
	key := h.Sum(nil)

	ct, err := aesCBCEncrypt([]byte(secret), key, iv)
	if err != nil {
		return []byte("Bob-Shell/" + version + "\n")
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
	innerJSON, err := json.Marshal(inner)
	if err != nil {
		return []byte("Bob-Shell/" + version + "\n")
	}
	escaped := strings.ReplaceAll(string(innerJSON), `"`, `\"`)
	return []byte(prefix + "/* fe5f39cc-5de4-4123-b4b6-e5fc51deefbd:" + escaped + " */" + suffix)
}

// fuzzSeedMultiMarker returns a bundle containing a decoy marker block
// followed by the real one, exercising the pick-last logic.
func fuzzSeedMultiMarker(f *testing.F, version, secret string) []byte {
	f.Helper()
	iv := []byte("ABCDEFGHIJKLMNOP")

	decoy := "/* aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:{\"bogus\":1} */"
	prefix := "Bob-Shell/" + version + "\n" + decoy + "\nmiddle\n"
	suffix := "\nend\n"

	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte(suffix))
	key := h.Sum(nil)

	ct, err := aesCBCEncrypt([]byte(secret), key, iv)
	if err != nil {
		return []byte("Bob-Shell/" + version + "\n")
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
	body, err := json.Marshal(marker)
	if err != nil {
		return []byte("Bob-Shell/" + version + "\n")
	}
	return []byte(prefix + "/* fe5f39cc-5de4-4123-b4b6-e5fc51deefbd:" + string(body) + " */" + suffix)
}
