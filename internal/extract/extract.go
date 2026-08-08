// Package extract implements recovery of the BUILD_TIME_HMAC_SECRET embedded
// in the IBM Bob bob CLI bundle.
//
// The algorithm mirrors scripts/read-build-value.mjs from pi-dangit-bobby:
// locate UUID-tagged block-comment payloads, pick the last one containing
// both an "encrypted" field and an "iv" field for the requested key, derive
// an AES-256-CBC key from SHA-256 of the surrounding source, and decrypt.
package extract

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
	"regexp"
	"strings"
	"unicode/utf8"
)

// Secrets is the result of inspecting an installed bob binary or bundle.
// It mirrors the JSON layout the reference helper writes.
type Secrets struct {
	Version             string `json:"version"`
	BuildTimeHMACSecret string `json:"build_time_hmac_secret"`
}

// markerEnd closes every UUID-tagged block comment in the bob bundle.
const markerEnd = " */"

// markerRE matches the opening of any UUID-tagged block-comment payload.
// The UUID itself is not pinned: the reference implementation notes that it
// "may change", so we identify payload blocks by structure rather than a
// fixed identifier.
var markerRE = regexp.MustCompile(`/\*\s+[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:`)

// Errors callers may want to distinguish for nicer CLI messages.
var (
	// ErrMarkerMissing is returned when no UUID-tagged block-comment
	// containing the requested encrypted entry is found in the file.
	ErrMarkerMissing = errors.New("encrypted marker block not found")
	// ErrVersionMissing is returned when the version cannot be determined
	// from the package.json alongside the bundle.
	ErrVersionMissing = errors.New("version not found in package.json")
)

// Extract reads the bob bundle at path (which may be a symlink) and returns
// the embedded version string and decrypted BUILD_TIME_HMAC_SECRET.
func Extract(path string) (Secrets, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return Secrets{}, fmt.Errorf("resolve %q: %w", path, err)
	}
	data, err := os.ReadFile(real) //nolint:gosec // operator-supplied path is intended
	if err != nil {
		return Secrets{}, fmt.Errorf("read %q: %w", real, err)
	}
	version, err := extractVersion(real)
	if err != nil {
		return Secrets{}, err
	}
	key, entry, err := findCandidate(string(data), "BUILD_TIME_HMAC_SECRET")
	if err != nil {
		return Secrets{Version: version}, err
	}
	secret, err := decryptSecretEntry(entry, key)
	if err != nil {
		return Secrets{}, fmt.Errorf("decrypt BUILD_TIME_HMAC_SECRET: %w", err)
	}
	return Secrets{Version: version, BuildTimeHMACSecret: secret}, nil
}

// extractVersion reads the version from the package.json that sits in the
// parent directory of the bundle file (i.e. the npm package root).
// The bundle is at <pkg>/dist/bob.js; package.json is at <pkg>/package.json.
func extractVersion(bundlePath string) (string, error) {
	pkgJSON := filepath.Join(filepath.Dir(filepath.Dir(bundlePath)), "package.json")
	data, err := os.ReadFile(pkgJSON) //nolint:gosec // path derived from operator-supplied bundle path
	if err != nil {
		return "", fmt.Errorf("%w: read %s: %w", ErrVersionMissing, pkgJSON, err)
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return "", fmt.Errorf("%w: parse %s: %w", ErrVersionMissing, pkgJSON, err)
	}
	if pkg.Version == "" {
		return "", fmt.Errorf("%w: no version field in %s", ErrVersionMissing, pkgJSON)
	}
	return pkg.Version, nil
}

// findCandidate scans all UUID-tagged block-comment payloads in text,
// keeps every one that parses as JSON and contains the requested key with
// both "encrypted" and "iv" fields, then uses the last such candidate
// (matching upstream DUn's lastIndexOf behaviour).
func findCandidate(text, name string) ([]byte, json.RawMessage, error) {
	type candidate struct {
		start int
		end   int
		entry json.RawMessage
	}
	var candidates []candidate

	for _, loc := range markerRE.FindAllStringIndex(text, -1) {
		start := loc[0]
		payloadStart := loc[1]
		closeRel := strings.Index(text[payloadStart:], markerEnd)
		if closeRel < 0 {
			continue
		}
		closeAbs := payloadStart + closeRel
		end := closeAbs + len(markerEnd)

		encoded := strings.TrimSpace(text[payloadStart:closeAbs])

		for _, rep := range []string{encoded, strings.ReplaceAll(encoded, `\"`, `"`)} {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal([]byte(rep), &obj); err != nil {
				continue
			}
			entry, ok := obj[name]
			if !ok {
				continue
			}
			var check struct {
				Encrypted string          `json:"encrypted"`
				IV        json.RawMessage `json:"iv"`
			}
			if err := json.Unmarshal(entry, &check); err != nil || check.Encrypted == "" || len(check.IV) == 0 {
				continue
			}
			candidates = append(candidates, candidate{start: start, end: end, entry: entry})
			break
		}
	}

	if len(candidates) == 0 {
		return nil, nil, ErrMarkerMissing
	}
	last := candidates[len(candidates)-1]

	h := sha256.New()
	h.Write([]byte(text[:last.start]))
	h.Write([]byte(text[last.end:]))
	key := h.Sum(nil) // 32 bytes

	return key, last.entry, nil
}

// secretEntry is the layout of a single encrypted secret in the marker JSON.
type secretEntry struct {
	IV        json.RawMessage `json:"iv"`
	Encrypted string          `json:"encrypted"`
}

// ivBytes resolves the IV from either a NodeBuffer shape or a bare []int.
func ivBytes(raw json.RawMessage) ([]byte, error) {
	var nb struct {
		Data []int `json:"data"`
	}
	if err := json.Unmarshal(raw, &nb); err == nil && len(nb.Data) > 0 {
		return intsToBytes(nb.Data)
	}
	var arr []int
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		return intsToBytes(arr)
	}
	return nil, fmt.Errorf("iv is neither a NodeBuffer nor a bare integer array")
}

func intsToBytes(ints []int) ([]byte, error) {
	if len(ints) != aes.BlockSize {
		return nil, fmt.Errorf("iv.data length = %d, want %d", len(ints), aes.BlockSize)
	}
	out := make([]byte, aes.BlockSize)
	for i, v := range ints {
		if v < 0 || v > 255 {
			return nil, fmt.Errorf("iv.data[%d] = %d out of byte range", i, v)
		}
		out[i] = byte(v)
	}
	return out, nil
}

func decryptSecretEntry(raw json.RawMessage, key []byte) (string, error) {
	var entry secretEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return "", fmt.Errorf("decode entry: %w", err)
	}
	iv, err := ivBytes(entry.IV)
	if err != nil {
		return "", err
	}
	ciphertext, err := hex.DecodeString(entry.Encrypted)
	if err != nil {
		return "", fmt.Errorf("decode encrypted hex: %w", err)
	}
	plain, err := aesCBCDecrypt(ciphertext, key, iv)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(plain) {
		return "", fmt.Errorf("decrypted secret is not valid UTF-8")
	}
	return string(plain), nil
}

func aesCBCDecrypt(ciphertext, key, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ciphertext length %d is not a multiple of %d", len(ciphertext), aes.BlockSize)
	}
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("iv length %d must equal block size %d", len(iv), aes.BlockSize)
	}
	mode := cipher.NewCBCDecrypter(block, iv)
	out := make([]byte, len(ciphertext))
	mode.CryptBlocks(out, ciphertext)
	return pkcs7Unpad(out, aes.BlockSize)
}

// pkcs7Unpad validates and removes PKCS#7 padding from in.
func pkcs7Unpad(in []byte, blockSize int) ([]byte, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("empty plaintext")
	}
	pad := int(in[len(in)-1])
	if pad == 0 || pad > blockSize || pad > len(in) {
		return nil, fmt.Errorf("invalid pkcs7 padding length %d", pad)
	}
	for i := len(in) - pad; i < len(in); i++ {
		if int(in[i]) != pad {
			return nil, fmt.Errorf("invalid pkcs7 padding bytes")
		}
	}
	return in[:len(in)-pad], nil
}
