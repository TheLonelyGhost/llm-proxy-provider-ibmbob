package signing_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/signing"
)

// TestSigning_ParityWithReference checks CanonicalString and ComputeSignature
// against an independently-derived expected value, matching the formula used
// by the reference Python implementation:
//
//	body_hash = sha256_hex(body)
//	canonical = `${METHOD}\n${path}\n${ts}\n${body_hash}`
//	signature = hmac_sha256_hex(canonical, secret_utf8)
func TestSigning_ParityWithReference(t *testing.T) {
	secret := []byte("test-secret")
	method := "POST"
	path := "/inference/v1/chat/completions"
	body := []byte(`{"model":"premium","messages":[{"role":"user","content":"hi"}]}`)
	ts := "2026-05-18T12:34:56.789Z"

	bodyHash := sha256.Sum256(body)
	canon := "POST\n" + path + "\n" + ts + "\n" + hex.EncodeToString(bodyHash[:])
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canon))
	want := hex.EncodeToString(mac.Sum(nil))

	if got := signing.CanonicalString(method, path, ts, body); got != canon {
		t.Errorf("CanonicalString mismatch\n got: %q\nwant: %q", got, canon)
	}
	if got := signing.ComputeSignature(method, path, ts, body, secret); got != want {
		t.Errorf("ComputeSignature mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestSigning_EmptyBody(t *testing.T) {
	// sha256 of "" is e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
	emptyHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	canon := signing.CanonicalString("GET", "/admin/v1/profile", "2026-01-01T00:00:00.000Z", nil)
	if !strings.HasSuffix(canon, emptyHash) {
		t.Errorf("empty-body hash mismatch:\n%s", canon)
	}
}

func TestSigning_MethodNormalised(t *testing.T) {
	a := signing.CanonicalString("post", "/x", "t", nil)
	b := signing.CanonicalString("POST", "/x", "t", nil)
	if a != b {
		t.Errorf("method should be upper-cased: %q vs %q", a, b)
	}
}

func TestISOTimestamp_Format(t *testing.T) {
	in := time.Date(2026, 5, 18, 12, 34, 56, 789000000, time.UTC)
	got := signing.ISOTimestamp(in)
	if got != "2026-05-18T12:34:56.789Z" {
		t.Errorf("got %q", got)
	}
}

func TestISOTimestamp_RoundsDownToMillis(t *testing.T) {
	in := time.Date(2026, 1, 1, 0, 0, 0, 123_999_999, time.UTC)
	got := signing.ISOTimestamp(in)
	if got != "2026-01-01T00:00:00.123Z" {
		t.Errorf("got %q", got)
	}
}

func TestISOTimestamp_NonUTCNormalised(t *testing.T) {
	loc := time.FixedZone("plus5", 5*3600)
	in := time.Date(2026, 1, 1, 12, 0, 0, 0, loc)
	got := signing.ISOTimestamp(in)
	if got != "2026-01-01T07:00:00.000Z" {
		t.Errorf("got %q", got)
	}
}

func TestSignRequest(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	sig := signing.SignRequest("POST", "/x", []byte(`{"a":1}`), []byte("s"), now)
	if sig.Timestamp != "2026-06-01T00:00:00.000Z" {
		t.Errorf("ts = %q", sig.Timestamp)
	}
	if len(sig.Signature) != 64 {
		t.Errorf("hex signature length = %d", len(sig.Signature))
	}
}

// FuzzCanonicalString asserts structural and semantic invariants of the
// canonical-string layout used for HMAC request signing.
//
// Invariants asserted:
//  1. The string always ends with '\n' + 64 lowercase-hex chars (SHA-256 body hash).
//  2. The body hash depends only on the body, not on method/path/timestamp.
//  3. method is normalised to upper-case before hashing.
//  4. Calling CanonicalString twice with the same inputs returns the same
//     string (determinism).
//  5. ComputeSignature on the same inputs returns a 64-char lowercase-hex
//     HMAC-SHA256 string and is also deterministic.
func FuzzCanonicalString(f *testing.F) {
	seeds := []struct {
		method, path, ts, body string
	}{
		{"POST", "/inference/v1/chat/completions", "2026-01-01T00:00:00.000Z", `{"model":"x"}`},
		{"GET", "/admin/v1/profile", "2026-12-31T23:59:59.999Z", ""},
		{"PUT", "/", "2026-05-18T12:34:56.789Z", "x"},
		{"delete", "/resource/1", "2026-06-01T00:00:00.000Z", ""},
		{"patch", "/v1/thing", "2026-03-15T08:30:00.000Z", `{"a":1}`},
	}
	for _, s := range seeds {
		f.Add(s.method, s.path, s.ts, s.body)
	}
	f.Fuzz(func(t *testing.T, method, path, ts, body string) {
		got := signing.CanonicalString(method, path, ts, []byte(body))

		// Invariant 1: always ends with '\n' + 64 lowercase-hex chars.
		if len(got) < 65 || got[len(got)-65] != '\n' {
			t.Fatalf("missing trailing newline+hash: %q", got)
		}
		hash := got[len(got)-64:]
		for _, c := range hash {
			isDigit := c >= '0' && c <= '9'
			isHex := c >= 'a' && c <= 'f'
			if !isDigit && !isHex {
				t.Fatalf("non-hex char in body hash: %q", hash)
			}
		}

		// Invariant 2: body hash is independent of method/path/timestamp.
		gotOther := signing.CanonicalString("OTHER", "/other", "other-ts", []byte(body))
		if gotOther[len(gotOther)-64:] != hash {
			t.Errorf("body hash should not depend on method/path/timestamp")
		}

		// Invariant 3: method is case-folded to upper-case.
		upper := signing.CanonicalString(strings.ToUpper(method), path, ts, []byte(body))
		if upper != got {
			t.Errorf("method case-folding inconsistency:\n mixed: %q\n upper: %q", got, upper)
		}

		// Invariant 4: CanonicalString is deterministic.
		got2 := signing.CanonicalString(method, path, ts, []byte(body))
		if got2 != got {
			t.Errorf("CanonicalString non-deterministic:\n first:  %q\nsecond: %q", got, got2)
		}

		// Invariant 5: ComputeSignature returns 64 lowercase-hex chars and is
		// deterministic.
		secret := []byte("test-secret")
		sig1 := signing.ComputeSignature(method, path, ts, []byte(body), secret)
		if len(sig1) != 64 {
			t.Errorf("ComputeSignature length = %d, want 64", len(sig1))
		}
		for _, c := range sig1 {
			isDigit := c >= '0' && c <= '9'
			isHex := c >= 'a' && c <= 'f'
			if !isDigit && !isHex {
				t.Errorf("non-hex char in signature: %q", sig1)
				break
			}
		}
		sig2 := signing.ComputeSignature(method, path, ts, []byte(body), secret)
		if sig2 != sig1 {
			t.Errorf("ComputeSignature non-deterministic:\n first:  %q\nsecond: %q", sig1, sig2)
		}
	})
}
