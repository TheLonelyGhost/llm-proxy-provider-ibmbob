package auth_test

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/auth"
)

// makeJWT produces a string that satisfies the JWT heuristic (>=2 segments,
// middle segment base64url-decodable JSON).
func makeJWT(payload string) string {
	mid := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte(payload))
	return "header." + mid + ".sig"
}

func TestClassifyKey(t *testing.T) {
	jwt := makeJWT(`{"sub":"alice"}`)
	cases := []struct {
		name string
		in   string
		want auth.KeyKind
		err  error
	}{
		{"empty", "", 0, auth.ErrEmptyAPIKey},
		{"sk-rejected", "sk-abcdef", 0, auth.ErrLegacyKey},
		{"pk-rejected", "pk-abcdef", 0, auth.ErrLegacyKey},
		{"jwt", jwt, auth.KeyKindJWT, nil},
		{"opaque", "bob_prod_1234567890", auth.KeyKindOpaque, nil},
		{"two-dots-not-json", "aa." + base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte("not-json")) + ".bb", auth.KeyKindOpaque, nil},
		{"junk-segments", "x.@@.y", auth.KeyKindOpaque, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := auth.ClassifyKey(tc.in)
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if err == nil && got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestKeyKindString(t *testing.T) {
	cases := map[auth.KeyKind]string{
		auth.KeyKindJWT:    "jwt",
		auth.KeyKindOpaque: "opaque",
		auth.KeyKind(99):   "unknown",
	}
	for k, want := range cases {
		if got := k.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", k, got, want)
		}
	}
}

func TestBaseURLFor(t *testing.T) {
	cases := []struct {
		name     string
		kind     auth.KeyKind
		override string
		want     string
	}{
		{"opaque", auth.KeyKindOpaque, "", auth.DefaultBackendURL},
		{"jwt", auth.KeyKindJWT, "", auth.DefaultBackendURL},
		{"override", auth.KeyKindJWT, "https://example.test/", "https://example.test"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := auth.BaseURLFor(tc.kind, tc.override); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBaseURLFor_AlwaysModernBackend(t *testing.T) {
	// Without an override, all key kinds resolve to the modern backend URL.
	for _, kind := range []auth.KeyKind{auth.KeyKindJWT, auth.KeyKindOpaque} {
		if got := auth.BaseURLFor(kind, ""); got != auth.DefaultBackendURL {
			t.Errorf("BaseURLFor(%v, empty) = %q, want %q", kind, got, auth.DefaultBackendURL)
		}
	}
}

func TestAuthorizationHeader(t *testing.T) {
	if got := auth.AuthorizationHeader("foo", auth.KeyKindOpaque); got != "Apikey foo" {
		t.Errorf("opaque: %q", got)
	}
	if got := auth.AuthorizationHeader("foo", auth.KeyKindJWT); got != "Bearer foo" {
		t.Errorf("jwt: %q", got)
	}
}

func TestShouldSignURL(t *testing.T) {
	cases := []struct {
		url     string
		baseURL string
		want    bool
	}{
		// Contains DefaultBackendURL.
		{"https://api.us-east.bob.ibm.com/inference/v1/chat", "", true},
		// Empty baseURL and does not contain DefaultBackendURL.
		{"https://other.example.com/chat", "", false},
		// URL contains custom baseURL.
		{"https://api.dev.bob.ibm.com/inference/v1/chat", "https://api.dev.bob.ibm.com", true},
		// URL does not contain custom baseURL.
		{"https://other.example.com/chat", "https://api.dev.bob.ibm.com", false},
	}
	for _, tc := range cases {
		got := auth.ShouldSignURL(tc.url, tc.baseURL)
		if got != tc.want {
			t.Errorf("ShouldSignURL(%q, %q) = %v, want %v", tc.url, tc.baseURL, got, tc.want)
		}
	}
}
