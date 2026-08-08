// Package auth classifies IBM Bob API keys and resolves upstream routing
// parameters from the key shape.
package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// KeyKind classifies the API key shape, which dictates upstream host,
// authentication scheme, and whether the request body is HMAC-signed.
type KeyKind int

// KeyKind values.
const (
	// KeyKindJWT is a key that parses as a JWT and targets the modern
	// backend with a Bearer header and HMAC signing.
	KeyKindJWT KeyKind = iota + 1
	// KeyKindOpaque is everything else (e.g. bob_prod_<...>) and targets
	// the modern backend with an Apikey header and HMAC signing.
	KeyKindOpaque
)

// String implements fmt.Stringer.
func (k KeyKind) String() string {
	switch k {
	case KeyKindJWT:
		return "jwt"
	case KeyKindOpaque:
		return "opaque"
	default:
		return "unknown"
	}
}

// DefaultBackendURL is the modern IBM Bob production host.
const DefaultBackendURL = "https://api.us-east.bob.ibm.com"

// ErrEmptyAPIKey is returned by ClassifyKey when the input is empty.
var ErrEmptyAPIKey = errors.New("api_key is empty")

// ErrLegacyKey is returned by ClassifyKey when the key uses the legacy
// sk-/pk- prefix, which is no longer supported.
var ErrLegacyKey = errors.New("legacy sk-/pk- API keys are not supported; use a modern JWT or opaque key, or SSO mode")

// ClassifyKey inspects an API key and returns its handling category.
// Legacy sk-/pk- keys are rejected with ErrLegacyKey.
func ClassifyKey(apiKey string) (KeyKind, error) {
	if apiKey == "" {
		return 0, ErrEmptyAPIKey
	}
	if strings.HasPrefix(apiKey, "sk-") || strings.HasPrefix(apiKey, "pk-") {
		return 0, ErrLegacyKey
	}
	if looksLikeJWT(apiKey) {
		return KeyKindJWT, nil
	}
	return KeyKindOpaque, nil
}

// looksLikeJWT replicates the reference _is_jwt heuristic: at least two
// dot-separated parts, and the second part is base64url-decodable to valid
// JSON.
func looksLikeJWT(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return false
	}
	payload := parts[1]
	if pad := len(payload) % 4; pad != 0 {
		payload += strings.Repeat("=", 4-pad)
	}
	decoded, err := base64.URLEncoding.DecodeString(payload)
	if err != nil {
		return false
	}
	var v any
	return json.Unmarshal(decoded, &v) == nil
}

// BaseURLFor returns the upstream base URL to talk to for the given key. An
// explicit override wins unconditionally.
func BaseURLFor(kind KeyKind, override string) string {
	if override != "" {
		return strings.TrimRight(override, "/")
	}
	return DefaultBackendURL
}

// AuthorizationHeader returns the Authorization header value for apiKey.
//
// Opaque keys use the "Apikey <value>" scheme; everything else uses
// "Bearer <value>".
func AuthorizationHeader(apiKey string, kind KeyKind) string {
	if kind == KeyKindOpaque {
		return "Apikey " + apiKey
	}
	return "Bearer " + apiKey
}

// ShouldSignURL reports whether the request URL should carry an HMAC
// signature. All modern-backend requests are signed; the URL is matched
// against the DefaultBackendURL and the configured baseURL override.
func ShouldSignURL(url, baseURL string) bool {
	if strings.Contains(url, DefaultBackendURL) {
		return true
	}
	if baseURL == "" {
		return false
	}
	return strings.Contains(url, baseURL)
}
