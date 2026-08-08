package server_test

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

func openForWrite(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec
}

// mustGet performs an HTTP GET and fatals the test if the request fails or
// returns a nil response. Callers are responsible for closing resp.Body.
func mustGet(t *testing.T, url string) *http.Response {
	t.Helper()
	resp, err := http.Get(url) //nolint:noctx
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	if resp == nil {
		t.Fatalf("GET %s: nil response", url)
	}
	return resp
}

// mustPost performs an HTTP POST with a JSON body and fatals the test if the
// request fails or returns a nil response. Callers are responsible for
// closing resp.Body.
func mustPost(t *testing.T, url, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body)) //nolint:noctx
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	if resp == nil {
		t.Fatalf("POST %s: nil response", url)
	}
	return resp
}

// mustPostEmpty performs an HTTP POST with no body and fatals the test if the
// request fails or returns a nil response.
func mustPostEmpty(t *testing.T, url string) *http.Response {
	t.Helper()
	resp, err := http.Post(url, "application/json", nil) //nolint:noctx
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	if resp == nil {
		t.Fatalf("POST %s: nil response", url)
	}
	return resp
}
