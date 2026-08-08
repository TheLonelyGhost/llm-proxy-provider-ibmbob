// Package ibmbob implements the IBM Bob provider for llm-proxy.
//
// Wire protocol: API-key shape selects the upstream host and authentication
// scheme. HMAC-SHA256 request signing is applied for the modern backend.
// Instance and team ids are auto-derived from /admin/v1/profile the first
// time the proxy needs them, then cached for the life of the process.
//
// This package is the shared core used by both the HTTP sidecar (cmd/) and
// the tooling subcommands.
package ibmbob
