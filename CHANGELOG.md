# Changelog

All notable end-user observable changes to this project will be documented in
this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

## [0.2.0] — 2026-08-10

### Added

- `budget` tool: `llm-proxy plugin run ibmbob budget` prints current IBM Bob spend and budget limit (in Bobcoins) as JSON; accepts `--api-base`, `--instance-id`, and `--team-id` overrides.
- `logout` tool: `llm-proxy plugin run ibmbob logout` removes the persisted SSO token file; exits 0 if no credentials are found (idempotent). Accepts `--token-path` and `--name` overrides.
- `list-models` tool: `llm-proxy plugin run ibmbob list-models` queries the upstream IBM Bob model catalogue and prints one model ID per line; output is not filtered by the operator's `models` allow-list. Accepts `--api-base`, `--instance-id`, and `--team-id` overrides.
- `LLM_PROXY_BACKEND_CONFIG` environment variable is now read at startup (set by llm-proxy before exec-ing the plugin). All backend attributes from the JSON object are used as base configuration; `IBMBOB_*` environment variables still override individual fields.
- GitHub Releases now include a `SHA256SUMS` file listing the SHA-256 digest of each platform archive, enabling operators to verify downloads.

## [0.1.0] -- 2026-08-09

### Added

- `POST /v1/chat/completions` — proxied to IBM Bob's `/inference/v1/chat/completions`.
- `POST /v1/embeddings` — proxied to IBM Bob's `/embeddings`.
- `POST /v1/responses` — OpenAI Responses API translated to chat-completions and forwarded.
- `POST /v1/completions` — returns HTTP 501 (legacy endpoint unsupported).
- `GET /v1/models` — returns model catalogue; uses `models`/`IBMBOB_MODELS` allow-list when set, otherwise queries upstream.
- `GET /healthz` — liveness probe; returns HTTP 200 `ok\n`.
- `POST /management/reload` — clears SSO token cache; returns HTTP 200 `reloaded\n`. Non-POST returns 405.
- Static API key auth (`api_key`/`IBMBOB_API_KEY`): legacy `sk-`/`pk-` prefixes are rejected at startup with an actionable error.
- Browser SSO auth (when `api_key` absent): loads token from `IBMBOB_TOKEN_PATH`; auto-refreshes with 5-minute pre-emptive buffer; returns HTTP 401 with actionable message when no valid token exists.
- HMAC-SHA256 request signing when `hmac_secret`/`IBMBOB_HMAC_SECRET` is set: adds `x-request-timestamp` and `x-request-signature` headers.
- Identity resolution: instance and team pinnable via `instance_id`/`team_id` HCL keys or `IBMBOB_INSTANCE_ID`/`IBMBOB_TEAM_ID`; injects `x-instance-id` and `x-team-id` on upstream requests.
- Retry: up to `max_retries` (default 6) with exponential backoff from `retry_delay` (default 1 s). Retries on HTTP 5xx, 408, 429, and transport errors. Streaming not retried after first byte.
- `extract [path]` tool: decrypts `BUILD_TIME_HMAC_SECRET` and reads version from a `bob` CLI bundle. Flags: `--env` (shell export output), `-o/--output <file>` (write JSON to file).
- `login` tool: runs browser Authorization Code SSO flow, writes token pair to disk (mode 0600). Flags: `-b/--browser`, `--name`, `--token-path`, `--api-base`, `--sso-auth-base`, `--sso-login-base`.
- HCL config keys: `type`, `api_key`, `hmac_secret`, `api_base`, `sso_auth_base`, `sso_login_base`, `instance_id`, `team_id`, `user_agent`, `request_timeout`, `max_retries`, `retry_delay`, `models`.
- Environment variables: `LLM_PROXY_PLUGIN_PORT` (9001), `IBMBOB_NAME`, `IBMBOB_API_KEY`, `IBMBOB_HMAC_SECRET`, `IBMBOB_API_BASE`, `IBMBOB_INSTANCE_ID`, `IBMBOB_TEAM_ID`, `IBMBOB_USER_AGENT`, `IBMBOB_MODELS`, `IBMBOB_TOKEN_PATH`, `IBMBOB_SSO_AUTH_BASE`, `IBMBOB_SSO_LOGIN_BASE`, `LLM_PROXY_CACHE_DIR`.


[Unreleased]: https://github.com/thelonelyghost/llm-proxy-provider-ibmbob/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/thelonelyghost/llm-proxy-provider-ibmbob/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/thelonelyghost/llm-proxy-provider-ibmbob/compare/v0.1.0...v0.1.0
