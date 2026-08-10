# llm-proxy-provider-ibmbob

An [llm-proxy](https://github.com/thelonelyghost/llm-proxy) plugin that adds
IBM Bob as a backend. It runs as an out-of-process HTTP sidecar managed by
the proxy, exposing the full OpenAI-compatible surface:

- `POST /v1/chat/completions`
- `POST /v1/completions` (returns 501 — not supported)
- `POST /v1/embeddings`
- `POST /v1/responses` (translated through chat-completions)
- `GET /v1/models`

It also ships two tooling subcommands invoked via `llm-proxy plugin run`:

| Tool | Purpose |
|------|---------|
| `extract` | Decrypt `BUILD_TIME_HMAC_SECRET` from your locally installed `bob` CLI |
| `login` | Run the IBM Bob browser SSO Authorization Code flow |

> **Note:** This plugin talks to undocumented IBM endpoints. It exists for
> users who already hold a Bob entitlement. The project is not affiliated
> with IBM. Use at your own risk.

---

## Contents

- [Prerequisites](#prerequisites)
- [Installation](#installation)
  - [Managed install via llm-proxy (recommended)](#managed-install-via-llm-proxy-recommended)
  - [Manual install](#manual-install)
  - [Build from source](#build-from-source)
- [Configuration](#configuration)
  - [Authentication modes](#authentication-modes)
  - [Obtaining the HMAC secret](#obtaining-the-hmac-secret)
  - [Static API key](#static-api-key)
  - [Browser SSO](#browser-sso)
  - [All HCL options](#all-hcl-options)
- [Authentication](#authentication)
  - [Login (SSO flow)](#login-sso-flow)
  - [Logout](#logout)
- [Available models](#available-models)
- [Tooling subcommands](#tooling-subcommands)
- [Environment variables](#environment-variables)
- [Upstream routing](#upstream-routing)
- [Retry and identity behaviour](#retry-and-identity-behaviour)
- [Building and releasing](#building-and-releasing)
- [Contributing](#contributing)
  - [Unit tests](#unit-tests)
  - [End-to-end testing](#end-to-end-testing)
    - [Prerequisites](#e2e-prerequisites)
    - [Isolation model](#isolation-model)
    - [Credential setup](#credential-setup)
    - [Subcommands](#subcommands)
    - [Authentication modes](#e2e-authentication-modes)

---

## Prerequisites

- [llm-proxy](https://github.com/thelonelyghost/llm-proxy) installed and on
  `$PATH`.
- An IBM Bob entitlement (API key or SSO access).
- For request signing: `bob` installed locally (used by `extract` to recover
  the HMAC secret); or the secret obtained by another means.

---

## Installation

### Managed install via llm-proxy (recommended)

Add a `plugin` block to your `llm-proxy` HCL config:

```hcl
plugin "ibmbob" {
  source  = "github.com/thelonelyghost/llm-proxy-provider-ibmbob"
  version = "~> 1.0"
}
```

Then install it:

```sh
llm-proxy plugin install
```

llm-proxy downloads the archive for your platform from GitHub Releases,
verifies the manifest, and caches the binary at:

```text
<cache-dir>/plugins/thelonelyghost/ibmbob/<version>/<os>_<arch>/
```

Where `<cache-dir>` is:

| Platform | Path |
|----------|------|
| Linux    | `~/.cache/llm-proxy` |
| macOS    | `~/.cache/llm-proxy` |
| Windows  | `%LocalAppData%\llm-proxy` |

### Manual install

Download the archive for your platform from the
[Releases page](https://github.com/thelonelyghost/llm-proxy-provider-ibmbob/releases),
extract it, and place both the binary and the manifest JSON into the cache
path shown above:

```text
llm-proxy-provider-ibmbob        ← the sidecar binary (chmod +x)
llm-proxy-provider-ibmbob.manifest.json
```

### Build from source

```sh
git clone https://github.com/thelonelyghost/llm-proxy-provider-ibmbob
cd llm-proxy-provider-ibmbob
task build
```

The binary is written to `bin/llm-proxy-provider-ibmbob`. Copy it and
`manifest/llm-proxy-provider-ibmbob.manifest.json` into the cache path, or
use a `file://` source in the plugin block to point llm-proxy at the build
output directory:

```hcl
plugin "ibmbob" {
  source  = "file:///path/to/llm-proxy-provider-ibmbob"
  version = "dev"
}
```

Run tests:

```sh
task test
```

---

## Configuration

### Authentication modes

The plugin supports two mutually exclusive authentication modes, selected by
whether `api_key` is present in the backend HCL block.

| Mode | `api_key` | Required HCL |
|------|-----------|-------------|
| **Static API key** | present | `api_key`; `hmac_secret` (always required) |
| **Browser SSO** | absent | `hmac_secret` |

In SSO mode the plugin loads the cached token from disk on startup; if the
file is absent or expired and no `refresh_token` is stored, the first
incoming request fails until `llm-proxy plugin run ibmbob login` has been
run.

### Obtaining the HMAC secret

The modern IBM Bob backend rejects unsigned requests. The signing secret
(`BUILD_TIME_HMAC_SECRET`) is embedded AES-encrypted inside the public
`bob` Node bundle. The `extract` tool decrypts it from your local `bob`
install:

```sh
# Print JSON to stdout (bob looked up on $PATH).
llm-proxy plugin run ibmbob extract

# Point at a specific wrapper or bundle.
llm-proxy plugin run ibmbob extract /opt/homebrew/bin/bob

# Emit shell export statements ready to eval.
eval "$(llm-proxy plugin run ibmbob extract --env)"

# Write the JSON to a file (mode 0600).
llm-proxy plugin run ibmbob extract -o ~/.cache/llm-proxy/bob-secrets.json
```

Output (JSON form):

```json
{
  "build_time_hmac_secret": "c102b927-013e-42e4-bc95-16125f35807a",
  "version": "1.0.4"
}
```

Re-run whenever you upgrade `bob`. If the version changes, the secret likely
changed too.

### Static API key

Minimal example — add a `plugin` block and a matching `backend` block:

```hcl
plugin "ibmbob" {
  source  = "github.com/thelonelyghost/llm-proxy-provider-ibmbob"
  version = "~> 1.0"
}

backend "bob" {
  type = "ibmbob"

  # A JWT or opaque key targets the modern backend and requires signing.
  api_key     = env("BOBSHELL_API_KEY")
  hmac_secret = env("BOB_HMAC_SECRET")
  user_agent  = "bob-shell/2.0.0"

  models = ["premium"]
}
```

### Browser SSO

Omit `api_key`. Run login once, then start the proxy:

```sh
llm-proxy plugin run ibmbob login
llm-proxy serve --config config.hcl
```

```hcl
plugin "ibmbob" {
  source  = "github.com/thelonelyghost/llm-proxy-provider-ibmbob"
  version = "~> 1.0"
}

backend "bob" {
  type        = "ibmbob"
  hmac_secret = env("BOB_HMAC_SECRET")
  user_agent  = "bob-shell/2.0.0"
  models      = ["premium"]
}
```

### All HCL options

```hcl
backend "bob" {
  type = "ibmbob"

  # --- Authentication (one mode must be active) ---

  # Static key mode: set api_key.
  api_key = env("BOBSHELL_API_KEY")

  # Required for modern/JWT/opaque keys; also required in SSO mode.
  # Recover with: llm-proxy plugin run ibmbob extract
  hmac_secret = env("BOB_HMAC_SECRET")

  # --- Upstream host ---

  # Override auto-selected host. Useful for dev/staging environments.
  # api_base = "https://api.dev.bob.ibm.com"

  # Override the SSO token endpoint origin when it differs from api_base.
  # sso_auth_base = "https://auth.bob.ibm.com"

  # Override the browser-facing login page URL for non-standard Bob deployments.
  # Defaults are derived from the api_base host:
  #   api.dev.bob.ibm.com     → https://public-dev.bob.ibm.com/login
  #   api.qa-test.bob.ibm.com → https://qa.bob.ibm.com/login
  #   api.us-east.bob.ibm.com → https://bob.ibm.com/login (default)
  # sso_login_base = "https://bob.ibm.com/login"

  # --- Identity ---

  # Pin instance and team ids to bypass the /admin/v1/profile derivation.
  # When unset, the first instance and first team from the profile are used.
  # instance_id = "00000000-0000-0000-0000-000000000000"
  # team_id     = "00000000-0000-0000-0000-000000000000"

  # --- Transport ---

  # User-Agent sent upstream. Defaults to "bob-shell/2.0.0".
  user_agent = "bob-shell/2.0.0"

  # Per-request timeout. Default 300s.
  request_timeout = "300s"

  # Retry settings. Exponential backoff: retry_delay * 2^attempt.
  max_retries = 6   # default 6
  retry_delay = "1s" # default 1s

  # --- Model allow-list ---

  # Models this backend instance exposes. If empty, all upstream models
  # are permitted and the upstream catalogue is queried for /v1/models.
  models = ["premium"]
}
```

---

## Authentication

### Login (SSO flow)

For operators who authenticate through IBM Bob's web portal rather than
holding a static API key:

```sh
# Basic usage: prints the login URL, waits for browser redirect.
llm-proxy plugin run ibmbob login

# Open the URL automatically in the default browser.
llm-proxy plugin run ibmbob login --browser

# Override the backend name used to derive the token file path.
llm-proxy plugin run ibmbob login --name mybackend

# Write the token to an explicit path instead of the default cache location.
llm-proxy plugin run ibmbob login --token-path /run/secrets/bob-token.json
```

The token file is written with mode 0600 to:

| Platform | Default path |
|----------|-------------|
| Linux    | `~/.cache/llm-proxy/ibmbob_<name>_token.json` |
| macOS    | `~/.cache/llm-proxy/ibmbob_<name>_token.json` |
| Windows  | `%LocalAppData%\llm-proxy\ibmbob_<name>_token.json` |

where `<name>` is the `backend` block label in your config (default: `bob`).

**Automatic token refresh:** The sidecar refreshes an expiring token
automatically on the next request, using the `refresh_token` stored
alongside the access token (5-minute pre-emptive window). No restart is
required.

**Force credential reload:** POST to the management endpoint:

```sh
curl -s -X POST http://127.0.0.1:<plugin-port>/management/reload
```

Or, if you know the sidecar's port (shown in the proxy log on startup), the
proxy itself forwards `SIGHUP` to the sidecar:

```sh
kill -HUP <llm-proxy-pid>
```

### Logout

Removes the SSO token file written by `login`. Safe to run when no
credentials are present (exits 0 silently).

```sh
# Remove credentials for the default backend name ("bob").
llm-proxy plugin run ibmbob logout

# Remove credentials for a named backend.
llm-proxy plugin run ibmbob logout --name mybackend

# Remove a token file at an explicit path.
llm-proxy plugin run ibmbob logout --token-path /run/secrets/bob-token.json
```

```text
Usage: logout [flags]

Flags:
      --name <string>      Backend name used to locate the default token file. (default: from config, or "bob")
      --token-path <file>  Path of the token file to remove.
```

---

## Available models

List the model IDs available to your configured credentials without starting
the proxy:

```sh
llm-proxy plugin run ibmbob list-models
```

This queries the IBM Bob model catalogue directly and prints one model ID per
line to stdout. The output is **not** filtered by the `models` allow-list in
your HCL config — use it to discover which IDs to include in that list, or
to verify that credentials are working.

```text
Usage: list-models [flags]

Flags:
      --api-base <url>     IBM Bob API base URL (overrides IBMBOB_API_BASE).
      --instance-id <id>   IBM Bob instance ID (overrides config).
      --team-id <id>       IBM Bob team ID (overrides config).
```

Example:

```sh
# Discover available model IDs.
llm-proxy plugin run ibmbob list-models
# Output:
# premium
# standard
```

---

## Tooling subcommands

All tools are invoked through `llm-proxy plugin run ibmbob <tool>`, with any
tool-specific arguments or flags passed directly after the tool name, e.g.
`llm-proxy plugin run ibmbob extract --env`.

See [Authentication](#authentication) for the `login` and `logout` tools
and [Available models](#available-models) for `list-models`.

### `extract`

Recovers the `BUILD_TIME_HMAC_SECRET` and `bob` version from an installed
`bob` CLI bundle.

```text
Usage: extract [path] [flags]

Arguments:
  path   Path to the bob binary or bundle. Defaults to `bob` on $PATH.

Flags:
  -o, --output <file>   Write JSON to this file (mode 0600) instead of stdout.
      --env             Emit shell `export` lines instead of JSON:
                          export BOB_VERSION="1.0.4"
                          export BOB_HMAC_SECRET="c102b927-..."
```

Examples:

```sh
# JSON to stdout.
llm-proxy plugin run ibmbob extract

# Shell-sourceable exports.
eval "$(llm-proxy plugin run ibmbob extract --env)"

# Write to a file.
llm-proxy plugin run ibmbob extract -o ~/.cache/llm-proxy/bob-secrets.json

# Specific binary.
llm-proxy plugin run ibmbob extract /usr/local/bin/bob
```

---

## Environment variables

When the sidecar binary is launched directly (e.g. during development or
in a container), it reads configuration from these environment variables.
Under normal operation llm-proxy sets only `LLM_PROXY_PLUGIN_PORT`; the
rest are for direct invocations or testing.

| Variable | Description | Default |
|----------|-------------|---------|
| `LLM_PROXY_PLUGIN_PORT` | TCP port the sidecar binds on. Set by llm-proxy. | `9001` |
| `IBMBOB_NAME` | Backend routing prefix / token file name component. | `bob` |
| `IBMBOB_API_KEY` | Static IBM Bob API key. Omit for SSO mode. | _(none)_ |
| `IBMBOB_HMAC_SECRET` | `BUILD_TIME_HMAC_SECRET` for request signing. | _(none)_ |
| `IBMBOB_API_BASE` | Upstream host override. | auto-derived from key |
| `IBMBOB_INSTANCE_ID` | Pin the IBM Bob instance id. | _(profile-derived)_ |
| `IBMBOB_TEAM_ID` | Pin the IBM Bob team id. | _(profile-derived)_ |
| `IBMBOB_USER_AGENT` | `User-Agent` header sent upstream. | `Bob-Shell/2.0.0` |
| `IBMBOB_MODELS` | Comma-separated allow-list of model ids. | _(all allowed)_ |
| `IBMBOB_TOKEN_PATH` | On-disk SSO token file path. | `<cache-dir>/ibmbob_<name>_token.json` |
| `IBMBOB_SSO_AUTH_BASE` | SSO token endpoint origin override. | _(derived from api_base)_ |
| `IBMBOB_SSO_LOGIN_BASE` | Browser-facing login page URL override. | _(derived from api_base host)_ |
| `LLM_PROXY_CACHE_DIR` | Cache directory override (shared with llm-proxy). | OS default |

---

## Upstream routing

API key shape determines how requests are authenticated.

| Key shape | Host | Auth header | HMAC signed |
|-----------|------|-------------|-------------|
| Parses as a JWT | `api.us-east.bob.ibm.com` | `Bearer …` | yes |
| Anything else (e.g. `bob_prod_…`) | `api.us-east.bob.ibm.com` | `Apikey …` | yes |
| SSO mode (no `api_key`) | `api.us-east.bob.ibm.com` | `Bearer <token>` | yes |

Legacy `sk-`/`pk-` prefixed keys are **not supported** and are rejected at
startup with a clear error message.

`api_base` overrides host selection unconditionally.

### Endpoints forwarded

| llm-proxy endpoint | Upstream path |
|--------------------|--------------|
| `POST /v1/chat/completions` | `/inference/v1/chat/completions` |
| `POST /v1/responses` | `/inference/v1/chat/completions` (translated) |
| `POST /v1/embeddings` | `/embeddings` |
| `POST /v1/completions` | _returns 501 — not supported_ |
| `GET /v1/models` | `/inference/v1/model/info` |
| `POST /v1/chat/completions` | `/inference/v1/chat/completions` |
| `POST /v1/responses` | `/inference/v1/chat/completions` (translated) |
| `POST /v1/embeddings` | `/embeddings` |
| `POST /v1/completions` | _returns 501 — not supported_ |
| `GET /v1/models` | `/inference/v1/model/info` |

### Request signing

When targeting the modern backend, every request carries:

| Header | Value |
|--------|-------|
| `x-request-timestamp` | `YYYY-MM-DDTHH:MM:SS.mmmZ` (millisecond UTC) |
| `x-request-signature` | HMAC-SHA256 hex of `METHOD\nPATH\nTIMESTAMP\nSHA256(body)` |

---

## Retry and identity behaviour

**Retry:** The sidecar retries up to `max_retries` times with exponential
backoff (`retry_delay × 2^attempt`) on HTTP 5xx, 408, 429, and on non-5xx
responses whose body contains a known transient marker string
(`Error getting user_id from apikey`, `All connection attempts failed`).
Streaming responses are not retried after the first byte arrives.

**Identity caching:** For modern-backend keys and SSO mode, the sidecar
calls `GET /admin/v1/profile` once on first use and caches the resolved
`(instance_id, team_id)` pair for 30 minutes. Setting both `instance_id`
and `team_id` in HCL skips the profile call entirely.

---

## Building and releasing

Archives for all supported platforms are expected at:

```
https://github.com/thelonelyghost/llm-proxy-provider-ibmbob/releases/download/v<version>/
  llm-proxy-provider-ibmbob_<version>_<os>_<arch>.tar.gz
```

Each archive must contain:

```
llm-proxy-provider-ibmbob              ← the sidecar binary (executable bit set)
llm-proxy-provider-ibmbob.manifest.json
```

The manifest file is at `manifest/llm-proxy-provider-ibmbob.manifest.json`
in this repository. The `version` field in the manifest must match the
release tag (`v<version>` → `<version>`).

To tag the current commit and build archives for all supported platforms:

```sh
task release
```

This tags the commit with the version from the manifest and writes per-platform
`.tar.gz` archives to `dist/`.

---

## Contributing

### Unit tests

The unit test suite runs entirely in-process against fake upstreams and
requires no credentials:

```sh
task test          # run tests with race detector and coverage report
task test:cover    # same, but fail if coverage drops below 80 %
```

### End-to-end testing

`scripts/e2e-test.sh` drives a full round-trip against the real IBM Bob
upstream — building the plugin from source, sideloading it into a throwaway
cache directory, starting `llm-proxy`, and exercising the HTTP surface.

#### <a id="e2e-prerequisites"></a>Prerequisites

- `llm-proxy` on `$PATH`.
- `task` on `$PATH` (or `go` as a fallback for building the plugin binary).
- `curl` and `jq` on `$PATH`.
- Active IBM Bob credentials (API key or a browser SSO session).
- For request signing: `bob` CLI installed locally (used by the `extract`
  subcommand to recover `BOB_HMAC_SECRET`).

#### <a id="isolation-model"></a>Isolation model

Every invocation of the script creates a PID-scoped temp directory and
points all three llm-proxy path env vars at it:

| Env var | Value |
|---------|-------|
| `LLM_PROXY_CONFIG` | `dev/llm-proxy.hcl` (committed to this repo) |
| `LLM_PROXY_CONFIG_DIR` | `$TMPDIR/llm-proxy-e2e-<pid>/config` |
| `LLM_PROXY_CACHE_DIR` | `$TMPDIR/llm-proxy-e2e-<pid>/cache` |

The plugin binary is sideloaded from `bin/` into the temp cache dir under
the expected plugin cache path, so `llm-proxy serve` never downloads
anything from the network.  The temp tree is removed unconditionally when
the script exits — on success, on error, or on Ctrl-C — via a `trap cleanup
EXIT` handler.

#### <a id="credential-setup"></a>Credential setup

Obtain the HMAC secret from your local `bob` install once and export it
into your shell:

```sh
eval "$(scripts/e2e-test.sh extract)"
# exports BOB_HMAC_SECRET and BOB_VERSION
```

Then set your API key if using static-key mode:

```sh
export IBMBOB_API_KEY="<your-key>"
```

For SSO mode, omit `IBMBOB_API_KEY` and run the login flow instead (see
[Authentication modes](#e2e-authentication-modes) below).

Optionally pin the instance and team IDs to skip the
`/admin/v1/profile` network call on every test run:

```sh
export IBMBOB_INSTANCE_ID="<uuid>"
export IBMBOB_TEAM_ID="<uuid>"
```

#### <a id="subcommands"></a>Subcommands

```
scripts/e2e-test.sh [serve|login|extract|models|smoke]
```

| Subcommand | What it does |
|------------|--------------|
| `serve` *(default)* | Build → sideload → start `llm-proxy` in the **foreground**. Ctrl-C to stop. Proxy listens on `127.0.0.1:14980`. |
| `login` | Build → sideload → run the IBM Bob browser SSO flow, writing the token into the isolated cache dir. Run once before `serve` in SSO mode. |
| `extract` | Print `BOB_HMAC_SECRET` and `BOB_VERSION` as shell `export` statements (no proxy started). Pipe through `eval` to load them into the current shell. |
| `models` | Build → sideload → start proxy in background → `GET /v1/models` → stop. Quick connectivity check. |
| `smoke` | Build → sideload → start proxy in background → `POST /v1/chat/completions` with model `bob/premium` → assert ≥ 1 choice → stop. |

The `E2E_PORT` (default `14980`), `E2E_LOG_LEVEL` (default `info`), and
`E2E_MODELS` (default `premium`) environment variables customise behaviour
without editing any files.

#### <a id="e2e-authentication-modes"></a>Authentication modes

**Modern API key** (JWT or `bob_prod_…` opaque key) — HMAC secret required:

```sh
eval "$(scripts/e2e-test.sh extract)"
export IBMBOB_API_KEY="<jwt-or-opaque-key>"
scripts/e2e-test.sh smoke
```

**Browser SSO** — no API key; HMAC secret and a prior login required:

```sh
eval "$(scripts/e2e-test.sh extract)"
scripts/e2e-test.sh login    # opens browser, writes token to isolated cache
scripts/e2e-test.sh smoke
```

> The `dev/llm-proxy.hcl` config file used by the script treats an unset
> `IBMBOB_API_KEY` as an empty string, which activates SSO mode in the
> plugin automatically — no config file edits needed to switch modes.
