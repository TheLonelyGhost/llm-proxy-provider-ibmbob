# llm-proxy configuration for isolated end-to-end testing of the ibmbob plugin.
#
# This file is used exclusively by scripts/e2e-test.sh. It references no
# global paths; every secret is read from environment variables that the
# script sets before starting the proxy.
#
# Authentication modes (set exactly one):
#
#   API key (modern JWT or opaque key):
#     IBMBOB_API_KEY=<jwt-or-bob_prod_…>
#
#   Browser SSO (no API key):
#     (run `scripts/e2e-test.sh login` first to populate the token file)
#
# Optional performance tuning:
#   IBMBOB_INSTANCE_ID=<uuid>  – skip the /admin/v1/profile round-trip
#   IBMBOB_TEAM_ID=<uuid>      – (both must be set together)

server {
  address = "127.0.0.1"
  port    = 14980

  # Debug body logging.  Flip to true when actively diagnosing wire-level
  # issues; keep false otherwise (bodies contain credentials and PII).
  log_bodies = false
}

plugin "ibmbob" {
  # Resolved from the local build output by scripts/e2e-test.sh – no network
  # fetch required.  The script sideloads bin/ into a temporary cache dir and
  # sets LLM_PROXY_CACHE_DIR before starting the proxy.
  source  = "github.com/thelonelyghost/llm-proxy-provider-ibmbob"
  version = "0.1.0"
}

backend "bob" {
  type = "ibmbob"

  # api_key is optional: omit (or leave the env var unset) for SSO mode.
  # Accepts a JWT or opaque key (e.g. bob_prod_…). Legacy sk-/pk- keys
  # are not supported and will be rejected at startup.
  api_key = env("IBMBOB_API_KEY")

  # Uncomment to pin identity and skip the /admin/v1/profile network call.
  # instance_id = env("IBMBOB_INSTANCE_ID")
  # team_id     = env("IBMBOB_TEAM_ID")

  request_timeout = "300s"
  max_retries     = 3
  retry_delay     = "500ms"

  # Narrow the allow-list to the models you actually want to exercise.
  # An empty list (remove the attribute entirely) queries the upstream
  # catalogue on every /v1/models call instead.
  models = ["premium", "premium-shell", "premium-ide"]
}
