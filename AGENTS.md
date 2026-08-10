# AI Agent Directives

This file contains standing instructions for AI coding agents working in this
repository.

---

## Definition of done

**A change is not complete until `task check` passes without errors.**

- Run `task check` after every set of edits and fix any failures before declaring the work done.
- Do not reduce the scope or strictness of `task check` (e.g. removing lint rules, lowering the coverage threshold, skipping steps) without explicit human consent.

---

## e2e script maintenance

**Keep `scripts/e2e-test.sh` in sync with every plugin tool exposed by the
binary.**

The script is the operator's primary manual verification surface. Whenever a
tool is added to or removed from the plugin (i.e. any change to the
`--tool <name>` dispatch in `internal/tool/tool.go` **and** the
`tools` array in `manifest/llm-proxy-provider-ibmbob.manifest.json`), apply
the following changes to `scripts/e2e-test.sh` in the same commit:

1. **Add/remove the subcommand name** from the `USAGE` comment block at the
   top of the file (the `[serve|login|…]` line and the per-subcommand
   description paragraph).
2. **Add/remove the `cmd_<name>()` shell function** that invokes the tool via
   `llm-proxy plugin run --config "${DEV_CONFIG}" ibmbob <tool-name>`. Mirror
   the style of existing functions: call `init_dirs`, `build_plugin`,
   `sideload_plugin`, log intent, run the tool, log completion.
3. **Add/remove the dispatch `case` branch** at the bottom of the file.
4. **Update the fallback `echo "Usage: …"` line** in the `*)` case to list
   the current set of subcommands.

Tools that start the proxy themselves (e.g. `serve`, `models`, `smoke`) are
different from standalone tool subcommands. When adding a standalone tool,
use `budget` or `list-models` as the template — no proxy is started, the tool
is invoked directly, and the function exits after printing output.

The script also supports an **`E2E_CREDS_DIR`** environment variable. When
set, credential files (token JSON) and the sideloaded plugin binary are kept
under `$E2E_CREDS_DIR/{config,cache}` and are **not** deleted on exit, so a
single `login` run persists for the whole session. The `cleanup` trap only
ever removes the ephemeral `E2E_TMP` scratch directory, never `E2E_CREDS_DIR`.
Do not change this behaviour when adding new subcommands.

---

## Changelog maintenance

**Maintain `CHANGELOG.md` for every end-user facing change.**

- All changes go under `## [Unreleased]` until a version tag is cut.
- Use Keep a Changelog subsection headings: `Added`, `Changed`, `Deprecated`,
  `Removed`, `Fixed`, `Security`.
- One bullet per feature/fix, one line. State what changed and what it means to
  the operator; omit implementation detail.
- **Before writing or keeping any bullet, apply this litmus test:**
  *"Could an operator observe or act on this without reading the source code?"*
  If no, drop it.
  - ✅ **Keep** (operator-observable): exposed endpoints, HTTP status codes returned,
    config keys / env vars, CLI flags, error messages, default values that affect
    behaviour, headers injected into requests the operator can inspect.
  - ❌ **Drop** (implementation detail): internal function calls, cache TTLs,
    upstream URL paths chosen by the code, internal header-formatting schemes,
    retry heuristics based on response body content, internal protocol negotiation,
    plugin manifest fields, or any other mechanism the operator never touches.
- **Breaking changes** get `**BREAKING:**` in the bullet and a `### Breaking Changes`
  summary at the top of the version section.
- Internal-only changes (refactors, tests, CI, doc-only) do **not** need an entry.
- On release: move `[Unreleased]` entries into a dated version section and update
  the comparison links.
