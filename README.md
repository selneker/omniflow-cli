# PR.SOCIAL CLI

A personal, local-first Rust automation engine.
Target platforms: Linux and Android Termux.

## Workspace layout

| Crate | Role |
| --- | --- |
| `crates/contracts` (`prsocial-contracts`) | Frozen Core/Runtime boundary: the single `Runtime` trait, typed HTTP/extract/browser/artifact/session DTOs, `ExecContext`, network policy, redacted secrets. |
| `crates/core` (`prsocial-core`) | Durable SQLite store, immutable workflow versions, typed workflow steps, templates and Core-side secret expansion, queue/idempotency, scheduler, single-worker execution engine, fencing, crash recovery, artifacts, accounts and opaque session snapshots, diagnostics data. |
| `crates/cli` (`prsocial-cli`, binary `prsocial`) | Clap-based command front end and composition root over Core. |
| `crates/runtime` (owned by Runtime team) | Concrete HTTP/browser/extract/artifact runtime implementing `prsocial_contracts::Runtime`. Not edited by Core Engine. |

Core never depends on HTTP or browser libraries. Runtime implementations never
see SQLite, task state, retries, or persistence handles: they only receive
typed requests plus an `ExecContext` (deadline, narrowed network policy,
artifact policy, limits, opaque cancellation probe).

## Quick start

```sh
nice -n 10 cargo test --workspace -- --test-threads=1
nice -n 10 cargo build --release -p prsocial-cli
```

`prsocial run --due` requires the concrete `Runtime` from `crates/runtime`. Until
that crate is linked, `crates/cli/src/runtime.rs::production_runtime()` returns
`None` and the CLI fails closed with `runtime unavailable` without claiming any
tasks. Every other command works without a runtime. To wire the real runtime,
return `Some(Box::new(...))` from `production_runtime()`; `main.rs` already
passes it to `execute`.

State is stored under `$PRSOCIAL_STATE_DIR`, else
`$XDG_DATA_HOME/prsocial`, else `~/.local/share/prsocial`. Override per command
with `--state-dir PATH`.

## Workflow JSON

Workflows are validated and immutable once stored. `prsocial workflow add FILE`
creates version 1; `prsocial workflow update FILE` appends a new version without
changing older versions. Tasks always pin the workflow version they were
enqueued against.

```json
{
  "name": "example",
  "network": {
    "schemes": ["https"],
    "allowed_hosts": [{"host": "example.com", "include_subdomains": true}],
    "allowed_ports": [443]
  },
  "steps": [
    {
      "id": "fetch",
      "type": "http",
      "method": "get",
      "url": "https://example.com/{{input.slug}}",
      "variables": {"auth": "Bearer {{secret:API_TOKEN}}"},
      "headers": {"Authorization": "{{vars.auth}}"},
      "body": null
    },
    {
      "id": "parse",
      "type": "extract",
      "source_step": "fetch",
      "rules": [{"name": "headline", "selector": "h1"}]
    },
    {
      "id": "check",
      "type": "assert",
      "actual": "{{steps.parse.first.headline}}",
      "contains": "Hello"
    },
    {
      "id": "visit",
      "type": "browser",
      "url": "https://example.com/{{input.slug}}",
      "screenshot": true,
      "actions": [
        {"type": "wait", "target": {"type": "selector", "selector": "#app"}, "condition": "visible", "timeout_ms": 5000},
        {"type": "click", "selector": "#open-form"},
        {"type": "fill", "selector": "#token", "value": "{{secret:API_TOKEN}}"},
        {"type": "press", "key": "Enter", "selector": "#token"},
        {
          "type": "extract",
          "rules": [
            {"name": "headline", "selector": "h1", "mode": "text"},
            {"name": "link", "selector": "a.next", "mode": "attribute", "attribute": "href"}
          ]
        }
      ]
    },
    {
      "id": "pause",
      "type": "sleep",
      "millis": 500
    }
  ]
}
```

Step types:

- `http`: `method` (`get`, `head`, `post`, `put`, `patch`, `delete`), `url`,
  optional `headers` and `body`.
- `extract`: `source_step` (an earlier HTTP step) and named `rules` with
  selectors.
- `assert`: exactly one of `equals`, `contains`, or `not_empty: true`.
- `browser`: `url`, optional `screenshot`, and optional ordered `actions`.
  Browser steps are always classified as side-effecting because navigation and
  interactive actions can carry a live session. Definitions without `actions`
  remain valid and serialize without an `actions` field.
- `sleep`: `millis` (maximum 60000).

### Browser step actions

A browser step opens one `BrowserSession`, navigates to `url`, then executes
`actions` in declared order before taking an optional screenshot or snapshot and
closing the session. The first failing action stops the remaining actions and
Core still runs `browser_close` cleanup. Selectors and fill values are rendered
with the same templates as other steps.

- `click`: `selector`.
- `fill`: `selector`, `value`. The rendered value is passed to Runtime as a
  `SecretString` and is never logged or persisted by Core.
- `press`: `key`, optional `modifiers` (`alt`, `control`, `meta`, `shift`),
  optional `selector`.
- `wait`: `target`, `condition`, optional `timeout_ms`.
  - Wait targets are `{"type": "selector", "selector": "..."}` or
    `{"type": "navigation"}`. Unknown target fields are rejected.
  - Selector targets support `attached`, `visible`, `hidden`, and `detached`
    conditions. The navigation target requires `navigation_complete`.
  - A wait result of `satisfied: false` fails the step as a non-retryable
    browser side-effect failure.
- `extract`: `rules`, each with `name`, `selector`, optional `mode`, and
  optional `attribute`. Rule names must be identifiers and unique within the
  browser step.
  - Modes are `text` (default), `html`, `value`, and `attribute`. Attribute
    mode requires a non-empty `attribute`; other modes reject it.

Extraction results are added to the browser step output as
`extract.values` (rule name to all extracted values) and `extract.first` (rule
name to the first value, or an empty string when no value was returned). Later
steps can reference them with templates such as
`{{steps.visit.extract.first.headline}}` or
`{{steps.visit.extract.values.link.0}}`. Extracted content stays in the
in-memory template context of the execution and is subject to Runtime extraction
result-count and value-size limits; it is not written to SQLite, logs, or
artifacts.

Every step may define explicit `variables` rendered before the step runs.
Placeholders are `{{input.path}}`, `{{vars.name}}`, `{{steps.id.path}}`
(including array indexes), and `{{secret:NAME}}`. Secrets resolve in Core from
`PRSOCIAL_SECRET_<NAME>` (or an injected `SecretProvider` in embedding/tests) and
are handed to Runtime wrapped in redacted `SecretString`/`SecretBytes`. Template
errors name only the missing placeholder, never a resolved value. Workflow JSON
never contains resolved secrets, and rendered values are not persisted.

Validation rejects unknown fields, including trusted network fields inside a
workflow. Workflow `network` constraints can only narrow trusted configuration;
they can never enable public defaults, private addresses, extra redirects, or a
larger response limit.

Read-only steps are HTTP `GET`/`HEAD`, extract, assert, and sleep. All database
mutations and all browser steps (navigation and actions) are side-effecting.
Automatic retries are limited to retryable Runtime transport/protocol/internal
failures *before* a side effect starts; once a browser step has opened a session
and started side effects, including failures in a later action, unfulfilled wait,
cancellation, or deadline, automatic retry is disabled. Manual retry is an
explicit operator action and always creates a fresh execution ID.

## CLI reference

Global: `prsocial [--state-dir PATH] <COMMAND>`.

```text
workflow add FILE | update FILE | list [--json]
workflow show NAME [--version N] [--json]
workflow versions NAME [--json]

enqueue WORKFLOW [--version N] [--input FILE | --input-json JSON]
        [--at UNIX_MS] [--max-attempts N] [--timeout-ms N]
        [--account NAME] [--persist-session] [--idempotency-key KEY] [--json]

run --due [--limit N] [--json]

task list [--status STATUS] [--limit N] [--json]
task show ID [--json]
task cancel ID
task retry ID

account create NAME [--persist-session]
account list [--json]
account show NAME [--json]
account set-persist NAME true|false
account clear-snapshot NAME

connector set NAME FILE
connector get NAME [--json]
connector list [--json]

network show [--json]
network set FILE
network reset [--json]

logs [--limit N] [--json]
stats [--json]
doctor [--json]            (alias: diagnose)
```

Examples:

```sh
prsocial workflow add workflow.json
prsocial network set trusted-network.json
prsocial account create alice --persist-session
prsocial enqueue example --input-json '{"slug":"hello"}' \
  --account alice --persist-session --idempotency-key job-1
prsocial run --due --limit 1 --json
prsocial task show <task-id>
prsocial logs --limit 20
prsocial doctor --json
```

`doctor` reports SQLite integrity, schema version, worker lock availability,
whether a Runtime is linked, state paths, and aggregate statistics without
printing snapshot bytes or secret values. `logs` lists execution attempts with
redacted/truncated error text. `task show` includes execution history and
artifact metadata only; it never prints session snapshot contents.

## Security and execution semantics

- **Network policy:** `NetworkPolicy::default()` is deny-all: no schemes, hosts,
  ports, public default, or private addresses. Trusted configuration comes only
  from `CoreConfig`, the persisted `network set` command, or
  `TrustedNetworkConfig`. Workflow JSON uses `WorkflowNetworkConstraints`, which
  rejects trusted fields and is merged by strict narrowing. Empty host rules
  never silently allow arbitrary destinations unless trusted configuration
  explicitly enabled `default_allow_public`; private-address blocking and
  resolved-IP checks remain mandatory in Runtime.
- **Runtime boundary:** one object-safe `Runtime` trait: `http`, `extract`,
  `browser_capabilities`, `browser_open`, `browser_navigate`, `browser_click`,
  `browser_fill`, `browser_press`, `browser_wait_for`, `browser_extract`,
  `browser_screenshot`, `browser_snapshot`, `browser_close`. The interactive
  Browser methods default to `Unsupported` in the trait; Core calls them
  directly and does not gate workflows on `browser_capabilities`.
  Browser capability enforcement is fail-closed and per scheme: the legacy
  `network_policy_enforced` alias equals `http.destination &&
  https.origin_destination`; `https.connect_authority` only authorizes CONNECT
  tunnel endpoints and never implies HTTPS/WSS `origin_destination`, which
  covers logical HTTPS and WSS origin requests; response-size covers decoded
  HTTP response bodies per response, not WebSocket messages or frames, and
  redirect-limit covers HTTP redirect chains, not WebSocket exchanges. The
  HTTP/WS fields likewise exclude WebSocket traffic from response-size and
  redirect-limit guarantees. Opaque CONNECT does not expose encrypted payloads.
  Response-size and redirect-limit flags are independent, partial guarantees
  never imply broader ones, `BrowserCapabilities::try_new` derives the legacy
  alias, and `validate` rejects inconsistent declarations.
  `ExecContext` carries one monotonic deadline shared across steps, the
  narrowed network policy, and a cancellation probe. Cancellation takes
  precedence over deadline.
- **SQLite:** schema migrations are versioned (`schema_migrations`, currently
  version 1) with WAL mode, foreign keys, busy timeout, and private file modes
  (state/artifact directories `0700`; DB, sidecars, and worker lock `0600` on
  Unix). Symlinked artifact, database, or lock paths are rejected.
- **Queue and scheduler:** tasks store pinned workflow version, input JSON,
  status, attempt counters, schedule time, timeout, optional account/session
  flag, and unique optional idempotency key. `run --due` claims tasks whose
  `scheduled_at_ms <= now` in schedule order. Replaying an idempotency key
  returns the original task without duplicating work.
- **Single worker:** an exclusive local file lock guards execution. The lock is
  acquired before recovery; a contender fails with `LockBusy` and never mutates
  a live worker's tasks.
- **Recovery:** any task still `running` when the worker lock is reacquired is
  marked `Interrupted` (terminal, never auto-retried). `task retry` requeues it
  explicitly and the next claim allocates a new execution ID.
- **Fencing:** every execution transition, side-effect marker, artifact record,
  and snapshot save verifies the task is still `running` with the current
  execution ID. Stale executions cannot mutate state.
- **Cancellation and deadlines:** queued tasks cancel immediately; running tasks
  observe cancellation through the probe (and a committed cancellation overrides
  a simultaneous success/failure finalization). Deadlines use a single monotonic
  `Instant`; `sleep` checks both cancellation and remaining deadline.
- **Artifacts:** Core creates a unique `0700` directory per execution under the
  state directory. Runtime returns only `ArtifactRef` metadata. Core validates
  single-component file names (no traversal/separators/backslashes/NUL), regular
  files (no symlinks), canonical parent directory, reported size vs actual size,
  per-file limit 8 MiB, 32 files and 32 MiB total per execution, and records
  metadata in SQLite. Responses/bodies are not treated as artifacts.
- **Session snapshots:** opaque, non-serializable, redacted in Debug, maximum
  4 MiB enforced at creation, save, and load. Only browser tasks with
  `persist_session` and an account load/save snapshots; Core never inspects
  contents. Snapshot saves are execution-fenced.
- **Secrets:** `SecretString`, `SecretBytes`, HTTP headers, browser fill values,
  and HTTP request and response Debug output redact values. Secrets are only
  expanded in Core at the final Runtime call site, including browser action
  selectors and fill values, and are never written to SQLite, artifacts, logs,
  diagnostics, or CLI workflow output. Browser extraction output is also kept
  out of persistence.

## Testing

The test suite covers contract invariants, frozen runtime trait object safety,
network narrowing and default-deny behavior, workflow immutability and
validation, browser step action schema and wait-target validation, ordered
browser actions, secret redaction in browser fill values, browser extraction
mapping and limits, unsupported browser operations, intermediate browser action
failure and session cleanup, browser cancellation and deadline handling, browser
side-effect retry rules and network-policy forwarding, template and secret
redaction, secret non-persistence in Core state files, SQLite
migration/reopen and file modes, symlink rejection, queue order and idempotency,
worker locking, crash recovery, manual retry with fresh execution IDs, execution
fencing, side effect retry rules, artifact confinement/limits, session snapshot
persistence and size limits, mock Runtime integration, and CLI end-to-end
commands.

```sh
nice -n 10 cargo test --workspace -- --test-threads=1
nice -n 10 cargo build --release
```

Physical Android/Termux validation is still pending real hardware. The real
`crates/runtime` implementation is still pending the Runtime team; until it is
linked, execution paths are validated with the in-repo mock `Runtime` and
`prsocial run --due` fails closed with an explicit runtime-unavailable error.
The concrete Runtime must implement the interactive browser methods
(`browser_click`, `browser_fill`, `browser_press`, `browser_wait_for`,
`browser_extract`) with the documented contract semantics; until then those
actions fail closed with `RuntimeError::Unsupported`.
