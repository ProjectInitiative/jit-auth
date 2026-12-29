# jit-auth — Rust rewrite specification

Status: draft (Spec & Architecture worker). Ground truth: the shell/Python reference
in `~/dotfiles/packages/jit-auth/` (`jit-auth-run`, `jit-auth-broker`, `auth.sh.in`,
`jit-auth-ls`, `frontend.sh.in`, `default.nix`, `test.sh`) and
`~/dotfiles/modules/home/security/bitwarden/{default.nix,README.md}`.

## 1. Goals and non-goals

### Goals

- **One static-ish Rust binary** `jit-auth` replacing the four shell/Python pieces:
  `auth` composer, `jit-auth-run` session driver, `jit-auth-broker` (Python) fd broker,
  and `jit-auth-ls` introspection.
- **Zero persistent credentials**: secrets exist only in anonymous `memfd`s owned by
  per-slot broker child processes for the lifetime of one session shell; nothing named
  ever holds secret bytes.
- **No async runtime**: synchronous `std::os::unix::net::UnixListener`/`UnixStream` plus
  blocking `reqwest` (`rustls-tls`, `json`). Binary size and simplicity over concurrency;
  the broker serves one tiny request per wrapped invocation and the HTTP backend runs
  at most a handful of requests per session.
- **Typed TOML config** (`config.toml`) replaces `auth-fragments/*.sh`, the
  `jit_auth_register` string grammar, and `eval "$static_env"`.
- **Backend parity**:
  - Bitwarden via the existing `bw` CLI (shelling out — no library reimplementation).
  - OpenBao via **direct HTTP** (`reqwest` blocking) instead of the `bao` CLI: `X-Vault-Token`
    header, optional `X-Vault-Namespace`, KV v1/v2 reads without the
    `sys/internal/ui/mounts` preflight, KV v2 CAS writeback, and token self-revoke.
- **Decoupled FIDO2 keyring**: invoke the external helper command
  (`fido2-keyring-get <entry>`, default bin `fido2-keyring-get`) exactly once per
  credential lookup; never link, embed, or fold `fido2-keyring` into this binary.
- **Test parity**: every one of the 33 assertions in the reference `test.sh` has a
  Rust unit or integration test (in-process fake OpenBao HTTP server + fake `bw`
  and `fido2-keyring-get` scripts).

### Non-goals

- Same-UID isolation. This is a **session capability boundary**, not a defense against
  hostile processes running as the same Unix UID (ptrace, `/proc`, injection defeat it).
  Preserves the reference posture: no on-disk credentials, no globally exported
  credentials, no accidental discovery by directory crawling, no cross-session reuse.
- Implementing the keyring (`passage`/`age`/FIDO2) — out of scope, external helper.
- Reimplementing `bw` or `bao` clients or the Bitwarden crypto.
- macOS/Windows support today (see §11 for the seam).
- One-shot helpers (`bw-grab`, `bw-run`, `rclone-load`, `argocd-login`,
  `helm-registry-login`) — those stay in `modules/home/security/bitwarden`.
- Nix packaging / flake / CI (later workers).

## 2. CLI surface

```
jit-auth run <app>... [--sync] [--config <path>]
jit-auth ls [--config <path>]
jit-auth serve --socket <path> --root-pid <pid> [--config-fd <n>]
jit-auth exec-client --socket <path> [--env VAR]... [--env-value VAR]... -- <cmd> [args...]
jit-auth dump --socket <path>
```

- **`run`** — compose the named apps from config, resolve slots/wrappers/bindings,
  authenticate required backends once, fetch each slot once, spawn one `serve` broker
  per slot, write session-local wrapper scripts into `<runtime>/bin`, spawn
  `$SHELL` (or `--shell <path>` for tests) with `PATH=<runtime>/bin:$PATH` and
  `JIT_AUTH_SESSION=<session-name>` exported; on exit run writebacks, kill brokers,
  remove runtime dir, revoke minted OpenBao token. `--sync` forces `bw sync` before
  fetching (maps to reference `JIT_AUTH_SYNC=1`). `--config` overrides config path.
  - `<app>-auth` thin aliases are installed as symlinks to `jit-auth` (or tiny wrappers);
    argv[0] basename ending in `-auth` is rewritten to `run <app>`.
  - Session name = app names joined with `-` (e.g. `bao-k8s`), deduplicated/idempotent
    when the same app is listed twice (reference behavior).
  - Errors match reference semantics: unknown app prints available app list and exits
    nonzero; duplicate slot across apps, duplicate wrapped command, slot reuse, missing
    `#field`, writeback on `bao-self` are all hard errors with the reference messages.
- **`ls`** — list configured apps (app, wrapped commands, credential env vars, source
  status `configured (...)` / `NOT CONFIGURED`), plus PATH-detected one-shot helpers.
  Prints identifiers only, never secret content. Notes when inside a session
  (`JIT_AUTH_SESSION` set).
- **`serve`** — internal broker subprocess: reads initial secret from `--config-fd`
  (default 3, as in reference), creates one `memfd_create("jit-auth-config", 0)`,
  writes the secret, serves `GET` over `--socket`, passing a fresh open-file
  description via `SCM_RIGHTS` to authorized descendants of `--root-pid`, exits on
  lifecycle-pipe EOF or `SHUTDOWN`.
- **`exec-client`** — internal wrapper target replacing the Python broker's `client`
  mode. Connects to `--socket`, sends `GET`, receives fd, marks inheritable, optionally
  materializes literal env values (`--env-value VAR`: read to EOF, strip trailing
  newlines, set `VAR=<value>`, seek back to 0) and fd-path env vars
  (`--env VAR`: set `VAR=/proc/self/fd/<fd>`), then `execvpe`s the command. Requires
  at least one `--env` or `--env-value`.
- **`dump`** — connects to `--socket`, sends `GET`, writes the memfd content to stdout
  (used by writeback; replaces `jit-auth-broker dump`).

## 3. Config schema (`config.toml`)

Replaces `auth-fragments/*.sh`, `jit_auth_register` argument strings, `frontend.sh.in`
placeholder substitution, and `eval "$static_env"`.

```toml
[session]
# optional: shell to spawn (default: $SHELL or /bin/sh); runtime_dir root defaults to $XDG_RUNTIME_DIR
# shell = "/bin/bash"
# runtime_dir = "/run/user/1000"

[backend.bitwarden]
appdata_dir = "/run/user/1000/bitwarden"   # BITWARDENCLI_APPDATA_DIR (tmpfs)
bw_bin = "bw"
keyring_enable = false
keyring_entry = "bitwarden/credentials"
keyring_get_bin = "fido2-keyring-get"

[backend.openbao]
addr = "https://bao.internal:8200"
namespace = ""                              # optional; omit/empty = no X-Vault-Namespace
keyring_enable = false
keyring_entry = "openbao/credentials"
keyring_get_bin = "fido2-keyring-get"
auth_mount = ""                             # default per mode: approle/userpass
revoke_on_exit = true

# Slots: source is "bitwarden" | "openbao" | "openbao_self"
[slots.k8s]
source = "bitwarden"
item = "<bw item id or name>"
writeback = false

[slots.rclone]
source = "openbao"
path = "k8s/data/rclone"
field = "config"
writeback = false

[slots.bao]
source = "openbao_self"
writeback = false            # rejected at validation if true

# Apps: compose any subset into one session
[apps.k8s]
slots = ["k8s"]
wrappers = { kubectl = "/nix/store/.../bin/kubectl", kubectx = "/nix/store/.../bin/kubectx", kubens = "/nix/store/.../bin/kubens", k9s = "/nix/store/.../bin/k9s", virtctl = "/nix/store/.../bin/virtctl" }
required_env = ["BAO_ADDR"]                 # fail-fast non-secret static env check
static_env = { BAO_ADDR = "https://bao.internal:8200" }   # typed, no eval; exported into session

[[apps.k8s.bindings]]
cmd = "kubectl"
var = "KUBECONFIG"
slot = "k8s"
mode = "fd"                 # "fd" -> /proc/self/fd/N ; "value" -> literal content

[[apps.bao.bindings]]
cmd = "bao"
var = "BAO_TOKEN"
slot = "bao"
mode = "value"

[apps.rclone]
slots = ["rclone"]
wrappers = { rclone = "/nix/store/.../bin/rclone" }
bindings = [{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "fd" }]
```

Validation rules (mirroring reference):
- Every binding references a slot declared by the app; all bindings for one command must
  reference the **same** slot.
- Env var names match `^[A-Za-z_][A-Za-z0-9_]*$`.
- A slot is owned by at most one selected app (no cross-app slot reuse); duplicate
  wrapped command names across selected apps rejected.
- `openbao` slot requires non-empty `path` and `field`; `openbao_self` rejects
  `writeback = true`.
- Every wrapped command has at least one binding; wrapped binary must exist and be
  executable; `required_env` names must be present in the environment (fail fast);
  `static_env` values are exported into the session shell (reference `baoStaticEnv`).
- Reject `REPLACE-ME` placeholders for items/paths.

## 4. Security posture & memory hygiene

- **`zeroize::Zeroizing`** wraps every secret buffer: keyring helper output, passwords,
  API key client id/secret, fetched slot contents, OpenBao token, Bitwarden session
  key, writeback payloads. Drop zeroizes; no `Debug`/logging of secret types.
- **Anonymous memfd only**: `serve` creates `memfd_create("jit-auth-config", 0)` and
  writes the slot content; the Rust-side copy is dropped/zeroized. No named file ever
  contains secret bytes (no temp files, no env dump). Runtime dir `<XDG_RUNTIME_DIR>/jit-auth-<session>-<pid>`
  is mode `0700` and contains only sockets, lifecycle FIFO, and wrapper scripts
  (identifiers/store paths only).
- **Fresh open-file description per client**: on each authorized `GET`, the broker opens
  `/proc/self/fd/<memfd>` with `O_RDWR` (a new file description, independent offset,
  same inode), sends the fd over `SCM_RIGHTS`, and closes its own copy. Concurrent
  clients never consume each other's offsets; writes through one client's fd are visible
  to later clients (kubectx/kubens mutation persistence).
- **`SO_PEERCRED` descendant check**: broker reads peer pid (`getsockopt(SO_PEERCRED)`)
  and walks `/proc/<pid>/status` `PPid:` up to 128 hops; rejects requests whose peer is
  not the root pid or a descendant (when root_pid > 0 and peer > 0). Best-effort pid 0
  bypass preserved from reference.
- **No credential env in the session shell**: `BW_SESSION`, `BAO_TOKEN`,
  `BAO_SESSION_TOKEN`, `BW_PASSWORD`, `BW_CLIENTID`, `BW_CLIENTSECRET` are never exported
  into the session shell or children. They are held only in `Zeroizing` locals in the
  parent and passed to individual backend children via `env_clear`-then-explicit scoping
  (or per-child env map), never inherited globally. Literal-mode bindings (`mode = value`)
  reach only the wrapped tool's own process env via `exec-client`.
- **Subprocess env hygiene**: `bw` children receive only the minimal env
  (`BITWARDENCLI_APPDATA_DIR`, `PATH`, `HOME`, plus the single scoped credential var
  for `--passwordenv`/`BW_CLIENTID`/`BW_CLIENTSECRET` as needed). `fido2-keyring-get`
  inherits stderr so PIN/touch prompts are visible; its stdout is read once and zeroized.
- **File permissions**: runtime dir `0700`, sockets `0600`, wrapper scripts `0700`.
- **Max secret size**: 4 MiB cap on broker config read (`MAX_CONFIG_BYTES`), matching
  reference.

## 5. Bitwarden backend

Exact reference behavior to preserve:

1. **Cache dir**: `BITWARDENCLI_APPDATA_DIR` = config `appdata_dir` (default
   `/run/user/<uid>/bitwarden`); `mkdir -p`, `chmod 700`.
2. **Hollow-cache guard**: if `data.json` exists but `bw status` does not report
   `locked`/`unlocked`, delete `data.json` and treat as no cache (full login).
3. **No cache**: run `bw_login_once`; then positive sanity read of the first Bitwarden
   slot (lexicographically) via `bw get notes <item> --session`; if that fails, force
   `bw sync` and retry; still failing → error `vault cache still empty after login+sync`.
4. **Warm cache**: reuse parent `BW_SESSION` if `bw status --session` reports `unlocked`;
   otherwise `bw_unlock_once`; if unlock yields empty session key (rc=0, no stdout) or
   fails → delete `data.json`, fall back to full login. (Empty-unlock fallback.)
5. **`--sync`**: after unlock/login, run `bw sync --session`, then sanity read; failure
   is fatal (`Bitwarden sync failed` / `vault empty after sync`).
6. **3-tier login from a single `fido2-keyring-get` call** (one PIN + touch):
   - Formats: API key (line 1 starts with `user.`): l1=client_id, l2=client_secret,
     l3=master_password, l4=optional email. Legacy: l1=email, l2=password.
   - Tier 1: if client_id+client_secret present → `bw login --apikey` (env `BW_CLIENTID`,
     `BW_CLIENTSECRET`), then `bw unlock --passwordenv BW_PASSWORD --raw` (env
     `BW_PASSWORD`). Unlock failure after API key login → interactive `bw login --raw`.
   - Tier 2: if email present → `bw login <email> --passwordenv BW_PASSWORD --raw`
     (interactive 2FA allowed). Failure → tier 3.
   - Tier 3: manual interactive `bw login --raw`.
   - Keyring helper unavailable/failing → skip straight to tier 3.
7. **Fetch**: one `bw get notes <item> --session <token>` per Bitwarden slot per
   session; empty output is fatal. (Single extraction point, mirroring `bw_fetch_config`.)
8. **Writeback (opt-in per slot)**: on exit, before brokers stop and before OpenBao
   revoke: `dump` the slot memfd; refuse empty content (warn
   `refusing to persist empty content`); skip if SHA-256 equals initial hash; then
   `bw get item <item> --session` → set `.notes = <new content>` in JSON → `bw encode`
   → `bw edit item <id> --session`. Failures warn and leave remote unchanged. No CAS
   (last writer wins).

## 6. OpenBao HTTP backend

Direct HTTP via blocking `reqwest` with `rustls-tls`; no `bao` CLI, no `jq`.

- **Common headers**: `X-Vault-Token: <token>`, optional `X-Vault-Namespace` when
  configured. Base URL from `backend.openbao.addr` (reference `BAO_ADDR`).
- **Auth from a single `fido2-keyring-get` call** (auto-detect from lines):
  - `approle`: l1=`approle`, l2=role_id, l3=secret_id, l4=optional mount (default
    `auth_mount` or `approle`) → `POST /v1/auth/<mount>/login` body
    `{"role_id":..,"secret_id":..}`; token from `.auth.client_token`; **minted**.
  - `userpass`: l1=`userpass`, l2=username, l3=password, l4=optional mount (default
    `auth_mount` or `userpass`) → `POST /v1/auth/<mount>/login/<username>` body
    `{"password":..}`; token from `.auth.client_token`; **minted**.
  - `token` / raw single line: l1=`token` (l2=token) or l1=raw token → static token;
    **not minted**.
  - Any failure or missing keyring entry → interactive hidden token prompt on `/dev/tty`
    (or stdin when not a tty / tests); **not minted**.
- **Reads (KV v1 & v2, no preflight)**: `GET /v1/<path>` (reference `bao read` direct
  path, never `sys/internal/ui/mounts`). Field extraction: `(.data.data // .data)[field]`,
  error `missing field: <field>` if absent/null. Empty value fatal. For writeback slots,
  capture full logical data map `(.data.data // .data)` and KV v2 version
  `.data.metadata.version` (absent for v1).
- **`openbao_self` slot**: content = current OpenBao session token (minted or static).
- **Writeback (opt-in per slot)**: same dump → empty guard → SHA-256 unchanged skip as
  Bitwarden. For KV v2 (version present): `POST /v1/<path>` body
  `{"options":{"cas":<version>},"data":{...old_data, "<field>":"<new>"}}` (sibling keys
  preserved, CAS rejects concurrent overwrite). For KV v1 (no version): body
  `{...old_data, "<field>":"<new>"}`. Timeout 10s. Failure warns and leaves remote
  unchanged.
- **Token revoke on exit**: only when token was **minted** (AppRole/userpass) and
  `revoke_on_exit != false`; `POST /v1/auth/token/revoke-self` with `X-Vault-Token`;
  **strictly after writebacks complete** and after brokers are stopped; best-effort,
  short timeout (5s). Static tokens and interactive fallback tokens are never revoked.

## 7. Session lifecycle & wrappers

1. Load config, resolve selected apps (idempotent dedupe), build slot/wrapper/binding
   tables, validate, export `static_env`, fail fast on `required_env`.
2. Authenticate Bitwarden once if any Bitwarden slot; authenticate OpenBao once if any
   OpenBao/`openbao_self` slot.
3. Fetch every slot once into `Zeroizing` buffers; record initial SHA-256 for writeback
   slots.
4. Create runtime dir + lifecycle FIFO; spawn `jit-auth serve` child per slot, feeding
   the secret on fd 3 (pipe; no named file). Wait for socket readiness (poll ~5s).
5. Write one wrapper script per wrapped command into `<runtime>/bin`:
   `exec jit-auth exec-client --socket <slot.sock> --env VAR ... --env-value VAR ...
   -- <real-binary> "$@"` — contains only store paths and socket paths.
6. Drop parent's secret copies; spawn `$SHELL` with `PATH=<runtime>/bin:$PATH`,
   `JIT_AUTH_SESSION=<session>`; propagate exit status.
7. On exit (EXIT/INT/TERM traps): run writebacks (dump → guards → backend write) →
   stop brokers → remove runtime dir → revoke minted OpenBao token.

## 8. Parity matrix — 33 `test.sh` checks → Rust tests

Each row maps one `pass` assertion in reference `test.sh` to a Rust test. Integration
tests use an in-process `std::net::TcpListener` fake OpenBao HTTP server, temp-dir fake
`bw` / `fido2-keyring-get` scripts, and fake wrapped tools.

| # | Reference check (test.sh line) | Rust test (kind / location) |
|---|---|---|
| 1 | each slot fetched once/session, combo 2 items 1 unlock (312) | `tests/session.rs::fetch_once_per_slot_combo` (fake bw counters) |
| 2 | hollow cache → full login (321) | `tests/bitwarden.rs::hollow_cache_triggers_login` (unit on cache-state fn + integ) |
| 3 | warm cache → unlock without login (328) | `tests/bitwarden.rs::warm_cache_unlock_only` |
| 4 | empty unlock output → full login fallback (338) | `tests/bitwarden.rs::empty_unlock_falls_back_to_login` |
| 5 | `--sync` maps to `bw sync` (352) | `tests/cli.rs::run_sync_flag_invokes_bw_sync` + clap parse unit |
| 6 | literal `BAO_TOKEN` + static `BAO_ADDR` reach wrapped bao (357) | `tests/session.rs::literal_binding_and_static_env` |
| 7 | mutation persists across invocations via shared memfd (363) | `tests/broker.rs::shared_mutable_memfd_mutation_persists` |
| 8 | all wrapper names resolve via PATH (369) | `tests/session.rs::all_wrappers_resolve` |
| 9 | plain/bash/sh children + concurrency (372) | `tests/session.rs::children_and_concurrent_offsets` |
| 10 | env hygiene: no BW_SESSION/KUBECONFIG/BAO_TOKEN leaks; token only in wrapped proc (383) | `tests/session.rs::env_hygiene` |
| 11 | no named config/token file under runtime tree (399) | `tests/session.rs::no_named_secret_files` (scan dirs + grep temp root) |
| 12 | session dir + sockets removed after exit (405) | `tests/session.rs::cleanup_removes_runtime_dir` |
| 13 | brokers gone after exit (410) | `tests/session.rs::brokers_exit_with_session` |
| 14 | `auth bao k8s` composes both apps, wrappers resolved, 2 fetches (441) | `tests/cli.rs::compose_multi_app` |
| 15 | combo cleanup, token never in named file (448) | `tests/cli.rs::compose_cleanup` |
| 16 | unknown app rejected with available-app list (453) | `tests/config.rs::unknown_app_lists_available` |
| 17 | single-app alias `k8s-auth` wraps kubectl (467) | `tests/cli.rs::app_auth_alias_argv0` |
| 18 | keyring unlock passes `BW_PASSWORD` via `--passwordenv`, not exported (478) | `tests/bitwarden.rs::keyring_unlock_passwordenv_scoped` |
| 19 | keyring login email+pw scoped to `bw login` (486) | `tests/bitwarden.rs::keyring_login_email_password` |
| 20 | failing keyring falls back to interactive unlock without `--passwordenv` (497) | `tests/bitwarden.rs::keyring_failure_fallback` |
| 21 | API key login + unlock, zero leaks (507) | `tests/bitwarden.rs::apikey_login_and_unlock` |
| 22 | API key failure → line-4 email+pw+2FA (515) | `tests/bitwarden.rs::apikey_failure_email_fallback` |
| 23 | OpenBao-only AppRole + bao-self: zero bw calls, KV read, revoke, no leaks (556) | `tests/openbao.rs::approle_session_revoke` (fake HTTP server) |
| 24 | OpenBao userpass login + revoke (576) | `tests/openbao.rs::userpass_login_revoke` |
| 25 | static OpenBao token skips revoke (595) | `tests/openbao.rs::static_token_not_revoked` |
| 26 | mixed bw+bao session auths both once, revokes bao (616) | `tests/session.rs::mixed_backends` |
| 27 | malformed OpenBao slot missing `#field` rejected (630) | `tests/config.rs::openbao_slot_requires_field` |
| 28 | AppRole failure → manual token prompt (651) | `tests/openbao.rs::approle_failure_manual_prompt` |
| 29 | KV v2 writeback CAS=7, sibling preserved, before revoke (703) | `tests/openbao.rs::kv2_writeback_cas_siblings_order` |
| 30 | unchanged memfd skips writeback (718) | `tests/openbao.rs::writeback_skips_unchanged` |
| 31 | empty/truncated memfd refuses writeback (736) | `tests/openbao.rs::writeback_refuses_empty` |
| 32 | Bitwarden writeback updates `.notes`, no `BW_SESSION` leak (755) | `tests/bitwarden.rs::writeback_updates_notes` |
| 33 | `bao-self` rejects writeback (770) | `tests/config.rs::bao_self_rejects_writeback` |

Additional pure unit tests: config parse/validate, binding env-var regex, OpenBao
response parsing (KV v1/v2/version), SCM_RIGHTS send/recv helpers, peer descendant walk.

## 9. Crate / module layout

Minimal dependencies:

```toml
anyhow = "1"
clap = { version = "4.5", features = ["derive", "env"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
toml = "0.8"
reqwest = { version = "0.12", default-features = false, features = ["blocking", "rustls-tls", "json"] }
sha2 = "0.10"
hex = "0.4"
zeroize = { version = "1", features = ["derive"] }
libc = "0.2"
base64 = "0.22"
rpassword = "7"
```

Proposed modules:

```
src/main.rs        clap dispatch, argv[0] *-auth alias
src/config.rs      TOML schema, validation, app/slot/binding resolution
src/session.rs     run orchestration, lifecycle, cleanup, writeback
src/broker.rs      serve / exec-client / dump; memfd, SCM_RIGHTS, SO_PEERCRED
src/bitwarden.rs   bw CLI login/unlock/sync/fetch/writeback, cache-state logic
src/openbao.rs     blocking HTTP client, auth auto-detect, KV read/write, revoke
src/keyring.rs     external helper invocation + line-format parsing
src/secret.rs      Zeroizing helpers, secret type wrapper
src/ls.rs          app/one-shot introspection
```

## 10. Cross-platform notes

- **Linux first**: `memfd_create`, `/proc/self/fd`, `SO_PEERCRED`, `/proc/<pid>/status`
  are Linux-specific. Linux is the only target today (reference `platforms = platforms.linux`).
- **Future seam** (do not over-engineer now): isolate platform operations behind two
  small traits:
  - `SecretStore` — create/populate anonymous backing store and reopen fresh
    description (`memfd` on Linux; `hdiutil ram://`/tmpfs-backed unlinked fd on macOS;
    anonymous section/handle on Windows).
  - `FdBroker` — pass a usable reference to a child (`SCM_RIGHTS` on Unix; named pipe
    handle duplication on Windows).
  - `PeerCheck` — descendant authorization (`SO_PEERCRED` + `/proc` on Linux; alternative
    on other OSes).
- Keep these as trait boundaries in `broker.rs`; the Linux implementation is the only
  one shipped. No conditional-compilation scaffolding beyond the trait split until a
  second target is actually built.

## 11. Compatibility notes / deliberate differences

- OpenBao operations move from `bao` CLI + `jq` to direct HTTP; the observable behavior
  (paths, headers, KV v1/v2 handling, CAS payload, revoke-self ordering) is preserved.
  The fake-`bao` CLI in reference tests is replaced by a fake HTTP server in Rust tests.
- `auth` shell composer + fragments are replaced by `jit-auth run` over `config.toml`;
  `jit-auth-ls` reads the same config.
- `jit-auth-broker` Python process becomes `jit-auth serve` (same binary).
- `frontend.sh.in` placeholder substitution is replaced by config `static_env`.
