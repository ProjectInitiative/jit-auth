# jit-auth

Temporary authenticated development shells. One Rust binary replaces the
shell/Python `auth` composer, `jit-auth-run`, `jit-auth-broker`, and
`jit-auth-ls` from `~/dotfiles/packages/jit-auth`.

Unlocks a backend once (Bitwarden via `bw` CLI, OpenBao via direct HTTP), fetches
each configured secret slot once, holds every secret in an anonymous RAM-only
`memfd` owned by a per-slot broker child, and exposes session-local PATH wrappers
that hand the wrapped process a fresh open-file description of that memfd over
`SCM_RIGHTS`. On shell exit: opt-in writebacks run, brokers die, memfds close,
the runtime dir is removed, and minted OpenBao tokens are revoked.

## Documentation

- [`docs/SPEC.md`](docs/SPEC.md) — full technical specification: goals/non-goals,
  CLI, TOML config schema, security posture, Bitwarden and OpenBao backend
  behavior, test parity matrix, crates, cross-platform seam.

## Build / test

```sh
cargo build --release
cargo test
```

Integration tests use an in-process fake OpenBao HTTP server plus temporary fake
`bw` / `fido2-keyring-get` scripts and fake wrapped tools — no real credentials,
no network, no Nix required.

## Ad-hoc commands

Fetch a single secret to stdout or run a one-off command / instant shell without
defining `[slots]` or `[apps]`:

```sh
# Print a secret (raw bytes, no extra trailing newline)
jit-auth get bao:k8s/data/kubeconfig#kubeconfig
jit-auth get bao-self
jit-auth get bw:my-k8s-item
jit-auth get infisical:/prod#API_KEY
jit-auth get infisical-self

# Inject literal env vars (--env) and anonymous memfd paths (--fd)
jit-auth exec \
  --env BAO_TOKEN=bao-self \
  --fd KUBECONFIG=bao:k8s/data/kubeconfig#kubeconfig \
  -- kubectl get pods

# Instant ad-hoc shell with secrets scrubbed on exit
jit-auth exec --fd KUBECONFIG=bao:k8s/data/kubeconfig#kubeconfig -- "$SHELL"
```

## Layout (planned)

```
src/               binary modules (config, fido2_keyring, session, broker, bitwarden, openbao, keyring, ls)
src/bin/           companion `fido2-keyring` binary
docs/SPEC.md       technical specification
tests/             unit + integration tests (session, broker, backends, config, cli, fido2_keyring)
```

## Companion binary: `fido2-keyring`

`jit-auth` ships a companion `fido2-keyring` binary (zero extra crates) that is
100% format- and CLI-compatible with the bash `fido2-keyring` implementation:

- Standard `passage` layout: `~/.passage/identities`,
  `~/.passage/store/.age-recipients`, and `*.age` entries (respects
  `PASSAGE_DIR`, `PASSAGE_STORE_DIR`, and `PASSAGE_IDENTITIES_FILE`).
- Callable as either `fido2-keyring <cmd>` or via `fido2-keyring-<cmd>`
  symlinks (`init`, `add`, `rm`, `ls`, `set`, `get`, `reencrypt`), which the
  Nix package installs alongside `jit-auth`.
- Supports `set` modes `--lines`, `--bw-apikey`, `--bao-approle`, and
  `--infisical-auth` (or piped stdin).

## Provider roadmap

- **Supported now:** Bitwarden (`bw` CLI), OpenBao (HTTP, compatible with HashiCorp Vault `/v1/`), Infisical (HTTP Universal Auth), local `keyring`/`passage` (`fido2-keyring`), generic `command` (shimming KeePassXC, `sops`, `pass`, `gopass`, `secret-tool`, macOS Keychain, `op`, and cloud CLIs with optional FIDO2 stdin/env unlock).
- **Planned cloud/native:** HashiCorp Vault (explicit config/docs), Bitwarden Secrets Manager (`bws`), 1Password (`op` / Connect), Doppler, AWS Secrets Manager / SSM, GCP Secret Manager, Azure Key Vault, and native KeePassXC/SOPS/`pass`/OS-keychain adapters if ever needed beyond `command`.

## Roadmap

1. Config schema + validation (`config.toml`), app/slot/binding resolution.
2. Broker: memfd, `SCM_RIGHTS`, `SO_PEERCRED` descendant check, `serve` / `exec-client` / `dump`.
3. Bitwarden backend: cache guards, keyring 3-tier login, unlock/sync, fetch, opt-in writeback.
4. OpenBao HTTP backend: auth auto-detect, KV v1/v2 reads, CAS writeback, revoke-self ordering.
5. `run` orchestration, wrappers, lifecycle/cleanup, `<app>-auth` aliases, `ls`.
6. Full 33-check parity test suite; Nix packaging / flake / CI (separate workers).
7. Infisical backend (`src/infisical.rs`): Universal Auth via `fido2-keyring-get infisical/credentials` (no resting machine secret), raw secret reads (`GET /api/v3/secrets/raw/<name>`), opt-in `PATCH` writeback, and `infisical_self` token injection.
8. Leased / shareable scoped sessions (`jit-auth lease start|ls|attach|exec|revoke`): unlock a narrowly scoped project identity once with a TTL, share strictly that scoped credential with spawned shells/AI agents via capability token or `lease exec`, with instant kill-switch revocation.

## Non-goals

- Same-UID isolation (session capability boundary only; same posture as reference).
- Folding in `fido2-keyring` (stays an external helper command).
- macOS/Windows support today (seam documented in the spec).
- One-shot helpers (`bw-grab`, `bw-run`, etc.) — stay in the bitwarden module.
