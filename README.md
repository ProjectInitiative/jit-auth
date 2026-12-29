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

## Layout (planned)

```
src/               binary modules (config, session, broker, bitwarden, openbao, keyring, ls)
docs/SPEC.md       technical specification
tests/             unit + integration tests (session, broker, backends, config, cli)
```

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
