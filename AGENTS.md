- strict no backward compatibility or any legacy code paths.
- run cargo clippy and cargo test -q after making changes; a `cargo fmt` reformat alone runs neither.
- rust is kept as `cargo fmt` formats it under `rustfmt.toml`, and CI checks it.

# Design notes
ML-DSA-87 authentication key management (key format, fingerprints, key files,
authorized-clients parsing, and the client and server key CLI) lives
in https://github.com/flexaccessdev/flexaccess-keys. Do not add key-management
commands or reimplement the key format here. The session-bound mutual auth
transcript is flexaccess-iroh's `auth` module; tunnel-rs owns only its
domain-separation context and authorization decision (src/auth.rs) and
consumes flexaccess-keys through flexaccess-iroh's re-export for everything
else. This does not cover the iroh server identity key (generate-server-key,
src/secret.rs), which stays in tunnel-rs.

The iroh transport layer shared with ezvpn and flextunnel — relays and address
lookup, the per-relay startup probe, relay auth tokens, relay self-hosting — is
documented once in https://github.com/flexaccessdev/flexaccess-iroh/tree/main/docs. Do
not duplicate it in this repo; update it there and link to it. Those docs name no
application: what tunnel-rs itself sets or exposes (`--relay-only`, when
discovery and mDNS are on) is documented here, never there.

That shared layer's code — `RelayConfig` and the relay probe, endpoint building,
the in-place home-relay failover — lives in the `flexaccess-iroh` crate
(`../flexaccess-iroh`, consumed by git tag). Fix it there, tag a release, and
bump the tag here; never re-implement or fork a copy of it in this repo. Only
tunnel-rs-specific pieces (the `mf/4` ALPN, transport tuning, `--relay-only`
and its sequential relay dial, the auth context and wire messages, key files)
belong in `src/iroh_mode/endpoint.rs` and `src/auth.rs`.

End-to-end tests of that shared layer — the auth transcript over iroh, relay
connectivity, the startup probe, relay failover — live in
`../flexaccess-iroh/e2e` against that repo's minimal harness. `test-scripts/`
here covers only what tunnel-rs adds: the tunnel, its key files, its configs.
Do not add iroh-layer scenarios to `test-scripts/`; add them there.
