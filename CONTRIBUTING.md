# Contributing to `zcash-shielded-payout`

Thank you for your interest in contributing to `zcash-shielded-payout`. This project follows the engineering, security, and review standards of the Zcash ecosystem, using the [`librustzcash` style guides](https://github.com/zcash/librustzcash/blob/main/CONTRIBUTING.md#styleguides) as our primary reference.

## Code Style & Quality Gates

### Rust (`crates/zcash-shielded-payout`)
- Format all Rust code with `cargo fmt`.
- Keep builds warning-free under `cargo clippy --all-targets`.
- Never panic on untrusted address input; return structured, typed errors.
- Preserve unknown/future ZIP-316 receiver typecodes cleanly in parsers and policy checks to keep the SDK forward-compatible with future Zcash upgrades (including post-quantum receiver types).
- Any change to ZIP-316 decoding or deterministic transparent-receiver stripping must pass 100% of the official `zcash-test-vectors` suite and re-decode byte-equality assertions.

### TypeScript (`packages/sdk`)
- Zero unverified cryptographic re-implementations: every pure-TS decoding and narrowing output must match the Rust `zcash_address` reference implementation bit-for-bit in differential tests.
- Keep public types strictly typed, data-driven (`ProviderShieldedPolicy`), and free of hardcoded provider branches in UI-facing helpers.
- Run `npm test` (or `node --test`) and keep zero runtime dependencies in the core SDK package unless justified in an issue first.

## Branching, Commits & Pull Requests

1. **Discuss non-trivial changes first:** Open a GitHub issue describing the problem, threat model, and proposed design before large refactors or new provider policies.
2. **Small, atomic commits:** Follow clear imperative commit titles with concise body explanations of *why* the change is needed (following `librustzcash` commit & branch history practices).
3. **Differential & regression testing:** Every bug fix or provider policy update must include a deterministic regression test (and, for provider policy changes, reproducible dry-quote evidence).
4. **No secret or private-user data in PRs:** Never commit live user addresses, viewing keys, note plaintexts, or partner API keys. Use public Zcash test vectors or redacted aggregate outputs.

## Security & Responsible Disclosure

If you discover a bug that could cause a silent transparent privacy downgrade, receiver corruption, or misdirected funds, please report it privately to the maintainers before opening a public issue so a coordinated fix and advisory can be published.
