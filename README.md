# `zcash-shielded-payout`

**MIT-licensed Rust (`zcash_address`) + zero-dependency TypeScript SDK for guaranteed shielded Zcash (ZEC) cross-chain payouts.**

Eliminates silent transparent privacy downgrades on mixed ZIP-316 Unified Addresses via deterministic transparent-receiver stripping (with re-decode SHA-256 byte-equality proofs) and a data-driven, post-quantum-extensible `ProviderShieldedPolicy` registry covering **NEAR Intents 1Click** and **MAYA Protocol**.

---

## Why This Exists

Empirical auditing of live Zcash wallets ([docs/WALLET_UA_AUDIT.md](./docs/WALLET_UA_AUDIT.md), Dec 9, 2026) and cross-chain swap providers revealed two compounding failure modes:

- **Default Orchard-only UAs diverge across providers:** **Zodl/Zashi**, **Zingo**, and **Cake Wallet** now default their primary Receive screen to **Orchard-only UAs**, which NEAR Intents 1Click accepts (`HTTP 201`), but **MAYA Protocol `v1.135.4` (`90095c20`) rejects** (`NU6.3 / ZIP 2006`).
- **Mixed `P2PKH + Sapling + Orchard` UAs are actively emitted on compatibility screens & legacy addresses:** Cake Wallet's `"Unified — Compatible Shielded"` option calls `zkool2`'s `getAddresses(uaPools: 7)` (bundling `P2PKH + Sapling + Orchard`), and pre-`#236` legacy Zodl/Zashi addresses retain prior receivers. In live dry-quote tests, NEAR 1Click accepts mixed `P2PKH + Sapling` UAs (`HTTP 201`) while rejecting Sapling-only (`HTTP 400`) without reporting which receiver it will pay — risking undisclosed transparent settlement unless stripped pre-deposit.

`zcash-shielded-payout` complements community inspection tools like Cryppit's [`zec-refund-helper`](https://github.com/cryppit/zec-refund-helper) and [`shield-receipt`](https://github.com/cryppit/shield-receipt) by solving the embeddable pre-deposit & checkout state-machine gap once for any wallet, swap widget, or DEX frontend:

1. **Consensus-exact ZIP-316/326 decoding** (supporting Revision 0 `u` and Revision 2 `zu`/`tu` prefixes while preserving unknown/future PQ receiver typecodes).
2. **Deterministic transparent-receiver stripping (`narrowToShieldedUA`):** strips `P2PKH`/`P2SH`, re-encodes a shielded-only UA, re-decodes it, and asserts bit-for-bit SHA-256 equality on every retained shielded receiver.
3. **Data-driven `ProviderShieldedPolicy`:** models supported numeric ZIP-316 typecodes, ZIP-326 (Ironwood) settlement targets, mixed-UA handling, and per-source-chain memo byte budgets (e.g. MAYA's BTC 80-byte `OP_RETURN` constraint).
4. **Zero WASM bundler friction:** the TypeScript SDK runs synchronously in browsers, workers, and Node with zero runtime dependencies, differential-tested bit-for-bit against the Rust `zcash_address` reference crate.

---

## Quickstart (< 20 Lines)

```ts
import {
  resolveShieldedPayout,
  NEAR_INTENTS_1CLICK_POLICY,
  MAYA_PROTOCOL_POLICY,
} from 'zcash-shielded-payout';

const res = resolveShieldedPayout(userPastedAddress, NEAR_INTENTS_1CLICK_POLICY, {
  network: 'mainnet',
  sourceChain: 'ETH',
});

if (!res.eligible) {
  throw new Error(`Shielded payout blocked (${res.rejectionCode}): ${res.humanReason}`);
}

// Always forward `res.effectiveAddress` to the firm quote endpoint.
// If `res.wasNarrowed` is true, notify the user that transparent receivers were safely stripped
// while `res.retainedReceiverDigests` stayed bit-for-bit identical.
```

---

## Running Tests & Provider Verification

```bash
# 1. Rust reference crate (official zcash_address 0.14 + all 60 ZIP-316 vectors)
cargo test

# 2. TypeScript SDK + bit-for-bit Rust-vs-TS differential tests
cd packages/sdk && npm test

# 3. Live read-only dry-quote verification against NEAR 1Click & MAYA Protocol
node scripts/verify-providers.mjs
```

---

## Security & Privacy Model

- **Zero custody & zero telemetry:** Never collects user addresses, viewing keys, or note plaintexts.
- **Swap-boundary & OVK honesty:** Shielded payouts protect the Zcash destination note, while the source-chain payment and quote API still observe the origin pair and refund address. Providers using an all-zero Outgoing Viewing Key (`public_zero_ovk`, such as MAYA `v1.135.4` MR `!625` and `Near-One/btc-bridge`) are disclosed explicitly rather than conflated with end-to-end swap confidentiality.
- **Post-quantum forward compatibility:** Policies key on numeric ZIP-316 typecodes and preserve unknown receiver typecodes cleanly so future Zcash PQ receivers can be enabled via configuration.

## License

MIT — see [LICENSE](./LICENSE). Contributions welcome per [CONTRIBUTING.md](./CONTRIBUTING.md).
