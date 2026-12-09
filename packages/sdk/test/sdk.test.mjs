import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  decodeZcashAddress,
  narrowToShieldedUA,
  resolveShieldedPayout,
  NEAR_INTENTS_1CLICK_POLICY,
  MAYA_PROTOCOL_POLICY,
  TYPECODE_P2PKH,
  TYPECODE_SAPLING,
  TYPECODE_ORCHARD,
} from '../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'official_unified_address.json'), 'utf8'),
);

const T1_CONTROL = 't1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs';
const ZS1_CONTROL =
  'zs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpq6d8g';

test('decodes all 60 official ZIP-316 Unified Address test vectors', () => {
  assert.equal(vectors.length, 62);
  for (let i = 2; i < vectors.length; i++) {
    const row = vectors[i];
    const ua = row[6];
    const decoded = decodeZcashAddress(ua);
    assert.equal(decoded.network, 'mainnet', `row ${i}`);
    assert.equal(decoded.format, 'unified', `row ${i}`);
    const expTransparent = row[0] !== null || row[1] !== null;
    const expShielded = row[2] !== null || row[3] !== null;
    assert.equal(decoded.hasTransparent, expTransparent, `row ${i} transparent`);
    assert.equal(decoded.hasShielded, expShielded, `row ${i} shielded`);
  }
});

test('NEAR Intents policy blocks silent transparent downgrade on row 2 and narrows row 5', () => {
  const ctx = { network: 'mainnet', sourceChain: 'ETH' };

  // Row 2: P2PKH + Sapling (no Orchard) -> must reject to prevent silent transparent payout
  const res2 = resolveShieldedPayout(vectors[2][6], NEAR_INTENTS_1CLICK_POLICY, ctx);
  assert.equal(res2.eligible, false);
  assert.equal(res2.rejectionCode, 'NO_SUPPORTED_SHIELDED_RECEIVER');

  // Row 5: P2PKH + Sapling + Orchard -> must deterministically strip to Orchard-only UA
  const orig5 = decodeZcashAddress(vectors[5][6]);
  const origOrchardDigest = orig5.receivers.find((r) => r.typecode === TYPECODE_ORCHARD).sha256Digest;

  const res5 = resolveShieldedPayout(vectors[5][6], NEAR_INTENTS_1CLICK_POLICY, ctx);
  assert.equal(res5.eligible, true);
  assert.equal(res5.wasNarrowed, true);
  assert.ok(res5.strippedTypecodes.includes(TYPECODE_P2PKH));
  assert.equal(res5.retainedReceiverDigests[TYPECODE_ORCHARD], origOrchardDigest);

  const eff5 = decodeZcashAddress(res5.effectiveAddress);
  assert.equal(eff5.hasTransparent, false);
  assert.equal(eff5.receivers.length, 1);
  assert.equal(eff5.receivers[0].typecode, TYPECODE_ORCHARD);
  assert.equal(eff5.receivers[0].sha256Digest, origOrchardDigest);

  // Row 29: Orchard-only -> passes unchanged
  const res29 = resolveShieldedPayout(vectors[29][6], NEAR_INTENTS_1CLICK_POLICY, ctx);
  assert.equal(res29.eligible, true);
  assert.equal(res29.wasNarrowed, false);
  assert.equal(res29.effectiveAddress, vectors[29][6]);

  // Row 47: Sapling-only -> rejected by NEAR
  const res47 = resolveShieldedPayout(vectors[47][6], NEAR_INTENTS_1CLICK_POLICY, ctx);
  assert.equal(res47.eligible, false);
  assert.equal(res47.rejectionCode, 'NO_SUPPORTED_SHIELDED_RECEIVER');
});

test('MAYA Protocol policy supports Sapling/Orchard stripping and enforces BTC 80-byte OP_RETURN limit', () => {
  const row2 = vectors[2][6];

  // ETH -> ZEC via MAYA: strips P2PKH, keeps Sapling, passes memo check
  const resEth = resolveShieldedPayout(row2, MAYA_PROTOCOL_POLICY, {
    network: 'mainnet',
    sourceChain: 'ETH',
    memoOverheadBytes: 12,
  });
  assert.equal(resEth.eligible, true);
  assert.equal(resEth.wasNarrowed, true);
  assert.deepEqual(resEth.strippedTypecodes, [TYPECODE_P2PKH]);

  // BTC -> ZEC via MAYA: rejected cleanly because UA + memo exceeds 80-byte OP_RETURN limit
  const resBtc = resolveShieldedPayout(row2, MAYA_PROTOCOL_POLICY, {
    network: 'mainnet',
    sourceChain: 'BTC',
    memoOverheadBytes: 12,
  });
  assert.equal(resBtc.eligible, false);
  assert.equal(resBtc.rejectionCode, 'MEMO_EXCEEDS_SOURCE_CHAIN_LIMIT');

  // Standalone Sapling zs1 accepted on MAYA (ETH), rejected on NEAR
  const zsMaya = resolveShieldedPayout(ZS1_CONTROL, MAYA_PROTOCOL_POLICY, {
    network: 'mainnet',
    sourceChain: 'ETH',
    memoOverheadBytes: 12,
  });
  assert.equal(zsMaya.eligible, true);

  const zsNear = resolveShieldedPayout(ZS1_CONTROL, NEAR_INTENTS_1CLICK_POLICY, {
    network: 'mainnet',
    sourceChain: 'ETH',
  });
  assert.equal(zsNear.eligible, false);
  assert.equal(zsNear.rejectionCode, 'STANDALONE_SAPLING_NOT_ALLOWED');

  // Orchard-only UA (row 29) rejected pre-quote on MAYA due to NU6.3 (ZIP 2006)
  const orchardOnlyMaya = resolveShieldedPayout(vectors[29][6], MAYA_PROTOCOL_POLICY, {
    network: 'mainnet',
    sourceChain: 'ETH',
    memoOverheadBytes: 12,
  });
  assert.equal(orchardOnlyMaya.eligible, false);
  assert.equal(orchardOnlyMaya.rejectionCode, 'NO_SUPPORTED_SHIELDED_RECEIVER');
});

test('rejects transparent t1, malformed strings, and wrong network', () => {
  const t1Res = resolveShieldedPayout(T1_CONTROL, NEAR_INTENTS_1CLICK_POLICY, {
    network: 'mainnet',
  });
  assert.equal(t1Res.eligible, false);
  assert.equal(t1Res.rejectionCode, 'TRANSPARENT_ONLY_NOT_ALLOWED');

  const badRes = resolveShieldedPayout('not-a-zcash-address', NEAR_INTENTS_1CLICK_POLICY, {
    network: 'mainnet',
  });
  assert.equal(badRes.eligible, false);
  assert.equal(badRes.rejectionCode, 'INVALID_ADDRESS');

  const wrongNet = resolveShieldedPayout(vectors[29][6], NEAR_INTENTS_1CLICK_POLICY, {
    network: 'testnet',
  });
  assert.equal(wrongNet.eligible, false);
  assert.equal(wrongNet.rejectionCode, 'WRONG_NETWORK');
});

test('differential check: pure-TS narrowing matches Rust zcash_address binary bit-for-bit', () => {
  const zspBin = process.env.ZSP_BIN || '/tmp/zsp-target/debug/zcash-shielded-payout';
  if (!fs.existsSync(zspBin)) {
    // Skip only if Rust binary wasn't built in this environment
    return;
  }

  for (const rowIdx of [5, 8, 29]) {
    const ua = vectors[rowIdx][6];
    const tsNarrow = narrowToShieldedUA(ua, [TYPECODE_ORCHARD]);
    const rustOut = JSON.parse(
      execFileSync(zspBin, ['narrow', ua, 'orchard'], { encoding: 'utf8' }),
    );
    assert.equal(
      tsNarrow.narrowedAddress,
      rustOut.narrowedAddress,
      `row ${rowIdx} narrowed UA mismatch vs Rust zcash_address`,
    );
    assert.deepEqual(
      tsNarrow.retainedReceiverDigests,
      rustOut.retainedReceiverDigests,
      `row ${rowIdx} receiver digest mismatch vs Rust zcash_address`,
    );
  }

  // Also verify row 5 orchard+sapling narrowing bit-for-bit
  const tsBoth = narrowToShieldedUA(vectors[5][6], [TYPECODE_ORCHARD, TYPECODE_SAPLING]);
  const rustBoth = JSON.parse(
    execFileSync(zspBin, ['narrow', vectors[5][6], 'orchard+sapling'], { encoding: 'utf8' }),
  );
  assert.equal(tsBoth.narrowedAddress, rustBoth.narrowedAddress);
  assert.deepEqual(tsBoth.retainedReceiverDigests, rustBoth.retainedReceiverDigests);
});
