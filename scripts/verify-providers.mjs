#!/usr/bin/env node
/**
 * Reproducible read-only provider verification harness for NEAR Intents 1Click
 * and MAYA Protocol.
 *
 * Uses ONLY official public ZIP-316 test vectors and read-only dry quotes.
 * No funds are moved and no private keys or user addresses are touched.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  resolveShieldedPayout,
  NEAR_INTENTS_1CLICK_POLICY,
  MAYA_PROTOCOL_POLICY,
} from '../packages/sdk/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, '../packages/sdk/test/official_unified_address.json'),
    'utf8',
  ),
);

const CASES = [
  { label: 'Row 29 (Orchard-only UA)', addr: vectors[29][6] },
  { label: 'Row 8 (Sapling + Orchard UA)', addr: vectors[8][6] },
  { label: 'Row 5 (Mixed P2PKH + Sapling + Orchard UA)', addr: vectors[5][6] },
  { label: 'Row 2 (Mixed P2PKH + Sapling UA - silent downgrade trap)', addr: vectors[2][6] },
  { label: 'Row 47 (Sapling-only UA)', addr: vectors[47][6] },
];

async function dryQuoteNear1Click(recipient) {
  const deadline = new Date(Date.now() + 25 * 60 * 1000).toISOString();
  const res = await fetch('https://1click.chaindefuser.com/v0/quote', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      dry: true,
      swapType: 'EXACT_INPUT',
      slippageTolerance: 100,
      originAsset: 'nep141:eth-0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48.omft.near',
      depositType: 'ORIGIN_CHAIN',
      destinationAsset: 'nep141:zec.omft.near',
      amount: '20000000',
      refundTo: '0x1111111111111111111111111111111111111111',
      refundType: 'ORIGIN_CHAIN',
      recipient,
      recipientType: 'DESTINATION_CHAIN',
      deadline,
    }),
  });
  const text = await res.text();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = { raw: text.slice(0, 120) };
  }
  return {
    status: res.status,
    amountOut: parsed?.quote?.amountOut ?? null,
    error: parsed?.message ?? parsed?.error ?? null,
  };
}

async function dryQuoteMayaEthToZec(destination) {
  // 0.1 ETH (10_000_000 in 1e8 MAYA base units) -> ZEC.ZEC
  const url = new URL('https://mayanode.mayachain.info/mayachain/quote/swap');
  url.searchParams.set('from_asset', 'ETH.ETH');
  url.searchParams.set('to_asset', 'ZEC.ZEC');
  url.searchParams.set('amount', '10000000');
  url.searchParams.set('destination', destination);

  const res = await fetch(url);
  const text = await res.text();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = { raw: text.slice(0, 120) };
  }
  return {
    status: res.status,
    expectedOut: parsed?.expected_amount_out ?? null,
    memoLen: parsed?.memo ? parsed.memo.length : null,
    error: parsed?.error ?? null,
  };
}

console.log(`=== Provider Verification Run (${new Date().toISOString()}) ===\n`);

for (const c of CASES) {
  console.log(`--- ${c.label} ---`);

  const nearRes = resolveShieldedPayout(c.addr, NEAR_INTENTS_1CLICK_POLICY, {
    network: 'mainnet',
    sourceChain: 'ETH',
  });
  if (nearRes.eligible) {
    const q = await dryQuoteNear1Click(nearRes.effectiveAddress);
    console.log(
      `  NEAR 1Click : SDK=ELIGIBLE (narrowed=${nearRes.wasNarrowed}) -> HTTP ${q.status} amountOut=${q.amountOut ?? 'null'} err=${q.error ?? 'none'}`,
    );
  } else {
    const rawQ = await dryQuoteNear1Click(c.addr);
    console.log(
      `  NEAR 1Click : SDK=BLOCKED (${nearRes.rejectionCode}) | raw unguarded 1Click HTTP=${rawQ.status} amountOut=${rawQ.amountOut ?? 'null'}`,
    );
  }

  const mayaRes = resolveShieldedPayout(c.addr, MAYA_PROTOCOL_POLICY, {
    network: 'mainnet',
    sourceChain: 'ETH',
    memoOverheadBytes: 12,
  });
  if (mayaRes.eligible) {
    const q = await dryQuoteMayaEthToZec(mayaRes.effectiveAddress);
    console.log(
      `  MAYA (ETH)  : SDK=ELIGIBLE (narrowed=${mayaRes.wasNarrowed}) -> HTTP ${q.status} expectedOut=${q.expectedOut ?? 'null'} memoLen=${q.memoLen ?? 'null'} err=${q.error ?? 'none'}`,
    );
  } else {
    console.log(`  MAYA (ETH)  : SDK=BLOCKED (${mayaRes.rejectionCode})`);
  }
}
