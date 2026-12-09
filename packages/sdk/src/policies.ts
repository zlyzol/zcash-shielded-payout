import {
  TYPECODE_ORCHARD,
  TYPECODE_SAPLING,
  type ProviderShieldedPolicy,
} from './types.js';

/**
 * Built-in NEAR Intents 1Click policy based on empirical dry-quote checks (Dec 2026).
 *
 * Key safety rule: 1Click accepts Orchard-bearing UAs, rejects Sapling-only UAs, and
 * prices mixed P2PKH+Sapling UAs without declaring the chosen receiver. Enforcing
 * `supportedReceiverTypecodes: [TYPECODE_ORCHARD]` with `mixedUaAction: 'strip_transparent'`
 * eliminates silent transparent downgrades.
 */
export const NEAR_INTENTS_1CLICK_POLICY: ProviderShieldedPolicy = {
  providerId: 'near_intents_1click',
  policyVersion: '2026-12-06',
  verifiedAtIso: '2026-12-06T00:00:00Z',
  supportedReceiverTypecodes: [TYPECODE_ORCHARD],
  allowsStandaloneSapling: false,
  preferredSettlementPool: 'orchard_ironwood',
  mixedUaAction: 'strip_transparent',
  unknownReceiverAction: 'reject',
  supportsOriginChainRefund: true,
};

/**
 * Built-in MAYA Protocol policy based on live MAYANode verification (2026-12-06).
 *
 * Empirical finding: post-NU6.3 (ZIP 2006), live `mayanode.mayachain.info` rejects
 * Orchard-only UAs (`Orchard outputs are disabled from NU6.3 (ZIP 2006)`) while
 * accepting Sapling-containing UAs and standalone `zs1` addresses. When MAYA enables
 * ZIP-326 Ironwood / Orchard payouts, adding `TYPECODE_ORCHARD` is a 1-line config update.
 */
export const MAYA_PROTOCOL_POLICY: ProviderShieldedPolicy = {
  providerId: 'maya_protocol',
  policyVersion: '2026-12-06',
  verifiedAtIso: '2026-12-06T10:54:08Z',
  supportedReceiverTypecodes: [TYPECODE_SAPLING],
  allowsStandaloneSapling: true,
  preferredSettlementPool: 'sapling',
  mixedUaAction: 'strip_transparent',
  unknownReceiverAction: 'preserve',
  maxMemoBytesBySourceChain: {
    BTC: 80,
    ETH: 1024,
    ARB: 1024,
    THOR: 250,
    MAYA: 250,
  },
  supportsOriginChainRefund: true,
};

export const DEFAULT_POLICIES: Record<string, ProviderShieldedPolicy> = {
  [NEAR_INTENTS_1CLICK_POLICY.providerId]: NEAR_INTENTS_1CLICK_POLICY,
  [MAYA_PROTOCOL_POLICY.providerId]: MAYA_PROTOCOL_POLICY,
};
