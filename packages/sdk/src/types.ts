/**
 * Core types for zcash-shielded-payout.
 *
 * Receiver eligibility is keyed strictly by numeric ZIP-316 typecodes so future
 * Zcash protocol upgrades (including post-quantum receiver typecodes) drop in via
 * policy configuration without parser rewrites.
 */

export const TYPECODE_P2PKH = 0x00;
export const TYPECODE_P2SH = 0x01;
export const TYPECODE_SAPLING = 0x02;
export const TYPECODE_ORCHARD = 0x03;

export type ZcashNetwork = 'mainnet' | 'testnet' | 'regtest';

export type AddressFormat =
  | 'transparent_p2pkh'
  | 'transparent_p2sh'
  | 'sapling'
  | 'tex'
  | 'unified';

export type ReceiverKind = 'p2pkh' | 'p2sh' | 'sapling' | 'orchard' | 'unknown';

export interface ParsedReceiver {
  typecode: number;
  kind: ReceiverKind;
  byteLength: number;
  sha256Digest: string;
}

export interface DecodedZcashAddress {
  raw: string;
  network: ZcashNetwork;
  format: AddressFormat;
  receivers: ParsedReceiver[];
  hasTransparent: boolean;
  hasShielded: boolean;
  hasUnknownReceiver: boolean;
}

export type MixedUaAction = 'strip_transparent' | 'pass_verified' | 'reject';
export type UnknownReceiverAction = 'preserve' | 'reject';

export interface ProviderShieldedPolicy {
  providerId: string;
  policyVersion: string;
  verifiedAtIso: string;
  /** Numeric ZIP-316 typecodes accepted for shielded settlement (PQ-extensible). */
  supportedReceiverTypecodes: number[];
  allowsStandaloneSapling: boolean;
  preferredSettlementPool: 'orchard_ironwood' | 'sapling' | string;
  mixedUaAction: MixedUaAction;
  unknownReceiverAction: UnknownReceiverAction;
  maxMemoBytesBySourceChain?: Record<string, number>;
  supportsOriginChainRefund: boolean;
}

export type RejectionCode =
  | 'INVALID_ADDRESS'
  | 'WRONG_NETWORK'
  | 'TRANSPARENT_ONLY_NOT_ALLOWED'
  | 'STANDALONE_SAPLING_NOT_ALLOWED'
  | 'NO_SUPPORTED_SHIELDED_RECEIVER'
  | 'MIXED_UA_NOT_ALLOWED'
  | 'UNKNOWN_RECEIVER_BLOCKED'
  | 'MEMO_EXCEEDS_SOURCE_CHAIN_LIMIT'
  | 'NARROWING_INVARIANT_FAILED';

export interface NarrowResult {
  originalAddress: string;
  narrowedAddress: string;
  strippedTypecodes: number[];
  retainedReceiverDigests: Record<number, string>;
}

export interface PayoutContext {
  network: ZcashNetwork;
  sourceChain?: string;
  /** Extra memo bytes beyond the destination address (e.g. MAYA swap memo prefix/suffix). */
  memoOverheadBytes?: number;
}

export interface PayoutResolution {
  eligible: boolean;
  providerId: string;
  effectiveAddress?: string;
  wasNarrowed: boolean;
  strippedTypecodes: number[];
  retainedReceiverDigests: Record<number, string>;
  expectedPool?: string;
  rejectionCode?: RejectionCode;
  humanReason?: string;
}
