import {
  type PayoutContext,
  type PayoutResolution,
  type ProviderShieldedPolicy,
  type RejectionCode,
} from './types.js';
import {
  decodeZcashAddress,
  isTransparentTypecode,
  narrowToShieldedUA,
} from './zip316.js';

function reject(
  providerId: string,
  rejectionCode: RejectionCode,
  humanReason: string,
): PayoutResolution {
  return {
    eligible: false,
    providerId,
    wasNarrowed: false,
    strippedTypecodes: [],
    retainedReceiverDigests: {},
    rejectionCode,
    humanReason,
  };
}

function checkMemoLimit(
  effectiveAddress: string,
  policy: ProviderShieldedPolicy,
  ctx: PayoutContext,
): PayoutResolution | null {
  if (!ctx.sourceChain || !policy.maxMemoBytesBySourceChain) return null;
  const limit = policy.maxMemoBytesBySourceChain[ctx.sourceChain];
  if (limit === undefined) return null;
  const totalLen = effectiveAddress.length + (ctx.memoOverheadBytes ?? 0);
  if (totalLen > limit) {
    return reject(
      policy.providerId,
      'MEMO_EXCEEDS_SOURCE_CHAIN_LIMIT',
      `swap memo (${totalLen} bytes) exceeds ${ctx.sourceChain} limit (${limit} bytes) on ${policy.providerId}`,
    );
  }
  return null;
}

export function resolveShieldedPayout(
  address: string,
  policy: ProviderShieldedPolicy,
  ctx: PayoutContext,
): PayoutResolution {
  let decoded;
  try {
    decoded = decodeZcashAddress(address);
  } catch (err) {
    return reject(
      policy.providerId,
      'INVALID_ADDRESS',
      err instanceof Error ? err.message : String(err),
    );
  }

  if (decoded.network !== ctx.network) {
    return reject(
      policy.providerId,
      'WRONG_NETWORK',
      `address network ${decoded.network} does not match expected ${ctx.network}`,
    );
  }

  if (
    decoded.format === 'transparent_p2pkh' ||
    decoded.format === 'transparent_p2sh' ||
    decoded.format === 'tex'
  ) {
    return reject(
      policy.providerId,
      'TRANSPARENT_ONLY_NOT_ALLOWED',
      'transparent-only Zcash addresses cannot guarantee shielded delivery',
    );
  }

  if (decoded.format === 'sapling') {
    if (!policy.allowsStandaloneSapling) {
      return reject(
        policy.providerId,
        'STANDALONE_SAPLING_NOT_ALLOWED',
        `provider ${policy.providerId} does not support standalone Sapling (zs1) payouts`,
      );
    }
    const memoErr = checkMemoLimit(address, policy, ctx);
    if (memoErr) return memoErr;
    const digests: Record<number, string> = {};
    if (decoded.receivers[0]) {
      digests[decoded.receivers[0].typecode] = decoded.receivers[0].sha256Digest;
    }
    return {
      eligible: true,
      providerId: policy.providerId,
      effectiveAddress: address,
      wasNarrowed: false,
      strippedTypecodes: [],
      retainedReceiverDigests: digests,
      expectedPool: 'sapling',
    };
  }

  if (decoded.hasUnknownReceiver && policy.unknownReceiverAction === 'reject') {
    return reject(
      policy.providerId,
      'UNKNOWN_RECEIVER_BLOCKED',
      `provider ${policy.providerId} rejects Unified Addresses containing unknown receiver typecodes`,
    );
  }

  const hasSupportedShielded = decoded.receivers.some(
    (r) => !isTransparentTypecode(r.typecode) && policy.supportedReceiverTypecodes.includes(r.typecode),
  );
  if (!hasSupportedShielded) {
    return reject(
      policy.providerId,
      'NO_SUPPORTED_SHIELDED_RECEIVER',
      `Unified Address contains no shielded receiver supported by ${policy.providerId}`,
    );
  }

  const hasUnsupportedKnownShielded = decoded.receivers.some(
    (r) =>
      !isTransparentTypecode(r.typecode) &&
      r.kind !== 'unknown' &&
      !policy.supportedReceiverTypecodes.includes(r.typecode),
  );

  let effectiveAddress = address;
  let wasNarrowed = false;
  let strippedTypecodes: number[] = [];
  let retainedReceiverDigests: Record<number, string> = {};

  if (decoded.hasTransparent) {
    if (policy.mixedUaAction === 'reject') {
      return reject(
        policy.providerId,
        'MIXED_UA_NOT_ALLOWED',
        `provider ${policy.providerId} policy forbids mixed Unified Addresses with transparent receivers`,
      );
    }
    if (policy.mixedUaAction === 'strip_transparent') {
      try {
        const narrowed = narrowToShieldedUA(address, policy.supportedReceiverTypecodes, {
          preserveUnknown: policy.unknownReceiverAction === 'preserve',
        });
        effectiveAddress = narrowed.narrowedAddress;
        wasNarrowed = true;
        strippedTypecodes = narrowed.strippedTypecodes;
        retainedReceiverDigests = narrowed.retainedReceiverDigests;
      } catch (err) {
        return reject(
          policy.providerId,
          'NARROWING_INVARIANT_FAILED',
          err instanceof Error ? err.message : String(err),
        );
      }
    } else {
      for (const r of decoded.receivers) retainedReceiverDigests[r.typecode] = r.sha256Digest;
    }
  } else if (hasUnsupportedKnownShielded) {
    try {
      const narrowed = narrowToShieldedUA(address, policy.supportedReceiverTypecodes, {
        preserveUnknown: policy.unknownReceiverAction === 'preserve',
      });
      effectiveAddress = narrowed.narrowedAddress;
      wasNarrowed = true;
      strippedTypecodes = narrowed.strippedTypecodes;
      retainedReceiverDigests = narrowed.retainedReceiverDigests;
    } catch (err) {
      return reject(
        policy.providerId,
        'NARROWING_INVARIANT_FAILED',
        err instanceof Error ? err.message : String(err),
      );
    }
  } else {
    for (const r of decoded.receivers) retainedReceiverDigests[r.typecode] = r.sha256Digest;
  }

  const memoErr = checkMemoLimit(effectiveAddress, policy, ctx);
  if (memoErr) return memoErr;

  return {
    eligible: true,
    providerId: policy.providerId,
    effectiveAddress,
    wasNarrowed,
    strippedTypecodes,
    retainedReceiverDigests,
    expectedPool: policy.preferredSettlementPool,
  };
}
