import {
  base58CheckDecode,
  bech32Decode,
  bech32mEncode,
  blake2b,
  convertBits,
  sha256Hex,
} from './crypto.js';
import {
  TYPECODE_ORCHARD,
  TYPECODE_P2PKH,
  TYPECODE_P2SH,
  TYPECODE_SAPLING,
  type DecodedZcashAddress,
  type NarrowResult,
  type ParsedReceiver,
  type ReceiverKind,
  type ZcashNetwork,
} from './types.js';

const F4_MIN_LEN = 38;
const F4_MAX_LEN = 4194368;
const PADDING_LEN = 16;

interface RawReceiverItem {
  typecode: number;
  data: Uint8Array;
}

const UA_HRPS: Record<string, { network: ZcashNetwork; revision: 'R0' | 'R2'; allowsTransparent: boolean }> = {
  u: { network: 'mainnet', revision: 'R0', allowsTransparent: true },
  utest: { network: 'testnet', revision: 'R0', allowsTransparent: true },
  uregtest: { network: 'regtest', revision: 'R0', allowsTransparent: true },
  zu: { network: 'mainnet', revision: 'R2', allowsTransparent: false },
  zutest: { network: 'testnet', revision: 'R2', allowsTransparent: false },
  zuregtest: { network: 'regtest', revision: 'R2', allowsTransparent: false },
  tu: { network: 'mainnet', revision: 'R2', allowsTransparent: true },
  tutest: { network: 'testnet', revision: 'R2', allowsTransparent: true },
  turegtest: { network: 'regtest', revision: 'R2', allowsTransparent: true },
};

const SAPLING_HRPS: Record<string, ZcashNetwork> = {
  zs: 'mainnet',
  ztestsapling: 'testnet',
  zregtestsapling: 'regtest',
};

const TEX_HRPS: Record<string, ZcashNetwork> = {
  tex: 'mainnet',
  textest: 'testnet',
  texregtest: 'regtest',
};

function asciiBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function f4H(round: number, leftLen: number, right: Uint8Array): Uint8Array {
  const pers = new Uint8Array(16);
  pers.set(asciiBytes('UA_F4Jumble_H'), 0);
  pers[13] = round & 0xff;
  return blake2b(right, leftLen, pers);
}

function f4G(round: number, rightLen: number, left: Uint8Array): Uint8Array {
  const out = new Uint8Array(rightLen);
  const chunks = Math.ceil(rightLen / 64);
  for (let j = 0; j < chunks; j++) {
    const pers = new Uint8Array(16);
    pers.set(asciiBytes('UA_F4Jumble_G'), 0);
    pers[13] = round & 0xff;
    pers[14] = j & 0xff;
    pers[15] = (j >>> 8) & 0xff;
    const offset = j * 64;
    const len = Math.min(64, rightLen - offset);
    // ZIP-316 F4Jumble G-round always uses 64-byte BLAKE2b output length, then truncates to `len`.
    const block = blake2b(left, 64, pers).subarray(0, len);
    out.set(block, offset);
  }
  return out;
}

function xorInto(target: Uint8Array, mask: Uint8Array): void {
  for (let i = 0; i < target.length; i++) target[i] ^= mask[i];
}

function f4Jumble(msg: Uint8Array): Uint8Array {
  if (msg.length < F4_MIN_LEN || msg.length > F4_MAX_LEN) {
    throw new Error(`F4Jumble input length out of bounds: ${msg.length}`);
  }
  const buf = msg.slice();
  const lL = Math.min(64, Math.floor(buf.length / 2));
  const a = buf.subarray(0, lL);
  const b = buf.subarray(lL);
  xorInto(b, f4G(0, b.length, a));
  xorInto(a, f4H(0, lL, b));
  xorInto(b, f4G(1, b.length, a));
  xorInto(a, f4H(1, lL, b));
  return buf;
}

function f4JumbleInv(msg: Uint8Array): Uint8Array {
  if (msg.length < F4_MIN_LEN || msg.length > F4_MAX_LEN) {
    throw new Error(`F4JumbleInv input length out of bounds: ${msg.length}`);
  }
  const buf = msg.slice();
  const lL = Math.min(64, Math.floor(buf.length / 2));
  const a = buf.subarray(0, lL);
  const b = buf.subarray(lL);
  xorInto(a, f4H(1, lL, b));
  xorInto(b, f4G(1, b.length, a));
  xorInto(a, f4H(0, lL, b));
  xorInto(b, f4G(0, b.length, a));
  return buf;
}

function readCompactSize(buf: Uint8Array, pos: number): { value: number; nextPos: number } {
  if (pos >= buf.length) throw new Error('unexpected EOF reading CompactSize');
  const first = buf[pos];
  if (first < 253) return { value: first, nextPos: pos + 1 };
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (first === 253) {
    if (pos + 3 > buf.length) throw new Error('truncated CompactSize u16');
    const v = view.getUint16(pos + 1, true);
    if (v < 253) throw new Error('non-canonical CompactSize u16');
    return { value: v, nextPos: pos + 3 };
  }
  if (first === 254) {
    if (pos + 5 > buf.length) throw new Error('truncated CompactSize u32');
    const v = view.getUint32(pos + 1, true);
    if (v < 0x10000) throw new Error('non-canonical CompactSize u32');
    return { value: v, nextPos: pos + 5 };
  }
  throw new Error('CompactSize u64 receiver typecode/length unsupported in UA');
}

function writeCompactSize(value: number): Uint8Array {
  if (value < 0 || !Number.isInteger(value)) throw new Error(`invalid CompactSize: ${value}`);
  if (value < 253) return new Uint8Array([value]);
  if (value <= 0xffff) {
    const b = new Uint8Array(3);
    b[0] = 253;
    new DataView(b.buffer).setUint16(1, value, true);
    return b;
  }
  if (value <= 0xffffffff) {
    const b = new Uint8Array(5);
    b[0] = 254;
    new DataView(b.buffer).setUint32(1, value, true);
    return b;
  }
  throw new Error(`CompactSize too large: ${value}`);
}

function classifyTypecode(tc: number): ReceiverKind {
  switch (tc) {
    case TYPECODE_P2PKH:
      return 'p2pkh';
    case TYPECODE_P2SH:
      return 'p2sh';
    case TYPECODE_SAPLING:
      return 'sapling';
    case TYPECODE_ORCHARD:
      return 'orchard';
    default:
      return 'unknown';
  }
}

export function isTransparentTypecode(tc: number): boolean {
  return tc === TYPECODE_P2PKH || tc === TYPECODE_P2SH;
}

function validateKnownReceiverLength(tc: number, len: number): void {
  if ((tc === TYPECODE_P2PKH || tc === TYPECODE_P2SH) && len !== 20) {
    throw new Error(`transparent receiver typecode ${tc} must be 20 bytes, got ${len}`);
  }
  if ((tc === TYPECODE_SAPLING || tc === TYPECODE_ORCHARD) && len !== 43) {
    throw new Error(`shielded receiver typecode ${tc} must be 43 bytes, got ${len}`);
  }
}

function decodeUnifiedRaw(raw: string): {
  hrp: string;
  network: ZcashNetwork;
  revision: 'R0' | 'R2';
  items: RawReceiverItem[];
} {
  const b32 = bech32Decode(raw);
  if (!b32 || b32.spec !== 'bech32m') {
    throw new Error('invalid Bech32m Unified Address');
  }
  const meta = UA_HRPS[b32.hrp];
  if (!meta) {
    throw new Error(`unknown Unified Address HRP: ${b32.hrp}`);
  }
  const jumbled = convertBits(b32.words, 5, 8, false);
  if (!jumbled) throw new Error('invalid Bech32m 5-to-8 bit conversion');

  const unjumbled = f4JumbleInv(jumbled);
  const padOffset = unjumbled.length - PADDING_LEN;
  if (padOffset <= 0) throw new Error('Unified Address payload too short');

  // Verify 16-byte HRP zero-padding per ZIP-316
  const expectedPad = new Uint8Array(PADDING_LEN);
  expectedPad.set(asciiBytes(b32.hrp), 0);
  for (let i = 0; i < PADDING_LEN; i++) {
    if (unjumbled[padOffset + i] !== expectedPad[i]) {
      throw new Error('invalid ZIP-316 HRP padding');
    }
  }

  const body = unjumbled.subarray(0, padOffset);
  let pos = 0;
  let lastTc = -1;
  const items: RawReceiverItem[] = [];
  let hasP2pkh = false;
  let hasP2sh = false;
  let hasShielded = false;

  while (pos < body.length) {
    const tcRead = readCompactSize(body, pos);
    const tc = tcRead.value;
    if (tc <= lastTc) {
      throw new Error('ZIP-316 items must be in strictly ascending typecode order');
    }
    lastTc = tc;
    const lenRead = readCompactSize(body, tcRead.nextPos);
    const len = lenRead.value;
    const end = lenRead.nextPos + len;
    if (end > body.length) throw new Error('truncated ZIP-316 receiver data');

    const data = body.slice(lenRead.nextPos, end);
    validateKnownReceiverLength(tc, data.length);
    if (tc === TYPECODE_P2PKH) hasP2pkh = true;
    if (tc === TYPECODE_P2SH) hasP2sh = true;
    if (tc === TYPECODE_SAPLING || tc === TYPECODE_ORCHARD) hasShielded = true;

    items.push({ typecode: tc, data });
    pos = end;
  }

  if (hasP2pkh && hasP2sh) {
    throw new Error('ZIP-316 forbids both P2PKH and P2SH receivers in the same UA');
  }
  if (!hasShielded && meta.revision === 'R0') {
    throw new Error('ZIP-316 R0 Unified Address must contain at least one shielded receiver');
  }
  if (!meta.allowsTransparent && (hasP2pkh || hasP2sh)) {
    throw new Error(`ZIP-316 R2 HRP ${b32.hrp} forbids transparent receivers`);
  }

  return { hrp: b32.hrp, network: meta.network, revision: meta.revision, items };
}

function encodeUnifiedRaw(
  network: ZcashNetwork,
  revision: 'R0' | 'R2',
  items: RawReceiverItem[],
): string {
  const sorted = items.slice().sort((a, b) => a.typecode - b.typecode);
  let hasTransparent = false;
  for (let i = 0; i < sorted.length; i++) {
    if (i > 0 && sorted[i].typecode === sorted[i - 1].typecode) {
      throw new Error(`duplicate typecode ${sorted[i].typecode}`);
    }
    validateKnownReceiverLength(sorted[i].typecode, sorted[i].data.length);
    if (isTransparentTypecode(sorted[i].typecode)) hasTransparent = true;
  }

  let hrp: string;
  if (revision === 'R0') {
    hrp = network === 'mainnet' ? 'u' : network === 'testnet' ? 'utest' : 'uregtest';
  } else {
    const prefix = hasTransparent ? 'tu' : 'zu';
    hrp = network === 'mainnet' ? prefix : network === 'testnet' ? `${prefix}test` : `${prefix}regtest`;
  }

  const parts: Uint8Array[] = [];
  let totalLen = PADDING_LEN;
  for (const item of sorted) {
    const tcBytes = writeCompactSize(item.typecode);
    const lenBytes = writeCompactSize(item.data.length);
    parts.push(tcBytes, lenBytes, item.data);
    totalLen += tcBytes.length + lenBytes.length + item.data.length;
  }

  const raw = new Uint8Array(totalLen);
  let off = 0;
  for (const p of parts) {
    raw.set(p, off);
    off += p.length;
  }
  raw.set(asciiBytes(hrp), off);

  const jumbled = f4Jumble(raw);
  const words = convertBits(jumbled, 8, 5, true);
  if (!words) throw new Error('failed 8-to-5 bit conversion');
  return bech32mEncode(hrp, Array.from(words));
}

export function decodeZcashAddress(raw: string): DecodedZcashAddress {
  // 1. Try Bech32 / Bech32m formats (UA, Sapling, TEX)
  const b32 = bech32Decode(raw);
  if (b32) {
    if (b32.hrp in UA_HRPS) {
      const ua = decodeUnifiedRaw(raw);
      const receivers: ParsedReceiver[] = ua.items.map((item) => ({
        typecode: item.typecode,
        kind: classifyTypecode(item.typecode),
        byteLength: item.data.length,
        sha256Digest: sha256Hex(item.data),
      }));
      return {
        raw,
        network: ua.network,
        format: 'unified',
        receivers,
        hasTransparent: receivers.some((r) => isTransparentTypecode(r.typecode)),
        hasShielded: receivers.some((r) => r.kind === 'sapling' || r.kind === 'orchard'),
        hasUnknownReceiver: receivers.some((r) => r.kind === 'unknown'),
      };
    }

    if (b32.hrp in SAPLING_HRPS && b32.spec === 'bech32') {
      const bytes = convertBits(b32.words, 5, 8, false);
      if (!bytes || bytes.length !== 43) {
        throw new Error('invalid Sapling payment address length');
      }
      return {
        raw,
        network: SAPLING_HRPS[b32.hrp],
        format: 'sapling',
        receivers: [
          {
            typecode: TYPECODE_SAPLING,
            kind: 'sapling',
            byteLength: 43,
            sha256Digest: sha256Hex(bytes),
          },
        ],
        hasTransparent: false,
        hasShielded: true,
        hasUnknownReceiver: false,
      };
    }

    if (b32.hrp in TEX_HRPS && b32.spec === 'bech32m') {
      const bytes = convertBits(b32.words, 5, 8, false);
      if (!bytes || bytes.length !== 20) {
        throw new Error('invalid TEX address length');
      }
      return {
        raw,
        network: TEX_HRPS[b32.hrp],
        format: 'tex',
        receivers: [
          {
            typecode: TYPECODE_P2PKH,
            kind: 'p2pkh',
            byteLength: 20,
            sha256Digest: sha256Hex(bytes),
          },
        ],
        hasTransparent: true,
        hasShielded: false,
        hasUnknownReceiver: false,
      };
    }
  }

  // 2. Try Base58Check transparent addresses (t1, t3, tm, t2)
  const b58 = base58CheckDecode(raw);
  if (b58 && b58.length === 22) {
    const p0 = b58[0];
    const p1 = b58[1];
    const payload = b58.subarray(2);

    if (p0 === 0x1c && p1 === 0xb8) {
      return {
        raw,
        network: 'mainnet',
        format: 'transparent_p2pkh',
        receivers: [
          { typecode: TYPECODE_P2PKH, kind: 'p2pkh', byteLength: 20, sha256Digest: sha256Hex(payload) },
        ],
        hasTransparent: true,
        hasShielded: false,
        hasUnknownReceiver: false,
      };
    }
    if (p0 === 0x1c && p1 === 0xbd) {
      return {
        raw,
        network: 'mainnet',
        format: 'transparent_p2sh',
        receivers: [
          { typecode: TYPECODE_P2SH, kind: 'p2sh', byteLength: 20, sha256Digest: sha256Hex(payload) },
        ],
        hasTransparent: true,
        hasShielded: false,
        hasUnknownReceiver: false,
      };
    }
    if (p0 === 0x1d && p1 === 0x25) {
      return {
        raw,
        network: 'testnet',
        format: 'transparent_p2pkh',
        receivers: [
          { typecode: TYPECODE_P2PKH, kind: 'p2pkh', byteLength: 20, sha256Digest: sha256Hex(payload) },
        ],
        hasTransparent: true,
        hasShielded: false,
        hasUnknownReceiver: false,
      };
    }
    if (p0 === 0x1c && p1 === 0xba) {
      return {
        raw,
        network: 'testnet',
        format: 'transparent_p2sh',
        receivers: [
          { typecode: TYPECODE_P2SH, kind: 'p2sh', byteLength: 20, sha256Digest: sha256Hex(payload) },
        ],
        hasTransparent: true,
        hasShielded: false,
        hasUnknownReceiver: false,
      };
    }
  }

  throw new Error('unrecognized or invalid Zcash address');
}

/**
 * Deterministically strip transparent receivers (P2PKH/P2SH) and filter to
 * `allowedShieldedTypecodes`, re-encode as a valid ZIP-316 UA, then re-decode
 * and verify SHA-256 byte-for-byte equality on every retained receiver.
 */
export function narrowToShieldedUA(
  uaRaw: string,
  allowedShieldedTypecodes: number[],
  options?: { preserveUnknown?: boolean },
): NarrowResult {
  const preserveUnknown = options?.preserveUnknown ?? false;
  const ua = decodeUnifiedRaw(uaRaw);

  const strippedTypecodes: number[] = [];
  const keptItems: RawReceiverItem[] = [];
  const expectedDigests: Record<number, string> = {};

  for (const item of ua.items) {
    if (isTransparentTypecode(item.typecode)) {
      strippedTypecodes.push(item.typecode);
      continue;
    }
    const kind = classifyTypecode(item.typecode);
    const keep =
      kind === 'unknown'
        ? preserveUnknown || allowedShieldedTypecodes.includes(item.typecode)
        : allowedShieldedTypecodes.includes(item.typecode);

    if (keep) {
      expectedDigests[item.typecode] = sha256Hex(item.data);
      keptItems.push(item);
    } else {
      strippedTypecodes.push(item.typecode);
    }
  }

  if (keptItems.length === 0) {
    throw new Error('no eligible shielded receiver retained after stripping');
  }

  const narrowedAddress = encodeUnifiedRaw(ua.network, ua.revision, keptItems);

  // Mandatory post-condition: re-decode and verify exact SHA-256 equality on every retained receiver.
  const redecoded = decodeZcashAddress(narrowedAddress);
  if (redecoded.hasTransparent) {
    throw new Error('narrowing invariant failed: output still contains transparent receiver');
  }
  const expectedKeys = Object.keys(expectedDigests).map(Number);
  if (redecoded.receivers.length !== expectedKeys.length) {
    throw new Error('narrowing invariant failed: receiver count mismatch');
  }
  for (const r of redecoded.receivers) {
    if (expectedDigests[r.typecode] !== r.sha256Digest) {
      throw new Error(`narrowing invariant failed: digest mismatch for typecode 0x${r.typecode.toString(16)}`);
    }
  }

  return {
    originalAddress: uaRaw,
    narrowedAddress,
    strippedTypecodes,
    retainedReceiverDigests: expectedDigests,
  };
}
