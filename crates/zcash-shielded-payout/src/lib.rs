//! ZIP-316/326 shielded ZEC payout validation, deterministic transparent-receiver stripping,
//! and data-driven provider policies (`ProviderShieldedPolicy`).
//!
//! Design invariants:
//! 1. Never silently drop unknown/future ZIP-316 receiver typecodes (PQC forward-compatibility).
//! 2. Deterministic narrowing strips transparent receivers (`P2pkh` / `P2sh`), re-encodes via
//!    `zcash_address`, re-decodes, and asserts bit-for-bit SHA-256 equality for every retained
//!    shielded receiver.
//! 3. Provider capabilities are data-driven by numeric ZIP-316 typecodes, not hardcoded branches.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zcash_address::unified::{self, Container, Encoding};
use zcash_address::{ConversionError, TryFromAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;

/// Standard ZIP-316 receiver typecodes.
pub const TYPECODE_P2PKH: u32 = 0x00;
pub const TYPECODE_P2SH: u32 = 0x01;
pub const TYPECODE_SAPLING: u32 = 0x02;
pub const TYPECODE_ORCHARD: u32 = 0x03;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZcashNetwork {
    Mainnet,
    Testnet,
    Regtest,
}

impl From<NetworkType> for ZcashNetwork {
    fn from(n: NetworkType) -> Self {
        match n {
            NetworkType::Main => Self::Mainnet,
            NetworkType::Test => Self::Testnet,
            NetworkType::Regtest => Self::Regtest,
        }
    }
}

impl From<ZcashNetwork> for NetworkType {
    fn from(n: ZcashNetwork) -> Self {
        match n {
            ZcashNetwork::Mainnet => NetworkType::Main,
            ZcashNetwork::Testnet => NetworkType::Test,
            ZcashNetwork::Regtest => NetworkType::Regtest,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFormat {
    TransparentP2pkh,
    TransparentP2sh,
    Sapling,
    Tex,
    Unified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiverKind {
    P2pkh,
    P2sh,
    Sapling,
    Orchard,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedReceiver {
    pub typecode: u32,
    pub kind: ReceiverKind,
    pub byte_length: usize,
    pub sha256_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedZcashAddress {
    pub raw: String,
    pub network: ZcashNetwork,
    pub format: AddressFormat,
    pub receivers: Vec<ParsedReceiver>,
    pub has_transparent: bool,
    pub has_shielded: bool,
    pub has_unknown_receiver: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MixedUaAction {
    StripTransparent,
    PassVerified,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReceiverAction {
    Preserve,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderShieldedPolicy {
    pub provider_id: String,
    pub policy_version: String,
    pub verified_at_iso: String,
    /// Numeric ZIP-316 typecodes accepted for shielded settlement (extensible for future PQ receivers).
    pub supported_receiver_typecodes: Vec<u32>,
    pub allows_standalone_sapling: bool,
    pub preferred_settlement_pool: String,
    pub mixed_ua_action: MixedUaAction,
    pub unknown_receiver_action: UnknownReceiverAction,
    #[serde(default)]
    pub max_memo_bytes_by_source_chain: BTreeMap<String, usize>,
    pub supports_origin_chain_refund: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RejectionCode {
    InvalidAddress,
    WrongNetwork,
    TransparentOnlyNotAllowed,
    StandaloneSaplingNotAllowed,
    NoSupportedShieldedReceiver,
    MixedUaNotAllowed,
    UnknownReceiverBlocked,
    MemoExceedsSourceChainLimit,
    NarrowingInvariantFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NarrowResult {
    pub original_address: String,
    pub narrowed_address: String,
    pub stripped_typecodes: Vec<u32>,
    pub retained_receiver_digests: BTreeMap<u32, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayoutContext {
    pub network: ZcashNetwork,
    #[serde(default)]
    pub source_chain: Option<String>,
    /// Extra memo bytes beyond the destination address itself (e.g. MAYA swap memo prefix/suffix).
    #[serde(default)]
    pub memo_overhead_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayoutResolution {
    pub eligible: bool,
    pub provider_id: String,
    pub effective_address: Option<String>,
    pub was_narrowed: bool,
    pub stripped_typecodes: Vec<u32>,
    pub retained_receiver_digests: BTreeMap<u32, String>,
    pub expected_pool: Option<String>,
    pub rejection_code: Option<RejectionCode>,
    pub human_reason: Option<String>,
}

#[derive(Debug, Error)]
pub enum PayoutError {
    #[error("invalid Zcash address: {0}")]
    InvalidAddress(String),
    #[error("address is not a Unified Address")]
    NotUnifiedAddress,
    #[error("no eligible shielded receiver retained after stripping")]
    NoRetainedShieldedReceiver,
    #[error("failed to re-encode Unified Address: {0}")]
    ReencodeFailed(String),
    #[error("narrowing invariant check failed: {0}")]
    InvariantFailed(String),
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn receiver_parts(r: &unified::Receiver) -> (u32, ReceiverKind, &[u8]) {
    match r {
        unified::Receiver::P2pkh(b) => (TYPECODE_P2PKH, ReceiverKind::P2pkh, b.as_slice()),
        unified::Receiver::P2sh(b) => (TYPECODE_P2SH, ReceiverKind::P2sh, b.as_slice()),
        unified::Receiver::Sapling(b) => (TYPECODE_SAPLING, ReceiverKind::Sapling, b.as_slice()),
        unified::Receiver::Orchard(b) => (TYPECODE_ORCHARD, ReceiverKind::Orchard, b.as_slice()),
        unified::Receiver::Unknown { typecode, data } => {
            (*typecode, ReceiverKind::Unknown, data.as_slice())
        }
    }
}

fn is_transparent_typecode(tc: u32) -> bool {
    tc == TYPECODE_P2PKH || tc == TYPECODE_P2SH
}

enum InternalAddress {
    P2pkh(NetworkType, [u8; 20]),
    P2sh(NetworkType, [u8; 20]),
    Sapling(NetworkType, [u8; 43]),
    Tex(NetworkType, [u8; 20]),
    Unified(NetworkType, unified::Address),
}

impl TryFromAddress for InternalAddress {
    type Error = &'static str;

    fn try_from_sprout(
        _net: NetworkType,
        _data: [u8; 64],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Err(ConversionError::User(
            "Sprout addresses are deprecated and unsupported",
        ))
    }

    fn try_from_sapling(
        net: NetworkType,
        data: [u8; 43],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self::Sapling(net, data))
    }

    fn try_from_unified(
        net: NetworkType,
        data: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self::Unified(net, data))
    }

    fn try_from_transparent_p2pkh(
        net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self::P2pkh(net, data))
    }

    fn try_from_transparent_p2sh(
        net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self::P2sh(net, data))
    }

    fn try_from_tex(
        net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self::Tex(net, data))
    }
}

fn parse_internal(raw: &str) -> Result<InternalAddress, PayoutError> {
    let parsed = ZcashAddress::try_from_encoded(raw)
        .map_err(|e| PayoutError::InvalidAddress(e.to_string()))?;
    parsed
        .convert::<InternalAddress>()
        .map_err(|e| PayoutError::InvalidAddress(e.to_string()))
}

/// Decode any supported Zcash address and classify all receivers (preserving unknown/future typecodes).
pub fn decode_zcash_address(raw: &str) -> Result<DecodedZcashAddress, PayoutError> {
    let internal = parse_internal(raw)?;
    match internal {
        InternalAddress::P2pkh(net, data) => Ok(DecodedZcashAddress {
            raw: raw.to_string(),
            network: net.into(),
            format: AddressFormat::TransparentP2pkh,
            receivers: vec![ParsedReceiver {
                typecode: TYPECODE_P2PKH,
                kind: ReceiverKind::P2pkh,
                byte_length: data.len(),
                sha256_digest: sha256_hex(&data),
            }],
            has_transparent: true,
            has_shielded: false,
            has_unknown_receiver: false,
        }),
        InternalAddress::P2sh(net, data) => Ok(DecodedZcashAddress {
            raw: raw.to_string(),
            network: net.into(),
            format: AddressFormat::TransparentP2sh,
            receivers: vec![ParsedReceiver {
                typecode: TYPECODE_P2SH,
                kind: ReceiverKind::P2sh,
                byte_length: data.len(),
                sha256_digest: sha256_hex(&data),
            }],
            has_transparent: true,
            has_shielded: false,
            has_unknown_receiver: false,
        }),
        InternalAddress::Tex(net, data) => Ok(DecodedZcashAddress {
            raw: raw.to_string(),
            network: net.into(),
            format: AddressFormat::Tex,
            receivers: vec![ParsedReceiver {
                typecode: TYPECODE_P2PKH,
                kind: ReceiverKind::P2pkh,
                byte_length: data.len(),
                sha256_digest: sha256_hex(&data),
            }],
            has_transparent: true,
            has_shielded: false,
            has_unknown_receiver: false,
        }),
        InternalAddress::Sapling(net, data) => Ok(DecodedZcashAddress {
            raw: raw.to_string(),
            network: net.into(),
            format: AddressFormat::Sapling,
            receivers: vec![ParsedReceiver {
                typecode: TYPECODE_SAPLING,
                kind: ReceiverKind::Sapling,
                byte_length: data.len(),
                sha256_digest: sha256_hex(&data),
            }],
            has_transparent: false,
            has_shielded: true,
            has_unknown_receiver: false,
        }),
        InternalAddress::Unified(net, ua) => {
            let mut receivers = Vec::new();
            let mut has_transparent = false;
            let mut has_shielded = false;
            let mut has_unknown_receiver = false;

            for item in ua.items() {
                let (tc, kind, bytes) = receiver_parts(&item);
                match kind {
                    ReceiverKind::P2pkh | ReceiverKind::P2sh => has_transparent = true,
                    ReceiverKind::Sapling | ReceiverKind::Orchard => has_shielded = true,
                    ReceiverKind::Unknown => has_unknown_receiver = true,
                }
                receivers.push(ParsedReceiver {
                    typecode: tc,
                    kind,
                    byte_length: bytes.len(),
                    sha256_digest: sha256_hex(bytes),
                });
            }

            Ok(DecodedZcashAddress {
                raw: raw.to_string(),
                network: net.into(),
                format: AddressFormat::Unified,
                receivers,
                has_transparent,
                has_shielded,
                has_unknown_receiver,
            })
        }
    }
}

/// Deterministically strip transparent receivers (`P2pkh` / `P2sh`) and optionally filter receivers
/// to `allowed_shielded_typecodes` from a ZIP-316 Unified Address, re-encoding via `zcash_address`
/// and proving bit-for-bit SHA-256 equality on every retained receiver.
pub fn narrow_to_shielded_ua(
    ua_raw: &str,
    allowed_shielded_typecodes: &[u32],
    preserve_unknown: bool,
) -> Result<NarrowResult, PayoutError> {
    let (net, revision, ua) =
        unified::Address::decode(ua_raw).map_err(|_| PayoutError::NotUnifiedAddress)?;

    let mut stripped_typecodes = Vec::new();
    let mut kept_items = Vec::new();
    let mut expected_digests = BTreeMap::new();

    for item in ua.items() {
        let (tc, kind, bytes) = receiver_parts(&item);
        if is_transparent_typecode(tc) {
            stripped_typecodes.push(tc);
            continue;
        }
        let keep = match kind {
            ReceiverKind::Unknown => preserve_unknown || allowed_shielded_typecodes.contains(&tc),
            _ => allowed_shielded_typecodes.contains(&tc),
        };
        if keep {
            expected_digests.insert(tc, sha256_hex(bytes));
            kept_items.push(unified::Uitem::Data(item));
        } else {
            stripped_typecodes.push(tc);
        }
    }

    if kept_items.is_empty() {
        return Err(PayoutError::NoRetainedShieldedReceiver);
    }

    let narrowed_ua = unified::Address::try_from_items(revision, kept_items)
        .map_err(|e| PayoutError::ReencodeFailed(e.to_string()))?;
    let narrowed_str = narrowed_ua.encode(&net);

    // Mandatory post-condition: re-decode and verify exact byte-for-byte digest match.
    let redecoded = decode_zcash_address(&narrowed_str)?;
    if redecoded.has_transparent {
        return Err(PayoutError::InvariantFailed(
            "narrowed UA still contains transparent receiver".to_string(),
        ));
    }
    if redecoded.receivers.len() != expected_digests.len() {
        return Err(PayoutError::InvariantFailed(
            "receiver count mismatch after re-decode".to_string(),
        ));
    }
    for r in &redecoded.receivers {
        match expected_digests.get(&r.typecode) {
            Some(expected) if expected == &r.sha256_digest => {}
            _ => {
                return Err(PayoutError::InvariantFailed(format!(
                    "digest mismatch for receiver typecode 0x{:02x}",
                    r.typecode
                )));
            }
        }
    }

    Ok(NarrowResult {
        original_address: ua_raw.to_string(),
        narrowed_address: narrowed_str,
        stripped_typecodes,
        retained_receiver_digests: expected_digests,
    })
}

/// Built-in NEAR Intents 1Click policy based on empirical dry-quote tests (Dec 2026).
pub fn near_intents_1click_policy() -> ProviderShieldedPolicy {
    ProviderShieldedPolicy {
        provider_id: "near_intents_1click".to_string(),
        policy_version: "2026-12-06".to_string(),
        verified_at_iso: "2026-12-06T00:00:00Z".to_string(),
        supported_receiver_typecodes: vec![TYPECODE_ORCHARD],
        allows_standalone_sapling: false,
        preferred_settlement_pool: "orchard_ironwood".to_string(),
        mixed_ua_action: MixedUaAction::StripTransparent,
        unknown_receiver_action: UnknownReceiverAction::Reject,
        max_memo_bytes_by_source_chain: BTreeMap::new(),
        supports_origin_chain_refund: true,
    }
}

/// Built-in MAYA Protocol policy based on live MAYANode verification (2026-12-06).
///
/// Empirical finding: post-NU6.3 (ZIP 2006), live `mayanode.mayachain.info` rejects
/// Orchard-only UAs (`Orchard outputs are disabled from NU6.3 (ZIP 2006)`) while
/// accepting Sapling-containing UAs and standalone `zs1` addresses. When MAYA adds
/// ZIP-326 Ironwood / Orchard support, adding `TYPECODE_ORCHARD` is a 1-line policy update.
pub fn maya_protocol_policy() -> ProviderShieldedPolicy {
    let mut memos = BTreeMap::new();
    // Bitcoin OP_RETURN limit is 80 bytes; full UAs exceed BTC OP_RETURN directly.
    memos.insert("BTC".to_string(), 80);
    // EVM, THORChain, MAYA, and ARB support larger memos/calldata.
    memos.insert("ETH".to_string(), 1024);
    memos.insert("ARB".to_string(), 1024);
    memos.insert("THOR".to_string(), 250);
    memos.insert("MAYA".to_string(), 250);

    ProviderShieldedPolicy {
        provider_id: "maya_protocol".to_string(),
        policy_version: "2026-12-06".to_string(),
        verified_at_iso: "2026-12-06T10:54:08Z".to_string(),
        supported_receiver_typecodes: vec![TYPECODE_SAPLING],
        allows_standalone_sapling: true,
        preferred_settlement_pool: "sapling".to_string(),
        mixed_ua_action: MixedUaAction::StripTransparent,
        unknown_receiver_action: UnknownReceiverAction::Preserve,
        max_memo_bytes_by_source_chain: memos,
        supports_origin_chain_refund: true,
    }
}

fn reject(provider_id: &str, code: RejectionCode, reason: impl Into<String>) -> PayoutResolution {
    PayoutResolution {
        eligible: false,
        provider_id: provider_id.to_string(),
        effective_address: None,
        was_narrowed: false,
        stripped_typecodes: vec![],
        retained_receiver_digests: BTreeMap::new(),
        expected_pool: None,
        rejection_code: Some(code),
        human_reason: Some(reason.into()),
    }
}

/// Evaluate whether `address` is eligible for a guaranteed shielded ZEC payout under `policy`.
pub fn resolve_shielded_payout(
    address: &str,
    policy: &ProviderShieldedPolicy,
    ctx: &PayoutContext,
) -> PayoutResolution {
    let decoded = match decode_zcash_address(address) {
        Ok(d) => d,
        Err(e) => {
            return reject(
                &policy.provider_id,
                RejectionCode::InvalidAddress,
                e.to_string(),
            )
        }
    };

    if decoded.network != ctx.network {
        return reject(
            &policy.provider_id,
            RejectionCode::WrongNetwork,
            format!(
                "address network {:?} does not match expected {:?}",
                decoded.network, ctx.network
            ),
        );
    }

    match decoded.format {
        AddressFormat::TransparentP2pkh | AddressFormat::TransparentP2sh | AddressFormat::Tex => {
            return reject(
                &policy.provider_id,
                RejectionCode::TransparentOnlyNotAllowed,
                "transparent-only Zcash addresses cannot guarantee shielded delivery",
            );
        }
        AddressFormat::Sapling => {
            if !policy.allows_standalone_sapling {
                return reject(
                    &policy.provider_id,
                    RejectionCode::StandaloneSaplingNotAllowed,
                    format!(
                        "provider {} does not support standalone Sapling (zs1) payouts",
                        policy.provider_id
                    ),
                );
            }
            if let Some(err) = check_memo_limit(address, policy, ctx) {
                return err;
            }
            let mut digests = BTreeMap::new();
            if let Some(r) = decoded.receivers.first() {
                digests.insert(r.typecode, r.sha256_digest.clone());
            }
            return PayoutResolution {
                eligible: true,
                provider_id: policy.provider_id.clone(),
                effective_address: Some(address.to_string()),
                was_narrowed: false,
                stripped_typecodes: vec![],
                retained_receiver_digests: digests,
                expected_pool: Some("sapling".to_string()),
                rejection_code: None,
                human_reason: None,
            };
        }
        AddressFormat::Unified => {}
    }

    if decoded.has_unknown_receiver
        && policy.unknown_receiver_action == UnknownReceiverAction::Reject
    {
        return reject(
            &policy.provider_id,
            RejectionCode::UnknownReceiverBlocked,
            format!(
                "provider {} rejects Unified Addresses containing unknown receiver typecodes",
                policy.provider_id
            ),
        );
    }

    let has_supported_shielded = decoded.receivers.iter().any(|r| {
        !is_transparent_typecode(r.typecode)
            && policy.supported_receiver_typecodes.contains(&r.typecode)
    });

    if !has_supported_shielded {
        return reject(
            &policy.provider_id,
            RejectionCode::NoSupportedShieldedReceiver,
            format!(
                "Unified Address contains no shielded receiver supported by {}",
                policy.provider_id
            ),
        );
    }

    let needs_narrowing = decoded.has_transparent
        || decoded.receivers.iter().any(|r| {
            !is_transparent_typecode(r.typecode)
                && r.kind != ReceiverKind::Unknown
                && !policy.supported_receiver_typecodes.contains(&r.typecode)
        });

    let (effective, was_narrowed, stripped, digests) = if decoded.has_transparent {
        match policy.mixed_ua_action {
            MixedUaAction::Reject => {
                return reject(
                    &policy.provider_id,
                    RejectionCode::MixedUaNotAllowed,
                    format!(
                        "provider {} policy forbids mixed Unified Addresses with transparent receivers",
                        policy.provider_id
                    ),
                );
            }
            MixedUaAction::StripTransparent => {
                let preserve_unknown =
                    policy.unknown_receiver_action == UnknownReceiverAction::Preserve;
                match narrow_to_shielded_ua(
                    address,
                    &policy.supported_receiver_typecodes,
                    preserve_unknown,
                ) {
                    Ok(n) => (
                        n.narrowed_address,
                        true,
                        n.stripped_typecodes,
                        n.retained_receiver_digests,
                    ),
                    Err(e) => {
                        return reject(
                            &policy.provider_id,
                            RejectionCode::NarrowingInvariantFailed,
                            e.to_string(),
                        );
                    }
                }
            }
            MixedUaAction::PassVerified => {
                let digests = decoded
                    .receivers
                    .iter()
                    .map(|r| (r.typecode, r.sha256_digest.clone()))
                    .collect();
                (address.to_string(), false, vec![], digests)
            }
        }
    } else if needs_narrowing {
        let preserve_unknown = policy.unknown_receiver_action == UnknownReceiverAction::Preserve;
        match narrow_to_shielded_ua(
            address,
            &policy.supported_receiver_typecodes,
            preserve_unknown,
        ) {
            Ok(n) => (
                n.narrowed_address,
                true,
                n.stripped_typecodes,
                n.retained_receiver_digests,
            ),
            Err(e) => {
                return reject(
                    &policy.provider_id,
                    RejectionCode::NarrowingInvariantFailed,
                    e.to_string(),
                );
            }
        }
    } else {
        let digests = decoded
            .receivers
            .iter()
            .map(|r| (r.typecode, r.sha256_digest.clone()))
            .collect();
        (address.to_string(), false, vec![], digests)
    };

    if let Some(err) = check_memo_limit(&effective, policy, ctx) {
        return err;
    }

    PayoutResolution {
        eligible: true,
        provider_id: policy.provider_id.clone(),
        effective_address: Some(effective),
        was_narrowed,
        stripped_typecodes: stripped,
        retained_receiver_digests: digests,
        expected_pool: Some(policy.preferred_settlement_pool.clone()),
        rejection_code: None,
        human_reason: None,
    }
}

fn check_memo_limit(
    effective_addr: &str,
    policy: &ProviderShieldedPolicy,
    ctx: &PayoutContext,
) -> Option<PayoutResolution> {
    let chain = ctx.source_chain.as_ref()?;
    let limit = policy.max_memo_bytes_by_source_chain.get(chain)?;
    let total_len = effective_addr.len() + ctx.memo_overhead_bytes;
    if total_len > *limit {
        return Some(reject(
            &policy.provider_id,
            RejectionCode::MemoExceedsSourceChainLimit,
            format!(
                "swap memo ({} bytes) exceeds {} limit ({} bytes) on {}",
                total_len, chain, limit, policy.provider_id
            ),
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_official_vectors() -> Vec<serde_json::Value> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packages/sdk/test/official_unified_address.json"
        );
        let raw = std::fs::read_to_string(path).expect("official_unified_address.json present");
        serde_json::from_str(&raw).expect("valid JSON test vectors")
    }

    #[test]
    fn decodes_all_60_official_zip316_vectors() {
        let rows = load_official_vectors();
        assert_eq!(rows.len(), 62);
        for (idx, row) in rows.iter().enumerate().skip(2) {
            let ua = row[6].as_str().expect("ua string");
            let decoded = decode_zcash_address(ua)
                .unwrap_or_else(|e| panic!("failed decoding row {idx}: {e}"));
            assert_eq!(decoded.network, ZcashNetwork::Mainnet);
            assert_eq!(decoded.format, AddressFormat::Unified);

            let exp_p2pkh = !row[0].is_null();
            let exp_p2sh = !row[1].is_null();
            let exp_sapling = !row[2].is_null();
            let exp_orchard = !row[3].is_null();

            assert_eq!(decoded.has_transparent, exp_p2pkh || exp_p2sh, "row {idx}");
            assert_eq!(
                decoded.has_shielded,
                exp_sapling || exp_orchard,
                "row {idx}"
            );
        }
    }

    #[test]
    fn near_policy_prevents_silent_transparent_downgrade_on_row2_and_strips_row5() {
        let rows = load_official_vectors();
        let near = near_intents_1click_policy();
        let ctx = PayoutContext {
            network: ZcashNetwork::Mainnet,
            source_chain: Some("ETH".to_string()),
            memo_overhead_bytes: 0,
        };

        // Row 2: P2PKH + Sapling (NO Orchard) -> MUST BE REJECTED (prevents silent transparent payout!)
        let row2 = rows[2][6].as_str().unwrap();
        let res2 = resolve_shielded_payout(row2, &near, &ctx);
        assert!(!res2.eligible);
        assert_eq!(
            res2.rejection_code,
            Some(RejectionCode::NoSupportedShieldedReceiver)
        );

        // Row 5: P2PKH + Sapling + Orchard -> MUST BE STRIPPED TO ORCHARD-ONLY UA
        let row5 = rows[5][6].as_str().unwrap();
        let orig5 = decode_zcash_address(row5).unwrap();
        let orig5_orchard = orig5
            .receivers
            .iter()
            .find(|r| r.typecode == TYPECODE_ORCHARD)
            .unwrap()
            .sha256_digest
            .clone();

        let res5 = resolve_shielded_payout(row5, &near, &ctx);
        assert!(res5.eligible);
        assert!(res5.was_narrowed);
        assert!(res5.stripped_typecodes.contains(&TYPECODE_P2PKH));
        assert_eq!(
            res5.retained_receiver_digests.get(&TYPECODE_ORCHARD),
            Some(&orig5_orchard)
        );

        let eff5 = decode_zcash_address(res5.effective_address.as_ref().unwrap()).unwrap();
        assert!(!eff5.has_transparent);
        assert_eq!(eff5.receivers.len(), 1);
        assert_eq!(eff5.receivers[0].typecode, TYPECODE_ORCHARD);
        assert_eq!(eff5.receivers[0].sha256_digest, orig5_orchard);

        // Row 29: Orchard-only -> passes intact without narrowing
        let row29 = rows[29][6].as_str().unwrap();
        let res29 = resolve_shielded_payout(row29, &near, &ctx);
        assert!(res29.eligible);
        assert!(!res29.was_narrowed);
        assert_eq!(res29.effective_address.as_deref(), Some(row29));

        // Row 47: Sapling-only -> rejected by NEAR policy
        let row47 = rows[47][6].as_str().unwrap();
        let res47 = resolve_shielded_payout(row47, &near, &ctx);
        assert!(!res47.eligible);
        assert_eq!(
            res47.rejection_code,
            Some(RejectionCode::NoSupportedShieldedReceiver)
        );
    }

    #[test]
    fn maya_policy_handles_sapling_stripping_and_btc_memo_limit() {
        let rows = load_official_vectors();
        let maya = maya_protocol_policy();

        // Row 2 (P2PKH + Sapling) on ETH -> stripped to Sapling-only UA and ACCEPTED by MAYA!
        let row2 = rows[2][6].as_str().unwrap();
        let eth_ctx = PayoutContext {
            network: ZcashNetwork::Mainnet,
            source_chain: Some("ETH".to_string()),
            memo_overhead_bytes: 12, // e.g. "=:ZEC.ZEC:"
        };
        let res_eth = resolve_shielded_payout(row2, &maya, &eth_ctx);
        assert!(res_eth.eligible);
        assert!(res_eth.was_narrowed);
        assert_eq!(res_eth.stripped_typecodes, vec![TYPECODE_P2PKH]);

        // Same UA on BTC -> rejected cleanly because UA + memo exceeds 80-byte OP_RETURN limit!
        let btc_ctx = PayoutContext {
            network: ZcashNetwork::Mainnet,
            source_chain: Some("BTC".to_string()),
            memo_overhead_bytes: 12,
        };
        let res_btc = resolve_shielded_payout(row2, &maya, &btc_ctx);
        assert!(!res_btc.eligible);
        assert_eq!(
            res_btc.rejection_code,
            Some(RejectionCode::MemoExceedsSourceChainLimit)
        );

        // Row 29 (Orchard-only UA) -> rejected pre-quote on MAYA due to NU6.3 (ZIP 2006) Orchard-output disablement
        let row29 = rows[29][6].as_str().unwrap();
        let res_orchard_only = resolve_shielded_payout(row29, &maya, &eth_ctx);
        assert!(!res_orchard_only.eligible);
        assert_eq!(
            res_orchard_only.rejection_code,
            Some(RejectionCode::NoSupportedShieldedReceiver)
        );
    }

    #[test]
    fn preserves_unknown_future_pq_receiver_typecode() {
        // Construct a synthetic UA containing P2PKH + Orchard + synthetic PQ typecode 0x05
        let future_pq_typecode: u32 = 0x05;
        let pq_payload = vec![0xABu8; 64];
        let items = vec![
            unified::Receiver::P2pkh([0x11u8; 20]),
            unified::Receiver::Orchard([0x22u8; 43]),
            unified::Receiver::Unknown {
                typecode: future_pq_typecode,
                data: pq_payload.clone(),
            },
        ];
        let ua = unified::Address::try_from_items(
            unified::Revision::R0,
            items.into_iter().map(unified::Uitem::Data).collect(),
        )
        .expect("valid synthetic UA");
        let encoded = ua.encode(&NetworkType::Main);

        let decoded = decode_zcash_address(&encoded).expect("decode synthetic UA");
        assert!(decoded.has_unknown_receiver);
        assert!(decoded.has_transparent);
        assert!(decoded
            .receivers
            .iter()
            .any(|r| r.typecode == future_pq_typecode && r.kind == ReceiverKind::Unknown));

        // Narrowing with preserve_unknown=true strips P2PKH while preserving both Orchard & PQ receiver!
        let narrowed = narrow_to_shielded_ua(&encoded, &[TYPECODE_ORCHARD], true).unwrap();
        assert_eq!(narrowed.stripped_typecodes, vec![TYPECODE_P2PKH]);
        assert_eq!(
            narrowed.retained_receiver_digests.get(&future_pq_typecode),
            Some(&sha256_hex(&pq_payload))
        );
    }
}
