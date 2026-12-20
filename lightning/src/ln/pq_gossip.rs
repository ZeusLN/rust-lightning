// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Experimental Milestone M5 public post-quantum gossip primitives:
//!
//! - Dedicated gossip SHRINCS identity (`PqGossipKeypair`), strictly isolated
//!   from channel funding SHRINCS keys so gossip chatter can never deplete a
//!   channel's stateful signing tree.
//! - Canonical `node_announcement` TLV `65541` binding a node's 48-byte
//!   `shrincs_gossip_pubkey` to its 33-byte secp256k1 `node_id` via an ECDSA
//!   cross-signature.
//! - `PqChannelAnnouncement` (`PQ_MSG_CHANNEL_ANNOUNCEMENT = 33023`, modeled on
//!   Taproot Gossip 1.75) carrying P2MR funding descriptor keys, hybrid node
//!   and funding proofs, and on-chain `OP_2 <merkle_root>` reconstruction.
//! - `channel_update` gossip SHRINCS authentication TLV (`65543`).

use bdk_shrincs::{PublicKey as ShrincsPk, SecretKey as ShrincsSk, Structure};
use bitcoin::constants::ChainHash;
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::script::ScriptBuf;
use bitcoin::secp256k1::{self, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};

use crate::ln::chan_utils_p2mr::{
	build_funding_tree, P521PublicKey, PqChannelMode, PqSignature, ShrincsPublicKey,
	P521_PUBLIC_KEY_SIZE, SHRINCS_PUBLIC_KEY_SIZE,
};
use crate::ln::msgs::DecodeError;
use crate::ln::wire::Type as WireType;
use crate::sign::pq::{verify_pq_signature, PqChannelSigner, PqRole, ShrincsCounterStore};
use crate::sync::Arc;
use crate::types::features::ChannelTypeFeatures;
use crate::util::ser::{BigSize, Readable, Writeable, Writer};

use crate::prelude::*;

/// Experimental odd BOLT 1 TLV type (`>= 65536`) in `UnsignedNodeAnnouncement::excess_data`
/// carrying `shrincs_gossip_pubkey(48 B) || node_id_ecdsa_binding_sig(64 B)`.
pub const NODE_ANNOUNCEMENT_TLV_SHRINCS_GOSSIP_PK: u64 = 65541;
/// Exact payload byte length of [`NODE_ANNOUNCEMENT_TLV_SHRINCS_GOSSIP_PK`]: `48 + 64 = 112`.
pub const SHRINCS_GOSSIP_TLV_LEN: usize = SHRINCS_PUBLIC_KEY_SIZE + 64;
/// Experimental odd BOLT 1 custom message ID (`>= 32768`) for `channel_announcement_pq`.
pub const PQ_MSG_CHANNEL_ANNOUNCEMENT: u16 = 33023;
/// Experimental odd BOLT 1 TLV type (`>= 65536`) attaching a dedicated gossip SHRINCS
/// signature to `UnsignedChannelUpdate::excess_data`.
pub const TLV_CHANNEL_UPDATE_SHRINCS_SIG: u64 = 65543;
/// Default balanced FXMSS depth for dedicated gossip SHRINCS keys (`2^12 = 4,096` stateful sigs).
pub const DEFAULT_GOSSIP_SHRINCS_DEPTH: u8 = 12;
/// Domain separation context for all gossip SHRINCS signatures (distinct from on-chain spends).
pub const GOSSIP_SHRINCS_CTX: &[u8] = b"lightning-pq-gossip-v1";

const GOSSIP_KEY_DERIVE_DOMAIN: &[u8] = b"lightning-pq-gossip-key-v1";
const GOSSIP_BIND_DOMAIN: &[u8] = b"lightning-pq-gossip-bind-v1";
const CHAN_ANN_DIGEST_DOMAIN: &[u8] = b"lightning-pq-chan-ann-v1";
const CHAN_ANN_FUNDING_DOMAIN_SECP: &[u8] = b"lightning-pq-chan-ann-funding-secp-v1";
const CHAN_ANN_FUNDING_DOMAIN_P521: &[u8] = b"lightning-pq-chan-ann-funding-p521-v1";
const CHAN_ANN_FUNDING_DOMAIN_SHRINCS: &[u8] = b"lightning-pq-chan-ann-funding-shrincs-v1";
const CHAN_UPDATE_DIGEST_DOMAIN: &[u8] = b"lightning-pq-chan-update-v1";
const MAX_SHRINCS_SIG_WIRE_LEN: usize = 8192;

/// Error returned by Milestone M5 PQ gossip operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqGossipError {
	/// SHRINCS tree depth outside `1..=16`.
	InvalidDepth(u8),
	/// Invalid secp256k1 or P-521 key/signature encoding.
	InvalidKeyEncoding,
	/// Signature or binding proof verification failed.
	InvalidSignature,
	/// Malformed BOLT 1 BigSize TLV stream.
	InvalidTlv(&'static str),
	/// Channel features do not match the declared `PqChannelMode`.
	InvalidChannelMode,
	/// BOLT 7 requires `node_id_1 < node_id_2` lexicographically.
	InvalidNodeOrder,
	/// Reconstructed P2MR funding scriptPubKey does not match the on-chain funding output.
	ScriptMismatch,
	/// Underlying signer or counter store failure.
	SignerError,
	/// A node attempted to reuse a channel funding SHRINCS key as its gossip SHRINCS key.
	GossipKeyReusesFundingKey,
	/// Gossip SHRINCS signature was supplied without a bound `shrincs_gossip_pubkey`.
	MissingGossipPubkey,
}

/// Dedicated gossip SHRINCS keypair, strictly isolated from channel funding keys.
pub struct PqGossipKeypair {
	sk: ShrincsSk,
	pk: ShrincsPublicKey,
	capacity: u64,
	counter_store: Arc<dyn ShrincsCounterStore>,
}

impl PqGossipKeypair {
	/// Deterministically derives a dedicated gossip SHRINCS keypair from a 32-byte seed.
	///
	/// Uses `GOSSIP_KEY_DERIVE_DOMAIN` so gossip keys are cryptographically independent from
	/// channel funding and wallet SHRINCS keys even when rooted in the same master seed.
	pub fn derive_from_seed(
		seed: &[u8; 32], depth: u8, counter_store: Arc<dyn ShrincsCounterStore>,
	) -> Result<Self, PqGossipError> {
		if depth == 0 || depth > 16 {
			return Err(PqGossipError::InvalidDepth(depth));
		}
		let structure = Structure::balanced(depth).map_err(|_| PqGossipError::InvalidDepth(depth))?;
		let mut e1 = Sha256::engine();
		e1.input(GOSSIP_KEY_DERIVE_DOMAIN);
		e1.input(&[depth, 1]);
		e1.input(seed);
		let h1 = Sha256::from_engine(e1).to_byte_array();
		let mut e2 = Sha256::engine();
		e2.input(GOSSIP_KEY_DERIVE_DOMAIN);
		e2.input(&[depth, 2]);
		e2.input(seed);
		let h2 = Sha256::from_engine(e2).to_byte_array();
		let mut seed48 = [0u8; 48];
		seed48[..32].copy_from_slice(&h1);
		seed48[32..48].copy_from_slice(&h2[..16]);
		let (sk, pk_obj) =
			bdk_shrincs::keygen(&seed48, structure).map_err(|_| PqGossipError::SignerError)?;
		let capacity = 1u64 << depth;
		Ok(Self { sk, pk: *pk_obj.as_bytes(), capacity, counter_store })
	}

	/// Returns the 48-byte `shrincs_gossip_pubkey`.
	pub fn pubkey(&self) -> ShrincsPublicKey {
		self.pk
	}

	/// Returns remaining compact stateful gossip signatures, or `None` when operating stateless.
	pub fn remaining_stateful(&self) -> Option<u64> {
		self.counter_store.remaining_stateful(&self.pk, self.capacity)
	}

	/// Signs a 32-byte gossip digest under [`GOSSIP_SHRINCS_CTX`].
	///
	/// Allocates a stateful counter via `counter_store` unless `force_stateless` is `true` or
	/// the store returns `Ok(None)`, in which case it safely falls back to stateless SLH-DSA.
	pub fn sign_gossip_digest(
		&self, digest: &[u8; 32], force_stateless: bool,
	) -> Result<Vec<u8>, PqGossipError> {
		let counter_opt = if force_stateless {
			None
		} else {
			self.counter_store
				.allocate_counter(&self.pk, self.capacity)
				.map_err(|_| PqGossipError::SignerError)?
		};
		bdk_shrincs::sign(digest, GOSSIP_SHRINCS_CTX, &self.sk, counter_opt, None)
			.map_err(|_| PqGossipError::SignerError)
	}
}

/// Verifies a gossip SHRINCS signature over `digest` under [`GOSSIP_SHRINCS_CTX`].
pub fn verify_gossip_signature(
	pubkey: &ShrincsPublicKey, digest: &[u8; 32], sig: &[u8],
) -> bool {
	if sig.is_empty() || sig.len() > MAX_SHRINCS_SIG_WIRE_LEN {
		return false;
	}
	let pk = ShrincsPk::from_bytes(*pubkey);
	bdk_shrincs::verify(digest, sig, GOSSIP_SHRINCS_CTX, &pk)
}

/// Computes the domain-separated 32-byte digest binding `shrincs_gossip_pk` to `node_id`.
pub fn gossip_key_binding_digest(
	node_id: &PublicKey, shrincs_gossip_pk: &ShrincsPublicKey,
) -> [u8; 32] {
	let mut engine = Sha256::engine();
	engine.input(GOSSIP_BIND_DOMAIN);
	engine.input(&node_id.serialize());
	engine.input(shrincs_gossip_pk);
	Sha256::from_engine(engine).to_byte_array()
}

/// Signs the secp256k1 ECDSA cross-signature binding `shrincs_gossip_pk` to `node_seckey`'s `node_id`.
pub fn sign_shrincs_gossip_binding(
	node_seckey: &SecretKey, shrincs_gossip_pk: &ShrincsPublicKey,
) -> [u8; 64] {
	let secp = Secp256k1::signing_only();
	let node_id = PublicKey::from_secret_key(&secp, node_seckey);
	let digest = gossip_key_binding_digest(&node_id, shrincs_gossip_pk);
	let msg = Message::from_digest(digest);
	secp.sign_ecdsa(&msg, node_seckey).serialize_compact()
}

/// Verifies the secp256k1 ECDSA cross-signature binding `shrincs_gossip_pk` to `node_id`.
pub fn verify_shrincs_gossip_binding(
	node_id: &PublicKey, shrincs_gossip_pk: &ShrincsPublicKey, sig_bytes: &[u8; 64],
) -> bool {
	let Ok(sig) = secp256k1::ecdsa::Signature::from_compact(sig_bytes) else {
		return false;
	};
	let secp = Secp256k1::verification_only();
	let digest = gossip_key_binding_digest(node_id, shrincs_gossip_pk);
	let msg = Message::from_digest(digest);
	secp.verify_ecdsa(&msg, &sig, node_id).is_ok()
}

/// Encodes canonical BigSize TLV `65541` (`shrincs_gossip_pk(48 B) || binding_sig(64 B)`)
/// for `UnsignedNodeAnnouncement::excess_data`.
pub fn encode_shrincs_gossip_node_tlv(
	shrincs_gossip_pk: &ShrincsPublicKey, binding_sig: &[u8; 64],
) -> Result<Vec<u8>, PqGossipError> {
	let mut out = Vec::with_capacity(5 + 1 + SHRINCS_GOSSIP_TLV_LEN);
	BigSize(NODE_ANNOUNCEMENT_TLV_SHRINCS_GOSSIP_PK)
		.write(&mut out)
		.map_err(|_| PqGossipError::InvalidTlv("failed to encode TLV type"))?;
	BigSize(SHRINCS_GOSSIP_TLV_LEN as u64)
		.write(&mut out)
		.map_err(|_| PqGossipError::InvalidTlv("failed to encode TLV len"))?;
	out.extend_from_slice(shrincs_gossip_pk);
	out.extend_from_slice(binding_sig);
	Ok(out)
}

/// Decodes and verifies TLV `65541` from `UnsignedNodeAnnouncement::excess_data`.
///
/// Validates canonical BigSize encodings, strictly ascending TLV types, absence of unknown
/// even TLVs, exact `112 B` payload length, and the ECDSA cross-signature against `node_id`.
pub fn decode_shrincs_gossip_node_tlv(
	excess_data: &[u8], node_id: &PublicKey,
) -> Result<Option<ShrincsPublicKey>, PqGossipError> {
	let mut cursor = excess_data;
	let mut prev_type: Option<u64> = None;
	let mut found: Option<ShrincsPublicKey> = None;

	while !cursor.is_empty() {
		let tlv_type = BigSize::read(&mut cursor)
			.map_err(|_| PqGossipError::InvalidTlv("invalid BigSize TLV type"))?
			.0;
		if let Some(prev) = prev_type {
			if tlv_type <= prev {
				return Err(PqGossipError::InvalidTlv("non-ascending TLV types"));
			}
		}
		prev_type = Some(tlv_type);

		let len_u64 = BigSize::read(&mut cursor)
			.map_err(|_| PqGossipError::InvalidTlv("invalid BigSize TLV length"))?
			.0;
		let len = usize::try_from(len_u64)
			.map_err(|_| PqGossipError::InvalidTlv("TLV length overflow"))?;
		if cursor.len() < len {
			return Err(PqGossipError::InvalidTlv("truncated TLV value"));
		}
		let (val, rest) = cursor.split_at(len);
		cursor = rest;

		if tlv_type == NODE_ANNOUNCEMENT_TLV_SHRINCS_GOSSIP_PK {
			if val.len() != SHRINCS_GOSSIP_TLV_LEN {
				return Err(PqGossipError::InvalidTlv("invalid shrincs_gossip_pubkey TLV length"));
			}
			let mut pk = [0u8; SHRINCS_PUBLIC_KEY_SIZE];
			pk.copy_from_slice(&val[..SHRINCS_PUBLIC_KEY_SIZE]);
			let mut sig = [0u8; 64];
			sig.copy_from_slice(&val[SHRINCS_PUBLIC_KEY_SIZE..]);
			if !verify_shrincs_gossip_binding(node_id, &pk, &sig) {
				return Err(PqGossipError::InvalidSignature);
			}
			found = Some(pk);
		} else if tlv_type % 2 == 0 {
			return Err(PqGossipError::InvalidTlv("unknown even TLV"));
		}
	}

	Ok(found)
}

/// Computes the domain-separated 32-byte digest for signing `UnsignedChannelUpdate` bytes
/// with a dedicated gossip SHRINCS key.
pub fn channel_update_gossip_digest(unsigned_channel_update_bytes: &[u8]) -> [u8; 32] {
	let mut engine = Sha256::engine();
	engine.input(CHAN_UPDATE_DIGEST_DOMAIN);
	engine.input(unsigned_channel_update_bytes);
	Sha256::from_engine(engine).to_byte_array()
}

/// Encodes canonical BigSize TLV `65543` carrying a gossip SHRINCS signature for `channel_update`.
pub fn encode_channel_update_shrincs_tlv(sig: &[u8]) -> Result<Vec<u8>, PqGossipError> {
	if sig.is_empty() || sig.len() > MAX_SHRINCS_SIG_WIRE_LEN {
		return Err(PqGossipError::InvalidSignature);
	}
	let mut out = Vec::with_capacity(8 + sig.len());
	BigSize(TLV_CHANNEL_UPDATE_SHRINCS_SIG)
		.write(&mut out)
		.map_err(|_| PqGossipError::InvalidTlv("failed to encode TLV type"))?;
	BigSize(sig.len() as u64)
		.write(&mut out)
		.map_err(|_| PqGossipError::InvalidTlv("failed to encode TLV len"))?;
	out.extend_from_slice(sig);
	Ok(out)
}

/// Decodes TLV `65543` from `UnsignedChannelUpdate::excess_data`.
pub fn decode_channel_update_shrincs_tlv(
	excess_data: &[u8],
) -> Result<Option<Vec<u8>>, PqGossipError> {
	let mut cursor = excess_data;
	let mut prev_type: Option<u64> = None;
	let mut found: Option<Vec<u8>> = None;

	while !cursor.is_empty() {
		let tlv_type = BigSize::read(&mut cursor)
			.map_err(|_| PqGossipError::InvalidTlv("invalid BigSize TLV type"))?
			.0;
		if let Some(prev) = prev_type {
			if tlv_type <= prev {
				return Err(PqGossipError::InvalidTlv("non-ascending TLV types"));
			}
		}
		prev_type = Some(tlv_type);

		let len_u64 = BigSize::read(&mut cursor)
			.map_err(|_| PqGossipError::InvalidTlv("invalid BigSize TLV length"))?
			.0;
		let len = usize::try_from(len_u64)
			.map_err(|_| PqGossipError::InvalidTlv("TLV length overflow"))?;
		if cursor.len() < len {
			return Err(PqGossipError::InvalidTlv("truncated TLV value"));
		}
		let (val, rest) = cursor.split_at(len);
		cursor = rest;

		if tlv_type == TLV_CHANNEL_UPDATE_SHRINCS_SIG {
			if val.is_empty() || val.len() > MAX_SHRINCS_SIG_WIRE_LEN {
				return Err(PqGossipError::InvalidTlv("invalid gossip SHRINCS signature length"));
			}
			found = Some(val.to_vec());
		} else if tlv_type % 2 == 0 {
			return Err(PqGossipError::InvalidTlv("unknown even TLV"));
		}
	}

	Ok(found)
}

/// Experimental public PQ channel announcement (`PQ_MSG_CHANNEL_ANNOUNCEMENT = 33023`),
/// modeled on Taproot Gossip 1.75 for BIP 360 P2MR Hashcover / Hashstone channels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqChannelAnnouncement {
	/// Target chain genesis hash.
	pub chain_hash: ChainHash,
	/// Short channel ID locating the confirmed funding UTXO.
	pub short_channel_id: u64,
	/// Channel type feature flags identifying the exact P2MR mode.
	pub features: ChannelTypeFeatures,
	/// Explicit PQ channel funding script mode (must agree with `features`).
	pub mode: PqChannelMode,
	/// Funding key generation (`0` at open, incremented per splice).
	pub funding_gen: u32,
	/// Lexicographically smaller node identity pubkey (BOLT 7 ordering).
	pub node_id_1: PublicKey,
	/// Lexicographically larger node identity pubkey (BOLT 7 ordering).
	pub node_id_2: PublicKey,
	/// Node 1 funding secp256k1 x-only pubkey at `funding_gen`.
	pub funding_secp_1: XOnlyPublicKey,
	/// Node 2 funding secp256k1 x-only pubkey at `funding_gen`.
	pub funding_secp_2: XOnlyPublicKey,
	/// Node 1 funding Hashstone P-521 packed66 pubkey at `funding_gen`.
	pub funding_p521_1: P521PublicKey,
	/// Node 2 funding Hashstone P-521 packed66 pubkey at `funding_gen`.
	pub funding_p521_2: P521PublicKey,
	/// Node 1 funding 48-byte SHRINCS pubkey at `funding_gen`.
	pub funding_shrincs_1: ShrincsPublicKey,
	/// Node 2 funding 48-byte SHRINCS pubkey at `funding_gen`.
	pub funding_shrincs_2: ShrincsPublicKey,
	/// Node 1 ECDSA signature over `announcement_digest()`.
	pub node_sig_1: [u8; 64],
	/// Node 2 ECDSA signature over `announcement_digest()`.
	pub node_sig_2: [u8; 64],
	/// Node 1 wire-encoded [`PqSignature`] proving control of its P2MR funding keys.
	pub funding_proof_1: Vec<u8>,
	/// Node 2 wire-encoded [`PqSignature`] proving control of its P2MR funding keys.
	pub funding_proof_2: Vec<u8>,
	/// Optional Node 1 dedicated gossip SHRINCS signature over `announcement_digest()`.
	pub gossip_shrincs_sig_1: Option<Vec<u8>>,
	/// Optional Node 2 dedicated gossip SHRINCS signature over `announcement_digest()`.
	pub gossip_shrincs_sig_2: Option<Vec<u8>>,
}

fn mode_to_u8(mode: PqChannelMode) -> u8 {
	match mode {
		PqChannelMode::Hybrid => 1,
		PqChannelMode::PureShrincs => 2,
		PqChannelMode::TripleBagged => 3,
		PqChannelMode::P521Shrincs => 4,
		PqChannelMode::EccP521 => 5,
		PqChannelMode::PureP521 => 6,
		PqChannelMode::HashstoneTree => 7,
	}
}

fn mode_from_u8(byte: u8) -> Result<PqChannelMode, DecodeError> {
	match byte {
		1 => Ok(PqChannelMode::Hybrid),
		2 => Ok(PqChannelMode::PureShrincs),
		3 => Ok(PqChannelMode::TripleBagged),
		4 => Ok(PqChannelMode::P521Shrincs),
		5 => Ok(PqChannelMode::EccP521),
		6 => Ok(PqChannelMode::PureP521),
		7 => Ok(PqChannelMode::HashstoneTree),
		_ => Err(DecodeError::InvalidValue),
	}
}

impl PqChannelAnnouncement {
	/// Computes the domain-separated 32-byte digest covering all unsigned announcement fields.
	pub fn announcement_digest(&self) -> [u8; 32] {
		let mut engine = Sha256::engine();
		engine.input(CHAN_ANN_DIGEST_DOMAIN);
		engine.input(&self.chain_hash.to_bytes());
		engine.input(&self.short_channel_id.to_be_bytes());
		let feat_bytes = self.features.encode();
		engine.input(&(feat_bytes.len() as u16).to_be_bytes());
		engine.input(&feat_bytes);
		engine.input(&[mode_to_u8(self.mode)]);
		engine.input(&self.funding_gen.to_be_bytes());
		engine.input(&self.node_id_1.serialize());
		engine.input(&self.node_id_2.serialize());
		engine.input(&self.funding_secp_1.serialize());
		engine.input(&self.funding_secp_2.serialize());
		engine.input(&self.funding_p521_1);
		engine.input(&self.funding_p521_2);
		engine.input(&self.funding_shrincs_1);
		engine.input(&self.funding_shrincs_2);
		Sha256::from_engine(engine).to_byte_array()
	}

	/// Computes per-key-version funding proof digests `(secp, p521, shrincs)` derived from
	/// `announcement_digest()` so channel funding keys never share a domain with spend sighashes.
	pub fn funding_proof_digests(&self) -> ([u8; 32], [u8; 32], [u8; 32]) {
		let base = self.announcement_digest();
		let tag = |domain: &[u8]| -> [u8; 32] {
			let mut e = Sha256::engine();
			e.input(domain);
			e.input(&base);
			Sha256::from_engine(e).to_byte_array()
		};
		(
			tag(CHAN_ANN_FUNDING_DOMAIN_SECP),
			tag(CHAN_ANN_FUNDING_DOMAIN_P521),
			tag(CHAN_ANN_FUNDING_DOMAIN_SHRINCS),
		)
	}

	/// Reconstructs the expected on-chain BIP 360 P2MR `OP_2 <merkle_root>` funding
	/// scriptPubKey from the announced descriptor keys.
	pub fn expected_funding_script_pubkey(&self) -> ScriptBuf {
		build_funding_tree(
			self.mode,
			&self.funding_shrincs_1,
			&self.funding_shrincs_2,
			&self.funding_secp_1,
			&self.funding_secp_2,
			&self.funding_p521_1,
			&self.funding_p521_2,
		)
		.tree
		.script_pubkey
	}

	/// Signs this node's funding proof using `signer` (preferring stateless signing when
	/// `prefer_stateless` is true to preserve stateful commitment signatures).
	pub fn sign_funding_proof<S: PqChannelSigner>(
		&self, signer: &S, prefer_stateless: bool,
	) -> Result<Vec<u8>, PqGossipError> {
		let (d_secp, d_p521, d_shrincs) = self.funding_proof_digests();
		let sig = signer
			.sign_p2mr_input(PqRole::Funding, &d_secp, &d_p521, &d_shrincs, prefer_stateless)
			.map_err(|_| PqGossipError::SignerError)?;
		Ok(sig.to_wire_bytes())
	}

	/// Verifies the announcement end-to-end against the on-chain funding `scriptPubKey` and
	/// each node's optional bound `shrincs_gossip_pubkey`.
	///
	/// Enforces:
	/// 1. Canonical BOLT 7 node ordering (`node_id_1 < node_id_2`).
	/// 2. Consistency between `features` and `mode`.
	/// 3. Byte-for-byte match between reconstructed P2MR `OP_2 <merkle_root>` and `onchain_funding_spk`.
	/// 4. Valid ECDSA `node_sig_1` and `node_sig_2` over `announcement_digest()`.
	/// 5. Valid hybrid `funding_proof_1` and `funding_proof_2` matching `self.mode`.
	/// 6. Strict SHRINCS key isolation: bound gossip SHRINCS keys must NOT equal funding SHRINCS keys.
	/// 7. Valid dedicated gossip SHRINCS signatures whenever present.
	pub fn verify(
		&self, onchain_funding_spk: &ScriptBuf, gossip_pk_1: Option<&ShrincsPublicKey>,
		gossip_pk_2: Option<&ShrincsPublicKey>,
	) -> Result<(), PqGossipError> {
		if self.node_id_1.serialize() >= self.node_id_2.serialize() {
			return Err(PqGossipError::InvalidNodeOrder);
		}
		let expected_mode = PqChannelMode::from_crypto_type(self.features.channel_crypto_type())
			.ok_or(PqGossipError::InvalidChannelMode)?;
		if expected_mode != self.mode {
			return Err(PqGossipError::InvalidChannelMode);
		}
		if self.expected_funding_script_pubkey() != *onchain_funding_spk {
			return Err(PqGossipError::ScriptMismatch);
		}

		// Enforce strict isolation between channel funding SHRINCS keys and node gossip SHRINCS keys.
		if let Some(gpk1) = gossip_pk_1 {
			if *gpk1 == self.funding_shrincs_1 || *gpk1 == self.funding_shrincs_2 {
				return Err(PqGossipError::GossipKeyReusesFundingKey);
			}
		}
		if let Some(gpk2) = gossip_pk_2 {
			if *gpk2 == self.funding_shrincs_1 || *gpk2 == self.funding_shrincs_2 {
				return Err(PqGossipError::GossipKeyReusesFundingKey);
			}
		}

		let ann_digest = self.announcement_digest();
		let secp = Secp256k1::verification_only();
		let msg = Message::from_digest(ann_digest);

		let sig1 = secp256k1::ecdsa::Signature::from_compact(&self.node_sig_1)
			.map_err(|_| PqGossipError::InvalidKeyEncoding)?;
		let sig2 = secp256k1::ecdsa::Signature::from_compact(&self.node_sig_2)
			.map_err(|_| PqGossipError::InvalidKeyEncoding)?;
		secp.verify_ecdsa(&msg, &sig1, &self.node_id_1)
			.map_err(|_| PqGossipError::InvalidSignature)?;
		secp.verify_ecdsa(&msg, &sig2, &self.node_id_2)
			.map_err(|_| PqGossipError::InvalidSignature)?;

		let (d_secp, d_p521, d_shrincs) = self.funding_proof_digests();
		let fp1 = PqSignature::from_wire_bytes(self.mode, &self.funding_proof_1, false)
			.map_err(|_| PqGossipError::InvalidSignature)?;
		let fp2 = PqSignature::from_wire_bytes(self.mode, &self.funding_proof_2, false)
			.map_err(|_| PqGossipError::InvalidSignature)?;
		if !verify_pq_signature(
			self.mode,
			&self.funding_secp_1,
			&self.funding_p521_1,
			&self.funding_shrincs_1,
			&d_secp,
			&d_p521,
			&d_shrincs,
			&fp1,
		) {
			return Err(PqGossipError::InvalidSignature);
		}
		if !verify_pq_signature(
			self.mode,
			&self.funding_secp_2,
			&self.funding_p521_2,
			&self.funding_shrincs_2,
			&d_secp,
			&d_p521,
			&d_shrincs,
			&fp2,
		) {
			return Err(PqGossipError::InvalidSignature);
		}

		if let Some(gsig1) = self.gossip_shrincs_sig_1.as_deref() {
			let gpk1 = gossip_pk_1.ok_or(PqGossipError::MissingGossipPubkey)?;
			if !verify_gossip_signature(gpk1, &ann_digest, gsig1) {
				return Err(PqGossipError::InvalidSignature);
			}
		}
		if let Some(gsig2) = self.gossip_shrincs_sig_2.as_deref() {
			let gpk2 = gossip_pk_2.ok_or(PqGossipError::MissingGossipPubkey)?;
			if !verify_gossip_signature(gpk2, &ann_digest, gsig2) {
				return Err(PqGossipError::InvalidSignature);
			}
		}

		Ok(())
	}
}

impl WireType for PqChannelAnnouncement {
	fn type_id(&self) -> u16 {
		PQ_MSG_CHANNEL_ANNOUNCEMENT
	}
}

fn write_len_prefixed_vec<W: Writer>(v: &[u8], w: &mut W) -> Result<(), crate::io::Error> {
	if v.len() > u16::MAX as usize {
		return Err(crate::io::Error::new(
			crate::io::ErrorKind::InvalidInput,
			"vector exceeds u16 length",
		));
	}
	(v.len() as u16).write(w)?;
	w.write_all(v)
}

fn read_len_prefixed_vec<R: crate::io::Read>(
	r: &mut R, max_len: usize,
) -> Result<Vec<u8>, DecodeError> {
	let len: u16 = Readable::read(r)?;
	if (len as usize) > max_len {
		return Err(DecodeError::InvalidValue);
	}
	let mut buf = vec![0u8; len as usize];
	r.read_exact(&mut buf)?;
	Ok(buf)
}

impl Writeable for PqChannelAnnouncement {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), crate::io::Error> {
		self.chain_hash.to_bytes().write(w)?;
		self.short_channel_id.write(w)?;
		write_len_prefixed_vec(self.features.le_flags(), w)?;
		mode_to_u8(self.mode).write(w)?;
		self.funding_gen.write(w)?;
		self.node_id_1.serialize().write(w)?;
		self.node_id_2.serialize().write(w)?;
		self.funding_secp_1.serialize().write(w)?;
		self.funding_secp_2.serialize().write(w)?;
		w.write_all(&self.funding_p521_1)?;
		w.write_all(&self.funding_p521_2)?;
		w.write_all(&self.funding_shrincs_1)?;
		w.write_all(&self.funding_shrincs_2)?;
		self.node_sig_1.write(w)?;
		self.node_sig_2.write(w)?;
		write_len_prefixed_vec(&self.funding_proof_1, w)?;
		write_len_prefixed_vec(&self.funding_proof_2, w)?;
		match &self.gossip_shrincs_sig_1 {
			Some(sig) => {
				1u8.write(w)?;
				write_len_prefixed_vec(sig, w)?;
			},
			None => 0u8.write(w)?,
		}
		match &self.gossip_shrincs_sig_2 {
			Some(sig) => {
				1u8.write(w)?;
				write_len_prefixed_vec(sig, w)?;
			},
			None => 0u8.write(w)?,
		}
		Ok(())
	}
}

impl Readable for PqChannelAnnouncement {
	fn read<R: crate::io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		let chain_bytes: [u8; 32] = Readable::read(r)?;
		let chain_hash = ChainHash::from(chain_bytes);
		let short_channel_id: u64 = Readable::read(r)?;
		let features = ChannelTypeFeatures::from_le_bytes(read_len_prefixed_vec(r, 1024)?);
		let mode = mode_from_u8(Readable::read(r)?)?;
		let funding_gen: u32 = Readable::read(r)?;
		let n1_bytes: [u8; 33] = Readable::read(r)?;
		let n2_bytes: [u8; 33] = Readable::read(r)?;
		let node_id_1 =
			PublicKey::from_slice(&n1_bytes).map_err(|_| DecodeError::InvalidValue)?;
		let node_id_2 =
			PublicKey::from_slice(&n2_bytes).map_err(|_| DecodeError::InvalidValue)?;
		let s1_bytes: [u8; 32] = Readable::read(r)?;
		let s2_bytes: [u8; 32] = Readable::read(r)?;
		let funding_secp_1 =
			XOnlyPublicKey::from_slice(&s1_bytes).map_err(|_| DecodeError::InvalidValue)?;
		let funding_secp_2 =
			XOnlyPublicKey::from_slice(&s2_bytes).map_err(|_| DecodeError::InvalidValue)?;
		let mut funding_p521_1 = [0u8; P521_PUBLIC_KEY_SIZE];
		r.read_exact(&mut funding_p521_1)?;
		let mut funding_p521_2 = [0u8; P521_PUBLIC_KEY_SIZE];
		r.read_exact(&mut funding_p521_2)?;
		let mut funding_shrincs_1 = [0u8; SHRINCS_PUBLIC_KEY_SIZE];
		r.read_exact(&mut funding_shrincs_1)?;
		let mut funding_shrincs_2 = [0u8; SHRINCS_PUBLIC_KEY_SIZE];
		r.read_exact(&mut funding_shrincs_2)?;
		let node_sig_1: [u8; 64] = Readable::read(r)?;
		let node_sig_2: [u8; 64] = Readable::read(r)?;
		let funding_proof_1 = read_len_prefixed_vec(r, MAX_SHRINCS_SIG_WIRE_LEN)?;
		let funding_proof_2 = read_len_prefixed_vec(r, MAX_SHRINCS_SIG_WIRE_LEN)?;
		let has_gs1: u8 = Readable::read(r)?;
		let gossip_shrincs_sig_1 = match has_gs1 {
			0 => None,
			1 => Some(read_len_prefixed_vec(r, MAX_SHRINCS_SIG_WIRE_LEN)?),
			_ => return Err(DecodeError::InvalidValue),
		};
		let has_gs2: u8 = Readable::read(r)?;
		let gossip_shrincs_sig_2 = match has_gs2 {
			0 => None,
			1 => Some(read_len_prefixed_vec(r, MAX_SHRINCS_SIG_WIRE_LEN)?),
			_ => return Err(DecodeError::InvalidValue),
		};
		Ok(Self {
			chain_hash,
			short_channel_id,
			features,
			mode,
			funding_gen,
			node_id_1,
			node_id_2,
			funding_secp_1,
			funding_secp_2,
			funding_p521_1,
			funding_p521_2,
			funding_shrincs_1,
			funding_shrincs_2,
			node_sig_1,
			node_sig_2,
			funding_proof_1,
			funding_proof_2,
			gossip_shrincs_sig_1,
			gossip_shrincs_sig_2,
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::sign::pq::{InMemoryPqChannelSigner, InMemoryShrincsCounterStore};
	use bitcoin::Network;

	fn ordered_node_keys() -> ((SecretKey, PublicKey), (SecretKey, PublicKey)) {
		let secp = Secp256k1::new();
		let sk_a = SecretKey::from_slice(&[0x11; 32]).unwrap();
		let pk_a = PublicKey::from_secret_key(&secp, &sk_a);
		let sk_b = SecretKey::from_slice(&[0x22; 32]).unwrap();
		let pk_b = PublicKey::from_secret_key(&secp, &sk_b);
		if pk_a.serialize() < pk_b.serialize() {
			((sk_a, pk_a), (sk_b, pk_b))
		} else {
			((sk_b, pk_b), (sk_a, pk_a))
		}
	}

	fn make_announcement(
		mode: PqChannelMode, features: ChannelTypeFeatures,
	) -> (PqChannelAnnouncement, ScriptBuf, PqGossipKeypair, PqGossipKeypair) {
		let ((sk1, pk1), (sk2, pk2)) = ordered_node_keys();
		let store1 = Arc::new(InMemoryShrincsCounterStore::new());
		let store2 = Arc::new(InMemoryShrincsCounterStore::new());

		let signer1 =
			InMemoryPqChannelSigner::new_with_depth([0x41; 32], mode, 3, 0, store1.clone())
				.unwrap();
		let signer2 =
			InMemoryPqChannelSigner::new_with_depth([0x42; 32], mode, 3, 0, store2.clone())
				.unwrap();
		let gossip1 = PqGossipKeypair::derive_from_seed(&[0x51; 32], 4, store1).unwrap();
		let gossip2 = PqGossipKeypair::derive_from_seed(&[0x52; 32], 4, store2).unwrap();

		let p1 = signer1.pubkeys().clone();
		let p2 = signer2.pubkeys().clone();
		let mut ann = PqChannelAnnouncement {
			chain_hash: ChainHash::using_genesis_block(Network::Signet),
			short_channel_id: (2000u64 << 40) | (1u64 << 16) | 0,
			features,
			mode,
			funding_gen: 0,
			node_id_1: pk1,
			node_id_2: pk2,
			funding_secp_1: p1.funding_secp,
			funding_secp_2: p2.funding_secp,
			funding_p521_1: p1.funding_p521,
			funding_p521_2: p2.funding_p521,
			funding_shrincs_1: p1.funding_shrincs,
			funding_shrincs_2: p2.funding_shrincs,
			node_sig_1: [0u8; 64],
			node_sig_2: [0u8; 64],
			funding_proof_1: Vec::new(),
			funding_proof_2: Vec::new(),
			gossip_shrincs_sig_1: None,
			gossip_shrincs_sig_2: None,
		};

		let secp = Secp256k1::signing_only();
		let digest = ann.announcement_digest();
		let msg = Message::from_digest(digest);
		ann.node_sig_1 = secp.sign_ecdsa(&msg, &sk1).serialize_compact();
		ann.node_sig_2 = secp.sign_ecdsa(&msg, &sk2).serialize_compact();
		ann.funding_proof_1 = ann.sign_funding_proof(&signer1, false).unwrap();
		ann.funding_proof_2 = ann.sign_funding_proof(&signer2, false).unwrap();
		ann.gossip_shrincs_sig_1 = Some(gossip1.sign_gossip_digest(&digest, false).unwrap());
		ann.gossip_shrincs_sig_2 = Some(gossip2.sign_gossip_digest(&digest, false).unwrap());

		let spk = ann.expected_funding_script_pubkey();
		(ann, spk, gossip1, gossip2)
	}

	#[test]
	fn gossip_keypair_binding_tlv_and_channel_update_auth() {
		let ((sk1, pk1), (_, pk2)) = ordered_node_keys();
		let store = Arc::new(InMemoryShrincsCounterStore::new());
		let gkp = PqGossipKeypair::derive_from_seed(&[0x99; 32], 4, store).unwrap();
		assert_eq!(gkp.remaining_stateful(), Some(16));

		let bind_sig = sign_shrincs_gossip_binding(&sk1, &gkp.pubkey());
		let tlv = encode_shrincs_gossip_node_tlv(&gkp.pubkey(), &bind_sig).unwrap();
		assert_eq!(decode_shrincs_gossip_node_tlv(&tlv, &pk1).unwrap(), Some(gkp.pubkey()));
		// Wrong node_id fails binding verification.
		assert_eq!(
			decode_shrincs_gossip_node_tlv(&tlv, &pk2),
			Err(PqGossipError::InvalidSignature)
		);

		// Channel update SHRINCS TLV roundtrip + stateless fallback.
		let upd_digest = channel_update_gossip_digest(b"mock-unsigned-channel-update");
		let sig_stateful = gkp.sign_gossip_digest(&upd_digest, false).unwrap();
		assert_eq!(gkp.remaining_stateful(), Some(15));
		let upd_tlv = encode_channel_update_shrincs_tlv(&sig_stateful).unwrap();
		let decoded_sig = decode_channel_update_shrincs_tlv(&upd_tlv).unwrap().unwrap();
		assert!(verify_gossip_signature(&gkp.pubkey(), &upd_digest, &decoded_sig));

		let sig_stateless = gkp.sign_gossip_digest(&upd_digest, true).unwrap();
		assert_eq!(gkp.remaining_stateful(), Some(15));
		assert!(verify_gossip_signature(&gkp.pubkey(), &upd_digest, &sig_stateless));
	}

	#[test]
	fn pq_channel_announcement_verify_roundtrip_and_isolation() {
		let mut hybrid_feats = ChannelTypeFeatures::empty();
		hybrid_feats.set_p2mr_hashcover_hybrid_required();
		let (ann, spk, g1, g2) = make_announcement(PqChannelMode::Hybrid, hybrid_feats);

		// Wire roundtrip.
		let mut encoded = Vec::new();
		ann.write(&mut encoded).unwrap();
		let decoded = PqChannelAnnouncement::read(&mut &encoded[..]).unwrap();
		assert_eq!(decoded, ann);
		assert_eq!(decoded.type_id(), PQ_MSG_CHANNEL_ANNOUNCEMENT);

		// Full verification succeeds.
		decoded.verify(&spk, Some(&g1.pubkey()), Some(&g2.pubkey())).unwrap();

		// Wrong on-chain scriptPubKey fails with ScriptMismatch.
		let bad_spk = ScriptBuf::from_bytes(vec![0x52, 0x20, 0xaa]);
		assert_eq!(
			decoded.verify(&bad_spk, Some(&g1.pubkey()), Some(&g2.pubkey())),
			Err(PqGossipError::ScriptMismatch)
		);

		// Reusing a funding SHRINCS key as a gossip key is strictly refused.
		assert_eq!(
			decoded.verify(&spk, Some(&decoded.funding_shrincs_1), Some(&g2.pubkey())),
			Err(PqGossipError::GossipKeyReusesFundingKey)
		);

		// Swapped node_id order fails with InvalidNodeOrder.
		let mut bad_order = decoded.clone();
		core::mem::swap(&mut bad_order.node_id_1, &mut bad_order.node_id_2);
		assert_eq!(
			bad_order.verify(&spk, Some(&g1.pubkey()), Some(&g2.pubkey())),
			Err(PqGossipError::InvalidNodeOrder)
		);

		// Hashstone TripleBagged channel announcement also verifies end-to-end.
		let mut triple_feats = ChannelTypeFeatures::empty();
		triple_feats.set_p2mr_hashstone_triple_required();
		let (triple_ann, triple_spk, tg1, tg2) =
			make_announcement(PqChannelMode::TripleBagged, triple_feats);
		triple_ann.verify(&triple_spk, Some(&tg1.pubkey()), Some(&tg2.pubkey())).unwrap();
	}
}
