// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Hashcover `0xc0` BIP 360 Pay-to-Merkle-Root (P2MR) script trees, BIP 342
//! P2MR tapscript sighash (`key_version = 0x00` for secp256k1, `0x03` for
//! SHRINCS), witness stack builders, and zero-fee TRUC (v3) + P2A commitment /
//! HTLC transaction builders.
//!
//! Byte-for-byte aligned with `ZeusLN/py-pqln` (`scripts_hashcover_hybrid.py`
//! and `scripts_hashcover.py`) and `shrincsnet/bitcoin-dev`.

use bitcoin::amount::Amount;
use bitcoin::consensus::Encodable;
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::locktime::absolute::LockTime;
use bitcoin::opcodes::all as opcodes;
use bitcoin::script::{Builder, PushBytesBuf, Script, ScriptBuf};
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::sighash::TapSighashType;
use bitcoin::transaction::{OutPoint, Transaction, TxIn, TxOut, Version};
use bitcoin::{Sequence, Witness};

use crate::ln::chan_utils::HTLCOutputInCommitment;
use crate::ln::pq_musig2::{p521_musig2_agg_key, secp_musig2_agg_key};
use crate::types::features::ChannelCryptoType;
use crate::types::payment::PaymentHash;

use crate::prelude::*;

/// BIP 342 tapscript leaf version used by Hashcover P2MR outputs.
pub const LEAF_VERSION_TAPSCRIPT: u8 = 0xc0;

/// Hashcover `OP_CHECKSHRINCS` (redefined from `OP_SUCCESS210`).
pub const OP_CHECKSHRINCS: u8 = 0xd2;
/// Hashcover `OP_CHECKSHRINCSVERIFY` (redefined from `OP_SUCCESS211`).
pub const OP_CHECKSHRINCSVERIFY: u8 = 0xd3;
/// Hashcover `OP_CHECKSHRINCSADD` (redefined from `OP_SUCCESS212`).
pub const OP_CHECKSHRINCSADD: u8 = 0xd4;

/// Byte length of a bare Hashcover SHRINCS public key.
pub const SHRINCS_PUBLIC_KEY_SIZE: usize = 48;
/// Byte length of a balanced depth-8 stateful SHRINCS signature (256 sigs/key).
pub const SHRINCS_STATEFUL_DEPTH8_SIG_SIZE: usize = 660;
/// Byte length of a stateless SLH-DSA fallback SHRINCS signature.
pub const SHRINCS_STATELESS_SIG_SIZE: usize = 5777;
/// Byte length of a BIP 340 Schnorr signature (`SIGHASH_DEFAULT`, no hashtype byte).
pub const SECP_SCHNORR_SIG_SIZE: usize = 64;

/// BIP 342 `key_version` for secp256k1 `OP_CHECKSIG*` inside a `0xc0` leaf.
pub const SECP_KEY_VERSION: u8 = 0x00;
/// BIP 342 `key_version` for Hashcover `OP_CHECKSHRINCS*` inside a `0xc0` leaf.
pub const HASHCOVER_KEY_VERSION: u8 = 0x03;
/// BIP 342 `key_version` for Hashstone P-521 (`secp521r1`) `OP_CHECKSIG*` inside a `0xc0` leaf.
pub const P521_KEY_VERSION: u8 = 0x04;
/// Signing context string passed to SHRINCS for Hashcover `0xc0` tapscript spends.
pub const HASHCOVER_SHRINCS_CTX: &[u8] = b"bitcoin/tapscript";

/// Byte length of a Hashstone packed66 P-521 (`secp521r1`) public key.
pub const P521_PUBLIC_KEY_SIZE: usize = 66;
/// Byte length of a Hashstone P-521 Schnorr signature (`SIGHASH_DEFAULT`, no hashtype byte):
/// 132 bytes under `p521-draft4` (verified by `bip-p521-tapscript` / `rbitcoin`), 131 under draft 6.
pub const P521_SIGNATURE_SIZE: usize = if cfg!(feature = "p521-draft4") { 132 } else { 131 };

/// Pay-to-Anchor (P2A) scriptPubKey (`OP_1 <0x4e73>`) used on TRUC v3 commitments.
pub const P2A_SCRIPT_BYTES: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

/// Maximum concurrent HTLCs per direction for Hashcover Hybrid channels.
///
/// Each hybrid HTLC signature is 724 bytes (`64 B` Schnorr + `660 B` stateful
/// SHRINCS). Under BOLT's `65,535 B` wire message limit, `commitment_signed`
/// fits 1 funding signature plus at most ~89 HTLC signatures (~44 per direction).
pub const PQ_MAX_ACCEPTED_HTLCS: u16 = 44;

/// Maximum HTLC signature count accepted in a single `pq_commitment_signed` wire message
/// (accommodating stateless P-521 / `secp256k1 + P-521` channels up to BOLT's 483 HTLC limit).
pub const PQ_MAX_WIRE_HTLCS: u16 = 483;

/// 48-byte bare SHRINCS public key.
pub type ShrincsPublicKey = [u8; SHRINCS_PUBLIC_KEY_SIZE];

/// 66-byte Hashstone packed66 P-521 (`secp521r1`) public key.
pub type P521PublicKey = [u8; P521_PUBLIC_KEY_SIZE];

/// Cryptographic script mode for a Hashcover / Hashstone `0xc0` P2MR channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PqChannelMode {
	/// Hashcover Tier 1: double-bagged `secp256k1 + SHRINCS` plain script hybrid.
	Hybrid,
	/// Hashcover Tier 2: pure SHRINCS (`OP_CHECKSHRINCS*` only, no ECC leg).
	PureShrincs,
	/// Hashstone triple-bagged: `secp256k1 + P-521 + SHRINCS` (all three signatures required).
	TripleBagged,
	/// Hashstone double-bagged PQ: `P-521 + SHRINCS` (replaces secp256k1 completely).
	P521Shrincs,
	/// Hashstone stateless double-bagged ECC: `secp256k1 + P-521` (no SHRINCS counter).
	EccP521,
	/// Hashstone stateless pure P-521 Schnorr on P2MR (no SHRINCS counter).
	PureP521,
	/// Hashstone 2-leaf tree: stateless `secp256k1 + P-521` normal path with `SHRINCS`
	/// quantum-emergency fallback leaf.
	HashstoneTree,
}

impl PqChannelMode {
	/// Maps a [`ChannelCryptoType`] to its [`PqChannelMode`], if it is a supported P2MR mode.
	pub fn from_crypto_type(crypto_type: ChannelCryptoType) -> Option<Self> {
		match crypto_type {
			ChannelCryptoType::P2mrHybrid => Some(PqChannelMode::Hybrid),
			ChannelCryptoType::P2mrShrincs => Some(PqChannelMode::PureShrincs),
			ChannelCryptoType::P2mrTripleBagged => Some(PqChannelMode::TripleBagged),
			ChannelCryptoType::P2mrP521Shrincs => Some(PqChannelMode::P521Shrincs),
			ChannelCryptoType::P2mrEccP521 => Some(PqChannelMode::EccP521),
			ChannelCryptoType::P2mrP521 => Some(PqChannelMode::PureP521),
			ChannelCryptoType::P2mrHashstoneTree => Some(PqChannelMode::HashstoneTree),
			_ => None,
		}
	}

	/// Returns the canonical [`ChannelCryptoType`] for this mode.
	pub const fn to_crypto_type(self) -> ChannelCryptoType {
		match self {
			PqChannelMode::Hybrid => ChannelCryptoType::P2mrHybrid,
			PqChannelMode::PureShrincs => ChannelCryptoType::P2mrShrincs,
			PqChannelMode::TripleBagged => ChannelCryptoType::P2mrTripleBagged,
			PqChannelMode::P521Shrincs => ChannelCryptoType::P2mrP521Shrincs,
			PqChannelMode::EccP521 => ChannelCryptoType::P2mrEccP521,
			PqChannelMode::PureP521 => ChannelCryptoType::P2mrP521,
			PqChannelMode::HashstoneTree => ChannelCryptoType::P2mrHashstoneTree,
		}
	}

	/// Returns the maximum concurrent HTLCs per direction supported within BOLT's 65,535-byte
	/// `commitment_signed` wire message limit.
	pub const fn max_accepted_htlcs(self) -> u16 {
		match self {
			PqChannelMode::TripleBagged => 38,
			PqChannelMode::P521Shrincs => 40,
			PqChannelMode::Hybrid => PQ_MAX_ACCEPTED_HTLCS,
			PqChannelMode::PureShrincs => 48,
			PqChannelMode::HashstoneTree => 60,
			PqChannelMode::EccP521 => 165,
			PqChannelMode::PureP521 => 241,
		}
	}

	/// Returns true if normal-path commitment signing consumes a stateful SHRINCS signature.
	///
	/// Note: `HashstoneTree` always dual-signs its triple-bagged PQ emergency leaf off-chain on
	/// every commitment update so unilateral PQ force-close is always ready if ECC breaks.
	pub const fn consumes_shrincs_on_normal_path(self) -> bool {
		matches!(
			self,
			PqChannelMode::Hybrid
				| PqChannelMode::PureShrincs
				| PqChannelMode::TripleBagged
				| PqChannelMode::P521Shrincs
				| PqChannelMode::HashstoneTree
		)
	}

	/// Returns true if this mode carries a SHRINCS key (either on the normal path or emergency leaf).
	pub const fn has_shrincs_path(self) -> bool {
		!matches!(self, PqChannelMode::EccP521 | PqChannelMode::PureP521)
	}
}

/// A single-party signature in a Hashcover or Hashstone P2MR channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqSignature {
	/// Double-bagged hybrid signature: 64-byte BIP 340 Schnorr + variable-length SHRINCS signature.
	Hybrid {
		/// BIP 340 Schnorr signature (`SIGHASH_DEFAULT` or explicit hashtype).
		secp: [u8; SECP_SCHNORR_SIG_SIZE],
		/// Bare SHRINCS signature (`660 B` stateful depth-8 or `5,777 B` stateless).
		shrincs: Vec<u8>,
	},
	/// Pure SHRINCS signature (`660 B` stateful depth-8 or `5,777 B` stateless).
	/// Also used for the quantum-emergency fallback leaf in [`PqChannelMode::HashstoneTree`].
	ShrincsOnly(Vec<u8>),
	/// Triple-bagged signature: secp256k1 Schnorr + Hashstone P-521 Schnorr + SHRINCS.
	TripleBagged {
		/// 64-byte BIP 340 secp256k1 Schnorr signature.
		secp: [u8; SECP_SCHNORR_SIG_SIZE],
		/// Hashstone P-521 Schnorr signature (`132 B` draft 4 or `131 B` draft 6, +1 if hashtype).
		p521: Vec<u8>,
		/// Bare SHRINCS signature (`660 B` stateful depth-8 or `5,777 B` stateless).
		shrincs: Vec<u8>,
	},
	/// Double-bagged `P-521 + SHRINCS` signature (no secp256k1 leg).
	P521Shrincs {
		/// Hashstone P-521 Schnorr signature (`132 B` draft 4 or `131 B` draft 6, +1 if hashtype).
		p521: Vec<u8>,
		/// Bare SHRINCS signature (`660 B` stateful depth-8 or `5,777 B` stateless).
		shrincs: Vec<u8>,
	},
	/// Stateless double-bagged `secp256k1 + P-521` signature.
	/// Also used for the normal fast path in [`PqChannelMode::HashstoneTree`].
	EccP521 {
		/// 64-byte BIP 340 secp256k1 Schnorr signature.
		secp: [u8; SECP_SCHNORR_SIG_SIZE],
		/// Hashstone P-521 Schnorr signature (`132 B` draft 4 or `131 B` draft 6, +1 if hashtype).
		p521: Vec<u8>,
	},
	/// Stateless pure P-521 Schnorr signature (`132 B` draft 4 or `131 B` draft 6, +1 if hashtype).
	P521Only(Vec<u8>),
}

impl PqSignature {
	/// Returns true if `bytes` has a valid SHRINCS signature header and length (any valid
	/// stateful FXMSS depth or `5,777 B` stateless fallback, optionally +1 hashtype byte).
	pub fn is_valid_shrincs_bytes(bytes: &[u8], allow_hashtype_byte: bool) -> bool {
		if bdk_shrincs::signature_kind(bytes).is_some() {
			return true;
		}
		if allow_hashtype_byte && bytes.len() > 1 {
			return bdk_shrincs::signature_kind(&bytes[..bytes.len() - 1]).is_some();
		}
		false
	}

	/// Returns true if `bytes` has a valid P-521 signature length for the active draft
	/// (`132 B` under `p521-draft4`, `131 B` under draft 6, optionally +1 hashtype byte).
	pub fn is_valid_p521_bytes(bytes: &[u8], allow_hashtype_byte: bool) -> bool {
		bytes.len() == P521_SIGNATURE_SIZE
			|| (allow_hashtype_byte && bytes.len() == P521_SIGNATURE_SIZE + 1)
	}

	/// Packs this signature into its canonical wire byte representation.
	pub fn to_wire_bytes(&self) -> Vec<u8> {
		match self {
			PqSignature::Hybrid { secp, shrincs } => {
				let mut out = Vec::with_capacity(SECP_SCHNORR_SIG_SIZE + shrincs.len());
				out.extend_from_slice(secp);
				out.extend_from_slice(shrincs);
				out
			},
			PqSignature::ShrincsOnly(shrincs) => shrincs.clone(),
			PqSignature::TripleBagged { secp, p521, shrincs } => {
				let mut out =
					Vec::with_capacity(SECP_SCHNORR_SIG_SIZE + p521.len() + shrincs.len());
				out.extend_from_slice(secp);
				out.extend_from_slice(p521);
				out.extend_from_slice(shrincs);
				out
			},
			PqSignature::P521Shrincs { p521, shrincs } => {
				let mut out = Vec::with_capacity(p521.len() + shrincs.len());
				out.extend_from_slice(p521);
				out.extend_from_slice(shrincs);
				out
			},
			PqSignature::EccP521 { secp, p521 } => {
				let mut out = Vec::with_capacity(SECP_SCHNORR_SIG_SIZE + p521.len());
				out.extend_from_slice(secp);
				out.extend_from_slice(p521);
				out
			},
			PqSignature::P521Only(p521) => p521.clone(),
		}
	}

	fn split_p521_and_shrincs(
		bytes: &[u8], allow_hashtype_byte: bool,
	) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
		if bytes.len() > P521_SIGNATURE_SIZE {
			let shrincs = &bytes[P521_SIGNATURE_SIZE..];
			if Self::is_valid_shrincs_bytes(shrincs, allow_hashtype_byte) {
				return Ok((bytes[..P521_SIGNATURE_SIZE].to_vec(), shrincs.to_vec()));
			}
		}
		if allow_hashtype_byte && bytes.len() > P521_SIGNATURE_SIZE + 1 {
			let shrincs = &bytes[P521_SIGNATURE_SIZE + 1..];
			if Self::is_valid_shrincs_bytes(shrincs, true) {
				return Ok((bytes[..P521_SIGNATURE_SIZE + 1].to_vec(), shrincs.to_vec()));
			}
		}
		Err("invalid P-521 + SHRINCS wire signature lengths")
	}

	/// Unpacks a wire signature for `mode`, validating exact signature encoding bounds.
	pub fn from_wire_bytes(
		mode: PqChannelMode, bytes: &[u8], allow_hashtype_byte: bool,
	) -> Result<Self, &'static str> {
		match mode {
			PqChannelMode::Hybrid => {
				if bytes.len() <= SECP_SCHNORR_SIG_SIZE {
					return Err("hybrid signature shorter than secp256k1 prefix");
				}
				let mut secp = [0u8; SECP_SCHNORR_SIG_SIZE];
				secp.copy_from_slice(&bytes[..SECP_SCHNORR_SIG_SIZE]);
				let shrincs = &bytes[SECP_SCHNORR_SIG_SIZE..];
				if !Self::is_valid_shrincs_bytes(shrincs, allow_hashtype_byte) {
					return Err("invalid SHRINCS signature length in hybrid signature");
				}
				Ok(PqSignature::Hybrid { secp, shrincs: shrincs.to_vec() })
			},
			PqChannelMode::PureShrincs => {
				if !Self::is_valid_shrincs_bytes(bytes, allow_hashtype_byte) {
					return Err("invalid SHRINCS signature length");
				}
				Ok(PqSignature::ShrincsOnly(bytes.to_vec()))
			},
			PqChannelMode::TripleBagged => {
				if bytes.len() <= SECP_SCHNORR_SIG_SIZE + P521_SIGNATURE_SIZE {
					return Err("triple-bagged signature shorter than secp256k1 + P-521 prefix");
				}
				let mut secp = [0u8; SECP_SCHNORR_SIG_SIZE];
				secp.copy_from_slice(&bytes[..SECP_SCHNORR_SIG_SIZE]);
				let (p521, shrincs) = Self::split_p521_and_shrincs(
					&bytes[SECP_SCHNORR_SIG_SIZE..],
					allow_hashtype_byte,
				)?;
				Ok(PqSignature::TripleBagged { secp, p521, shrincs })
			},
			PqChannelMode::P521Shrincs => {
				let (p521, shrincs) = Self::split_p521_and_shrincs(bytes, allow_hashtype_byte)?;
				Ok(PqSignature::P521Shrincs { p521, shrincs })
			},
			PqChannelMode::EccP521 => {
				if bytes.len() <= SECP_SCHNORR_SIG_SIZE {
					return Err("ecc+p521 signature shorter than secp256k1 prefix");
				}
				let mut secp = [0u8; SECP_SCHNORR_SIG_SIZE];
				secp.copy_from_slice(&bytes[..SECP_SCHNORR_SIG_SIZE]);
				let p521 = &bytes[SECP_SCHNORR_SIG_SIZE..];
				if !Self::is_valid_p521_bytes(p521, allow_hashtype_byte) {
					return Err("invalid P-521 signature length in ecc+p521 signature");
				}
				Ok(PqSignature::EccP521 { secp, p521: p521.to_vec() })
			},
			PqChannelMode::PureP521 => {
				if !Self::is_valid_p521_bytes(bytes, allow_hashtype_byte) {
					return Err("invalid P-521 signature length");
				}
				Ok(PqSignature::P521Only(bytes.to_vec()))
			},
			PqChannelMode::HashstoneTree => {
				// Fast path uses stateless EccP521 (195-196 B); emergency leaf uses TripleBagged
				// (secp + P-521 + SHRINCS >= 744 B) or legacy ShrincsOnly (>= 548 B). All three
				// have strictly disjoint wire lengths / headers.
				if bytes.len() > SECP_SCHNORR_SIG_SIZE
					&& Self::is_valid_p521_bytes(
						&bytes[SECP_SCHNORR_SIG_SIZE..],
						allow_hashtype_byte,
					) {
					let mut secp = [0u8; SECP_SCHNORR_SIG_SIZE];
					secp.copy_from_slice(&bytes[..SECP_SCHNORR_SIG_SIZE]);
					return Ok(PqSignature::EccP521 {
						secp,
						p521: bytes[SECP_SCHNORR_SIG_SIZE..].to_vec(),
					});
				}
				if bytes.len() > SECP_SCHNORR_SIG_SIZE + P521_SIGNATURE_SIZE {
					if let Ok((p521, shrincs)) = Self::split_p521_and_shrincs(
						&bytes[SECP_SCHNORR_SIG_SIZE..],
						allow_hashtype_byte,
					) {
						let mut secp = [0u8; SECP_SCHNORR_SIG_SIZE];
						secp.copy_from_slice(&bytes[..SECP_SCHNORR_SIG_SIZE]);
						return Ok(PqSignature::TripleBagged { secp, p521, shrincs });
					}
				}
				if Self::is_valid_shrincs_bytes(bytes, allow_hashtype_byte) {
					return Ok(PqSignature::ShrincsOnly(bytes.to_vec()));
				}
				Err("invalid HashstoneTree signature length")
			},
		}
	}

	/// Returns true if this signature is stateless (either a `5,777 B` stateless SHRINCS
	/// fallback signature, or a purely stateless ECC/P-521 signature).
	pub fn is_stateless(&self) -> bool {
		match self {
			PqSignature::Hybrid { shrincs, .. }
			| PqSignature::ShrincsOnly(shrincs)
			| PqSignature::TripleBagged { shrincs, .. }
			| PqSignature::P521Shrincs { shrincs, .. } => {
				shrincs.len() == SHRINCS_STATELESS_SIG_SIZE
					|| shrincs.len() == SHRINCS_STATELESS_SIG_SIZE + 1
			},
			PqSignature::EccP521 { .. } | PqSignature::P521Only(_) => true,
		}
	}
}

/// A single leaf in a BIP 360 P2MR Merkle tree, along with its inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2mrLeaf {
	/// The leaf tapscript bytes.
	pub script: ScriptBuf,
	/// Tapscript leaf version (always `0xc0` for Hashcover).
	pub version: u8,
	/// BIP 341 `TapLeaf` tagged hash of `(version || compact_size(script) || script)`.
	pub leaf_hash: [u8; 32],
	/// Ordered sibling hashes from this leaf up to the Merkle root.
	pub merkle_branch: Vec<[u8; 32]>,
}

impl P2mrLeaf {
	/// Builds the BIP 360 P2MR control block: `(version | 1) || merkle_branch`.
	pub fn control_block(&self) -> Vec<u8> {
		let mut cb = Vec::with_capacity(1 + 32 * self.merkle_branch.len());
		cb.push(self.version | 1);
		for sibling in &self.merkle_branch {
			cb.extend_from_slice(sibling);
		}
		cb
	}

	/// Builds a full script-path [`Witness`] from bottom-to-top `stack_items` followed by
	/// the leaf script and P2MR control block.
	pub fn build_witness(&self, stack_items: &[Vec<u8>]) -> Witness {
		let mut witness = Witness::new();
		for item in stack_items {
			witness.push(item);
		}
		witness.push(self.script.as_bytes());
		witness.push(self.control_block());
		witness
	}
}

/// Root metadata for a BIP 360 P2MR output (`OP_2 <32-byte merkle_root>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2mrTree {
	/// 32-byte Merkle root committed in the witness v2 scriptPubKey.
	pub merkle_root: [u8; 32],
	/// 34-byte witness v2 scriptPubKey (`0x52 0x20 <merkle_root>`).
	pub script_pubkey: ScriptBuf,
}

/// 2-of-2 P2MR funding output tree (single-leaf for standard modes, 2-leaf for
/// [`PqChannelMode::HashstoneTree`] with a SHRINCS quantum-emergency fallback leaf).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqFundingTree {
	/// P2MR root and witness v2 scriptPubKey.
	pub tree: P2mrTree,
	/// Primary `0xc0` 2-of-2 leaf (`control_block = [0xc1]` for single-leaf modes).
	pub pqc_leaf: P2mrLeaf,
	/// Optional SHRINCS quantum-emergency fallback leaf (present for [`PqChannelMode::HashstoneTree`]).
	pub emergency_leaf: Option<P2mrLeaf>,
	/// True when the local party's keys appear first in the funding script.
	pub local_first: bool,
}

/// `to_local` (and HTLC tx output) P2MR tree: `delayed` + `revoke` (plus optional SHRINCS
/// quantum-emergency fallback leaves for [`PqChannelMode::HashstoneTree`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqToLocalTree {
	/// P2MR root and witness v2 scriptPubKey.
	pub tree: P2mrTree,
	/// Holder CSV-delayed claim leaf.
	pub delayed_leaf: P2mrLeaf,
	/// Counterparty immediate hash-revocation penalty leaf.
	pub revoke_leaf: P2mrLeaf,
	/// Optional SHRINCS emergency CSV-delayed claim leaf ([`PqChannelMode::HashstoneTree`]).
	pub delayed_emergency_leaf: Option<P2mrLeaf>,
	/// Optional SHRINCS emergency revocation penalty leaf ([`PqChannelMode::HashstoneTree`]).
	pub revoke_emergency_leaf: Option<P2mrLeaf>,
}

/// `to_remote` P2MR tree paying the counterparty immediately (with optional SHRINCS
/// quantum-emergency fallback leaf for [`PqChannelMode::HashstoneTree`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqToRemoteTree {
	/// P2MR root and witness v2 scriptPubKey.
	pub tree: P2mrTree,
	/// Primary `0xc0` payment leaf (`control_block = [0xc1]` for single-leaf modes).
	pub pqc_leaf: P2mrLeaf,
	/// Optional SHRINCS emergency payment leaf ([`PqChannelMode::HashstoneTree`]).
	pub emergency_leaf: Option<P2mrLeaf>,
}

/// HTLC P2MR tree (`[success, [timeout, revoke]]`, plus optional SHRINCS emergency subtree
/// for [`PqChannelMode::HashstoneTree`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqHtlcTree {
	/// P2MR root and witness v2 scriptPubKey.
	pub tree: P2mrTree,
	/// Normal-path success leaf.
	pub success_leaf: P2mrLeaf,
	/// Normal-path timeout leaf.
	pub timeout_leaf: P2mrLeaf,
	/// Normal-path hash-revocation leaf.
	pub revoke_leaf: P2mrLeaf,
	/// Optional SHRINCS emergency success leaf ([`PqChannelMode::HashstoneTree`]).
	pub emergency_success_leaf: Option<P2mrLeaf>,
	/// Optional SHRINCS emergency timeout leaf ([`PqChannelMode::HashstoneTree`]).
	pub emergency_timeout_leaf: Option<P2mrLeaf>,
	/// Optional SHRINCS emergency revoke leaf ([`PqChannelMode::HashstoneTree`]).
	pub emergency_revoke_leaf: Option<P2mrLeaf>,
}

/// Error computing a BIP 342 P2MR tapscript signature hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2mrSighashError {
	/// `spent_utxos.len()` did not match `tx.input.len()`.
	PrevoutCountMismatch,
	/// `input_index` was out of bounds for `tx.input`.
	InputIndexOutOfBounds,
}

fn tagged_hash(tag: &str, data: &[u8]) -> [u8; 32] {
	let tag_hash = Sha256::hash(tag.as_bytes());
	let mut engine = Sha256::engine();
	engine.input(tag_hash.as_byte_array());
	engine.input(tag_hash.as_byte_array());
	engine.input(data);
	*Sha256::from_engine(engine).as_byte_array()
}

fn write_compact_size(out: &mut Vec<u8>, n: usize) {
	if n < 0xfd {
		out.push(n as u8);
	} else if n <= 0xffff {
		out.push(0xfd);
		out.extend_from_slice(&(n as u16).to_le_bytes());
	} else if n <= 0xffff_ffff {
		out.push(0xfe);
		out.extend_from_slice(&(n as u32).to_le_bytes());
	} else {
		out.push(0xff);
		out.extend_from_slice(&(n as u64).to_le_bytes());
	}
}

/// Computes the BIP 341 `TapLeaf` tagged hash for `(version, script)`.
pub fn tap_leaf_hash(version: u8, script: &Script) -> [u8; 32] {
	let bytes = script.as_bytes();
	let mut buf = Vec::with_capacity(1 + 9 + bytes.len());
	buf.push(version);
	write_compact_size(&mut buf, bytes.len());
	buf.extend_from_slice(bytes);
	tagged_hash("TapLeaf", &buf)
}

/// Computes the BIP 341 `TapBranch` tagged hash of two child hashes (sorted lexicographically).
pub fn tap_branch_hash(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
	let mut buf = [0u8; 64];
	if a <= b {
		buf[..32].copy_from_slice(&a);
		buf[32..].copy_from_slice(&b);
	} else {
		buf[..32].copy_from_slice(&b);
		buf[32..].copy_from_slice(&a);
	}
	tagged_hash("TapBranch", &buf)
}

/// Constructs the 34-byte BIP 360 witness v2 P2MR scriptPubKey (`OP_2 <32B merkle_root>`).
pub fn p2mr_script_pubkey(merkle_root: &[u8; 32]) -> ScriptBuf {
	let mut bytes = Vec::with_capacity(34);
	bytes.push(opcodes::OP_PUSHNUM_2.to_u8());
	bytes.push(32);
	bytes.extend_from_slice(merkle_root);
	ScriptBuf::from_bytes(bytes)
}

/// Returns the 4-byte Pay-to-Anchor (P2A) scriptPubKey (`OP_1 <0x4e73>`).
pub fn p2a_script_pubkey() -> ScriptBuf {
	ScriptBuf::from_bytes(P2A_SCRIPT_BYTES.to_vec())
}

fn build_single_leaf(script: ScriptBuf) -> (P2mrTree, P2mrLeaf) {
	let leaf_hash = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &script);
	let tree = P2mrTree { merkle_root: leaf_hash, script_pubkey: p2mr_script_pubkey(&leaf_hash) };
	let leaf =
		P2mrLeaf { script, version: LEAF_VERSION_TAPSCRIPT, leaf_hash, merkle_branch: Vec::new() };
	(tree, leaf)
}

fn build_two_leaf(script_a: ScriptBuf, script_b: ScriptBuf) -> (P2mrTree, P2mrLeaf, P2mrLeaf) {
	let hash_a = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &script_a);
	let hash_b = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &script_b);
	let root = tap_branch_hash(hash_a, hash_b);
	let tree = P2mrTree { merkle_root: root, script_pubkey: p2mr_script_pubkey(&root) };
	let leaf_a = P2mrLeaf {
		script: script_a,
		version: LEAF_VERSION_TAPSCRIPT,
		leaf_hash: hash_a,
		merkle_branch: vec![hash_b],
	};
	let leaf_b = P2mrLeaf {
		script: script_b,
		version: LEAF_VERSION_TAPSCRIPT,
		leaf_hash: hash_b,
		merkle_branch: vec![hash_a],
	};
	(tree, leaf_a, leaf_b)
}

/// Builds a 3-leaf tree with topology `[left, [right_a, right_b]]` matching `py-pqln` HTLCs.
fn build_three_leaf(
	left: ScriptBuf, right_a: ScriptBuf, right_b: ScriptBuf,
) -> (P2mrTree, P2mrLeaf, P2mrLeaf, P2mrLeaf) {
	let hash_left = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &left);
	let hash_ra = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &right_a);
	let hash_rb = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &right_b);
	let right_branch = tap_branch_hash(hash_ra, hash_rb);
	let root = tap_branch_hash(hash_left, right_branch);
	let tree = P2mrTree { merkle_root: root, script_pubkey: p2mr_script_pubkey(&root) };
	let leaf_left = P2mrLeaf {
		script: left,
		version: LEAF_VERSION_TAPSCRIPT,
		leaf_hash: hash_left,
		merkle_branch: vec![right_branch],
	};
	let leaf_ra = P2mrLeaf {
		script: right_a,
		version: LEAF_VERSION_TAPSCRIPT,
		leaf_hash: hash_ra,
		merkle_branch: vec![hash_rb, hash_left],
	};
	let leaf_rb = P2mrLeaf {
		script: right_b,
		version: LEAF_VERSION_TAPSCRIPT,
		leaf_hash: hash_rb,
		merkle_branch: vec![hash_ra, hash_left],
	};
	(tree, leaf_left, leaf_ra, leaf_rb)
}

fn build_four_leaf(
	ll: ScriptBuf, lr: ScriptBuf, rl: ScriptBuf, rr: ScriptBuf,
) -> (P2mrTree, P2mrLeaf, P2mrLeaf, P2mrLeaf, P2mrLeaf) {
	let h_ll = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &ll);
	let h_lr = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &lr);
	let h_rl = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &rl);
	let h_rr = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &rr);
	let left_branch = tap_branch_hash(h_ll, h_lr);
	let right_branch = tap_branch_hash(h_rl, h_rr);
	let root = tap_branch_hash(left_branch, right_branch);
	let tree = P2mrTree { merkle_root: root, script_pubkey: p2mr_script_pubkey(&root) };
	let mk = |script, leaf_hash, merkle_branch| P2mrLeaf {
		script,
		version: LEAF_VERSION_TAPSCRIPT,
		leaf_hash,
		merkle_branch,
	};
	(
		tree,
		mk(ll, h_ll, vec![h_lr, right_branch]),
		mk(lr, h_lr, vec![h_ll, right_branch]),
		mk(rl, h_rl, vec![h_rr, left_branch]),
		mk(rr, h_rr, vec![h_rl, left_branch]),
	)
}

/// Combines two 3-leaf subtrees `[left_a, [left_b, left_c]]` and `[right_a, [right_b, right_c]]`
/// under a shared root for [`PqChannelMode::HashstoneTree`] HTLC outputs.
fn build_dual_three_leaf(
	l1: ScriptBuf, l2: ScriptBuf, l3: ScriptBuf, r1: ScriptBuf, r2: ScriptBuf, r3: ScriptBuf,
) -> (P2mrTree, P2mrLeaf, P2mrLeaf, P2mrLeaf, P2mrLeaf, P2mrLeaf, P2mrLeaf) {
	let (lt, mut ll1, mut ll2, mut ll3) = build_three_leaf(l1, l2, l3);
	let (rt, mut rl1, mut rl2, mut rl3) = build_three_leaf(r1, r2, r3);
	let root = tap_branch_hash(lt.merkle_root, rt.merkle_root);
	ll1.merkle_branch.push(rt.merkle_root);
	ll2.merkle_branch.push(rt.merkle_root);
	ll3.merkle_branch.push(rt.merkle_root);
	rl1.merkle_branch.push(lt.merkle_root);
	rl2.merkle_branch.push(lt.merkle_root);
	rl3.merkle_branch.push(lt.merkle_root);
	let tree = P2mrTree { merkle_root: root, script_pubkey: p2mr_script_pubkey(&root) };
	(tree, ll1, ll2, ll3, rl1, rl2, rl3)
}

fn push_raw_bytes(out: &mut Vec<u8>, data: &[u8]) {
	// Bitcoin minimal push for 32-byte / 48-byte / 66-byte keys (<= 75 bytes -> single length byte).
	debug_assert!(data.len() <= 75);
	out.push(data.len() as u8);
	out.extend_from_slice(data);
}

fn append_check1(
	out: &mut Vec<u8>, mode: PqChannelMode, secp_pk: &XOnlyPublicKey, p521_pk: &P521PublicKey,
	shrincs_pk: &ShrincsPublicKey,
) {
	match mode {
		PqChannelMode::Hybrid => {
			push_raw_bytes(out, &secp_pk.serialize());
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, shrincs_pk);
			out.push(OP_CHECKSHRINCS);
		},
		PqChannelMode::PureShrincs => {
			push_raw_bytes(out, shrincs_pk);
			out.push(OP_CHECKSHRINCS);
		},
		PqChannelMode::TripleBagged => {
			push_raw_bytes(out, &secp_pk.serialize());
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, p521_pk);
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, shrincs_pk);
			out.push(OP_CHECKSHRINCS);
		},
		PqChannelMode::P521Shrincs => {
			push_raw_bytes(out, p521_pk);
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, shrincs_pk);
			out.push(OP_CHECKSHRINCS);
		},
		PqChannelMode::EccP521 | PqChannelMode::HashstoneTree => {
			push_raw_bytes(out, &secp_pk.serialize());
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, p521_pk);
			out.push(opcodes::OP_CHECKSIG.to_u8());
		},
		PqChannelMode::PureP521 => {
			push_raw_bytes(out, p521_pk);
			out.push(opcodes::OP_CHECKSIG.to_u8());
		},
	}
}

fn append_multisig2(
	out: &mut Vec<u8>, mode: PqChannelMode, s1: &XOnlyPublicKey, p1: &P521PublicKey,
	k1: &ShrincsPublicKey, s2: &XOnlyPublicKey, p2: &P521PublicKey, k2: &ShrincsPublicKey,
) {
	match mode {
		PqChannelMode::Hybrid => {
			push_raw_bytes(out, &s1.serialize());
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, &s2.serialize());
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, k1);
			out.push(OP_CHECKSHRINCSVERIFY);
			push_raw_bytes(out, k2);
			out.push(OP_CHECKSHRINCS);
		},
		PqChannelMode::PureShrincs => {
			push_raw_bytes(out, k1);
			out.push(OP_CHECKSHRINCSVERIFY);
			push_raw_bytes(out, k2);
			out.push(OP_CHECKSHRINCS);
		},
		PqChannelMode::TripleBagged => {
			push_raw_bytes(out, &s1.serialize());
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, &s2.serialize());
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, p1);
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, p2);
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, k1);
			out.push(OP_CHECKSHRINCSVERIFY);
			push_raw_bytes(out, k2);
			out.push(OP_CHECKSHRINCS);
		},
		PqChannelMode::P521Shrincs => {
			push_raw_bytes(out, p1);
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, p2);
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, k1);
			out.push(OP_CHECKSHRINCSVERIFY);
			push_raw_bytes(out, k2);
			out.push(OP_CHECKSHRINCS);
		},
		PqChannelMode::EccP521 | PqChannelMode::HashstoneTree => {
			push_raw_bytes(out, &s1.serialize());
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, &s2.serialize());
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, p1);
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, p2);
			out.push(opcodes::OP_CHECKSIG.to_u8());
		},
		PqChannelMode::PureP521 => {
			push_raw_bytes(out, p1);
			out.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(out, p2);
			out.push(opcodes::OP_CHECKSIG.to_u8());
		},
	}
}

fn build_revoke_script(
	mode: PqChannelMode, revocation_hash: &[u8; 32], revocation_secp: &XOnlyPublicKey,
	revocation_p521: &P521PublicKey, revocation_shrincs: &ShrincsPublicKey,
) -> ScriptBuf {
	let mut out = Vec::with_capacity(192);
	out.push(opcodes::OP_SHA256.to_u8());
	push_raw_bytes(&mut out, revocation_hash);
	out.push(opcodes::OP_EQUALVERIFY.to_u8());
	append_check1(&mut out, mode, revocation_secp, revocation_p521, revocation_shrincs);
	ScriptBuf::from_bytes(out)
}

/// Returns true if the local party's SHRINCS funding key sorts before the remote party's.
pub fn funding_local_first(
	local_shrincs: &ShrincsPublicKey, remote_shrincs: &ShrincsPublicKey,
) -> bool {
	local_shrincs < remote_shrincs
}

/// Builds the 2-of-2 Hashcover / Hashstone `0xc0` funding output tree.
///
/// Parties are canonically ordered by their 48-byte SHRINCS funding public key.
/// For [`PqChannelMode::HashstoneTree`], produces a 2-leaf MuSig2-aggregated tree:
/// - `pqc_leaf` (fast path): `<P_secp_agg> OP_CHECKSIGVERIFY <P_p521_agg> OP_CHECKSIG`
/// - `emergency_leaf` (triple-bagged PQ fallback):
///   `<P_secp_agg> OP_CHECKSIGVERIFY <P_p521_agg> OP_CHECKSIGVERIFY <k1> OP_CHECKSHRINCSVERIFY <k2> OP_CHECKSHRINCS`
pub fn build_funding_tree(
	mode: PqChannelMode, local_shrincs: &ShrincsPublicKey, remote_shrincs: &ShrincsPublicKey,
	local_secp: &XOnlyPublicKey, remote_secp: &XOnlyPublicKey, local_p521: &P521PublicKey,
	remote_p521: &P521PublicKey,
) -> PqFundingTree {
	let local_first = funding_local_first(local_shrincs, remote_shrincs);
	let (s1, p1, k1, s2, p2, k2) = if local_first {
		(local_secp, local_p521, local_shrincs, remote_secp, remote_p521, remote_shrincs)
	} else {
		(remote_secp, remote_p521, remote_shrincs, local_secp, local_p521, local_shrincs)
	};
	if mode == PqChannelMode::HashstoneTree {
		// Aggregate both ECC legs via BIP 327 secp256k1 MuSig2 and Hashstone P-521 MuSig2.
		// Fall back to explicit 2-of-2 only if identical keys were supplied in a synthetic test.
		if let (Ok(secp_agg), Ok(p521_agg)) =
			(secp_musig2_agg_key(s1, s2), p521_musig2_agg_key(p1, p2))
		{
			let mut fast = Vec::with_capacity(110);
			push_raw_bytes(&mut fast, &secp_agg.serialize());
			fast.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(&mut fast, &p521_agg);
			fast.push(opcodes::OP_CHECKSIG.to_u8());

			let mut emergency = Vec::with_capacity(210);
			push_raw_bytes(&mut emergency, &secp_agg.serialize());
			emergency.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(&mut emergency, &p521_agg);
			emergency.push(opcodes::OP_CHECKSIGVERIFY.to_u8());
			push_raw_bytes(&mut emergency, k1);
			emergency.push(OP_CHECKSHRINCSVERIFY);
			push_raw_bytes(&mut emergency, k2);
			emergency.push(OP_CHECKSHRINCS);

			let (tree, pqc_leaf, emergency_leaf) =
				build_two_leaf(ScriptBuf::from_bytes(fast), ScriptBuf::from_bytes(emergency));
			return PqFundingTree {
				tree,
				pqc_leaf,
				emergency_leaf: Some(emergency_leaf),
				local_first,
			};
		}
		let mut normal = Vec::with_capacity(210);
		append_multisig2(&mut normal, PqChannelMode::EccP521, s1, p1, k1, s2, p2, k2);
		let mut emergency = Vec::with_capacity(320);
		append_multisig2(&mut emergency, PqChannelMode::TripleBagged, s1, p1, k1, s2, p2, k2);
		let (tree, pqc_leaf, emergency_leaf) =
			build_two_leaf(ScriptBuf::from_bytes(normal), ScriptBuf::from_bytes(emergency));
		return PqFundingTree { tree, pqc_leaf, emergency_leaf: Some(emergency_leaf), local_first };
	}
	let mut out = Vec::with_capacity(320);
	append_multisig2(&mut out, mode, s1, p1, k1, s2, p2, k2);
	let (tree, pqc_leaf) = build_single_leaf(ScriptBuf::from_bytes(out));
	PqFundingTree { tree, pqc_leaf, emergency_leaf: None, local_first }
}

/// Builds the witness for a [`PqChannelMode::HashstoneTree`] fast MuSig2 funding leaf spend
/// (`<P_secp_agg> CHECKSIGVERIFY <P_p521_agg> CHECKSIG`).
pub fn build_witness_funding_musig2_fast(
	leaf: &P2mrLeaf, secp_agg_sig: &[u8; SECP_SCHNORR_SIG_SIZE], p521_agg_sig: &[u8],
) -> Witness {
	leaf.build_witness(&[p521_agg_sig.to_vec(), secp_agg_sig.to_vec()])
}

/// Builds the witness for a [`PqChannelMode::HashstoneTree`] triple-bagged MuSig2 + SHRINCS
/// emergency funding leaf spend
/// (`<P_secp_agg> CHECKSIGVERIFY <P_p521_agg> CHECKSIGVERIFY <k1> CHECKSHRINCSVERIFY <k2> CHECKSHRINCS`).
pub fn build_witness_funding_musig2_triple(
	leaf: &P2mrLeaf, secp_agg_sig: &[u8; SECP_SCHNORR_SIG_SIZE], p521_agg_sig: &[u8],
	shrincs_sig1: &[u8], shrincs_sig2: &[u8],
) -> Witness {
	leaf.build_witness(&[
		shrincs_sig2.to_vec(),
		shrincs_sig1.to_vec(),
		p521_agg_sig.to_vec(),
		secp_agg_sig.to_vec(),
	])
}

/// Builds the `to_local` (and HTLC tx output) P2MR tree.
pub fn build_to_local_tree(
	mode: PqChannelMode, delayed_shrincs: &ShrincsPublicKey, delayed_secp: &XOnlyPublicKey,
	delayed_p521: &P521PublicKey, to_self_delay: u16, revocation_hash: &[u8; 32],
	revocation_shrincs: &ShrincsPublicKey, revocation_secp: &XOnlyPublicKey,
	revocation_p521: &P521PublicKey,
) -> PqToLocalTree {
	let prefix = Builder::new()
		.push_int(to_self_delay as i64)
		.push_opcode(opcodes::OP_CSV)
		.push_opcode(opcodes::OP_DROP)
		.into_script()
		.into_bytes();
	if mode == PqChannelMode::HashstoneTree {
		let mut del_normal = prefix.clone();
		append_check1(
			&mut del_normal,
			PqChannelMode::EccP521,
			delayed_secp,
			delayed_p521,
			delayed_shrincs,
		);
		let mut del_emerg = prefix;
		append_check1(
			&mut del_emerg,
			PqChannelMode::TripleBagged,
			delayed_secp,
			delayed_p521,
			delayed_shrincs,
		);
		let rev_normal = build_revoke_script(
			PqChannelMode::EccP521,
			revocation_hash,
			revocation_secp,
			revocation_p521,
			revocation_shrincs,
		);
		let rev_emerg = build_revoke_script(
			PqChannelMode::TripleBagged,
			revocation_hash,
			revocation_secp,
			revocation_p521,
			revocation_shrincs,
		);
		let (tree, delayed_leaf, delayed_emerg, revoke_leaf, revoke_emerg) = build_four_leaf(
			ScriptBuf::from_bytes(del_normal),
			ScriptBuf::from_bytes(del_emerg),
			rev_normal,
			rev_emerg,
		);
		return PqToLocalTree {
			tree,
			delayed_leaf,
			revoke_leaf,
			delayed_emergency_leaf: Some(delayed_emerg),
			revoke_emergency_leaf: Some(revoke_emerg),
		};
	}
	let mut delayed_bytes = prefix;
	append_check1(&mut delayed_bytes, mode, delayed_secp, delayed_p521, delayed_shrincs);
	let delayed_script = ScriptBuf::from_bytes(delayed_bytes);
	let revoke_script = build_revoke_script(
		mode,
		revocation_hash,
		revocation_secp,
		revocation_p521,
		revocation_shrincs,
	);
	let (tree, delayed_leaf, revoke_leaf) = build_two_leaf(delayed_script, revoke_script);
	PqToLocalTree {
		tree,
		delayed_leaf,
		revoke_leaf,
		delayed_emergency_leaf: None,
		revoke_emergency_leaf: None,
	}
}

/// Builds the `to_remote` P2MR tree paying the counterparty immediately.
pub fn build_to_remote_tree(
	mode: PqChannelMode, payment_shrincs: &ShrincsPublicKey, payment_secp: &XOnlyPublicKey,
	payment_p521: &P521PublicKey,
) -> PqToRemoteTree {
	if mode == PqChannelMode::HashstoneTree {
		let mut normal = Vec::with_capacity(110);
		append_check1(
			&mut normal,
			PqChannelMode::EccP521,
			payment_secp,
			payment_p521,
			payment_shrincs,
		);
		let mut emergency = Vec::with_capacity(160);
		append_check1(
			&mut emergency,
			PqChannelMode::TripleBagged,
			payment_secp,
			payment_p521,
			payment_shrincs,
		);
		let (tree, pqc_leaf, emergency_leaf) =
			build_two_leaf(ScriptBuf::from_bytes(normal), ScriptBuf::from_bytes(emergency));
		return PqToRemoteTree { tree, pqc_leaf, emergency_leaf: Some(emergency_leaf) };
	}
	let mut out = Vec::with_capacity(160);
	append_check1(&mut out, mode, payment_secp, payment_p521, payment_shrincs);
	let (tree, pqc_leaf) = build_single_leaf(ScriptBuf::from_bytes(out));
	PqToRemoteTree { tree, pqc_leaf, emergency_leaf: None }
}

/// Builds the offered HTLC P2MR tree (`[success, [timeout, revoke]]`, plus SHRINCS emergency
/// subtree for [`PqChannelMode::HashstoneTree`]).
pub fn build_offered_htlc_tree(
	mode: PqChannelMode, payment_hash: &PaymentHash, holder_htlc_shrincs: &ShrincsPublicKey,
	holder_htlc_secp: &XOnlyPublicKey, holder_htlc_p521: &P521PublicKey,
	remote_htlc_shrincs: &ShrincsPublicKey, remote_htlc_secp: &XOnlyPublicKey,
	remote_htlc_p521: &P521PublicKey, revocation_hash: &[u8; 32],
	revocation_shrincs: &ShrincsPublicKey, revocation_secp: &XOnlyPublicKey,
	revocation_p521: &P521PublicKey,
) -> PqHtlcTree {
	let make_scripts = |m: PqChannelMode| {
		let mut success = Builder::new()
			.push_opcode(opcodes::OP_SIZE)
			.push_int(32)
			.push_opcode(opcodes::OP_EQUALVERIFY)
			.push_opcode(opcodes::OP_SHA256)
			.push_slice(payment_hash.0)
			.push_opcode(opcodes::OP_EQUALVERIFY)
			.into_script()
			.into_bytes();
		append_check1(&mut success, m, remote_htlc_secp, remote_htlc_p521, remote_htlc_shrincs);

		let mut timeout = Vec::with_capacity(320);
		append_multisig2(
			&mut timeout,
			m,
			holder_htlc_secp,
			holder_htlc_p521,
			holder_htlc_shrincs,
			remote_htlc_secp,
			remote_htlc_p521,
			remote_htlc_shrincs,
		);

		let revoke = build_revoke_script(
			m,
			revocation_hash,
			revocation_secp,
			revocation_p521,
			revocation_shrincs,
		);
		(ScriptBuf::from_bytes(success), ScriptBuf::from_bytes(timeout), revoke)
	};

	if mode == PqChannelMode::HashstoneTree {
		let (ns, nt, nr) = make_scripts(PqChannelMode::EccP521);
		let (es, et, er) = make_scripts(PqChannelMode::TripleBagged);
		let (tree, success_leaf, timeout_leaf, revoke_leaf, es_leaf, et_leaf, er_leaf) =
			build_dual_three_leaf(ns, nt, nr, es, et, er);
		return PqHtlcTree {
			tree,
			success_leaf,
			timeout_leaf,
			revoke_leaf,
			emergency_success_leaf: Some(es_leaf),
			emergency_timeout_leaf: Some(et_leaf),
			emergency_revoke_leaf: Some(er_leaf),
		};
	}

	let (success, timeout, revoke) = make_scripts(mode);
	let (tree, success_leaf, timeout_leaf, revoke_leaf) =
		build_three_leaf(success, timeout, revoke);
	PqHtlcTree {
		tree,
		success_leaf,
		timeout_leaf,
		revoke_leaf,
		emergency_success_leaf: None,
		emergency_timeout_leaf: None,
		emergency_revoke_leaf: None,
	}
}

/// Builds the received HTLC P2MR tree (`[success, [timeout, revoke]]`, plus SHRINCS emergency
/// subtree for [`PqChannelMode::HashstoneTree`]).
pub fn build_received_htlc_tree(
	mode: PqChannelMode, payment_hash: &PaymentHash, cltv_expiry: u32,
	holder_htlc_shrincs: &ShrincsPublicKey, holder_htlc_secp: &XOnlyPublicKey,
	holder_htlc_p521: &P521PublicKey, remote_htlc_shrincs: &ShrincsPublicKey,
	remote_htlc_secp: &XOnlyPublicKey, remote_htlc_p521: &P521PublicKey,
	revocation_hash: &[u8; 32], revocation_shrincs: &ShrincsPublicKey,
	revocation_secp: &XOnlyPublicKey, revocation_p521: &P521PublicKey,
) -> PqHtlcTree {
	let make_scripts = |m: PqChannelMode| {
		let mut success = Builder::new()
			.push_opcode(opcodes::OP_SIZE)
			.push_int(32)
			.push_opcode(opcodes::OP_EQUALVERIFY)
			.push_opcode(opcodes::OP_SHA256)
			.push_slice(payment_hash.0)
			.push_opcode(opcodes::OP_EQUALVERIFY)
			.into_script()
			.into_bytes();
		append_multisig2(
			&mut success,
			m,
			holder_htlc_secp,
			holder_htlc_p521,
			holder_htlc_shrincs,
			remote_htlc_secp,
			remote_htlc_p521,
			remote_htlc_shrincs,
		);

		let mut timeout = Builder::new()
			.push_int(cltv_expiry as i64)
			.push_opcode(opcodes::OP_CLTV)
			.push_opcode(opcodes::OP_DROP)
			.into_script()
			.into_bytes();
		append_check1(&mut timeout, m, remote_htlc_secp, remote_htlc_p521, remote_htlc_shrincs);

		let revoke = build_revoke_script(
			m,
			revocation_hash,
			revocation_secp,
			revocation_p521,
			revocation_shrincs,
		);
		(ScriptBuf::from_bytes(success), ScriptBuf::from_bytes(timeout), revoke)
	};

	if mode == PqChannelMode::HashstoneTree {
		let (ns, nt, nr) = make_scripts(PqChannelMode::EccP521);
		let (es, et, er) = make_scripts(PqChannelMode::TripleBagged);
		let (tree, success_leaf, timeout_leaf, revoke_leaf, es_leaf, et_leaf, er_leaf) =
			build_dual_three_leaf(ns, nt, nr, es, et, er);
		return PqHtlcTree {
			tree,
			success_leaf,
			timeout_leaf,
			revoke_leaf,
			emergency_success_leaf: Some(es_leaf),
			emergency_timeout_leaf: Some(et_leaf),
			emergency_revoke_leaf: Some(er_leaf),
		};
	}

	let (success, timeout, revoke) = make_scripts(mode);
	let (tree, success_leaf, timeout_leaf, revoke_leaf) =
		build_three_leaf(success, timeout, revoke);
	PqHtlcTree {
		tree,
		success_leaf,
		timeout_leaf,
		revoke_leaf,
		emergency_success_leaf: None,
		emergency_timeout_leaf: None,
		emergency_revoke_leaf: None,
	}
}

/// Computes the exact BIP 342 P2MR tapscript signature hash (`TapSighash`) for a given
/// `key_version` (`0x00` for secp256k1 `OP_CHECKSIG*`, `0x03` for Hashcover `OP_CHECKSHRINCS*`).
pub fn p2mr_tapscript_sighash(
	tx: &Transaction, spent_utxos: &[TxOut], input_index: usize, leaf: &P2mrLeaf,
	sighash_type: TapSighashType, key_version: u8,
) -> Result<[u8; 32], P2mrSighashError> {
	if spent_utxos.len() != tx.input.len() {
		return Err(P2mrSighashError::PrevoutCountMismatch);
	}
	if input_index >= tx.input.len() {
		return Err(P2mrSighashError::InputIndexOutOfBounds);
	}

	let hash_type = sighash_type as u8;
	let out_type = if hash_type == 0 { 0x01 } else { hash_type & 0x03 };
	let anyone_can_pay = (hash_type & 0x80) != 0;

	let mut msg = Vec::with_capacity(216);
	// Epoch (0x00) and hash_type.
	msg.push(0x00);
	msg.push(hash_type);
	// nVersion and nLockTime.
	msg.extend_from_slice(&tx.version.0.to_le_bytes());
	msg.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());

	if !anyone_can_pay {
		// sha_prevouts
		let mut prevouts = Sha256::engine();
		for inp in &tx.input {
			let _ = inp.previous_output.consensus_encode(&mut prevouts);
		}
		msg.extend_from_slice(Sha256::from_engine(prevouts).as_byte_array());

		// sha_amounts
		let mut amounts = Sha256::engine();
		for utxo in spent_utxos {
			amounts.input(&utxo.value.to_sat().to_le_bytes());
		}
		msg.extend_from_slice(Sha256::from_engine(amounts).as_byte_array());

		// sha_scriptpubkeys
		let mut spks = Sha256::engine();
		for utxo in spent_utxos {
			let _ = utxo.script_pubkey.consensus_encode(&mut spks);
		}
		msg.extend_from_slice(Sha256::from_engine(spks).as_byte_array());

		// sha_sequences
		let mut seqs = Sha256::engine();
		for inp in &tx.input {
			seqs.input(&inp.sequence.0.to_le_bytes());
		}
		msg.extend_from_slice(Sha256::from_engine(seqs).as_byte_array());
	}

	if out_type == 0x01 {
		// sha_outputs (SIGHASH_ALL / SIGHASH_DEFAULT)
		let mut outputs = Sha256::engine();
		for out in &tx.output {
			let _ = out.consensus_encode(&mut outputs);
		}
		msg.extend_from_slice(Sha256::from_engine(outputs).as_byte_array());
	}

	// spend_type = ext_flag (1) << 1 | annex_present (0) = 0x02 (script path, no annex).
	msg.push(0x02);

	if anyone_can_pay {
		let _ = tx.input[input_index].previous_output.consensus_encode(&mut msg);
		msg.extend_from_slice(&spent_utxos[input_index].value.to_sat().to_le_bytes());
		let _ = spent_utxos[input_index].script_pubkey.consensus_encode(&mut msg);
		msg.extend_from_slice(&tx.input[input_index].sequence.0.to_le_bytes());
	} else {
		msg.extend_from_slice(&(input_index as u32).to_le_bytes());
	}

	if out_type == 0x03 {
		// SIGHASH_SINGLE
		if input_index < tx.output.len() {
			let mut single = Sha256::engine();
			let _ = tx.output[input_index].consensus_encode(&mut single);
			msg.extend_from_slice(Sha256::from_engine(single).as_byte_array());
		} else {
			msg.extend_from_slice(&[0u8; 32]);
		}
	}

	// Script-path extension: tapleaf_hash (32) || key_version (1) || codesep_pos (4).
	msg.extend_from_slice(&leaf.leaf_hash);
	msg.push(key_version);
	msg.extend_from_slice(&0xffff_ffffu32.to_le_bytes());

	Ok(tagged_hash("TapSighash", &msg))
}

/// Computes the BIP 342 P2MR sighash for `OP_CHECKSIG*` (`key_version = 0x00`).
pub fn p2mr_sighash_secp(
	tx: &Transaction, spent_utxos: &[TxOut], input_index: usize, leaf: &P2mrLeaf,
	sighash_type: TapSighashType,
) -> Result<[u8; 32], P2mrSighashError> {
	p2mr_tapscript_sighash(tx, spent_utxos, input_index, leaf, sighash_type, SECP_KEY_VERSION)
}

/// Computes the BIP 342 P2MR sighash for Hashcover `OP_CHECKSHRINCS*` (`key_version = 0x03`).
pub fn p2mr_sighash_shrincs(
	tx: &Transaction, spent_utxos: &[TxOut], input_index: usize, leaf: &P2mrLeaf,
	sighash_type: TapSighashType,
) -> Result<[u8; 32], P2mrSighashError> {
	p2mr_tapscript_sighash(tx, spent_utxos, input_index, leaf, sighash_type, HASHCOVER_KEY_VERSION)
}

/// Computes the BIP 342 P2MR sighash for Hashstone P-521 `OP_CHECKSIG*` (`key_version = 0x04`).
pub fn p2mr_sighash_p521(
	tx: &Transaction, spent_utxos: &[TxOut], input_index: usize, leaf: &P2mrLeaf,
	sighash_type: TapSighashType,
) -> Result<[u8; 32], P2mrSighashError> {
	p2mr_tapscript_sighash(tx, spent_utxos, input_index, leaf, sighash_type, P521_KEY_VERSION)
}

/// Builds a 1-of-1 P2MR witness (`to_local` delayed/revoke, `to_remote`, direct HTLC spend).
///
/// `extra_top_items` are pushed AFTER the signatures (on top of the stack), e.g.
/// `[per_commitment_secret]` for a revocation leaf or `[payment_preimage]` for an offered HTLC claim.
pub fn build_witness_1of1(
	leaf: &P2mrLeaf, sig: &PqSignature, extra_top_items: &[&[u8]],
) -> Witness {
	let mut stack: Vec<Vec<u8>> = Vec::with_capacity(3 + extra_top_items.len());
	match sig {
		PqSignature::Hybrid { secp, shrincs } => {
			stack.push(shrincs.clone());
			stack.push(secp.to_vec());
		},
		PqSignature::ShrincsOnly(shrincs) => {
			stack.push(shrincs.clone());
		},
		PqSignature::TripleBagged { secp, p521, shrincs } => {
			stack.push(shrincs.clone());
			stack.push(p521.clone());
			stack.push(secp.to_vec());
		},
		PqSignature::P521Shrincs { p521, shrincs } => {
			stack.push(shrincs.clone());
			stack.push(p521.clone());
		},
		PqSignature::EccP521 { secp, p521 } => {
			stack.push(p521.clone());
			stack.push(secp.to_vec());
		},
		PqSignature::P521Only(p521) => {
			stack.push(p521.clone());
		},
	}
	for item in extra_top_items {
		stack.push((*item).to_vec());
	}
	leaf.build_witness(&stack)
}

/// Builds a 2-of-2 P2MR witness (`funding`, `htlc-timeout`, `htlc-success`) where `sig1`
/// corresponds to the first key pair in the script and `sig2` to the second.
///
/// `extra_top_items` are pushed AFTER the signatures (on top of the stack), e.g.
/// `[payment_preimage]` for an HTLC-success transaction.
pub fn build_witness_2of2(
	leaf: &P2mrLeaf, sig1: &PqSignature, sig2: &PqSignature, extra_top_items: &[&[u8]],
) -> Result<Witness, &'static str> {
	let mut stack: Vec<Vec<u8>> = Vec::with_capacity(6 + extra_top_items.len());
	match (sig1, sig2) {
		(
			PqSignature::Hybrid { secp: s1, shrincs: k1 },
			PqSignature::Hybrid { secp: s2, shrincs: k2 },
		) => {
			stack.push(k2.clone());
			stack.push(k1.clone());
			stack.push(s2.to_vec());
			stack.push(s1.to_vec());
		},
		(PqSignature::ShrincsOnly(k1), PqSignature::ShrincsOnly(k2)) => {
			stack.push(k2.clone());
			stack.push(k1.clone());
		},
		(
			PqSignature::TripleBagged { secp: s1, p521: p1, shrincs: k1 },
			PqSignature::TripleBagged { secp: s2, p521: p2, shrincs: k2 },
		) => {
			stack.push(k2.clone());
			stack.push(k1.clone());
			stack.push(p2.clone());
			stack.push(p1.clone());
			stack.push(s2.to_vec());
			stack.push(s1.to_vec());
		},
		(
			PqSignature::P521Shrincs { p521: p1, shrincs: k1 },
			PqSignature::P521Shrincs { p521: p2, shrincs: k2 },
		) => {
			stack.push(k2.clone());
			stack.push(k1.clone());
			stack.push(p2.clone());
			stack.push(p1.clone());
		},
		(
			PqSignature::EccP521 { secp: s1, p521: p1 },
			PqSignature::EccP521 { secp: s2, p521: p2 },
		) => {
			stack.push(p2.clone());
			stack.push(p1.clone());
			stack.push(s2.to_vec());
			stack.push(s1.to_vec());
		},
		(PqSignature::P521Only(p1), PqSignature::P521Only(p2)) => {
			stack.push(p2.clone());
			stack.push(p1.clone());
		},
		_ => return Err("mismatched PqSignature variants in 2-of-2 witness"),
	}
	for item in extra_top_items {
		stack.push((*item).to_vec());
	}
	Ok(leaf.build_witness(&stack))
}

/// Computes the 48-bit commitment number obscuring factor from both parties' 48-byte SHRINCS
/// payment keys (matching `py-pqln` `Channel.obscure()`).
pub fn pq_commitment_obscure_factor(
	opener_payment_shrincs: &ShrincsPublicKey, accepter_payment_shrincs: &ShrincsPublicKey,
) -> u64 {
	let mut engine = Sha256::engine();
	engine.input(opener_payment_shrincs);
	engine.input(accepter_payment_shrincs);
	let hash = Sha256::from_engine(engine);
	let bytes = hash.as_byte_array();
	((bytes[26] as u64) << 40)
		| ((bytes[27] as u64) << 32)
		| ((bytes[28] as u64) << 24)
		| ((bytes[29] as u64) << 16)
		| ((bytes[30] as u64) << 8)
		| (bytes[31] as u64)
}

/// Computes the hash-based revocation hash (`SHA256(per_commitment_secret)`) used in
/// P2MR revocation leaves.
pub fn revocation_hash_from_secret(per_commitment_secret: &[u8; 32]) -> [u8; 32] {
	*Sha256::hash(per_commitment_secret).as_byte_array()
}

/// Kind of output in a zero-fee TRUC v3 P2MR commitment transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqCommitmentOutputKind {
	/// 0-sat Pay-to-Anchor (`OP_1 <0x4e73>`) output for CPFP fee bumping.
	Anchor,
	/// Holder's delayed / revocable balance output.
	ToLocal(PqToLocalTree),
	/// Counterparty's immediate payment output.
	ToRemote(PqToRemoteTree),
	/// An offered or received HTLC output.
	Htlc {
		/// HTLC metadata from the commitment snapshot.
		htlc: HTLCOutputInCommitment,
		/// P2MR 3-leaf tree for this HTLC.
		tree: PqHtlcTree,
	},
}

/// An output of a built P2MR commitment transaction together with its output index and metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCommitmentOutput {
	/// Output value in satoshis.
	pub amount_sat: u64,
	/// Output scriptPubKey.
	pub script_pubkey: ScriptBuf,
	/// Sort tie-breaker (`cltv_expiry` for HTLCs, `0` otherwise, per BOLT 3 / BIP 69).
	pub cltv_tiebreaker: u32,
	/// Output metadata and P2MR script tree.
	pub kind: PqCommitmentOutputKind,
}

/// A built unsigned zero-fee TRUC v3 P2MR commitment transaction plus its sorted outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltPqCommitmentTransaction {
	/// Unsigned TRUC v3 (`version = 3`) zero-fee commitment transaction.
	pub tx: Transaction,
	/// Outputs in exact transaction `vout` order.
	pub outputs: Vec<PqCommitmentOutput>,
}

/// Parameters required to build a zero-fee TRUC v3 P2MR commitment transaction.
#[derive(Clone, Debug)]
pub struct PqCommitmentParams<'a> {
	/// Hybrid (`SHRINCS + secp256k1`) or pure SHRINCS script mode.
	pub mode: PqChannelMode,
	/// Channel funding outpoint.
	pub funding_outpoint: OutPoint,
	/// Obscured commitment number (`commitment_number ^ obscure_factor`, 48-bit).
	pub obscured_commitment_number: u64,
	/// Holder's balance in satoshis (zero-fee TRUC: no fee deducted from commitment).
	pub to_local_sat: u64,
	/// Counterparty's balance in satoshis.
	pub to_remote_sat: u64,
	/// Dust limit below which outputs are trimmed.
	pub dust_limit_sat: u64,
	/// Holder CSV delay for `to_local`.
	pub to_self_delay: u16,
	/// `SHA256(holder_per_commitment_secret)` for this commitment.
	pub revocation_hash: [u8; 32],
	/// Holder's delayed-payment SHRINCS key.
	pub holder_delayed_shrincs: &'a ShrincsPublicKey,
	/// Holder's delayed-payment secp256k1 x-only key.
	pub holder_delayed_secp: &'a XOnlyPublicKey,
	/// Holder's delayed-payment P-521 packed66 key.
	pub holder_delayed_p521: &'a P521PublicKey,
	/// Counterparty's payment SHRINCS key.
	pub remote_payment_shrincs: &'a ShrincsPublicKey,
	/// Counterparty's payment secp256k1 x-only key.
	pub remote_payment_secp: &'a XOnlyPublicKey,
	/// Counterparty's payment P-521 packed66 key.
	pub remote_payment_p521: &'a P521PublicKey,
	/// Holder's HTLC SHRINCS key.
	pub holder_htlc_shrincs: &'a ShrincsPublicKey,
	/// Holder's HTLC secp256k1 x-only key.
	pub holder_htlc_secp: &'a XOnlyPublicKey,
	/// Holder's HTLC P-521 packed66 key.
	pub holder_htlc_p521: &'a P521PublicKey,
	/// Counterparty's HTLC SHRINCS key.
	pub remote_htlc_shrincs: &'a ShrincsPublicKey,
	/// Counterparty's HTLC secp256k1 x-only key.
	pub remote_htlc_secp: &'a XOnlyPublicKey,
	/// Counterparty's HTLC P-521 packed66 key.
	pub remote_htlc_p521: &'a P521PublicKey,
	/// Counterparty's static revocation SHRINCS key.
	pub remote_revocation_shrincs: &'a ShrincsPublicKey,
	/// Counterparty's static revocation secp256k1 x-only key.
	pub remote_revocation_secp: &'a XOnlyPublicKey,
	/// Counterparty's static revocation P-521 packed66 key.
	pub remote_revocation_p521: &'a P521PublicKey,
	/// Active non-trimmed HTLCs in this commitment.
	pub htlcs: &'a [HTLCOutputInCommitment],
}

/// Builds an unsigned zero-fee TRUC v3 (`version = 3`) P2MR commitment transaction with a 0-sat
/// Pay-to-Anchor (`OP_1 <0x4e73>`) output, BIP 69 / BOLT 3 sorted outputs, and obscured commitment
/// sequence / locktime.
pub fn build_truc_commitment_transaction(
	params: &PqCommitmentParams<'_>,
) -> BuiltPqCommitmentTransaction {
	let mut outputs: Vec<PqCommitmentOutput> = Vec::with_capacity(3 + params.htlcs.len());

	// Always include the 0-sat P2A anchor output on TRUC v3 commitments.
	outputs.push(PqCommitmentOutput {
		amount_sat: 0,
		script_pubkey: p2a_script_pubkey(),
		cltv_tiebreaker: 0,
		kind: PqCommitmentOutputKind::Anchor,
	});

	if params.to_local_sat >= params.dust_limit_sat {
		let tree = build_to_local_tree(
			params.mode,
			params.holder_delayed_shrincs,
			params.holder_delayed_secp,
			params.holder_delayed_p521,
			params.to_self_delay,
			&params.revocation_hash,
			params.remote_revocation_shrincs,
			params.remote_revocation_secp,
			params.remote_revocation_p521,
		);
		outputs.push(PqCommitmentOutput {
			amount_sat: params.to_local_sat,
			script_pubkey: tree.tree.script_pubkey.clone(),
			cltv_tiebreaker: 0,
			kind: PqCommitmentOutputKind::ToLocal(tree),
		});
	}

	if params.to_remote_sat >= params.dust_limit_sat {
		let tree = build_to_remote_tree(
			params.mode,
			params.remote_payment_shrincs,
			params.remote_payment_secp,
			params.remote_payment_p521,
		);
		outputs.push(PqCommitmentOutput {
			amount_sat: params.to_remote_sat,
			script_pubkey: tree.tree.script_pubkey.clone(),
			cltv_tiebreaker: 0,
			kind: PqCommitmentOutputKind::ToRemote(tree),
		});
	}

	for htlc in params.htlcs {
		let amount_sat = htlc.amount_msat / 1000;
		if amount_sat < params.dust_limit_sat {
			continue;
		}
		let tree = if htlc.offered {
			build_offered_htlc_tree(
				params.mode,
				&htlc.payment_hash,
				params.holder_htlc_shrincs,
				params.holder_htlc_secp,
				params.holder_htlc_p521,
				params.remote_htlc_shrincs,
				params.remote_htlc_secp,
				params.remote_htlc_p521,
				&params.revocation_hash,
				params.remote_revocation_shrincs,
				params.remote_revocation_secp,
				params.remote_revocation_p521,
			)
		} else {
			build_received_htlc_tree(
				params.mode,
				&htlc.payment_hash,
				htlc.cltv_expiry,
				params.holder_htlc_shrincs,
				params.holder_htlc_secp,
				params.holder_htlc_p521,
				params.remote_htlc_shrincs,
				params.remote_htlc_secp,
				params.remote_htlc_p521,
				&params.revocation_hash,
				params.remote_revocation_shrincs,
				params.remote_revocation_secp,
				params.remote_revocation_p521,
			)
		};
		outputs.push(PqCommitmentOutput {
			amount_sat,
			script_pubkey: tree.tree.script_pubkey.clone(),
			cltv_tiebreaker: htlc.cltv_expiry,
			kind: PqCommitmentOutputKind::Htlc { htlc: htlc.clone(), tree },
		});
	}

	outputs.sort_by(|a, b| {
		a.amount_sat
			.cmp(&b.amount_sat)
			.then_with(|| a.script_pubkey.as_bytes().cmp(b.script_pubkey.as_bytes()))
			.then_with(|| a.cltv_tiebreaker.cmp(&b.cltv_tiebreaker))
	});

	let obscured = params.obscured_commitment_number;
	let sequence = Sequence(((0x80u32) << 24) | (((obscured >> 24) as u32) & 0x00ff_ffff));
	let lock_time = LockTime::from_consensus(((0x20u32) << 24) | ((obscured as u32) & 0x00ff_ffff));

	let tx = Transaction {
		version: Version(3),
		lock_time,
		input: vec![TxIn {
			previous_output: params.funding_outpoint,
			script_sig: ScriptBuf::new(),
			sequence,
			witness: Witness::new(),
		}],
		output: outputs
			.iter()
			.map(|o| TxOut {
				value: Amount::from_sat(o.amount_sat),
				script_pubkey: o.script_pubkey.clone(),
			})
			.collect(),
	};

	BuiltPqCommitmentTransaction { tx, outputs }
}

/// Builds an unsigned zero-fee TRUC v3 HTLC-timeout (offered) or HTLC-success (received)
/// second-stage transaction paying to the holder's `to_local` P2MR scriptPubKey.
///
/// Counterparty pre-signs with `TapSighashType::SinglePlusAnyoneCanPay` (`0x83`) so the
/// broadcaster can attach fee-paying inputs and change if desired, or broadcast at zero fee + CPFP.
pub fn build_truc_htlc_transaction(
	commitment_txid: bitcoin::Txid, htlc_vout: u32, htlc: &HTLCOutputInCommitment,
	to_local_script_pubkey: ScriptBuf,
) -> Transaction {
	Transaction {
		version: Version(3),
		lock_time: if htlc.offered {
			LockTime::from_consensus(htlc.cltv_expiry)
		} else {
			LockTime::ZERO
		},
		input: vec![TxIn {
			previous_output: OutPoint { txid: commitment_txid, vout: htlc_vout },
			script_sig: ScriptBuf::new(),
			sequence: Sequence::ZERO,
			witness: Witness::new(),
		}],
		output: vec![TxOut {
			value: Amount::from_sat(htlc.amount_msat / 1000),
			script_pubkey: to_local_script_pubkey,
		}],
	}
}

/// Builds an unsigned cooperative closing transaction spending the 2-of-2 P2MR funding outpoint.
pub fn build_closing_transaction(
	funding_outpoint: OutPoint, opener_amount_sat: u64, opener_spk: ScriptBuf,
	accepter_amount_sat: u64, accepter_spk: ScriptBuf, dust_limit_sat: u64,
) -> Transaction {
	let mut outs: Vec<TxOut> = Vec::with_capacity(2);
	if opener_amount_sat >= dust_limit_sat {
		outs.push(TxOut { value: Amount::from_sat(opener_amount_sat), script_pubkey: opener_spk });
	}
	if accepter_amount_sat >= dust_limit_sat {
		outs.push(TxOut {
			value: Amount::from_sat(accepter_amount_sat),
			script_pubkey: accepter_spk,
		});
	}
	outs.sort_by(|a, b| {
		a.value
			.cmp(&b.value)
			.then_with(|| a.script_pubkey.as_bytes().cmp(b.script_pubkey.as_bytes()))
	});
	Transaction {
		version: Version::TWO,
		lock_time: LockTime::ZERO,
		input: vec![TxIn {
			previous_output: funding_outpoint,
			script_sig: ScriptBuf::new(),
			sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
			witness: Witness::new(),
		}],
		output: outs,
	}
}

/// Builds an unsigned single-input claim / penalty transaction spending a P2MR commitment output
/// (e.g., `to_local` CSV delayed, `to_local` / HTLC hash revocation, `to_remote`, direct HTLC
/// preimage claim, or direct HTLC CLTV timeout) to `destination_spk`.
pub fn build_p2mr_claim_transaction(
	prev_outpoint: OutPoint, sequence: Sequence, lock_time: LockTime, claim_amount_sat: u64,
	destination_spk: ScriptBuf,
) -> Transaction {
	Transaction {
		version: Version::TWO,
		lock_time,
		input: vec![TxIn {
			previous_output: prev_outpoint,
			script_sig: ScriptBuf::new(),
			sequence,
			witness: Witness::new(),
		}],
		output: vec![TxOut {
			value: Amount::from_sat(claim_amount_sat),
			script_pubkey: destination_spk,
		}],
	}
}

/// Unused helper kept private to satisfy `PushBytesBuf` import check if extended later.
#[allow(dead_code)]
fn _push_bytes_checked(bytes: &[u8]) -> Result<PushBytesBuf, &'static str> {
	PushBytesBuf::try_from(bytes.to_vec()).map_err(|_| "script push exceeds limit")
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::hashes::hex::FromHex;

	fn hex_str(bytes: &[u8]) -> String {
		let mut out = String::with_capacity(bytes.len() * 2);
		for b in bytes {
			use core::fmt::Write;
			let _ = write!(&mut out, "{:02x}", b);
		}
		out
	}

	fn test_xonly(fill: u8) -> XOnlyPublicKey {
		let secp = bitcoin::secp256k1::Secp256k1::signing_only();
		let sk = bitcoin::secp256k1::SecretKey::from_slice(&[fill; 32]).unwrap();
		bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk).x_only_public_key().0
	}

	#[test]
	fn matches_py_pqln_hashcover_hybrid_and_pure_vectors() {
		let s_a = test_xonly(0x11);
		let s_b = test_xonly(0x22);
		let k_a = [0x33u8; 48];
		let k_b = [0x44u8; 48];
		let s_del = test_xonly(0x55);
		let k_del = [0x66u8; 48];
		let s_rev = test_xonly(0x77);
		let k_rev = [0x88u8; 48];
		let s_pay = test_xonly(0x99);
		let k_pay = [0xaau8; 48];
		let rev_hash = [0xbbu8; 32];
		let pay_hash = PaymentHash([0xccu8; 32]);
		let p_dummy = [0x01u8; P521_PUBLIC_KEY_SIZE];

		// --- Hashcover Hybrid vectors (from py-pqln/pqln/scripts_hashcover_hybrid.py) ---
		let hf =
			build_funding_tree(PqChannelMode::Hybrid, &k_a, &k_b, &s_a, &s_b, &p_dummy, &p_dummy);
		assert!(hf.local_first);
		assert!(hf.emergency_leaf.is_none());
		assert_eq!(
			hex_str(hf.tree.script_pubkey.as_bytes()),
			"522081e8984a91185fe1a3eb5468b48fe45f338db06230ccf09b4ff6414e7a5d043d"
		);
		assert_eq!(hex_str(&hf.pqc_leaf.control_block()), "c1");

		// Key order invariance: swapping local/remote produces byte-identical funding scriptPubKey.
		let hf_rev =
			build_funding_tree(PqChannelMode::Hybrid, &k_b, &k_a, &s_b, &s_a, &p_dummy, &p_dummy);
		assert!(!hf_rev.local_first);
		assert_eq!(hf_rev.tree.script_pubkey, hf.tree.script_pubkey);

		let htl = build_to_local_tree(
			PqChannelMode::Hybrid,
			&k_del,
			&s_del,
			&p_dummy,
			144,
			&rev_hash,
			&k_rev,
			&s_rev,
			&p_dummy,
		);
		assert_eq!(
			hex_str(htl.tree.script_pubkey.as_bytes()),
			"522078f2b3cf504f3dac13155559bdf980852b1b3b85ff5ee1773be34308a5c82d33"
		);
		assert_eq!(
			hex_str(&htl.delayed_leaf.control_block()),
			"c1c74d8041c164e89f00a55d59097476b07c8bedf97927e702f4fc6e2386f99802"
		);
		assert_eq!(
			hex_str(&htl.revoke_leaf.control_block()),
			"c18c16ff19a29efce143afa73d5854696f3ae85a787ecc749ee382d9f63913fa74"
		);

		let htr = build_to_remote_tree(PqChannelMode::Hybrid, &k_pay, &s_pay, &p_dummy);
		assert_eq!(
			hex_str(htr.tree.script_pubkey.as_bytes()),
			"52205ee9d7afda075f1af76c264d5bd66c34b54201c4405a9c6eb5d65557cc8d3cae"
		);
		assert_eq!(hex_str(&htr.pqc_leaf.control_block()), "c1");

		let hoh = build_offered_htlc_tree(
			PqChannelMode::Hybrid,
			&pay_hash,
			&k_a,
			&s_a,
			&p_dummy,
			&k_b,
			&s_b,
			&p_dummy,
			&rev_hash,
			&k_rev,
			&s_rev,
			&p_dummy,
		);
		assert_eq!(
			hex_str(hoh.tree.script_pubkey.as_bytes()),
			"522067b2e6ef24f32376092da11e9f9af375a416e443a96778f4f9d38ba237916866"
		);
		assert_eq!(
			hex_str(&hoh.success_leaf.control_block()),
			"c1b7f49019c6ee36b39c7e6061c90e855f4a7c73b7e71e7e6a7822e8d8ace70077"
		);
		assert_eq!(
			hex_str(&hoh.timeout_leaf.control_block()),
			"c1c74d8041c164e89f00a55d59097476b07c8bedf97927e702f4fc6e2386f998029dbea794d78379edcf365a39510801c7932992cd04bd4824d41b1d0ec28b6928"
		);
		assert_eq!(
			hex_str(&hoh.revoke_leaf.control_block()),
			"c181e8984a91185fe1a3eb5468b48fe45f338db06230ccf09b4ff6414e7a5d043d9dbea794d78379edcf365a39510801c7932992cd04bd4824d41b1d0ec28b6928"
		);

		let hrh = build_received_htlc_tree(
			PqChannelMode::Hybrid,
			&pay_hash,
			500_000,
			&k_a,
			&s_a,
			&p_dummy,
			&k_b,
			&s_b,
			&p_dummy,
			&rev_hash,
			&k_rev,
			&s_rev,
			&p_dummy,
		);
		assert_eq!(
			hex_str(hrh.tree.script_pubkey.as_bytes()),
			"52209c7853278253b1ac5d4bd1bc6ceb0494833e1fc442058697c800c39c4a41e8e2"
		);
		assert_eq!(
			hex_str(&hrh.success_leaf.control_block()),
			"c124de0d33a09a4c0e19520d909532e07acfbcd7bed0f0ca8bd07666eadb0fa509"
		);
		assert_eq!(
			hex_str(&hrh.timeout_leaf.control_block()),
			"c1c74d8041c164e89f00a55d59097476b07c8bedf97927e702f4fc6e2386f99802185a909ecccfbea67563de68e97b598fdf34ace427a35149fad01c725ed5f580"
		);
		assert_eq!(
			hex_str(&hrh.revoke_leaf.control_block()),
			"c18742b3d1f4050048c6f73fe641dcbc143e839d095dfb8fced45708bff0f34e24185a909ecccfbea67563de68e97b598fdf34ace427a35149fad01c725ed5f580"
		);

		// --- Pure SHRINCS Hashcover vectors (from py-pqln/pqln/scripts_hashcover.py) ---
		let pf = build_funding_tree(
			PqChannelMode::PureShrincs,
			&k_a,
			&k_b,
			&s_a,
			&s_b,
			&p_dummy,
			&p_dummy,
		);
		assert_eq!(
			hex_str(pf.tree.script_pubkey.as_bytes()),
			"52201be9923136f07035674322eceb07ab5566c23dfffdea81aa3198b88f01de8fa4"
		);
		let ptl = build_to_local_tree(
			PqChannelMode::PureShrincs,
			&k_del,
			&s_del,
			&p_dummy,
			144,
			&rev_hash,
			&k_rev,
			&s_rev,
			&p_dummy,
		);
		assert_eq!(
			hex_str(ptl.tree.script_pubkey.as_bytes()),
			"52200ce6edded1326480c6cd1d202f5d05ad670bb00284a81ce903955515ee680056"
		);
		let ptr = build_to_remote_tree(PqChannelMode::PureShrincs, &k_pay, &s_pay, &p_dummy);
		assert_eq!(
			hex_str(ptr.tree.script_pubkey.as_bytes()),
			"52209ae10ac024c756310b3394e32b79627aa6317de9c75358a80299ddc87e5d129e"
		);
		let poh = build_offered_htlc_tree(
			PqChannelMode::PureShrincs,
			&pay_hash,
			&k_a,
			&s_a,
			&p_dummy,
			&k_b,
			&s_b,
			&p_dummy,
			&rev_hash,
			&k_rev,
			&s_rev,
			&p_dummy,
		);
		assert_eq!(
			hex_str(poh.tree.script_pubkey.as_bytes()),
			"5220a0e63c52ec840f9a0d4f1577c759d0fa1a957ad70094a0cd5669b8434d94761e"
		);
		let prh = build_received_htlc_tree(
			PqChannelMode::PureShrincs,
			&pay_hash,
			500_000,
			&k_a,
			&s_a,
			&p_dummy,
			&k_b,
			&s_b,
			&p_dummy,
			&rev_hash,
			&k_rev,
			&s_rev,
			&p_dummy,
		);
		assert_eq!(
			hex_str(prh.tree.script_pubkey.as_bytes()),
			"522037871f133fdc4307880798bb936ae52a63d457f92527cf3816e2dcbb8d9d72e7"
		);

		// --- Hashstone P-521 & Triple-Bagged script layout sanity checks ---
		let mut sk_a_bytes = [0x12u8; P521_PUBLIC_KEY_SIZE];
		sk_a_bytes[0] = 0x00;
		let mut sk_b_bytes = [0x34u8; P521_PUBLIC_KEY_SIZE];
		sk_b_bytes[0] = 0x00;
		#[cfg(feature = "p521-draft4")]
		use p521_bitcoin::v4 as p521_test;
		#[cfg(not(feature = "p521-draft4"))]
		use p521_bitcoin::v6 as p521_test;
		let p_a = p521_test::SigningKey::from_bytes(&sk_a_bytes).unwrap().public_key().to_bytes();
		let p_b = p521_test::SigningKey::from_bytes(&sk_b_bytes).unwrap().public_key().to_bytes();
		let tf =
			build_funding_tree(PqChannelMode::TripleBagged, &k_a, &k_b, &s_a, &s_b, &p_a, &p_b);
		// 2*(1+32+1) + 2*(1+66+1) + 2*(1+48+1) = 68 + 136 + 100 = 304 bytes
		assert_eq!(tf.pqc_leaf.script.len(), 304);
		assert_eq!(tf.pqc_leaf.control_block(), vec![0xc1]);
		let ht =
			build_funding_tree(PqChannelMode::HashstoneTree, &k_a, &k_b, &s_a, &s_b, &p_a, &p_b);
		let ht_rev =
			build_funding_tree(PqChannelMode::HashstoneTree, &k_b, &k_a, &s_b, &s_a, &p_b, &p_a);
		assert_eq!(ht.tree.script_pubkey, ht_rev.tree.script_pubkey);
		assert!(ht.emergency_leaf.is_some());
		assert_eq!(ht.pqc_leaf.control_block().len(), 33);
		assert_eq!(ht.emergency_leaf.as_ref().unwrap().control_block().len(), 33);
		// Fast MuSig2 leaf: <P_secp_agg(32)> CHECKSIGVERIFY <P_p521_agg(66)> CHECKSIG = 34 + 68 = 102 B
		assert_eq!(ht.pqc_leaf.script.len(), 102);
		// Emergency triple-bagged leaf: <P_secp_agg(32)> CHECKSIGVERIFY <P_p521_agg(66)> CHECKSIGVERIFY <k1(48)> CHECKSHRINCSVERIFY <k2(48)> CHECKSHRINCS = 102 + 100 = 202 B
		assert_eq!(ht.emergency_leaf.as_ref().unwrap().script.len(), 202);
	}

	#[test]
	fn matches_py_pqln_bip342_p2mr_sighash_vectors() {
		let s_a = test_xonly(0x11);
		let s_b = test_xonly(0x22);
		let k_a = [0x33u8; 48];
		let k_b = [0x44u8; 48];
		let s_del = test_xonly(0x55);
		let k_del = [0x66u8; 48];
		let s_rev = test_xonly(0x77);
		let k_rev = [0x88u8; 48];
		let s_pay = test_xonly(0x99);
		let k_pay = [0xaau8; 48];
		let rev_hash = [0xbbu8; 32];
		let p_dummy = [0x01u8; P521_PUBLIC_KEY_SIZE];

		let hf =
			build_funding_tree(PqChannelMode::Hybrid, &k_a, &k_b, &s_a, &s_b, &p_dummy, &p_dummy);
		let txid_bytes = Vec::<u8>::from_hex(&"12".repeat(32)).unwrap();
		let txid = bitcoin::Txid::from_slice(&txid_bytes).unwrap();
		let tx = Transaction {
			version: Version(3),
			lock_time: LockTime::from_consensus(0x2000_0002),
			input: vec![TxIn {
				previous_output: OutPoint { txid, vout: 0 },
				script_sig: ScriptBuf::new(),
				sequence: Sequence(0x8000_0001),
				witness: Witness::new(),
			}],
			output: vec![
				TxOut { value: Amount::ZERO, script_pubkey: p2a_script_pubkey() },
				TxOut {
					value: Amount::from_sat(100_000),
					script_pubkey: build_to_local_tree(
						PqChannelMode::Hybrid,
						&k_del,
						&s_del,
						&p_dummy,
						144,
						&rev_hash,
						&k_rev,
						&s_rev,
						&p_dummy,
					)
					.tree
					.script_pubkey,
				},
				TxOut {
					value: Amount::from_sat(50_000),
					script_pubkey: build_to_remote_tree(
						PqChannelMode::Hybrid,
						&k_pay,
						&s_pay,
						&p_dummy,
					)
					.tree
					.script_pubkey,
				},
			],
		};

		let spent = [TxOut {
			value: Amount::from_sat(150_000),
			script_pubkey: hf.tree.script_pubkey.clone(),
		}];
		let sh_secp =
			p2mr_sighash_secp(&tx, &spent, 0, &hf.pqc_leaf, TapSighashType::Default).unwrap();
		assert_eq!(
			hex_str(&sh_secp),
			"d8551cb5a7d1d65c0ced27dfd792ef59e9de064edc2999a503c11c0f1b062633"
		);

		let sh_shrincs =
			p2mr_sighash_shrincs(&tx, &spent, 0, &hf.pqc_leaf, TapSighashType::Default).unwrap();
		assert_eq!(
			hex_str(&sh_shrincs),
			"c02018551ef5a8d635b14843ec984fcf723ec98c26331677b80452e87b3f8da9"
		);

		let sh_p521 =
			p2mr_sighash_p521(&tx, &spent, 0, &hf.pqc_leaf, TapSighashType::Default).unwrap();
		assert_ne!(sh_p521, sh_secp);
		assert_ne!(sh_p521, sh_shrincs);

		let sh_acp = p2mr_sighash_shrincs(
			&tx,
			&spent,
			0,
			&hf.pqc_leaf,
			TapSighashType::SinglePlusAnyoneCanPay,
		)
		.unwrap();
		assert_eq!(
			hex_str(&sh_acp),
			"3456873e180f070b34c6b188cdcfb9abd26c1b9d5397189c44cc326e67115016"
		);
	}

	#[test]
	fn builds_truc_v3_commitment_with_p2a_and_sorted_outputs() {
		let s_a = test_xonly(0x11);
		let s_b = test_xonly(0x22);
		let k_a = [0x33u8; 48];
		let k_b = [0x44u8; 48];
		let p_a = [0x01u8; P521_PUBLIC_KEY_SIZE];
		let p_b = [0x02u8; P521_PUBLIC_KEY_SIZE];
		let rev_hash = revocation_hash_from_secret(&[0x99; 32]);
		let txid = bitcoin::Txid::from_slice(&[0x12; 32]).unwrap();

		let built = build_truc_commitment_transaction(&PqCommitmentParams {
			mode: PqChannelMode::Hybrid,
			funding_outpoint: OutPoint { txid, vout: 0 },
			obscured_commitment_number: 0x0000_0100_0002,
			to_local_sat: 100_000,
			to_remote_sat: 50_000,
			dust_limit_sat: 546,
			to_self_delay: 144,
			revocation_hash: rev_hash,
			holder_delayed_shrincs: &k_a,
			holder_delayed_secp: &s_a,
			holder_delayed_p521: &p_a,
			remote_payment_shrincs: &k_b,
			remote_payment_secp: &s_b,
			remote_payment_p521: &p_b,
			holder_htlc_shrincs: &k_a,
			holder_htlc_secp: &s_a,
			holder_htlc_p521: &p_a,
			remote_htlc_shrincs: &k_b,
			remote_htlc_secp: &s_b,
			remote_htlc_p521: &p_b,
			remote_revocation_shrincs: &k_b,
			remote_revocation_secp: &s_b,
			remote_revocation_p521: &p_b,
			htlcs: &[],
		});

		assert_eq!(built.tx.version, Version(3));
		assert_eq!(built.tx.output.len(), 3);
		// BIP 69 sorts ascending by value: 0 (P2A) < 50_000 (to_remote) < 100_000 (to_local).
		assert_eq!(built.tx.output[0].value, Amount::ZERO);
		assert_eq!(built.tx.output[0].script_pubkey, p2a_script_pubkey());
		assert_eq!(built.tx.output[1].value, Amount::from_sat(50_000));
		assert_eq!(built.tx.output[2].value, Amount::from_sat(100_000));
		assert_eq!(built.tx.input[0].sequence, Sequence(0x8000_0001));
		assert_eq!(built.tx.lock_time, LockTime::from_consensus(0x2000_0002));
	}
}
