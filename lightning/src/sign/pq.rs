// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Post-quantum Hashcover / Hashstone P2MR channel keys (secp256k1, P-521, SHRINCS),
//! durable SHRINCS counter store interface, signature verification, and [`PqChannelSigner`].

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bdk_shrincs::{
	CachedSigner, PublicKey as ShrincsPk, Structure, CLOSING_BALANCED_CLOSE_LEAVES,
};
use bitcoin::hashes::hmac::{Hmac, HmacEngine};
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::secp256k1::{self, Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
#[cfg(feature = "p521-draft4")]
use p521_bitcoin::v4 as p521_draft;
#[cfg(not(feature = "p521-draft4"))]
use p521_bitcoin::v6 as p521_draft;

use crate::ln::chan_utils_p2mr::{
	revocation_hash_from_secret, P521PublicKey, PqChannelMode, PqSignature, ShrincsPublicKey,
	HASHCOVER_SHRINCS_CTX, P521_PUBLIC_KEY_SIZE, SHRINCS_PUBLIC_KEY_SIZE,
};
use crate::ln::msgs::DecodeError;
use crate::ln::pq_musig2::{
	p521_musig2_partial_sign, p521_musig2_preprocess, DualEccMusig2PartialSig,
	DualEccMusig2PubNonce, DualLeafMusig2Nonces, DualLeafMusig2PartialSigs,
	P521Musig2SecretNonce, SecpMusig2Roster, SecpMusig2SecretNonce,
};
use crate::sync::{Arc, Mutex};
use crate::util::ser::{Readable, Writeable, Writer};

use crate::prelude::*;

/// Default balanced FXMSS depth for unit tests and static non-funding role keys
/// (`2^8 = 256` stateful sigs of `660 B`).
pub const DEFAULT_SHRINCS_TREE_DEPTH: u8 = 8;
/// Default `ClosingBalanced` funding tree depth for mobile clients
/// (`2^14 = 16,384` commitment leaves + 16 shallow closing leaves, `< 1 s` keygen).
pub const DEFAULT_MOBILE_FUNDING_DEPTH: u8 = 14;
/// Default `ClosingBalanced` funding tree depth for server / LSP nodes
/// (`2^16 = 65,536` commitment leaves + 16 shallow closing leaves, `~1 s` keygen).
pub const DEFAULT_SERVER_FUNDING_DEPTH: u8 = 16;
/// Maximum negotiable `ClosingBalanced` funding tree depth (`2^20 = 1,048,576` commitments).
pub const MAX_FUNDING_SHRINCS_DEPTH: u8 = 20;
/// Balanced FXMSS depth for deterministic per-commitment SHRINCS HTLC keys
/// (`2^8 = 256` leaves = 128 disjoint `(pre-sign, direct-claim)` pairs per commitment, `660 B` sigs).
pub const PER_COMMITMENT_HTLC_TREE_DEPTH: u8 = 8;

static GLOBAL_MUSIG2_NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Role of a keypair within a Hashcover / Hashstone P2MR Lightning channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PqRole {
	/// 2-of-2 channel funding output (rotated by `funding_gen` on splice).
	Funding,
	/// 2-of-2 HTLC-timeout / HTLC-success and direct HTLC claim leaves.
	Htlc,
	/// Holder's CSV-delayed `to_local` (and HTLC output) claim leaf.
	DelayedPayment,
	/// Counterparty's immediate `to_remote` payment leaf.
	Payment,
	/// Static counterparty key used in hash-based revocation penalty leaves.
	Revocation,
}

impl PqRole {
	const fn domain_tag(self) -> &'static [u8] {
		match self {
			PqRole::Funding => b"funding",
			PqRole::Htlc => b"htlc",
			PqRole::DelayedPayment => b"delayed_payment",
			PqRole::Payment => b"payment",
			PqRole::Revocation => b"revocation",
		}
	}
}

/// Complete set of 5 (`XOnlyPublicKey`, `P521PublicKey`, `ShrincsPublicKey`) role key triples
/// for one side of a Hashcover / Hashstone P2MR channel, plus `funding_gen` and the negotiated
/// `funding_shrincs_depth` (`ClosingBalanced(depth)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqChannelPublicKeys {
	/// 2-of-2 funding SHRINCS key (generation `funding_gen`).
	pub funding_shrincs: ShrincsPublicKey,
	/// 2-of-2 funding secp256k1 x-only key (generation `funding_gen`).
	pub funding_secp: XOnlyPublicKey,
	/// 2-of-2 funding Hashstone P-521 packed66 key (generation `funding_gen`).
	pub funding_p521: P521PublicKey,
	/// Static HTLC SHRINCS key (per-commitment HTLC SHRINCS keys supersede this for commitments).
	pub htlc_shrincs: ShrincsPublicKey,
	/// HTLC secp256k1 x-only key.
	pub htlc_secp: XOnlyPublicKey,
	/// HTLC Hashstone P-521 packed66 key.
	pub htlc_p521: P521PublicKey,
	/// Delayed `to_local` SHRINCS key.
	pub delayed_payment_shrincs: ShrincsPublicKey,
	/// Delayed `to_local` secp256k1 x-only key.
	pub delayed_payment_secp: XOnlyPublicKey,
	/// Delayed `to_local` Hashstone P-521 packed66 key.
	pub delayed_payment_p521: P521PublicKey,
	/// Immediate `to_remote` payment SHRINCS key.
	pub payment_shrincs: ShrincsPublicKey,
	/// Immediate `to_remote` payment secp256k1 x-only key.
	pub payment_secp: XOnlyPublicKey,
	/// Immediate `to_remote` payment Hashstone P-521 packed66 key.
	pub payment_p521: P521PublicKey,
	/// Static hash-revocation SHRINCS key.
	pub revocation_shrincs: ShrincsPublicKey,
	/// Static hash-revocation secp256k1 x-only key.
	pub revocation_secp: XOnlyPublicKey,
	/// Static hash-revocation Hashstone P-521 packed66 key.
	pub revocation_p521: P521PublicKey,
	/// Monotonic funding key rotation generation (`0` at initial open, incremented per splice).
	pub funding_gen: u32,
	/// Depth of the funding SHRINCS `ClosingBalanced` tree (`1..=20`).
	pub funding_shrincs_depth: u8,
}

impl PqChannelPublicKeys {
	/// Returns the `(secp256k1_xonly, p521_66b, shrincs_48b)` public keys for `role`.
	pub fn role_keys(&self, role: PqRole) -> (&XOnlyPublicKey, &P521PublicKey, &ShrincsPublicKey) {
		match role {
			PqRole::Funding => (&self.funding_secp, &self.funding_p521, &self.funding_shrincs),
			PqRole::Htlc => (&self.htlc_secp, &self.htlc_p521, &self.htlc_shrincs),
			PqRole::DelayedPayment => (
				&self.delayed_payment_secp,
				&self.delayed_payment_p521,
				&self.delayed_payment_shrincs,
			),
			PqRole::Payment => (&self.payment_secp, &self.payment_p521, &self.payment_shrincs),
			PqRole::Revocation => {
				(&self.revocation_secp, &self.revocation_p521, &self.revocation_shrincs)
			},
		}
	}
}

impl Writeable for PqChannelPublicKeys {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), crate::io::Error> {
		w.write_all(&self.funding_shrincs)?;
		w.write_all(&self.funding_secp.serialize())?;
		w.write_all(&self.funding_p521)?;
		w.write_all(&self.htlc_shrincs)?;
		w.write_all(&self.htlc_secp.serialize())?;
		w.write_all(&self.htlc_p521)?;
		w.write_all(&self.delayed_payment_shrincs)?;
		w.write_all(&self.delayed_payment_secp.serialize())?;
		w.write_all(&self.delayed_payment_p521)?;
		w.write_all(&self.payment_shrincs)?;
		w.write_all(&self.payment_secp.serialize())?;
		w.write_all(&self.payment_p521)?;
		w.write_all(&self.revocation_shrincs)?;
		w.write_all(&self.revocation_secp.serialize())?;
		w.write_all(&self.revocation_p521)?;
		self.funding_gen.write(w)?;
		self.funding_shrincs_depth.write(w)?;
		Ok(())
	}
}

impl Readable for PqChannelPublicKeys {
	fn read<R: crate::io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		fn read_shrincs<R: crate::io::Read>(r: &mut R) -> Result<ShrincsPublicKey, DecodeError> {
			let mut buf = [0u8; SHRINCS_PUBLIC_KEY_SIZE];
			r.read_exact(&mut buf)?;
			Ok(buf)
		}
		fn read_xonly<R: crate::io::Read>(r: &mut R) -> Result<XOnlyPublicKey, DecodeError> {
			let mut buf = [0u8; 32];
			r.read_exact(&mut buf)?;
			XOnlyPublicKey::from_slice(&buf).map_err(|_| DecodeError::InvalidValue)
		}
		fn read_p521<R: crate::io::Read>(r: &mut R) -> Result<P521PublicKey, DecodeError> {
			let mut buf = [0u8; P521_PUBLIC_KEY_SIZE];
			r.read_exact(&mut buf)?;
			p521_draft::PublicKey::from_bytes(&buf).map_err(|_| DecodeError::InvalidValue)?;
			Ok(buf)
		}
		let funding_shrincs = read_shrincs(r)?;
		let funding_secp = read_xonly(r)?;
		let funding_p521 = read_p521(r)?;
		let htlc_shrincs = read_shrincs(r)?;
		let htlc_secp = read_xonly(r)?;
		let htlc_p521 = read_p521(r)?;
		let delayed_payment_shrincs = read_shrincs(r)?;
		let delayed_payment_secp = read_xonly(r)?;
		let delayed_payment_p521 = read_p521(r)?;
		let payment_shrincs = read_shrincs(r)?;
		let payment_secp = read_xonly(r)?;
		let payment_p521 = read_p521(r)?;
		let revocation_shrincs = read_shrincs(r)?;
		let revocation_secp = read_xonly(r)?;
		let revocation_p521 = read_p521(r)?;
		let funding_gen = Readable::read(r)?;
		let funding_shrincs_depth: u8 = Readable::read(r)?;
		if funding_shrincs_depth == 0 || funding_shrincs_depth > MAX_FUNDING_SHRINCS_DEPTH {
			return Err(DecodeError::InvalidValue);
		}
		Ok(Self {
			funding_shrincs,
			funding_secp,
			funding_p521,
			htlc_shrincs,
			htlc_secp,
			htlc_p521,
			delayed_payment_shrincs,
			delayed_payment_secp,
			delayed_payment_p521,
			payment_shrincs,
			payment_secp,
			payment_p521,
			revocation_shrincs,
			revocation_secp,
			revocation_p521,
			funding_gen,
			funding_shrincs_depth,
		})
	}
}

/// Durable monotonic counter and leaf-reservation store for stateful SHRINCS signatures.
///
/// # Security invariant
///
/// Implementations MUST durably persist every allocated counter or reserved leaf index *before*
/// returning `Ok(Some(idx))`. If state cannot be proven current (for example, after a mobile
/// seed restore or enclave rollback), implementations MUST return `Ok(None)` so the signer
/// falls back to the stateless (`5,777 B`) path rather than risking one-time key reuse.
pub trait ShrincsCounterStore: Send + Sync {
	/// Atomically allocates and durably persists the next stateful counter `< capacity`
	/// for `pubkey`. Returns `Ok(None)` when stateful capacity is exhausted or when the
	/// store is in stateless-only fallback mode.
	fn allocate_counter(&self, pubkey: &ShrincsPublicKey, capacity: u64)
		-> Result<Option<u64>, ()>;

	/// Atomically reserves and durably persists a specific stateful leaf `leaf_index`
	/// (`< capacity`) for `pubkey`, enforcing that `leaf_index` is never signed twice.
	///
	/// Returns:
	/// - `Ok(Some(leaf_index))` if `leaf_index` was unused and is now durably marked used.
	/// - `Ok(None)` if `leaf_index >= capacity` or the store is in stateless-only fallback mode.
	/// - `Err(())` if `leaf_index` was already reserved for `pubkey` (prevents WOTS+ reuse).
	fn reserve_leaf(
		&self, pubkey: &ShrincsPublicKey, leaf_index: u64, capacity: u64,
	) -> Result<Option<u64>, ()>;

	/// Returns the number of remaining stateful signatures available for `pubkey`, or
	/// `None` if the store is in stateless-only fallback mode.
	fn remaining_stateful(&self, pubkey: &ShrincsPublicKey, capacity: u64) -> Option<u64>;
}

struct InMemoryKeyCounters {
	next_sequential: u64,
	used_leaves: HashSet<u64>,
}

/// In-memory [`ShrincsCounterStore`] intended for unit/functional tests and ephemeral nodes.
///
/// Production nodes MUST supply a durable filesystem or LSS-backed implementation.
pub struct InMemoryShrincsCounterStore {
	entries: Mutex<HashMap<ShrincsPublicKey, InMemoryKeyCounters>>,
	force_stateless: AtomicBool,
}

impl InMemoryShrincsCounterStore {
	/// Creates a new empty in-memory counter store.
	pub fn new() -> Self {
		Self { entries: Mutex::new(new_hash_map()), force_stateless: AtomicBool::new(false) }
	}

	/// Forces all subsequent allocations to return `Ok(None)` (simulating post-restore
	/// stateless fallback).
	pub fn set_force_stateless(&self, force: bool) {
		self.force_stateless.store(force, Ordering::SeqCst);
	}
}

impl Default for InMemoryShrincsCounterStore {
	fn default() -> Self {
		Self::new()
	}
}

impl ShrincsCounterStore for InMemoryShrincsCounterStore {
	fn allocate_counter(
		&self, pubkey: &ShrincsPublicKey, capacity: u64,
	) -> Result<Option<u64>, ()> {
		if self.force_stateless.load(Ordering::SeqCst) {
			return Ok(None);
		}
		let mut map = self.entries.lock().unwrap();
		let entry = map.entry(*pubkey).or_insert_with(|| InMemoryKeyCounters {
			next_sequential: 0,
			used_leaves: new_hash_set(),
		});
		while entry.next_sequential < capacity && entry.used_leaves.contains(&entry.next_sequential) {
			entry.next_sequential += 1;
		}
		if entry.next_sequential >= capacity {
			return Ok(None);
		}
		let ctr = entry.next_sequential;
		entry.used_leaves.insert(ctr);
		entry.next_sequential = ctr + 1;
		Ok(Some(ctr))
	}

	fn reserve_leaf(
		&self, pubkey: &ShrincsPublicKey, leaf_index: u64, capacity: u64,
	) -> Result<Option<u64>, ()> {
		if self.force_stateless.load(Ordering::SeqCst) || leaf_index >= capacity {
			return Ok(None);
		}
		let mut map = self.entries.lock().unwrap();
		let entry = map.entry(*pubkey).or_insert_with(|| InMemoryKeyCounters {
			next_sequential: 0,
			used_leaves: new_hash_set(),
		});
		if !entry.used_leaves.insert(leaf_index) {
			return Err(());
		}
		if leaf_index == entry.next_sequential {
			entry.next_sequential = leaf_index + 1;
		}
		Ok(Some(leaf_index))
	}

	fn remaining_stateful(&self, pubkey: &ShrincsPublicKey, capacity: u64) -> Option<u64> {
		if self.force_stateless.load(Ordering::SeqCst) {
			return None;
		}
		let map = self.entries.lock().unwrap();
		let used = map
			.get(pubkey)
			.map(|e| e.used_leaves.iter().filter(|&&idx| idx < capacity).count() as u64)
			.unwrap_or(0);
		Some(capacity.saturating_sub(used))
	}
}

fn verify_secp_leg(secp_pk: &XOnlyPublicKey, sighash_secp: &[u8; 32], sig: &[u8; 64]) -> bool {
	let Ok(schnorr_sig) = secp256k1::schnorr::Signature::from_slice(sig) else {
		return false;
	};
	let secp_ctx = Secp256k1::verification_only();
	let msg = Message::from_digest(*sighash_secp);
	secp_ctx.verify_schnorr(&schnorr_sig, &msg, secp_pk).is_ok()
}

fn verify_p521_leg(p521_pk: &P521PublicKey, sighash_p521: &[u8; 32], sig: &[u8]) -> bool {
	let Ok(pk) = p521_draft::PublicKey::from_bytes(p521_pk) else {
		return false;
	};
	let Ok(sig_ref) = <&p521_draft::Signature>::try_from(sig) else {
		return false;
	};
	pk.verify(sighash_p521, sig_ref).is_ok()
}

/// Verifies a standalone SHRINCS signature under `HASHCOVER_SHRINCS_CTX`.
pub fn verify_shrincs_signature(
	shrincs_pk: &ShrincsPublicKey, sighash_shrincs: &[u8; 32], sig: &[u8],
) -> bool {
	let shrincs_pk_obj = ShrincsPk::from_bytes(*shrincs_pk);
	bdk_shrincs::verify(sighash_shrincs, sig, HASHCOVER_SHRINCS_CTX, &shrincs_pk_obj)
}

/// Verifies a counterparty's [`PqSignature`] against `(secp_pk, p521_pk, shrincs_pk)` for `mode`.
///
/// Every cryptographic leg required by `mode` must verify against its respective BIP 342
/// `key_version` sighash (`0x00` secp256k1, `0x04` P-521, `0x03` SHRINCS).
pub fn verify_pq_signature(
	mode: PqChannelMode, secp_pk: &XOnlyPublicKey, p521_pk: &P521PublicKey,
	shrincs_pk: &ShrincsPublicKey, sighash_secp: &[u8; 32], sighash_p521: &[u8; 32],
	sighash_shrincs: &[u8; 32], sig: &PqSignature,
) -> bool {
	match (mode, sig) {
		(PqChannelMode::Hybrid, PqSignature::Hybrid { secp, shrincs }) => {
			verify_secp_leg(secp_pk, sighash_secp, secp)
				&& verify_shrincs_signature(shrincs_pk, sighash_shrincs, shrincs)
		},
		(PqChannelMode::PureShrincs, PqSignature::ShrincsOnly(shrincs)) => {
			verify_shrincs_signature(shrincs_pk, sighash_shrincs, shrincs)
		},
		(
			PqChannelMode::TripleBagged | PqChannelMode::HashstoneTree,
			PqSignature::TripleBagged { secp, p521, shrincs },
		) => {
			verify_secp_leg(secp_pk, sighash_secp, secp)
				&& verify_p521_leg(p521_pk, sighash_p521, p521)
				&& verify_shrincs_signature(shrincs_pk, sighash_shrincs, shrincs)
		},
		(PqChannelMode::P521Shrincs, PqSignature::P521Shrincs { p521, shrincs }) => {
			verify_p521_leg(p521_pk, sighash_p521, p521)
				&& verify_shrincs_signature(shrincs_pk, sighash_shrincs, shrincs)
		},
		(
			PqChannelMode::EccP521 | PqChannelMode::HashstoneTree,
			PqSignature::EccP521 { secp, p521 },
		) => {
			verify_secp_leg(secp_pk, sighash_secp, secp)
				&& verify_p521_leg(p521_pk, sighash_p521, p521)
		},
		(PqChannelMode::PureP521, PqSignature::P521Only(p521)) => {
			verify_p521_leg(p521_pk, sighash_p521, p521)
		},
		(PqChannelMode::HashstoneTree, PqSignature::ShrincsOnly(shrincs)) => {
			verify_shrincs_signature(shrincs_pk, sighash_shrincs, shrincs)
		},
		_ => false,
	}
}

/// Selects which `ClosingBalanced` SHRINCS leaf to sign for a funding transaction spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqFundingLeafKind {
	/// Exact 1:1 commitment leaf (`leaf_index == commitment_number`) for signing counterparty's
	/// commitment transaction `commitment_number`.
	Commitment(u64),
	/// Shallow unbalanced cooperative-close leaf (`0..16`: `564 B` on attempt 0, `580 B` on 1).
	Closing(u8),
	/// First unused shallow closing leaf (`564 B` when unused) for unilateral force-close or
	/// splice spends, guaranteed never to collide with commitment leaves `0..2^depth`.
	ForceClose,
}

/// Signer interface for a Hashcover / Hashstone `0xc0` P2MR channel.
pub trait PqChannelSigner: Send + Sync {
	/// Returns the local party's public keys for all 5 channel roles.
	fn pubkeys(&self) -> &PqChannelPublicKeys;

	/// Returns the channel's script mode.
	fn mode(&self) -> PqChannelMode;

	/// Returns the remaining stateful commitment signatures on the active funding SHRINCS key,
	/// or `None` if operating in stateless-only mode (including pure ECC/P-521 channels).
	fn funding_remaining(&self) -> Option<u64>;

	/// Derives the 32-byte per-commitment secret for `commitment_number`.
	fn per_commitment_secret(&self, commitment_number: u64) -> [u8; 32];

	/// Computes `SHA256(per_commitment_secret(commitment_number))` for hash-based revocation.
	fn revocation_hash(&self, commitment_number: u64) -> [u8; 32] {
		revocation_hash_from_secret(&self.per_commitment_secret(commitment_number))
	}

	/// Signs a normal-path P2MR tapscript spend for `role` over
	/// `(sighash_secp, sighash_p521, sighash_shrincs)`.
	fn sign_p2mr_input(
		&self, role: PqRole, sighash_secp: &[u8; 32], sighash_p521: &[u8; 32],
		sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<PqSignature, ()>;

	/// Signs a triple-bagged (`secp + P-521 + SHRINCS`) quantum-emergency leaf spend in
	/// [`PqChannelMode::HashstoneTree`].
	fn sign_p2mr_emergency_input(
		&self, role: PqRole, sighash_secp: &[u8; 32], sighash_p521: &[u8; 32],
		sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<PqSignature, ()>;

	/// Signs a funding input for any [`PqChannelMode`] using the exact `ClosingBalanced` SHRINCS
	/// leaf specified by `leaf_kind` (preventing leaf reuse between counterparty commitments,
	/// cooperative closes, and unilateral force-closes).
	///
	/// For [`PqChannelMode::HashstoneTree`], signs only the SHRINCS leg and returns
	/// `PqSignature::ShrincsOnly` (ECC legs are aggregated via MuSig2).
	fn sign_funding_p2mr_input(
		&self, leaf_kind: PqFundingLeafKind, sighash_secp: &[u8; 32], sighash_p521: &[u8; 32],
		sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<PqSignature, ()>;

	/// Signs the SHRINCS funding leg for commitment `commitment_number` using exact 1:1
	/// `leaf_index == commitment_number` on the `ClosingBalanced` funding tree (or stateless
	/// fallback if `force_stateless` or commitment capacity is exhausted).
	fn sign_commitment_funding_shrincs(
		&self, commitment_number: u64, sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<Vec<u8>, ()>;

	/// Signs the SHRINCS funding leg for cooperative close attempt `close_attempt` (`0..16`)
	/// using the shallow unbalanced closing spine (`564 B` on attempt 0, `580 B` on attempt 1,
	/// etc., falling back to stateless if `close_attempt >= 16` or `force_stateless`).
	fn sign_closing_funding_shrincs(
		&self, close_attempt: u8, sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<Vec<u8>, ()>;

	/// Signs the SHRINCS funding leg for a unilateral force-close (or splice) using the first
	/// unused shallow leaf on the unbalanced closing spine (`564 B` when unused), never colliding
	/// with commitment leaves `0..2^depth`.
	fn sign_force_close_funding_shrincs(
		&self, sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<Vec<u8>, ()>;

	/// Derives the deterministic depth-8 (`256`-leaf) per-commitment SHRINCS HTLC public key
	/// for `commitment_number`, domain-separated by `for_local_commitment` (true for our own
	/// commitment `n`, false for signing/claiming on counterparty's commitment `n`).
	fn per_commitment_htlc_shrincs_pubkey(
		&self, commitment_number: u64, for_local_commitment: bool,
	) -> Result<ShrincsPublicKey, ()>;

	/// Signs an HTLC input for `commitment_number` at `leaf_index` using the per-commitment
	/// depth-8 SHRINCS HTLC key for `for_local_commitment`.
	///
	/// For [`PqChannelMode::HashstoneTree`]:
	/// - `emergency == false`: produces `PqSignature::EccP521` (does not consume SHRINCS).
	/// - `emergency == true`: produces `PqSignature::TripleBagged` using leaf `leaf_index`.
	fn sign_per_commitment_htlc_input(
		&self, commitment_number: u64, for_local_commitment: bool, leaf_index: u8, emergency: bool,
		sighash_secp: &[u8; 32], sighash_p521: &[u8; 32], sighash_shrincs: &[u8; 32],
		force_stateless: bool,
	) -> Result<PqSignature, ()>;

	/// Creates a fresh pair of single-use dual-leaf MuSig2 secret nonces (for the fast ECC
	/// funding leaf and triple-bagged emergency funding leaf), storing them internally under
	/// an opaque handle and returning `(nonce_handle, DualLeafMusig2Nonces)`.
	fn create_funding_musig2_nonces(
		&self, remote_secp: &XOnlyPublicKey, remote_p521: &P521PublicKey,
	) -> Result<(u64, DualLeafMusig2Nonces), ()>;

	/// Consumes `nonce_handle` atomically (single-use) and produces MuSig2 partial signatures
	/// for both the fast funding leaf and the triple-bagged emergency funding leaf.
	fn sign_funding_musig2_partials(
		&self, nonce_handle: u64, remote_secp: &XOnlyPublicKey, remote_p521: &P521PublicKey,
		remote_nonces: &DualLeafMusig2Nonces, fast_sh_secp: &[u8; 32], fast_sh_p521: &[u8; 32],
		emerg_sh_secp: &[u8; 32], emerg_sh_p521: &[u8; 32],
	) -> Result<DualLeafMusig2PartialSigs, ()>;

	/// Previews the `(secp256k1, P-521, SHRINCS)` funding public keys for `new_funding_gen`
	/// (`> current funding_gen`) without mutating the active funding keypair.
	fn preview_funding_pubkeys(
		&self, new_funding_gen: u32,
	) -> Result<(XOnlyPublicKey, P521PublicKey, ShrincsPublicKey), ()>;

	/// Rotates the funding keypair to `new_funding_gen` (e.g., on channel splice), returning
	/// the updated [`PqChannelPublicKeys`].
	fn rotate_funding_gen(&mut self, new_funding_gen: u32) -> Result<PqChannelPublicKeys, ()>;
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
	let mut engine = HmacEngine::<Sha256>::new(key);
	for p in parts {
		engine.input(p);
	}
	*Hmac::<Sha256>::from_engine(engine).as_byte_array()
}

fn derive_shrincs_seed48(channel_seed: &[u8; 32], role: PqRole, gen: u32) -> [u8; 48] {
	let gen_be = gen.to_be_bytes();
	let h1 = hmac_sha256(channel_seed, &[b"ldk-pq-shrincs-v1", role.domain_tag(), &gen_be, &[1]]);
	let h2 = hmac_sha256(channel_seed, &[b"ldk-pq-shrincs-v1", role.domain_tag(), &gen_be, &[2]]);
	let mut seed = [0u8; 48];
	seed[..32].copy_from_slice(&h1);
	seed[32..48].copy_from_slice(&h2[..16]);
	seed
}

fn derive_per_commit_htlc_seed48(
	channel_seed: &[u8; 32], commitment_number: u64, for_local_commitment: bool,
) -> [u8; 48] {
	let n_be = commitment_number.to_be_bytes();
	let side: &[u8] = if for_local_commitment { b"local" } else { b"remote" };
	let h1 = hmac_sha256(channel_seed, &[b"ldk-pq-htlc-commit-v1", side, &n_be, &[1]]);
	let h2 = hmac_sha256(channel_seed, &[b"ldk-pq-htlc-commit-v1", side, &n_be, &[2]]);
	let mut seed = [0u8; 48];
	seed[..32].copy_from_slice(&h1);
	seed[32..48].copy_from_slice(&h2[..16]);
	seed
}

fn derive_secp_keypair(
	secp: &Secp256k1<secp256k1::SignOnly>, channel_seed: &[u8; 32], role: PqRole, gen: u32,
) -> Keypair {
	let gen_be = gen.to_be_bytes();
	let mut counter: u8 = 0;
	loop {
		let material =
			hmac_sha256(channel_seed, &[b"ldk-pq-secp-v1", role.domain_tag(), &gen_be, &[counter]]);
		if let Ok(sk) = SecretKey::from_slice(&material) {
			return Keypair::from_secret_key(secp, &sk);
		}
		counter = counter.wrapping_add(1);
	}
}

fn derive_p521_signing_key(
	channel_seed: &[u8; 32], role: PqRole, gen: u32,
) -> p521_draft::SigningKey {
	let gen_be = gen.to_be_bytes();
	let mut counter: u8 = 0;
	loop {
		let h1 = hmac_sha256(
			channel_seed,
			&[b"ldk-pq-p521-v1", role.domain_tag(), &gen_be, &[counter, 1]],
		);
		let h2 = hmac_sha256(
			channel_seed,
			&[b"ldk-pq-p521-v1", role.domain_tag(), &gen_be, &[counter, 2]],
		);
		let h3 = hmac_sha256(
			channel_seed,
			&[b"ldk-pq-p521-v1", role.domain_tag(), &gen_be, &[counter, 3]],
		);
		let mut secret = [0u8; P521_PUBLIC_KEY_SIZE];
		secret[0] = h1[0] & 0x01;
		secret[1..32].copy_from_slice(&h1[1..32]);
		secret[32..64].copy_from_slice(&h2);
		secret[64..66].copy_from_slice(&h3[..2]);
		if let Ok(sk) = p521_draft::SigningKey::from_bytes(&secret) {
			return sk;
		}
		counter = counter.wrapping_add(1);
	}
}

fn fresh_musig2_entropy(
	channel_seed: &[u8; 32], funding_gen: u32, handle: u64, leaf_tag: &[u8],
	remote_secp: &XOnlyPublicKey, remote_p521: &P521PublicKey,
) -> [u8; 32] {
	let seq = GLOBAL_MUSIG2_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
	let mut os_mix = [0u8; 16];
	#[cfg(feature = "std")]
	{
		use core::hash::{BuildHasher, Hasher};
		let s1 = std::collections::hash_map::RandomState::new().build_hasher().finish();
		let s2 = std::collections::hash_map::RandomState::new().build_hasher().finish();
		os_mix[..8].copy_from_slice(&s1.to_be_bytes());
		os_mix[8..].copy_from_slice(&s2.to_be_bytes());
	}
	hmac_sha256(
		channel_seed,
		&[
			b"ldk-pq-musig2-nonce-v1",
			leaf_tag,
			&funding_gen.to_be_bytes(),
			&handle.to_be_bytes(),
			&seq.to_be_bytes(),
			&os_mix,
			&remote_secp.serialize(),
			remote_p521,
		],
	)
}

struct RoleKeypair {
	shrincs: CachedSigner,
	shrincs_pk: ShrincsPublicKey,
	secp_kp: Keypair,
	secp_xonly: XOnlyPublicKey,
	p521_sk: p521_draft::SigningKey,
	p521_pk: P521PublicKey,
}

impl RoleKeypair {
	fn derive(
		secp: &Secp256k1<secp256k1::SignOnly>, channel_seed: &[u8; 32], role: PqRole, gen: u32,
		structure: Structure,
	) -> Result<Self, ()> {
		let seed48 = derive_shrincs_seed48(channel_seed, role, gen);
		let max_leaves = structure.capacity().ok_or(())?;
		let shrincs = CachedSigner::keygen(&seed48, structure, max_leaves).map_err(|_| ())?;
		let shrincs_pk = *shrincs.public_key().as_bytes();
		let secp_kp = derive_secp_keypair(secp, channel_seed, role, gen);
		let (secp_xonly, _) = secp_kp.x_only_public_key();
		let p521_sk = derive_p521_signing_key(channel_seed, role, gen);
		let p521_pk = p521_sk.public_key().to_bytes();
		Ok(Self { shrincs, shrincs_pk, secp_kp, secp_xonly, p521_sk, p521_pk })
	}
}

struct PendingDualLeafMusig2 {
	fast_secp: SecpMusig2SecretNonce,
	fast_p521: P521Musig2SecretNonce,
	emerg_secp: SecpMusig2SecretNonce,
	emerg_p521: P521Musig2SecretNonce,
	pub_nonces: DualLeafMusig2Nonces,
}

/// Deterministic in-memory [`PqChannelSigner`] backed by `bdk_shrincs::CachedSigner` and a
/// caller-supplied [`ShrincsCounterStore`].
pub struct InMemoryPqChannelSigner {
	channel_seed: [u8; 32],
	mode: PqChannelMode,
	funding_depth: u8,
	funding_structure: Structure,
	funding_commit_capacity: u64,
	funding_total_capacity: u64,
	static_role_capacity: u64,
	counter_store: Arc<dyn ShrincsCounterStore>,
	funding: RoleKeypair,
	htlc: RoleKeypair,
	delayed_payment: RoleKeypair,
	payment: RoleKeypair,
	revocation: RoleKeypair,
	pubkeys: PqChannelPublicKeys,
	per_commit_htlc_cache: Mutex<Vec<((u64, bool), CachedSigner)>>,
	pending_musig2: Mutex<HashMap<u64, PendingDualLeafMusig2>>,
	next_musig2_handle: AtomicU64,
}

impl InMemoryPqChannelSigner {
	/// Derives a new [`InMemoryPqChannelSigner`] using the default depth-8 `ClosingBalanced`
	/// funding tree (`256` commitments + 16 shallow closing leaves) for tests and fast setup.
	pub fn new(
		channel_seed: [u8; 32], mode: PqChannelMode, counter_store: Arc<dyn ShrincsCounterStore>,
	) -> Result<Self, ()> {
		Self::new_with_depth(channel_seed, mode, DEFAULT_SHRINCS_TREE_DEPTH, 0, counter_store)
	}

	/// Derives a signer with an explicit `ClosingBalanced(depth)` funding tree (`1..=20`)
	/// and `funding_gen`.
	pub fn new_with_depth(
		channel_seed: [u8; 32], mode: PqChannelMode, depth: u8, funding_gen: u32,
		counter_store: Arc<dyn ShrincsCounterStore>,
	) -> Result<Self, ()> {
		if depth == 0 || depth > MAX_FUNDING_SHRINCS_DEPTH {
			return Err(());
		}
		let funding_structure = Structure::closing_balanced(depth).map_err(|_| ())?;
		let funding_commit_capacity = funding_structure.commit_capacity().ok_or(())?;
		let funding_total_capacity = funding_structure.capacity().ok_or(())?;
		debug_assert_eq!(
			funding_total_capacity,
			funding_commit_capacity + CLOSING_BALANCED_CLOSE_LEAVES as u64
		);

		let static_structure = Structure::balanced(DEFAULT_SHRINCS_TREE_DEPTH).map_err(|_| ())?;
		let static_role_capacity = static_structure.capacity().ok_or(())?;
		let secp = Secp256k1::signing_only();

		let funding = RoleKeypair::derive(
			&secp,
			&channel_seed,
			PqRole::Funding,
			funding_gen,
			funding_structure,
		)?;
		let htlc =
			RoleKeypair::derive(&secp, &channel_seed, PqRole::Htlc, 0, static_structure)?;
		let delayed_payment = RoleKeypair::derive(
			&secp,
			&channel_seed,
			PqRole::DelayedPayment,
			0,
			static_structure,
		)?;
		let payment =
			RoleKeypair::derive(&secp, &channel_seed, PqRole::Payment, 0, static_structure)?;
		let revocation =
			RoleKeypair::derive(&secp, &channel_seed, PqRole::Revocation, 0, static_structure)?;

		let pubkeys = PqChannelPublicKeys {
			funding_shrincs: funding.shrincs_pk,
			funding_secp: funding.secp_xonly,
			funding_p521: funding.p521_pk,
			htlc_shrincs: htlc.shrincs_pk,
			htlc_secp: htlc.secp_xonly,
			htlc_p521: htlc.p521_pk,
			delayed_payment_shrincs: delayed_payment.shrincs_pk,
			delayed_payment_secp: delayed_payment.secp_xonly,
			delayed_payment_p521: delayed_payment.p521_pk,
			payment_shrincs: payment.shrincs_pk,
			payment_secp: payment.secp_xonly,
			payment_p521: payment.p521_pk,
			revocation_shrincs: revocation.shrincs_pk,
			revocation_secp: revocation.secp_xonly,
			revocation_p521: revocation.p521_pk,
			funding_gen,
			funding_shrincs_depth: depth,
		};

		Ok(Self {
			channel_seed,
			mode,
			funding_depth: depth,
			funding_structure,
			funding_commit_capacity,
			funding_total_capacity,
			static_role_capacity,
			counter_store,
			funding,
			htlc,
			delayed_payment,
			payment,
			revocation,
			pubkeys,
			per_commit_htlc_cache: Mutex::new(Vec::new()),
			pending_musig2: Mutex::new(new_hash_map()),
			next_musig2_handle: AtomicU64::new(1),
		})
	}

	fn role_keypair(&self, role: PqRole) -> &RoleKeypair {
		match role {
			PqRole::Funding => &self.funding,
			PqRole::Htlc => &self.htlc,
			PqRole::DelayedPayment => &self.delayed_payment,
			PqRole::Payment => &self.payment,
			PqRole::Revocation => &self.revocation,
		}
	}

	fn role_capacity(&self, role: PqRole) -> u64 {
		match role {
			PqRole::Funding => self.funding_commit_capacity,
			_ => self.static_role_capacity,
		}
	}

	fn sign_secp_role(&self, role: PqRole, sighash_secp: &[u8; 32]) -> [u8; 64] {
		let kp = self.role_keypair(role);
		let secp = Secp256k1::signing_only();
		let msg = Message::from_digest(*sighash_secp);
		*secp.sign_schnorr_no_aux_rand(&msg, &kp.secp_kp).as_ref()
	}

	fn sign_p521_role(&self, role: PqRole, sighash_p521: &[u8; 32]) -> Result<Vec<u8>, ()> {
		let kp = self.role_keypair(role);
		let aux = hmac_sha256(
			&self.channel_seed,
			&[b"ldk-pq-p521-aux-v1", role.domain_tag(), sighash_p521],
		);
		let sig = kp.p521_sk.sign(sighash_p521, &aux).map_err(|_| ())?;
		Ok(sig.to_vec())
	}

	fn with_per_commit_htlc_signer<T>(
		&self, commitment_number: u64, for_local_commitment: bool,
		f: impl FnOnce(&CachedSigner) -> Result<T, ()>,
	) -> Result<T, ()> {
		let key = (commitment_number, for_local_commitment);
		let mut cache = self.per_commit_htlc_cache.lock().unwrap();
		if let Some(pos) = cache.iter().position(|(k, _)| *k == key) {
			return f(&cache[pos].1);
		}
		let seed48 =
			derive_per_commit_htlc_seed48(&self.channel_seed, commitment_number, for_local_commitment);
		let structure = Structure::balanced(PER_COMMITMENT_HTLC_TREE_DEPTH).map_err(|_| ())?;
		let max_leaves = structure.capacity().ok_or(())?;
		let signer = CachedSigner::keygen(&seed48, structure, max_leaves).map_err(|_| ())?;
		let res = f(&signer);
		if cache.len() >= 16 {
			cache.remove(0);
		}
		cache.push((key, signer));
		res
	}
}

impl PqChannelSigner for InMemoryPqChannelSigner {
	fn pubkeys(&self) -> &PqChannelPublicKeys {
		&self.pubkeys
	}

	fn mode(&self) -> PqChannelMode {
		self.mode
	}

	fn funding_remaining(&self) -> Option<u64> {
		if !self.mode.has_shrincs_path() {
			return None;
		}
		self.counter_store
			.remaining_stateful(&self.funding.shrincs_pk, self.funding_commit_capacity)
	}

	fn per_commitment_secret(&self, commitment_number: u64) -> [u8; 32] {
		hmac_sha256(
			&self.channel_seed,
			&[b"ldk-pq-per-commitment-secret-v1", &commitment_number.to_be_bytes()],
		)
	}

	fn sign_p2mr_input(
		&self, role: PqRole, sighash_secp: &[u8; 32], sighash_p521: &[u8; 32],
		sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<PqSignature, ()> {
		let kp = self.role_keypair(role);
		let cap = self.role_capacity(role);
		let sign_shrincs = || -> Result<Vec<u8>, ()> {
			let ctr = if force_stateless {
				None
			} else {
				self.counter_store.allocate_counter(&kp.shrincs_pk, cap)?
			};
			kp.shrincs.sign(sighash_shrincs, HASHCOVER_SHRINCS_CTX, ctr, None).map_err(|_| ())
		};

		match self.mode {
			PqChannelMode::Hybrid => Ok(PqSignature::Hybrid {
				secp: self.sign_secp_role(role, sighash_secp),
				shrincs: sign_shrincs()?,
			}),
			PqChannelMode::PureShrincs => Ok(PqSignature::ShrincsOnly(sign_shrincs()?)),
			PqChannelMode::TripleBagged => Ok(PqSignature::TripleBagged {
				secp: self.sign_secp_role(role, sighash_secp),
				p521: self.sign_p521_role(role, sighash_p521)?,
				shrincs: sign_shrincs()?,
			}),
			PqChannelMode::P521Shrincs => Ok(PqSignature::P521Shrincs {
				p521: self.sign_p521_role(role, sighash_p521)?,
				shrincs: sign_shrincs()?,
			}),
			PqChannelMode::EccP521 | PqChannelMode::HashstoneTree => Ok(PqSignature::EccP521 {
				secp: self.sign_secp_role(role, sighash_secp),
				p521: self.sign_p521_role(role, sighash_p521)?,
			}),
			PqChannelMode::PureP521 => {
				Ok(PqSignature::P521Only(self.sign_p521_role(role, sighash_p521)?))
			},
		}
	}

	fn sign_p2mr_emergency_input(
		&self, role: PqRole, sighash_secp: &[u8; 32], sighash_p521: &[u8; 32],
		sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<PqSignature, ()> {
		if self.mode != PqChannelMode::HashstoneTree {
			return Err(());
		}
		let kp = self.role_keypair(role);
		let cap = self.role_capacity(role);
		let ctr = if force_stateless {
			None
		} else {
			self.counter_store.allocate_counter(&kp.shrincs_pk, cap)?
		};
		let shrincs =
			kp.shrincs.sign(sighash_shrincs, HASHCOVER_SHRINCS_CTX, ctr, None).map_err(|_| ())?;
		Ok(PqSignature::TripleBagged {
			secp: self.sign_secp_role(role, sighash_secp),
			p521: self.sign_p521_role(role, sighash_p521)?,
			shrincs,
		})
	}

	fn sign_funding_p2mr_input(
		&self, leaf_kind: PqFundingLeafKind, sighash_secp: &[u8; 32], sighash_p521: &[u8; 32],
		sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<PqSignature, ()> {
		let sign_shrincs = || match leaf_kind {
			PqFundingLeafKind::Commitment(n) => {
				self.sign_commitment_funding_shrincs(n, sighash_shrincs, force_stateless)
			},
			PqFundingLeafKind::Closing(attempt) => {
				self.sign_closing_funding_shrincs(attempt, sighash_shrincs, force_stateless)
			},
			PqFundingLeafKind::ForceClose => {
				self.sign_force_close_funding_shrincs(sighash_shrincs, force_stateless)
			},
		};
		match self.mode {
			PqChannelMode::Hybrid => Ok(PqSignature::Hybrid {
				secp: self.sign_secp_role(PqRole::Funding, sighash_secp),
				shrincs: sign_shrincs()?,
			}),
			PqChannelMode::PureShrincs | PqChannelMode::HashstoneTree => {
				Ok(PqSignature::ShrincsOnly(sign_shrincs()?))
			},
			PqChannelMode::TripleBagged => Ok(PqSignature::TripleBagged {
				secp: self.sign_secp_role(PqRole::Funding, sighash_secp),
				p521: self.sign_p521_role(PqRole::Funding, sighash_p521)?,
				shrincs: sign_shrincs()?,
			}),
			PqChannelMode::P521Shrincs => Ok(PqSignature::P521Shrincs {
				p521: self.sign_p521_role(PqRole::Funding, sighash_p521)?,
				shrincs: sign_shrincs()?,
			}),
			PqChannelMode::EccP521 => Ok(PqSignature::EccP521 {
				secp: self.sign_secp_role(PqRole::Funding, sighash_secp),
				p521: self.sign_p521_role(PqRole::Funding, sighash_p521)?,
			}),
			PqChannelMode::PureP521 => {
				Ok(PqSignature::P521Only(self.sign_p521_role(PqRole::Funding, sighash_p521)?))
			},
		}
	}

	fn sign_commitment_funding_shrincs(
		&self, commitment_number: u64, sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<Vec<u8>, ()> {
		let ctr = if force_stateless || commitment_number >= self.funding_commit_capacity {
			None
		} else {
			self.counter_store.reserve_leaf(
				&self.funding.shrincs_pk,
				commitment_number,
				self.funding_commit_capacity,
			)?
		};
		self.funding
			.shrincs
			.sign(sighash_shrincs, HASHCOVER_SHRINCS_CTX, ctr, None)
			.map_err(|_| ())
	}

	fn sign_closing_funding_shrincs(
		&self, close_attempt: u8, sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<Vec<u8>, ()> {
		let ctr = if force_stateless {
			None
		} else if let Some(leaf_idx) = self.funding_structure.closing_counter(close_attempt) {
			self.counter_store.reserve_leaf(
				&self.funding.shrincs_pk,
				leaf_idx,
				self.funding_total_capacity,
			)?
		} else {
			None
		};
		self.funding
			.shrincs
			.sign(sighash_shrincs, HASHCOVER_SHRINCS_CTX, ctr, None)
			.map_err(|_| ())
	}

	fn sign_force_close_funding_shrincs(
		&self, sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<Vec<u8>, ()> {
		let ctr = if force_stateless {
			None
		} else {
			let mut reserved = None;
			for attempt in 0..CLOSING_BALANCED_CLOSE_LEAVES {
				if let Some(leaf_idx) = self.funding_structure.closing_counter(attempt) {
					match self.counter_store.reserve_leaf(
						&self.funding.shrincs_pk,
						leaf_idx,
						self.funding_total_capacity,
					) {
						Ok(Some(idx)) => {
							reserved = Some(idx);
							break;
						},
						Ok(None) => {
							reserved = None;
							break;
						},
						Err(()) => continue,
					}
				}
			}
			reserved
		};
		self.funding
			.shrincs
			.sign(sighash_shrincs, HASHCOVER_SHRINCS_CTX, ctr, None)
			.map_err(|_| ())
	}

	fn per_commitment_htlc_shrincs_pubkey(
		&self, commitment_number: u64, for_local_commitment: bool,
	) -> Result<ShrincsPublicKey, ()> {
		self.with_per_commit_htlc_signer(commitment_number, for_local_commitment, |s| {
			Ok(*s.public_key().as_bytes())
		})
	}

	fn sign_per_commitment_htlc_input(
		&self, commitment_number: u64, for_local_commitment: bool, leaf_index: u8, emergency: bool,
		sighash_secp: &[u8; 32], sighash_p521: &[u8; 32], sighash_shrincs: &[u8; 32],
		force_stateless: bool,
	) -> Result<PqSignature, ()> {
		let sign_commit_htlc_shrincs = || -> Result<Vec<u8>, ()> {
			self.with_per_commit_htlc_signer(commitment_number, for_local_commitment, |signer| {
				let pk = *signer.public_key().as_bytes();
				let cap = 1u64 << PER_COMMITMENT_HTLC_TREE_DEPTH;
				let ctr = if force_stateless || (leaf_index as u64) >= cap {
					None
				} else {
					self.counter_store.reserve_leaf(&pk, leaf_index as u64, cap)?
				};
				signer.sign(sighash_shrincs, HASHCOVER_SHRINCS_CTX, ctr, None).map_err(|_| ())
			})
		};

		match (self.mode, emergency) {
			(PqChannelMode::HashstoneTree, false) | (PqChannelMode::EccP521, _) => {
				Ok(PqSignature::EccP521 {
					secp: self.sign_secp_role(PqRole::Htlc, sighash_secp),
					p521: self.sign_p521_role(PqRole::Htlc, sighash_p521)?,
				})
			},
			(PqChannelMode::HashstoneTree, true) | (PqChannelMode::TripleBagged, _) => {
				Ok(PqSignature::TripleBagged {
					secp: self.sign_secp_role(PqRole::Htlc, sighash_secp),
					p521: self.sign_p521_role(PqRole::Htlc, sighash_p521)?,
					shrincs: sign_commit_htlc_shrincs()?,
				})
			},
			(PqChannelMode::Hybrid, _) => Ok(PqSignature::Hybrid {
				secp: self.sign_secp_role(PqRole::Htlc, sighash_secp),
				shrincs: sign_commit_htlc_shrincs()?,
			}),
			(PqChannelMode::PureShrincs, _) => {
				Ok(PqSignature::ShrincsOnly(sign_commit_htlc_shrincs()?))
			},
			(PqChannelMode::P521Shrincs, _) => Ok(PqSignature::P521Shrincs {
				p521: self.sign_p521_role(PqRole::Htlc, sighash_p521)?,
				shrincs: sign_commit_htlc_shrincs()?,
			}),
			(PqChannelMode::PureP521, _) => {
				Ok(PqSignature::P521Only(self.sign_p521_role(PqRole::Htlc, sighash_p521)?))
			},
		}
	}

	fn create_funding_musig2_nonces(
		&self, remote_secp: &XOnlyPublicKey, remote_p521: &P521PublicKey,
	) -> Result<(u64, DualLeafMusig2Nonces), ()> {
		let handle = self.next_musig2_handle.fetch_add(1, Ordering::SeqCst);
		let secp_roster = SecpMusig2Roster::sorted(self.funding.secp_xonly, *remote_secp)?;

		let rand_fast_secp = fresh_musig2_entropy(
			&self.channel_seed,
			self.pubkeys.funding_gen,
			handle,
			b"fast-secp",
			remote_secp,
			remote_p521,
		);
		let rand_fast_p521 = fresh_musig2_entropy(
			&self.channel_seed,
			self.pubkeys.funding_gen,
			handle,
			b"fast-p521",
			remote_secp,
			remote_p521,
		);
		let rand_emerg_secp = fresh_musig2_entropy(
			&self.channel_seed,
			self.pubkeys.funding_gen,
			handle,
			b"emerg-secp",
			remote_secp,
			remote_p521,
		);
		let rand_emerg_p521 = fresh_musig2_entropy(
			&self.channel_seed,
			self.pubkeys.funding_gen,
			handle,
			b"emerg-p521",
			remote_secp,
			remote_p521,
		);

		let (fast_secp, fast_secp_pub) =
			secp_roster.preprocess(&self.funding.secp_kp, &rand_fast_secp)?;
		let (fast_p521, fast_p521_pub) =
			p521_musig2_preprocess(&self.funding.p521_sk, remote_p521, &rand_fast_p521)?;
		let (emerg_secp, emerg_secp_pub) =
			secp_roster.preprocess(&self.funding.secp_kp, &rand_emerg_secp)?;
		let (emerg_p521, emerg_p521_pub) =
			p521_musig2_preprocess(&self.funding.p521_sk, remote_p521, &rand_emerg_p521)?;

		let pub_nonces = DualLeafMusig2Nonces {
			fast: DualEccMusig2PubNonce { secp: fast_secp_pub, p521: fast_p521_pub },
			emergency: DualEccMusig2PubNonce { secp: emerg_secp_pub, p521: emerg_p521_pub },
		};
		self.pending_musig2.lock().unwrap().insert(
			handle,
			PendingDualLeafMusig2 { fast_secp, fast_p521, emerg_secp, emerg_p521, pub_nonces },
		);
		Ok((handle, pub_nonces))
	}

	fn sign_funding_musig2_partials(
		&self, nonce_handle: u64, remote_secp: &XOnlyPublicKey, remote_p521: &P521PublicKey,
		remote_nonces: &DualLeafMusig2Nonces, fast_sh_secp: &[u8; 32], fast_sh_p521: &[u8; 32],
		emerg_sh_secp: &[u8; 32], emerg_sh_p521: &[u8; 32],
	) -> Result<DualLeafMusig2PartialSigs, ()> {
		// Remove atomically so secret nonces can NEVER be reused.
		let pending = self.pending_musig2.lock().unwrap().remove(&nonce_handle).ok_or(())?;

		let secp_roster = SecpMusig2Roster::sorted(self.funding.secp_xonly, *remote_secp)?;
		let secp_local_first = secp_roster.index_of(&self.funding.secp_xonly) == Some(0);
		let p521_local_first = self.funding.p521_pk < *remote_p521;

		let order_secp = |local: [u8; 66], remote: [u8; 66]| {
			if secp_local_first { [local, remote] } else { [remote, local] }
		};
		let order_p521 = |local: [u8; 132], remote: [u8; 132]| {
			if p521_local_first { [local, remote] } else { [remote, local] }
		};

		let fast_secp_nonces = order_secp(pending.pub_nonces.fast.secp, remote_nonces.fast.secp);
		let fast_p521_nonces = order_p521(pending.pub_nonces.fast.p521, remote_nonces.fast.p521);
		let emerg_secp_nonces =
			order_secp(pending.pub_nonces.emergency.secp, remote_nonces.emergency.secp);
		let emerg_p521_nonces =
			order_p521(pending.pub_nonces.emergency.p521, remote_nonces.emergency.p521);

		let fast = DualEccMusig2PartialSig {
			secp: secp_roster.partial_sign(
				&self.funding.secp_kp,
				pending.fast_secp,
				fast_sh_secp,
				&fast_secp_nonces,
			)?,
			p521: p521_musig2_partial_sign(
				&self.funding.p521_sk,
				remote_p521,
				pending.fast_p521,
				fast_sh_p521,
				&fast_p521_nonces,
			)?,
		};
		let emergency = DualEccMusig2PartialSig {
			secp: secp_roster.partial_sign(
				&self.funding.secp_kp,
				pending.emerg_secp,
				emerg_sh_secp,
				&emerg_secp_nonces,
			)?,
			p521: p521_musig2_partial_sign(
				&self.funding.p521_sk,
				remote_p521,
				pending.emerg_p521,
				emerg_sh_p521,
				&emerg_p521_nonces,
			)?,
		};
		Ok(DualLeafMusig2PartialSigs { fast, emergency })
	}

	fn preview_funding_pubkeys(
		&self, new_funding_gen: u32,
	) -> Result<(XOnlyPublicKey, P521PublicKey, ShrincsPublicKey), ()> {
		if new_funding_gen <= self.pubkeys.funding_gen {
			return Err(());
		}
		let secp = Secp256k1::signing_only();
		let next = RoleKeypair::derive(
			&secp,
			&self.channel_seed,
			PqRole::Funding,
			new_funding_gen,
			self.funding_structure,
		)?;
		Ok((next.secp_xonly, next.p521_pk, next.shrincs_pk))
	}

	fn rotate_funding_gen(&mut self, new_funding_gen: u32) -> Result<PqChannelPublicKeys, ()> {
		if new_funding_gen <= self.pubkeys.funding_gen {
			return Err(());
		}
		let secp = Secp256k1::signing_only();
		let new_funding = RoleKeypair::derive(
			&secp,
			&self.channel_seed,
			PqRole::Funding,
			new_funding_gen,
			self.funding_structure,
		)?;
		self.pubkeys.funding_shrincs = new_funding.shrincs_pk;
		self.pubkeys.funding_secp = new_funding.secp_xonly;
		self.pubkeys.funding_p521 = new_funding.p521_pk;
		self.pubkeys.funding_gen = new_funding_gen;
		self.pubkeys.funding_shrincs_depth = self.funding_depth;
		self.funding = new_funding;
		self.pending_musig2.lock().unwrap().clear();
		Ok(self.pubkeys.clone())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ln::chan_utils_p2mr::{
		SHRINCS_STATEFUL_DEPTH8_SIG_SIZE, SHRINCS_STATELESS_SIG_SIZE,
	};
	use crate::ln::pq_musig2::{
		combine_dual_ecc_musig2_partials, p521_musig2_agg_key, secp_musig2_agg_key,
		verify_dual_ecc_musig2_partial,
	};

	#[test]
	fn signs_verifies_and_falls_back_to_stateless_on_exhaustion_or_restore() {
		let store = Arc::new(InMemoryShrincsCounterStore::new());
		// Depth 1 = 2 commitment leaves + 16 shallow closing leaves.
		let mut signer = InMemoryPqChannelSigner::new_with_depth(
			[0x42u8; 32],
			PqChannelMode::Hybrid,
			1,
			0,
			store.clone(),
		)
		.unwrap();

		assert_eq!(signer.funding_remaining(), Some(2));

		let sh_secp = [0x11u8; 32];
		let sh_p521 = [0x19u8; 32];
		let sh_shrincs = [0x22u8; 32];
		let (secp_pk, p521_pk, shrincs_pk) = signer.pubkeys().role_keys(PqRole::Funding);

		// Stateful sig #0
		let sig0 = signer
			.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
			.unwrap();
		assert!(!sig0.is_stateless());
		assert!(verify_pq_signature(
			PqChannelMode::Hybrid,
			secp_pk,
			p521_pk,
			shrincs_pk,
			&sh_secp,
			&sh_p521,
			&sh_shrincs,
			&sig0,
		));
		assert_eq!(signer.funding_remaining(), Some(1));

		// Tampered secp256k1 leg must fail verification (double-bagged hybrid invariant).
		let mut tampered = sig0.clone();
		if let PqSignature::Hybrid { ref mut secp, .. } = tampered {
			secp[0] ^= 0xff;
		}
		assert!(!verify_pq_signature(
			PqChannelMode::Hybrid,
			secp_pk,
			p521_pk,
			shrincs_pk,
			&sh_secp,
			&sh_p521,
			&sh_shrincs,
			&tampered,
		));

		// Stateful sig #1 exhausts commitment capacity.
		let sig1 = signer
			.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
			.unwrap();
		assert!(!sig1.is_stateless());
		assert_eq!(signer.funding_remaining(), Some(0));

		// Sig #2 automatically falls back to stateless (5,777 B) and verifies!
		let sig2 = signer
			.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
			.unwrap();
		assert!(sig2.is_stateless());
		if let PqSignature::Hybrid { ref shrincs, .. } = sig2 {
			assert_eq!(shrincs.len(), SHRINCS_STATELESS_SIG_SIZE);
		} else {
			panic!("expected hybrid signature");
		}
		assert!(verify_pq_signature(
			PqChannelMode::Hybrid,
			secp_pk,
			p521_pk,
			shrincs_pk,
			&sh_secp,
			&sh_p521,
			&sh_shrincs,
			&sig2,
		));

		// Closing leaves on the right spine remain available even after commits exhaust!
		let close0 = signer.sign_closing_funding_shrincs(0, &sh_shrincs, false).unwrap();
		assert_eq!(close0.len(), 564);
		assert!(verify_shrincs_signature(shrincs_pk, &sh_shrincs, &close0));
		let close1 = signer.sign_closing_funding_shrincs(1, &sh_shrincs, false).unwrap();
		assert_eq!(close1.len(), 580);
		assert!(verify_shrincs_signature(shrincs_pk, &sh_shrincs, &close1));
		// Reusing close attempt 0 must be rejected.
		assert!(signer.sign_closing_funding_shrincs(0, &sh_shrincs, false).is_err());

		// Rotating funding_gen produces a fresh funding key with full stateful capacity again.
		let old_pk = signer.pubkeys().funding_shrincs;
		let old_p521 = signer.pubkeys().funding_p521;
		let rotated = signer.rotate_funding_gen(1).unwrap();
		assert_eq!(rotated.funding_gen, 1);
		assert_ne!(rotated.funding_shrincs, old_pk);
		assert_ne!(rotated.funding_p521, old_p521);
		assert_eq!(signer.funding_remaining(), Some(2));
		// Rejects non-monotonic rotation.
		assert!(signer.rotate_funding_gen(1).is_err());

		// Simulating restore forces stateless fallback even on a fresh key.
		store.set_force_stateless(true);
		assert_eq!(signer.funding_remaining(), None);
		let restored_sig = signer
			.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
			.unwrap();
		assert!(restored_sig.is_stateless());
	}

	#[test]
	fn closing_balanced_sizes_and_pubkeys_roundtrip() {
		let store = Arc::new(InMemoryShrincsCounterStore::new());
		let signer =
			InMemoryPqChannelSigner::new([0x77u8; 32], PqChannelMode::Hybrid, store).unwrap();
		assert_eq!(signer.funding_remaining(), Some(256));
		assert_eq!(signer.pubkeys().funding_shrincs_depth, DEFAULT_SHRINCS_TREE_DEPTH);

		let sh_secp = [0x33u8; 32];
		let sh_p521 = [0x39u8; 32];
		let sh_shrincs = [0x44u8; 32];
		// ClosingBalanced(8) commitment leaves sit at depth 9 (2-byte leaf index: 677 B SHRINCS + 64 B secp = 741 B).
		let sig = signer
			.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
			.unwrap();
		let wire = sig.to_wire_bytes();
		assert_eq!(wire.len(), 64 + SHRINCS_STATEFUL_DEPTH8_SIG_SIZE + 17);
		let decoded = PqSignature::from_wire_bytes(PqChannelMode::Hybrid, &wire, false).unwrap();
		assert_eq!(decoded, sig);

		let (secp_pk, p521_pk, shrincs_pk) = signer.pubkeys().role_keys(PqRole::Funding);
		assert!(verify_pq_signature(
			PqChannelMode::Hybrid,
			secp_pk,
			p521_pk,
			shrincs_pk,
			&sh_secp,
			&sh_p521,
			&sh_shrincs,
			&decoded,
		));

		// Closing attempt 0 is always 564 B regardless of commitment depth!
		let close0 = signer.sign_closing_funding_shrincs(0, &sh_shrincs, false).unwrap();
		assert_eq!(close0.len(), 564);
		assert!(verify_shrincs_signature(shrincs_pk, &sh_shrincs, &close0));

		// PqChannelPublicKeys Writeable/Readable round-trip (includes funding_shrincs_depth).
		let mut buf = Vec::new();
		signer.pubkeys().write(&mut buf).unwrap();
		let read_back = PqChannelPublicKeys::read(&mut &buf[..]).unwrap();
		assert_eq!(&read_back, signer.pubkeys());
	}

	#[test]
	fn signs_and_verifies_all_hashstone_p521_and_triple_bagged_modes() {
		let sh_secp = [0x51u8; 32];
		let sh_p521 = [0x52u8; 32];
		let sh_shrincs = [0x53u8; 32];

		for mode in [
			PqChannelMode::TripleBagged,
			PqChannelMode::P521Shrincs,
			PqChannelMode::EccP521,
			PqChannelMode::PureP521,
			PqChannelMode::HashstoneTree,
		] {
			let store = Arc::new(InMemoryShrincsCounterStore::new());
			let signer =
				InMemoryPqChannelSigner::new_with_depth([0x88u8; 32], mode, 2, 0, store).unwrap();
			let before_rem = signer.funding_remaining();
			let sig = signer
				.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
				.unwrap();
			let wire = sig.to_wire_bytes();
			let decoded = PqSignature::from_wire_bytes(mode, &wire, false).unwrap();
			assert_eq!(decoded, sig);

			let (secp_pk, p521_pk, shrincs_pk) = signer.pubkeys().role_keys(PqRole::Funding);
			assert!(
				verify_pq_signature(
					mode,
					secp_pk,
					p521_pk,
					shrincs_pk,
					&sh_secp,
					&sh_p521,
					&sh_shrincs,
					&decoded,
				),
				"mode {:?} failed verification",
				mode
			);

			// Pure ECC/P-521 normal sign_p2mr_input does not consume SHRINCS counters directly.
			if matches!(mode, PqChannelMode::EccP521 | PqChannelMode::PureP521 | PqChannelMode::HashstoneTree) {
				assert_eq!(signer.funding_remaining(), before_rem);
			} else {
				assert_eq!(signer.funding_remaining(), Some(3));
			}

			// Tampering with P-521 leg must reject verification.
			let mut bad = decoded.clone();
			match &mut bad {
				PqSignature::TripleBagged { p521, .. }
				| PqSignature::P521Shrincs { p521, .. }
				| PqSignature::EccP521 { p521, .. }
				| PqSignature::P521Only(p521) => p521[0] ^= 0x80,
				_ => unreachable!(),
			}
			assert!(!verify_pq_signature(
				mode,
				secp_pk,
				p521_pk,
				shrincs_pk,
				&sh_secp,
				&sh_p521,
				&sh_shrincs,
				&bad,
			));

			// HashstoneTree emergency fallback is now triple-bagged (secp + P-521 + SHRINCS)!
			if mode == PqChannelMode::HashstoneTree {
				let emerg = signer
					.sign_p2mr_emergency_input(
						PqRole::Funding,
						&sh_secp,
						&sh_p521,
						&sh_shrincs,
						false,
					)
					.unwrap();
				assert!(matches!(emerg, PqSignature::TripleBagged { .. }));
				let emerg_wire = emerg.to_wire_bytes();
				let emerg_dec = PqSignature::from_wire_bytes(mode, &emerg_wire, false).unwrap();
				assert_eq!(emerg_dec, emerg);
				assert!(verify_pq_signature(
					mode,
					secp_pk,
					p521_pk,
					shrincs_pk,
					&sh_secp,
					&sh_p521,
					&sh_shrincs,
					&emerg_dec,
				));
				assert_eq!(signer.funding_remaining(), Some(3));
			}
		}
	}

	#[test]
	fn per_commitment_htlc_keys_and_dual_leaf_musig2_signing() {
		let store_a = Arc::new(InMemoryShrincsCounterStore::new());
		let store_b = Arc::new(InMemoryShrincsCounterStore::new());
		let signer_a = InMemoryPqChannelSigner::new_with_depth(
			[0x11u8; 32],
			PqChannelMode::HashstoneTree,
			4,
			0,
			store_a,
		)
		.unwrap();
		let signer_b = InMemoryPqChannelSigner::new_with_depth(
			[0x22u8; 32],
			PqChannelMode::HashstoneTree,
			4,
			0,
			store_b,
		)
		.unwrap();

		// Per-commitment HTLC SHRINCS keys are distinct per commitment and side, producing 660 B sigs.
		let htlc_pk0 = signer_a.per_commitment_htlc_shrincs_pubkey(0, false).unwrap();
		let htlc_pk1 = signer_a.per_commitment_htlc_shrincs_pubkey(1, false).unwrap();
		let htlc_pk1_local = signer_a.per_commitment_htlc_shrincs_pubkey(1, true).unwrap();
		assert_ne!(htlc_pk0, htlc_pk1);
		assert_ne!(htlc_pk1, htlc_pk1_local);

		let sh_secp = [0x61u8; 32];
		let sh_p521 = [0x62u8; 32];
		let sh_shrincs = [0x63u8; 32];
		let htlc_emerg = signer_a
			.sign_per_commitment_htlc_input(1, false, 0, true, &sh_secp, &sh_p521, &sh_shrincs, false)
			.unwrap();
		if let PqSignature::TripleBagged { ref shrincs, .. } = htlc_emerg {
			// Depth 8 balanced SHRINCS signature = 532 + 8*16 = 660 B.
			assert_eq!(shrincs.len(), 660);
		} else {
			panic!("expected triple-bagged emergency HTLC sig");
		}
		assert!(verify_pq_signature(
			PqChannelMode::HashstoneTree,
			&signer_a.pubkeys().htlc_secp,
			&signer_a.pubkeys().htlc_p521,
			&htlc_pk1,
			&sh_secp,
			&sh_p521,
			&sh_shrincs,
			&htlc_emerg,
		));
		// Reusing slot 0 on commitment 1 (remote side) must fail.
		assert!(signer_a
			.sign_per_commitment_htlc_input(1, false, 0, true, &sh_secp, &sh_p521, &sh_shrincs, false)
			.is_err());

		// Dual-leaf MuSig2 funding signing between A and B.
		let pk_a = signer_a.pubkeys();
		let pk_b = signer_b.pubkeys();
		let (ha, na) =
			signer_a.create_funding_musig2_nonces(&pk_b.funding_secp, &pk_b.funding_p521).unwrap();
		let (hb, nb) =
			signer_b.create_funding_musig2_nonces(&pk_a.funding_secp, &pk_a.funding_p521).unwrap();

		let fast_secp = [0x71u8; 32];
		let fast_p521 = [0x72u8; 32];
		let emerg_secp = [0x73u8; 32];
		let emerg_p521 = [0x74u8; 32];

		let pa = signer_a
			.sign_funding_musig2_partials(
				ha,
				&pk_b.funding_secp,
				&pk_b.funding_p521,
				&nb,
				&fast_secp,
				&fast_p521,
				&emerg_secp,
				&emerg_p521,
			)
			.unwrap();
		// Single-use handle: second call with ha must fail!
		assert!(signer_a
			.sign_funding_musig2_partials(
				ha,
				&pk_b.funding_secp,
				&pk_b.funding_p521,
				&nb,
				&fast_secp,
				&fast_p521,
				&emerg_secp,
				&emerg_p521,
			)
			.is_err());

		let pb = signer_b
			.sign_funding_musig2_partials(
				hb,
				&pk_a.funding_secp,
				&pk_a.funding_p521,
				&na,
				&fast_secp,
				&fast_p521,
				&emerg_secp,
				&emerg_p521,
			)
			.unwrap();

		verify_dual_ecc_musig2_partial(
			&pk_a.funding_secp,
			&pk_b.funding_secp,
			&pk_a.funding_p521,
			&pk_b.funding_p521,
			&na.fast,
			&nb.fast,
			&fast_secp,
			&fast_p521,
			&pb.fast,
		)
		.unwrap();
		verify_dual_ecc_musig2_partial(
			&pk_a.funding_secp,
			&pk_b.funding_secp,
			&pk_a.funding_p521,
			&pk_b.funding_p521,
			&na.emergency,
			&nb.emergency,
			&emerg_secp,
			&emerg_p521,
			&pb.emergency,
		)
		.unwrap();

		let (fast_agg_secp, fast_agg_p521) = combine_dual_ecc_musig2_partials(
			&pk_a.funding_secp,
			&pk_b.funding_secp,
			&pk_a.funding_p521,
			&pk_b.funding_p521,
			&na.fast,
			&nb.fast,
			&fast_secp,
			&fast_p521,
			&pa.fast,
			&pb.fast,
		)
		.unwrap();
		let agg_secp = secp_musig2_agg_key(&pk_a.funding_secp, &pk_b.funding_secp).unwrap();
		let agg_p521 = p521_musig2_agg_key(&pk_a.funding_p521, &pk_b.funding_p521).unwrap();
		assert!(verify_secp_leg(&agg_secp, &fast_secp, &fast_agg_secp));
		assert!(verify_p521_leg(&agg_p521, &fast_p521, &fast_agg_p521));
	}
}
