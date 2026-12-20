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

use core::sync::atomic::{AtomicBool, Ordering};

use bdk_shrincs::{PublicKey as ShrincsPk, SecretKey as ShrincsSk, Structure};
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
use crate::sync::{Arc, Mutex};
use crate::util::ser::{Readable, Writeable, Writer};

use crate::prelude::*;

/// Default balanced FXMSS depth for SHRINCS channel keys (`2^8 = 256` stateful sigs of `660 B`).
pub const DEFAULT_SHRINCS_TREE_DEPTH: u8 = 8;

/// Role of a keypair within a Hashcover P2MR Lightning channel.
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
/// for one side of a Hashcover / Hashstone P2MR channel, plus the active `funding_gen`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqChannelPublicKeys {
	/// 2-of-2 funding SHRINCS key (generation `funding_gen`).
	pub funding_shrincs: ShrincsPublicKey,
	/// 2-of-2 funding secp256k1 x-only key (generation `funding_gen`).
	pub funding_secp: XOnlyPublicKey,
	/// 2-of-2 funding Hashstone P-521 packed66 key (generation `funding_gen`).
	pub funding_p521: P521PublicKey,
	/// HTLC SHRINCS key.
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
		Ok(Self {
			funding_shrincs: read_shrincs(r)?,
			funding_secp: read_xonly(r)?,
			funding_p521: read_p521(r)?,
			htlc_shrincs: read_shrincs(r)?,
			htlc_secp: read_xonly(r)?,
			htlc_p521: read_p521(r)?,
			delayed_payment_shrincs: read_shrincs(r)?,
			delayed_payment_secp: read_xonly(r)?,
			delayed_payment_p521: read_p521(r)?,
			payment_shrincs: read_shrincs(r)?,
			payment_secp: read_xonly(r)?,
			payment_p521: read_p521(r)?,
			revocation_shrincs: read_shrincs(r)?,
			revocation_secp: read_xonly(r)?,
			revocation_p521: read_p521(r)?,
			funding_gen: Readable::read(r)?,
		})
	}
}

/// Durable monotonic counter store for stateful SHRINCS signatures.
///
/// # Security invariant
///
/// Implementations MUST durably persist the incremented counter *before* returning
/// `Ok(Some(counter))`. If the counter state cannot be proven current (for example,
/// after a mobile seed restore or enclave rollback), implementations MUST return
/// `Ok(None)` so the signer falls back to the stateless (`5,777 B`) path rather than
/// risking one-time key reuse.
pub trait ShrincsCounterStore: Send + Sync {
	/// Atomically allocates and durably persists the next stateful counter `< capacity`
	/// for `pubkey`. Returns `Ok(None)` when stateful capacity is exhausted or when the
	/// store is in stateless-only fallback mode.
	fn allocate_counter(&self, pubkey: &ShrincsPublicKey, capacity: u64)
		-> Result<Option<u64>, ()>;

	/// Returns the number of remaining stateful signatures available for `pubkey`, or
	/// `None` if the store is in stateless-only fallback mode.
	fn remaining_stateful(&self, pubkey: &ShrincsPublicKey, capacity: u64) -> Option<u64>;
}

/// In-memory [`ShrincsCounterStore`] intended for unit/functional tests and ephemeral nodes.
///
/// Production nodes MUST supply a durable filesystem or LSS-backed implementation.
pub struct InMemoryShrincsCounterStore {
	counters: Mutex<HashMap<ShrincsPublicKey, u64>>,
	force_stateless: AtomicBool,
}

impl InMemoryShrincsCounterStore {
	/// Creates a new empty in-memory counter store.
	pub fn new() -> Self {
		Self { counters: Mutex::new(new_hash_map()), force_stateless: AtomicBool::new(false) }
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
		let mut map = self.counters.lock().unwrap();
		let entry = map.entry(*pubkey).or_insert(0);
		if *entry >= capacity {
			return Ok(None);
		}
		let ctr = *entry;
		*entry = ctr + 1;
		Ok(Some(ctr))
	}

	fn remaining_stateful(&self, pubkey: &ShrincsPublicKey, capacity: u64) -> Option<u64> {
		if self.force_stateless.load(Ordering::SeqCst) {
			return None;
		}
		let map = self.counters.lock().unwrap();
		let used = map.get(pubkey).copied().unwrap_or(0);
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

fn verify_shrincs_leg(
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
				&& verify_shrincs_leg(shrincs_pk, sighash_shrincs, shrincs)
		},
		(PqChannelMode::PureShrincs, PqSignature::ShrincsOnly(shrincs)) => {
			verify_shrincs_leg(shrincs_pk, sighash_shrincs, shrincs)
		},
		(PqChannelMode::TripleBagged, PqSignature::TripleBagged { secp, p521, shrincs }) => {
			verify_secp_leg(secp_pk, sighash_secp, secp)
				&& verify_p521_leg(p521_pk, sighash_p521, p521)
				&& verify_shrincs_leg(shrincs_pk, sighash_shrincs, shrincs)
		},
		(PqChannelMode::P521Shrincs, PqSignature::P521Shrincs { p521, shrincs }) => {
			verify_p521_leg(p521_pk, sighash_p521, p521)
				&& verify_shrincs_leg(shrincs_pk, sighash_shrincs, shrincs)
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
			verify_shrincs_leg(shrincs_pk, sighash_shrincs, shrincs)
		},
		_ => false,
	}
}

/// Signer interface for a Hashcover / Hashstone `0xc0` P2MR channel.
pub trait PqChannelSigner: Send + Sync {
	/// Returns the local party's public keys for all 5 channel roles.
	fn pubkeys(&self) -> &PqChannelPublicKeys;

	/// Returns the channel's script mode.
	fn mode(&self) -> PqChannelMode;

	/// Returns the remaining stateful signatures on the active funding SHRINCS key,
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
	///
	/// For stateless modes (`EccP521`, `PureP521`, and normal-path `HashstoneTree`), does not
	/// touch the SHRINCS counter store. When `force_stateless` is true (or stateful capacity is
	/// exhausted / unknown) in SHRINCS-backed modes, produces a `5,777 B` stateless SHRINCS
	/// signature without consuming a stateful counter.
	fn sign_p2mr_input(
		&self, role: PqRole, sighash_secp: &[u8; 32], sighash_p521: &[u8; 32],
		sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<PqSignature, ()>;

	/// Signs a SHRINCS quantum-emergency fallback leaf spend in [`PqChannelMode::HashstoneTree`].
	fn sign_p2mr_emergency_input(
		&self, role: PqRole, sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<PqSignature, ()>;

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

struct RoleKeypair {
	shrincs_sk: ShrincsSk,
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
		let (shrincs_sk, shrincs_pk_obj) =
			bdk_shrincs::keygen(&seed48, structure).map_err(|_| ())?;
		let secp_kp = derive_secp_keypair(secp, channel_seed, role, gen);
		let (secp_xonly, _) = secp_kp.x_only_public_key();
		let p521_sk = derive_p521_signing_key(channel_seed, role, gen);
		let p521_pk = p521_sk.public_key().to_bytes();
		Ok(Self {
			shrincs_sk,
			shrincs_pk: *shrincs_pk_obj.as_bytes(),
			secp_kp,
			secp_xonly,
			p521_sk,
			p521_pk,
		})
	}
}

/// Deterministic in-memory [`PqChannelSigner`] backed by `bdk_shrincs` and a caller-supplied
/// [`ShrincsCounterStore`].
pub struct InMemoryPqChannelSigner {
	channel_seed: [u8; 32],
	mode: PqChannelMode,
	structure: Structure,
	capacity: u64,
	counter_store: Arc<dyn ShrincsCounterStore>,
	funding: RoleKeypair,
	htlc: RoleKeypair,
	delayed_payment: RoleKeypair,
	payment: RoleKeypair,
	revocation: RoleKeypair,
	pubkeys: PqChannelPublicKeys,
}

impl InMemoryPqChannelSigner {
	/// Derives a new [`InMemoryPqChannelSigner`] using the default balanced depth-8 SHRINCS
	/// tree (`256` stateful `660 B` signatures per role key).
	pub fn new(
		channel_seed: [u8; 32], mode: PqChannelMode, counter_store: Arc<dyn ShrincsCounterStore>,
	) -> Result<Self, ()> {
		Self::new_with_depth(channel_seed, mode, DEFAULT_SHRINCS_TREE_DEPTH, 0, counter_store)
	}

	/// Derives a signer with an explicit balanced tree `depth` (1..=16) and `funding_gen`.
	pub fn new_with_depth(
		channel_seed: [u8; 32], mode: PqChannelMode, depth: u8, funding_gen: u32,
		counter_store: Arc<dyn ShrincsCounterStore>,
	) -> Result<Self, ()> {
		if depth == 0 || depth > 16 {
			return Err(());
		}
		let structure = Structure::balanced(depth).map_err(|_| ())?;
		let capacity = structure.capacity().ok_or(())?;
		let secp = Secp256k1::signing_only();

		let funding =
			RoleKeypair::derive(&secp, &channel_seed, PqRole::Funding, funding_gen, structure)?;
		let htlc = RoleKeypair::derive(&secp, &channel_seed, PqRole::Htlc, 0, structure)?;
		let delayed_payment =
			RoleKeypair::derive(&secp, &channel_seed, PqRole::DelayedPayment, 0, structure)?;
		let payment = RoleKeypair::derive(&secp, &channel_seed, PqRole::Payment, 0, structure)?;
		let revocation =
			RoleKeypair::derive(&secp, &channel_seed, PqRole::Revocation, 0, structure)?;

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
		};

		Ok(Self {
			channel_seed,
			mode,
			structure,
			capacity,
			counter_store,
			funding,
			htlc,
			delayed_payment,
			payment,
			revocation,
			pubkeys,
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
		self.counter_store.remaining_stateful(&self.funding.shrincs_pk, self.capacity)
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
		let sign_secp = || -> [u8; 64] {
			let secp = Secp256k1::signing_only();
			let msg = Message::from_digest(*sighash_secp);
			*secp.sign_schnorr_no_aux_rand(&msg, &kp.secp_kp).as_ref()
		};
		let sign_p521 = || -> Result<Vec<u8>, ()> {
			let aux = hmac_sha256(
				&self.channel_seed,
				&[b"ldk-pq-p521-aux-v1", role.domain_tag(), sighash_p521],
			);
			let sig = kp.p521_sk.sign(sighash_p521, &aux).map_err(|_| ())?;
			Ok(sig.to_vec())
		};
		let sign_shrincs = || -> Result<Vec<u8>, ()> {
			let ctr = if force_stateless {
				None
			} else {
				self.counter_store.allocate_counter(&kp.shrincs_pk, self.capacity)?
			};
			bdk_shrincs::sign(sighash_shrincs, HASHCOVER_SHRINCS_CTX, &kp.shrincs_sk, ctr, None)
				.map_err(|_| ())
		};

		match self.mode {
			PqChannelMode::Hybrid => {
				Ok(PqSignature::Hybrid { secp: sign_secp(), shrincs: sign_shrincs()? })
			},
			PqChannelMode::PureShrincs => Ok(PqSignature::ShrincsOnly(sign_shrincs()?)),
			PqChannelMode::TripleBagged => Ok(PqSignature::TripleBagged {
				secp: sign_secp(),
				p521: sign_p521()?,
				shrincs: sign_shrincs()?,
			}),
			PqChannelMode::P521Shrincs => {
				Ok(PqSignature::P521Shrincs { p521: sign_p521()?, shrincs: sign_shrincs()? })
			},
			PqChannelMode::EccP521 | PqChannelMode::HashstoneTree => {
				Ok(PqSignature::EccP521 { secp: sign_secp(), p521: sign_p521()? })
			},
			PqChannelMode::PureP521 => Ok(PqSignature::P521Only(sign_p521()?)),
		}
	}

	fn sign_p2mr_emergency_input(
		&self, role: PqRole, sighash_shrincs: &[u8; 32], force_stateless: bool,
	) -> Result<PqSignature, ()> {
		if self.mode != PqChannelMode::HashstoneTree {
			return Err(());
		}
		let kp = self.role_keypair(role);
		let ctr = if force_stateless {
			None
		} else {
			self.counter_store.allocate_counter(&kp.shrincs_pk, self.capacity)?
		};
		let shrincs =
			bdk_shrincs::sign(sighash_shrincs, HASHCOVER_SHRINCS_CTX, &kp.shrincs_sk, ctr, None)
				.map_err(|_| ())?;
		Ok(PqSignature::ShrincsOnly(shrincs))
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
			self.structure,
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
			self.structure,
		)?;
		self.pubkeys.funding_shrincs = new_funding.shrincs_pk;
		self.pubkeys.funding_secp = new_funding.secp_xonly;
		self.pubkeys.funding_p521 = new_funding.p521_pk;
		self.pubkeys.funding_gen = new_funding_gen;
		self.funding = new_funding;
		Ok(self.pubkeys.clone())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ln::chan_utils_p2mr::{
		SHRINCS_STATEFUL_DEPTH8_SIG_SIZE, SHRINCS_STATELESS_SIG_SIZE,
	};

	#[test]
	fn signs_verifies_and_falls_back_to_stateless_on_exhaustion_or_restore() {
		let store = Arc::new(InMemoryShrincsCounterStore::new());
		// Depth 1 = 2 stateful signatures so we exercise exhaustion quickly in unit test.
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

		// Stateful sig #1 exhausts capacity.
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
	fn default_depth8_produces_exact_660b_stateful_signature_and_pubkeys_roundtrip() {
		let store = Arc::new(InMemoryShrincsCounterStore::new());
		let signer =
			InMemoryPqChannelSigner::new([0x77u8; 32], PqChannelMode::Hybrid, store).unwrap();
		assert_eq!(signer.funding_remaining(), Some(256));

		let sh_secp = [0x33u8; 32];
		let sh_p521 = [0x39u8; 32];
		let sh_shrincs = [0x44u8; 32];
		let sig = signer
			.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
			.unwrap();
		let wire = sig.to_wire_bytes();
		assert_eq!(wire.len(), 64 + SHRINCS_STATEFUL_DEPTH8_SIG_SIZE);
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

		// PqChannelPublicKeys Writeable/Readable round-trip.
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

			// Stateless normal paths must never consume SHRINCS counters.
			if !mode.consumes_shrincs_on_normal_path() {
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

			// HashstoneTree emergency fallback uses SHRINCS and verifies on the same mode.
			if mode == PqChannelMode::HashstoneTree {
				let emerg =
					signer.sign_p2mr_emergency_input(PqRole::Funding, &sh_shrincs, false).unwrap();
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
}
