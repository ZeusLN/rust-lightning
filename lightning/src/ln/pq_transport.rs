// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Experimental Milestone M4 hybrid post-quantum BOLT 8 P2P transport
//! (`Noise_XK_secp256k1+MLKEM768_ChaChaPoly_SHA256`) and `node_announcement`
//! ML-KEM-768 TLV codec.
//!
//! Combines classical secp256k1 ECDH with FIPS 203 ML-KEM-768 in both the
//! static (`es`) and ephemeral (`ee`) key-agreement phases via an
//! IND-CCA2-preserving domain-separated combiner, protecting Lightning P2P
//! links against Harvest-Now-Decrypt-Later (HNDL) adversaries while keeping
//! post-handshake framing identical to standard BOLT 8.

use crate::crypto::utils::hkdf_extract_expand_twice;
use crate::ln::peer_channel_encryptor::LN_MAX_MSG_LEN;
use crate::prelude::*;
use crate::sign::{NodeSigner, Recipient};
use crate::util::ser::{BigSize, Readable, Writeable};

use bitcoin::hashes::hmac::{Hmac, HmacEngine};
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::secp256k1::ecdh::SharedSecret;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use chacha20_poly1305::{ChaCha20Poly1305, Key, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};

/// ML-KEM-768 encapsulation (public) key byte length (FIPS 203 Table 3).
pub const MLKEM768_EK_LEN: usize = ml_kem_768::EK_LEN; // 1184
/// ML-KEM-768 ciphertext byte length (FIPS 203 Table 3).
pub const MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN; // 1088
/// ML-KEM-768 shared secret byte length.
pub const MLKEM768_SS_LEN: usize = 32;

/// Classical BOLT 8 Act 1/2/3 handshake version byte.
pub const HANDSHAKE_VERSION_CLASSICAL: u8 = 0x00;
/// Hybrid secp256k1 + ML-KEM-768 BOLT 8 handshake version byte.
pub const HANDSHAKE_VERSION_PQ_MLKEM768: u8 = 0x01;

/// Hybrid PQ Act 1 length: `version(1) || e_i(33) || ct_static(1088) || ek_ie(1184) || mac(16)`.
pub const PQ_ACT_ONE_LEN: usize = 1 + 33 + MLKEM768_CT_LEN + MLKEM768_EK_LEN + 16; // 2322
/// Hybrid PQ Act 2 length: `version(1) || e_r(33) || ct_eph(1088) || mac(16)`.
pub const PQ_ACT_TWO_LEN: usize = 1 + 33 + MLKEM768_CT_LEN + 16; // 1138
/// Hybrid PQ Act 3 length: `version(1) || enc_s_i(33 + 16) || mac(16)`.
pub const PQ_ACT_THREE_LEN: usize = 1 + 33 + 16 + 16; // 66

/// Experimental odd TLV type (`>= 65536`, BOLT 1 "it's ok to be odd") carrying
/// a node's 1,184-byte static ML-KEM-768 encapsulation key inside
/// `UnsignedNodeAnnouncement::excess_data`.
pub const NODE_ANNOUNCEMENT_TLV_MLKEM768_PK: u64 = 65537;

const PROTOCOL_NAME: &[u8] = b"Noise_XK_secp256k1+MLKEM768_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"lightning-pq-v1";
const COMBINER_DOMAIN_ES: &[u8] = b"lightning-pq-bolt8-es-v1";
const COMBINER_DOMAIN_EE: &[u8] = b"lightning-pq-bolt8-ee-v1";
const KEY_ROTATION_INTERVAL: u64 = 1000;

/// Error returned by hybrid PQ BOLT 8 handshake, framing, or TLV operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqTransportError {
	/// Peer did not advertise or support ML-KEM-768 transport under a strict policy.
	PeerMissingPqTransport,
	/// Unsupported handshake version byte.
	UnsupportedVersion(u8),
	/// Unexpected handshake message length.
	InvalidLength {
		/// Expected byte length.
		expected: usize,
		/// Actual byte length received.
		got: usize,
	},
	/// Invalid handshake state transition.
	InvalidState(&'static str),
	/// Invalid secp256k1 public key bytes.
	InvalidSecpKey,
	/// Invalid ML-KEM-768 encapsulation key or ciphertext encoding.
	InvalidMlKemEncoding,
	/// Poly1305 authentication tag verification failed.
	BadMac,
	/// NodeSigner ECDH operation failed.
	EcdhFailed,
	/// Encrypted Lightning message exceeds `LN_MAX_MSG_LEN`.
	MessageTooLarge(usize),
	/// Malformed `node_announcement` TLV stream or invalid ML-KEM-768 TLV payload.
	InvalidTlv(&'static str),
}

/// Handshake transport mode negotiated for a peer connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeVersion {
	/// Classical BOLT 8 (`Noise_XK_secp256k1_ChaChaPoly_SHA256`, version `0x00`).
	Classical,
	/// Hybrid PQ BOLT 8 (`Noise_XK_secp256k1+MLKEM768_ChaChaPoly_SHA256`, version `0x01`).
	HybridMlKem768,
}

/// Operator policy for outbound BOLT 8 P2P transport negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqTransportPolicy {
	/// Require hybrid ML-KEM-768 transport; refuse to connect to classical-only peers.
	PqStrict,
	/// Prefer hybrid ML-KEM-768 when the peer's ML-KEM key is known; optionally
	/// fall back to classical BOLT 8 when `allow_classical_fallback` is true.
	PqPreferred {
		/// When false, behaves like `PqStrict` (no silent downgrade).
		allow_classical_fallback: bool,
	},
	/// Always use classical BOLT 8 transport.
	ClassicalOnly,
}

impl Default for PqTransportPolicy {
	fn default() -> Self {
		PqTransportPolicy::PqPreferred { allow_classical_fallback: true }
	}
}

/// Selects the outbound handshake version according to `policy` and whether
/// the remote peer has a validated static ML-KEM-768 encapsulation key.
pub fn select_outbound_transport(
	policy: PqTransportPolicy, peer_has_mlkem_key: bool,
) -> Result<HandshakeVersion, PqTransportError> {
	match policy {
		PqTransportPolicy::PqStrict => {
			if peer_has_mlkem_key {
				Ok(HandshakeVersion::HybridMlKem768)
			} else {
				Err(PqTransportError::PeerMissingPqTransport)
			}
		},
		PqTransportPolicy::PqPreferred { allow_classical_fallback } => {
			if peer_has_mlkem_key {
				Ok(HandshakeVersion::HybridMlKem768)
			} else if allow_classical_fallback {
				Ok(HandshakeVersion::Classical)
			} else {
				Err(PqTransportError::PeerMissingPqTransport)
			}
		},
		PqTransportPolicy::ClassicalOnly => Ok(HandshakeVersion::Classical),
	}
}

/// Inspects the first byte of an inbound Act 1 message to dispatch between
/// classical BOLT 8 (`0x00`) and hybrid PQ BOLT 8 (`0x01`) on the same port.
pub fn detect_inbound_handshake_version(
	first_byte: u8,
) -> Result<HandshakeVersion, PqTransportError> {
	match first_byte {
		HANDSHAKE_VERSION_CLASSICAL => Ok(HandshakeVersion::Classical),
		HANDSHAKE_VERSION_PQ_MLKEM768 => Ok(HandshakeVersion::HybridMlKem768),
		other => Err(PqTransportError::UnsupportedVersion(other)),
	}
}

/// Static ML-KEM-768 keypair used for hybrid BOLT 8 P2P transport and BOLT 4
/// PQ onion decapsulation.
#[derive(Clone)]
pub struct PqTransportKeypair {
	ek: ml_kem_768::EncapsKey,
	dk: ml_kem_768::DecapsKey,
}

impl PqTransportKeypair {
	/// Deterministically derives an ML-KEM-768 keypair from a 32-byte secret
	/// seed (for example, a domain-separated derivation from the node seed) so
	/// the node's static ML-KEM encapsulation key is reproducible across
	/// restores without separate keyfile backups.
	pub fn derive_from_seed(seed: &[u8; 32]) -> Self {
		let mut d_eng = Sha256::engine();
		d_eng.input(b"lightning-pq-mlkem768-keygen-d-v1");
		d_eng.input(seed);
		let d = Sha256::from_engine(d_eng).to_byte_array();

		let mut z_eng = Sha256::engine();
		z_eng.input(b"lightning-pq-mlkem768-keygen-z-v1");
		z_eng.input(seed);
		let z = Sha256::from_engine(z_eng).to_byte_array();

		let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
		Self { ek, dk }
	}

	/// Constructs a keypair directly from fresh `(d, z)` 32-byte FIPS 203 seeds.
	pub fn from_keygen_seeds(d: [u8; 32], z: [u8; 32]) -> Self {
		let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
		Self { ek, dk }
	}

	/// Returns the 1,184-byte serialized ML-KEM-768 encapsulation (public) key.
	pub fn encapsulation_key_bytes(&self) -> [u8; MLKEM768_EK_LEN] {
		self.ek.clone().into_bytes()
	}

	/// Decapsulates a 1,088-byte ML-KEM-768 ciphertext into a 32-byte shared secret.
	pub fn decapsulate(&self, ct_bytes: &[u8; MLKEM768_CT_LEN]) -> Result<[u8; 32], PqTransportError> {
		let ct = ml_kem_768::CipherText::try_from_bytes(*ct_bytes)
			.map_err(|_| PqTransportError::InvalidMlKemEncoding)?;
		let ss = self.dk.try_decaps(&ct).map_err(|_| PqTransportError::InvalidMlKemEncoding)?;
		Ok(ss.into_bytes())
	}
}

/// Validates a 1,184-byte ML-KEM-768 encapsulation key encoding per FIPS 203.
pub fn validate_mlkem768_ek(ek_bytes: &[u8; MLKEM768_EK_LEN]) -> Result<(), PqTransportError> {
	ml_kem_768::EncapsKey::try_from_bytes(*ek_bytes)
		.map(|_| ())
		.map_err(|_| PqTransportError::InvalidMlKemEncoding)
}

/// Encapsulates a 32-byte shared secret to a remote ML-KEM-768 encapsulation
/// key using 32 fresh bytes of cryptographic randomness `m`.
pub fn encapsulate_mlkem768(
	ek_bytes: &[u8; MLKEM768_EK_LEN], m: &[u8; 32],
) -> Result<([u8; 32], [u8; MLKEM768_CT_LEN]), PqTransportError> {
	let ek = ml_kem_768::EncapsKey::try_from_bytes(*ek_bytes)
		.map_err(|_| PqTransportError::InvalidMlKemEncoding)?;
	let (ss, ct) = ek.encaps_from_seed(m);
	Ok((ss.into_bytes(), ct.into_bytes()))
}

/// IND-CCA2-preserving domain-separated hybrid KEM combiner.
///
/// Combines a classical secp256k1 ECDH secret and an ML-KEM-768 shared secret
/// while binding the ML-KEM ciphertext and encapsulation key into the hash
/// input so re-encapsulation or key-substitution attacks cannot preserve the
/// combined secret.
pub fn combine_hybrid_shared_secret(
	domain: &[u8], ecdh_ss: &[u8; 32], mlkem_ss: &[u8; 32], mlkem_ct: &[u8], mlkem_ek: &[u8],
) -> [u8; 32] {
	let mut engine = HmacEngine::<Sha256>::new(domain);
	engine.input(ecdh_ss);
	engine.input(mlkem_ss);
	engine.input(&(mlkem_ct.len() as u32).to_be_bytes());
	engine.input(mlkem_ct);
	engine.input(&(mlkem_ek.len() as u32).to_be_bytes());
	engine.input(mlkem_ek);
	Hmac::from_engine(engine).to_byte_array()
}

fn initial_ck_and_h(responder_node_id: &PublicKey, responder_ek: &[u8; MLKEM768_EK_LEN]) -> ([u8; 32], [u8; 32]) {
	let ck = Sha256::hash(PROTOCOL_NAME).to_byte_array();
	let mut h_eng = Sha256::engine();
	h_eng.input(&ck);
	h_eng.input(PROLOGUE);
	let h0 = Sha256::from_engine(h_eng).to_byte_array();

	let mut h1_eng = Sha256::engine();
	h1_eng.input(&h0);
	h1_eng.input(&responder_node_id.serialize());
	h1_eng.input(responder_ek);
	let h = Sha256::from_engine(h1_eng).to_byte_array();
	(ck, h)
}

fn mix_hash(h: &mut [u8; 32], data: &[u8]) {
	let mut eng = Sha256::engine();
	eng.input(h);
	eng.input(data);
	*h = Sha256::from_engine(eng).to_byte_array();
}

fn aead_encrypt(key: &[u8; 32], n: u64, ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
	let mut nonce = [0u8; 12];
	nonce[4..].copy_from_slice(&n.to_le_bytes());
	let mut out = Vec::with_capacity(plaintext.len() + 16);
	out.extend_from_slice(plaintext);
	let chacha = ChaCha20Poly1305::new(Key::new(*key), Nonce::new(nonce));
	let tag = chacha.encrypt(&mut out[..plaintext.len()], Some(ad));
	out.extend_from_slice(&tag);
	out
}

fn aead_decrypt(key: &[u8; 32], n: u64, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, PqTransportError> {
	if ciphertext.len() < 16 {
		return Err(PqTransportError::BadMac);
	}
	let mut nonce = [0u8; 12];
	nonce[4..].copy_from_slice(&n.to_le_bytes());
	let msg_len = ciphertext.len() - 16;
	let mut out = ciphertext[..msg_len].to_vec();
	let mut tag = [0u8; 16];
	tag.copy_from_slice(&ciphertext[msg_len..]);
	let chacha = ChaCha20Poly1305::new(Key::new(*key), Nonce::new(nonce));
	chacha.decrypt(&mut out, tag, Some(ad)).map_err(|_| PqTransportError::BadMac)?;
	Ok(out)
}

enum PqNoiseState {
	OutboundPreActOne {
		their_node_id: PublicKey,
		their_mlkem_ek: [u8; MLKEM768_EK_LEN],
		ie: SecretKey,
		ck: [u8; 32],
		h: [u8; 32],
	},
	OutboundPostActOne {
		ie: SecretKey,
		ie_mlkem_dk: ml_kem_768::DecapsKey,
		ie_mlkem_ek: [u8; MLKEM768_EK_LEN],
		ck: [u8; 32],
		h: [u8; 32],
	},
	InboundPreActOne {
		our_mlkem: PqTransportKeypair,
		ck: [u8; 32],
		h: [u8; 32],
	},
	InboundPostActTwo {
		re: SecretKey,
		temp_k2: [u8; 32],
		ck: [u8; 32],
		h: [u8; 32],
	},
	Finished {
		sk: [u8; 32],
		sn: u64,
		sck: [u8; 32],
		rk: [u8; 32],
		rn: u64,
		rck: [u8; 32],
	},
}

/// Hybrid secp256k1 + ML-KEM-768 BOLT 8 peer channel encryptor.
pub struct PqPeerChannelEncryptor {
	their_node_id: Option<PublicKey>,
	state: PqNoiseState,
}

impl PqPeerChannelEncryptor {
	/// Starts an outbound hybrid PQ handshake to `their_node_id` using their
	/// validated 1,184-byte static ML-KEM-768 encapsulation key.
	pub fn new_outbound(
		their_node_id: PublicKey, their_mlkem_ek: [u8; MLKEM768_EK_LEN],
		ephemeral_key: SecretKey,
	) -> Result<Self, PqTransportError> {
		validate_mlkem768_ek(&their_mlkem_ek)?;
		let (ck, h) = initial_ck_and_h(&their_node_id, &their_mlkem_ek);
		Ok(Self {
			their_node_id: Some(their_node_id),
			state: PqNoiseState::OutboundPreActOne {
				their_node_id,
				their_mlkem_ek,
				ie: ephemeral_key,
				ck,
				h,
			},
		})
	}

	/// Starts an inbound hybrid PQ handshake using `node_signer`'s static
	/// secp256k1 identity and `our_mlkem` static ML-KEM-768 keypair.
	pub fn new_inbound<NS: NodeSigner>(
		node_signer: &NS, our_mlkem: PqTransportKeypair,
	) -> Result<Self, PqTransportError> {
		let our_node_id = node_signer
			.get_node_id(Recipient::Node)
			.map_err(|_| PqTransportError::EcdhFailed)?;
		let our_ek = our_mlkem.encapsulation_key_bytes();
		let (ck, h) = initial_ck_and_h(&our_node_id, &our_ek);
		Ok(Self {
			their_node_id: None,
			state: PqNoiseState::InboundPreActOne { our_mlkem, ck, h },
		})
	}

	/// Returns the authenticated remote peer's `node_id` once known.
	pub fn their_node_id(&self) -> Option<PublicKey> {
		self.their_node_id
	}

	/// Returns true when the 3-act handshake is complete and transport framing is active.
	pub fn is_ready_for_encryption(&self) -> bool {
		matches!(self.state, PqNoiseState::Finished { .. })
	}

	pub(crate) fn next_noise_step(&self) -> crate::ln::peer_channel_encryptor::NextNoiseStep {
		use crate::ln::peer_channel_encryptor::NextNoiseStep;
		match self.state {
			PqNoiseState::OutboundPreActOne { .. } | PqNoiseState::InboundPreActOne { .. } => {
				NextNoiseStep::ActOne
			},
			PqNoiseState::OutboundPostActOne { .. } => NextNoiseStep::ActTwo,
			PqNoiseState::InboundPostActTwo { .. } => NextNoiseStep::ActThree,
			PqNoiseState::Finished { .. } => NextNoiseStep::NoiseComplete,
		}
	}

	pub(crate) fn finished_transport_keys(&self) -> Option<([u8; 32], [u8; 32], [u8; 32])> {
		match self.state {
			PqNoiseState::Finished { sk, rk, sck, .. } => Some((sk, rk, sck)),
			_ => None,
		}
	}

	/// Produces Act 1 (`2,322` bytes) on the outbound side.
	///
	/// `encaps_seed` must be 32 fresh random bytes; `eph_kem_d` and `eph_kem_z`
	/// must be 64 fresh random bytes for the initiator's ephemeral ML-KEM-768 keypair.
	pub fn get_act_one(
		&mut self, encaps_seed: &[u8; 32], eph_kem_d: [u8; 32], eph_kem_z: [u8; 32],
	) -> Result<Vec<u8>, PqTransportError> {
		let (their_node_id, their_mlkem_ek, ie, mut ck, mut h) = match &self.state {
			PqNoiseState::OutboundPreActOne {
				their_node_id,
				their_mlkem_ek,
				ie,
				ck,
				h,
			} => (*their_node_id, *their_mlkem_ek, *ie, *ck, *h),
			_ => return Err(PqTransportError::InvalidState("expected OutboundPreActOne")),
		};

		let secp = Secp256k1::signing_only();
		let e_i = PublicKey::from_secret_key(&secp, &ie).serialize();
		let (ss_static, ct_static) = encapsulate_mlkem768(&their_mlkem_ek, encaps_seed)?;
		let (ie_mlkem_ek_obj, ie_mlkem_dk) = ml_kem_768::KG::keygen_from_seed(eph_kem_d, eph_kem_z);
		let ie_mlkem_ek = ie_mlkem_ek_obj.into_bytes();

		mix_hash(&mut h, &e_i);
		mix_hash(&mut h, &ct_static);
		mix_hash(&mut h, &ie_mlkem_ek);

		let ecdh_es = SharedSecret::new(&their_node_id, &ie).secret_bytes();
		let es = combine_hybrid_shared_secret(
			COMBINER_DOMAIN_ES,
			&ecdh_es,
			&ss_static,
			&ct_static,
			&their_mlkem_ek,
		);
		let (new_ck, temp_k1) = hkdf_extract_expand_twice(&ck, &es);
		ck = new_ck;

		let mac1 = aead_encrypt(&temp_k1, 0, &h, &[]);
		mix_hash(&mut h, &mac1);

		let mut out = Vec::with_capacity(PQ_ACT_ONE_LEN);
		out.push(HANDSHAKE_VERSION_PQ_MLKEM768);
		out.extend_from_slice(&e_i);
		out.extend_from_slice(&ct_static);
		out.extend_from_slice(&ie_mlkem_ek);
		out.extend_from_slice(&mac1);
		debug_assert_eq!(out.len(), PQ_ACT_ONE_LEN);

		self.state = PqNoiseState::OutboundPostActOne {
			ie,
			ie_mlkem_dk,
			ie_mlkem_ek,
			ck,
			h,
		};
		Ok(out)
	}

	/// Processes Act 1 on the inbound side and produces Act 2 (`1,138` bytes).
	pub fn process_act_one_with_keys<NS: NodeSigner>(
		&mut self, act_one: &[u8], node_signer: &NS, ephemeral_key: SecretKey,
		eph_encaps_seed: &[u8; 32],
	) -> Result<Vec<u8>, PqTransportError> {
		if act_one.len() != PQ_ACT_ONE_LEN {
			return Err(PqTransportError::InvalidLength {
				expected: PQ_ACT_ONE_LEN,
				got: act_one.len(),
			});
		}
		if act_one[0] != HANDSHAKE_VERSION_PQ_MLKEM768 {
			return Err(PqTransportError::UnsupportedVersion(act_one[0]));
		}

		let (our_mlkem, mut ck, mut h) = match &self.state {
			PqNoiseState::InboundPreActOne { our_mlkem, ck, h } => {
				(our_mlkem.clone(), *ck, *h)
			},
			_ => return Err(PqTransportError::InvalidState("expected InboundPreActOne")),
		};

		let e_i_bytes = &act_one[1..34];
		let ct_static: [u8; MLKEM768_CT_LEN] = act_one[34..34 + MLKEM768_CT_LEN]
			.try_into()
			.expect("slice length checked");
		let ie_mlkem_ek: [u8; MLKEM768_EK_LEN] =
			act_one[34 + MLKEM768_CT_LEN..34 + MLKEM768_CT_LEN + MLKEM768_EK_LEN]
				.try_into()
				.expect("slice length checked");
		let mac1 = &act_one[PQ_ACT_ONE_LEN - 16..];

		let e_i = PublicKey::from_slice(e_i_bytes).map_err(|_| PqTransportError::InvalidSecpKey)?;
		validate_mlkem768_ek(&ie_mlkem_ek)?;

		mix_hash(&mut h, e_i_bytes);
		mix_hash(&mut h, &ct_static);
		mix_hash(&mut h, &ie_mlkem_ek);

		let ecdh_es = node_signer
			.ecdh(Recipient::Node, &e_i, None)
			.map_err(|_| PqTransportError::EcdhFailed)?
			.secret_bytes();
		let ss_static = our_mlkem.decapsulate(&ct_static)?;
		let our_ek = our_mlkem.encapsulation_key_bytes();
		let es = combine_hybrid_shared_secret(
			COMBINER_DOMAIN_ES,
			&ecdh_es,
			&ss_static,
			&ct_static,
			&our_ek,
		);
		let (new_ck, temp_k1) = hkdf_extract_expand_twice(&ck, &es);
		ck = new_ck;

		let _ = aead_decrypt(&temp_k1, 0, &h, mac1)?;
		mix_hash(&mut h, mac1);

		let secp = Secp256k1::signing_only();
		let e_r = PublicKey::from_secret_key(&secp, &ephemeral_key).serialize();
		let (ss_eph, ct_eph) = encapsulate_mlkem768(&ie_mlkem_ek, eph_encaps_seed)?;

		mix_hash(&mut h, &e_r);
		mix_hash(&mut h, &ct_eph);

		let ecdh_ee = SharedSecret::new(&e_i, &ephemeral_key).secret_bytes();
		let ee = combine_hybrid_shared_secret(
			COMBINER_DOMAIN_EE,
			&ecdh_ee,
			&ss_eph,
			&ct_eph,
			&ie_mlkem_ek,
		);
		let (new_ck, temp_k2) = hkdf_extract_expand_twice(&ck, &ee);
		ck = new_ck;

		let mac2 = aead_encrypt(&temp_k2, 0, &h, &[]);
		mix_hash(&mut h, &mac2);

		let mut out = Vec::with_capacity(PQ_ACT_TWO_LEN);
		out.push(HANDSHAKE_VERSION_PQ_MLKEM768);
		out.extend_from_slice(&e_r);
		out.extend_from_slice(&ct_eph);
		out.extend_from_slice(&mac2);
		debug_assert_eq!(out.len(), PQ_ACT_TWO_LEN);

		self.state = PqNoiseState::InboundPostActTwo {
			re: ephemeral_key,
			temp_k2,
			ck,
			h,
		};
		Ok(out)
	}

	/// Processes Act 2 on the outbound side and produces Act 3 (`66` bytes),
	/// completing the initiator handshake.
	pub fn process_act_two<NS: NodeSigner>(
		&mut self, act_two: &[u8], node_signer: &NS,
	) -> Result<Vec<u8>, PqTransportError> {
		if act_two.len() != PQ_ACT_TWO_LEN {
			return Err(PqTransportError::InvalidLength {
				expected: PQ_ACT_TWO_LEN,
				got: act_two.len(),
			});
		}
		if act_two[0] != HANDSHAKE_VERSION_PQ_MLKEM768 {
			return Err(PqTransportError::UnsupportedVersion(act_two[0]));
		}

		let (ie, ie_mlkem_dk, ie_mlkem_ek, mut ck, mut h) = match &self.state {
			PqNoiseState::OutboundPostActOne {
				ie,
				ie_mlkem_dk,
				ie_mlkem_ek,
				ck,
				h,
			} => (*ie, ie_mlkem_dk.clone(), *ie_mlkem_ek, *ck, *h),
			_ => return Err(PqTransportError::InvalidState("expected OutboundPostActOne")),
		};

		let e_r_bytes = &act_two[1..34];
		let ct_eph: [u8; MLKEM768_CT_LEN] = act_two[34..34 + MLKEM768_CT_LEN]
			.try_into()
			.expect("slice length checked");
		let mac2 = &act_two[PQ_ACT_TWO_LEN - 16..];

		let e_r = PublicKey::from_slice(e_r_bytes).map_err(|_| PqTransportError::InvalidSecpKey)?;
		let ct_eph_obj = ml_kem_768::CipherText::try_from_bytes(ct_eph)
			.map_err(|_| PqTransportError::InvalidMlKemEncoding)?;

		mix_hash(&mut h, e_r_bytes);
		mix_hash(&mut h, &ct_eph);

		let ecdh_ee = SharedSecret::new(&e_r, &ie).secret_bytes();
		let ss_eph = ie_mlkem_dk
			.try_decaps(&ct_eph_obj)
			.map_err(|_| PqTransportError::InvalidMlKemEncoding)?
			.into_bytes();
		let ee = combine_hybrid_shared_secret(
			COMBINER_DOMAIN_EE,
			&ecdh_ee,
			&ss_eph,
			&ct_eph,
			&ie_mlkem_ek,
		);
		let (new_ck, temp_k2) = hkdf_extract_expand_twice(&ck, &ee);
		ck = new_ck;

		let _ = aead_decrypt(&temp_k2, 0, &h, mac2)?;
		mix_hash(&mut h, mac2);

		let our_node_id = node_signer
			.get_node_id(Recipient::Node)
			.map_err(|_| PqTransportError::EcdhFailed)?;
		let c = aead_encrypt(&temp_k2, 1, &h, &our_node_id.serialize());
		mix_hash(&mut h, &c);

		let se = node_signer
			.ecdh(Recipient::Node, &e_r, None)
			.map_err(|_| PqTransportError::EcdhFailed)?
			.secret_bytes();
		let (new_ck, temp_k3) = hkdf_extract_expand_twice(&ck, &se);
		ck = new_ck;

		let mac3 = aead_encrypt(&temp_k3, 0, &h, &[]);

		let (sk, rk) = hkdf_extract_expand_twice(&ck, &[]);
		self.state = PqNoiseState::Finished { sk, sn: 0, sck: ck, rk, rn: 0, rck: ck };

		let mut out = Vec::with_capacity(PQ_ACT_THREE_LEN);
		out.push(HANDSHAKE_VERSION_PQ_MLKEM768);
		out.extend_from_slice(&c);
		out.extend_from_slice(&mac3);
		debug_assert_eq!(out.len(), PQ_ACT_THREE_LEN);
		Ok(out)
	}

	/// Processes Act 3 on the inbound side, authenticating the initiator's
	/// `node_id` and completing the responder handshake.
	pub fn process_act_three(&mut self, act_three: &[u8]) -> Result<PublicKey, PqTransportError> {
		if act_three.len() != PQ_ACT_THREE_LEN {
			return Err(PqTransportError::InvalidLength {
				expected: PQ_ACT_THREE_LEN,
				got: act_three.len(),
			});
		}
		if act_three[0] != HANDSHAKE_VERSION_PQ_MLKEM768 {
			return Err(PqTransportError::UnsupportedVersion(act_three[0]));
		}

		let (re, temp_k2, mut ck, mut h) = match &self.state {
			PqNoiseState::InboundPostActTwo { re, temp_k2, ck, h } => (*re, *temp_k2, *ck, *h),
			_ => return Err(PqTransportError::InvalidState("expected InboundPostActTwo")),
		};

		let c = &act_three[1..50];
		let mac3 = &act_three[50..66];

		let s_i_bytes = aead_decrypt(&temp_k2, 1, &h, c)?;
		let their_node_id =
			PublicKey::from_slice(&s_i_bytes).map_err(|_| PqTransportError::InvalidSecpKey)?;
		mix_hash(&mut h, c);

		let se = SharedSecret::new(&their_node_id, &re).secret_bytes();
		let (new_ck, temp_k3) = hkdf_extract_expand_twice(&ck, &se);
		ck = new_ck;

		let _ = aead_decrypt(&temp_k3, 0, &h, mac3)?;

		let (rk, sk) = hkdf_extract_expand_twice(&ck, &[]);
		self.their_node_id = Some(their_node_id);
		self.state = PqNoiseState::Finished { sk, sn: 0, sck: ck, rk, rn: 0, rck: ck };
		Ok(their_node_id)
	}

	/// Encrypts a Lightning wire payload using standard BOLT 8 length+body
	/// ChaCha20-Poly1305 framing with 1,000-nonce key rotation.
	pub fn encrypt_message(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PqTransportError> {
		if plaintext.len() > LN_MAX_MSG_LEN {
			return Err(PqTransportError::MessageTooLarge(plaintext.len()));
		}
		let (sk, sn, sck) = match &mut self.state {
			PqNoiseState::Finished { sk, sn, sck, .. } => (sk, sn, sck),
			_ => return Err(PqTransportError::InvalidState("handshake not finished")),
		};

		let len_bytes = (plaintext.len() as u16).to_be_bytes();
		let enc_len = aead_encrypt(sk, *sn, &[], &len_bytes);
		*sn += 1;
		if *sn == KEY_ROTATION_INTERVAL {
			let (new_sck, new_sk) = hkdf_extract_expand_twice(sck, sk);
			*sck = new_sck;
			*sk = new_sk;
			*sn = 0;
		}

		let enc_body = aead_encrypt(sk, *sn, &[], plaintext);
		*sn += 1;
		if *sn == KEY_ROTATION_INTERVAL {
			let (new_sck, new_sk) = hkdf_extract_expand_twice(sck, sk);
			*sck = new_sck;
			*sk = new_sk;
			*sn = 0;
		}

		let mut out = Vec::with_capacity(enc_len.len() + enc_body.len());
		out.extend_from_slice(&enc_len);
		out.extend_from_slice(&enc_body);
		Ok(out)
	}

	/// Decrypts an 18-byte BOLT 8 encrypted length prefix.
	pub fn decrypt_length_header(&mut self, header: &[u8; 18]) -> Result<u16, PqTransportError> {
		let (rk, rn, rck) = match &mut self.state {
			PqNoiseState::Finished { rk, rn, rck, .. } => (rk, rn, rck),
			_ => return Err(PqTransportError::InvalidState("handshake not finished")),
		};
		let plain = aead_decrypt(rk, *rn, &[], header)?;
		*rn += 1;
		if *rn == KEY_ROTATION_INTERVAL {
			let (new_rck, new_rk) = hkdf_extract_expand_twice(rck, rk);
			*rck = new_rck;
			*rk = new_rk;
			*rn = 0;
		}
		Ok(u16::from_be_bytes([plain[0], plain[1]]))
	}

	/// Decrypts a BOLT 8 encrypted body (`expected_len + 16` bytes).
	pub fn decrypt_message_body(&mut self, body_with_mac: &[u8]) -> Result<Vec<u8>, PqTransportError> {
		let (rk, rn, rck) = match &mut self.state {
			PqNoiseState::Finished { rk, rn, rck, .. } => (rk, rn, rck),
			_ => return Err(PqTransportError::InvalidState("handshake not finished")),
		};
		let plain = aead_decrypt(rk, *rn, &[], body_with_mac)?;
		*rn += 1;
		if *rn == KEY_ROTATION_INTERVAL {
			let (new_rck, new_rk) = hkdf_extract_expand_twice(rck, rk);
			*rck = new_rck;
			*rk = new_rk;
			*rn = 0;
		}
		Ok(plain)
	}

	/// Convenience helper decrypting a complete framed BOLT 8 ciphertext (`18 + len + 16` bytes).
	pub fn decrypt_message(&mut self, frame: &[u8]) -> Result<Vec<u8>, PqTransportError> {
		if frame.len() < 18 + 16 {
			return Err(PqTransportError::InvalidLength { expected: 34, got: frame.len() });
		}
		let hdr: [u8; 18] = frame[..18].try_into().expect("slice length checked");
		let msg_len = self.decrypt_length_header(&hdr)? as usize;
		if frame.len() != 18 + msg_len + 16 {
			return Err(PqTransportError::InvalidLength {
				expected: 18 + msg_len + 16,
				got: frame.len(),
			});
		}
		self.decrypt_message_body(&frame[18..])
	}
}

/// Encodes a validated 1,184-byte static ML-KEM-768 encapsulation key as a
/// BOLT 1 canonical TLV record (`type = 65537`, `len = 1184`) suitable for
/// `UnsignedNodeAnnouncement::excess_data`.
pub fn encode_mlkem768_node_tlv(
	ek_bytes: &[u8; MLKEM768_EK_LEN],
) -> Result<Vec<u8>, PqTransportError> {
	validate_mlkem768_ek(ek_bytes)?;
	let mut buf = Vec::with_capacity(8 + MLKEM768_EK_LEN);
	BigSize(NODE_ANNOUNCEMENT_TLV_MLKEM768_PK)
		.write(&mut buf)
		.map_err(|_| PqTransportError::InvalidTlv("failed to write TLV type"))?;
	BigSize(MLKEM768_EK_LEN as u64)
		.write(&mut buf)
		.map_err(|_| PqTransportError::InvalidTlv("failed to write TLV length"))?;
	buf.extend_from_slice(ek_bytes);
	Ok(buf)
}

/// Decodes and validates an optional ML-KEM-768 encapsulation key TLV
/// (`type = 65537`) from a `node_announcement` `excess_data` TLV stream.
///
/// Enforces canonical strictly-ascending TLV types, rejects truncated streams,
/// rejects unknown even TLV types (BOLT 1), and validates the FIPS 203
/// encapsulation key encoding when present.
pub fn decode_mlkem768_node_tlv(
	excess_data: &[u8],
) -> Result<Option<[u8; MLKEM768_EK_LEN]>, PqTransportError> {
	let mut cursor = crate::io::Cursor::new(excess_data);
	let mut prev_type: Option<u64> = None;
	let mut found: Option<[u8; MLKEM768_EK_LEN]> = None;

	while (cursor.position() as usize) < excess_data.len() {
		let tlv_type = BigSize::read(&mut cursor)
			.map_err(|_| PqTransportError::InvalidTlv("malformed TLV type"))?
			.0;
		if let Some(prev) = prev_type {
			if tlv_type <= prev {
				return Err(PqTransportError::InvalidTlv("non-canonical TLV ordering"));
			}
		}
		prev_type = Some(tlv_type);

		let tlv_len = BigSize::read(&mut cursor)
			.map_err(|_| PqTransportError::InvalidTlv("malformed TLV length"))?
			.0 as usize;
		let pos = cursor.position() as usize;
		let end = pos
			.checked_add(tlv_len)
			.ok_or(PqTransportError::InvalidTlv("TLV length overflow"))?;
		if end > excess_data.len() {
			return Err(PqTransportError::InvalidTlv("truncated TLV value"));
		}
		let val = &excess_data[pos..end];
		cursor.set_position(end as u64);

		if tlv_type == NODE_ANNOUNCEMENT_TLV_MLKEM768_PK {
			let ek: [u8; MLKEM768_EK_LEN] = val
				.try_into()
				.map_err(|_| PqTransportError::InvalidTlv("ML-KEM-768 TLV must be 1184 bytes"))?;
			validate_mlkem768_ek(&ek)?;
			found = Some(ek);
		} else if tlv_type % 2 == 0 {
			return Err(PqTransportError::InvalidTlv("unknown even TLV type"));
		}
	}

	Ok(found)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::sign::KeysManager;

	fn test_keys(seed_byte: u8) -> (KeysManager, PqTransportKeypair) {
		let seed = [seed_byte; 32];
		let km = KeysManager::new(&seed, 1_700_000_000, 0, true);
		let pq = PqTransportKeypair::derive_from_seed(&seed);
		(km, pq)
	}

	#[test]
	fn full_hybrid_pq_handshake_and_key_rotation() {
		let (init_signer, _init_pq) = test_keys(0x11);
		let (resp_signer, resp_pq) = test_keys(0x22);

		let resp_node_id = resp_signer.get_node_id(Recipient::Node).unwrap();
		let init_node_id = init_signer.get_node_id(Recipient::Node).unwrap();

		let ie = SecretKey::from_slice(&[0x33; 32]).unwrap();
		let re = SecretKey::from_slice(&[0x44; 32]).unwrap();

		let mut initiator = PqPeerChannelEncryptor::new_outbound(
			resp_node_id,
			resp_pq.encapsulation_key_bytes(),
			ie,
		)
		.unwrap();
		let mut responder =
			PqPeerChannelEncryptor::new_inbound(&resp_signer, resp_pq).unwrap();

		let act1 = initiator.get_act_one(&[0x55; 32], [0x56; 32], [0x57; 32]).unwrap();
		assert_eq!(act1.len(), PQ_ACT_ONE_LEN);
		assert_eq!(detect_inbound_handshake_version(act1[0]), Ok(HandshakeVersion::HybridMlKem768));

		let act2 = responder
			.process_act_one_with_keys(&act1, &resp_signer, re, &[0x66; 32])
			.unwrap();
		assert_eq!(act2.len(), PQ_ACT_TWO_LEN);

		let act3 = initiator.process_act_two(&act2, &init_signer).unwrap();
		assert_eq!(act3.len(), PQ_ACT_THREE_LEN);

		let authed_init_id = responder.process_act_three(&act3).unwrap();
		assert_eq!(authed_init_id, init_node_id);
		assert!(initiator.is_ready_for_encryption());
		assert!(responder.is_ready_for_encryption());

		// Cross the 1,000-nonce (500 messages) key rotation boundary in both directions.
		for i in 0..510u16 {
			let msg = format!("pq-bolt8-message-{i}");
			let ct = initiator.encrypt_message(msg.as_bytes()).unwrap();
			let pt = responder.decrypt_message(&ct).unwrap();
			assert_eq!(pt, msg.as_bytes());

			let reply = format!("pq-bolt8-reply-{i}");
			let ct_r = responder.encrypt_message(reply.as_bytes()).unwrap();
			let pt_r = initiator.decrypt_message(&ct_r).unwrap();
			assert_eq!(pt_r, reply.as_bytes());
		}
	}

	#[test]
	fn tampered_act1_ciphertext_and_wrong_static_key_fail() {
		let (_init_signer, _) = test_keys(0x11);
		let (resp_signer, resp_pq) = test_keys(0x22);
		let (_, wrong_pq) = test_keys(0x99);
		let resp_node_id = resp_signer.get_node_id(Recipient::Node).unwrap();

		let ie = SecretKey::from_slice(&[0x33; 32]).unwrap();
		let re = SecretKey::from_slice(&[0x44; 32]).unwrap();

		// Flipping a bit in ct_static causes ML-KEM implicit rejection -> BadMac.
		let mut initiator = PqPeerChannelEncryptor::new_outbound(
			resp_node_id,
			resp_pq.encapsulation_key_bytes(),
			ie,
		)
		.unwrap();
		let mut act1 = initiator.get_act_one(&[0x55; 32], [0x56; 32], [0x57; 32]).unwrap();
		act1[50] ^= 0x01;
		let mut responder =
			PqPeerChannelEncryptor::new_inbound(&resp_signer, resp_pq.clone()).unwrap();
		assert_eq!(
			responder.process_act_one_with_keys(&act1, &resp_signer, re, &[0x66; 32]),
			Err(PqTransportError::BadMac)
		);

		// Wrong responder ML-KEM key fails transcript binding -> BadMac.
		let mut initiator2 = PqPeerChannelEncryptor::new_outbound(
			resp_node_id,
			resp_pq.encapsulation_key_bytes(),
			ie,
		)
		.unwrap();
		let act1_good = initiator2.get_act_one(&[0x55; 32], [0x56; 32], [0x57; 32]).unwrap();
		let mut wrong_responder =
			PqPeerChannelEncryptor::new_inbound(&resp_signer, wrong_pq).unwrap();
		assert_eq!(
			wrong_responder.process_act_one_with_keys(&act1_good, &resp_signer, re, &[0x66; 32]),
			Err(PqTransportError::BadMac)
		);
	}

	#[test]
	fn transport_policy_and_version_dispatch() {
		assert_eq!(
			select_outbound_transport(PqTransportPolicy::PqStrict, true),
			Ok(HandshakeVersion::HybridMlKem768)
		);
		assert_eq!(
			select_outbound_transport(PqTransportPolicy::PqStrict, false),
			Err(PqTransportError::PeerMissingPqTransport)
		);
		assert_eq!(
			select_outbound_transport(
				PqTransportPolicy::PqPreferred { allow_classical_fallback: false },
				false
			),
			Err(PqTransportError::PeerMissingPqTransport)
		);
		assert_eq!(
			select_outbound_transport(
				PqTransportPolicy::PqPreferred { allow_classical_fallback: true },
				false
			),
			Ok(HandshakeVersion::Classical)
		);
		assert_eq!(
			select_outbound_transport(PqTransportPolicy::ClassicalOnly, true),
			Ok(HandshakeVersion::Classical)
		);

		assert_eq!(detect_inbound_handshake_version(0x00), Ok(HandshakeVersion::Classical));
		assert_eq!(detect_inbound_handshake_version(0x01), Ok(HandshakeVersion::HybridMlKem768));
		assert_eq!(detect_inbound_handshake_version(0x02), Err(PqTransportError::UnsupportedVersion(0x02)));
	}

	#[test]
	fn node_announcement_mlkem_tlv_roundtrip_and_validation() {
		let kp = PqTransportKeypair::derive_from_seed(&[0x77; 32]);
		let ek = kp.encapsulation_key_bytes();

		let tlv = encode_mlkem768_node_tlv(&ek).unwrap();
		assert_eq!(decode_mlkem768_node_tlv(&tlv), Ok(Some(ek)));
		assert_eq!(decode_mlkem768_node_tlv(&[]), Ok(None));

		// Leading unknown odd TLV before 65537 is skipped cleanly.
		let mut stream = Vec::new();
		BigSize(65535).write(&mut stream).unwrap();
		BigSize(2).write(&mut stream).unwrap();
		stream.extend_from_slice(&[0xaa, 0xbb]);
		stream.extend_from_slice(&tlv);
		assert_eq!(decode_mlkem768_node_tlv(&stream), Ok(Some(ek)));

		// Unknown even TLV is rejected per BOLT 1.
		let mut bad_even = Vec::new();
		BigSize(65536).write(&mut bad_even).unwrap();
		BigSize(1).write(&mut bad_even).unwrap();
		bad_even.push(0x00);
		assert!(matches!(decode_mlkem768_node_tlv(&bad_even), Err(PqTransportError::InvalidTlv(_))));

		// Duplicate / unsorted TLVs are rejected.
		let mut dup = tlv.clone();
		dup.extend_from_slice(&tlv);
		assert!(matches!(decode_mlkem768_node_tlv(&dup), Err(PqTransportError::InvalidTlv(_))));

		// Truncated stream is rejected.
		assert!(matches!(
			decode_mlkem768_node_tlv(&tlv[..tlv.len() - 5]),
			Err(PqTransportError::InvalidTlv(_))
		));
	}
}
