// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Hybrid post-quantum BOLT 8 P2P transport interoperable with Delving Bitcoin #3921
//! (`Roasbeef/pq-bolt-noise`, `Noise_X1X1psk0+mlkem_MLKEM768+P521packed_ChaChaPoly_SHA256`).
//!
//! Implements the 4-act `X1X1psk0+mlkem` handshake over the mandatory
//! `ML-KEM-768 + P521packed` hybrid KEM suite:
//! - Initiator dials with only the responder's 32-byte BIP 340 tagged hash
//!   `transport_id = H_tag("lightning/transport_id", responder_static_pk)` as `psk0`.
//! - Preserves identity hiding (wrong `transport_id` fails Act 1 silently with no response).
//! - Achieves mutual post-quantum authentication (responder authenticated after Act 4;
//!   initiator authenticated on the responder's decryption of the first transport header).
//! - Post-handshake framing and 1,000-nonce key rotation match standard BOLT 8.

use crate::crypto::utils::hkdf_extract_expand_twice;
use crate::ln::peer_channel_encryptor::LN_MAX_MSG_LEN;
use crate::prelude::*;
use crate::util::ser::{BigSize, Readable, Writeable};

use bitcoin::hashes::hmac::{Hmac, HmacEngine};
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use chacha20_poly1305::{ChaCha20Poly1305, Key, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use p521::elliptic_curve::sec1::ToSec1Point;
use p521::{ProjectivePoint as P521Point, Scalar as P521Scalar};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

/// ML-KEM-768 encapsulation (public) key byte length (FIPS 203 Table 3).
pub const MLKEM768_EK_LEN: usize = ml_kem_768::EK_LEN; // 1184
/// ML-KEM-768 ciphertext byte length (FIPS 203 Table 3).
pub const MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN; // 1088
/// ML-KEM-768 shared secret byte length.
pub const MLKEM768_SS_LEN: usize = 32;

/// Packed NIST P-521 point encoding length (`libp521` `P521packed`: high bit = y parity,
/// 6 zero bits, low 521 bits = big-endian x coordinate).
pub const P521_PACKED_LEN: usize = 66;
/// Raw P-521 scalar byte length (top 7 bits of byte 0 cleared).
pub const P521_SCALAR_LEN: usize = 66;

/// Byte length of a `ML-KEM-768+P521packed` hybrid public key (`1,184 + 66 = 1,250`).
pub const HYBRID_TRANSPORT_PK_LEN: usize = MLKEM768_EK_LEN + P521_PACKED_LEN; // 1250
/// Byte length of a `ML-KEM-768+P521packed` hybrid ciphertext (`1,088 + 66 = 1,154`).
pub const HYBRID_TRANSPORT_CT_LEN: usize = MLKEM768_CT_LEN + P521_PACKED_LEN; // 1154
/// Byte length of a `ML-KEM-768+P521packed` hybrid shared secret (`32 + 66 = 98`).
pub const HYBRID_TRANSPORT_SS_LEN: usize = MLKEM768_SS_LEN + P521_PACKED_LEN; // 98
/// Deterministic keygen seed length for `ML-KEM-768+P521packed` (`d(32) || z(32) || p521_sk(66)`).
pub const HYBRID_TRANSPORT_KEY_SEED_LEN: usize = 64 + P521_SCALAR_LEN; // 130
/// Deterministic encapsulation seed length for `ML-KEM-768+P521packed` (`m(32) || p521_esk(66)`).
pub const HYBRID_TRANSPORT_ENCAPS_SEED_LEN: usize = 32 + P521_SCALAR_LEN; // 98
/// Byte length of a node's 32-byte `transport_id` tagged hash.
pub const TRANSPORT_ID_LEN: usize = 32;

/// Classical BOLT 8 Act 1/2/3 handshake version byte.
pub const HANDSHAKE_VERSION_CLASSICAL: u8 = 0x00;
/// Hybrid `ML-KEM-768+P521packed` BOLT 8 handshake version byte (draft placeholder `0x01`).
pub const HANDSHAKE_VERSION_PQ_MLKEM768: u8 = 0x01;

/// Hybrid PQ Act 1 length: `version(1) || r(16) || e.pub(1250) || c(16) = 1283`.
pub const PQ_ACT_ONE_LEN: usize = 1 + 16 + HYBRID_TRANSPORT_PK_LEN + 16; // 1283
/// Hybrid PQ Act 2 length: `version(1) || ct(1154) || c(1250 + 16) || t(16) = 2437`.
pub const PQ_ACT_TWO_LEN: usize = 1 + HYBRID_TRANSPORT_CT_LEN + HYBRID_TRANSPORT_PK_LEN + 32; // 2437
/// Hybrid PQ Act 3 length: `version(1) || c1(1154 + 16) || c2(1250 + 16) || t(16) = 2453`.
pub const PQ_ACT_THREE_LEN: usize = 1 + HYBRID_TRANSPORT_CT_LEN + HYBRID_TRANSPORT_PK_LEN + 48; // 2453
/// Hybrid PQ Act 4 length: `version(1) || c(1154 + 16) || t(16) = 1187`.
pub const PQ_ACT_FOUR_LEN: usize = 1 + HYBRID_TRANSPORT_CT_LEN + 32; // 1187

/// Experimental odd TLV type (`>= 65536`, BOLT 1 "it's ok to be odd") carrying
/// a node's 1,250-byte static `ML-KEM-768+P521packed` transport public key inside
/// `UnsignedNodeAnnouncement::excess_data`.
pub const NODE_ANNOUNCEMENT_TLV_PQ_TRANSPORT_PK: u64 = 65537;
/// Backward-compatible alias for [`NODE_ANNOUNCEMENT_TLV_PQ_TRANSPORT_PK`].
pub const NODE_ANNOUNCEMENT_TLV_MLKEM768_PK: u64 = NODE_ANNOUNCEMENT_TLV_PQ_TRANSPORT_PK;

/// Noise protocol name for the mandatory `#3921` suite.
pub const PROTOCOL_NAME: &[u8] = b"Noise_X1X1psk0+mlkem_MLKEM768+P521packed_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"lightning";
const TRANSPORT_ID_TAG: &[u8] = b"lightning/transport_id";
const KEY_ROTATION_INTERVAL: u64 = 1000;

/// Error returned by hybrid PQ BOLT 8 handshake, framing, or TLV operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqTransportError {
	/// Peer did not advertise or support PQ transport under a strict policy.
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
	/// Invalid handshake state transition or call after a terminal error.
	InvalidState(&'static str),
	/// Invalid P-521 scalar or `P521packed` point encoding.
	InvalidP521Encoding,
	/// Invalid ML-KEM-768 encapsulation key or ciphertext encoding.
	InvalidMlKemEncoding,
	/// Poly1305 authentication tag verification or explicit decapsulation failed.
	BadMac,
	/// Responder's Act 2 static public key did not hash to the expected `transport_id`.
	TransportIdMismatch,
	/// Encrypted Lightning message exceeds `LN_MAX_MSG_LEN`.
	MessageTooLarge(usize),
	/// Malformed `node_announcement` TLV stream or invalid PQ transport key TLV payload.
	InvalidTlv(&'static str),
}

/// Handshake transport mode negotiated for a peer connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeVersion {
	/// Classical BOLT 8 (`Noise_XK_secp256k1_ChaChaPoly_SHA256`, version `0x00`).
	Classical,
	/// Hybrid PQ BOLT 8 (`Noise_X1X1psk0+mlkem_MLKEM768+P521packed_ChaChaPoly_SHA256`, version `0x01`).
	HybridMlKem768,
}

/// Operator policy for outbound BOLT 8 P2P transport negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqTransportPolicy {
	/// Require hybrid PQ BOLT 8 transport; refuse to connect to classical-only peers.
	PqStrict,
	/// Prefer hybrid PQ BOLT 8 when the peer's transport id / key is known; optionally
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
/// the remote peer has a known PQ transport id / key.
pub fn select_outbound_transport(
	policy: PqTransportPolicy, peer_has_pq_transport: bool,
) -> Result<HandshakeVersion, PqTransportError> {
	match policy {
		PqTransportPolicy::PqStrict => {
			if peer_has_pq_transport {
				Ok(HandshakeVersion::HybridMlKem768)
			} else {
				Err(PqTransportError::PeerMissingPqTransport)
			}
		},
		PqTransportPolicy::PqPreferred { allow_classical_fallback } => {
			if peer_has_pq_transport {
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

/// Computes the 32-byte BIP 340 tagged hash `transport_id` of a static PQ transport public key:
/// `SHA256(SHA256("lightning/transport_id") || SHA256("lightning/transport_id") || pk)`.
pub fn transport_id_from_pubkey(pk: &[u8]) -> [u8; TRANSPORT_ID_LEN] {
	let tag_hash = Sha256::hash(TRANSPORT_ID_TAG).to_byte_array();
	let mut eng = Sha256::engine();
	eng.input(&tag_hash);
	eng.input(&tag_hash);
	eng.input(pk);
	Sha256::from_engine(eng).to_byte_array()
}

pub(crate) fn p521_scalar_from_seed(seed: &[u8; P521_SCALAR_LEN]) -> Result<P521Scalar, PqTransportError> {
	let mut masked = *seed;
	masked[0] &= 0x01;
	let scalar_opt = P521Scalar::from_bytes(&masked.into());
	if !bool::from(scalar_opt.is_some()) {
		return Err(PqTransportError::InvalidP521Encoding);
	}
	let scalar = scalar_opt.unwrap();
	if scalar == P521Scalar::ZERO {
		return Err(PqTransportError::InvalidP521Encoding);
	}
	Ok(scalar)
}

pub(crate) fn p521_point_from_packed(packed: &[u8; P521_PACKED_LEN]) -> Result<P521Point, PqTransportError> {
	// Bits 6..1 of byte 0 MUST be zero per libp521 / #3921 P521packed.
	if (packed[0] & 0x7e) != 0 {
		return Err(PqTransportError::InvalidP521Encoding);
	}
	let mut sec1 = [0u8; 67];
	sec1[0] = if (packed[0] & 0x80) != 0 { 0x03 } else { 0x02 };
	sec1[1..67].copy_from_slice(packed);
	sec1[1] &= 0x01;
	let pk = p521::PublicKey::from_sec1_bytes(&sec1)
		.map_err(|_| PqTransportError::InvalidP521Encoding)?;
	Ok(pk.to_projective())
}

pub(crate) fn p521_packed_from_point(point: P521Point) -> Result<[u8; P521_PACKED_LEN], PqTransportError> {
	let affine = point.to_affine();
	let pk = p521::PublicKey::from_affine(affine)
		.map_err(|_| PqTransportError::InvalidP521Encoding)?;
	let sec1 = pk.to_sec1_point(true);
	let bytes = sec1.as_bytes();
	if bytes.len() != 67 || (bytes[0] != 0x02 && bytes[0] != 0x03) {
		return Err(PqTransportError::InvalidP521Encoding);
	}
	let mut out = [0u8; P521_PACKED_LEN];
	out.copy_from_slice(&bytes[1..67]);
	if bytes[0] == 0x03 {
		out[0] |= 0x80;
	}
	Ok(out)
}

/// Static hybrid `ML-KEM-768 + P521packed` keypair used exclusively for BOLT 8 P2P transport
/// (kept strictly separate from BOLT 4 PQ Sphinx onion keys per `#3921` ADR-004).
#[derive(Clone)]
pub struct PqTransportKeypair {
	mlkem_ek: ml_kem_768::EncapsKey,
	mlkem_dk: ml_kem_768::DecapsKey,
	p521_sk: P521Scalar,
	p521_pk: [u8; P521_PACKED_LEN],
}

impl PqTransportKeypair {
	/// Deterministically derives a `ML-KEM-768 + P521packed` transport keypair from a
	/// 32-byte secret seed via domain-separated SHAKE-256 so the node's static transport
	/// key and `transport_id` are reproducible across restores.
	pub fn derive_from_seed(seed: &[u8; 32]) -> Self {
		let mut counter = 0u32;
		loop {
			let mut xof = Shake256::default();
			xof.update(b"lightning-pq-bolt8-mlkem768-p521packed-v1");
			xof.update(&counter.to_be_bytes());
			xof.update(seed);
			let mut raw = [0u8; HYBRID_TRANSPORT_KEY_SEED_LEN];
			xof.finalize_xof().read(&mut raw);
			if let Ok(kp) = Self::from_key_seed(&raw) {
				return kp;
			}
			counter = counter.wrapping_add(1);
		}
	}

	/// Constructs a `ML-KEM-768 + P521packed` keypair directly from a 130-byte seed
	/// (`d(32) || z(32) || p521_sk(66)`), matching `Roasbeef/pq-bolt-noise` `DeriveKeyPair`.
	pub fn from_key_seed(seed: &[u8; HYBRID_TRANSPORT_KEY_SEED_LEN]) -> Result<Self, PqTransportError> {
		let d: [u8; 32] = seed[0..32].try_into().expect("slice length checked");
		let z: [u8; 32] = seed[32..64].try_into().expect("slice length checked");
		let p521_seed: [u8; P521_SCALAR_LEN] = seed[64..130].try_into().expect("slice length checked");

		let p521_sk = p521_scalar_from_seed(&p521_seed)?;
		let p521_pk = p521_packed_from_point(P521Point::GENERATOR * p521_sk)?;
		let (mlkem_ek, mlkem_dk) = ml_kem_768::KG::keygen_from_seed(d, z);
		Ok(Self { mlkem_ek, mlkem_dk, p521_sk, p521_pk })
	}

	/// Returns the 1,250-byte serialized hybrid public key (`mlkem_ek(1184) || p521_packed(66)`).
	pub fn public_key_bytes(&self) -> [u8; HYBRID_TRANSPORT_PK_LEN] {
		let mut out = [0u8; HYBRID_TRANSPORT_PK_LEN];
		out[..MLKEM768_EK_LEN].copy_from_slice(&self.mlkem_ek.clone().into_bytes());
		out[MLKEM768_EK_LEN..].copy_from_slice(&self.p521_pk);
		out
	}

	/// Returns the 1,184-byte ML-KEM-768 encapsulation key half.
	pub fn mlkem_encapsulation_key_bytes(&self) -> [u8; MLKEM768_EK_LEN] {
		self.mlkem_ek.clone().into_bytes()
	}

	/// Returns the 66-byte `P521packed` public key half.
	pub fn p521_public_key_bytes(&self) -> [u8; P521_PACKED_LEN] {
		self.p521_pk
	}

	/// Returns the 32-byte `transport_id` tagged hash of [`Self::public_key_bytes`].
	pub fn transport_id(&self) -> [u8; TRANSPORT_ID_LEN] {
		transport_id_from_pubkey(&self.public_key_bytes())
	}

	/// Decapsulates a 1,154-byte `ML-KEM-768 + P521packed` ciphertext into a 98-byte
	/// concatenated shared secret (`mlkem_ss(32) || p521_ecdh_packed(66)`).
	pub fn decapsulate(
		&self, ct_bytes: &[u8; HYBRID_TRANSPORT_CT_LEN],
	) -> Result<[u8; HYBRID_TRANSPORT_SS_LEN], PqTransportError> {
		let mlkem_ct_bytes: [u8; MLKEM768_CT_LEN] =
			ct_bytes[..MLKEM768_CT_LEN].try_into().expect("slice length checked");
		let p521_epk_bytes: [u8; P521_PACKED_LEN] =
			ct_bytes[MLKEM768_CT_LEN..].try_into().expect("slice length checked");

		let epk = p521_point_from_packed(&p521_epk_bytes).map_err(|_| PqTransportError::BadMac)?;
		let dh_packed = p521_packed_from_point(epk * self.p521_sk)
			.map_err(|_| PqTransportError::BadMac)?;

		let mlkem_ct = ml_kem_768::CipherText::try_from_bytes(mlkem_ct_bytes)
			.map_err(|_| PqTransportError::BadMac)?;
		let mlkem_ss = self
			.mlkem_dk
			.try_decaps(&mlkem_ct)
			.map_err(|_| PqTransportError::BadMac)?
			.into_bytes();

		let mut out = [0u8; HYBRID_TRANSPORT_SS_LEN];
		out[..MLKEM768_SS_LEN].copy_from_slice(&mlkem_ss);
		out[MLKEM768_SS_LEN..].copy_from_slice(&dh_packed);
		Ok(out)
	}
}

/// Validates a 1,184-byte ML-KEM-768 encapsulation key encoding per FIPS 203.
pub fn validate_mlkem768_ek(ek_bytes: &[u8; MLKEM768_EK_LEN]) -> Result<(), PqTransportError> {
	ml_kem_768::EncapsKey::try_from_bytes(*ek_bytes)
		.map(|_| ())
		.map_err(|_| PqTransportError::InvalidMlKemEncoding)
}

/// Validates a 1,250-byte `ML-KEM-768 + P521packed` hybrid transport public key.
pub fn validate_hybrid_transport_pk(
	pk_bytes: &[u8; HYBRID_TRANSPORT_PK_LEN],
) -> Result<(), PqTransportError> {
	let ek: [u8; MLKEM768_EK_LEN] =
		pk_bytes[..MLKEM768_EK_LEN].try_into().expect("slice length checked");
	let p521_pk: [u8; P521_PACKED_LEN] =
		pk_bytes[MLKEM768_EK_LEN..].try_into().expect("slice length checked");
	validate_mlkem768_ek(&ek)?;
	p521_point_from_packed(&p521_pk)?;
	Ok(())
}

/// Encapsulates a 32-byte shared secret to a bare ML-KEM-768 encapsulation key using 32 random bytes `m`.
pub fn encapsulate_mlkem768(
	ek_bytes: &[u8; MLKEM768_EK_LEN], m: &[u8; 32],
) -> Result<([u8; 32], [u8; MLKEM768_CT_LEN]), PqTransportError> {
	let ek = ml_kem_768::EncapsKey::try_from_bytes(*ek_bytes)
		.map_err(|_| PqTransportError::InvalidMlKemEncoding)?;
	let (ss, ct) = ek.encaps_from_seed(m);
	Ok((ss.into_bytes(), ct.into_bytes()))
}

/// Encapsulates a 98-byte shared secret and 1,154-byte ciphertext to a 1,250-byte
/// `ML-KEM-768 + P521packed` public key using 98 bytes of randomness `m(32) || p521_esk(66)`.
pub fn encapsulate_hybrid_transport(
	pk_bytes: &[u8; HYBRID_TRANSPORT_PK_LEN], seed: &[u8; HYBRID_TRANSPORT_ENCAPS_SEED_LEN],
) -> Result<([u8; HYBRID_TRANSPORT_SS_LEN], [u8; HYBRID_TRANSPORT_CT_LEN]), PqTransportError> {
	let ek_bytes: [u8; MLKEM768_EK_LEN] =
		pk_bytes[..MLKEM768_EK_LEN].try_into().expect("slice length checked");
	let p521_pk_bytes: [u8; P521_PACKED_LEN] =
		pk_bytes[MLKEM768_EK_LEN..].try_into().expect("slice length checked");
	let m: [u8; 32] = seed[..32].try_into().expect("slice length checked");
	let p521_esk_bytes: [u8; P521_SCALAR_LEN] = seed[32..98].try_into().expect("slice length checked");

	let peer_p521 = p521_point_from_packed(&p521_pk_bytes)?;
	let esk = p521_scalar_from_seed(&p521_esk_bytes)?;
	let epk_packed = p521_packed_from_point(P521Point::GENERATOR * esk)?;
	let dh_packed = p521_packed_from_point(peer_p521 * esk)?;

	let (mlkem_ss, mlkem_ct) = encapsulate_mlkem768(&ek_bytes, &m)?;

	let mut ss = [0u8; HYBRID_TRANSPORT_SS_LEN];
	ss[..MLKEM768_SS_LEN].copy_from_slice(&mlkem_ss);
	ss[MLKEM768_SS_LEN..].copy_from_slice(&dh_packed);

	let mut ct = [0u8; HYBRID_TRANSPORT_CT_LEN];
	ct[..MLKEM768_CT_LEN].copy_from_slice(&mlkem_ct);
	ct[MLKEM768_CT_LEN..].copy_from_slice(&epk_packed);
	Ok((ss, ct))
}

fn hkdf3(salt: &[u8], ikm: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
	let mut prk_eng = HmacEngine::<Sha256>::new(salt);
	prk_eng.input(ikm);
	let prk = Hmac::from_engine(prk_eng).to_byte_array();

	let mut h1 = HmacEngine::<Sha256>::new(&prk);
	h1.input(&[1u8]);
	let t1 = Hmac::from_engine(h1).to_byte_array();

	let mut h2 = HmacEngine::<Sha256>::new(&prk);
	h2.input(&t1);
	h2.input(&[2u8]);
	let t2 = Hmac::from_engine(h2).to_byte_array();

	let mut h3 = HmacEngine::<Sha256>::new(&prk);
	h3.input(&t2);
	h3.input(&[3u8]);
	let t3 = Hmac::from_engine(h3).to_byte_array();

	(t1, t2, t3)
}

fn initial_ck_and_h() -> ([u8; 32], [u8; 32]) {
	let ck = Sha256::hash(PROTOCOL_NAME).to_byte_array();
	let mut h_eng = Sha256::engine();
	h_eng.input(&ck);
	h_eng.input(PROLOGUE);
	let h = Sha256::from_engine(h_eng).to_byte_array();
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

fn aead_decrypt(
	key: &[u8; 32], n: u64, ad: &[u8], ciphertext: &[u8],
) -> Result<Vec<u8>, PqTransportError> {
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
		our_static: PqTransportKeypair,
		their_transport_id: [u8; TRANSPORT_ID_LEN],
		ck: [u8; 32],
		h: [u8; 32],
	},
	OutboundPostActOne {
		our_static: PqTransportKeypair,
		their_transport_id: [u8; TRANSPORT_ID_LEN],
		our_ephemeral: PqTransportKeypair,
		ck: [u8; 32],
		h: [u8; 32],
	},
	OutboundPostActThree {
		our_static: PqTransportKeypair,
		their_static_pk: [u8; HYBRID_TRANSPORT_PK_LEN],
		temp_k3: [u8; 32],
		ck: [u8; 32],
		h: [u8; 32],
	},
	InboundPreActOne {
		our_static: PqTransportKeypair,
		our_transport_id: [u8; TRANSPORT_ID_LEN],
		ck: [u8; 32],
		h: [u8; 32],
	},
	InboundPostActTwo {
		our_static: PqTransportKeypair,
		temp_k2: [u8; 32],
		ck: [u8; 32],
		h: [u8; 32],
	},
	Finished {
		their_static_pk: [u8; HYBRID_TRANSPORT_PK_LEN],
		peer_authenticated: bool,
		sk: [u8; 32],
		sn: u64,
		sck: [u8; 32],
		rk: [u8; 32],
		rn: u64,
		rck: [u8; 32],
	},
	Failed,
}

/// 4-act hybrid `ML-KEM-768 + P521packed` BOLT 8 peer channel encryptor
/// (`Noise_X1X1psk0+mlkem_MLKEM768+P521packed_ChaChaPoly_SHA256`, Delving #3921).
pub struct PqPeerChannelEncryptor {
	state: PqNoiseState,
}

impl PqPeerChannelEncryptor {
	/// Starts an outbound `#3921` handshake using `our_static` and the responder's 32-byte
	/// `their_transport_id` (`H_tag("lightning/transport_id", responder_static_pk)`).
	pub fn new_outbound(
		our_static: PqTransportKeypair, their_transport_id: [u8; TRANSPORT_ID_LEN],
	) -> Result<Self, PqTransportError> {
		let (ck, h) = initial_ck_and_h();
		Ok(Self {
			state: PqNoiseState::OutboundPreActOne { our_static, their_transport_id, ck, h },
		})
	}

	/// Starts an inbound `#3921` handshake using `our_static`.
	pub fn new_inbound(our_static: PqTransportKeypair) -> Result<Self, PqTransportError> {
		let our_transport_id = our_static.transport_id();
		let (ck, h) = initial_ck_and_h();
		Ok(Self {
			state: PqNoiseState::InboundPreActOne { our_static, our_transport_id, ck, h },
		})
	}

	/// Returns true when the 4-act handshake is complete and transport encryption is active.
	pub fn is_ready_for_encryption(&self) -> bool {
		matches!(self.state, PqNoiseState::Finished { .. })
	}

	/// Returns true once the peer has proven possession of its static hybrid KEM private key
	/// (after Act 4 on the initiator; after decrypting the first transport length header on the
	/// responder).
	pub fn is_peer_authenticated(&self) -> bool {
		matches!(self.state, PqNoiseState::Finished { peer_authenticated: true, .. })
	}

	/// Returns the authenticated peer's 1,250-byte static hybrid public key, or `None` before
	/// authentication completes.
	pub fn remote_static_pubkey(&self) -> Option<&[u8; HYBRID_TRANSPORT_PK_LEN]> {
		match &self.state {
			PqNoiseState::Finished { their_static_pk, peer_authenticated: true, .. } => {
				Some(their_static_pk)
			},
			_ => None,
		}
	}

	/// Returns the claimed (or authenticated) remote peer's 32-byte `transport_id` once known
	/// (after Act 3 on the responder, or after Act 4 on the initiator).
	pub fn remote_transport_id(&self) -> Option<[u8; TRANSPORT_ID_LEN]> {
		match &self.state {
			PqNoiseState::Finished { their_static_pk, .. } => {
				Some(transport_id_from_pubkey(their_static_pk))
			},
			PqNoiseState::OutboundPostActThree { their_static_pk, .. } => {
				Some(transport_id_from_pubkey(their_static_pk))
			},
			_ => None,
		}
	}

	/// Returns `(ck, h)` during an in-progress handshake (used to verify `#3921` test vectors).
	#[cfg(test)]
	pub(crate) fn handshake_ck_and_h(&self) -> Option<([u8; 32], [u8; 32])> {
		match &self.state {
			PqNoiseState::OutboundPreActOne { ck, h, .. }
			| PqNoiseState::OutboundPostActOne { ck, h, .. }
			| PqNoiseState::OutboundPostActThree { ck, h, .. }
			| PqNoiseState::InboundPreActOne { ck, h, .. }
			| PqNoiseState::InboundPostActTwo { ck, h, .. } => Some((*ck, *h)),
			_ => None,
		}
	}

	pub(crate) fn next_noise_step(&self) -> crate::ln::peer_channel_encryptor::NextNoiseStep {
		use crate::ln::peer_channel_encryptor::NextNoiseStep;
		match self.state {
			PqNoiseState::OutboundPreActOne { .. } | PqNoiseState::InboundPreActOne { .. } => {
				NextNoiseStep::ActOne
			},
			PqNoiseState::OutboundPostActOne { .. } => NextNoiseStep::ActTwo,
			PqNoiseState::InboundPostActTwo { .. } => NextNoiseStep::ActThree,
			PqNoiseState::OutboundPostActThree { .. } => NextNoiseStep::ActFour,
			PqNoiseState::Finished { .. } | PqNoiseState::Failed => NextNoiseStep::NoiseComplete,
		}
	}

	pub(crate) fn finished_transport_keys(&self) -> Option<([u8; 32], [u8; 32], [u8; 32])> {
		match self.state {
			PqNoiseState::Finished { sk, rk, sck, .. } => Some((sk, rk, sck)),
			_ => None,
		}
	}

	/// Initiator Act 1 (`-> psk, r, e`, 1,283 bytes):
	/// `version(1) || r(16) || e.pub(1250) || c(16)`.
	pub fn get_act_one(
		&mut self, nonce_r: [u8; 16], eph_key_seed: &[u8; HYBRID_TRANSPORT_KEY_SEED_LEN],
	) -> Result<Vec<u8>, PqTransportError> {
		let state = core::mem::replace(&mut self.state, PqNoiseState::Failed);
		let (our_static, their_transport_id, mut ck, mut h) = match state {
			PqNoiseState::OutboundPreActOne { our_static, their_transport_id, ck, h } => {
				(our_static, their_transport_id, ck, h)
			},
			_ => return Err(PqTransportError::InvalidState("expected OutboundPreActOne")),
		};

		let (new_ck, temp_h, _temp_k0) = hkdf3(&ck, &their_transport_id);
		ck = new_ck;
		mix_hash(&mut h, &temp_h);

		mix_hash(&mut h, &nonce_r);
		let (new_ck, temp_k1) = hkdf_extract_expand_twice(&ck, &nonce_r);
		ck = new_ck;

		let our_ephemeral = PqTransportKeypair::from_key_seed(eph_key_seed)?;
		let e_pub = our_ephemeral.public_key_bytes();
		mix_hash(&mut h, &e_pub);

		let c = aead_encrypt(&temp_k1, 0, &h, &[]);
		mix_hash(&mut h, &c);

		let mut out = Vec::with_capacity(PQ_ACT_ONE_LEN);
		out.push(HANDSHAKE_VERSION_PQ_MLKEM768);
		out.extend_from_slice(&nonce_r);
		out.extend_from_slice(&e_pub);
		out.extend_from_slice(&c);
		debug_assert_eq!(out.len(), PQ_ACT_ONE_LEN);

		self.state = PqNoiseState::OutboundPostActOne {
			our_static,
			their_transport_id,
			our_ephemeral,
			ck,
			h,
		};
		Ok(out)
	}

	/// Responder processes Act 1 (1,283 bytes) and produces Act 2 (`<- ekem, s`, 2,437 bytes):
	/// `version(1) || ct(1154) || c(1266) || t(16)`.
	///
	/// Strictly validates the Act 1 tag before parsing `re` and aborts silently on wrong
	/// `transport_id` or tampered bytes.
	pub fn process_act_one_and_get_act_two(
		&mut self, act_one: &[u8], act2_encaps_seed: &[u8; HYBRID_TRANSPORT_ENCAPS_SEED_LEN],
	) -> Result<Vec<u8>, PqTransportError> {
		let state = core::mem::replace(&mut self.state, PqNoiseState::Failed);
		let (our_static, our_transport_id, mut ck, mut h) = match state {
			PqNoiseState::InboundPreActOne { our_static, our_transport_id, ck, h } => {
				(our_static, our_transport_id, ck, h)
			},
			_ => return Err(PqTransportError::InvalidState("expected InboundPreActOne")),
		};

		if act_one.len() != PQ_ACT_ONE_LEN {
			return Err(PqTransportError::InvalidLength {
				expected: PQ_ACT_ONE_LEN,
				got: act_one.len(),
			});
		}
		if act_one[0] != HANDSHAKE_VERSION_PQ_MLKEM768 {
			return Err(PqTransportError::UnsupportedVersion(act_one[0]));
		}

		let r = &act_one[1..17];
		let re_bytes: [u8; HYBRID_TRANSPORT_PK_LEN] =
			act_one[17..17 + HYBRID_TRANSPORT_PK_LEN].try_into().expect("slice length checked");
		let c_tag = &act_one[PQ_ACT_ONE_LEN - 16..];

		let (new_ck, temp_h, _temp_k0) = hkdf3(&ck, &our_transport_id);
		ck = new_ck;
		mix_hash(&mut h, &temp_h);

		mix_hash(&mut h, r);
		let (new_ck, temp_k1) = hkdf_extract_expand_twice(&ck, r);
		ck = new_ck;

		mix_hash(&mut h, &re_bytes);
		let _ = aead_decrypt(&temp_k1, 0, &h, c_tag)?;
		mix_hash(&mut h, c_tag);

		// Parse `re` ONLY after verifying the Act 1 tag per #3921 Act One step 8.
		validate_hybrid_transport_pk(&re_bytes)?;

		// Act Two: <- ekem, s
		let (ss, ct) = encapsulate_hybrid_transport(&re_bytes, act2_encaps_seed)?;
		mix_hash(&mut h, &ct);
		let (new_ck, temp_k2) = hkdf_extract_expand_twice(&ck, &ss);
		ck = new_ck;

		let our_pub = our_static.public_key_bytes();
		let c = aead_encrypt(&temp_k2, 0, &h, &our_pub);
		mix_hash(&mut h, &c);

		let t = aead_encrypt(&temp_k2, 1, &h, &[]);
		mix_hash(&mut h, &t);

		let mut out = Vec::with_capacity(PQ_ACT_TWO_LEN);
		out.push(HANDSHAKE_VERSION_PQ_MLKEM768);
		out.extend_from_slice(&ct);
		out.extend_from_slice(&c);
		out.extend_from_slice(&t);
		debug_assert_eq!(out.len(), PQ_ACT_TWO_LEN);

		self.state = PqNoiseState::InboundPostActTwo { our_static, temp_k2, ck, h };
		Ok(out)
	}

	/// Initiator processes Act 2 (2,437 bytes), checks `transport_id(rs) == expected_id`,
	/// and produces Act 3 (`-> skem, s`, 2,453 bytes):
	/// `version(1) || c1(1170) || c2(1266) || t(16)`.
	pub fn process_act_two_and_get_act_three(
		&mut self, act_two: &[u8], act3_encaps_seed: &[u8; HYBRID_TRANSPORT_ENCAPS_SEED_LEN],
	) -> Result<Vec<u8>, PqTransportError> {
		let state = core::mem::replace(&mut self.state, PqNoiseState::Failed);
		let (our_static, their_transport_id, our_ephemeral, mut ck, mut h) = match state {
			PqNoiseState::OutboundPostActOne {
				our_static,
				their_transport_id,
				our_ephemeral,
				ck,
				h,
			} => (our_static, their_transport_id, our_ephemeral, ck, h),
			_ => return Err(PqTransportError::InvalidState("expected OutboundPostActOne")),
		};

		if act_two.len() != PQ_ACT_TWO_LEN {
			return Err(PqTransportError::InvalidLength {
				expected: PQ_ACT_TWO_LEN,
				got: act_two.len(),
			});
		}
		if act_two[0] != HANDSHAKE_VERSION_PQ_MLKEM768 {
			return Err(PqTransportError::UnsupportedVersion(act_two[0]));
		}

		let ct_end = 1 + HYBRID_TRANSPORT_CT_LEN;
		let c_end = ct_end + HYBRID_TRANSPORT_PK_LEN + 16;
		let ct_bytes: [u8; HYBRID_TRANSPORT_CT_LEN] =
			act_two[1..ct_end].try_into().expect("slice length checked");
		let c = &act_two[ct_end..c_end];
		let t = &act_two[c_end..];

		mix_hash(&mut h, &ct_bytes);
		let ss = our_ephemeral.decapsulate(&ct_bytes)?;
		drop(our_ephemeral);

		let (new_ck, temp_k2) = hkdf_extract_expand_twice(&ck, &ss);
		ck = new_ck;

		let rs_vec = aead_decrypt(&temp_k2, 0, &h, c)?;
		mix_hash(&mut h, c);
		let _ = aead_decrypt(&temp_k2, 1, &h, t)?;
		mix_hash(&mut h, t);

		let rs: [u8; HYBRID_TRANSPORT_PK_LEN] =
			rs_vec.try_into().map_err(|_| PqTransportError::BadMac)?;

		// Mandatory pre-Act-3 check (#3921 Act Two step 11): verify responder's static key
		// matches the transport_id we dialed BEFORE encrypting our own static key.
		if transport_id_from_pubkey(&rs) != their_transport_id {
			return Err(PqTransportError::TransportIdMismatch);
		}
		validate_hybrid_transport_pk(&rs)?;

		// Act Three: -> skem, s
		let (ss3, ct3) = encapsulate_hybrid_transport(&rs, act3_encaps_seed)?;
		let c1 = aead_encrypt(&temp_k2, 2, &h, &ct3);
		mix_hash(&mut h, &c1);

		let (new_ck, temp_k3) = hkdf_extract_expand_twice(&ck, &ss3);
		ck = new_ck;

		let our_pub = our_static.public_key_bytes();
		let c2 = aead_encrypt(&temp_k3, 0, &h, &our_pub);
		mix_hash(&mut h, &c2);

		let t3 = aead_encrypt(&temp_k3, 1, &h, &[]);
		mix_hash(&mut h, &t3);

		let mut out = Vec::with_capacity(PQ_ACT_THREE_LEN);
		out.push(HANDSHAKE_VERSION_PQ_MLKEM768);
		out.extend_from_slice(&c1);
		out.extend_from_slice(&c2);
		out.extend_from_slice(&t3);
		debug_assert_eq!(out.len(), PQ_ACT_THREE_LEN);

		self.state = PqNoiseState::OutboundPostActThree {
			our_static,
			their_static_pk: rs,
			temp_k3,
			ck,
			h,
		};
		Ok(out)
	}

	/// Responder processes Act 3 (2,453 bytes), produces Act 4 (`<- skem`, 1,187 bytes),
	/// and splits transport keys `(rk, sk)`.
	///
	/// Per `#3921`, the initiator is NOT yet authenticated until the responder successfully
	/// decrypts the length header of the initiator's first transport message (`init`).
	pub fn process_act_three_and_get_act_four(
		&mut self, act_three: &[u8], act4_encaps_seed: &[u8; HYBRID_TRANSPORT_ENCAPS_SEED_LEN],
	) -> Result<(Vec<u8>, [u8; HYBRID_TRANSPORT_PK_LEN]), PqTransportError> {
		let state = core::mem::replace(&mut self.state, PqNoiseState::Failed);
		let (our_static, temp_k2, mut ck, mut h) = match state {
			PqNoiseState::InboundPostActTwo { our_static, temp_k2, ck, h } => {
				(our_static, temp_k2, ck, h)
			},
			_ => return Err(PqTransportError::InvalidState("expected InboundPostActTwo")),
		};

		if act_three.len() != PQ_ACT_THREE_LEN {
			return Err(PqTransportError::InvalidLength {
				expected: PQ_ACT_THREE_LEN,
				got: act_three.len(),
			});
		}
		if act_three[0] != HANDSHAKE_VERSION_PQ_MLKEM768 {
			return Err(PqTransportError::UnsupportedVersion(act_three[0]));
		}

		let c1_end = 1 + HYBRID_TRANSPORT_CT_LEN + 16;
		let c2_end = c1_end + HYBRID_TRANSPORT_PK_LEN + 16;
		let c1 = &act_three[1..c1_end];
		let c2 = &act_three[c1_end..c2_end];
		let t3 = &act_three[c2_end..];

		let ct3_vec = aead_decrypt(&temp_k2, 2, &h, c1)?;
		mix_hash(&mut h, c1);
		let ct3: [u8; HYBRID_TRANSPORT_CT_LEN] =
			ct3_vec.try_into().map_err(|_| PqTransportError::BadMac)?;
		let ss3 = our_static.decapsulate(&ct3)?;

		let (new_ck, temp_k3) = hkdf_extract_expand_twice(&ck, &ss3);
		ck = new_ck;

		let rs_vec = aead_decrypt(&temp_k3, 0, &h, c2)?;
		mix_hash(&mut h, c2);
		let _ = aead_decrypt(&temp_k3, 1, &h, t3)?;
		mix_hash(&mut h, t3);

		let rs: [u8; HYBRID_TRANSPORT_PK_LEN] =
			rs_vec.try_into().map_err(|_| PqTransportError::BadMac)?;
		validate_hybrid_transport_pk(&rs)?;

		// Act Four: <- skem
		let (ss4, ct4) = encapsulate_hybrid_transport(&rs, act4_encaps_seed)?;
		let c4 = aead_encrypt(&temp_k3, 2, &h, &ct4);
		mix_hash(&mut h, &c4);

		let (new_ck, temp_k4) = hkdf_extract_expand_twice(&ck, &ss4);
		ck = new_ck;

		let t4 = aead_encrypt(&temp_k4, 0, &h, &[]);
		mix_hash(&mut h, &t4);

		let mut out = Vec::with_capacity(PQ_ACT_FOUR_LEN);
		out.push(HANDSHAKE_VERSION_PQ_MLKEM768);
		out.extend_from_slice(&c4);
		out.extend_from_slice(&t4);
		debug_assert_eq!(out.len(), PQ_ACT_FOUR_LEN);

		let (rk, sk) = hkdf_extract_expand_twice(&ck, &[]);
		self.state = PqNoiseState::Finished {
			their_static_pk: rs,
			peer_authenticated: false,
			sk,
			sn: 0,
			sck: ck,
			rk,
			rn: 0,
			rck: ck,
		};
		Ok((out, rs))
	}

	/// Initiator processes Act 4 (1,187 bytes), authenticating the responder and splitting
	/// transport keys `(sk, rk)`.
	pub fn process_act_four(
		&mut self, act_four: &[u8],
	) -> Result<[u8; HYBRID_TRANSPORT_PK_LEN], PqTransportError> {
		let state = core::mem::replace(&mut self.state, PqNoiseState::Failed);
		let (our_static, their_static_pk, temp_k3, mut ck, mut h) = match state {
			PqNoiseState::OutboundPostActThree {
				our_static,
				their_static_pk,
				temp_k3,
				ck,
				h,
			} => (our_static, their_static_pk, temp_k3, ck, h),
			_ => return Err(PqTransportError::InvalidState("expected OutboundPostActThree")),
		};

		if act_four.len() != PQ_ACT_FOUR_LEN {
			return Err(PqTransportError::InvalidLength {
				expected: PQ_ACT_FOUR_LEN,
				got: act_four.len(),
			});
		}
		if act_four[0] != HANDSHAKE_VERSION_PQ_MLKEM768 {
			return Err(PqTransportError::UnsupportedVersion(act_four[0]));
		}

		let c_end = 1 + HYBRID_TRANSPORT_CT_LEN + 16;
		let c = &act_four[1..c_end];
		let t = &act_four[c_end..];

		let ct4_vec = aead_decrypt(&temp_k3, 2, &h, c)?;
		mix_hash(&mut h, c);
		let ct4: [u8; HYBRID_TRANSPORT_CT_LEN] =
			ct4_vec.try_into().map_err(|_| PqTransportError::BadMac)?;
		let ss4 = our_static.decapsulate(&ct4)?;

		let (new_ck, temp_k4) = hkdf_extract_expand_twice(&ck, &ss4);
		ck = new_ck;

		let _ = aead_decrypt(&temp_k4, 0, &h, t)?;
		mix_hash(&mut h, t);

		let (sk, rk) = hkdf_extract_expand_twice(&ck, &[]);
		self.state = PqNoiseState::Finished {
			their_static_pk,
			peer_authenticated: true,
			sk,
			sn: 0,
			sck: ck,
			rk,
			rn: 0,
			rck: ck,
		};
		Ok(their_static_pk)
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

	/// Decrypts an 18-byte BOLT 8 encrypted length prefix. On the responder side, a valid
	/// first header proves the initiator decapsulated Act 4 and marks the peer authenticated.
	pub fn decrypt_length_header(&mut self, header: &[u8; 18]) -> Result<u16, PqTransportError> {
		let (peer_authenticated, rk, rn, rck) = match &mut self.state {
			PqNoiseState::Finished { peer_authenticated, rk, rn, rck, .. } => {
				(peer_authenticated, rk, rn, rck)
			},
			_ => return Err(PqTransportError::InvalidState("handshake not finished")),
		};
		let plain = match aead_decrypt(rk, *rn, &[], header) {
			Ok(p) => p,
			Err(e) => {
				self.state = PqNoiseState::Failed;
				return Err(e);
			},
		};
		*peer_authenticated = true;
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
	pub fn decrypt_message_body(
		&mut self, body_with_mac: &[u8],
	) -> Result<Vec<u8>, PqTransportError> {
		let (rk, rn, rck) = match &mut self.state {
			PqNoiseState::Finished { rk, rn, rck, .. } => (rk, rn, rck),
			_ => return Err(PqTransportError::InvalidState("handshake not finished")),
		};
		let plain = match aead_decrypt(rk, *rn, &[], body_with_mac) {
			Ok(p) => p,
			Err(e) => {
				self.state = PqNoiseState::Failed;
				return Err(e);
			},
		};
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

/// Encodes a validated 1,250-byte `ML-KEM-768 + P521packed` static transport public key as a
/// BOLT 1 canonical TLV record (`type = 65537`, `len = 1250`) suitable for
/// `UnsignedNodeAnnouncement::excess_data`.
pub fn encode_pq_transport_node_tlv(
	pk_bytes: &[u8; HYBRID_TRANSPORT_PK_LEN],
) -> Result<Vec<u8>, PqTransportError> {
	validate_hybrid_transport_pk(pk_bytes)?;
	let mut buf = Vec::with_capacity(8 + HYBRID_TRANSPORT_PK_LEN);
	BigSize(NODE_ANNOUNCEMENT_TLV_PQ_TRANSPORT_PK)
		.write(&mut buf)
		.map_err(|_| PqTransportError::InvalidTlv("failed to write TLV type"))?;
	BigSize(HYBRID_TRANSPORT_PK_LEN as u64)
		.write(&mut buf)
		.map_err(|_| PqTransportError::InvalidTlv("failed to write TLV length"))?;
	buf.extend_from_slice(pk_bytes);
	Ok(buf)
}

/// Decodes and validates an optional 1,250-byte `ML-KEM-768 + P521packed` transport key TLV
/// (`type = 65537`) from a `node_announcement` `excess_data` TLV stream.
pub fn decode_pq_transport_node_tlv(
	excess_data: &[u8],
) -> Result<Option<[u8; HYBRID_TRANSPORT_PK_LEN]>, PqTransportError> {
	let mut cursor = crate::io::Cursor::new(excess_data);
	let mut prev_type: Option<u64> = None;
	let mut found: Option<[u8; HYBRID_TRANSPORT_PK_LEN]> = None;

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

		if tlv_type == NODE_ANNOUNCEMENT_TLV_PQ_TRANSPORT_PK {
			let pk: [u8; HYBRID_TRANSPORT_PK_LEN] = val
				.try_into()
				.map_err(|_| PqTransportError::InvalidTlv("PQ transport TLV must be 1250 bytes"))?;
			validate_hybrid_transport_pk(&pk)?;
			found = Some(pk);
		} else if tlv_type % 2 == 0 {
			return Err(PqTransportError::InvalidTlv("unknown even TLV type"));
		}
	}

	Ok(found)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn det_seed<const N: usize>(tag: &[u8]) -> [u8; N] {
		let mut xof = Shake256::default();
		xof.update(tag);
		let mut out = [0u8; N];
		xof.finalize_xof().read(&mut out);
		out
	}

	#[test]
	fn full_4act_hybrid_pq_handshake_and_key_rotation() {
		let init_kp = PqTransportKeypair::derive_from_seed(&[0x11; 32]);
		let resp_kp = PqTransportKeypair::derive_from_seed(&[0x22; 32]);
		let resp_tid = resp_kp.transport_id();

		let mut initiator = PqPeerChannelEncryptor::new_outbound(init_kp.clone(), resp_tid).unwrap();
		let mut responder = PqPeerChannelEncryptor::new_inbound(resp_kp.clone()).unwrap();

		let act1 = initiator
			.get_act_one([0x33; 16], &det_seed::<HYBRID_TRANSPORT_KEY_SEED_LEN>(b"eph"))
			.unwrap();
		assert_eq!(act1.len(), PQ_ACT_ONE_LEN);
		assert_eq!(detect_inbound_handshake_version(act1[0]), Ok(HandshakeVersion::HybridMlKem768));

		let act2 = responder
			.process_act_one_and_get_act_two(
				&act1,
				&det_seed::<HYBRID_TRANSPORT_ENCAPS_SEED_LEN>(b"act2"),
			)
			.unwrap();
		assert_eq!(act2.len(), PQ_ACT_TWO_LEN);

		let act3 = initiator
			.process_act_two_and_get_act_three(
				&act2,
				&det_seed::<HYBRID_TRANSPORT_ENCAPS_SEED_LEN>(b"act3"),
			)
			.unwrap();
		assert_eq!(act3.len(), PQ_ACT_THREE_LEN);

		let (act4, claimed_init_pk) = responder
			.process_act_three_and_get_act_four(
				&act3,
				&det_seed::<HYBRID_TRANSPORT_ENCAPS_SEED_LEN>(b"act4"),
			)
			.unwrap();
		assert_eq!(act4.len(), PQ_ACT_FOUR_LEN);
		assert_eq!(claimed_init_pk, init_kp.public_key_bytes());
		// Responder MUST NOT consider initiator authenticated before first transport message!
		assert!(responder.is_ready_for_encryption());
		assert!(!responder.is_peer_authenticated());
		assert!(responder.remote_static_pubkey().is_none());

		let authed_resp_pk = initiator.process_act_four(&act4).unwrap();
		assert_eq!(authed_resp_pk, resp_kp.public_key_bytes());
		assert!(initiator.is_peer_authenticated());
		assert_eq!(initiator.remote_static_pubkey(), Some(&resp_kp.public_key_bytes()));

		// Responder may send init in same flight as Act 4.
		let resp_first = responder.encrypt_message(b"responder init").unwrap();
		assert_eq!(initiator.decrypt_message(&resp_first).unwrap(), b"responder init");

		// Initiator's first transport message authenticates the initiator on the responder.
		let init_first = initiator.encrypt_message(b"initiator init").unwrap();
		assert_eq!(responder.decrypt_message(&init_first).unwrap(), b"initiator init");
		assert!(responder.is_peer_authenticated());
		assert_eq!(responder.remote_static_pubkey(), Some(&init_kp.public_key_bytes()));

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
	fn wrong_transport_id_fails_act1_silently_and_mitm_key_fails_act2() {
		let init_kp = PqTransportKeypair::derive_from_seed(&[0x11; 32]);
		let resp_kp = PqTransportKeypair::derive_from_seed(&[0x22; 32]);
		let wrong_kp = PqTransportKeypair::derive_from_seed(&[0x99; 32]);

		// Wrong transport_id fails Act 1 tag verification (identity hiding).
		let mut init1 =
			PqPeerChannelEncryptor::new_outbound(init_kp.clone(), wrong_kp.transport_id()).unwrap();
		let act1 = init1
			.get_act_one([0x44; 16], &det_seed::<HYBRID_TRANSPORT_KEY_SEED_LEN>(b"eph1"))
			.unwrap();
		let mut resp1 = PqPeerChannelEncryptor::new_inbound(resp_kp.clone()).unwrap();
		assert_eq!(
			resp1.process_act_one_and_get_act_two(
				&act1,
				&det_seed::<HYBRID_TRANSPORT_ENCAPS_SEED_LEN>(b"a2"),
			),
			Err(PqTransportError::BadMac)
		);
		// Terminal failure: subsequent calls return InvalidState.
		assert!(matches!(
			resp1.process_act_one_and_get_act_two(
				&act1,
				&det_seed::<HYBRID_TRANSPORT_ENCAPS_SEED_LEN>(b"a2"),
			),
			Err(PqTransportError::InvalidState(_))
		));

		// MITM knowing transport_id answers Act 1 with its own static key -> initiator aborts in Act 2
		// BEFORE encrypting its own static key in Act 3!
		let mut init2 =
			PqPeerChannelEncryptor::new_outbound(init_kp.clone(), resp_kp.transport_id()).unwrap();
		let act1_good = init2
			.get_act_one([0x45; 16], &det_seed::<HYBRID_TRANSPORT_KEY_SEED_LEN>(b"eph2"))
			.unwrap();
		// Craft a rogue responder that uses resp_kp's transport_id as psk0 but sends wrong_kp's static key.
		let mut mitm = PqPeerChannelEncryptor {
			state: PqNoiseState::InboundPreActOne {
				our_static: wrong_kp,
				our_transport_id: resp_kp.transport_id(),
				ck: initial_ck_and_h().0,
				h: initial_ck_and_h().1,
			},
		};
		let mitm_act2 = mitm
			.process_act_one_and_get_act_two(
				&act1_good,
				&det_seed::<HYBRID_TRANSPORT_ENCAPS_SEED_LEN>(b"mitm-a2"),
			)
			.unwrap();
		assert_eq!(
			init2.process_act_two_and_get_act_three(
				&mitm_act2,
				&det_seed::<HYBRID_TRANSPORT_ENCAPS_SEED_LEN>(b"a3"),
			),
			Err(PqTransportError::TransportIdMismatch)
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
		assert_eq!(
			detect_inbound_handshake_version(0x02),
			Err(PqTransportError::UnsupportedVersion(0x02))
		);
	}

	#[test]
	fn node_announcement_pq_transport_tlv_roundtrip_and_validation() {
		let kp = PqTransportKeypair::derive_from_seed(&[0x77; 32]);
		let pk = kp.public_key_bytes();

		let tlv = encode_pq_transport_node_tlv(&pk).unwrap();
		assert_eq!(decode_pq_transport_node_tlv(&tlv), Ok(Some(pk)));
		assert_eq!(decode_pq_transport_node_tlv(&[]), Ok(None));

		// Leading unknown odd TLV before 65537 is skipped cleanly.
		let mut stream = Vec::new();
		BigSize(65535).write(&mut stream).unwrap();
		BigSize(2).write(&mut stream).unwrap();
		stream.extend_from_slice(&[0xaa, 0xbb]);
		stream.extend_from_slice(&tlv);
		assert_eq!(decode_pq_transport_node_tlv(&stream), Ok(Some(pk)));

		// Unknown even TLV is rejected per BOLT 1.
		let mut bad_even = Vec::new();
		BigSize(65536).write(&mut bad_even).unwrap();
		BigSize(1).write(&mut bad_even).unwrap();
		bad_even.push(0x00);
		assert!(matches!(
			decode_pq_transport_node_tlv(&bad_even),
			Err(PqTransportError::InvalidTlv(_))
		));

		// Duplicate / unsorted TLVs are rejected.
		let mut dup = tlv.clone();
		dup.extend_from_slice(&tlv);
		assert!(matches!(
			decode_pq_transport_node_tlv(&dup),
			Err(PqTransportError::InvalidTlv(_))
		));

		// Truncated stream is rejected.
		assert!(matches!(
			decode_pq_transport_node_tlv(&tlv[..tlv.len() - 5]),
			Err(PqTransportError::InvalidTlv(_))
		));
	}
}
