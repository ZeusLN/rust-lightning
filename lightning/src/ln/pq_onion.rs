// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Hybrid post-quantum BOLT 4 onion routing (KEM Sphinx) interoperable with
//! Delving Bitcoin #3473 (`Roasbeef/pq-sphinx`).
//!
//! Implements:
//! - Abstract Hybrid KEM suites (`DHKEM-P521+ML-KEM-768`, `DHKEM-secp256k1+ML-KEM-768`,
//!   and `ML-KEM-768`) with Giacon-Heuer-Poettering split-key IND-CCA2 combiners.
//! - Dedicated [`PqOnionKeypair`] domain-separated from BOLT 8 transport keys (ADR-004).
//! - Packet format `version(1) || kem_ciphertext(C) || routing_info(R) || hmac(32)` with
//!   HMAC covering `version || kem_ciphertext || routing_info || ad`.
//! - Explicit per-hop replay tag (`HMAC("replay", ss)`) and minimal `BigSize` frame checks.
//! - Unchanged BOLT 4 failure-message wrapping and unwrapping (`um`, `ammag`).

use crate::ln::msgs::DecodeError;
use crate::ln::onion_utils::{
	gen_ammag_from_shared_secret, gen_rho_mu_from_shared_secret, gen_um_from_shared_secret,
};
use crate::ln::pq_transport::{
	encapsulate_mlkem768, p521_scalar_from_seed, validate_mlkem768_ek, MLKEM768_CT_LEN,
	MLKEM768_EK_LEN, P521_SCALAR_LEN,
};
use crate::prelude::*;
use crate::types::features::NodeFeatures;
use crate::util::ser::{BigSize, Readable, Writeable, Writer};

use bitcoin::hashes::cmp::fixed_time_eq;
use bitcoin::hashes::hmac::{Hmac, HmacEngine};
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey};
use chacha20_poly1305::chacha20::{ChaCha20, Key, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, KeyGen, SerDes};
use p521::elliptic_curve::sec1::ToSec1Point;
use p521::{ProjectivePoint as P521Point, Scalar as P521Scalar};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

/// Draft placeholder wire version byte for `#3473` KEM Sphinx packets.
pub const PQ_ONION_VERSION: u8 = 0x01;
/// Default maximum hops for `DHKEM-P521+ML-KEM-768` PQ onion packets.
pub const PQ_ONION_MAX_HOPS: usize = 10;
/// Per-hop payload+header budget in `#3473` (`R = max_hops * 132 + (max_hops - 1) * C`).
pub const PQ_ONION_HOP_BUDGET: usize = 132;
/// Compressed SEC 1 NIST P-521 public key / ciphertext length (`0x02`/`0x03 || 66 B x`).
pub const DHKEM_P521_PK_LEN: usize = 67;
/// `DHKEM-P521+ML-KEM-768` public key length (`67 + 1,184 = 1,251`).
pub const DHKEM_P521_MLKEM768_PK_LEN: usize = DHKEM_P521_PK_LEN + MLKEM768_EK_LEN; // 1251
/// `DHKEM-P521+ML-KEM-768` ciphertext length (`67 + 1,088 = 1,155`).
pub const DHKEM_P521_MLKEM768_CT_LEN: usize = DHKEM_P521_PK_LEN + MLKEM768_CT_LEN; // 1155
/// Default `routing_info` length for 10-hop `DHKEM-P521+ML-KEM-768` (`10*132 + 9*1155 = 11,715`).
pub const PQ_ONION_ROUTING_INFO_SIZE: usize =
	PQ_ONION_MAX_HOPS * PQ_ONION_HOP_BUDGET + (PQ_ONION_MAX_HOPS - 1) * DHKEM_P521_MLKEM768_CT_LEN;
/// Default total packet length for 10-hop `DHKEM-P521+ML-KEM-768` (`1 + 1155 + 11715 + 32 = 12,903`).
pub const PQ_ONION_PACKET_LEN: usize =
	1 + DHKEM_P521_MLKEM768_CT_LEN + PQ_ONION_ROUTING_INFO_SIZE + 32;
/// Experimental odd TLV type on `update_add_htlc` (`>= 65536`) carrying a `PqOnionPacket`.
pub const TLV_UPDATE_ADD_HTLC_PQ_ONION: u64 = 65539;
/// Experimental odd TLV type on `node_announcement` carrying a node's 1,251-byte
/// `DHKEM-P521+ML-KEM-768` PQ onion public key (kept separate from BOLT 8 transport keys `65537`
/// and SHRINCS gossip keys `65541`).
pub const NODE_ANNOUNCEMENT_TLV_PQ_ONION_PK: u64 = 65543;
/// Fixed minimum failure packet plaintext length (matches classical BOLT 4).
pub const PQ_FAILURE_PACKET_LEN: usize = 256;

const DHKEM_P521_KDF_PREFIX: &[u8] = b"pq-sphinx/dhkem/P521";
const DHKEM_SECP256K1_KDF_PREFIX: &[u8] = b"pq-sphinx/dhkem/secp256k1";
const HYBRID_LABEL_P521_MLKEM768: &[u8] = b"pq-sphinx/hybrid/DHKEM-P521+ML-KEM-768";
const HYBRID_LABEL_SECP256K1_MLKEM768: &[u8] = b"pq-sphinx/hybrid/DHKEM-secp256k1+ML-KEM-768";

/// Supported KEM suites for `#3473` KEM Sphinx onion routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PqOnionSuite {
	/// Recommended hybrid suite: `DHKEM-P521 + ML-KEM-768` (`pk = 1,251 B`, `ct = 1,155 B`).
	DhkemP521MlKem768,
	/// Classical-secp256k1 hybrid suite: `DHKEM-secp256k1 + ML-KEM-768` (`pk = 1,217 B`, `ct = 1,121 B`).
	DhkemSecp256k1MlKem768,
	/// Pure lattice suite: `ML-KEM-768` (`pk = 1,184 B`, `ct = 1,088 B`).
	MlKem768,
}

impl Default for PqOnionSuite {
	fn default() -> Self {
		PqOnionSuite::DhkemP521MlKem768
	}
}

impl PqOnionSuite {
	/// Public key byte length `P` for this suite.
	pub const fn pk_len(self) -> usize {
		match self {
			PqOnionSuite::DhkemP521MlKem768 => DHKEM_P521_MLKEM768_PK_LEN,
			PqOnionSuite::DhkemSecp256k1MlKem768 => 33 + MLKEM768_EK_LEN,
			PqOnionSuite::MlKem768 => MLKEM768_EK_LEN,
		}
	}

	/// Ciphertext byte length `C` for this suite.
	pub const fn ct_len(self) -> usize {
		match self {
			PqOnionSuite::DhkemP521MlKem768 => DHKEM_P521_MLKEM768_CT_LEN,
			PqOnionSuite::DhkemSecp256k1MlKem768 => 33 + MLKEM768_CT_LEN,
			PqOnionSuite::MlKem768 => MLKEM768_CT_LEN,
		}
	}

	/// Deterministic `DeriveKeyPair` seed byte length for this suite.
	pub const fn key_seed_len(self) -> usize {
		match self {
			PqOnionSuite::DhkemP521MlKem768 => P521_SCALAR_LEN + 64, // 130
			PqOnionSuite::DhkemSecp256k1MlKem768 => 32 + 64,         // 96
			PqOnionSuite::MlKem768 => 64,
		}
	}

	/// Deterministic `Encaps` seed byte length for this suite.
	pub const fn encaps_seed_len(self) -> usize {
		match self {
			PqOnionSuite::DhkemP521MlKem768 => P521_SCALAR_LEN + 32, // 98
			PqOnionSuite::DhkemSecp256k1MlKem768 => 32 + 32,         // 64
			PqOnionSuite::MlKem768 => 32,
		}
	}

	/// Computes `R = max_hops * 132 + (max_hops - 1) * C` per `#3473` Suites section.
	pub const fn routing_info_size(self, max_hops: usize) -> usize {
		if max_hops == 0 {
			return 0;
		}
		max_hops * PQ_ONION_HOP_BUDGET + (max_hops - 1) * self.ct_len()
	}

	/// Computes total serialized packet size `1 + C + R + 32` for `max_hops`.
	pub const fn packet_len(self, max_hops: usize) -> usize {
		1 + self.ct_len() + self.routing_info_size(max_hops) + 32
	}
}

/// Error returned by hybrid PQ onion construction, peeling, or route selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqOnionError {
	/// Route has zero hops or exceeds `max_hops`.
	InvalidHopCount(usize),
	/// Hop payloads + per-hop KEM ciphertexts exceed `routing_info_size`.
	RoutingInfoOverflow,
	/// Unsupported PQ onion version byte.
	UnsupportedVersion(u8),
	/// Invalid secp256k1 key or ciphertext encoding.
	InvalidSecpKey,
	/// Invalid P-521 key, scalar, or compressed SEC 1 ciphertext encoding.
	InvalidP521Encoding,
	/// Invalid ML-KEM-768 encapsulation key or ciphertext encoding.
	InvalidMlKemEncoding,
	/// Seed or padding slice did not match expected suite length.
	InvalidSeedOrPaddingLength,
	/// Onion packet HMAC verification or decapsulation failed.
	InvalidHmac,
	/// Truncated, non-minimal BigSize, or malformed decrypted hop payload record.
	MalformedHopRecord,
	/// Route does not support PQ onion routing under `PqOnionStrict`.
	RouteMissingPqOnion,
	/// Failure packet decryption failed at every hop.
	FailureDecryptionFailed,
	/// Failure payload exceeds `PQ_FAILURE_PACKET_LEN - 34` bytes.
	FailurePayloadTooLarge,
	/// Malformed `node_announcement` PQ onion TLV.
	InvalidTlv(&'static str),
}

/// Operator policy for BOLT 4 onion routing mode selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqOnionPolicy {
	/// Require hybrid PQ onion routing on every hop; fail if any hop lacks
	/// `option_pq_onion_mlkem` (`1008/1009`) or a validated PQ onion key.
	PqOnionStrict,
	/// Prefer hybrid PQ onion routing when all hops support it; otherwise fall
	/// back to classical BOLT 4 Sphinx (still link-encrypted by BOLT 8).
	PqOnionPreferred,
	/// Always use classical BOLT 4 Sphinx onion routing.
	ClassicalOnly,
}

impl Default for PqOnionPolicy {
	fn default() -> Self {
		PqOnionPolicy::PqOnionPreferred
	}
}

/// Selected onion packet construction mode for a payment route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnionMode {
	/// Hybrid KEM Sphinx PQ onion (`version = 0x01`, `#3473`).
	HybridPqMlKem768,
	/// Classical BOLT 4 Sphinx onion (`version = 0x00`).
	ClassicalSphinx,
}

/// Selects the onion routing mode for a route given `policy` and each hop's
/// advertised `NodeFeatures` plus whether a validated PQ onion public key is known.
pub fn select_onion_mode(
	policy: PqOnionPolicy, route_hops: &[(&NodeFeatures, bool)],
) -> Result<OnionMode, PqOnionError> {
	let all_pq = !route_hops.is_empty()
		&& route_hops.len() <= PQ_ONION_MAX_HOPS
		&& route_hops
			.iter()
			.all(|(features, has_pk)| features.supports_pq_onion_mlkem() && *has_pk);
	match policy {
		PqOnionPolicy::PqOnionStrict => {
			if all_pq {
				Ok(OnionMode::HybridPqMlKem768)
			} else {
				Err(PqOnionError::RouteMissingPqOnion)
			}
		},
		PqOnionPolicy::PqOnionPreferred => {
			if all_pq {
				Ok(OnionMode::HybridPqMlKem768)
			} else {
				Ok(OnionMode::ClassicalSphinx)
			}
		},
		PqOnionPolicy::ClassicalOnly => Ok(OnionMode::ClassicalSphinx),
	}
}

fn p521_sec1_point_from_compressed(bytes: &[u8; DHKEM_P521_PK_LEN]) -> Result<P521Point, PqOnionError> {
	// Per #3473: MUST reject any prefix other than 0x02 or 0x03 (including 0x04).
	if bytes[0] != 0x02 && bytes[0] != 0x03 {
		return Err(PqOnionError::InvalidP521Encoding);
	}
	let pk = p521::PublicKey::from_sec1_bytes(bytes)
		.map_err(|_| PqOnionError::InvalidP521Encoding)?;
	Ok(pk.to_projective())
}

fn p521_sec1_compressed_from_point(point: P521Point) -> Result<[u8; DHKEM_P521_PK_LEN], PqOnionError> {
	let affine = point.to_affine();
	let pk = p521::PublicKey::from_affine(affine).map_err(|_| PqOnionError::InvalidP521Encoding)?;
	let sec1 = pk.to_sec1_point(true);
	let bytes = sec1.as_bytes();
	if bytes.len() != DHKEM_P521_PK_LEN || (bytes[0] != 0x02 && bytes[0] != 0x03) {
		return Err(PqOnionError::InvalidP521Encoding);
	}
	let mut out = [0u8; DHKEM_P521_PK_LEN];
	out.copy_from_slice(bytes);
	Ok(out)
}

fn dhkem_p521_kdf(
	dh_x: &[u8; 66], pk: &[u8; DHKEM_P521_PK_LEN], ct: &[u8; DHKEM_P521_PK_LEN],
) -> [u8; 32] {
	let mut eng = Sha256::engine();
	eng.input(DHKEM_P521_KDF_PREFIX);
	eng.input(dh_x);
	eng.input(pk);
	eng.input(ct);
	Sha256::from_engine(eng).to_byte_array()
}

fn dhkem_secp256k1_kdf(dh_x: &[u8; 32], pk: &[u8; 33], ct: &[u8; 33]) -> [u8; 32] {
	let mut eng = Sha256::engine();
	eng.input(DHKEM_SECP256K1_KDF_PREFIX);
	eng.input(dh_x);
	eng.input(pk);
	eng.input(ct);
	Sha256::from_engine(eng).to_byte_array()
}

/// Giacon-Heuer-Poettering split-key IND-CCA2 hybrid KEM combiner (`#3473`):
/// `HMAC(ss1, label || 0x01 || ct) XOR HMAC(ss2, label || 0x02 || ct)`.
pub fn pq_sphinx_split_key_combine(
	label: &[u8], ss1: &[u8; 32], ss2: &[u8; 32], ct: &[u8],
) -> [u8; 32] {
	let mut h1 = HmacEngine::<Sha256>::new(ss1);
	h1.input(label);
	h1.input(&[0x01]);
	h1.input(ct);
	let a = Hmac::from_engine(h1).to_byte_array();

	let mut h2 = HmacEngine::<Sha256>::new(ss2);
	h2.input(label);
	h2.input(&[0x02]);
	h2.input(ct);
	let b = Hmac::from_engine(h2).to_byte_array();

	let mut out = [0u8; 32];
	for i in 0..32 {
		out[i] = a[i] ^ b[i];
	}
	out
}

/// Derives the 32-byte `#3473` per-hop replay tag: `HMAC(key = "replay", message = ss)`.
pub fn gen_replay_tag_from_shared_secret(shared_secret: &[u8; 32]) -> [u8; 32] {
	let mut eng = HmacEngine::<Sha256>::new(b"replay");
	eng.input(shared_secret);
	Hmac::from_engine(eng).to_byte_array()
}

/// Dedicated static KEM keypair for `#3473` BOLT 4 PQ Sphinx onion peeling, kept strictly
/// separate from BOLT 8 transport keys (per `#3921` ADR-004).
#[derive(Clone)]
pub struct PqOnionKeypair {
	suite: PqOnionSuite,
	inner: PqOnionKeypairInner,
}

#[derive(Clone)]
enum PqOnionKeypairInner {
	DhkemP521MlKem768 {
		p521_sk: P521Scalar,
		p521_pk: [u8; DHKEM_P521_PK_LEN],
		mlkem_ek: ml_kem_768::EncapsKey,
		mlkem_dk: ml_kem_768::DecapsKey,
	},
	DhkemSecp256k1MlKem768 {
		secp_sk: SecretKey,
		secp_pk: [u8; 33],
		mlkem_ek: ml_kem_768::EncapsKey,
		mlkem_dk: ml_kem_768::DecapsKey,
	},
	MlKem768 {
		mlkem_ek: ml_kem_768::EncapsKey,
		mlkem_dk: ml_kem_768::DecapsKey,
	},
}

impl PqOnionKeypair {
	/// Deterministically derives a dedicated PQ onion keypair for `suite` from a 32-byte seed.
	pub fn derive_from_seed(suite: PqOnionSuite, seed: &[u8; 32]) -> Self {
		let domain: &[u8] = match suite {
			PqOnionSuite::DhkemP521MlKem768 => b"lightning-pq-onion-dhkem-p521-mlkem768-v1",
			PqOnionSuite::DhkemSecp256k1MlKem768 => b"lightning-pq-onion-dhkem-secp256k1-mlkem768-v1",
			PqOnionSuite::MlKem768 => b"lightning-pq-onion-mlkem768-v1",
		};
		let mut counter = 0u32;
		loop {
			let mut xof = Shake256::default();
			xof.update(domain);
			xof.update(&counter.to_be_bytes());
			xof.update(seed);
			let mut raw = vec![0u8; suite.key_seed_len()];
			xof.finalize_xof().read(&mut raw);
			if let Ok(kp) = Self::from_key_seed(suite, &raw) {
				return kp;
			}
			counter = counter.wrapping_add(1);
		}
	}

	/// Constructs a keypair from an exact `#3473` deterministic `key_seed`.
	pub fn from_key_seed(suite: PqOnionSuite, seed: &[u8]) -> Result<Self, PqOnionError> {
		if seed.len() != suite.key_seed_len() {
			return Err(PqOnionError::InvalidSeedOrPaddingLength);
		}
		match suite {
			PqOnionSuite::DhkemP521MlKem768 => {
				let p521_seed: [u8; P521_SCALAR_LEN] = seed[..66].try_into().unwrap();
				let d: [u8; 32] = seed[66..98].try_into().unwrap();
				let z: [u8; 32] = seed[98..130].try_into().unwrap();
				let p521_sk = p521_scalar_from_seed(&p521_seed)
					.map_err(|_| PqOnionError::InvalidP521Encoding)?;
				let p521_pk = p521_sec1_compressed_from_point(P521Point::GENERATOR * p521_sk)?;
				let (mlkem_ek, mlkem_dk) = ml_kem_768::KG::keygen_from_seed(d, z);
				Ok(Self {
					suite,
					inner: PqOnionKeypairInner::DhkemP521MlKem768 {
						p521_sk,
						p521_pk,
						mlkem_ek,
						mlkem_dk,
					},
				})
			},
			PqOnionSuite::DhkemSecp256k1MlKem768 => {
				let secp_sk = SecretKey::from_slice(&seed[..32])
					.map_err(|_| PqOnionError::InvalidSecpKey)?;
				let secp = Secp256k1::signing_only();
				let secp_pk = PublicKey::from_secret_key(&secp, &secp_sk).serialize();
				let d: [u8; 32] = seed[32..64].try_into().unwrap();
				let z: [u8; 32] = seed[64..96].try_into().unwrap();
				let (mlkem_ek, mlkem_dk) = ml_kem_768::KG::keygen_from_seed(d, z);
				Ok(Self {
					suite,
					inner: PqOnionKeypairInner::DhkemSecp256k1MlKem768 {
						secp_sk,
						secp_pk,
						mlkem_ek,
						mlkem_dk,
					},
				})
			},
			PqOnionSuite::MlKem768 => {
				let d: [u8; 32] = seed[..32].try_into().unwrap();
				let z: [u8; 32] = seed[32..64].try_into().unwrap();
				let (mlkem_ek, mlkem_dk) = ml_kem_768::KG::keygen_from_seed(d, z);
				Ok(Self {
					suite,
					inner: PqOnionKeypairInner::MlKem768 { mlkem_ek, mlkem_dk },
				})
			},
		}
	}

	/// Returns the KEM suite of this keypair.
	pub fn suite(&self) -> PqOnionSuite {
		self.suite
	}

	/// Returns the serialized public key (`P` bytes) for this suite.
	pub fn public_key_bytes(&self) -> Vec<u8> {
		match &self.inner {
			PqOnionKeypairInner::DhkemP521MlKem768 { p521_pk, mlkem_ek, .. } => {
				let mut out = Vec::with_capacity(DHKEM_P521_MLKEM768_PK_LEN);
				out.extend_from_slice(p521_pk);
				out.extend_from_slice(&mlkem_ek.clone().into_bytes());
				out
			},
			PqOnionKeypairInner::DhkemSecp256k1MlKem768 { secp_pk, mlkem_ek, .. } => {
				let mut out = Vec::with_capacity(33 + MLKEM768_EK_LEN);
				out.extend_from_slice(secp_pk);
				out.extend_from_slice(&mlkem_ek.clone().into_bytes());
				out
			},
			PqOnionKeypairInner::MlKem768 { mlkem_ek, .. } => mlkem_ek.clone().into_bytes().to_vec(),
		}
	}

	/// Decapsulates a suite ciphertext (`C` bytes) into a 32-byte shared secret.
	pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32], PqOnionError> {
		if ct.len() != self.suite.ct_len() {
			return Err(PqOnionError::InvalidHmac);
		}
		match &self.inner {
			PqOnionKeypairInner::DhkemP521MlKem768 { p521_sk, p521_pk, mlkem_dk, .. } => {
				let ct1: [u8; DHKEM_P521_PK_LEN] = ct[..67].try_into().unwrap();
				let ct2_bytes: [u8; MLKEM768_CT_LEN] = ct[67..].try_into().unwrap();

				let epk = p521_sec1_point_from_compressed(&ct1)
					.map_err(|_| PqOnionError::InvalidHmac)?;
				let dh_sec1 = p521_sec1_compressed_from_point(epk * *p521_sk)
					.map_err(|_| PqOnionError::InvalidHmac)?;
				let dh_x: [u8; 66] = dh_sec1[1..67].try_into().unwrap();
				let ss1 = dhkem_p521_kdf(&dh_x, p521_pk, &ct1);

				let mlkem_ct = ml_kem_768::CipherText::try_from_bytes(ct2_bytes)
					.map_err(|_| PqOnionError::InvalidHmac)?;
				let ss2 = mlkem_dk
					.try_decaps(&mlkem_ct)
					.map_err(|_| PqOnionError::InvalidHmac)?
					.into_bytes();

				Ok(pq_sphinx_split_key_combine(HYBRID_LABEL_P521_MLKEM768, &ss1, &ss2, ct))
			},
			PqOnionKeypairInner::DhkemSecp256k1MlKem768 { secp_sk, secp_pk, mlkem_dk, .. } => {
				let ct1: [u8; 33] = ct[..33].try_into().unwrap();
				let ct2_bytes: [u8; MLKEM768_CT_LEN] = ct[33..].try_into().unwrap();

				let epk = PublicKey::from_slice(&ct1).map_err(|_| PqOnionError::InvalidHmac)?;
				let secp = Secp256k1::verification_only();
				let scalar = Scalar::from_be_bytes(secp_sk.secret_bytes())
					.map_err(|_| PqOnionError::InvalidHmac)?;
				let dh_point = epk.mul_tweak(&secp, &scalar).map_err(|_| PqOnionError::InvalidHmac)?;
				let dh_x = dh_point.x_only_public_key().0.serialize();
				let ss1 = dhkem_secp256k1_kdf(&dh_x, secp_pk, &ct1);

				let mlkem_ct = ml_kem_768::CipherText::try_from_bytes(ct2_bytes)
					.map_err(|_| PqOnionError::InvalidHmac)?;
				let ss2 = mlkem_dk
					.try_decaps(&mlkem_ct)
					.map_err(|_| PqOnionError::InvalidHmac)?
					.into_bytes();

				Ok(pq_sphinx_split_key_combine(HYBRID_LABEL_SECP256K1_MLKEM768, &ss1, &ss2, ct))
			},
			PqOnionKeypairInner::MlKem768 { mlkem_dk, .. } => {
				let ct_bytes: [u8; MLKEM768_CT_LEN] = ct.try_into().unwrap();
				let mlkem_ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
					.map_err(|_| PqOnionError::InvalidHmac)?;
				let ss = mlkem_dk
					.try_decaps(&mlkem_ct)
					.map_err(|_| PqOnionError::InvalidHmac)?
					.into_bytes();
				Ok(ss)
			},
		}
	}
}

/// Validates a serialized PQ onion public key for `suite`.
pub fn validate_pq_onion_pk(suite: PqOnionSuite, pk: &[u8]) -> Result<(), PqOnionError> {
	if pk.len() != suite.pk_len() {
		return Err(PqOnionError::InvalidMlKemEncoding);
	}
	match suite {
		PqOnionSuite::DhkemP521MlKem768 => {
			let p521_pk: [u8; DHKEM_P521_PK_LEN] = pk[..67].try_into().unwrap();
			let ek: [u8; MLKEM768_EK_LEN] = pk[67..].try_into().unwrap();
			p521_sec1_point_from_compressed(&p521_pk)?;
			validate_mlkem768_ek(&ek).map_err(|_| PqOnionError::InvalidMlKemEncoding)?;
		},
		PqOnionSuite::DhkemSecp256k1MlKem768 => {
			let secp_pk: [u8; 33] = pk[..33].try_into().unwrap();
			let ek: [u8; MLKEM768_EK_LEN] = pk[33..].try_into().unwrap();
			PublicKey::from_slice(&secp_pk).map_err(|_| PqOnionError::InvalidSecpKey)?;
			validate_mlkem768_ek(&ek).map_err(|_| PqOnionError::InvalidMlKemEncoding)?;
		},
		PqOnionSuite::MlKem768 => {
			let ek: [u8; MLKEM768_EK_LEN] = pk.try_into().unwrap();
			validate_mlkem768_ek(&ek).map_err(|_| PqOnionError::InvalidMlKemEncoding)?;
		},
	}
	Ok(())
}

/// Encapsulates a 32-byte shared secret and suite ciphertext (`C` bytes) to `pk` using `seed`.
pub fn encapsulate_pq_onion(
	suite: PqOnionSuite, pk: &[u8], seed: &[u8],
) -> Result<([u8; 32], Vec<u8>), PqOnionError> {
	if pk.len() != suite.pk_len() {
		return Err(PqOnionError::InvalidMlKemEncoding);
	}
	if seed.len() != suite.encaps_seed_len() {
		return Err(PqOnionError::InvalidSeedOrPaddingLength);
	}
	match suite {
		PqOnionSuite::DhkemP521MlKem768 => {
			let p521_pk_bytes: [u8; DHKEM_P521_PK_LEN] = pk[..67].try_into().unwrap();
			let ek_bytes: [u8; MLKEM768_EK_LEN] = pk[67..].try_into().unwrap();
			let esk_seed: [u8; P521_SCALAR_LEN] = seed[..66].try_into().unwrap();
			let m: [u8; 32] = seed[66..98].try_into().unwrap();

			let peer_p521 = p521_sec1_point_from_compressed(&p521_pk_bytes)?;
			let esk = p521_scalar_from_seed(&esk_seed)
				.map_err(|_| PqOnionError::InvalidP521Encoding)?;
			let ct1 = p521_sec1_compressed_from_point(P521Point::GENERATOR * esk)?;
			let dh_sec1 = p521_sec1_compressed_from_point(peer_p521 * esk)?;
			let dh_x: [u8; 66] = dh_sec1[1..67].try_into().unwrap();
			let ss1 = dhkem_p521_kdf(&dh_x, &p521_pk_bytes, &ct1);

			let (ss2, ct2) = encapsulate_mlkem768(&ek_bytes, &m)
				.map_err(|_| PqOnionError::InvalidMlKemEncoding)?;

			let mut ct = Vec::with_capacity(DHKEM_P521_MLKEM768_CT_LEN);
			ct.extend_from_slice(&ct1);
			ct.extend_from_slice(&ct2);
			let ss = pq_sphinx_split_key_combine(HYBRID_LABEL_P521_MLKEM768, &ss1, &ss2, &ct);
			Ok((ss, ct))
		},
		PqOnionSuite::DhkemSecp256k1MlKem768 => {
			let secp_pk_bytes: [u8; 33] = pk[..33].try_into().unwrap();
			let ek_bytes: [u8; MLKEM768_EK_LEN] = pk[33..].try_into().unwrap();
			let esk = SecretKey::from_slice(&seed[..32])
				.map_err(|_| PqOnionError::InvalidSecpKey)?;
			let m: [u8; 32] = seed[32..64].try_into().unwrap();

			let peer_secp = PublicKey::from_slice(&secp_pk_bytes)
				.map_err(|_| PqOnionError::InvalidSecpKey)?;
			let secp = Secp256k1::new();
			let ct1 = PublicKey::from_secret_key(&secp, &esk).serialize();
			let scalar = Scalar::from_be_bytes(esk.secret_bytes())
				.map_err(|_| PqOnionError::InvalidSecpKey)?;
			let dh_point =
				peer_secp.mul_tweak(&secp, &scalar).map_err(|_| PqOnionError::InvalidSecpKey)?;
			let dh_x = dh_point.x_only_public_key().0.serialize();
			let ss1 = dhkem_secp256k1_kdf(&dh_x, &secp_pk_bytes, &ct1);

			let (ss2, ct2) = encapsulate_mlkem768(&ek_bytes, &m)
				.map_err(|_| PqOnionError::InvalidMlKemEncoding)?;

			let mut ct = Vec::with_capacity(33 + MLKEM768_CT_LEN);
			ct.extend_from_slice(&ct1);
			ct.extend_from_slice(&ct2);
			let ss = pq_sphinx_split_key_combine(HYBRID_LABEL_SECP256K1_MLKEM768, &ss1, &ss2, &ct);
			Ok((ss, ct))
		},
		PqOnionSuite::MlKem768 => {
			let ek_bytes: [u8; MLKEM768_EK_LEN] = pk.try_into().unwrap();
			let m: [u8; 32] = seed.try_into().unwrap();
			let (ss, ct) = encapsulate_mlkem768(&ek_bytes, &m)
				.map_err(|_| PqOnionError::InvalidMlKemEncoding)?;
			Ok((ss, ct.to_vec()))
		},
	}
}

/// Per-hop target supplied by the origin node when constructing a `#3473` KEM Sphinx packet.
#[derive(Clone, Debug)]
pub struct PqOnionHopSpec {
	/// Hop's serialized suite public key (`P` bytes).
	pub kem_pk: Vec<u8>,
	/// Hop-specific BOLT 4 TLV payload bytes.
	pub payload: Vec<u8>,
	/// Fresh encapsulation randomness for this hop (`suite.encaps_seed_len()` bytes).
	pub encaps_seed: Vec<u8>,
}

/// Constant-size (`1 + C + R + 32` bytes) `#3473` KEM Sphinx onion packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqOnionPacket {
	/// Packet format version (`0x01`).
	pub version: u8,
	/// KEM ciphertext (`C` bytes) addressed to the receiving hop.
	pub kem_ciphertext: Vec<u8>,
	/// Fixed-size (`R` bytes) ChaCha20-encrypted layered routing block.
	pub routing_info: Vec<u8>,
	/// `HMAC-SHA256(mu, version || kem_ciphertext || routing_info || ad)`.
	pub hmac: [u8; 32],
}

impl PqOnionPacket {
	/// Serializes this packet as `version(1) || kem_ciphertext(C) || routing_info(R) || hmac(32)`.
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut out =
			Vec::with_capacity(1 + self.kem_ciphertext.len() + self.routing_info.len() + 32);
		out.push(self.version);
		out.extend_from_slice(&self.kem_ciphertext);
		out.extend_from_slice(&self.routing_info);
		out.extend_from_slice(&self.hmac);
		out
	}

	/// Deserializes a `#3473` packet for a specific `(suite, max_hops)`.
	pub fn from_bytes_for_suite(
		suite: PqOnionSuite, max_hops: usize, bytes: &[u8],
	) -> Result<Self, PqOnionError> {
		let c = suite.ct_len();
		let r = suite.routing_info_size(max_hops);
		if bytes.len() != 1 + c + r + 32 {
			return Err(PqOnionError::MalformedHopRecord);
		}
		let version = bytes[0];
		let kem_ciphertext = bytes[1..1 + c].to_vec();
		let routing_info = bytes[1 + c..1 + c + r].to_vec();
		let mut hmac = [0u8; 32];
		hmac.copy_from_slice(&bytes[1 + c + r..]);
		Ok(Self { version, kem_ciphertext, routing_info, hmac })
	}
}

impl Writeable for PqOnionPacket {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), crate::io::Error> {
		if self.kem_ciphertext.len() != DHKEM_P521_MLKEM768_CT_LEN
			|| self.routing_info.len() != PQ_ONION_ROUTING_INFO_SIZE
		{
			return Err(crate::io::ErrorKind::InvalidInput.into());
		}
		self.version.write(w)?;
		w.write_all(&self.kem_ciphertext)?;
		w.write_all(&self.routing_info)?;
		w.write_all(&self.hmac)
	}
}

impl Readable for PqOnionPacket {
	fn read<R: crate::io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		let version: u8 = Readable::read(r)?;
		let mut kem_ciphertext = vec![0u8; DHKEM_P521_MLKEM768_CT_LEN];
		r.read_exact(&mut kem_ciphertext)?;
		let mut routing_info = vec![0u8; PQ_ONION_ROUTING_INFO_SIZE];
		r.read_exact(&mut routing_info)?;
		let mut hmac = [0u8; 32];
		r.read_exact(&mut hmac)?;
		Ok(Self { version, kem_ciphertext, routing_info, hmac })
	}
}

/// Output of peeling a single layer of a [`PqOnionPacket`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqPeeledHop {
	/// Intermediate hop: forward `next_packet` to the next peer.
	Forward {
		/// Decrypted TLV payload intended for this hop.
		payload: Vec<u8>,
		/// Next hop's identically-sized `PqOnionPacket`.
		next_packet: PqOnionPacket,
		/// Combined 32-byte shared secret for this hop (used for failure obfuscation).
		shared_secret: [u8; 32],
		/// 32-byte replay tag (`HMAC("replay", shared_secret)`) to check/record atomically.
		replay_tag: [u8; 32],
	},
	/// Final recipient (`next_hmac == [0; 32]`).
	Final {
		/// Decrypted TLV payload intended for the final recipient.
		payload: Vec<u8>,
		/// Combined 32-byte shared secret for this hop (used for failure creation).
		shared_secret: [u8; 32],
		/// 32-byte replay tag (`HMAC("replay", shared_secret)`) to check/record atomically.
		replay_tag: [u8; 32],
	},
}

fn compute_pq_onion_hmac(
	mu: &[u8; 32], version: u8, kem_ct: &[u8], routing_info: &[u8], associated_data: &[u8],
) -> [u8; 32] {
	let mut eng = HmacEngine::<Sha256>::new(mu);
	eng.input(&[version]);
	eng.input(kem_ct);
	eng.input(routing_info);
	eng.input(associated_data);
	Hmac::from_engine(eng).to_byte_array()
}

fn bigsize_encoded_len(v: u64) -> usize {
	let mut tmp = Vec::with_capacity(9);
	BigSize(v).write(&mut tmp).expect("Vec write cannot fail");
	tmp.len()
}

/// Constructs a `#3473` KEM Sphinx packet for an arbitrary `(suite, max_hops)` and explicit
/// `R`-byte random `init_padding`.
pub fn construct_pq_onion_packet_for_suite(
	suite: PqOnionSuite, max_hops: usize, hops: &[PqOnionHopSpec], init_padding: &[u8],
	associated_data: &[u8],
) -> Result<(PqOnionPacket, Vec<[u8; 32]>), PqOnionError> {
	if hops.is_empty() || hops.len() > max_hops {
		return Err(PqOnionError::InvalidHopCount(hops.len()));
	}
	let c = suite.ct_len();
	let r = suite.routing_info_size(max_hops);
	if init_padding.len() != r {
		return Err(PqOnionError::InvalidSeedOrPaddingLength);
	}
	let n = hops.len();

	let mut hop_sizes = Vec::with_capacity(n);
	let mut total_size = 0usize;
	for (i, hop) in hops.iter().enumerate() {
		validate_pq_onion_pk(suite, &hop.kem_pk)?;
		let base = bigsize_encoded_len(hop.payload.len() as u64)
			.checked_add(hop.payload.len())
			.and_then(|v| v.checked_add(32))
			.ok_or(PqOnionError::RoutingInfoOverflow)?;
		let sz = if i + 1 < n {
			base.checked_add(c).ok_or(PqOnionError::RoutingInfoOverflow)?
		} else {
			base
		};
		total_size = total_size.checked_add(sz).ok_or(PqOnionError::RoutingInfoOverflow)?;
		hop_sizes.push(sz);
	}
	if total_size > r {
		return Err(PqOnionError::RoutingInfoOverflow);
	}

	let mut shared_secrets = Vec::with_capacity(n);
	let mut rhos = Vec::with_capacity(n);
	let mut mus = Vec::with_capacity(n);
	let mut kem_cts = Vec::with_capacity(n);

	for hop in hops {
		let (ss, ct) = encapsulate_pq_onion(suite, &hop.kem_pk, &hop.encaps_seed)?;
		let (rho, mu) = gen_rho_mu_from_shared_secret(&ss);
		shared_secrets.push(ss);
		rhos.push(rho);
		mus.push(mu);
		kem_cts.push(ct);
	}

	// Generalized Sphinx filler (per #3473 Filler generation).
	let mut filler = Vec::with_capacity(total_size);
	for i in 0..n - 1 {
		let shift = hop_sizes[i];
		let offset = r - filler.len();
		let mut stream = vec![0u8; r + shift];
		let mut chacha = ChaCha20::new(Key::new(rhos[i]), Nonce::new([0u8; 12]), 0);
		chacha.apply_keystream(&mut stream);

		filler.resize(filler.len() + shift, 0u8);
		for j in 0..filler.len() {
			filler[j] ^= stream[offset + j];
		}
	}

	let mut routing_info = init_padding.to_vec();
	let mut next_hmac = [0u8; 32];
	for i in (0..n).rev() {
		let shift = hop_sizes[i];
		let mut record = Vec::with_capacity(shift);
		BigSize(hops[i].payload.len() as u64)
			.write(&mut record)
			.expect("Vec write cannot fail");
		record.extend_from_slice(&hops[i].payload);
		record.extend_from_slice(&next_hmac);
		if i + 1 < n {
			record.extend_from_slice(&kem_cts[i + 1]);
		}
		debug_assert_eq!(record.len(), shift);

		routing_info.copy_within(0..r - shift, shift);
		routing_info[..shift].copy_from_slice(&record);

		let mut chacha = ChaCha20::new(Key::new(rhos[i]), Nonce::new([0u8; 12]), 0);
		chacha.apply_keystream(&mut routing_info);

		if i == n - 1 && !filler.is_empty() {
			let start = r - filler.len();
			routing_info[start..].copy_from_slice(&filler);
		}

		next_hmac = compute_pq_onion_hmac(
			&mus[i],
			PQ_ONION_VERSION,
			&kem_cts[i],
			&routing_info,
			associated_data,
		);
	}

	let packet = PqOnionPacket {
		version: PQ_ONION_VERSION,
		kem_ciphertext: kem_cts[0].clone(),
		routing_info,
		hmac: next_hmac,
	};
	Ok((packet, shared_secrets))
}

/// Convenience builder for the default 10-hop `DHKEM-P521+ML-KEM-768` suite (`12,903` bytes),
/// expanding `padding_seed` via SHAKE-256 into `PQ_ONION_ROUTING_INFO_SIZE` random padding bytes.
pub fn construct_pq_onion_packet(
	hops: &[PqOnionHopSpec], padding_seed: &[u8; 32], associated_data: &[u8],
) -> Result<(PqOnionPacket, Vec<[u8; 32]>), PqOnionError> {
	let mut init_padding = vec![0u8; PQ_ONION_ROUTING_INFO_SIZE];
	let mut xof = Shake256::default();
	xof.update(b"lightning-pq-onion-init-padding-v1");
	xof.update(padding_seed);
	xof.finalize_xof().read(&mut init_padding);
	construct_pq_onion_packet_for_suite(
		PqOnionSuite::DhkemP521MlKem768,
		PQ_ONION_MAX_HOPS,
		hops,
		&init_padding,
		associated_data,
	)
}

/// Peels one layer of a `#3473` [`PqOnionPacket`] at a routing or final node using its
/// dedicated [`PqOnionKeypair`] (with expected `routing_info_size`).
pub fn peel_pq_onion_hop_with_size(
	packet: &PqOnionPacket, our_keypair: &PqOnionKeypair, expected_routing_info_size: usize,
	associated_data: &[u8],
) -> Result<PqPeeledHop, PqOnionError> {
	let suite = our_keypair.suite();
	let c = suite.ct_len();
	let r = expected_routing_info_size;
	if packet.version != PQ_ONION_VERSION {
		return Err(PqOnionError::UnsupportedVersion(packet.version));
	}
	if packet.kem_ciphertext.len() != c || packet.routing_info.len() != r {
		return Err(PqOnionError::MalformedHopRecord);
	}

	let ss = our_keypair.decapsulate(&packet.kem_ciphertext)?;
	let (rho, mu) = gen_rho_mu_from_shared_secret(&ss);
	let expected_hmac = compute_pq_onion_hmac(
		&mu,
		packet.version,
		&packet.kem_ciphertext,
		&packet.routing_info,
		associated_data,
	);
	if !fixed_time_eq(&expected_hmac, &packet.hmac) {
		return Err(PqOnionError::InvalidHmac);
	}

	let mut buf = vec![0u8; r * 2];
	buf[..r].copy_from_slice(&packet.routing_info);
	let mut chacha = ChaCha20::new(Key::new(rho), Nonce::new([0u8; 12]), 0);
	chacha.apply_keystream(&mut buf);

	let mut cursor = crate::io::Cursor::new(&buf[..r]);
	let payload_len_u64 =
		BigSize::read(&mut cursor).map_err(|_| PqOnionError::MalformedHopRecord)?.0;
	let pos = cursor.position() as usize;
	// Enforce minimal BigSize encoding per #3473 Step 5.
	if pos != bigsize_encoded_len(payload_len_u64) {
		return Err(PqOnionError::MalformedHopRecord);
	}
	let payload_len = payload_len_u64 as usize;
	let payload_end = pos.checked_add(payload_len).ok_or(PqOnionError::MalformedHopRecord)?;
	let hmac_end = payload_end.checked_add(32).ok_or(PqOnionError::MalformedHopRecord)?;
	if hmac_end > r {
		return Err(PqOnionError::MalformedHopRecord);
	}

	let payload = buf[pos..payload_end].to_vec();
	let mut next_hmac = [0u8; 32];
	next_hmac.copy_from_slice(&buf[payload_end..hmac_end]);
	let replay_tag = gen_replay_tag_from_shared_secret(&ss);

	if next_hmac == [0u8; 32] {
		return Ok(PqPeeledHop::Final { payload, shared_secret: ss, replay_tag });
	}

	let ct_end = hmac_end.checked_add(c).ok_or(PqOnionError::MalformedHopRecord)?;
	if ct_end > r {
		return Err(PqOnionError::MalformedHopRecord);
	}
	let next_ct = buf[hmac_end..ct_end].to_vec();
	let next_routing_info = buf[ct_end..ct_end + r].to_vec();

	Ok(PqPeeledHop::Forward {
		payload,
		next_packet: PqOnionPacket {
			version: packet.version,
			kem_ciphertext: next_ct,
			routing_info: next_routing_info,
			hmac: next_hmac,
		},
		shared_secret: ss,
		replay_tag,
	})
}

/// Peels one layer of a default 10-hop `DHKEM-P521+ML-KEM-768` [`PqOnionPacket`].
pub fn peel_pq_onion_hop(
	packet: &PqOnionPacket, our_keypair: &PqOnionKeypair, associated_data: &[u8],
) -> Result<PqPeeledHop, PqOnionError> {
	peel_pq_onion_hop_with_size(packet, our_keypair, PQ_ONION_ROUTING_INFO_SIZE, associated_data)
}

/// Creates a BOLT 4-formatted backward payment failure packet at the erring hop
/// using its hybrid shared secret `hop_shared_secret` (`um` + `ammag`).
pub fn create_pq_onion_failure(
	hop_shared_secret: &[u8; 32], failure_msg: &[u8],
) -> Result<Vec<u8>, PqOnionError> {
	let max_msg_len = PQ_FAILURE_PACKET_LEN - 4;
	if failure_msg.len() > max_msg_len {
		return Err(PqOnionError::FailurePayloadTooLarge);
	}
	let pad_len = max_msg_len - failure_msg.len();
	let mut body = Vec::with_capacity(PQ_FAILURE_PACKET_LEN);
	body.extend_from_slice(&(failure_msg.len() as u16).to_be_bytes());
	body.extend_from_slice(failure_msg);
	body.extend_from_slice(&(pad_len as u16).to_be_bytes());
	body.resize(PQ_FAILURE_PACKET_LEN, 0u8);

	let um = gen_um_from_shared_secret(hop_shared_secret);
	let mut hmac_eng = HmacEngine::<Sha256>::new(&um);
	hmac_eng.input(&body);
	let mac = Hmac::from_engine(hmac_eng).to_byte_array();

	let mut packet = Vec::with_capacity(32 + PQ_FAILURE_PACKET_LEN);
	packet.extend_from_slice(&mac);
	packet.extend_from_slice(&body);
	obfuscate_pq_onion_failure(hop_shared_secret, &mut packet);
	Ok(packet)
}

/// Applies one backward ChaCha20 obfuscation/de-obfuscation layer (`ammag`) to a failure packet.
pub fn obfuscate_pq_onion_failure(hop_shared_secret: &[u8; 32], packet: &mut [u8]) {
	let ammag = gen_ammag_from_shared_secret(hop_shared_secret);
	let mut chacha = ChaCha20::new(Key::new(ammag), Nonce::new([0u8; 12]), 0);
	chacha.apply_keystream(packet);
}

/// Decrypts a backward payment failure packet at the origin node using the
/// per-hop shared secrets returned by [`construct_pq_onion_packet`].
pub fn decrypt_pq_onion_failure(
	hop_shared_secrets: &[[u8; 32]], encrypted_packet: &[u8],
) -> Result<(usize, Vec<u8>), PqOnionError> {
	if encrypted_packet.len() < 36 {
		return Err(PqOnionError::FailureDecryptionFailed);
	}
	let mut buf = encrypted_packet.to_vec();
	for (hop_idx, ss) in hop_shared_secrets.iter().enumerate() {
		obfuscate_pq_onion_failure(ss, &mut buf);
		let um = gen_um_from_shared_secret(ss);
		let mut hmac_eng = HmacEngine::<Sha256>::new(&um);
		hmac_eng.input(&buf[32..]);
		let expected_mac = Hmac::from_engine(hmac_eng).to_byte_array();
		if fixed_time_eq(&expected_mac, &buf[..32]) {
			let msg_len = u16::from_be_bytes([buf[32], buf[33]]) as usize;
			if 34 + msg_len > buf.len() {
				return Err(PqOnionError::FailureDecryptionFailed);
			}
			return Ok((hop_idx, buf[34..34 + msg_len].to_vec()));
		}
	}
	Err(PqOnionError::FailureDecryptionFailed)
}

/// Encodes a validated 1,251-byte `DHKEM-P521+ML-KEM-768` PQ onion public key as a BOLT 1
/// canonical TLV (`type = 65543`, `len = 1251`) for `UnsignedNodeAnnouncement::excess_data`.
pub fn encode_pq_onion_node_tlv(pk_bytes: &[u8]) -> Result<Vec<u8>, PqOnionError> {
	validate_pq_onion_pk(PqOnionSuite::DhkemP521MlKem768, pk_bytes)?;
	let mut buf = Vec::with_capacity(8 + pk_bytes.len());
	BigSize(NODE_ANNOUNCEMENT_TLV_PQ_ONION_PK)
		.write(&mut buf)
		.map_err(|_| PqOnionError::InvalidTlv("failed to write TLV type"))?;
	BigSize(pk_bytes.len() as u64)
		.write(&mut buf)
		.map_err(|_| PqOnionError::InvalidTlv("failed to write TLV length"))?;
	buf.extend_from_slice(pk_bytes);
	Ok(buf)
}

/// Decodes and validates an optional 1,251-byte `DHKEM-P521+ML-KEM-768` PQ onion public key TLV
/// (`type = 65543`) from a `node_announcement` `excess_data` TLV stream.
pub fn decode_pq_onion_node_tlv(
	excess_data: &[u8],
) -> Result<Option<[u8; DHKEM_P521_MLKEM768_PK_LEN]>, PqOnionError> {
	let mut cursor = crate::io::Cursor::new(excess_data);
	let mut prev_type: Option<u64> = None;
	let mut found: Option<[u8; DHKEM_P521_MLKEM768_PK_LEN]> = None;

	while (cursor.position() as usize) < excess_data.len() {
		let tlv_type = BigSize::read(&mut cursor)
			.map_err(|_| PqOnionError::InvalidTlv("malformed TLV type"))?
			.0;
		if let Some(prev) = prev_type {
			if tlv_type <= prev {
				return Err(PqOnionError::InvalidTlv("non-canonical TLV ordering"));
			}
		}
		prev_type = Some(tlv_type);

		let tlv_len = BigSize::read(&mut cursor)
			.map_err(|_| PqOnionError::InvalidTlv("malformed TLV length"))?
			.0 as usize;
		let pos = cursor.position() as usize;
		let end = pos
			.checked_add(tlv_len)
			.ok_or(PqOnionError::InvalidTlv("TLV length overflow"))?;
		if end > excess_data.len() {
			return Err(PqOnionError::InvalidTlv("truncated TLV value"));
		}
		let val = &excess_data[pos..end];
		cursor.set_position(end as u64);

		if tlv_type == NODE_ANNOUNCEMENT_TLV_PQ_ONION_PK {
			let pk: [u8; DHKEM_P521_MLKEM768_PK_LEN] = val
				.try_into()
				.map_err(|_| PqOnionError::InvalidTlv("PQ onion TLV must be 1251 bytes"))?;
			validate_pq_onion_pk(PqOnionSuite::DhkemP521MlKem768, &pk)?;
			found = Some(pk);
		} else if tlv_type % 2 == 0 {
			return Err(PqOnionError::InvalidTlv("unknown even TLV type"));
		}
	}

	Ok(found)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn det_seed(tag: &[u8], len: usize) -> Vec<u8> {
		let mut xof = Shake256::default();
		xof.update(tag);
		let mut out = vec![0u8; len];
		xof.finalize_xof().read(&mut out);
		out
	}

	fn run_roundtrip(suite: PqOnionSuite, max_hops: usize, hop_count: usize) {
		let hops_kp: Vec<PqOnionKeypair> = (0..hop_count)
			.map(|i| PqOnionKeypair::derive_from_seed(suite, &[(i + 1) as u8; 32]))
			.collect();
		let specs: Vec<PqOnionHopSpec> = hops_kp
			.iter()
			.enumerate()
			.map(|(i, kp)| PqOnionHopSpec {
				kem_pk: kp.public_key_bytes(),
				payload: vec![(0x10 + i) as u8; 40 + i * 3],
				encaps_seed: det_seed(&[b'e', i as u8], suite.encaps_seed_len()),
			})
			.collect();

		let r = suite.routing_info_size(max_hops);
		let init_pad = det_seed(b"init-pad", r);
		let ad = [0xab; 32];
		let (packet, secrets) =
			construct_pq_onion_packet_for_suite(suite, max_hops, &specs, &init_pad, &ad).unwrap();
		let wire = packet.to_bytes();
		assert_eq!(wire.len(), suite.packet_len(max_hops));
		let decoded = PqOnionPacket::from_bytes_for_suite(suite, max_hops, &wire).unwrap();
		assert_eq!(decoded, packet);

		let mut cur = decoded;
		for (i, kp) in hops_kp.iter().enumerate() {
			let peeled = peel_pq_onion_hop_with_size(&cur, kp, r, &ad).unwrap();
			match peeled {
				PqPeeledHop::Forward { payload, next_packet, shared_secret, replay_tag } => {
					assert!(i + 1 < hop_count);
					assert_eq!(payload, specs[i].payload);
					assert_eq!(shared_secret, secrets[i]);
					assert_eq!(replay_tag, gen_replay_tag_from_shared_secret(&secrets[i]));
					cur = next_packet;
				},
				PqPeeledHop::Final { payload, shared_secret, replay_tag } => {
					assert_eq!(i + 1, hop_count);
					assert_eq!(payload, specs[i].payload);
					assert_eq!(shared_secret, secrets[i]);
					assert_eq!(replay_tag, gen_replay_tag_from_shared_secret(&secrets[i]));
				},
			}
		}
	}

	#[test]
	fn pq_onion_roundtrip_1_3_and_max_10_hops() {
		run_roundtrip(PqOnionSuite::DhkemP521MlKem768, 10, 1);
		run_roundtrip(PqOnionSuite::DhkemP521MlKem768, 10, 3);
		run_roundtrip(PqOnionSuite::DhkemP521MlKem768, 10, 10);
		run_roundtrip(PqOnionSuite::DhkemSecp256k1MlKem768, 10, 3);
		run_roundtrip(PqOnionSuite::MlKem768, 10, 3);
	}

	#[test]
	fn pq_onion_rejects_tampered_version_hmac_ciphertext_and_associated_data() {
		let kp0 = PqOnionKeypair::derive_from_seed(PqOnionSuite::DhkemP521MlKem768, &[1; 32]);
		let kp1 = PqOnionKeypair::derive_from_seed(PqOnionSuite::DhkemP521MlKem768, &[2; 32]);
		let specs = vec![
			PqOnionHopSpec {
				kem_pk: kp0.public_key_bytes(),
				payload: vec![1, 2, 3, 4],
				encaps_seed: det_seed(b"h0", PqOnionSuite::DhkemP521MlKem768.encaps_seed_len()),
			},
			PqOnionHopSpec {
				kem_pk: kp1.public_key_bytes(),
				payload: vec![5, 6, 7, 8],
				encaps_seed: det_seed(b"h1", PqOnionSuite::DhkemP521MlKem768.encaps_seed_len()),
			},
		];
		let ad = [0x99; 32];
		let (packet, _) = construct_pq_onion_packet(&specs, &[0x42; 32], &ad).unwrap();

		assert_eq!(peel_pq_onion_hop(&packet, &kp0, &[0xcc; 32]), Err(PqOnionError::InvalidHmac));

		let mut bad_ct = packet.clone();
		bad_ct.kem_ciphertext[100] ^= 0x01;
		assert_eq!(peel_pq_onion_hop(&bad_ct, &kp0, &ad), Err(PqOnionError::InvalidHmac));

		let mut bad_ri = packet.clone();
		bad_ri.routing_info[0] ^= 0x80;
		assert_eq!(peel_pq_onion_hop(&bad_ri, &kp0, &ad), Err(PqOnionError::InvalidHmac));

		// Version byte is bound into HMAC and rejected if altered.
		let mut bad_ver = packet;
		bad_ver.version = 0x02;
		assert_eq!(peel_pq_onion_hop(&bad_ver, &kp0, &ad), Err(PqOnionError::UnsupportedVersion(2)));
	}

	#[test]
	fn pq_onion_failure_wrapping_and_unwrapping_across_4_hops() {
		let kps: Vec<PqOnionKeypair> = (1..=4u8)
			.map(|b| PqOnionKeypair::derive_from_seed(PqOnionSuite::DhkemP521MlKem768, &[b; 32]))
			.collect();
		let specs: Vec<PqOnionHopSpec> = kps
			.iter()
			.enumerate()
			.map(|(i, kp)| PqOnionHopSpec {
				kem_pk: kp.public_key_bytes(),
				payload: vec![0x20 + i as u8; 24],
				encaps_seed: det_seed(
					&[b'f', i as u8],
					PqOnionSuite::DhkemP521MlKem768.encaps_seed_len(),
				),
			})
			.collect();
		let (_, secrets) = construct_pq_onion_packet(&specs, &[0x55; 32], &[0x11; 32]).unwrap();

		let failure_msg = b"\x10\x07temporary_channel_failure";
		let mut err_pkt = create_pq_onion_failure(&secrets[2], failure_msg).unwrap();
		obfuscate_pq_onion_failure(&secrets[1], &mut err_pkt);
		obfuscate_pq_onion_failure(&secrets[0], &mut err_pkt);

		let (hop_idx, decrypted) = decrypt_pq_onion_failure(&secrets, &err_pkt).unwrap();
		assert_eq!(hop_idx, 2);
		assert_eq!(decrypted, failure_msg);
	}

	#[test]
	fn pq_onion_policy_route_selection_and_tlv_roundtrip() {
		let mut pq_feat = NodeFeatures::empty();
		pq_feat.set_pq_onion_mlkem_optional();
		let classical_feat = NodeFeatures::empty();

		assert_eq!(
			select_onion_mode(PqOnionPolicy::PqOnionStrict, &[(&pq_feat, true), (&pq_feat, true)]),
			Ok(OnionMode::HybridPqMlKem768)
		);
		assert_eq!(
			select_onion_mode(
				PqOnionPolicy::PqOnionStrict,
				&[(&pq_feat, true), (&classical_feat, false)]
			),
			Err(PqOnionError::RouteMissingPqOnion)
		);
		assert_eq!(
			select_onion_mode(
				PqOnionPolicy::PqOnionPreferred,
				&[(&pq_feat, true), (&classical_feat, false)]
			),
			Ok(OnionMode::ClassicalSphinx)
		);
		assert_eq!(
			select_onion_mode(PqOnionPolicy::ClassicalOnly, &[(&pq_feat, true)]),
			Ok(OnionMode::ClassicalSphinx)
		);

		let kp = PqOnionKeypair::derive_from_seed(PqOnionSuite::DhkemP521MlKem768, &[0x88; 32]);
		let tlv = encode_pq_onion_node_tlv(&kp.public_key_bytes()).unwrap();
		assert_eq!(
			decode_pq_onion_node_tlv(&tlv).unwrap().as_ref().map(|a| a.as_slice()),
			Some(kp.public_key_bytes().as_slice())
		);
	}
}
