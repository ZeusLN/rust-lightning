// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Experimental Milestone M4 hybrid post-quantum BOLT 4 onion routing
//! (Sphinx + FIPS 203 ML-KEM-768), tracking Delving Bitcoin #3473.
//!
//! Combines classical secp256k1 ECDH key blinding with per-hop ML-KEM-768
//! ciphertexts via an IND-CCA2-preserving hybrid KEM combiner so onion routing
//! privacy holds if either secp256k1 ECDH or ML-KEM-768 remains secure.

use crate::ln::msgs::DecodeError;
use crate::ln::onion_utils::{
	gen_ammag_from_shared_secret, gen_rho_mu_from_shared_secret, gen_um_from_shared_secret,
	next_hop_pubkey,
};
use crate::ln::pq_transport::{
	combine_hybrid_shared_secret, encapsulate_mlkem768, validate_mlkem768_ek, PqTransportKeypair,
	MLKEM768_CT_LEN, MLKEM768_EK_LEN,
};
use crate::prelude::*;
use crate::sign::{NodeSigner, Recipient};
use crate::types::features::NodeFeatures;
use crate::util::ser::{BigSize, Readable, Writeable, Writer};

use bitcoin::hashes::cmp::fixed_time_eq;
use bitcoin::hashes::hmac::{Hmac, HmacEngine};
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::secp256k1::ecdh::SharedSecret;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use chacha20_poly1305::chacha20::{ChaCha20, Key, Nonce};

/// Wire version byte for hybrid secp256k1 + ML-KEM-768 BOLT 4 onion packets.
pub const PQ_ONION_VERSION: u8 = 0x01;
/// Maximum number of hops supported in a fixed-size hybrid PQ onion packet.
pub const PQ_ONION_MAX_HOPS: usize = 10;
/// Fixed-size encrypted `routing_info` payload buffer (`12,800` bytes),
/// sized to carry up to 10 hops including 1,088-byte per-hop ML-KEM-768
/// ciphertexts while staying well inside BOLT's 65,535-byte message cap.
pub const PQ_ONION_ROUTING_INFO_SIZE: usize = 12_800;
/// Total serialized wire size of a `PqOnionPacket`:
/// `version(1) + ephemeral_pubkey(33) + kem_ciphertext(1088) + routing_info(12800) + hmac(32) = 13954`.
pub const PQ_ONION_PACKET_LEN: usize = 1 + 33 + MLKEM768_CT_LEN + PQ_ONION_ROUTING_INFO_SIZE + 32;
/// Experimental odd TLV type on `update_add_htlc` (`>= 65536`) carrying a `PqOnionPacket`.
pub const TLV_UPDATE_ADD_HTLC_PQ_ONION: u64 = 65539;
/// Fixed minimum failure packet plaintext length (matches classical BOLT 4).
pub const PQ_FAILURE_PACKET_LEN: usize = 256;

const PQ_ONION_COMBINER_DOMAIN: &[u8] = b"lightning-pq-onion-v1";

/// Error returned by hybrid PQ onion construction, peeling, or route selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqOnionError {
	/// Route has zero hops or exceeds `PQ_ONION_MAX_HOPS`.
	InvalidHopCount(usize),
	/// Hop payloads + per-hop ML-KEM ciphertexts exceed `PQ_ONION_ROUTING_INFO_SIZE`.
	RoutingInfoOverflow,
	/// Unsupported PQ onion version byte.
	UnsupportedVersion(u8),
	/// Invalid secp256k1 public key or blinding tweak.
	InvalidSecpKey,
	/// Invalid ML-KEM-768 encapsulation key or ciphertext encoding.
	InvalidMlKemEncoding,
	/// Onion packet HMAC verification failed.
	InvalidHmac,
	/// Truncated or malformed decrypted hop payload record.
	MalformedHopRecord,
	/// NodeSigner ECDH operation failed.
	EcdhFailed,
	/// Route does not support PQ onion routing under `PqOnionStrict`.
	RouteMissingPqOnion,
	/// Failure packet decryption failed at every hop.
	FailureDecryptionFailed,
	/// Failure payload exceeds `PQ_FAILURE_PACKET_LEN - 34` bytes.
	FailurePayloadTooLarge,
}

/// Operator policy for BOLT 4 onion routing mode selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqOnionPolicy {
	/// Require hybrid PQ onion routing on every hop; fail if any hop lacks
	/// `option_pq_onion_mlkem` (`1008/1009`) or a validated ML-KEM-768 key.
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
	/// Hybrid secp256k1 + ML-KEM-768 PQ onion (`version = 0x01`).
	HybridPqMlKem768,
	/// Classical BOLT 4 Sphinx onion (`version = 0x00`).
	ClassicalSphinx,
}

/// Selects the onion routing mode for a route given `policy` and each hop's
/// advertised `NodeFeatures` plus whether a validated ML-KEM-768 encapsulation
/// key is known for that hop.
pub fn select_onion_mode(
	policy: PqOnionPolicy, route_hops: &[(&NodeFeatures, bool)],
) -> Result<OnionMode, PqOnionError> {
	let all_pq = !route_hops.is_empty()
		&& route_hops.len() <= PQ_ONION_MAX_HOPS
		&& route_hops
			.iter()
			.all(|(features, has_ek)| features.supports_pq_onion_mlkem() && *has_ek);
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

/// Per-hop target information supplied by the sender when building a hybrid PQ onion.
#[derive(Clone, Debug)]
pub struct PqOnionHopSpec {
	/// Hop's classical secp256k1 `node_id`.
	pub node_id: PublicKey,
	/// Hop's validated 1,184-byte static ML-KEM-768 encapsulation key.
	pub mlkem_ek: [u8; MLKEM768_EK_LEN],
	/// Hop-specific BOLT 4 TLV payload bytes.
	pub payload: Vec<u8>,
	/// 32 fresh random bytes used as the FIPS 203 encapsulation seed for this hop.
	pub encaps_seed: [u8; 32],
}

/// Constant-size (`13,954`-byte) hybrid secp256k1 + ML-KEM-768 BOLT 4 onion packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqOnionPacket {
	/// Packet format version (`0x01`).
	pub version: u8,
	/// Blinded classical secp256k1 ephemeral public key for the current hop.
	pub ephemeral_pubkey: [u8; 33],
	/// ML-KEM-768 ciphertext encapsulated to the current hop's static ML-KEM key.
	pub kem_ciphertext: [u8; MLKEM768_CT_LEN],
	/// Fixed-size (`12,800`-byte) ChaCha20-encrypted layered routing payload.
	pub routing_info: Vec<u8>,
	/// HMAC-SHA256 over `routing_info || kem_ciphertext || associated_data`.
	pub hmac: [u8; 32],
}

impl Writeable for PqOnionPacket {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), crate::io::Error> {
		if self.routing_info.len() != PQ_ONION_ROUTING_INFO_SIZE {
			return Err(crate::io::ErrorKind::InvalidInput.into());
		}
		self.version.write(w)?;
		w.write_all(&self.ephemeral_pubkey)?;
		w.write_all(&self.kem_ciphertext)?;
		w.write_all(&self.routing_info)?;
		w.write_all(&self.hmac)
	}
}

impl Readable for PqOnionPacket {
	fn read<R: crate::io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		let version: u8 = Readable::read(r)?;
		let mut ephemeral_pubkey = [0u8; 33];
		r.read_exact(&mut ephemeral_pubkey)?;
		let mut kem_ciphertext = [0u8; MLKEM768_CT_LEN];
		r.read_exact(&mut kem_ciphertext)?;
		let mut routing_info = vec![0u8; PQ_ONION_ROUTING_INFO_SIZE];
		r.read_exact(&mut routing_info)?;
		let mut hmac = [0u8; 32];
		r.read_exact(&mut hmac)?;
		Ok(Self { version, ephemeral_pubkey, kem_ciphertext, routing_info, hmac })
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
		/// Hybrid combined shared secret for this hop (used for failure obfuscation).
		shared_secret: [u8; 32],
	},
	/// Final recipient (`next_hmac == [0; 32]`).
	Final {
		/// Decrypted TLV payload intended for the final recipient.
		payload: Vec<u8>,
		/// Hybrid combined shared secret for this hop (used for failure creation).
		shared_secret: [u8; 32],
	},
}

/// Combines a hop's classical secp256k1 ECDH secret and ML-KEM-768 shared
/// secret via an IND-CCA2-preserving domain-separated combiner.
pub fn pq_onion_kem_combine(
	ecdh_ss: &[u8; 32], mlkem_ss: &[u8; 32], mlkem_ct: &[u8; MLKEM768_CT_LEN],
	hop_mlkem_ek: &[u8; MLKEM768_EK_LEN],
) -> [u8; 32] {
	combine_hybrid_shared_secret(
		PQ_ONION_COMBINER_DOMAIN,
		ecdh_ss,
		mlkem_ss,
		mlkem_ct,
		hop_mlkem_ek,
	)
}

fn gen_pad_key(session_key: &SecretKey) -> [u8; 32] {
	let mut hmac = HmacEngine::<Sha256>::new(b"pad");
	hmac.input(&session_key[..]);
	Hmac::from_engine(hmac).to_byte_array()
}

fn compute_pq_onion_hmac(
	mu: &[u8; 32], routing_info: &[u8], kem_ct: &[u8; MLKEM768_CT_LEN], associated_data: &[u8],
) -> [u8; 32] {
	let mut eng = HmacEngine::<Sha256>::new(mu);
	eng.input(routing_info);
	eng.input(kem_ct);
	eng.input(associated_data);
	Hmac::from_engine(eng).to_byte_array()
}

fn bigsize_encoded_len(v: u64) -> usize {
	let mut tmp = Vec::with_capacity(9);
	BigSize(v).write(&mut tmp).expect("Vec write cannot fail");
	tmp.len()
}

/// Constructs a constant-size hybrid secp256k1 + ML-KEM-768 BOLT 4 onion packet
/// along with the per-hop hybrid shared secrets (needed by the sender to
/// decrypt backward payment failure packets).
pub fn construct_pq_onion_packet(
	hops: &[PqOnionHopSpec], session_key: &SecretKey, associated_data: &[u8],
) -> Result<(PqOnionPacket, Vec<[u8; 32]>), PqOnionError> {
	if hops.is_empty() || hops.len() > PQ_ONION_MAX_HOPS {
		return Err(PqOnionError::InvalidHopCount(hops.len()));
	}
	let n = hops.len();

	// Compute per-hop slot sizes and verify total fits inside PQ_ONION_ROUTING_INFO_SIZE.
	let mut hop_sizes = Vec::with_capacity(n);
	let mut total_size = 0usize;
	for (i, hop) in hops.iter().enumerate() {
		validate_mlkem768_ek(&hop.mlkem_ek).map_err(|_| PqOnionError::InvalidMlKemEncoding)?;
		let base = bigsize_encoded_len(hop.payload.len() as u64)
			.checked_add(hop.payload.len())
			.and_then(|v| v.checked_add(32))
			.ok_or(PqOnionError::RoutingInfoOverflow)?;
		let sz = if i + 1 < n {
			base.checked_add(MLKEM768_CT_LEN).ok_or(PqOnionError::RoutingInfoOverflow)?
		} else {
			base
		};
		total_size = total_size.checked_add(sz).ok_or(PqOnionError::RoutingInfoOverflow)?;
		hop_sizes.push(sz);
	}
	if total_size > PQ_ONION_ROUTING_INFO_SIZE {
		return Err(PqOnionError::RoutingInfoOverflow);
	}

	// Forward pass: derive blinded secp256k1 ephemeral keys, encapsulate ML-KEM-768
	// per hop, and compute hybrid combined shared secrets + (rho, mu) keys.
	let secp = Secp256k1::new();
	let mut cur_priv = *session_key;
	let mut cur_pub = PublicKey::from_secret_key(&secp, &cur_priv);
	let initial_ephemeral_pubkey = cur_pub.serialize();

	let mut shared_secrets = Vec::with_capacity(n);
	let mut rhos = Vec::with_capacity(n);
	let mut mus = Vec::with_capacity(n);
	let mut kem_cts = Vec::with_capacity(n);

	for (i, hop) in hops.iter().enumerate() {
		let ecdh_ss = SharedSecret::new(&hop.node_id, &cur_priv).secret_bytes();
		let (mlkem_ss, kem_ct) = encapsulate_mlkem768(&hop.mlkem_ek, &hop.encaps_seed)
			.map_err(|_| PqOnionError::InvalidMlKemEncoding)?;
		let combined_ss = pq_onion_kem_combine(&ecdh_ss, &mlkem_ss, &kem_ct, &hop.mlkem_ek);
		let (rho, mu) = gen_rho_mu_from_shared_secret(&combined_ss);

		shared_secrets.push(combined_ss);
		rhos.push(rho);
		mus.push(mu);
		kem_cts.push(kem_ct);

		if i + 1 < n {
			let blinding_factor = {
				let mut sha = Sha256::engine();
				sha.input(&cur_pub.serialize());
				sha.input(&combined_ss);
				Sha256::from_engine(sha).to_byte_array()
			};
			let scalar = bitcoin::secp256k1::Scalar::from_be_bytes(blinding_factor)
				.map_err(|_| PqOnionError::InvalidSecpKey)?;
			cur_priv = cur_priv
				.mul_tweak(&scalar)
				.map_err(|_| PqOnionError::InvalidSecpKey)?;
			cur_pub = PublicKey::from_secret_key(&secp, &cur_priv);
		}
	}

	// Build exact Sphinx deterministic filler so intermediate hop HMACs match
	// when each hop appends zeros and decrypts with ChaCha20(rho[i]).
	let mut filler = Vec::with_capacity(total_size);
	let mut total_shifted = 0usize;
	for i in 0..n - 1 {
		let shift = hop_sizes[i];
		let mut stream = vec![0u8; PQ_ONION_ROUTING_INFO_SIZE + shift];
		let mut chacha = ChaCha20::new(Key::new(rhos[i]), Nonce::new([0u8; 12]), 0);
		chacha.apply_keystream(&mut stream);

		filler.resize(total_shifted + shift, 0u8);
		let offset = PQ_ONION_ROUTING_INFO_SIZE - total_shifted;
		for j in 0..filler.len() {
			filler[j] ^= stream[offset + j];
		}
		total_shifted += shift;
	}

	// Backward pass: wrap hop records from final hop n-1 back to hop 0.
	let mut routing_info = vec![0u8; PQ_ONION_ROUTING_INFO_SIZE];
	let pad_key = gen_pad_key(session_key);
	let mut pad_chacha = ChaCha20::new(Key::new(pad_key), Nonce::new([0u8; 12]), 0);
	pad_chacha.apply_keystream(&mut routing_info);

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

		routing_info.copy_within(0..PQ_ONION_ROUTING_INFO_SIZE - shift, shift);
		routing_info[..shift].copy_from_slice(&record);

		let mut chacha = ChaCha20::new(Key::new(rhos[i]), Nonce::new([0u8; 12]), 0);
		chacha.apply_keystream(&mut routing_info);

		if i == n - 1 && !filler.is_empty() {
			let start = PQ_ONION_ROUTING_INFO_SIZE - filler.len();
			routing_info[start..].copy_from_slice(&filler);
		}

		next_hmac = compute_pq_onion_hmac(&mus[i], &routing_info, &kem_cts[i], associated_data);
	}

	let packet = PqOnionPacket {
		version: PQ_ONION_VERSION,
		ephemeral_pubkey: initial_ephemeral_pubkey,
		kem_ciphertext: kem_cts[0],
		routing_info,
		hmac: next_hmac,
	};
	Ok((packet, shared_secrets))
}

/// Peels one layer of a [`PqOnionPacket`] at a routing or recipient node using
/// its `NodeSigner` (secp256k1 ECDH) and static `PqTransportKeypair` (ML-KEM-768 decaps).
pub fn peel_pq_onion_hop<NS: NodeSigner>(
	packet: &PqOnionPacket, node_signer: &NS, our_mlkem: &PqTransportKeypair,
	associated_data: &[u8],
) -> Result<PqPeeledHop, PqOnionError> {
	if packet.version != PQ_ONION_VERSION {
		return Err(PqOnionError::UnsupportedVersion(packet.version));
	}
	if packet.routing_info.len() != PQ_ONION_ROUTING_INFO_SIZE {
		return Err(PqOnionError::MalformedHopRecord);
	}

	let eph_pub =
		PublicKey::from_slice(&packet.ephemeral_pubkey).map_err(|_| PqOnionError::InvalidSecpKey)?;
	let ecdh_ss = node_signer
		.ecdh(Recipient::Node, &eph_pub, None)
		.map_err(|_| PqOnionError::EcdhFailed)?
		.secret_bytes();
	let mlkem_ss = our_mlkem
		.decapsulate(&packet.kem_ciphertext)
		.map_err(|_| PqOnionError::InvalidMlKemEncoding)?;
	let our_ek = our_mlkem.encapsulation_key_bytes();
	let combined_ss = pq_onion_kem_combine(&ecdh_ss, &mlkem_ss, &packet.kem_ciphertext, &our_ek);

	let (rho, mu) = gen_rho_mu_from_shared_secret(&combined_ss);
	let expected_hmac =
		compute_pq_onion_hmac(&mu, &packet.routing_info, &packet.kem_ciphertext, associated_data);
	if !fixed_time_eq(&expected_hmac, &packet.hmac) {
		return Err(PqOnionError::InvalidHmac);
	}

	let mut buf = vec![0u8; PQ_ONION_ROUTING_INFO_SIZE * 2];
	buf[..PQ_ONION_ROUTING_INFO_SIZE].copy_from_slice(&packet.routing_info);
	let mut chacha = ChaCha20::new(Key::new(rho), Nonce::new([0u8; 12]), 0);
	chacha.apply_keystream(&mut buf);

	let mut cursor = crate::io::Cursor::new(&buf[..PQ_ONION_ROUTING_INFO_SIZE]);
	let payload_len =
		BigSize::read(&mut cursor).map_err(|_| PqOnionError::MalformedHopRecord)?.0 as usize;
	let pos = cursor.position() as usize;
	let payload_end = pos.checked_add(payload_len).ok_or(PqOnionError::MalformedHopRecord)?;
	let hmac_end = payload_end.checked_add(32).ok_or(PqOnionError::MalformedHopRecord)?;
	if hmac_end > PQ_ONION_ROUTING_INFO_SIZE {
		return Err(PqOnionError::MalformedHopRecord);
	}

	let payload = buf[pos..payload_end].to_vec();
	let mut next_hmac = [0u8; 32];
	next_hmac.copy_from_slice(&buf[payload_end..hmac_end]);

	if next_hmac == [0u8; 32] {
		return Ok(PqPeeledHop::Final { payload, shared_secret: combined_ss });
	}

	let ct_end = hmac_end
		.checked_add(MLKEM768_CT_LEN)
		.ok_or(PqOnionError::MalformedHopRecord)?;
	if ct_end > PQ_ONION_ROUTING_INFO_SIZE {
		return Err(PqOnionError::MalformedHopRecord);
	}
	let mut next_kem_ct = [0u8; MLKEM768_CT_LEN];
	next_kem_ct.copy_from_slice(&buf[hmac_end..ct_end]);

	let next_routing_info = buf[ct_end..ct_end + PQ_ONION_ROUTING_INFO_SIZE].to_vec();
	let secp = Secp256k1::verification_only();
	let next_eph = next_hop_pubkey(&secp, eph_pub, &combined_ss)
		.map_err(|_| PqOnionError::InvalidSecpKey)?;

	Ok(PqPeeledHop::Forward {
		payload,
		next_packet: PqOnionPacket {
			version: PQ_ONION_VERSION,
			ephemeral_pubkey: next_eph.serialize(),
			kem_ciphertext: next_kem_ct,
			routing_info: next_routing_info,
			hmac: next_hmac,
		},
		shared_secret: combined_ss,
	})
}

/// Creates a hybrid-PQ-protected backward onion failure packet at the failing hop.
pub fn create_pq_onion_failure(
	hop_shared_secret: &[u8; 32], failure_payload: &[u8],
) -> Result<Vec<u8>, PqOnionError> {
	// Layout before encryption: hmac(32) || len(2) || failure_payload || pad_len(2) || zeros
	let max_payload = PQ_FAILURE_PACKET_LEN - 32 - 2 - 2;
	if failure_payload.len() > max_payload {
		return Err(PqOnionError::FailurePayloadTooLarge);
	}
	let pad_len = max_payload - failure_payload.len();
	let mut body = Vec::with_capacity(PQ_FAILURE_PACKET_LEN - 32);
	body.extend_from_slice(&(failure_payload.len() as u16).to_be_bytes());
	body.extend_from_slice(failure_payload);
	body.extend_from_slice(&(pad_len as u16).to_be_bytes());
	body.resize(PQ_FAILURE_PACKET_LEN - 32, 0u8);

	let um = gen_um_from_shared_secret(hop_shared_secret);
	let mut hmac_eng = HmacEngine::<Sha256>::new(&um);
	hmac_eng.input(&body);
	let mac = Hmac::from_engine(hmac_eng).to_byte_array();

	let mut packet = Vec::with_capacity(PQ_FAILURE_PACKET_LEN);
	packet.extend_from_slice(&mac);
	packet.extend_from_slice(&body);
	obfuscate_pq_onion_failure(hop_shared_secret, &mut packet);
	Ok(packet)
}

/// Adds one backward obfuscation layer to a PQ onion failure packet at an intermediate hop.
pub fn obfuscate_pq_onion_failure(hop_shared_secret: &[u8; 32], packet: &mut [u8]) {
	let ammag = gen_ammag_from_shared_secret(hop_shared_secret);
	let mut chacha = ChaCha20::new(Key::new(ammag), Nonce::new([0u8; 12]), 0);
	chacha.apply_keystream(packet);
}

/// Unwraps a backward PQ onion failure packet at the sender using the per-hop
/// hybrid shared secrets returned by [`construct_pq_onion_packet`].
///
/// Returns `(failing_hop_index, failure_payload)`.
pub fn decrypt_pq_onion_failure(
	hop_shared_secrets: &[[u8; 32]], encrypted_packet: &[u8],
) -> Result<(usize, Vec<u8>), PqOnionError> {
	if encrypted_packet.len() < 36 {
		return Err(PqOnionError::FailureDecryptionFailed);
	}
	let mut buf = encrypted_packet.to_vec();
	for (idx, ss) in hop_shared_secrets.iter().enumerate() {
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
			return Ok((idx, buf[34..34 + msg_len].to_vec()));
		}
	}
	Err(PqOnionError::FailureDecryptionFailed)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::sign::KeysManager;

	fn make_hop_node(seed_byte: u8) -> (KeysManager, PqTransportKeypair, PublicKey) {
		let seed = [seed_byte; 32];
		let km = KeysManager::new(&seed, 1_700_000_000, 0, true);
		let pq = PqTransportKeypair::derive_from_seed(&seed);
		let node_id = km.get_node_id(Recipient::Node).unwrap();
		(km, pq, node_id)
	}

	fn run_roundtrip(num_hops: usize) {
		let nodes: Vec<_> = (0..num_hops).map(|i| make_hop_node(0x10 + i as u8)).collect();
		let specs: Vec<_> = nodes
			.iter()
			.enumerate()
			.map(|(i, (_, pq, pk))| PqOnionHopSpec {
				node_id: *pk,
				mlkem_ek: pq.encapsulation_key_bytes(),
				payload: format!("hop-payload-{i}-amt-{}", 1000 * (i + 1)).into_bytes(),
				encaps_seed: [0x80 + i as u8; 32],
			})
			.collect();
		let session_key = SecretKey::from_slice(&[0x42; 32]).unwrap();
		let ad = [0xaa; 32];

		let (packet0, sender_secrets) =
			construct_pq_onion_packet(&specs, &session_key, &ad).unwrap();
		assert_eq!(sender_secrets.len(), num_hops);

		// Verify wire serialization length is constant regardless of hop count.
		let mut wire = Vec::new();
		packet0.write(&mut wire).unwrap();
		assert_eq!(wire.len(), PQ_ONION_PACKET_LEN);
		let decoded = PqOnionPacket::read(&mut crate::io::Cursor::new(&wire)).unwrap();
		assert_eq!(decoded, packet0);

		let mut cur = decoded;
		for i in 0..num_hops {
			let (km, pq, _) = &nodes[i];
			let peeled = peel_pq_onion_hop(&cur, km, pq, &ad).unwrap();
			if i + 1 < num_hops {
				match peeled {
					PqPeeledHop::Forward { payload, next_packet, shared_secret } => {
						assert_eq!(payload, specs[i].payload);
						assert_eq!(shared_secret, sender_secrets[i]);
						assert_eq!(next_packet.routing_info.len(), PQ_ONION_ROUTING_INFO_SIZE);
						cur = next_packet;
					},
					PqPeeledHop::Final { .. } => panic!("unexpected final at hop {i}"),
				}
			} else {
				match peeled {
					PqPeeledHop::Final { payload, shared_secret } => {
						assert_eq!(payload, specs[i].payload);
						assert_eq!(shared_secret, sender_secrets[i]);
					},
					PqPeeledHop::Forward { .. } => panic!("expected final at last hop"),
				}
			}
		}
	}

	#[test]
	fn pq_onion_roundtrip_1_3_and_max_10_hops() {
		run_roundtrip(1);
		run_roundtrip(3);
		run_roundtrip(PQ_ONION_MAX_HOPS);
	}

	#[test]
	fn tampered_hmac_ciphertext_or_associated_data_rejected() {
		let nodes: Vec<_> = (0..3).map(|i| make_hop_node(0x30 + i as u8)).collect();
		let specs: Vec<_> = nodes
			.iter()
			.enumerate()
			.map(|(i, (_, pq, pk))| PqOnionHopSpec {
				node_id: *pk,
				mlkem_ek: pq.encapsulation_key_bytes(),
				payload: vec![i as u8; 48],
				encaps_seed: [0x90 + i as u8; 32],
			})
			.collect();
		let session_key = SecretKey::from_slice(&[0x55; 32]).unwrap();
		let ad = [0xbb; 32];
		let (packet, _) = construct_pq_onion_packet(&specs, &session_key, &ad).unwrap();

		// Wrong associated data fails HMAC.
		let (km0, pq0, _) = &nodes[0];
		assert_eq!(peel_pq_onion_hop(&packet, km0, pq0, &[0xcc; 32]), Err(PqOnionError::InvalidHmac));

		// Bit flip in ML-KEM ciphertext fails HMAC (implicit rejection + combiner binding).
		let mut bad_ct = packet.clone();
		bad_ct.kem_ciphertext[10] ^= 0x01;
		assert_eq!(peel_pq_onion_hop(&bad_ct, km0, pq0, &ad), Err(PqOnionError::InvalidHmac));

		// Bit flip in routing_info fails HMAC.
		let mut bad_ri = packet.clone();
		bad_ri.routing_info[100] ^= 0x80;
		assert_eq!(peel_pq_onion_hop(&bad_ri, km0, pq0, &ad), Err(PqOnionError::InvalidHmac));
	}

	#[test]
	fn pq_onion_failure_wrapping_and_unwrapping_across_4_hops() {
		let nodes: Vec<_> = (0..4).map(|i| make_hop_node(0x60 + i as u8)).collect();
		let specs: Vec<_> = nodes
			.iter()
			.enumerate()
			.map(|(i, (_, pq, pk))| PqOnionHopSpec {
				node_id: *pk,
				mlkem_ek: pq.encapsulation_key_bytes(),
				payload: vec![0xab; 32],
				encaps_seed: [0xa0 + i as u8; 32],
			})
			.collect();
		let session_key = SecretKey::from_slice(&[0x77; 32]).unwrap();
		let (_, secrets) = construct_pq_onion_packet(&specs, &session_key, &[0x11; 32]).unwrap();

		// Hop 2 fails and hops 1 and 0 obfuscate backwards.
		let failure_msg = b"temporary_channel_failure";
		let mut err_pkt = create_pq_onion_failure(&secrets[2], failure_msg).unwrap();
		obfuscate_pq_onion_failure(&secrets[1], &mut err_pkt);
		obfuscate_pq_onion_failure(&secrets[0], &mut err_pkt);

		let (hop_idx, decrypted) = decrypt_pq_onion_failure(&secrets, &err_pkt).unwrap();
		assert_eq!(hop_idx, 2);
		assert_eq!(decrypted, failure_msg);
	}

	#[test]
	fn pq_onion_policy_route_selection() {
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
			select_onion_mode(PqOnionPolicy::PqOnionStrict, &[(&pq_feat, false)]),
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
	}
}
