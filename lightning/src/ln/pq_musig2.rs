// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://opensource.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with the license.

//! 2-party MuSig2 aggregation for Hashstone dual-leaf P2MR funding outputs:
//! - secp256k1 BIP 327 MuSig2 over `bitcoin::secp256k1` (producing standard 64-byte BIP 340
//!   Schnorr signatures verified by `OP_CHECKSIG`).
//! - Hashstone P-521 (`secp521r1`) MuSig2 via `p521_bitcoin::musig2` (producing standard
//!   132-byte draft-4 / 131-byte draft-6 P-521 Schnorr signatures verified by `OP_CHECKSIG`).
//!
//! Funding trees carry two leaves (fast `secp_agg + P521_agg` leaf and triple-bagged
//! `secp_agg + P521_agg + SHRINCS_1 + SHRINCS_2` emergency leaf). Because BIP 342 commits to the
//! tapleaf hash in the sighash, two parallel single-use nonce sessions are exchanged per update.

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::secp256k1::{
	self, Keypair, Message, Parity, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey,
};
use p521::elliptic_curve::ops::Reduce;
use p521::elliptic_curve::sec1::ToSec1Point;
use p521::elliptic_curve::Group;
use p521::{FieldBytes as P521FieldBytes, ProjectivePoint as P521Point, Scalar as P521Scalar};
#[cfg(feature = "p521-draft4")]
use p521_bitcoin::v4 as p521_draft;
#[cfg(not(feature = "p521-draft4"))]
use p521_bitcoin::v6 as p521_draft;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

use crate::ln::chan_utils_p2mr::{P521PublicKey, SECP_SCHNORR_SIG_SIZE};
use crate::ln::msgs::DecodeError;
use crate::util::ser::{Readable, Writeable, Writer};

use crate::prelude::*;

/// Byte length of a secp256k1 MuSig2 public nonce pair (`R1(33) || R2(33)`).
pub const SECP_MUSIG2_PUBNONCE_SIZE: usize = 66;
/// Byte length of a secp256k1 MuSig2 partial signature scalar.
pub const SECP_MUSIG2_PARTIAL_SIG_SIZE: usize = 32;
/// Byte length of a P-521 MuSig2 public nonce pair (`U(66) || V(66)`).
pub const P521_MUSIG2_PUBNONCE_SIZE: usize = 132;
/// Byte length of a P-521 MuSig2 partial signature scalar.
pub const P521_MUSIG2_PARTIAL_SIG_SIZE: usize = 66;

fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
	let tag_hash = Sha256::hash(tag.as_bytes());
	let mut engine = Sha256::engine();
	engine.input(tag_hash.as_byte_array());
	engine.input(tag_hash.as_byte_array());
	for part in parts {
		engine.input(part);
	}
	*Sha256::from_engine(engine).as_byte_array()
}

fn lift_xonly_even(xonly: &XOnlyPublicKey) -> PublicKey {
	PublicKey::from_x_only_public_key(*xonly, Parity::Even)
}

fn secret_for_even_y(secp: &Secp256k1<secp256k1::SignOnly>, kp: &Keypair) -> SecretKey {
	let mut sk = kp.secret_key();
	if kp.x_only_public_key().1 == Parity::Odd {
		sk = sk.negate();
	}
	debug_assert_eq!(PublicKey::from_secret_key(secp, &sk), lift_xonly_even(&kp.x_only_public_key().0));
	sk
}

/// Ordered 2-party BIP 327 secp256k1 MuSig2 roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecpMusig2Roster {
	/// Lexicographically sorted participant x-only public keys.
	keys: [XOnlyPublicKey; 2],
	/// Lifted even-Y compressed participant keys in sorted order.
	pubkeys: [PublicKey; 2],
	/// KeyAgg coefficient `a_0` for `keys[0]` (`keys[1]` has coefficient `1` per BIP 327).
	coeff0: Scalar,
	/// Aggregate point `Q = a_0 * P_0 + P_1`.
	agg_point: PublicKey,
	/// Aggregate x-only public key for script verification.
	agg_xonly: XOnlyPublicKey,
	/// Parity of `Q` (if Odd, signer secrets are negated to match even-Y BIP 340 key).
	agg_parity: Parity,
}

impl SecpMusig2Roster {
	/// Aggregates two distinct secp256k1 x-only public keys in canonical lexicographic order.
	pub fn sorted(pk_a: XOnlyPublicKey, pk_b: XOnlyPublicKey) -> Result<Self, ()> {
		if pk_a == pk_b {
			return Err(());
		}
		let keys = if pk_a.serialize() < pk_b.serialize() { [pk_a, pk_b] } else { [pk_b, pk_a] };
		let pubkeys = [lift_xonly_even(&keys[0]), lift_xonly_even(&keys[1])];

		let secp = Secp256k1::verification_only();
		let p0_ser = pubkeys[0].serialize();
		let p1_ser = pubkeys[1].serialize();
		let list_hash = tagged_hash("KeyAgg list", &[&p0_ser, &p1_ser]);
		let coeff0_bytes = tagged_hash("KeyAgg coefficient", &[&list_hash, &p0_ser]);
		let coeff0 = Scalar::from_be_bytes(coeff0_bytes).map_err(|_| ())?;

		let weighted0 = pubkeys[0].mul_tweak(&secp, &coeff0).map_err(|_| ())?;
		let agg_point = weighted0.combine(&pubkeys[1]).map_err(|_| ())?;
		let (agg_xonly, agg_parity) = agg_point.x_only_public_key();
		Ok(Self { keys, pubkeys, coeff0, agg_point, agg_xonly, agg_parity })
	}

	/// Returns the 32-byte aggregate BIP 340 x-only public key for P2MR funding scripts.
	pub fn agg_xonly(&self) -> XOnlyPublicKey {
		self.agg_xonly
	}

	/// Returns the participant index (`0` or `1`) for `pk`.
	pub fn index_of(&self, pk: &XOnlyPublicKey) -> Option<usize> {
		if &self.keys[0] == pk {
			Some(0)
		} else if &self.keys[1] == pk {
			Some(1)
		} else {
			None
		}
	}

	/// Generates a fresh single-use secp256k1 MuSig2 secret/public nonce pair.
	pub fn preprocess(
		&self, kp: &Keypair, fresh_rand: &[u8; 32],
	) -> Result<(SecpMusig2SecretNonce, [u8; SECP_MUSIG2_PUBNONCE_SIZE]), ()> {
		let secp = Secp256k1::signing_only();
		let (xonly, _) = kp.x_only_public_key();
		let index = self.index_of(&xonly).ok_or(())?;
		let sk = secret_for_even_y(&secp, kp);
		let pk_ser = self.pubkeys[index].serialize();
		let q_ser = self.agg_xonly.serialize();

		let derive_k = |tag: &str| -> Result<SecretKey, ()> {
			let mut attempt = 0u8;
			loop {
				let bytes = tagged_hash(
					tag,
					&[fresh_rand, &sk.secret_bytes(), &pk_ser, &q_ser, &[attempt]],
				);
				if let Ok(k) = SecretKey::from_slice(&bytes) {
					return Ok(k);
				}
				attempt = attempt.checked_add(1).ok_or(())?;
			}
		};
		let k1 = derive_k("MuSig/nonce1")?;
		let k2 = derive_k("MuSig/nonce2")?;
		let r1 = PublicKey::from_secret_key(&secp, &k1);
		let r2 = PublicKey::from_secret_key(&secp, &k2);
		let mut pub_nonce = [0u8; SECP_MUSIG2_PUBNONCE_SIZE];
		pub_nonce[..33].copy_from_slice(&r1.serialize());
		pub_nonce[33..].copy_from_slice(&r2.serialize());
		Ok((SecpMusig2SecretNonce { k1, k2, pub_nonce, index }, pub_nonce))
	}

	fn compute_round(
		&self, msg: &[u8; 32], pubnonces: &[[u8; SECP_MUSIG2_PUBNONCE_SIZE]; 2],
	) -> Result<SecpMusig2Round, ()> {
		if pubnonces[0] == pubnonces[1] {
			return Err(());
		}
		let secp = Secp256k1::verification_only();
		let parse_pair = |raw: &[u8; 66]| -> Result<(PublicKey, PublicKey), ()> {
			let r1 = PublicKey::from_slice(&raw[..33]).map_err(|_| ())?;
			let r2 = PublicKey::from_slice(&raw[33..]).map_err(|_| ())?;
			Ok((r1, r2))
		};
		let (r1_0, r2_0) = parse_pair(&pubnonces[0])?;
		let (r1_1, r2_1) = parse_pair(&pubnonces[1])?;
		let r1_agg = r1_0.combine(&r1_1).map_err(|_| ())?;
		let r2_agg = r2_0.combine(&r2_1).map_err(|_| ())?;

		let b_bytes = tagged_hash(
			"MuSig/noncecoef",
			&[&r1_agg.serialize(), &r2_agg.serialize(), &self.agg_xonly.serialize(), msg],
		);
		let b = Scalar::from_be_bytes(b_bytes).map_err(|_| ())?;
		let r2_scaled = r2_agg.mul_tweak(&secp, &b).map_err(|_| ())?;
		let r_agg = r1_agg.combine(&r2_scaled).map_err(|_| ())?;
		let (r_xonly, r_parity) = r_agg.x_only_public_key();

		let e_bytes = tagged_hash("BIP0340/challenge", &[&r_xonly.serialize(), &self.agg_xonly.serialize(), msg]);
		let e = Scalar::from_be_bytes(e_bytes).map_err(|_| ())?;

		Ok(SecpMusig2Round { pairs: [(r1_0, r2_0), (r1_1, r2_1)], b, r_xonly, r_parity, e })
	}

	/// Produces a 32-byte secp256k1 MuSig2 partial signature, consuming the single-use nonce.
	pub fn partial_sign(
		&self, kp: &Keypair, secret_nonce: SecpMusig2SecretNonce, msg: &[u8; 32],
		pubnonces: &[[u8; SECP_MUSIG2_PUBNONCE_SIZE]; 2],
	) -> Result<[u8; SECP_MUSIG2_PARTIAL_SIG_SIZE], ()> {
		let secp = Secp256k1::signing_only();
		let index = secret_nonce.index;
		if pubnonces[index] != secret_nonce.pub_nonce {
			return Err(());
		}
		let round = self.compute_round(msg, pubnonces)?;

		let mut k1 = secret_nonce.k1;
		let mut k2 = secret_nonce.k2;
		if round.r_parity == Parity::Odd {
			k1 = k1.negate();
			k2 = k2.negate();
		}

		let mut d = secret_for_even_y(&secp, kp);
		if self.agg_parity == Parity::Odd {
			d = d.negate();
		}
		if index == 0 {
			d = d.mul_tweak(&self.coeff0).map_err(|_| ())?;
		}
		let e_a_d = d.mul_tweak(&round.e).map_err(|_| ())?;
		let b_k2 = k2.mul_tweak(&round.b).map_err(|_| ())?;

		let b_k2_scalar = Scalar::from(b_k2);
		let e_a_d_scalar = Scalar::from(e_a_d);
		let s = k1.add_tweak(&b_k2_scalar).map_err(|_| ())?.add_tweak(&e_a_d_scalar).map_err(|_| ())?;
		Ok(s.secret_bytes())
	}

	/// Verifies a participant's partial signature at roster `index` (`0` or `1`).
	pub fn verify_partial(
		&self, msg: &[u8; 32], pubnonces: &[[u8; SECP_MUSIG2_PUBNONCE_SIZE]; 2], index: usize,
		partial_sig: &[u8; SECP_MUSIG2_PARTIAL_SIG_SIZE],
	) -> Result<(), ()> {
		if index >= 2 {
			return Err(());
		}
		let round = self.compute_round(msg, pubnonces)?;
		self.verify_partial_with_round(&round, index, partial_sig)
	}

	fn verify_partial_with_round(
		&self, round: &SecpMusig2Round, index: usize,
		partial_sig: &[u8; SECP_MUSIG2_PARTIAL_SIG_SIZE],
	) -> Result<(), ()> {
		let secp = Secp256k1::new();
		let s_sk = SecretKey::from_slice(partial_sig).map_err(|_| ())?;
		let lhs = PublicKey::from_secret_key(&secp, &s_sk);

		let (mut r1, mut r2) = round.pairs[index];
		if round.r_parity == Parity::Odd {
			r1 = r1.negate(&secp);
			r2 = r2.negate(&secp);
		}
		let r2_b = r2.mul_tweak(&secp, &round.b).map_err(|_| ())?;
		let r_i = r1.combine(&r2_b).map_err(|_| ())?;

		let mut p_i = self.pubkeys[index];
		if self.agg_parity == Parity::Odd {
			p_i = p_i.negate(&secp);
		}
		if index == 0 {
			p_i = p_i.mul_tweak(&secp, &self.coeff0).map_err(|_| ())?;
		}
		let e_a_p = p_i.mul_tweak(&secp, &round.e).map_err(|_| ())?;
		let rhs = r_i.combine(&e_a_p).map_err(|_| ())?;

		if lhs == rhs {
			Ok(())
		} else {
			Err(())
		}
	}

	/// Verifies both partial signatures and combines them into a standard 64-byte BIP 340
	/// Schnorr signature valid under [`Self::agg_xonly`].
	pub fn combine(
		&self, msg: &[u8; 32], pubnonces: &[[u8; SECP_MUSIG2_PUBNONCE_SIZE]; 2],
		partials: &[[u8; SECP_MUSIG2_PARTIAL_SIG_SIZE]; 2],
	) -> Result<[u8; SECP_SCHNORR_SIG_SIZE], ()> {
		let round = self.compute_round(msg, pubnonces)?;
		self.verify_partial_with_round(&round, 0, &partials[0])?;
		self.verify_partial_with_round(&round, 1, &partials[1])?;

		let s0 = SecretKey::from_slice(&partials[0]).map_err(|_| ())?;
		let s1 = SecretKey::from_slice(&partials[1]).map_err(|_| ())?;
		let s1_scalar = Scalar::from(s1);
		let s_agg = s0.add_tweak(&s1_scalar).map_err(|_| ())?;

		let mut sig = [0u8; SECP_SCHNORR_SIG_SIZE];
		sig[..32].copy_from_slice(&round.r_xonly.serialize());
		sig[32..].copy_from_slice(&s_agg.secret_bytes());

		let secp = Secp256k1::verification_only();
		let schnorr = secp256k1::schnorr::Signature::from_slice(&sig).map_err(|_| ())?;
		secp.verify_schnorr(&schnorr, &Message::from_digest(*msg), &self.agg_xonly)
			.map_err(|_| ())?;
		Ok(sig)
	}
}

/// Non-cloneable, single-use secp256k1 MuSig2 secret nonce pair.
pub struct SecpMusig2SecretNonce {
	k1: SecretKey,
	k2: SecretKey,
	pub_nonce: [u8; SECP_MUSIG2_PUBNONCE_SIZE],
	index: usize,
}

impl SecpMusig2SecretNonce {
	/// Returns the 66-byte public nonce pair `[R1(33) || R2(33)]`.
	pub fn public_nonce(&self) -> [u8; SECP_MUSIG2_PUBNONCE_SIZE] {
		self.pub_nonce
	}
}

struct SecpMusig2Round {
	pairs: [(PublicKey, PublicKey); 2],
	b: Scalar,
	r_xonly: XOnlyPublicKey,
	r_parity: Parity,
	e: Scalar,
}

/// Computes the canonical 2-party secp256k1 MuSig2 aggregate x-only public key.
pub fn secp_musig2_agg_key(
	pk_a: &XOnlyPublicKey, pk_b: &XOnlyPublicKey,
) -> Result<XOnlyPublicKey, ()> {
	Ok(SecpMusig2Roster::sorted(*pk_a, *pk_b)?.agg_xonly())
}

/// Computes the canonical 2-party P-521 MuSig2 aggregate 66-byte public key.
pub fn p521_musig2_agg_key(
	pk_a: &P521PublicKey, pk_b: &P521PublicKey,
) -> Result<P521PublicKey, ()> {
	let a = p521_draft::PublicKey::from_bytes(pk_a).map_err(|_| ())?;
	let b = p521_draft::PublicKey::from_bytes(pk_b).map_err(|_| ())?;
	let roster = p521_draft::musig2::Roster::sorted(&[a, b]).map_err(|_| ())?;
	Ok(roster.public_key().to_bytes())
}

/// Builds a sorted 2-party P-521 MuSig2 [`p521_draft::musig2::Roster`].
pub fn p521_musig2_roster(
	pk_a: &P521PublicKey, pk_b: &P521PublicKey,
) -> Result<p521_draft::musig2::Roster, ()> {
	let a = p521_draft::PublicKey::from_bytes(pk_a).map_err(|_| ())?;
	let b = p521_draft::PublicKey::from_bytes(pk_b).map_err(|_| ())?;
	p521_draft::musig2::Roster::sorted(&[a, b]).map_err(|_| ())
}

fn p521_expand<const N: usize>(tag: &str, parts: &[&[u8]]) -> [u8; N] {
	let mut h = Shake256::default();
	let frame = |h: &mut Shake256, data: &[u8]| {
		h.update(&(data.len() as u64).to_be_bytes());
		h.update(data);
	};
	#[cfg(feature = "p521-draft4")]
	let domain: &[u8] = b"libp521/v4";
	#[cfg(not(feature = "p521-draft4"))]
	let domain: &[u8] = b"libp521/v6";
	frame(&mut h, domain);
	frame(&mut h, b"SHAKE256");
	frame(&mut h, tag.as_bytes());
	h.update(&(N as u64).to_be_bytes());
	for part in parts {
		frame(&mut h, part);
	}
	let mut out = [0u8; N];
	h.finalize_xof().read(&mut out);
	out
}

fn p521_reduce(bytes: &[u8; 66]) -> P521Scalar {
	#[cfg(feature = "p521-draft4")]
	{
		let mut low = *bytes;
		low[0] = 0;
		let mut radix = P521FieldBytes::default();
		radix[0] = 1;
		P521Scalar::from(u64::from(bytes[0])) * P521Scalar::reduce(&radix)
			+ P521Scalar::reduce(&P521FieldBytes::from(low))
	}
	#[cfg(not(feature = "p521-draft4"))]
	{
		let mut masked = *bytes;
		masked[0] &= 1;
		P521Scalar::reduce(&P521FieldBytes::from(masked))
	}
}

fn p521_draw(tag: &str, parts: &[&[u8]]) -> P521Scalar {
	p521_reduce(&p521_expand::<66>(tag, parts))
}

fn p521_challenge(r_bytes: &[u8; 66], q_bytes: &[u8; 66], msg: &[u8; 32]) -> P521Scalar {
	#[cfg(feature = "p521-draft4")]
	{
		p521_draw("schnorr/challenge", &[r_bytes, q_bytes, msg])
	}
	#[cfg(not(feature = "p521-draft4"))]
	{
		let digest = p521_expand::<32>("schnorr/challenge", &[r_bytes, q_bytes, msg]);
		let mut padded = P521FieldBytes::default();
		padded[34..].copy_from_slice(&digest);
		P521Scalar::reduce(&padded)
	}
}

fn p521_point_from_packed(packed: &[u8; 66]) -> Result<P521Point, ()> {
	let pk = p521_draft::PublicKey::from_bytes(packed).map_err(|_| ())?;
	let sec = pk.to_compressed();
	let inner = p521::PublicKey::from_sec1_bytes(&sec).map_err(|_| ())?;
	Ok(inner.to_projective())
}

fn p521_packed_from_point(point: P521Point) -> Result<[u8; 66], ()> {
	let affine = point.to_affine();
	let inner = p521::PublicKey::from_affine(affine).map_err(|_| ())?;
	let sec = inner.to_sec1_point(false);
	let mut out = [0u8; 66];
	out.copy_from_slice(&sec.as_bytes()[1..67]);
	out[0] |= (sec.as_bytes()[132] & 1) << 7;
	Ok(out)
}

/// Owned, non-cloneable, single-use P-521 MuSig2 secret nonce pair compatible with
/// `p521_draft::musig2::Roster::verify_share` and `combine`.
pub struct P521Musig2SecretNonce {
	k1: P521Scalar,
	k2: P521Scalar,
	pub_nonce: [u8; P521_MUSIG2_PUBNONCE_SIZE],
	index: usize,
}

impl P521Musig2SecretNonce {
	/// Returns the 132-byte P-521 MuSig2 public nonce pair `[U(66) || V(66)]`.
	pub fn public_nonce(&self) -> [u8; P521_MUSIG2_PUBNONCE_SIZE] {
		self.pub_nonce
	}
}

/// Generates an owned single-use P-521 MuSig2 secret/public nonce pair for a sorted 2-party roster.
pub fn p521_musig2_preprocess(
	sk: &p521_draft::SigningKey, remote_pk: &P521PublicKey, fresh_rand: &[u8; 32],
) -> Result<(P521Musig2SecretNonce, [u8; P521_MUSIG2_PUBNONCE_SIZE]), ()> {
	let local_pk = sk.public_key().to_bytes();
	if &local_pk == remote_pk {
		return Err(());
	}
	let (k0, k1_pk, index) =
		if local_pk < *remote_pk { (local_pk, *remote_pk, 0usize) } else { (*remote_pk, local_pk, 1usize) };
	let roster = p521_musig2_roster(&local_pk, remote_pk)?;
	let q = roster.public_key().to_bytes();
	let mut encoded = [0u8; 132];
	encoded[..66].copy_from_slice(&k0);
	encoded[66..].copy_from_slice(&k1_pk);
	let list = p521_expand::<64>("musig/list", &[&encoded]);
	let sk_bytes = sk.to_bytes();

	let k1 = p521_draw("musig/pre/nonce1", &[fresh_rand, &*sk_bytes, &local_pk, &list, &q]);
	let k2 = p521_draw("musig/pre/nonce2", &[fresh_rand, &*sk_bytes, &local_pk, &list, &q]);
	let u = p521_packed_from_point(P521Point::mul_by_generator(&k1))?;
	let v = p521_packed_from_point(P521Point::mul_by_generator(&k2))?;
	let mut pub_nonce = [0u8; P521_MUSIG2_PUBNONCE_SIZE];
	pub_nonce[..66].copy_from_slice(&u);
	pub_nonce[66..].copy_from_slice(&v);
	Ok((P521Musig2SecretNonce { k1, k2, pub_nonce, index }, pub_nonce))
}

/// Produces a 66-byte P-521 MuSig2 partial signature consuming `secret_nonce`, verified against
/// `p521_draft::musig2::Roster::verify_share`.
pub fn p521_musig2_partial_sign(
	sk: &p521_draft::SigningKey, remote_pk: &P521PublicKey, secret_nonce: P521Musig2SecretNonce,
	msg: &[u8; 32], pubnonces: &[[u8; P521_MUSIG2_PUBNONCE_SIZE]; 2],
) -> Result<[u8; P521_MUSIG2_PARTIAL_SIG_SIZE], ()> {
	let local_pk = sk.public_key().to_bytes();
	let index = secret_nonce.index;
	if pubnonces[index] != secret_nonce.pub_nonce || pubnonces[0] == pubnonces[1] {
		return Err(());
	}
	let (k0, k1_pk) = if local_pk < *remote_pk { (local_pk, *remote_pk) } else { (*remote_pk, local_pk) };
	let roster = p521_musig2_roster(&local_pk, remote_pk)?;
	let q_bytes = roster.public_key().to_bytes();

	let mut encoded = [0u8; 132];
	encoded[..66].copy_from_slice(&k0);
	encoded[66..].copy_from_slice(&k1_pk);
	let list = p521_expand::<64>("musig/list", &[&encoded]);
	let weight = if index == 1 { P521Scalar::ONE } else { p521_draw("musig/weight", &[&list, &k0]) };
	if weight == P521Scalar::ZERO {
		return Err(());
	}

	let mut u_agg = P521Point::IDENTITY;
	let mut v_agg = P521Point::IDENTITY;
	for pair in pubnonces {
		u_agg += p521_point_from_packed(pair[..66].try_into().unwrap())?;
		v_agg += p521_point_from_packed(pair[66..].try_into().unwrap())?;
	}
	let u_bytes = p521_packed_from_point(u_agg)?;
	let v_bytes = p521_packed_from_point(v_agg)?;
	let b = p521_draw("musig/binding", &[&u_bytes, &v_bytes, &q_bytes, msg]);
	let r_bytes = p521_packed_from_point(u_agg + v_agg * b)?;
	let e = p521_challenge(&r_bytes, &q_bytes, msg);

	let sk_bytes = sk.to_bytes();
	let d_opt = P521Scalar::from_bytes(&(*sk_bytes).into());
	if !bool::from(d_opt.is_some()) {
		return Err(());
	}
	let d = d_opt.unwrap();
	let s = secret_nonce.k1 + b * secret_nonce.k2 + e * weight * d;
	let share: [u8; 66] = s.to_bytes().into();
	roster.verify_share(msg, pubnonces, index, &share).map_err(|_| ())?;
	Ok(share)
}

/// Public MuSig2 nonces for one tapscript leaf (`secp256k1` + `P-521`, 198 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualEccMusig2PubNonce {
	/// 66-byte secp256k1 MuSig2 public nonce pair.
	pub secp: [u8; SECP_MUSIG2_PUBNONCE_SIZE],
	/// 132-byte P-521 MuSig2 public nonce pair.
	pub p521: [u8; P521_MUSIG2_PUBNONCE_SIZE],
}

impl Writeable for DualEccMusig2PubNonce {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), crate::io::Error> {
		w.write_all(&self.secp)?;
		w.write_all(&self.p521)?;
		Ok(())
	}
}

impl Readable for DualEccMusig2PubNonce {
	fn read<R: crate::io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		let mut secp = [0u8; SECP_MUSIG2_PUBNONCE_SIZE];
		r.read_exact(&mut secp)?;
		let mut p521 = [0u8; P521_MUSIG2_PUBNONCE_SIZE];
		r.read_exact(&mut p521)?;
		Ok(Self { secp, p521 })
	}
}

/// Parallel MuSig2 public nonces for both funding leaves (fast ECC leaf + triple-bagged PQ leaf).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualLeafMusig2Nonces {
	/// Public nonces for the fast `secp_agg + P521_agg` funding leaf.
	pub fast: DualEccMusig2PubNonce,
	/// Public nonces for the triple-bagged `secp_agg + P521_agg + SHRINCS_1 + SHRINCS_2` leaf.
	pub emergency: DualEccMusig2PubNonce,
}

impl Writeable for DualLeafMusig2Nonces {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), crate::io::Error> {
		self.fast.write(w)?;
		self.emergency.write(w)?;
		Ok(())
	}
}

impl Readable for DualLeafMusig2Nonces {
	fn read<R: crate::io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		Ok(Self { fast: Readable::read(r)?, emergency: Readable::read(r)? })
	}
}

/// MuSig2 partial signatures for one tapscript leaf (`secp256k1` + `P-521`, 98 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualEccMusig2PartialSig {
	/// 32-byte secp256k1 MuSig2 partial signature scalar.
	pub secp: [u8; SECP_MUSIG2_PARTIAL_SIG_SIZE],
	/// 66-byte P-521 MuSig2 partial signature scalar.
	pub p521: [u8; P521_MUSIG2_PARTIAL_SIG_SIZE],
}

impl Writeable for DualEccMusig2PartialSig {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), crate::io::Error> {
		w.write_all(&self.secp)?;
		w.write_all(&self.p521)?;
		Ok(())
	}
}

impl Readable for DualEccMusig2PartialSig {
	fn read<R: crate::io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		let mut secp = [0u8; SECP_MUSIG2_PARTIAL_SIG_SIZE];
		r.read_exact(&mut secp)?;
		let mut p521 = [0u8; P521_MUSIG2_PARTIAL_SIG_SIZE];
		r.read_exact(&mut p521)?;
		Ok(Self { secp, p521 })
	}
}

/// Parallel MuSig2 partial signatures for both funding leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualLeafMusig2PartialSigs {
	/// Partial signatures for the fast `secp_agg + P521_agg` funding leaf.
	pub fast: DualEccMusig2PartialSig,
	/// Partial signatures for the triple-bagged `secp_agg + P521_agg + SHRINCS_1 + SHRINCS_2` leaf.
	pub emergency: DualEccMusig2PartialSig,
}

impl Writeable for DualLeafMusig2PartialSigs {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), crate::io::Error> {
		self.fast.write(w)?;
		self.emergency.write(w)?;
		Ok(())
	}
}

impl Readable for DualLeafMusig2PartialSigs {
	fn read<R: crate::io::Read>(r: &mut R) -> Result<Self, DecodeError> {
		Ok(Self { fast: Readable::read(r)?, emergency: Readable::read(r)? })
	}
}

/// Verifies a peer's `DualEccMusig2PartialSig` for one leaf against sorted rosters.
pub fn verify_dual_ecc_musig2_partial(
	local_secp: &XOnlyPublicKey, remote_secp: &XOnlyPublicKey, local_p521: &P521PublicKey,
	remote_p521: &P521PublicKey, local_nonce: &DualEccMusig2PubNonce,
	remote_nonce: &DualEccMusig2PubNonce, sighash_secp: &[u8; 32], sighash_p521: &[u8; 32],
	remote_partial: &DualEccMusig2PartialSig,
) -> Result<(), ()> {
	let secp_roster = SecpMusig2Roster::sorted(*local_secp, *remote_secp)?;
	let secp_remote_idx = secp_roster.index_of(remote_secp).ok_or(())?;
	let secp_nonces = if secp_remote_idx == 0 {
		[remote_nonce.secp, local_nonce.secp]
	} else {
		[local_nonce.secp, remote_nonce.secp]
	};
	secp_roster.verify_partial(sighash_secp, &secp_nonces, secp_remote_idx, &remote_partial.secp)?;

	let p521_roster = p521_musig2_roster(local_p521, remote_p521)?;
	let p521_remote_idx = if remote_p521 < local_p521 { 0 } else { 1 };
	let p521_nonces = if p521_remote_idx == 0 {
		[remote_nonce.p521, local_nonce.p521]
	} else {
		[local_nonce.p521, remote_nonce.p521]
	};
	p521_roster
		.verify_share(sighash_p521, &p521_nonces, p521_remote_idx, &remote_partial.p521)
		.map_err(|_| ())?;
	Ok(())
}

/// Combines local and remote `DualEccMusig2PartialSig`s into final aggregated `(secp_64B, p521_sig)`
/// signatures valid under `(secp_musig2_agg_key, p521_musig2_agg_key)`.
pub fn combine_dual_ecc_musig2_partials(
	local_secp: &XOnlyPublicKey, remote_secp: &XOnlyPublicKey, local_p521: &P521PublicKey,
	remote_p521: &P521PublicKey, local_nonce: &DualEccMusig2PubNonce,
	remote_nonce: &DualEccMusig2PubNonce, sighash_secp: &[u8; 32], sighash_p521: &[u8; 32],
	local_partial: &DualEccMusig2PartialSig, remote_partial: &DualEccMusig2PartialSig,
) -> Result<([u8; SECP_SCHNORR_SIG_SIZE], Vec<u8>), ()> {
	let secp_roster = SecpMusig2Roster::sorted(*local_secp, *remote_secp)?;
	let secp_local_first = secp_roster.index_of(local_secp) == Some(0);
	let (secp_nonces, secp_partials) = if secp_local_first {
		([local_nonce.secp, remote_nonce.secp], [local_partial.secp, remote_partial.secp])
	} else {
		([remote_nonce.secp, local_nonce.secp], [remote_partial.secp, local_partial.secp])
	};
	let secp_sig = secp_roster.combine(sighash_secp, &secp_nonces, &secp_partials)?;

	let p521_roster = p521_musig2_roster(local_p521, remote_p521)?;
	let p521_local_first = local_p521 < remote_p521;
	let (p521_nonces, p521_partials) = if p521_local_first {
		([local_nonce.p521, remote_nonce.p521], [local_partial.p521, remote_partial.p521])
	} else {
		([remote_nonce.p521, local_nonce.p521], [remote_partial.p521, local_partial.p521])
	};
	let p521_sig = p521_roster
		.combine(sighash_p521, &p521_nonces, &p521_partials)
		.map_err(|_| ())?;
	Ok((secp_sig, p521_sig.to_vec()))
}

/// Verifies a peer's P-521-only MuSig2 partial signature for one leaf (used by `P521Tree`).
pub fn verify_p521_musig2_partial(
	local_p521: &P521PublicKey, remote_p521: &P521PublicKey,
	local_nonce: &[u8; P521_MUSIG2_PUBNONCE_SIZE], remote_nonce: &[u8; P521_MUSIG2_PUBNONCE_SIZE],
	sighash_p521: &[u8; 32], remote_partial: &[u8; P521_MUSIG2_PARTIAL_SIG_SIZE],
) -> Result<(), ()> {
	let p521_roster = p521_musig2_roster(local_p521, remote_p521)?;
	let p521_remote_idx = if remote_p521 < local_p521 { 0 } else { 1 };
	let p521_nonces =
		if p521_remote_idx == 0 { [*remote_nonce, *local_nonce] } else { [*local_nonce, *remote_nonce] };
	p521_roster.verify_share(sighash_p521, &p521_nonces, p521_remote_idx, remote_partial).map_err(|_| ())
}

/// Combines local and remote P-521 MuSig2 partial signatures into a final aggregated P-521
/// Schnorr signature valid under `p521_musig2_agg_key` (used by `P521Tree`).
pub fn combine_p521_musig2_partials(
	local_p521: &P521PublicKey, remote_p521: &P521PublicKey,
	local_nonce: &[u8; P521_MUSIG2_PUBNONCE_SIZE], remote_nonce: &[u8; P521_MUSIG2_PUBNONCE_SIZE],
	sighash_p521: &[u8; 32], local_partial: &[u8; P521_MUSIG2_PARTIAL_SIG_SIZE],
	remote_partial: &[u8; P521_MUSIG2_PARTIAL_SIG_SIZE],
) -> Result<Vec<u8>, ()> {
	let p521_roster = p521_musig2_roster(local_p521, remote_p521)?;
	let p521_local_first = local_p521 < remote_p521;
	let (p521_nonces, p521_partials) = if p521_local_first {
		([*local_nonce, *remote_nonce], [*local_partial, *remote_partial])
	} else {
		([*remote_nonce, *local_nonce], [*remote_partial, *local_partial])
	};
	let p521_sig = p521_roster.combine(sighash_p521, &p521_nonces, &p521_partials).map_err(|_| ())?;
	Ok(p521_sig.to_vec())
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ln::chan_utils_p2mr::P521_PUBLIC_KEY_SIZE;

	fn make_p521_sk(seed_byte: u8) -> p521_draft::SigningKey {
		let mut b = [seed_byte; P521_PUBLIC_KEY_SIZE];
		b[0] = 0x00;
		b[65] = seed_byte.max(1);
		p521_draft::SigningKey::from_bytes(&b).unwrap()
	}

	#[test]
	fn secp_and_p521_musig2_roundtrip_and_verify() {
		let secp = Secp256k1::new();
		// Pick keys covering both even and odd Y parities.
		let sk_a = SecretKey::from_slice(&[0x11u8; 32]).unwrap();
		let sk_b = SecretKey::from_slice(&[0x22u8; 32]).unwrap();
		let kp_a = Keypair::from_secret_key(&secp, &sk_a);
		let kp_b = Keypair::from_secret_key(&secp, &sk_b);
		let (x_a, _) = kp_a.x_only_public_key();
		let (x_b, _) = kp_b.x_only_public_key();

		let p521_a = make_p521_sk(0x33);
		let p521_b = make_p521_sk(0x44);
		let p521_pk_a = p521_a.public_key().to_bytes();
		let p521_pk_b = p521_b.public_key().to_bytes();

		let secp_roster = SecpMusig2Roster::sorted(x_a, x_b).unwrap();
		let p521_roster = p521_musig2_roster(&p521_pk_a, &p521_pk_b).unwrap();

		let (secp_sn_a, secp_pn_a) = secp_roster.preprocess(&kp_a, &[0xa1u8; 32]).unwrap();
		let (secp_sn_b, secp_pn_b) = secp_roster.preprocess(&kp_b, &[0xb2u8; 32]).unwrap();

		let (p521_sn_a, p521_pn_a) =
			p521_musig2_preprocess(&p521_a, &p521_pk_b, &[0xc3u8; 32]).unwrap();
		let p521_pend_b = p521_roster.preprocess(&p521_b).unwrap();
		let nonce_a = DualEccMusig2PubNonce { secp: secp_pn_a, p521: p521_pn_a };
		let nonce_b = DualEccMusig2PubNonce { secp: secp_pn_b, p521: p521_pend_b.public_nonce() };

		let msg_secp = [0x55u8; 32];
		let msg_p521 = [0x66u8; 32];

		let secp_nonces_ordered = if secp_roster.index_of(&x_a) == Some(0) {
			[nonce_a.secp, nonce_b.secp]
		} else {
			[nonce_b.secp, nonce_a.secp]
		};
		let p521_nonces_ordered = if p521_pk_a < p521_pk_b {
			[nonce_a.p521, nonce_b.p521]
		} else {
			[nonce_b.p521, nonce_a.p521]
		};

		let part_a = DualEccMusig2PartialSig {
			secp: secp_roster.partial_sign(&kp_a, secp_sn_a, &msg_secp, &secp_nonces_ordered).unwrap(),
			p521: p521_musig2_partial_sign(
				&p521_a,
				&p521_pk_b,
				p521_sn_a,
				&msg_p521,
				&p521_nonces_ordered,
			)
			.unwrap(),
		};
		let part_b = DualEccMusig2PartialSig {
			secp: secp_roster.partial_sign(&kp_b, secp_sn_b, &msg_secp, &secp_nonces_ordered).unwrap(),
			p521: p521_pend_b.bind(msg_p521).sign(&p521_nonces_ordered).unwrap(),
		};

		// Cross-verify partials.
		verify_dual_ecc_musig2_partial(
			&x_a, &x_b, &p521_pk_a, &p521_pk_b, &nonce_a, &nonce_b, &msg_secp, &msg_p521, &part_b,
		)
		.unwrap();
		verify_dual_ecc_musig2_partial(
			&x_b, &x_a, &p521_pk_b, &p521_pk_a, &nonce_b, &nonce_a, &msg_secp, &msg_p521, &part_a,
		)
		.unwrap();

		// Combine and verify final aggregated signatures against aggregate keys.
		let (secp_sig, p521_sig) = combine_dual_ecc_musig2_partials(
			&x_a, &x_b, &p521_pk_a, &p521_pk_b, &nonce_a, &nonce_b, &msg_secp, &msg_p521, &part_a,
			&part_b,
		)
		.unwrap();

		let agg_secp = secp_musig2_agg_key(&x_a, &x_b).unwrap();
		let schnorr = secp256k1::schnorr::Signature::from_slice(&secp_sig).unwrap();
		secp.verify_schnorr(&schnorr, &Message::from_digest(msg_secp), &agg_secp).unwrap();

		let agg_p521 = p521_musig2_agg_key(&p521_pk_a, &p521_pk_b).unwrap();
		let agg_p521_pk = p521_draft::PublicKey::from_bytes(&agg_p521).unwrap();
		let p521_sig_ref = <&p521_draft::Signature>::try_from(p521_sig.as_slice()).unwrap();
		agg_p521_pk.verify(&msg_p521, p521_sig_ref).unwrap();

		// Tampered partial must fail verification.
		let mut bad = part_b;
		bad.secp[0] ^= 0xff;
		assert!(verify_dual_ecc_musig2_partial(
			&x_a, &x_b, &p521_pk_a, &p521_pk_b, &nonce_a, &nonce_b, &msg_secp, &msg_p521, &bad,
		)
		.is_err());
	}
}
