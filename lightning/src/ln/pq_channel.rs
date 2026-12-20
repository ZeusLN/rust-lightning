// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Experimental Hashcover `0xc0` P2MR + TRUC v3 post-quantum channel protocol
//! state machine, wire message definitions (custom message range `33001..=33021`),
//! and on-chain claim / sweep / hash-revocation breach justice monitor.

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::locktime::absolute::LockTime;
use bitcoin::script::ScriptBuf;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::sighash::TapSighashType;
use bitcoin::transaction::{OutPoint, Transaction, TxIn, TxOut, Version};
use bitcoin::{Amount, Sequence, Txid, Witness};

use crate::ln::chan_utils::HTLCOutputInCommitment;
use crate::ln::chan_utils_p2mr::{
	build_closing_transaction, build_funding_tree, build_p2mr_claim_transaction,
	build_truc_commitment_transaction, build_truc_htlc_transaction, build_witness_1of1,
	build_witness_2of2, p2mr_sighash_p521, p2mr_sighash_secp, p2mr_sighash_shrincs,
	pq_commitment_obscure_factor, revocation_hash_from_secret, BuiltPqCommitmentTransaction,
	P2mrLeaf, P521PublicKey, PqChannelMode, PqCommitmentOutputKind, PqCommitmentParams,
	PqFundingTree, PqSignature, ShrincsPublicKey, P521_PUBLIC_KEY_SIZE, PQ_MAX_WIRE_HTLCS,
	SHRINCS_PUBLIC_KEY_SIZE,
};
use crate::ln::msgs::DecodeError;
use crate::ln::types::ChannelId;
use crate::ln::wire::Type as WireType;
use crate::sign::pq::{verify_pq_signature, PqChannelPublicKeys, PqChannelSigner, PqRole};
use crate::types::features::{
	ChannelCryptoPolicy, ChannelCryptoType, ChannelTypeFeatures, InitFeatures, PqNegotiationError,
};
use crate::types::payment::{PaymentHash, PaymentPreimage};
use crate::util::ser::{Readable, Writeable, Writer};

use crate::prelude::*;

/// Experimental BOLT 1 odd custom message type IDs (`>= 32768`) for PQ channel establishment,
/// commitment updates, hash revocation, and cooperative close.
pub const PQ_MSG_OPEN_CHANNEL: u16 = 33001;
/// Custom message ID for `pq_accept_channel`.
pub const PQ_MSG_ACCEPT_CHANNEL: u16 = 33003;
/// Custom message ID for `pq_funding_created`.
pub const PQ_MSG_FUNDING_CREATED: u16 = 33005;
/// Custom message ID for `pq_funding_signed`.
pub const PQ_MSG_FUNDING_SIGNED: u16 = 33007;
/// Custom message ID for `pq_channel_ready`.
pub const PQ_MSG_CHANNEL_READY: u16 = 33009;
/// Custom message ID for `pq_commitment_signed`.
pub const PQ_MSG_COMMITMENT_SIGNED: u16 = 33011;
/// Custom message ID for `pq_revoke_and_ack`.
pub const PQ_MSG_REVOKE_AND_ACK: u16 = 33013;
/// Custom message ID for `pq_closing_signed`.
pub const PQ_MSG_CLOSING_SIGNED: u16 = 33015;
/// Custom message ID for `pq_splice_init` (Milestone M5 splicing + `funding_gen` rotation).
pub const PQ_MSG_SPLICE_INIT: u16 = 33017;
/// Custom message ID for `pq_splice_ack`.
pub const PQ_MSG_SPLICE_ACK: u16 = 33019;
/// Custom message ID for `pq_splice_locked`.
pub const PQ_MSG_SPLICE_LOCKED: u16 = 33021;
/// Recommended remaining stateful SHRINCS signature threshold below which nodes should
/// proactively initiate a 0-sat key-rotation splice before stateful trees deplete.
pub const DEFAULT_SHRINCS_ROTATION_THRESHOLD: u64 = 32;

/// Wire payload for `pq_open_channel` (`33001`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqOpenChannelMsg {
	/// Temporary channel identifier.
	pub channel_id: ChannelId,
	/// Negotiated PQ channel type (must have `is_p2mr() == true`).
	pub channel_type: ChannelTypeFeatures,
	/// Channel funding amount in satoshis.
	pub funding_satoshis: u64,
	/// Initial push amount to accepter in millisatoshis.
	pub push_msat: u64,
	/// Opener dust limit in satoshis.
	pub dust_limit_satoshis: u64,
	/// CSV delay the accepter must wait on its `to_local` output.
	pub to_self_delay: u16,
	/// Maximum concurrent HTLCs accepted by opener (`<= 44`).
	pub max_accepted_htlcs: u16,
	/// Opener's 5 hybrid `(XOnlyPublicKey, ShrincsPublicKey)` channel role keys.
	pub pubkeys: PqChannelPublicKeys,
	/// `SHA256(opener_per_commitment_secret(0))`.
	pub first_revocation_hash: [u8; 32],
}

/// Wire payload for `pq_accept_channel` (`33003`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqAcceptChannelMsg {
	/// Temporary channel identifier matching `pq_open_channel`.
	pub channel_id: ChannelId,
	/// Echoed negotiated PQ channel type.
	pub channel_type: ChannelTypeFeatures,
	/// Accepter dust limit in satoshis.
	pub dust_limit_satoshis: u64,
	/// CSV delay the opener must wait on its `to_local` output.
	pub to_self_delay: u16,
	/// Maximum concurrent HTLCs accepted by accepter (`<= 44`).
	pub max_accepted_htlcs: u16,
	/// Accepter's 5 hybrid `(XOnlyPublicKey, ShrincsPublicKey)` channel role keys.
	pub pubkeys: PqChannelPublicKeys,
	/// `SHA256(accepter_per_commitment_secret(0))`.
	pub first_revocation_hash: [u8; 32],
}

/// Wire payload for `pq_funding_created` (`33005`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqFundingCreatedMsg {
	/// Temporary channel identifier.
	pub channel_id: ChannelId,
	/// Funding transaction outpoint.
	pub funding_outpoint: OutPoint,
	/// Packed PQ funding signature for accepter's commitment 0.
	pub signature: Vec<u8>,
}

/// Wire payload for `pq_funding_signed` (`33007`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqFundingSignedMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Packed PQ funding signature for opener's commitment 0.
	pub signature: Vec<u8>,
}

/// Wire payload for `pq_channel_ready` (`33009`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqChannelReadyMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// `SHA256(per_commitment_secret(1))`.
	pub next_revocation_hash: [u8; 32],
}

/// Wire payload for `pq_commitment_signed` (`33011`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCommitmentSignedMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Commitment number being signed.
	pub commitment_number: u64,
	/// Packed PQ funding signature (`secp_64 || shrincs` or raw `shrincs`).
	pub signature: Vec<u8>,
	/// Packed PQ HTLC signatures ordered by `(htlc_id)` ascending.
	pub htlc_signatures: Vec<(u64, Vec<u8>)>,
}

/// Wire payload for `pq_revoke_and_ack` (`33013`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqRevokeAndAckMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Commitment number being revoked.
	pub revoked_commitment_number: u64,
	/// 32-byte `per_commitment_secret` preimage of the revoked commitment's revocation hash.
	pub per_commitment_secret: [u8; 32],
	/// `SHA256(per_commitment_secret(revoked + 2))` for the next commitment.
	pub next_revocation_hash: [u8; 32],
}

/// Wire payload for `pq_closing_signed` (`33015`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqClosingSignedMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Agreed closing transaction fee in satoshis.
	pub fee_satoshis: u64,
	/// Packed PQ funding signature on the closing transaction.
	pub signature: Vec<u8>,
}

/// Wire payload for `pq_splice_init` (`33017`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSpliceInitMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Target funding key rotation generation (must equal `current_funding_gen + 1`).
	pub new_funding_gen: u32,
	/// Signed funding balance delta in satoshis for the initiator (`0` for pure key rotation,
	/// positive for splice-in, negative for splice-out).
	pub relative_satoshis: i64,
	/// Target feerate in satoshis per 1,000 weight units for the splice transaction.
	pub funding_feerate_per_kw: u32,
	/// Initiator's next-generation secp256k1 x-only funding pubkey.
	pub new_funding_secp: XOnlyPublicKey,
	/// Initiator's next-generation Hashstone P-521 packed66 funding pubkey.
	pub new_funding_p521: P521PublicKey,
	/// Initiator's next-generation 48-byte SHRINCS funding pubkey.
	pub new_funding_shrincs: ShrincsPublicKey,
}

/// Wire payload for `pq_splice_ack` (`33019`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSpliceAckMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Echoed target funding key rotation generation (`current_funding_gen + 1`).
	pub new_funding_gen: u32,
	/// Responder's next-generation secp256k1 x-only funding pubkey.
	pub new_funding_secp: XOnlyPublicKey,
	/// Responder's next-generation Hashstone P-521 packed66 funding pubkey.
	pub new_funding_p521: P521PublicKey,
	/// Responder's next-generation 48-byte SHRINCS funding pubkey.
	pub new_funding_shrincs: ShrincsPublicKey,
}

/// Wire payload for `pq_splice_locked` (`33021`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSpliceLockedMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Locked funding key rotation generation (`current_funding_gen + 1`).
	pub new_funding_gen: u32,
	/// New confirmed/broadcast funding outpoint (`vout = 0` on the splice transaction).
	pub new_funding_outpoint: OutPoint,
	/// Sender's wire-encoded [`PqSignature`] spending the old funding outpoint into the splice tx.
	pub splice_tx_signature: Vec<u8>,
}

/// Envelope over all experimental PQ channel wire messages (`33001..=33021`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqWireMessage {
	/// `pq_open_channel` (`33001`).
	OpenChannel(PqOpenChannelMsg),
	/// `pq_accept_channel` (`33003`).
	AcceptChannel(PqAcceptChannelMsg),
	/// `pq_funding_created` (`33005`).
	FundingCreated(PqFundingCreatedMsg),
	/// `pq_funding_signed` (`33007`).
	FundingSigned(PqFundingSignedMsg),
	/// `pq_channel_ready` (`33009`).
	ChannelReady(PqChannelReadyMsg),
	/// `pq_commitment_signed` (`33011`).
	CommitmentSigned(PqCommitmentSignedMsg),
	/// `pq_revoke_and_ack` (`33013`).
	RevokeAndAck(PqRevokeAndAckMsg),
	/// `pq_closing_signed` (`33015`).
	ClosingSigned(PqClosingSignedMsg),
	/// `pq_splice_init` (`33017`).
	SpliceInit(PqSpliceInitMsg),
	/// `pq_splice_ack` (`33019`).
	SpliceAck(PqSpliceAckMsg),
	/// `pq_splice_locked` (`33021`).
	SpliceLocked(PqSpliceLockedMsg),
}

fn write_bytes_u16<W: Writer>(w: &mut W, data: &[u8]) -> Result<(), crate::io::Error> {
	let len: u16 = data.len().try_into().map_err(|_| crate::io::ErrorKind::InvalidInput)?;
	len.write(w)?;
	w.write_all(data)
}

fn read_bytes_u16<R: crate::io::Read>(r: &mut R) -> Result<Vec<u8>, DecodeError> {
	let len: u16 = Readable::read(r)?;
	let mut buf = vec![0u8; len as usize];
	r.read_exact(&mut buf)?;
	Ok(buf)
}

impl Writeable for PqWireMessage {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), crate::io::Error> {
		match self {
			PqWireMessage::OpenChannel(m) => {
				m.channel_id.write(w)?;
				write_bytes_u16(w, m.channel_type.le_flags())?;
				m.funding_satoshis.write(w)?;
				m.push_msat.write(w)?;
				m.dust_limit_satoshis.write(w)?;
				m.to_self_delay.write(w)?;
				m.max_accepted_htlcs.write(w)?;
				m.pubkeys.write(w)?;
				w.write_all(&m.first_revocation_hash)?;
			},
			PqWireMessage::AcceptChannel(m) => {
				m.channel_id.write(w)?;
				write_bytes_u16(w, m.channel_type.le_flags())?;
				m.dust_limit_satoshis.write(w)?;
				m.to_self_delay.write(w)?;
				m.max_accepted_htlcs.write(w)?;
				m.pubkeys.write(w)?;
				w.write_all(&m.first_revocation_hash)?;
			},
			PqWireMessage::FundingCreated(m) => {
				m.channel_id.write(w)?;
				m.funding_outpoint.txid.write(w)?;
				m.funding_outpoint.vout.write(w)?;
				write_bytes_u16(w, &m.signature)?;
			},
			PqWireMessage::FundingSigned(m) => {
				m.channel_id.write(w)?;
				write_bytes_u16(w, &m.signature)?;
			},
			PqWireMessage::ChannelReady(m) => {
				m.channel_id.write(w)?;
				w.write_all(&m.next_revocation_hash)?;
			},
			PqWireMessage::CommitmentSigned(m) => {
				m.channel_id.write(w)?;
				m.commitment_number.write(w)?;
				write_bytes_u16(w, &m.signature)?;
				let count: u16 = m
					.htlc_signatures
					.len()
					.try_into()
					.map_err(|_| crate::io::ErrorKind::InvalidInput)?;
				count.write(w)?;
				for (hid, sig) in &m.htlc_signatures {
					hid.write(w)?;
					write_bytes_u16(w, sig)?;
				}
			},
			PqWireMessage::RevokeAndAck(m) => {
				m.channel_id.write(w)?;
				m.revoked_commitment_number.write(w)?;
				w.write_all(&m.per_commitment_secret)?;
				w.write_all(&m.next_revocation_hash)?;
			},
			PqWireMessage::ClosingSigned(m) => {
				m.channel_id.write(w)?;
				m.fee_satoshis.write(w)?;
				write_bytes_u16(w, &m.signature)?;
			},
			PqWireMessage::SpliceInit(m) => {
				m.channel_id.write(w)?;
				m.new_funding_gen.write(w)?;
				w.write_all(&m.relative_satoshis.to_be_bytes())?;
				m.funding_feerate_per_kw.write(w)?;
				m.new_funding_secp.serialize().write(w)?;
				w.write_all(&m.new_funding_p521)?;
				w.write_all(&m.new_funding_shrincs)?;
			},
			PqWireMessage::SpliceAck(m) => {
				m.channel_id.write(w)?;
				m.new_funding_gen.write(w)?;
				m.new_funding_secp.serialize().write(w)?;
				w.write_all(&m.new_funding_p521)?;
				w.write_all(&m.new_funding_shrincs)?;
			},
			PqWireMessage::SpliceLocked(m) => {
				m.channel_id.write(w)?;
				m.new_funding_gen.write(w)?;
				m.new_funding_outpoint.txid.write(w)?;
				m.new_funding_outpoint.vout.write(w)?;
				write_bytes_u16(w, &m.splice_tx_signature)?;
			},
		}
		Ok(())
	}
}

impl WireType for PqWireMessage {
	fn type_id(&self) -> u16 {
		match self {
			PqWireMessage::OpenChannel(_) => PQ_MSG_OPEN_CHANNEL,
			PqWireMessage::AcceptChannel(_) => PQ_MSG_ACCEPT_CHANNEL,
			PqWireMessage::FundingCreated(_) => PQ_MSG_FUNDING_CREATED,
			PqWireMessage::FundingSigned(_) => PQ_MSG_FUNDING_SIGNED,
			PqWireMessage::ChannelReady(_) => PQ_MSG_CHANNEL_READY,
			PqWireMessage::CommitmentSigned(_) => PQ_MSG_COMMITMENT_SIGNED,
			PqWireMessage::RevokeAndAck(_) => PQ_MSG_REVOKE_AND_ACK,
			PqWireMessage::ClosingSigned(_) => PQ_MSG_CLOSING_SIGNED,
			PqWireMessage::SpliceInit(_) => PQ_MSG_SPLICE_INIT,
			PqWireMessage::SpliceAck(_) => PQ_MSG_SPLICE_ACK,
			PqWireMessage::SpliceLocked(_) => PQ_MSG_SPLICE_LOCKED,
		}
	}
}

impl PqWireMessage {
	/// Decodes a [`PqWireMessage`] given its BOLT custom message `message_type` ID.
	pub fn read_for_type<R: crate::io::Read>(
		message_type: u16, r: &mut R,
	) -> Result<Option<Self>, DecodeError> {
		let read_hash = |r: &mut R| -> Result<[u8; 32], DecodeError> {
			let mut h = [0u8; 32];
			r.read_exact(&mut h)?;
			Ok(h)
		};
		let msg = match message_type {
			PQ_MSG_OPEN_CHANNEL => {
				let channel_id = Readable::read(r)?;
				let channel_type = ChannelTypeFeatures::from_le_bytes(read_bytes_u16(r)?);
				let funding_satoshis = Readable::read(r)?;
				let push_msat = Readable::read(r)?;
				let dust_limit_satoshis = Readable::read(r)?;
				let to_self_delay = Readable::read(r)?;
				let max_accepted_htlcs = Readable::read(r)?;
				let pubkeys = Readable::read(r)?;
				let first_revocation_hash = read_hash(r)?;
				PqWireMessage::OpenChannel(PqOpenChannelMsg {
					channel_id,
					channel_type,
					funding_satoshis,
					push_msat,
					dust_limit_satoshis,
					to_self_delay,
					max_accepted_htlcs,
					pubkeys,
					first_revocation_hash,
				})
			},
			PQ_MSG_ACCEPT_CHANNEL => {
				let channel_id = Readable::read(r)?;
				let channel_type = ChannelTypeFeatures::from_le_bytes(read_bytes_u16(r)?);
				let dust_limit_satoshis = Readable::read(r)?;
				let to_self_delay = Readable::read(r)?;
				let max_accepted_htlcs = Readable::read(r)?;
				let pubkeys = Readable::read(r)?;
				let first_revocation_hash = read_hash(r)?;
				PqWireMessage::AcceptChannel(PqAcceptChannelMsg {
					channel_id,
					channel_type,
					dust_limit_satoshis,
					to_self_delay,
					max_accepted_htlcs,
					pubkeys,
					first_revocation_hash,
				})
			},
			PQ_MSG_FUNDING_CREATED => {
				let channel_id = Readable::read(r)?;
				let txid: Txid = Readable::read(r)?;
				let vout: u32 = Readable::read(r)?;
				let signature = read_bytes_u16(r)?;
				PqWireMessage::FundingCreated(PqFundingCreatedMsg {
					channel_id,
					funding_outpoint: OutPoint { txid, vout },
					signature,
				})
			},
			PQ_MSG_FUNDING_SIGNED => {
				let channel_id = Readable::read(r)?;
				let signature = read_bytes_u16(r)?;
				PqWireMessage::FundingSigned(PqFundingSignedMsg { channel_id, signature })
			},
			PQ_MSG_CHANNEL_READY => {
				let channel_id = Readable::read(r)?;
				let next_revocation_hash = read_hash(r)?;
				PqWireMessage::ChannelReady(PqChannelReadyMsg { channel_id, next_revocation_hash })
			},
			PQ_MSG_COMMITMENT_SIGNED => {
				let channel_id = Readable::read(r)?;
				let commitment_number = Readable::read(r)?;
				let signature = read_bytes_u16(r)?;
				let count: u16 = Readable::read(r)?;
				if count > PQ_MAX_WIRE_HTLCS * 2 {
					return Err(DecodeError::InvalidValue);
				}
				let mut htlc_signatures = Vec::with_capacity(count as usize);
				for _ in 0..count {
					let hid = Readable::read(r)?;
					let sig = read_bytes_u16(r)?;
					htlc_signatures.push((hid, sig));
				}
				PqWireMessage::CommitmentSigned(PqCommitmentSignedMsg {
					channel_id,
					commitment_number,
					signature,
					htlc_signatures,
				})
			},
			PQ_MSG_REVOKE_AND_ACK => {
				let channel_id = Readable::read(r)?;
				let revoked_commitment_number = Readable::read(r)?;
				let per_commitment_secret = read_hash(r)?;
				let next_revocation_hash = read_hash(r)?;
				PqWireMessage::RevokeAndAck(PqRevokeAndAckMsg {
					channel_id,
					revoked_commitment_number,
					per_commitment_secret,
					next_revocation_hash,
				})
			},
			PQ_MSG_CLOSING_SIGNED => {
				let channel_id = Readable::read(r)?;
				let fee_satoshis = Readable::read(r)?;
				let signature = read_bytes_u16(r)?;
				PqWireMessage::ClosingSigned(PqClosingSignedMsg {
					channel_id,
					fee_satoshis,
					signature,
				})
			},
			PQ_MSG_SPLICE_INIT => {
				let channel_id = Readable::read(r)?;
				let new_funding_gen = Readable::read(r)?;
				let mut rel_bytes = [0u8; 8];
				r.read_exact(&mut rel_bytes)?;
				let relative_satoshis = i64::from_be_bytes(rel_bytes);
				let funding_feerate_per_kw = Readable::read(r)?;
				let secp_bytes: [u8; 32] = Readable::read(r)?;
				let new_funding_secp =
					XOnlyPublicKey::from_slice(&secp_bytes).map_err(|_| DecodeError::InvalidValue)?;
				let mut new_funding_p521 = [0u8; P521_PUBLIC_KEY_SIZE];
				r.read_exact(&mut new_funding_p521)?;
				let mut new_funding_shrincs = [0u8; SHRINCS_PUBLIC_KEY_SIZE];
				r.read_exact(&mut new_funding_shrincs)?;
				PqWireMessage::SpliceInit(PqSpliceInitMsg {
					channel_id,
					new_funding_gen,
					relative_satoshis,
					funding_feerate_per_kw,
					new_funding_secp,
					new_funding_p521,
					new_funding_shrincs,
				})
			},
			PQ_MSG_SPLICE_ACK => {
				let channel_id = Readable::read(r)?;
				let new_funding_gen = Readable::read(r)?;
				let secp_bytes: [u8; 32] = Readable::read(r)?;
				let new_funding_secp =
					XOnlyPublicKey::from_slice(&secp_bytes).map_err(|_| DecodeError::InvalidValue)?;
				let mut new_funding_p521 = [0u8; P521_PUBLIC_KEY_SIZE];
				r.read_exact(&mut new_funding_p521)?;
				let mut new_funding_shrincs = [0u8; SHRINCS_PUBLIC_KEY_SIZE];
				r.read_exact(&mut new_funding_shrincs)?;
				PqWireMessage::SpliceAck(PqSpliceAckMsg {
					channel_id,
					new_funding_gen,
					new_funding_secp,
					new_funding_p521,
					new_funding_shrincs,
				})
			},
			PQ_MSG_SPLICE_LOCKED => {
				let channel_id = Readable::read(r)?;
				let new_funding_gen = Readable::read(r)?;
				let txid: Txid = Readable::read(r)?;
				let vout: u32 = Readable::read(r)?;
				let splice_tx_signature = read_bytes_u16(r)?;
				PqWireMessage::SpliceLocked(PqSpliceLockedMsg {
					channel_id,
					new_funding_gen,
					new_funding_outpoint: OutPoint { txid, vout },
					splice_tx_signature,
				})
			},
			_ => return Ok(None),
		};
		Ok(Some(msg))
	}
}

/// Errors produced by [`PqChannelState`] and [`PqChannelMonitor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqChannelError {
	/// Negotiation policy rejected the peer's advertised features.
	NegotiationFailed(PqNegotiationError),
	/// Invalid channel type or mismatched open/accept channel type.
	InvalidChannelType,
	/// Operation invoked in an invalid lifecycle phase.
	InvalidState(&'static str),
	/// Requested `max_accepted_htlcs` or active HTLC count exceeds the BOLT wire cap (`44`).
	TooManyHtlcs,
	/// Insufficient balance for push, HTLC, or closing fee.
	InsufficientBalance,
	/// Unknown HTLC id or invalid payment preimage.
	InvalidHtlc(&'static str),
	/// Counterparty PQ signature (secp256k1 Schnorr or SHRINCS) failed verification.
	InvalidSignature(&'static str),
	/// Revealed `per_commitment_secret` did not hash to the expected `revocation_hash`.
	InvalidRevocationSecret,
	/// Signer failed to sign or rotate keys.
	SignerError,
	/// Commitment transaction did not match this channel's funding outpoint or obscured number.
	UnknownCommitment,
}

/// Lifecycle phase of a Hashcover P2MR channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqChannelPhase {
	/// Sent `pq_open_channel`, waiting for `pq_accept_channel`.
	AwaitingAccept,
	/// Exchanged keys, waiting for funding outpoint and initial commitment signatures.
	AwaitingFunding,
	/// Funding signed; waiting for confirmation and `pq_channel_ready`.
	AwaitingReady,
	/// Active operational channel supporting HTLCs, commitments, and revocations.
	Normal,
	/// Cooperatively or unilaterally closed.
	Closed,
}

/// A live HTLC tracked in a [`PqCommitmentSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqHtlc {
	/// Monotonic per-channel HTLC identifier.
	pub id: u64,
	/// True if offered by the channel opener; false if offered by the accepter.
	pub offered_by_opener: bool,
	/// HTLC amount in millisatoshis.
	pub amount_msat: u64,
	/// SHA-256 payment hash.
	pub payment_hash: PaymentHash,
	/// CLTV expiry block height.
	pub cltv_expiry: u32,
}

/// Canonical channel balance + HTLC snapshot (party-symmetric between opener and accepter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCommitmentSnapshot {
	/// Opener balance in millisatoshis.
	pub opener_msat: u64,
	/// Accepter balance in millisatoshis.
	pub accepter_msat: u64,
	/// Active HTLCs in this commitment.
	pub htlcs: Vec<PqHtlc>,
}

impl PqCommitmentSnapshot {
	fn to_holder_htlcs(&self, holder_is_opener: bool) -> Vec<HTLCOutputInCommitment> {
		self.htlcs
			.iter()
			.map(|h| HTLCOutputInCommitment {
				offered: h.offered_by_opener == holder_is_opener,
				amount_msat: h.amount_msat,
				cltv_expiry: h.cltv_expiry,
				payment_hash: h.payment_hash,
				transaction_output_index: None,
			})
			.collect()
	}
}

/// Stored local commitment signed by the counterparty, ready for emergency unilateral broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLocalCommitment {
	/// Commitment sequence number.
	pub commitment_number: u64,
	/// Snapshot for this commitment.
	pub snapshot: PqCommitmentSnapshot,
	/// Counterparty's verified PQ funding signature.
	pub remote_funding_sig: PqSignature,
	/// Counterparty's verified PQ HTLC signatures keyed by HTLC id.
	pub remote_htlc_sigs: HashMap<u64, PqSignature>,
}

/// Stored revoked counterparty commitment data used to construct instant hash-revocation penalties.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedRemoteCommitment {
	/// Revealed 32-byte `per_commitment_secret` preimage of the commitment's `revocation_hash`.
	pub per_commitment_secret: [u8; 32],
	/// Snapshot of that revoked counterparty commitment.
	pub snapshot: PqCommitmentSnapshot,
}

/// Outcome of watching a counterparty commitment transaction on-chain.
#[derive(Clone, Debug)]
pub enum CounterpartyCloseOutcome {
	/// The counterparty broadcast a **revoked** commitment! Each entry in `penalty_txs` is a
	/// signed hash-revocation sweep transaction reclaiming `to_local` or an HTLC immediately.
	BreachJustice {
		/// Decoded breached commitment number.
		commitment_number: u64,
		/// Signed penalty transactions (one per revocable output).
		penalty_txs: Vec<Transaction>,
		/// Optional P2A anchor outpoint on the commitment tx for CPFP.
		p2a_anchor: Option<OutPoint>,
	},
	/// The counterparty broadcast their latest honest commitment.
	HonestClose {
		/// Decoded commitment number.
		commitment_number: u64,
		/// Signed immediate sweep of our `to_remote` output (if above dust).
		to_remote_tx: Option<Transaction>,
		/// Signed direct HTLC claims (`offered_htlc` success with preimage, `received_htlc` timeout).
		htlc_claim_txs: Vec<Transaction>,
		/// Optional P2A anchor outpoint on the commitment tx for CPFP.
		p2a_anchor: Option<OutPoint>,
	},
}

/// Outputs produced when claiming our own unilateral (holder) force-close commitment.
#[derive(Clone, Debug)]
pub struct HolderForceCloseBundle {
	/// Signed TRUC v3 zero-fee commitment transaction.
	pub commitment_tx: Transaction,
	/// P2A anchor outpoint (`0`-sat `OP_1 <0x4e73>`) for TRUC v3 CPFP fee bumping.
	pub p2a_anchor: OutPoint,
	/// Signed CSV-delayed claim of our `to_local` output (broadcastable after `to_self_delay` blocks).
	pub to_local_claim_tx: Option<Transaction>,
	/// Signed second-stage TRUC v3 `HTLC-timeout` and `HTLC-success` transactions.
	pub htlc_txs: Vec<Transaction>,
}

/// Pending PQ splice negotiation state held while signing a splice transaction
/// spending the active funding outpoint into generation `funding_gen + 1`.
#[derive(Clone, Debug)]
struct PendingPqSplice {
	new_funding_gen: u32,
	relative_satoshis: i64,
	initiator_is_local: bool,
	new_funding_satoshis: u64,
	local_new_secp: XOnlyPublicKey,
	local_new_p521: P521PublicKey,
	local_new_shrincs: ShrincsPublicKey,
	remote_new_keys: Option<(XOnlyPublicKey, P521PublicKey, ShrincsPublicKey)>,
	new_funding_tree: Option<PqFundingTree>,
	local_splice_sig: Option<(OutPoint, PqSignature)>,
}

/// Builds an unsigned PQ splice transaction spending `old_funding_outpoint` (input 0) plus any
/// optional `extra_inputs` (e.g., splice-in funding inputs) into output 0 = `new_funding_spk`
/// (`new_funding_satoshis`) plus any optional `extra_outputs` (e.g., splice-out / change).
pub fn build_pq_splice_transaction(
	old_funding_outpoint: OutPoint, new_funding_satoshis: u64, new_funding_spk: ScriptBuf,
	extra_inputs: &[TxIn], extra_outputs: &[TxOut],
) -> Transaction {
	let mut input = Vec::with_capacity(1 + extra_inputs.len());
	input.push(TxIn {
		previous_output: old_funding_outpoint,
		script_sig: ScriptBuf::new(),
		sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
		witness: Witness::new(),
	});
	input.extend_from_slice(extra_inputs);

	let mut output = Vec::with_capacity(1 + extra_outputs.len());
	output.push(TxOut {
		value: Amount::from_sat(new_funding_satoshis),
		script_pubkey: new_funding_spk,
	});
	output.extend_from_slice(extra_outputs);

	Transaction {
		version: Version::TWO,
		lock_time: LockTime::ZERO,
		input,
		output,
	}
}

/// Full Hashcover `0xc0` P2MR + TRUC v3 channel state machine & integrated on-chain monitor.
pub struct PqChannelState<S: PqChannelSigner> {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Negotiated [`ChannelTypeFeatures`].
	pub channel_type: ChannelTypeFeatures,
	/// Script mode (`Hybrid` or `PureShrincs`).
	pub mode: PqChannelMode,
	/// True if this node initiated the channel open.
	pub is_opener: bool,
	/// Current lifecycle phase.
	pub phase: PqChannelPhase,
	/// Funding capacity in satoshis.
	pub funding_satoshis: u64,
	/// Funding outpoint once created.
	pub funding_outpoint: Option<OutPoint>,
	/// Local dust limit in satoshis.
	pub local_dust_limit_sat: u64,
	/// Remote dust limit in satoshis.
	pub remote_dust_limit_sat: u64,
	/// CSV delay our counterparty imposes on our `to_local` outputs.
	pub local_to_self_delay: u16,
	/// CSV delay we impose on our counterparty's `to_local` outputs.
	pub remote_to_self_delay: u16,
	/// Negotiated max concurrent HTLCs per direction (`<= 44`).
	pub max_accepted_htlcs: u16,
	/// Local PQ channel signer.
	pub signer: S,
	/// Counterparty's 5 hybrid role public keys.
	pub remote_pubkeys: Option<PqChannelPublicKeys>,
	/// Active channel balance + HTLC snapshot.
	pub snapshot: PqCommitmentSnapshot,
	next_htlc_id: u64,
	local_commit_num: u64,
	remote_commit_num: u64,
	/// Latest stored counterparty-signed local commitment for emergency unilateral exit.
	pub latest_local_commitment: Option<StoredLocalCommitment>,
	/// Counterparty's active revocation hash for `remote_commit_num`.
	remote_revocation_hashes: HashMap<u64, [u8; 32]>,
	/// Unrevoked remote commitment snapshots awaiting `revoke_and_ack`.
	pending_remote_snapshots: HashMap<u64, PqCommitmentSnapshot>,
	/// Revoked remote commitments + revealed secrets for instant breach justice!
	pub revoked_remote_commitments: HashMap<u64, RevokedRemoteCommitment>,
	pending_splice: Option<PendingPqSplice>,
}

impl<S: PqChannelSigner> PqChannelState<S> {
	/// Initiates an outbound PQ channel according to `policy` and both peers' `InitFeatures`.
	///
	/// Strictly enforces `policy` (never downgrades if `PqHybridOnly` or fallback disabled)
	/// and caps `max_accepted_htlcs <= PQ_MAX_ACCEPTED_HTLCS (44)`.
	pub fn new_outbound(
		channel_id: ChannelId, policy: ChannelCryptoPolicy, our_init: &InitFeatures,
		their_init: &InitFeatures, funding_satoshis: u64, push_msat: u64, dust_limit_satoshis: u64,
		remote_to_self_delay: u16, max_accepted_htlcs: u16, signer: S,
	) -> Result<(Self, PqOpenChannelMsg), PqChannelError> {
		let negotiated = ChannelTypeFeatures::negotiate_for_policy(
			policy,
			our_init,
			their_init,
			ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies(),
		)
		.map_err(PqChannelError::NegotiationFailed)?;

		let mode = PqChannelMode::from_crypto_type(negotiated.channel_crypto_type())
			.ok_or(PqChannelError::InvalidChannelType)?;
		if mode != signer.mode() {
			return Err(PqChannelError::InvalidChannelType);
		}
		let funding_msat =
			funding_satoshis.checked_mul(1000).ok_or(PqChannelError::InsufficientBalance)?;
		if push_msat > funding_msat {
			return Err(PqChannelError::InsufficientBalance);
		}
		let capped_htlcs = max_accepted_htlcs.min(mode.max_accepted_htlcs());
		let first_revocation_hash = signer.revocation_hash(0);
		let msg = PqOpenChannelMsg {
			channel_id,
			channel_type: negotiated.clone(),
			funding_satoshis,
			push_msat,
			dust_limit_satoshis,
			to_self_delay: remote_to_self_delay,
			max_accepted_htlcs: capped_htlcs,
			pubkeys: signer.pubkeys().clone(),
			first_revocation_hash,
		};
		let state = Self {
			channel_id,
			channel_type: negotiated,
			mode,
			is_opener: true,
			phase: PqChannelPhase::AwaitingAccept,
			funding_satoshis,
			funding_outpoint: None,
			local_dust_limit_sat: dust_limit_satoshis,
			remote_dust_limit_sat: dust_limit_satoshis,
			local_to_self_delay: remote_to_self_delay,
			remote_to_self_delay,
			max_accepted_htlcs: capped_htlcs,
			signer,
			remote_pubkeys: None,
			snapshot: PqCommitmentSnapshot {
				opener_msat: funding_msat - push_msat,
				accepter_msat: push_msat,
				htlcs: Vec::new(),
			},
			next_htlc_id: 0,
			local_commit_num: 0,
			remote_commit_num: 0,
			latest_local_commitment: None,
			remote_revocation_hashes: new_hash_map(),
			pending_remote_snapshots: new_hash_map(),
			revoked_remote_commitments: new_hash_map(),
			pending_splice: None,
		};
		Ok((state, msg))
	}

	/// Accepts an inbound `pq_open_channel` message and returns `pq_accept_channel`.
	pub fn accept_inbound(
		open: &PqOpenChannelMsg, dust_limit_satoshis: u64, remote_to_self_delay: u16,
		max_accepted_htlcs: u16, signer: S,
	) -> Result<(Self, PqAcceptChannelMsg), PqChannelError> {
		let mode = PqChannelMode::from_crypto_type(open.channel_type.channel_crypto_type())
			.ok_or(PqChannelError::InvalidChannelType)?;
		if mode != signer.mode() || !open.channel_type.is_truc() {
			return Err(PqChannelError::InvalidChannelType);
		}
		if open.max_accepted_htlcs > mode.max_accepted_htlcs() {
			return Err(PqChannelError::TooManyHtlcs);
		}
		let funding_msat =
			open.funding_satoshis.checked_mul(1000).ok_or(PqChannelError::InsufficientBalance)?;
		if open.push_msat > funding_msat {
			return Err(PqChannelError::InsufficientBalance);
		}
		let capped_htlcs =
			max_accepted_htlcs.min(open.max_accepted_htlcs).min(mode.max_accepted_htlcs());
		let first_revocation_hash = signer.revocation_hash(0);
		let accept = PqAcceptChannelMsg {
			channel_id: open.channel_id,
			channel_type: open.channel_type.clone(),
			dust_limit_satoshis,
			to_self_delay: remote_to_self_delay,
			max_accepted_htlcs: capped_htlcs,
			pubkeys: signer.pubkeys().clone(),
			first_revocation_hash,
		};
		let mut remote_revocation_hashes = new_hash_map();
		remote_revocation_hashes.insert(0, open.first_revocation_hash);
		let state = Self {
			channel_id: open.channel_id,
			channel_type: open.channel_type.clone(),
			mode,
			is_opener: false,
			phase: PqChannelPhase::AwaitingFunding,
			funding_satoshis: open.funding_satoshis,
			funding_outpoint: None,
			local_dust_limit_sat: dust_limit_satoshis,
			remote_dust_limit_sat: open.dust_limit_satoshis,
			local_to_self_delay: open.to_self_delay,
			remote_to_self_delay,
			max_accepted_htlcs: capped_htlcs,
			signer,
			remote_pubkeys: Some(open.pubkeys.clone()),
			snapshot: PqCommitmentSnapshot {
				opener_msat: funding_msat - open.push_msat,
				accepter_msat: open.push_msat,
				htlcs: Vec::new(),
			},
			next_htlc_id: 0,
			local_commit_num: 0,
			remote_commit_num: 0,
			latest_local_commitment: None,
			remote_revocation_hashes,
			pending_remote_snapshots: new_hash_map(),
			revoked_remote_commitments: new_hash_map(),
			pending_splice: None,
		};
		Ok((state, accept))
	}

	/// Processes `pq_accept_channel` on the opener side, locking in the 2-of-2 P2MR funding script.
	pub fn receive_accept(
		&mut self, accept: &PqAcceptChannelMsg,
	) -> Result<PqFundingTree, PqChannelError> {
		if self.phase != PqChannelPhase::AwaitingAccept || !self.is_opener {
			return Err(PqChannelError::InvalidState("not awaiting accept_channel"));
		}
		if accept.channel_type != self.channel_type {
			return Err(PqChannelError::InvalidChannelType);
		}
		if accept.max_accepted_htlcs > self.mode.max_accepted_htlcs() {
			return Err(PqChannelError::TooManyHtlcs);
		}
		self.remote_dust_limit_sat = accept.dust_limit_satoshis;
		self.local_to_self_delay = accept.to_self_delay;
		self.max_accepted_htlcs = self.max_accepted_htlcs.min(accept.max_accepted_htlcs);
		self.remote_pubkeys = Some(accept.pubkeys.clone());
		self.remote_revocation_hashes.insert(0, accept.first_revocation_hash);
		self.phase = PqChannelPhase::AwaitingFunding;
		self.funding_tree()
	}

	/// Returns the canonical [`ChannelCryptoType`] for this channel.
	pub fn channel_crypto_type(&self) -> ChannelCryptoType {
		self.channel_type.channel_crypto_type()
	}

	/// Returns the active funding key rotation generation (`0` initially, incremented per splice).
	pub fn funding_gen(&self) -> u32 {
		self.signer.pubkeys().funding_gen
	}

	/// Returns remaining stateful SHRINCS signatures on the active funding key.
	pub fn shrincs_funding_remaining(&self) -> Option<u64> {
		self.signer.funding_remaining()
	}

	/// Returns `true` when this channel's SHRINCS funding key is operating in stateless
	/// fallback mode (`None`) or has `<= threshold` compact stateful signatures remaining,
	/// signalling that a key-rotation splice (`funding_gen + 1`) should be initiated.
	///
	/// Always returns `false` for stateless-only modes without a SHRINCS path (`EccP521`, `PureP521`).
	pub fn needs_funding_key_rotation(&self, threshold: u64) -> bool {
		if !self.mode.has_shrincs_path() {
			return false;
		}
		match self.shrincs_funding_remaining() {
			None => true,
			Some(remaining) => remaining <= threshold,
		}
	}

	/// Returns `true` if a PQ splice negotiation is currently in progress.
	pub fn has_pending_splice(&self) -> bool {
		self.pending_splice.is_some()
	}

	/// Aborts an uncommitted PQ splice without modifying active funding keys or balances.
	pub fn abort_pq_splice(&mut self) {
		self.pending_splice = None;
	}

	fn compute_splice_balances(
		&self, relative_satoshis: i64, initiator_is_local: bool,
	) -> Result<(u64, u64, u64), PqChannelError> {
		let new_funding_sat = if relative_satoshis >= 0 {
			self.funding_satoshis
				.checked_add(relative_satoshis as u64)
				.ok_or(PqChannelError::InsufficientBalance)?
		} else {
			self.funding_satoshis
				.checked_sub(relative_satoshis.unsigned_abs())
				.ok_or(PqChannelError::InsufficientBalance)?
		};
		let min_funding = self.local_dust_limit_sat.max(self.remote_dust_limit_sat).max(546);
		if new_funding_sat < min_funding {
			return Err(PqChannelError::InsufficientBalance);
		}
		let delta_msat = relative_satoshis
			.checked_mul(1000)
			.ok_or(PqChannelError::InsufficientBalance)?;
		let initiator_is_opener = initiator_is_local == self.is_opener;
		let apply_delta = |bal: u64| -> Result<u64, PqChannelError> {
			if delta_msat >= 0 {
				bal.checked_add(delta_msat as u64).ok_or(PqChannelError::InsufficientBalance)
			} else {
				bal.checked_sub(delta_msat.unsigned_abs()).ok_or(PqChannelError::InsufficientBalance)
			}
		};
		let (new_opener_msat, new_accepter_msat) = if initiator_is_opener {
			(apply_delta(self.snapshot.opener_msat)?, self.snapshot.accepter_msat)
		} else {
			(self.snapshot.opener_msat, apply_delta(self.snapshot.accepter_msat)?)
		};
		Ok((new_funding_sat, new_opener_msat, new_accepter_msat))
	}

	/// Initiates a Milestone M5 PQ splice (0-sat pure key rotation, splice-in, or splice-out)
	/// targeting `funding_gen + 1` without mutating the active funding keypair until lock.
	pub fn initiate_pq_splice(
		&mut self, relative_satoshis: i64, funding_feerate_per_kw: u32,
	) -> Result<PqSpliceInitMsg, PqChannelError> {
		if self.phase != PqChannelPhase::Normal || !self.snapshot.htlcs.is_empty() {
			return Err(PqChannelError::InvalidState(
				"channel must be quiescent with no active HTLCs to splice",
			));
		}
		if self.pending_splice.is_some() {
			return Err(PqChannelError::InvalidState("splice already in progress"));
		}
		let new_funding_gen = self
			.funding_gen()
			.checked_add(1)
			.ok_or(PqChannelError::InvalidState("funding_gen overflow"))?;
		let (new_funding_satoshis, _, _) = self.compute_splice_balances(relative_satoshis, true)?;
		let (local_new_secp, local_new_p521, local_new_shrincs) = self
			.signer
			.preview_funding_pubkeys(new_funding_gen)
			.map_err(|_| PqChannelError::SignerError)?;
		self.pending_splice = Some(PendingPqSplice {
			new_funding_gen,
			relative_satoshis,
			initiator_is_local: true,
			new_funding_satoshis,
			local_new_secp,
			local_new_p521,
			local_new_shrincs,
			remote_new_keys: None,
			new_funding_tree: None,
			local_splice_sig: None,
		});
		Ok(PqSpliceInitMsg {
			channel_id: self.channel_id,
			new_funding_gen,
			relative_satoshis,
			funding_feerate_per_kw,
			new_funding_secp: local_new_secp,
			new_funding_p521: local_new_p521,
			new_funding_shrincs: local_new_shrincs,
		})
	}

	/// Processes an inbound `pq_splice_init` (`33017`) and returns `pq_splice_ack` (`33019`).
	pub fn receive_pq_splice_init(
		&mut self, msg: &PqSpliceInitMsg,
	) -> Result<PqSpliceAckMsg, PqChannelError> {
		if msg.channel_id != self.channel_id {
			return Err(PqChannelError::InvalidState("channel_id mismatch"));
		}
		if self.phase != PqChannelPhase::Normal || !self.snapshot.htlcs.is_empty() {
			return Err(PqChannelError::InvalidState(
				"channel must be quiescent with no active HTLCs to splice",
			));
		}
		if self.pending_splice.is_some() {
			return Err(PqChannelError::InvalidState("splice already in progress"));
		}
		let expected_gen = self
			.funding_gen()
			.checked_add(1)
			.ok_or(PqChannelError::InvalidState("funding_gen overflow"))?;
		if msg.new_funding_gen != expected_gen {
			return Err(PqChannelError::InvalidState("unexpected splice funding_gen"));
		}
		let (new_funding_satoshis, _, _) =
			self.compute_splice_balances(msg.relative_satoshis, false)?;
		let (local_new_secp, local_new_p521, local_new_shrincs) = self
			.signer
			.preview_funding_pubkeys(expected_gen)
			.map_err(|_| PqChannelError::SignerError)?;
		let new_funding_tree = build_funding_tree(
			self.mode,
			&local_new_shrincs,
			&msg.new_funding_shrincs,
			&local_new_secp,
			&msg.new_funding_secp,
			&local_new_p521,
			&msg.new_funding_p521,
		);
		self.pending_splice = Some(PendingPqSplice {
			new_funding_gen: expected_gen,
			relative_satoshis: msg.relative_satoshis,
			initiator_is_local: false,
			new_funding_satoshis,
			local_new_secp,
			local_new_p521,
			local_new_shrincs,
			remote_new_keys: Some((
				msg.new_funding_secp,
				msg.new_funding_p521,
				msg.new_funding_shrincs,
			)),
			new_funding_tree: Some(new_funding_tree),
			local_splice_sig: None,
		});
		Ok(PqSpliceAckMsg {
			channel_id: self.channel_id,
			new_funding_gen: expected_gen,
			new_funding_secp: local_new_secp,
			new_funding_p521: local_new_p521,
			new_funding_shrincs: local_new_shrincs,
		})
	}

	/// Processes `pq_splice_ack` (`33019`) on the initiator side, locking in the next-generation
	/// 2-of-2 P2MR funding tree.
	pub fn receive_pq_splice_ack(
		&mut self, msg: &PqSpliceAckMsg,
	) -> Result<PqFundingTree, PqChannelError> {
		if msg.channel_id != self.channel_id {
			return Err(PqChannelError::InvalidState("channel_id mismatch"));
		}
		let pending = self
			.pending_splice
			.as_mut()
			.ok_or(PqChannelError::InvalidState("no pending splice"))?;
		if !pending.initiator_is_local || pending.remote_new_keys.is_some() {
			return Err(PqChannelError::InvalidState("not awaiting splice_ack"));
		}
		if msg.new_funding_gen != pending.new_funding_gen {
			return Err(PqChannelError::InvalidState("splice_ack funding_gen mismatch"));
		}
		let new_funding_tree = build_funding_tree(
			self.mode,
			&pending.local_new_shrincs,
			&msg.new_funding_shrincs,
			&pending.local_new_secp,
			&msg.new_funding_secp,
			&pending.local_new_p521,
			&msg.new_funding_p521,
		);
		pending.remote_new_keys =
			Some((msg.new_funding_secp, msg.new_funding_p521, msg.new_funding_shrincs));
		pending.new_funding_tree = Some(new_funding_tree.clone());
		Ok(new_funding_tree)
	}

	/// Signs input 0 of the splice transaction (spending the current P2MR funding outpoint into
	/// the new generation's P2MR funding outpoint) and returns `(unsigned_tx, pq_splice_locked)`.
	///
	/// `spent_extra_outputs` must correspond 1-to-1 with `extra_inputs` for BIP 342 sighash.
	pub fn sign_pq_splice_tx(
		&mut self, extra_inputs: &[TxIn], extra_outputs: &[TxOut], spent_extra_outputs: &[TxOut],
	) -> Result<(Transaction, PqSpliceLockedMsg), PqChannelError> {
		if extra_inputs.len() != spent_extra_outputs.len() {
			return Err(PqChannelError::InvalidState(
				"extra_inputs and spent_extra_outputs length mismatch",
			));
		}
		let (new_funding_gen, new_funding_satoshis, new_spk) = {
			let pending = self
				.pending_splice
				.as_ref()
				.ok_or(PqChannelError::InvalidState("no pending splice"))?;
			let new_tree = pending
				.new_funding_tree
				.as_ref()
				.ok_or(PqChannelError::InvalidState("splice_ack not yet received"))?;
			(
				pending.new_funding_gen,
				pending.new_funding_satoshis,
				new_tree.tree.script_pubkey.clone(),
			)
		};
		let old_outpoint =
			self.funding_outpoint.ok_or(PqChannelError::InvalidState("funding outpoint unset"))?;
		let old_tree = self.funding_tree()?;
		let tx = build_pq_splice_transaction(
			old_outpoint,
			new_funding_satoshis,
			new_spk,
			extra_inputs,
			extra_outputs,
		);
		let new_funding_outpoint = OutPoint { txid: tx.compute_txid(), vout: 0 };
		let cached_sig = self
			.pending_splice
			.as_ref()
			.and_then(|p| p.local_splice_sig.as_ref())
			.and_then(|(op, sig)| if *op == new_funding_outpoint { Some(sig.clone()) } else { None });
		let sig = match cached_sig {
			Some(sig) => sig,
			None => {
				let mut spent = Vec::with_capacity(1 + spent_extra_outputs.len());
				spent.push(self.funding_txout()?);
				spent.extend_from_slice(spent_extra_outputs);
				let (sh_secp, sh_p521, sh_shrincs) =
					Self::sighashes_for_leaf(&tx, &spent, &old_tree.pqc_leaf)?;
				let sig = self
					.signer
					.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
					.map_err(|_| PqChannelError::SignerError)?;
				if let Some(pending) = self.pending_splice.as_mut() {
					pending.local_splice_sig = Some((new_funding_outpoint, sig.clone()));
				}
				sig
			},
		};
		Ok((
			tx,
			PqSpliceLockedMsg {
				channel_id: self.channel_id,
				new_funding_gen,
				new_funding_outpoint,
				splice_tx_signature: sig.to_wire_bytes(),
			},
		))
	}

	/// Verifies the counterparty's `pq_splice_locked` (`33021`), witnesses input 0 of the splice
	/// transaction, and atomically rotates funding keys to `funding_gen + 1`, updating the
	/// funding outpoint, capacity, and channel balance snapshot.
	pub fn finalize_and_lock_pq_splice(
		&mut self, remote_locked: &PqSpliceLockedMsg, extra_inputs: &[TxIn],
		extra_outputs: &[TxOut], spent_extra_outputs: &[TxOut],
	) -> Result<Transaction, PqChannelError> {
		if remote_locked.channel_id != self.channel_id {
			return Err(PqChannelError::InvalidState("channel_id mismatch"));
		}
		if extra_inputs.len() != spent_extra_outputs.len() {
			return Err(PqChannelError::InvalidState(
				"extra_inputs and spent_extra_outputs length mismatch",
			));
		}
		if !self.snapshot.htlcs.is_empty() {
			return Err(PqChannelError::InvalidState("cannot lock splice with active HTLCs"));
		}
		let pending = self
			.pending_splice
			.clone()
			.ok_or(PqChannelError::InvalidState("no pending splice"))?;
		let (remote_new_secp, remote_new_p521, remote_new_shrincs) = pending
			.remote_new_keys
			.ok_or(PqChannelError::InvalidState("splice_ack not yet received"))?;
		let new_tree = pending
			.new_funding_tree
			.as_ref()
			.ok_or(PqChannelError::InvalidState("splice_ack not yet received"))?;
		if remote_locked.new_funding_gen != pending.new_funding_gen {
			return Err(PqChannelError::InvalidState("splice_locked funding_gen mismatch"));
		}

		let old_outpoint =
			self.funding_outpoint.ok_or(PqChannelError::InvalidState("funding outpoint unset"))?;
		let old_tree = self.funding_tree()?;
		let mut tx = build_pq_splice_transaction(
			old_outpoint,
			pending.new_funding_satoshis,
			new_tree.tree.script_pubkey.clone(),
			extra_inputs,
			extra_outputs,
		);
		let expected_new_outpoint = OutPoint { txid: tx.compute_txid(), vout: 0 };
		if remote_locked.new_funding_outpoint != expected_new_outpoint {
			return Err(PqChannelError::InvalidState("splice_locked outpoint mismatch"));
		}

		let mut spent = Vec::with_capacity(1 + spent_extra_outputs.len());
		spent.push(self.funding_txout()?);
		spent.extend_from_slice(spent_extra_outputs);
		let (sh_secp, sh_p521, sh_shrincs) =
			Self::sighashes_for_leaf(&tx, &spent, &old_tree.pqc_leaf)?;

		let remote_old_keys = self
			.remote_pubkeys
			.as_ref()
			.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
		let remote_sig =
			PqSignature::from_wire_bytes(self.mode, &remote_locked.splice_tx_signature, false)
				.map_err(|_| PqChannelError::InvalidSignature("malformed splice tx signature"))?;
		if !verify_pq_signature(
			self.mode,
			&remote_old_keys.funding_secp,
			&remote_old_keys.funding_p521,
			&remote_old_keys.funding_shrincs,
			&sh_secp,
			&sh_p521,
			&sh_shrincs,
			&remote_sig,
		) {
			return Err(PqChannelError::InvalidSignature("splice tx signature verification failed"));
		}

		let local_sig = match pending.local_splice_sig.as_ref() {
			Some((op, sig)) if *op == expected_new_outpoint => sig.clone(),
			_ => self
				.signer
				.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
				.map_err(|_| PqChannelError::SignerError)?,
		};
		let (sig_first, sig_second) =
			if old_tree.local_first { (&local_sig, &remote_sig) } else { (&remote_sig, &local_sig) };
		tx.input[0].witness = build_witness_2of2(&old_tree.pqc_leaf, sig_first, sig_second, &[])
			.map_err(PqChannelError::InvalidState)?;

		let (_, new_opener_msat, new_accepter_msat) =
			self.compute_splice_balances(pending.relative_satoshis, pending.initiator_is_local)?;

		// Atomically advance to the next funding generation.
		self.rotate_funding_keys(
			pending.new_funding_gen,
			remote_new_secp,
			remote_new_p521,
			remote_new_shrincs,
			expected_new_outpoint,
			pending.new_funding_satoshis,
		)?;
		self.snapshot.opener_msat = new_opener_msat;
		self.snapshot.accepter_msat = new_accepter_msat;
		self.pending_splice = None;

		Ok(tx)
	}

	/// Builds the 2-of-2 Hashcover / Hashstone `0xc0` funding output tree (`OP_2 <32B>`).
	pub fn funding_tree(&self) -> Result<PqFundingTree, PqChannelError> {
		let remote = self
			.remote_pubkeys
			.as_ref()
			.ok_or(PqChannelError::InvalidState("remote pubkeys not received"))?;
		let local = self.signer.pubkeys();
		Ok(build_funding_tree(
			self.mode,
			&local.funding_shrincs,
			&remote.funding_shrincs,
			&local.funding_secp,
			&remote.funding_secp,
			&local.funding_p521,
			&remote.funding_p521,
		))
	}

	fn sighashes_for_leaf(
		tx: &Transaction, spent: &[TxOut], leaf: &P2mrLeaf,
	) -> Result<([u8; 32], [u8; 32], [u8; 32]), PqChannelError> {
		let sh_secp = p2mr_sighash_secp(tx, spent, 0, leaf, TapSighashType::Default)
			.map_err(|_| PqChannelError::SignerError)?;
		let sh_p521 = p2mr_sighash_p521(tx, spent, 0, leaf, TapSighashType::Default)
			.map_err(|_| PqChannelError::SignerError)?;
		let sh_shrincs = p2mr_sighash_shrincs(tx, spent, 0, leaf, TapSighashType::Default)
			.map_err(|_| PqChannelError::SignerError)?;
		Ok((sh_secp, sh_p521, sh_shrincs))
	}

	/// Returns the funding output [`TxOut`] (`funding_satoshis`, `OP_2 <32B merkle_root>`).
	pub fn funding_txout(&self) -> Result<TxOut, PqChannelError> {
		Ok(TxOut {
			value: Amount::from_sat(self.funding_satoshis),
			script_pubkey: self.funding_tree()?.tree.script_pubkey,
		})
	}

	fn obscure_factor(&self) -> Result<u64, PqChannelError> {
		let remote = self
			.remote_pubkeys
			.as_ref()
			.ok_or(PqChannelError::InvalidState("remote pubkeys not received"))?;
		let local = self.signer.pubkeys();
		let (opener_pay, accepter_pay) = if self.is_opener {
			(&local.payment_shrincs, &remote.payment_shrincs)
		} else {
			(&remote.payment_shrincs, &local.payment_shrincs)
		};
		Ok(pq_commitment_obscure_factor(opener_pay, accepter_pay))
	}

	fn decode_commitment_number(&self, tx: &Transaction) -> Result<u64, PqChannelError> {
		if tx.input.len() != 1 {
			return Err(PqChannelError::UnknownCommitment);
		}
		let seq = tx.input[0].sequence.0;
		let lt = tx.lock_time.to_consensus_u32();
		if (seq >> 24) != 0x80 || (lt >> 24) != 0x20 {
			return Err(PqChannelError::UnknownCommitment);
		}
		let obscured = (((seq & 0x00ff_ffff) as u64) << 24) | ((lt & 0x00ff_ffff) as u64);
		Ok(obscured ^ self.obscure_factor()?)
	}

	fn build_commitment_for(
		&self, for_local: bool, commitment_number: u64, snapshot: &PqCommitmentSnapshot,
		revocation_hash: [u8; 32],
	) -> Result<BuiltPqCommitmentTransaction, PqChannelError> {
		let funding_outpoint =
			self.funding_outpoint.ok_or(PqChannelError::InvalidState("funding outpoint unset"))?;
		let remote = self
			.remote_pubkeys
			.as_ref()
			.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
		let local = self.signer.pubkeys();
		let holder_is_opener = if for_local { self.is_opener } else { !self.is_opener };
		let (to_local_msat, to_remote_msat) = if holder_is_opener {
			(snapshot.opener_msat, snapshot.accepter_msat)
		} else {
			(snapshot.accepter_msat, snapshot.opener_msat)
		};
		let (holder_keys, cp_keys, dust_limit_sat, to_self_delay) = if for_local {
			(local, remote, self.local_dust_limit_sat, self.local_to_self_delay)
		} else {
			(remote, local, self.remote_dust_limit_sat, self.remote_to_self_delay)
		};
		let htlcs = snapshot.to_holder_htlcs(holder_is_opener);
		let obscured = commitment_number ^ self.obscure_factor()?;
		Ok(build_truc_commitment_transaction(&PqCommitmentParams {
			mode: self.mode,
			funding_outpoint,
			obscured_commitment_number: obscured,
			to_local_sat: to_local_msat / 1000,
			to_remote_sat: to_remote_msat / 1000,
			dust_limit_sat,
			to_self_delay,
			revocation_hash,
			holder_delayed_shrincs: &holder_keys.delayed_payment_shrincs,
			holder_delayed_secp: &holder_keys.delayed_payment_secp,
			holder_delayed_p521: &holder_keys.delayed_payment_p521,
			remote_payment_shrincs: &cp_keys.payment_shrincs,
			remote_payment_secp: &cp_keys.payment_secp,
			remote_payment_p521: &cp_keys.payment_p521,
			holder_htlc_shrincs: &holder_keys.htlc_shrincs,
			holder_htlc_secp: &holder_keys.htlc_secp,
			holder_htlc_p521: &holder_keys.htlc_p521,
			remote_htlc_shrincs: &cp_keys.htlc_shrincs,
			remote_htlc_secp: &cp_keys.htlc_secp,
			remote_htlc_p521: &cp_keys.htlc_p521,
			remote_revocation_shrincs: &cp_keys.revocation_shrincs,
			remote_revocation_secp: &cp_keys.revocation_secp,
			remote_revocation_p521: &cp_keys.revocation_p521,
			htlcs: &htlcs,
		}))
	}

	/// Opener: binds the funding outpoint and signs accepter's initial commitment 0.
	pub fn create_funding(
		&mut self, funding_outpoint: OutPoint,
	) -> Result<PqFundingCreatedMsg, PqChannelError> {
		if !self.is_opener || self.phase != PqChannelPhase::AwaitingFunding {
			return Err(PqChannelError::InvalidState("opener not awaiting funding"));
		}
		self.funding_outpoint = Some(funding_outpoint);
		let remote_rev0 = *self
			.remote_revocation_hashes
			.get(&0)
			.ok_or(PqChannelError::InvalidState("missing remote revocation hash 0"))?;
		let built = self.build_commitment_for(false, 0, &self.snapshot, remote_rev0)?;
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];
		let (sh_secp, sh_p521, sh_shrincs) =
			Self::sighashes_for_leaf(&built.tx, &spent, &funding_tree.pqc_leaf)?;
		let sig = self
			.signer
			.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
			.map_err(|_| PqChannelError::SignerError)?;
		self.pending_remote_snapshots.insert(0, self.snapshot.clone());
		Ok(PqFundingCreatedMsg {
			channel_id: self.channel_id,
			funding_outpoint,
			signature: sig.to_wire_bytes(),
		})
	}

	/// Accepter: verifies opener's funding signature on local commitment 0, stores it, and
	/// returns `pq_funding_signed` for opener's commitment 0.
	pub fn receive_funding_created(
		&mut self, msg: &PqFundingCreatedMsg,
	) -> Result<PqFundingSignedMsg, PqChannelError> {
		if self.is_opener || self.phase != PqChannelPhase::AwaitingFunding {
			return Err(PqChannelError::InvalidState("accepter not awaiting funding_created"));
		}
		self.funding_outpoint = Some(msg.funding_outpoint);
		let local_rev0 = self.signer.revocation_hash(0);
		let local_commit0 = self.build_commitment_for(true, 0, &self.snapshot, local_rev0)?;
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];
		let remote_sig = PqSignature::from_wire_bytes(self.mode, &msg.signature, false)
			.map_err(PqChannelError::InvalidSignature)?;
		let remote = self.remote_pubkeys.as_ref().unwrap();
		let (sh_secp, sh_p521, sh_shrincs) =
			Self::sighashes_for_leaf(&local_commit0.tx, &spent, &funding_tree.pqc_leaf)?;
		if !verify_pq_signature(
			self.mode,
			&remote.funding_secp,
			&remote.funding_p521,
			&remote.funding_shrincs,
			&sh_secp,
			&sh_p521,
			&sh_shrincs,
			&remote_sig,
		) {
			return Err(PqChannelError::InvalidSignature("bad funding_created signature"));
		}

		self.latest_local_commitment = Some(StoredLocalCommitment {
			commitment_number: 0,
			snapshot: self.snapshot.clone(),
			remote_funding_sig: remote_sig,
			remote_htlc_sigs: new_hash_map(),
		});

		// Sign opener's commitment 0.
		let remote_rev0 = *self.remote_revocation_hashes.get(&0).unwrap();
		let remote_commit0 = self.build_commitment_for(false, 0, &self.snapshot, remote_rev0)?;
		let (r_sh_secp, r_sh_p521, r_sh_shrincs) =
			Self::sighashes_for_leaf(&remote_commit0.tx, &spent, &funding_tree.pqc_leaf)?;
		let our_sig = self
			.signer
			.sign_p2mr_input(PqRole::Funding, &r_sh_secp, &r_sh_p521, &r_sh_shrincs, false)
			.map_err(|_| PqChannelError::SignerError)?;
		self.pending_remote_snapshots.insert(0, self.snapshot.clone());
		self.phase = PqChannelPhase::AwaitingReady;
		Ok(PqFundingSignedMsg { channel_id: self.channel_id, signature: our_sig.to_wire_bytes() })
	}

	/// Opener: verifies accepter's `pq_funding_signed` on local commitment 0.
	pub fn receive_funding_signed(
		&mut self, msg: &PqFundingSignedMsg,
	) -> Result<(), PqChannelError> {
		if !self.is_opener || self.phase != PqChannelPhase::AwaitingFunding {
			return Err(PqChannelError::InvalidState("opener not awaiting funding_signed"));
		}
		let local_rev0 = self.signer.revocation_hash(0);
		let local_commit0 = self.build_commitment_for(true, 0, &self.snapshot, local_rev0)?;
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];
		let remote_sig = PqSignature::from_wire_bytes(self.mode, &msg.signature, false)
			.map_err(PqChannelError::InvalidSignature)?;
		let remote = self.remote_pubkeys.as_ref().unwrap();
		let (sh_secp, sh_p521, sh_shrincs) =
			Self::sighashes_for_leaf(&local_commit0.tx, &spent, &funding_tree.pqc_leaf)?;
		if !verify_pq_signature(
			self.mode,
			&remote.funding_secp,
			&remote.funding_p521,
			&remote.funding_shrincs,
			&sh_secp,
			&sh_p521,
			&sh_shrincs,
			&remote_sig,
		) {
			return Err(PqChannelError::InvalidSignature("bad funding_signed signature"));
		}
		self.latest_local_commitment = Some(StoredLocalCommitment {
			commitment_number: 0,
			snapshot: self.snapshot.clone(),
			remote_funding_sig: remote_sig,
			remote_htlc_sigs: new_hash_map(),
		});
		self.phase = PqChannelPhase::AwaitingReady;
		Ok(())
	}

	/// Produces `pq_channel_ready` carrying `revocation_hash(1)`.
	pub fn build_channel_ready(&self) -> Result<PqChannelReadyMsg, PqChannelError> {
		if self.phase != PqChannelPhase::AwaitingReady {
			return Err(PqChannelError::InvalidState("not awaiting channel_ready"));
		}
		Ok(PqChannelReadyMsg {
			channel_id: self.channel_id,
			next_revocation_hash: self.signer.revocation_hash(1),
		})
	}

	/// Processes counterparty's `pq_channel_ready`, storing `remote_revocation_hash(1)` and
	/// transitioning to [`PqChannelPhase::Normal`].
	pub fn receive_channel_ready(&mut self, msg: &PqChannelReadyMsg) -> Result<(), PqChannelError> {
		if self.phase != PqChannelPhase::AwaitingReady {
			return Err(PqChannelError::InvalidState("not awaiting channel_ready"));
		}
		self.remote_revocation_hashes.insert(1, msg.next_revocation_hash);
		self.phase = PqChannelPhase::Normal;
		Ok(())
	}

	/// Adds an HTLC to the channel snapshot, enforcing `max_accepted_htlcs <= 44` per direction.
	pub fn add_htlc(
		&mut self, offered_by_opener: bool, amount_msat: u64, payment_hash: PaymentHash,
		cltv_expiry: u32,
	) -> Result<u64, PqChannelError> {
		if self.phase != PqChannelPhase::Normal {
			return Err(PqChannelError::InvalidState("channel not in Normal phase"));
		}
		let dir_count =
			self.snapshot.htlcs.iter().filter(|h| h.offered_by_opener == offered_by_opener).count();
		if dir_count >= self.max_accepted_htlcs as usize {
			return Err(PqChannelError::TooManyHtlcs);
		}
		let bal = if offered_by_opener {
			&mut self.snapshot.opener_msat
		} else {
			&mut self.snapshot.accepter_msat
		};
		if *bal < amount_msat {
			return Err(PqChannelError::InsufficientBalance);
		}
		*bal -= amount_msat;
		let id = self.next_htlc_id;
		self.next_htlc_id += 1;
		self.snapshot.htlcs.push(PqHtlc {
			id,
			offered_by_opener,
			amount_msat,
			payment_hash,
			cltv_expiry,
		});
		Ok(id)
	}

	/// Settles an HTLC with its SHA-256 `preimage`, crediting the recipient balance.
	pub fn fulfill_htlc(
		&mut self, htlc_id: u64, preimage: &PaymentPreimage,
	) -> Result<(), PqChannelError> {
		let pos = self
			.snapshot
			.htlcs
			.iter()
			.position(|h| h.id == htlc_id)
			.ok_or(PqChannelError::InvalidHtlc("unknown htlc id"))?;
		let expected = Sha256::hash(&preimage.0);
		if expected.as_byte_array() != &self.snapshot.htlcs[pos].payment_hash.0 {
			return Err(PqChannelError::InvalidHtlc("preimage hash mismatch"));
		}
		let htlc = self.snapshot.htlcs.remove(pos);
		if htlc.offered_by_opener {
			self.snapshot.accepter_msat += htlc.amount_msat;
		} else {
			self.snapshot.opener_msat += htlc.amount_msat;
		}
		Ok(())
	}

	/// Fails an HTLC, returning its amount to the offerer.
	pub fn fail_htlc(&mut self, htlc_id: u64) -> Result<(), PqChannelError> {
		let pos = self
			.snapshot
			.htlcs
			.iter()
			.position(|h| h.id == htlc_id)
			.ok_or(PqChannelError::InvalidHtlc("unknown htlc id"))?;
		let htlc = self.snapshot.htlcs.remove(pos);
		if htlc.offered_by_opener {
			self.snapshot.opener_msat += htlc.amount_msat;
		} else {
			self.snapshot.accepter_msat += htlc.amount_msat;
		}
		Ok(())
	}

	/// Signs the counterparty's next TRUC v3 commitment (`remote_commit_num + 1`) and all of its
	/// non-trimmed HTLC-timeout / HTLC-success transactions.
	pub fn sign_next_remote_commitment(&mut self) -> Result<PqCommitmentSignedMsg, PqChannelError> {
		if self.phase != PqChannelPhase::Normal {
			return Err(PqChannelError::InvalidState("channel not in Normal phase"));
		}
		let next_num = self.remote_commit_num + 1;
		let remote_rev = *self.remote_revocation_hashes.get(&next_num).ok_or(
			PqChannelError::InvalidState("missing remote revocation hash for next commit"),
		)?;
		let built = self.build_commitment_for(false, next_num, &self.snapshot, remote_rev)?;
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];
		let (sh_secp, sh_p521, sh_shrincs) =
			Self::sighashes_for_leaf(&built.tx, &spent, &funding_tree.pqc_leaf)?;
		let funding_sig = self
			.signer
			.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
			.map_err(|_| PqChannelError::SignerError)?;

		let commit_txid = built.tx.compute_txid();
		let to_local_spk = self.to_local_spk_for(false, remote_rev)?;

		let mut htlc_signatures: Vec<(u64, Vec<u8>)> = Vec::new();
		for (vout, out) in built.outputs.iter().enumerate() {
			if let PqCommitmentOutputKind::Htlc { htlc, tree } = &out.kind {
				// Find matching HTLC id in snapshot.
				let h_id = self
					.snapshot
					.htlcs
					.iter()
					.find(|h| {
						h.payment_hash == htlc.payment_hash
							&& h.cltv_expiry == htlc.cltv_expiry
							&& h.amount_msat == htlc.amount_msat
							&& (h.offered_by_opener == !self.is_opener) == htlc.offered
					})
					.map(|h| h.id)
					.ok_or(PqChannelError::InvalidHtlc("snapshot HTLC missing"))?;
				let htlc_tx = build_truc_htlc_transaction(
					commit_txid,
					vout as u32,
					htlc,
					to_local_spk.clone(),
				);
				let leaf = if htlc.offered { &tree.timeout_leaf } else { &tree.success_leaf };
				let h_spent = [built.tx.output[vout].clone()];
				let (h_sh_secp, h_sh_p521, h_sh_shrincs) =
					Self::sighashes_for_leaf(&htlc_tx, &h_spent, leaf)?;
				let h_sig = self
					.signer
					.sign_p2mr_input(PqRole::Htlc, &h_sh_secp, &h_sh_p521, &h_sh_shrincs, false)
					.map_err(|_| PqChannelError::SignerError)?;
				htlc_signatures.push((h_id, h_sig.to_wire_bytes()));
			}
		}
		htlc_signatures.sort_by_key(|(hid, _)| *hid);

		self.remote_commit_num = next_num;
		self.pending_remote_snapshots.insert(next_num, self.snapshot.clone());

		Ok(PqCommitmentSignedMsg {
			channel_id: self.channel_id,
			commitment_number: next_num,
			signature: funding_sig.to_wire_bytes(),
			htlc_signatures,
		})
	}

	fn to_local_spk_for(
		&self, for_local: bool, rev_hash: [u8; 32],
	) -> Result<ScriptBuf, PqChannelError> {
		let remote = self
			.remote_pubkeys
			.as_ref()
			.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
		let local = self.signer.pubkeys();
		let (holder, cp, delay) = if for_local {
			(local, remote, self.local_to_self_delay)
		} else {
			(remote, local, self.remote_to_self_delay)
		};
		Ok(crate::ln::chan_utils_p2mr::build_to_local_tree(
			self.mode,
			&holder.delayed_payment_shrincs,
			&holder.delayed_payment_secp,
			&holder.delayed_payment_p521,
			delay,
			&rev_hash,
			&cp.revocation_shrincs,
			&cp.revocation_secp,
			&cp.revocation_p521,
		)
		.tree
		.script_pubkey)
	}

	/// Verifies counterparty's `pq_commitment_signed` (all required signature legs on funding
	/// and every HTLC), updates our stored local commitment, and revokes the previous local
	/// commitment via `pq_revoke_and_ack`.
	pub fn receive_commitment_signed(
		&mut self, msg: &PqCommitmentSignedMsg,
	) -> Result<PqRevokeAndAckMsg, PqChannelError> {
		if self.phase != PqChannelPhase::Normal {
			return Err(PqChannelError::InvalidState("channel not in Normal phase"));
		}
		let expected_num = self.local_commit_num + 1;
		if msg.commitment_number != expected_num {
			return Err(PqChannelError::InvalidState("unexpected commitment number"));
		}
		let local_rev = self.signer.revocation_hash(expected_num);
		let built = self.build_commitment_for(true, expected_num, &self.snapshot, local_rev)?;
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];
		let remote = self.remote_pubkeys.as_ref().unwrap();

		let funding_sig = PqSignature::from_wire_bytes(self.mode, &msg.signature, false)
			.map_err(PqChannelError::InvalidSignature)?;
		let (sh_secp, sh_p521, sh_shrincs) =
			Self::sighashes_for_leaf(&built.tx, &spent, &funding_tree.pqc_leaf)?;
		if !verify_pq_signature(
			self.mode,
			&remote.funding_secp,
			&remote.funding_p521,
			&remote.funding_shrincs,
			&sh_secp,
			&sh_p521,
			&sh_shrincs,
			&funding_sig,
		) {
			return Err(PqChannelError::InvalidSignature("bad commitment funding signature"));
		}

		let commit_txid = built.tx.compute_txid();
		let to_local_spk = self.to_local_spk_for(true, local_rev)?;
		let sig_map: HashMap<u64, &Vec<u8>> =
			msg.htlc_signatures.iter().map(|(id, sig)| (*id, sig)).collect();
		let mut verified_htlc_sigs: HashMap<u64, PqSignature> = new_hash_map();

		for (vout, out) in built.outputs.iter().enumerate() {
			if let PqCommitmentOutputKind::Htlc { htlc, tree } = &out.kind {
				let h_id = self
					.snapshot
					.htlcs
					.iter()
					.find(|h| {
						h.payment_hash == htlc.payment_hash
							&& h.cltv_expiry == htlc.cltv_expiry
							&& h.amount_msat == htlc.amount_msat
							&& (h.offered_by_opener == self.is_opener) == htlc.offered
					})
					.map(|h| h.id)
					.ok_or(PqChannelError::InvalidHtlc("snapshot HTLC missing"))?;
				let raw_sig = sig_map
					.get(&h_id)
					.ok_or(PqChannelError::InvalidSignature("missing HTLC signature"))?;
				let parsed_sig = PqSignature::from_wire_bytes(self.mode, raw_sig, false)
					.map_err(PqChannelError::InvalidSignature)?;
				let htlc_tx = build_truc_htlc_transaction(
					commit_txid,
					vout as u32,
					htlc,
					to_local_spk.clone(),
				);
				let leaf = if htlc.offered { &tree.timeout_leaf } else { &tree.success_leaf };
				let h_spent = [built.tx.output[vout].clone()];
				let (h_sh_secp, h_sh_p521, h_sh_shrincs) =
					Self::sighashes_for_leaf(&htlc_tx, &h_spent, leaf)?;
				if !verify_pq_signature(
					self.mode,
					&remote.htlc_secp,
					&remote.htlc_p521,
					&remote.htlc_shrincs,
					&h_sh_secp,
					&h_sh_p521,
					&h_sh_shrincs,
					&parsed_sig,
				) {
					return Err(PqChannelError::InvalidSignature("bad HTLC signature"));
				}
				verified_htlc_sigs.insert(h_id, parsed_sig);
			}
		}

		if verified_htlc_sigs.len() != msg.htlc_signatures.len() {
			return Err(PqChannelError::InvalidSignature("unexpected extra HTLC signatures"));
		}

		let revoked_num = self.local_commit_num;
		self.local_commit_num = expected_num;
		self.latest_local_commitment = Some(StoredLocalCommitment {
			commitment_number: expected_num,
			snapshot: self.snapshot.clone(),
			remote_funding_sig: funding_sig,
			remote_htlc_sigs: verified_htlc_sigs,
		});

		Ok(PqRevokeAndAckMsg {
			channel_id: self.channel_id,
			revoked_commitment_number: revoked_num,
			per_commitment_secret: self.signer.per_commitment_secret(revoked_num),
			next_revocation_hash: self.signer.revocation_hash(expected_num + 1),
		})
	}

	/// Verifies counterparty's `pq_revoke_and_ack`, stores the revealed revocation preimage
	/// for breach monitoring, and records the counterparty's next revocation hash.
	pub fn receive_revoke_and_ack(
		&mut self, msg: &PqRevokeAndAckMsg,
	) -> Result<(), PqChannelError> {
		let expected_hash = *self
			.remote_revocation_hashes
			.get(&msg.revoked_commitment_number)
			.ok_or(PqChannelError::InvalidState("unknown revoked commitment number"))?;
		if revocation_hash_from_secret(&msg.per_commitment_secret) != expected_hash {
			return Err(PqChannelError::InvalidRevocationSecret);
		}
		if let Some(revoked_snapshot) =
			self.pending_remote_snapshots.remove(&msg.revoked_commitment_number)
		{
			self.revoked_remote_commitments.insert(
				msg.revoked_commitment_number,
				RevokedRemoteCommitment {
					per_commitment_secret: msg.per_commitment_secret,
					snapshot: revoked_snapshot,
				},
			);
		}
		self.remote_revocation_hashes
			.insert(msg.revoked_commitment_number + 2, msg.next_revocation_hash);
		Ok(())
	}

	/// Rotates funding keys to `new_funding_gen` (e.g., after a confirmed splice), refreshing
	/// stateful SHRINCS funding counter capacity without closing the channel.
	pub fn rotate_funding_keys(
		&mut self, new_funding_gen: u32, new_remote_funding_secp: XOnlyPublicKey,
		new_remote_funding_p521: P521PublicKey, new_remote_funding_shrincs: ShrincsPublicKey,
		new_funding_outpoint: OutPoint, new_funding_satoshis: u64,
	) -> Result<PqFundingTree, PqChannelError> {
		if self.phase != PqChannelPhase::Normal || !self.snapshot.htlcs.is_empty() {
			return Err(PqChannelError::InvalidState(
				"channel must be quiescent to rotate funding keys",
			));
		}
		self.signer.rotate_funding_gen(new_funding_gen).map_err(|_| PqChannelError::SignerError)?;
		let remote = self
			.remote_pubkeys
			.as_mut()
			.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
		remote.funding_secp = new_remote_funding_secp;
		remote.funding_p521 = new_remote_funding_p521;
		remote.funding_shrincs = new_remote_funding_shrincs;
		remote.funding_gen = new_funding_gen;
		self.funding_outpoint = Some(new_funding_outpoint);
		self.funding_satoshis = new_funding_satoshis;
		self.funding_tree()
	}

	/// Signs a cooperative closing transaction spending the 2-of-2 P2MR funding outpoint.
	pub fn sign_closing_tx(
		&self, fee_satoshis: u64, opener_spk: ScriptBuf, accepter_spk: ScriptBuf,
	) -> Result<PqClosingSignedMsg, PqChannelError> {
		if !self.snapshot.htlcs.is_empty() {
			return Err(PqChannelError::InvalidState(
				"cannot cooperatively close with active HTLCs",
			));
		}
		let funding_outpoint =
			self.funding_outpoint.ok_or(PqChannelError::InvalidState("funding outpoint unset"))?;
		let opener_sat = (self.snapshot.opener_msat / 1000)
			.checked_sub(fee_satoshis)
			.ok_or(PqChannelError::InsufficientBalance)?;
		let accepter_sat = self.snapshot.accepter_msat / 1000;
		let dust = self.local_dust_limit_sat.max(self.remote_dust_limit_sat);
		let tx = build_closing_transaction(
			funding_outpoint,
			opener_sat,
			opener_spk,
			accepter_sat,
			accepter_spk,
			dust,
		);
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];
		let (sh_secp, sh_p521, sh_shrincs) =
			Self::sighashes_for_leaf(&tx, &spent, &funding_tree.pqc_leaf)?;
		let sig = self
			.signer
			.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
			.map_err(|_| PqChannelError::SignerError)?;
		Ok(PqClosingSignedMsg {
			channel_id: self.channel_id,
			fee_satoshis,
			signature: sig.to_wire_bytes(),
		})
	}

	/// Signs a cooperative closing transaction through the SHRINCS quantum-emergency fallback
	/// leaf of a [`PqChannelMode::HashstoneTree`] channel.
	pub fn sign_emergency_closing_tx(
		&self, fee_satoshis: u64, opener_spk: ScriptBuf, accepter_spk: ScriptBuf,
		force_stateless: bool,
	) -> Result<PqClosingSignedMsg, PqChannelError> {
		if self.mode != PqChannelMode::HashstoneTree {
			return Err(PqChannelError::InvalidChannelType);
		}
		if !self.snapshot.htlcs.is_empty() {
			return Err(PqChannelError::InvalidState(
				"cannot cooperatively close with active HTLCs",
			));
		}
		let funding_outpoint =
			self.funding_outpoint.ok_or(PqChannelError::InvalidState("funding outpoint unset"))?;
		let opener_sat = (self.snapshot.opener_msat / 1000)
			.checked_sub(fee_satoshis)
			.ok_or(PqChannelError::InsufficientBalance)?;
		let accepter_sat = self.snapshot.accepter_msat / 1000;
		let dust = self.local_dust_limit_sat.max(self.remote_dust_limit_sat);
		let tx = build_closing_transaction(
			funding_outpoint,
			opener_sat,
			opener_spk,
			accepter_sat,
			accepter_spk,
			dust,
		);
		let funding_tree = self.funding_tree()?;
		let emergency_leaf = funding_tree
			.emergency_leaf
			.as_ref()
			.ok_or(PqChannelError::InvalidState("missing emergency funding leaf"))?;
		let spent = [self.funding_txout()?];
		let sh_shrincs =
			p2mr_sighash_shrincs(&tx, &spent, 0, emergency_leaf, TapSighashType::Default)
				.map_err(|_| PqChannelError::SignerError)?;
		let sig = self
			.signer
			.sign_p2mr_emergency_input(PqRole::Funding, &sh_shrincs, force_stateless)
			.map_err(|_| PqChannelError::SignerError)?;
		Ok(PqClosingSignedMsg {
			channel_id: self.channel_id,
			fee_satoshis,
			signature: sig.to_wire_bytes(),
		})
	}

	/// Verifies counterparty's `pq_closing_signed`, signs locally, and returns the fully
	/// witnessed cooperative closing transaction.
	///
	/// For [`PqChannelMode::HashstoneTree`], automatically selects the SHRINCS quantum-emergency
	/// fallback leaf when `remote_msg` carries a `ShrincsOnly` signature.
	pub fn finalize_closing_tx(
		&mut self, opener_spk: ScriptBuf, accepter_spk: ScriptBuf, remote_msg: &PqClosingSignedMsg,
	) -> Result<Transaction, PqChannelError> {
		if !self.snapshot.htlcs.is_empty() {
			return Err(PqChannelError::InvalidState(
				"cannot cooperatively close with active HTLCs",
			));
		}
		let funding_outpoint =
			self.funding_outpoint.ok_or(PqChannelError::InvalidState("funding outpoint unset"))?;
		let opener_sat = (self.snapshot.opener_msat / 1000)
			.checked_sub(remote_msg.fee_satoshis)
			.ok_or(PqChannelError::InsufficientBalance)?;
		let accepter_sat = self.snapshot.accepter_msat / 1000;
		let dust = self.local_dust_limit_sat.max(self.remote_dust_limit_sat);
		let mut tx = build_closing_transaction(
			funding_outpoint,
			opener_sat,
			opener_spk,
			accepter_sat,
			accepter_spk,
			dust,
		);
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];
		let remote_sig = PqSignature::from_wire_bytes(self.mode, &remote_msg.signature, false)
			.map_err(PqChannelError::InvalidSignature)?;
		let use_emergency = self.mode == PqChannelMode::HashstoneTree
			&& matches!(remote_sig, PqSignature::ShrincsOnly(_));
		let active_leaf = if use_emergency {
			funding_tree
				.emergency_leaf
				.as_ref()
				.ok_or(PqChannelError::InvalidState("missing emergency funding leaf"))?
		} else {
			&funding_tree.pqc_leaf
		};
		let (sh_secp, sh_p521, sh_shrincs) = Self::sighashes_for_leaf(&tx, &spent, active_leaf)?;
		let remote = self.remote_pubkeys.as_ref().unwrap();
		if !verify_pq_signature(
			self.mode,
			&remote.funding_secp,
			&remote.funding_p521,
			&remote.funding_shrincs,
			&sh_secp,
			&sh_p521,
			&sh_shrincs,
			&remote_sig,
		) {
			return Err(PqChannelError::InvalidSignature("bad closing signature"));
		}
		let local_sig = if use_emergency {
			self.signer
				.sign_p2mr_emergency_input(PqRole::Funding, &sh_shrincs, false)
				.map_err(|_| PqChannelError::SignerError)?
		} else {
			self.signer
				.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, false)
				.map_err(|_| PqChannelError::SignerError)?
		};
		let (sig1, sig2) = if funding_tree.local_first {
			(&local_sig, &remote_sig)
		} else {
			(&remote_sig, &local_sig)
		};
		tx.input[0].witness = build_witness_2of2(active_leaf, sig1, sig2, &[])
			.map_err(PqChannelError::InvalidSignature)?;
		self.phase = PqChannelPhase::Closed;
		Ok(tx)
	}

	/// Signs our latest stored TRUC v3 local commitment for emergency unilateral force close
	/// (supports both stateful `660 B` and stateless `5,777 B` fallback via `force_stateless`),
	/// together with its P2A anchor outpoint, CSV-delayed `to_local` claim tx, and 2-of-2 HTLC txs.
	pub fn build_holder_force_close(
		&mut self, destination_spk: ScriptBuf, preimages: &HashMap<PaymentHash, PaymentPreimage>,
		claim_fee_sat: u64, force_stateless: bool,
	) -> Result<HolderForceCloseBundle, PqChannelError> {
		let stored = self
			.latest_local_commitment
			.clone()
			.ok_or(PqChannelError::InvalidState("no stored local commitment"))?;
		let rev_hash = self.signer.revocation_hash(stored.commitment_number);
		let mut built =
			self.build_commitment_for(true, stored.commitment_number, &stored.snapshot, rev_hash)?;
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];
		let (sh_secp, sh_p521, sh_shrincs) =
			Self::sighashes_for_leaf(&built.tx, &spent, &funding_tree.pqc_leaf)?;
		let local_sig = self
			.signer
			.sign_p2mr_input(PqRole::Funding, &sh_secp, &sh_p521, &sh_shrincs, force_stateless)
			.map_err(|_| PqChannelError::SignerError)?;
		let (sig1, sig2) = if funding_tree.local_first {
			(&local_sig, &stored.remote_funding_sig)
		} else {
			(&stored.remote_funding_sig, &local_sig)
		};
		built.tx.input[0].witness = build_witness_2of2(&funding_tree.pqc_leaf, sig1, sig2, &[])
			.map_err(PqChannelError::InvalidSignature)?;

		let commit_txid = built.tx.compute_txid();
		let to_local_spk = self.to_local_spk_for(true, rev_hash)?;
		let mut p2a_anchor: Option<OutPoint> = None;
		let mut to_local_claim_tx: Option<Transaction> = None;
		let mut htlc_txs: Vec<Transaction> = Vec::new();

		for (vout, out) in built.outputs.iter().enumerate() {
			match &out.kind {
				PqCommitmentOutputKind::Anchor => {
					p2a_anchor = Some(OutPoint { txid: commit_txid, vout: vout as u32 });
				},
				PqCommitmentOutputKind::ToLocal(tree) => {
					if out.amount_sat > claim_fee_sat + self.local_dust_limit_sat {
						let mut claim = build_p2mr_claim_transaction(
							OutPoint { txid: commit_txid, vout: vout as u32 },
							Sequence::from_height(self.local_to_self_delay),
							LockTime::ZERO,
							out.amount_sat - claim_fee_sat,
							destination_spk.clone(),
						);
						let c_spent = [built.tx.output[vout].clone()];
						let (c_secp, c_p521, c_shrincs) =
							Self::sighashes_for_leaf(&claim, &c_spent, &tree.delayed_leaf)?;
						let c_sig = self
							.signer
							.sign_p2mr_input(
								PqRole::DelayedPayment,
								&c_secp,
								&c_p521,
								&c_shrincs,
								force_stateless,
							)
							.map_err(|_| PqChannelError::SignerError)?;
						claim.input[0].witness =
							build_witness_1of1(&tree.delayed_leaf, &c_sig, &[]);
						to_local_claim_tx = Some(claim);
					}
				},
				PqCommitmentOutputKind::Htlc { htlc, tree } => {
					let h_id = stored
						.snapshot
						.htlcs
						.iter()
						.find(|h| {
							h.payment_hash == htlc.payment_hash
								&& h.cltv_expiry == htlc.cltv_expiry
								&& h.amount_msat == htlc.amount_msat
								&& (h.offered_by_opener == self.is_opener) == htlc.offered
						})
						.map(|h| h.id);
					if let Some(h_id) = h_id {
						if let Some(remote_htlc_sig) = stored.remote_htlc_sigs.get(&h_id) {
							let preimage = if htlc.offered {
								None
							} else {
								match preimages.get(&htlc.payment_hash) {
									Some(p) => Some(p),
									None => continue,
								}
							};
							let mut htx = build_truc_htlc_transaction(
								commit_txid,
								vout as u32,
								htlc,
								to_local_spk.clone(),
							);
							let leaf =
								if htlc.offered { &tree.timeout_leaf } else { &tree.success_leaf };
							let h_spent = [built.tx.output[vout].clone()];
							let (h_secp, h_p521, h_shrincs) =
								Self::sighashes_for_leaf(&htx, &h_spent, leaf)?;
							let local_htlc_sig = self
								.signer
								.sign_p2mr_input(
									PqRole::Htlc,
									&h_secp,
									&h_p521,
									&h_shrincs,
									force_stateless,
								)
								.map_err(|_| PqChannelError::SignerError)?;
							let extra: Vec<&[u8]> = match preimage {
								Some(p) => vec![&p.0[..]],
								None => Vec::new(),
							};
							// In offered timeout and received success, holder is key 1, remote is key 2.
							htx.input[0].witness =
								build_witness_2of2(leaf, &local_htlc_sig, remote_htlc_sig, &extra)
									.map_err(PqChannelError::InvalidSignature)?;
							htlc_txs.push(htx);
						}
					}
				},
				PqCommitmentOutputKind::ToRemote(_) => {},
			}
		}

		let p2a_anchor =
			p2a_anchor.ok_or(PqChannelError::InvalidState("TRUC commit missing P2A"))?;
		self.phase = PqChannelPhase::Closed;
		Ok(HolderForceCloseBundle {
			commitment_tx: built.tx,
			p2a_anchor,
			to_local_claim_tx,
			htlc_txs,
		})
	}

	/// On-chain monitor handler for an observed counterparty commitment transaction spending
	/// our funding outpoint.
	///
	/// Automatically detects revoked breaches via decoded commitment number and builds signed
	/// hash-revocation justice penalty transactions for `to_local` and every HTLC output, or
	/// builds immediate `to_remote` + direct HTLC claims for an honest counterparty close.
	pub fn handle_counterparty_commitment(
		&self, observed_tx: &Transaction, destination_spk: ScriptBuf,
		preimages: &HashMap<PaymentHash, PaymentPreimage>, claim_fee_sat: u64,
		force_stateless: bool,
	) -> Result<CounterpartyCloseOutcome, PqChannelError> {
		let funding_outpoint =
			self.funding_outpoint.ok_or(PqChannelError::InvalidState("funding outpoint unset"))?;
		if observed_tx.input.len() != 1 || observed_tx.input[0].previous_output != funding_outpoint
		{
			return Err(PqChannelError::UnknownCommitment);
		}
		let commit_num = self.decode_commitment_number(observed_tx)?;
		let commit_txid = observed_tx.compute_txid();

		// Check whether this commitment number was revoked (BREACH!).
		if let Some(revoked) = self.revoked_remote_commitments.get(&commit_num) {
			let rev_hash = revocation_hash_from_secret(&revoked.per_commitment_secret);
			let rebuilt =
				self.build_commitment_for(false, commit_num, &revoked.snapshot, rev_hash)?;
			let mut penalty_txs = Vec::new();
			let mut p2a_anchor = None;

			for (vout, out) in rebuilt.outputs.iter().enumerate() {
				match &out.kind {
					PqCommitmentOutputKind::Anchor => {
						p2a_anchor = Some(OutPoint { txid: commit_txid, vout: vout as u32 });
					},
					PqCommitmentOutputKind::ToLocal(tree) => {
						if let Some(tx_out) = observed_tx.output.get(vout) {
							if tx_out.script_pubkey == tree.tree.script_pubkey
								&& out.amount_sat > claim_fee_sat + self.local_dust_limit_sat
							{
								let mut penalty = build_p2mr_claim_transaction(
									OutPoint { txid: commit_txid, vout: vout as u32 },
									Sequence::ENABLE_RBF_NO_LOCKTIME,
									LockTime::ZERO,
									out.amount_sat - claim_fee_sat,
									destination_spk.clone(),
								);
								let spent = [tx_out.clone()];
								let (sh_secp, sh_p521, sh_shrincs) =
									Self::sighashes_for_leaf(&penalty, &spent, &tree.revoke_leaf)?;
								let sig = self
									.signer
									.sign_p2mr_input(
										PqRole::Revocation,
										&sh_secp,
										&sh_p521,
										&sh_shrincs,
										force_stateless,
									)
									.map_err(|_| PqChannelError::SignerError)?;
								penalty.input[0].witness = build_witness_1of1(
									&tree.revoke_leaf,
									&sig,
									&[&revoked.per_commitment_secret[..]],
								);
								penalty_txs.push(penalty);
							}
						}
					},
					PqCommitmentOutputKind::Htlc { tree, .. } => {
						if let Some(tx_out) = observed_tx.output.get(vout) {
							if tx_out.script_pubkey == tree.tree.script_pubkey
								&& out.amount_sat > claim_fee_sat + self.local_dust_limit_sat
							{
								let mut penalty = build_p2mr_claim_transaction(
									OutPoint { txid: commit_txid, vout: vout as u32 },
									Sequence::ENABLE_RBF_NO_LOCKTIME,
									LockTime::ZERO,
									out.amount_sat - claim_fee_sat,
									destination_spk.clone(),
								);
								let spent = [tx_out.clone()];
								let (sh_secp, sh_p521, sh_shrincs) =
									Self::sighashes_for_leaf(&penalty, &spent, &tree.revoke_leaf)?;
								let sig = self
									.signer
									.sign_p2mr_input(
										PqRole::Revocation,
										&sh_secp,
										&sh_p521,
										&sh_shrincs,
										force_stateless,
									)
									.map_err(|_| PqChannelError::SignerError)?;
								penalty.input[0].witness = build_witness_1of1(
									&tree.revoke_leaf,
									&sig,
									&[&revoked.per_commitment_secret[..]],
								);
								penalty_txs.push(penalty);
							}
						}
					},
					PqCommitmentOutputKind::ToRemote(_) => {},
				}
			}

			return Ok(CounterpartyCloseOutcome::BreachJustice {
				commitment_number: commit_num,
				penalty_txs,
				p2a_anchor,
			});
		}

		// Otherwise, honest counterparty close: match pending remote snapshot.
		let snap = self
			.pending_remote_snapshots
			.get(&commit_num)
			.ok_or(PqChannelError::UnknownCommitment)?;
		let rev_hash = *self
			.remote_revocation_hashes
			.get(&commit_num)
			.ok_or(PqChannelError::UnknownCommitment)?;
		let rebuilt = self.build_commitment_for(false, commit_num, snap, rev_hash)?;
		let mut to_remote_tx = None;
		let mut htlc_claim_txs = Vec::new();
		let mut p2a_anchor = None;

		for (vout, out) in rebuilt.outputs.iter().enumerate() {
			match &out.kind {
				PqCommitmentOutputKind::Anchor => {
					p2a_anchor = Some(OutPoint { txid: commit_txid, vout: vout as u32 });
				},
				PqCommitmentOutputKind::ToRemote(tree) => {
					if let Some(tx_out) = observed_tx.output.get(vout) {
						if tx_out.script_pubkey == tree.tree.script_pubkey
							&& out.amount_sat > claim_fee_sat + self.local_dust_limit_sat
						{
							let mut claim = build_p2mr_claim_transaction(
								OutPoint { txid: commit_txid, vout: vout as u32 },
								Sequence::ENABLE_RBF_NO_LOCKTIME,
								LockTime::ZERO,
								out.amount_sat - claim_fee_sat,
								destination_spk.clone(),
							);
							let spent = [tx_out.clone()];
							let (sh_secp, sh_p521, sh_shrincs) =
								Self::sighashes_for_leaf(&claim, &spent, &tree.pqc_leaf)?;
							let sig = self
								.signer
								.sign_p2mr_input(
									PqRole::Payment,
									&sh_secp,
									&sh_p521,
									&sh_shrincs,
									force_stateless,
								)
								.map_err(|_| PqChannelError::SignerError)?;
							claim.input[0].witness = build_witness_1of1(&tree.pqc_leaf, &sig, &[]);
							to_remote_tx = Some(claim);
						}
					}
				},
				PqCommitmentOutputKind::Htlc { htlc, tree } => {
					let Some(tx_out) = observed_tx.output.get(vout) else { continue };
					if tx_out.script_pubkey != tree.tree.script_pubkey
						|| out.amount_sat <= claim_fee_sat + self.local_dust_limit_sat
					{
						continue;
					}
					if htlc.offered {
						// Counterparty offered this HTLC; we claim directly via success leaf with preimage.
						let Some(preimage) = preimages.get(&htlc.payment_hash) else { continue };
						let mut claim = build_p2mr_claim_transaction(
							OutPoint { txid: commit_txid, vout: vout as u32 },
							Sequence::ENABLE_RBF_NO_LOCKTIME,
							LockTime::ZERO,
							out.amount_sat - claim_fee_sat,
							destination_spk.clone(),
						);
						let spent = [tx_out.clone()];
						let (sh_secp, sh_p521, sh_shrincs) =
							Self::sighashes_for_leaf(&claim, &spent, &tree.success_leaf)?;
						let sig = self
							.signer
							.sign_p2mr_input(
								PqRole::Htlc,
								&sh_secp,
								&sh_p521,
								&sh_shrincs,
								force_stateless,
							)
							.map_err(|_| PqChannelError::SignerError)?;
						claim.input[0].witness =
							build_witness_1of1(&tree.success_leaf, &sig, &[&preimage.0[..]]);
						htlc_claim_txs.push(claim);
					} else {
						// Counterparty received this HTLC from us; we reclaim directly via timeout leaf after CLTV.
						let mut claim = build_p2mr_claim_transaction(
							OutPoint { txid: commit_txid, vout: vout as u32 },
							Sequence::ENABLE_RBF_NO_LOCKTIME,
							LockTime::from_consensus(htlc.cltv_expiry),
							out.amount_sat - claim_fee_sat,
							destination_spk.clone(),
						);
						let spent = [tx_out.clone()];
						let (sh_secp, sh_p521, sh_shrincs) =
							Self::sighashes_for_leaf(&claim, &spent, &tree.timeout_leaf)?;
						let sig = self
							.signer
							.sign_p2mr_input(
								PqRole::Htlc,
								&sh_secp,
								&sh_p521,
								&sh_shrincs,
								force_stateless,
							)
							.map_err(|_| PqChannelError::SignerError)?;
						claim.input[0].witness = build_witness_1of1(&tree.timeout_leaf, &sig, &[]);
						htlc_claim_txs.push(claim);
					}
				},
				PqCommitmentOutputKind::ToLocal(_) => {},
			}
		}

		Ok(CounterpartyCloseOutcome::HonestClose {
			commitment_number: commit_num,
			to_remote_tx,
			htlc_claim_txs,
			p2a_anchor,
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ln::chan_utils_p2mr::{
		p2mr_script_pubkey, tap_branch_hash, tap_leaf_hash, P2mrLeaf, LEAF_VERSION_TAPSCRIPT,
		SHRINCS_STATELESS_SIG_SIZE,
	};
	use crate::sign::pq::{InMemoryPqChannelSigner, InMemoryShrincsCounterStore};
	use crate::sync::Arc;

	fn pq_init_features() -> InitFeatures {
		let mut f = InitFeatures::empty();
		f.set_p2mr_hashcover_hybrid_optional();
		f.set_p2mr_hashcover_shrincs_optional();
		f.set_p2mr_hashstone_triple_optional();
		f.set_p2mr_hashstone_p521_shrincs_optional();
		f.set_p2mr_hashstone_ecc_p521_optional();
		f.set_p2mr_hashstone_p521_optional();
		f.set_p2mr_hashstone_tree_optional();
		f.set_anchor_zero_fee_commitments_optional();
		f
	}

	/// Independent cryptographic verifier for any Hashcover / Hashstone P2MR witness:
	/// checks control block Merkle inclusion proof against the spent `OP_2 <merkle_root>`
	/// scriptPubKey, plus every secp256k1 (`0x00`), P-521 (`0x04`), and SHRINCS (`0x03`)
	/// signature against its respective BIP 342 P2MR sighash.
	fn verify_p2mr_witness_for_mode(
		mode: PqChannelMode, emergency: bool, tx: &Transaction, spent: &TxOut,
		expected_keys: &[(&XOnlyPublicKey, &P521PublicKey, &ShrincsPublicKey)],
		expected_extra_top: &[&[u8]],
	) {
		let wit: Vec<&[u8]> = tx.input[0].witness.iter().collect();
		assert!(wit.len() >= 2, "witness missing script and control block");
		let cb = wit[wit.len() - 1];
		let script_bytes = wit[wit.len() - 2];
		assert!(!cb.is_empty());
		assert_eq!(cb[0], LEAF_VERSION_TAPSCRIPT | 1);
		assert_eq!((cb.len() - 1) % 32, 0);

		let script = ScriptBuf::from_bytes(script_bytes.to_vec());
		let leaf_hash = tap_leaf_hash(LEAF_VERSION_TAPSCRIPT, &script);
		let mut cur = leaf_hash;
		let mut branch = Vec::new();
		for chunk in cb[1..].chunks_exact(32) {
			let mut sib = [0u8; 32];
			sib.copy_from_slice(chunk);
			branch.push(sib);
			cur = tap_branch_hash(cur, sib);
		}
		assert_eq!(
			p2mr_script_pubkey(&cur),
			spent.script_pubkey,
			"P2MR Merkle inclusion proof mismatch"
		);

		let leaf =
			P2mrLeaf { script, version: LEAF_VERSION_TAPSCRIPT, leaf_hash, merkle_branch: branch };
		let sh_secp =
			p2mr_sighash_secp(tx, &[spent.clone()], 0, &leaf, TapSighashType::Default).unwrap();
		let sh_p521 =
			p2mr_sighash_p521(tx, &[spent.clone()], 0, &leaf, TapSighashType::Default).unwrap();
		let sh_shrincs =
			p2mr_sighash_shrincs(tx, &[spent.clone()], 0, &leaf, TapSighashType::Default).unwrap();

		let stack = &wit[..wit.len() - 2];
		let n_keys = expected_keys.len();
		let eff_mode = match (mode, emergency) {
			(PqChannelMode::HashstoneTree, true) => PqChannelMode::PureShrincs,
			(PqChannelMode::HashstoneTree, false) => PqChannelMode::EccP521,
			(other, _) => other,
		};
		let legs_per_key = match eff_mode {
			PqChannelMode::TripleBagged => 3,
			PqChannelMode::Hybrid | PqChannelMode::P521Shrincs | PqChannelMode::EccP521 => 2,
			PqChannelMode::PureShrincs | PqChannelMode::PureP521 => 1,
			PqChannelMode::HashstoneTree => unreachable!(),
		};
		assert_eq!(stack.len(), n_keys * legs_per_key + expected_extra_top.len());
		for (i, extra) in expected_extra_top.iter().enumerate() {
			assert_eq!(stack[n_keys * legs_per_key + i], *extra);
		}

		for idx in 0..n_keys {
			let pq_sig = match eff_mode {
				PqChannelMode::Hybrid => {
					let mut secp_arr = [0u8; 64];
					secp_arr.copy_from_slice(stack[2 * n_keys - 1 - idx]);
					PqSignature::Hybrid {
						secp: secp_arr,
						shrincs: stack[n_keys - 1 - idx].to_vec(),
					}
				},
				PqChannelMode::PureShrincs => {
					PqSignature::ShrincsOnly(stack[n_keys - 1 - idx].to_vec())
				},
				PqChannelMode::TripleBagged => {
					let mut secp_arr = [0u8; 64];
					secp_arr.copy_from_slice(stack[3 * n_keys - 1 - idx]);
					PqSignature::TripleBagged {
						secp: secp_arr,
						p521: stack[2 * n_keys - 1 - idx].to_vec(),
						shrincs: stack[n_keys - 1 - idx].to_vec(),
					}
				},
				PqChannelMode::P521Shrincs => PqSignature::P521Shrincs {
					p521: stack[2 * n_keys - 1 - idx].to_vec(),
					shrincs: stack[n_keys - 1 - idx].to_vec(),
				},
				PqChannelMode::EccP521 => {
					let mut secp_arr = [0u8; 64];
					secp_arr.copy_from_slice(stack[2 * n_keys - 1 - idx]);
					PqSignature::EccP521 { secp: secp_arr, p521: stack[n_keys - 1 - idx].to_vec() }
				},
				PqChannelMode::PureP521 => PqSignature::P521Only(stack[n_keys - 1 - idx].to_vec()),
				PqChannelMode::HashstoneTree => unreachable!(),
			};
			let (secp_pk, p521_pk, shrincs_pk) = expected_keys[idx];
			assert!(
				verify_pq_signature(
					mode,
					secp_pk,
					p521_pk,
					shrincs_pk,
					&sh_secp,
					&sh_p521,
					&sh_shrincs,
					&pq_sig,
				),
				"PQ signature verification failed for mode {:?} key index {}",
				mode,
				idx
			);
		}
	}

	fn verify_p2mr_witness(
		tx: &Transaction, spent: &TxOut,
		expected_keys: &[(&XOnlyPublicKey, &P521PublicKey, &ShrincsPublicKey)],
		expected_extra_top: &[&[u8]],
	) {
		verify_p2mr_witness_for_mode(
			PqChannelMode::Hybrid,
			false,
			tx,
			spent,
			expected_keys,
			expected_extra_top,
		);
	}

	fn wire_roundtrip(msg: &PqWireMessage) -> PqWireMessage {
		let mut buf = Vec::new();
		msg.write(&mut buf).unwrap();
		PqWireMessage::read_for_type(msg.type_id(), &mut &buf[..]).unwrap().unwrap()
	}

	fn open_connected_pair_with_mode(
		mode: PqChannelMode, depth: u8,
	) -> (
		PqChannelState<InMemoryPqChannelSigner>,
		PqChannelState<InMemoryPqChannelSigner>,
		Arc<InMemoryShrincsCounterStore>,
		Arc<InMemoryShrincsCounterStore>,
	) {
		let store_a = Arc::new(InMemoryShrincsCounterStore::new());
		let store_b = Arc::new(InMemoryShrincsCounterStore::new());
		let signer_a =
			InMemoryPqChannelSigner::new_with_depth([0x11; 32], mode, depth, 0, store_a.clone())
				.unwrap();
		let signer_b =
			InMemoryPqChannelSigner::new_with_depth([0x22; 32], mode, depth, 0, store_b.clone())
				.unwrap();

		let init_a = pq_init_features();
		let init_b = pq_init_features();
		let cid = ChannelId([0xaa; 32]);
		let policy = ChannelCryptoPolicy::HashstonePreferred {
			preferred: mode.to_crypto_type(),
			allow_fallback_tiers: false,
			allow_classical_fallback: false,
		};

		let (mut alice, open_msg) = PqChannelState::new_outbound(
			cid,
			policy,
			&init_a,
			&init_b,
			1_000_000,
			100_000_000,
			546,
			144,
			mode.max_accepted_htlcs(),
			signer_a,
		)
		.unwrap();
		let PqWireMessage::OpenChannel(open_msg) =
			wire_roundtrip(&PqWireMessage::OpenChannel(open_msg))
		else {
			unreachable!()
		};

		let (mut bob, accept_msg) = PqChannelState::accept_inbound(
			&open_msg,
			546,
			144,
			mode.max_accepted_htlcs(),
			signer_b,
		)
		.unwrap();
		let PqWireMessage::AcceptChannel(accept_msg) =
			wire_roundtrip(&PqWireMessage::AcceptChannel(accept_msg))
		else {
			unreachable!()
		};

		let tree_a = alice.receive_accept(&accept_msg).unwrap();
		let tree_b = bob.funding_tree().unwrap();
		assert_eq!(tree_a.tree.script_pubkey, tree_b.tree.script_pubkey);
		assert_eq!(tree_a.local_first, !tree_b.local_first);

		let outpoint = OutPoint { txid: Txid::from_slice(&[0x55; 32]).unwrap(), vout: 0 };
		let fc = alice.create_funding(outpoint).unwrap();
		let PqWireMessage::FundingCreated(fc) = wire_roundtrip(&PqWireMessage::FundingCreated(fc))
		else {
			unreachable!()
		};
		let fs = bob.receive_funding_created(&fc).unwrap();
		let PqWireMessage::FundingSigned(fs) = wire_roundtrip(&PqWireMessage::FundingSigned(fs))
		else {
			unreachable!()
		};
		alice.receive_funding_signed(&fs).unwrap();

		let ready_a = alice.build_channel_ready().unwrap();
		let ready_b = bob.build_channel_ready().unwrap();
		let PqWireMessage::ChannelReady(ready_a) =
			wire_roundtrip(&PqWireMessage::ChannelReady(ready_a))
		else {
			unreachable!()
		};
		let PqWireMessage::ChannelReady(ready_b) =
			wire_roundtrip(&PqWireMessage::ChannelReady(ready_b))
		else {
			unreachable!()
		};
		alice.receive_channel_ready(&ready_b).unwrap();
		bob.receive_channel_ready(&ready_a).unwrap();

		assert_eq!(alice.phase, PqChannelPhase::Normal);
		assert_eq!(bob.phase, PqChannelPhase::Normal);
		(alice, bob, store_a, store_b)
	}

	fn open_connected_pair(
		depth: u8,
	) -> (
		PqChannelState<InMemoryPqChannelSigner>,
		PqChannelState<InMemoryPqChannelSigner>,
		Arc<InMemoryShrincsCounterStore>,
		Arc<InMemoryShrincsCounterStore>,
	) {
		open_connected_pair_with_mode(PqChannelMode::Hybrid, depth)
	}

	#[test]
	fn two_node_pq_channel_htlcs_revocations_and_cooperative_close() {
		let (mut alice, mut bob, _, _) = open_connected_pair(3);
		assert_eq!(alice.channel_crypto_type(), ChannelCryptoType::P2mrHybrid);
		assert_eq!(alice.funding_gen(), 0);
		assert_eq!(alice.shrincs_funding_remaining(), Some(7)); // 8 - 1 funding_created sig

		// Alice offers an HTLC of 50,000 sats to Bob.
		let preimage = PaymentPreimage([0x99; 32]);
		let payment_hash = PaymentHash(*Sha256::hash(&preimage.0).as_byte_array());
		let hid_a = alice.add_htlc(true, 50_000_000, payment_hash, 500_000).unwrap();
		let hid_b = bob.add_htlc(true, 50_000_000, payment_hash, 500_000).unwrap();
		assert_eq!(hid_a, hid_b);

		// Commit #1 on both sides.
		let cs_ab = alice.sign_next_remote_commitment().unwrap();
		let PqWireMessage::CommitmentSigned(cs_ab) =
			wire_roundtrip(&PqWireMessage::CommitmentSigned(cs_ab))
		else {
			unreachable!()
		};
		let raa_ba = bob.receive_commitment_signed(&cs_ab).unwrap();
		let PqWireMessage::RevokeAndAck(raa_ba) =
			wire_roundtrip(&PqWireMessage::RevokeAndAck(raa_ba))
		else {
			unreachable!()
		};
		alice.receive_revoke_and_ack(&raa_ba).unwrap();

		let cs_ba = bob.sign_next_remote_commitment().unwrap();
		let raa_ab = alice.receive_commitment_signed(&cs_ba).unwrap();
		bob.receive_revoke_and_ack(&raa_ab).unwrap();

		// Bob fulfills HTLC; commit #2 clears HTLC and updates balances.
		alice.fulfill_htlc(hid_a, &preimage).unwrap();
		bob.fulfill_htlc(hid_b, &preimage).unwrap();

		let cs_ab2 = alice.sign_next_remote_commitment().unwrap();
		let raa_ba2 = bob.receive_commitment_signed(&cs_ab2).unwrap();
		alice.receive_revoke_and_ack(&raa_ba2).unwrap();

		let cs_ba2 = bob.sign_next_remote_commitment().unwrap();
		let raa_ab2 = alice.receive_commitment_signed(&cs_ba2).unwrap();
		bob.receive_revoke_and_ack(&raa_ab2).unwrap();

		assert_eq!(alice.snapshot.opener_msat, 850_000_000);
		assert_eq!(alice.snapshot.accepter_msat, 150_000_000);

		// Cooperative close!
		let alice_spk = p2mr_script_pubkey(&[0x01; 32]);
		let bob_spk = p2mr_script_pubkey(&[0x02; 32]);
		let close_b = bob.sign_closing_tx(500, alice_spk.clone(), bob_spk.clone()).unwrap();
		let PqWireMessage::ClosingSigned(close_b) =
			wire_roundtrip(&PqWireMessage::ClosingSigned(close_b))
		else {
			unreachable!()
		};
		let funding_txout = alice.funding_txout().unwrap();
		let funding_tree = alice.funding_tree().unwrap();
		let close_tx = alice.finalize_closing_tx(alice_spk, bob_spk, &close_b).unwrap();

		let a_keys = alice.signer.pubkeys().role_keys(PqRole::Funding);
		let b_keys = bob.signer.pubkeys().role_keys(PqRole::Funding);
		let ordered = if funding_tree.local_first { [a_keys, b_keys] } else { [b_keys, a_keys] };
		verify_p2mr_witness(&close_tx, &funding_txout, &ordered, &[]);
	}

	#[test]
	fn force_close_stateless_fallback_and_breach_justice_verify_cryptographically() {
		let (mut alice, mut bob, store_a, _) = open_connected_pair(3);

		// Add an HTLC on commitment #1.
		let preimage = PaymentPreimage([0x77; 32]);
		let payment_hash = PaymentHash(*Sha256::hash(&preimage.0).as_byte_array());
		alice.add_htlc(true, 40_000_000, payment_hash, 500_000).unwrap();
		bob.add_htlc(true, 40_000_000, payment_hash, 500_000).unwrap();

		let cs_ab = alice.sign_next_remote_commitment().unwrap();
		let raa_ba = bob.receive_commitment_signed(&cs_ab).unwrap();
		alice.receive_revoke_and_ack(&raa_ba).unwrap();
		let cs_ba = bob.sign_next_remote_commitment().unwrap();
		let raa_ab = alice.receive_commitment_signed(&cs_ba).unwrap();
		bob.receive_revoke_and_ack(&raa_ab).unwrap();

		// Snapshot Bob's commitment #1 before revoking it (so Bob can simulate a breach later!).
		let bob_revoked_commit1 = bob.latest_local_commitment.clone().unwrap();

		// Fulfill HTLC and advance to commitment #2 (revoking commitment #1 on both sides).
		alice.fulfill_htlc(0, &preimage).unwrap();
		bob.fulfill_htlc(0, &preimage).unwrap();

		let cs_ab2 = alice.sign_next_remote_commitment().unwrap();
		let raa_ba2 = bob.receive_commitment_signed(&cs_ab2).unwrap();
		alice.receive_revoke_and_ack(&raa_ba2).unwrap();
		let cs_ba2 = bob.sign_next_remote_commitment().unwrap();
		let raa_ab2 = alice.receive_commitment_signed(&cs_ba2).unwrap();
		bob.receive_revoke_and_ack(&raa_ab2).unwrap();

		// --- Scenario 1: Bob broadcasts REVOKED commitment #1 (with active HTLC!) ---
		// Restore Bob's stored commitment #1 to build the breached tx.
		let bob_funding_txout = bob.funding_txout().unwrap();
		bob.latest_local_commitment = Some(bob_revoked_commit1);
		let dest_a = p2mr_script_pubkey(&[0xa1; 32]);
		let dest_b = p2mr_script_pubkey(&[0xb2; 32]);
		let empty_preimages = new_hash_map();
		let bob_breach_bundle =
			bob.build_holder_force_close(dest_b.clone(), &empty_preimages, 500, false).unwrap();

		// Alice's monitor detects the breach and sweeps BOTH Bob's to_local AND the HTLC immediately!
		let outcome = alice
			.handle_counterparty_commitment(
				&bob_breach_bundle.commitment_tx,
				dest_a.clone(),
				&empty_preimages,
				500,
				false,
			)
			.unwrap();
		match outcome {
			CounterpartyCloseOutcome::BreachJustice {
				commitment_number,
				penalty_txs,
				p2a_anchor,
			} => {
				assert_eq!(commitment_number, 1);
				assert!(p2a_anchor.is_some());
				// 1 penalty tx for Bob's to_local + 1 penalty tx for the HTLC!
				assert_eq!(penalty_txs.len(), 2);
				let secret =
					alice.revoked_remote_commitments.get(&1).unwrap().per_commitment_secret;
				let rev_keys = alice.signer.pubkeys().role_keys(PqRole::Revocation);
				for ptx in &penalty_txs {
					let vout = ptx.input[0].previous_output.vout as usize;
					let spent = &bob_breach_bundle.commitment_tx.output[vout];
					verify_p2mr_witness(ptx, spent, &[rev_keys], &[&secret[..]]);
				}
			},
			other => panic!("expected BreachJustice, got {:?}", other),
		}

		// --- Scenario 2: Alice force-closes after simulated restore (stateless 5,777 B fallback!) ---
		store_a.set_force_stateless(true);
		assert_eq!(alice.shrincs_funding_remaining(), None);
		let alice_funding_tree = alice.funding_tree().unwrap();
		let bundle_a =
			alice.build_holder_force_close(dest_a.clone(), &empty_preimages, 500, false).unwrap();

		// Verify Alice's commitment tx is TRUC v3, carries P2A anchor, and contains a 5,777 B stateless sig!
		assert_eq!(bundle_a.commitment_tx.version, bitcoin::transaction::Version(3));
		let wit_lens: Vec<usize> =
			bundle_a.commitment_tx.input[0].witness.iter().map(|w| w.len()).collect();
		assert!(
			wit_lens.contains(&SHRINCS_STATELESS_SIG_SIZE),
			"expected 5,777 B stateless SHRINCS signature in witness: {:?}",
			wit_lens
		);

		let a_keys = alice.signer.pubkeys().role_keys(PqRole::Funding);
		let b_keys = bob.signer.pubkeys().role_keys(PqRole::Funding);
		let ordered =
			if alice_funding_tree.local_first { [a_keys, b_keys] } else { [b_keys, a_keys] };
		verify_p2mr_witness(&bundle_a.commitment_tx, &bob_funding_txout, &ordered, &[]);

		// Verify Alice's CSV-delayed to_local claim tx!
		let to_local_claim = bundle_a.to_local_claim_tx.expect("to_local claim tx");
		assert_eq!(to_local_claim.input[0].sequence, Sequence::from_height(144));
		let vout = to_local_claim.input[0].previous_output.vout as usize;
		let a_delayed = alice.signer.pubkeys().role_keys(PqRole::DelayedPayment);
		verify_p2mr_witness(
			&to_local_claim,
			&bundle_a.commitment_tx.output[vout],
			&[a_delayed],
			&[],
		);
	}

	#[test]
	fn funding_key_rotation_refreshes_shrincs_counter_capacity() {
		let (mut alice, mut bob, _, _) = open_connected_pair(2);
		assert_eq!(alice.shrincs_funding_remaining(), Some(3)); // capacity 4 - 1 used

		// Simulate splice rotation to generation 1.
		let new_remote_keys_b = bob.signer.rotate_funding_gen(1).unwrap();
		let new_outpoint = OutPoint { txid: Txid::from_slice(&[0xee; 32]).unwrap(), vout: 1 };
		let tree_a = alice
			.rotate_funding_keys(
				1,
				new_remote_keys_b.funding_secp,
				new_remote_keys_b.funding_p521,
				new_remote_keys_b.funding_shrincs,
				new_outpoint,
				1_500_000,
			)
			.unwrap();
		assert_eq!(alice.funding_gen(), 1);
		assert_eq!(alice.shrincs_funding_remaining(), Some(4)); // refreshed!
		assert_eq!(tree_a.tree.script_pubkey.len(), 34);
	}

	#[test]
	fn all_hashstone_p521_and_triple_bagged_channel_modes_lifecycle() {
		for mode in [
			PqChannelMode::TripleBagged,
			PqChannelMode::P521Shrincs,
			PqChannelMode::EccP521,
			PqChannelMode::PureP521,
			PqChannelMode::HashstoneTree,
		] {
			let (mut alice, mut bob, _, _) = open_connected_pair_with_mode(mode, 3);
			assert_eq!(alice.channel_crypto_type(), mode.to_crypto_type());

			// Stateless normal modes must NOT have consumed any SHRINCS funding counter on open.
			if !mode.has_shrincs_path() {
				assert_eq!(alice.shrincs_funding_remaining(), None);
			} else if !mode.consumes_shrincs_on_normal_path() {
				assert_eq!(alice.shrincs_funding_remaining(), Some(8));
			} else {
				assert_eq!(alice.shrincs_funding_remaining(), Some(7));
			}

			// Route an HTLC, commit, fulfill, commit, and verify cooperative close!
			let preimage = PaymentPreimage([0xab; 32]);
			let payment_hash = PaymentHash(*Sha256::hash(&preimage.0).as_byte_array());
			let hid_a = alice.add_htlc(true, 25_000_000, payment_hash, 500_000).unwrap();
			let hid_b = bob.add_htlc(true, 25_000_000, payment_hash, 500_000).unwrap();

			let cs_ab = alice.sign_next_remote_commitment().unwrap();
			let raa_ba = bob.receive_commitment_signed(&cs_ab).unwrap();
			alice.receive_revoke_and_ack(&raa_ba).unwrap();
			let cs_ba = bob.sign_next_remote_commitment().unwrap();
			let raa_ab = alice.receive_commitment_signed(&cs_ba).unwrap();
			bob.receive_revoke_and_ack(&raa_ab).unwrap();

			alice.fulfill_htlc(hid_a, &preimage).unwrap();
			bob.fulfill_htlc(hid_b, &preimage).unwrap();

			let cs_ab2 = alice.sign_next_remote_commitment().unwrap();
			let raa_ba2 = bob.receive_commitment_signed(&cs_ab2).unwrap();
			alice.receive_revoke_and_ack(&raa_ba2).unwrap();
			let cs_ba2 = bob.sign_next_remote_commitment().unwrap();
			let raa_ab2 = alice.receive_commitment_signed(&cs_ba2).unwrap();
			bob.receive_revoke_and_ack(&raa_ab2).unwrap();

			let alice_spk = p2mr_script_pubkey(&[0x01; 32]);
			let bob_spk = p2mr_script_pubkey(&[0x02; 32]);
			let funding_txout = alice.funding_txout().unwrap();
			let funding_tree = alice.funding_tree().unwrap();

			// For HashstoneTree, verify BOTH normal stateless EccP521 close AND quantum-emergency SHRINCS close!
			if mode == PqChannelMode::HashstoneTree {
				assert_eq!(alice.shrincs_funding_remaining(), Some(8));
				let close_emerg_b = bob
					.sign_emergency_closing_tx(500, alice_spk.clone(), bob_spk.clone(), false)
					.unwrap();
				let close_emerg_tx = alice
					.finalize_closing_tx(alice_spk.clone(), bob_spk.clone(), &close_emerg_b)
					.unwrap();
				let a_keys = alice.signer.pubkeys().role_keys(PqRole::Funding);
				let b_keys = bob.signer.pubkeys().role_keys(PqRole::Funding);
				let ordered =
					if funding_tree.local_first { [a_keys, b_keys] } else { [b_keys, a_keys] };
				verify_p2mr_witness_for_mode(
					mode,
					true,
					&close_emerg_tx,
					&funding_txout,
					&ordered,
					&[],
				);
				assert_eq!(alice.shrincs_funding_remaining(), Some(7));
			} else {
				let close_b = bob.sign_closing_tx(500, alice_spk.clone(), bob_spk.clone()).unwrap();
				let close_tx = alice.finalize_closing_tx(alice_spk, bob_spk, &close_b).unwrap();
				let a_keys = alice.signer.pubkeys().role_keys(PqRole::Funding);
				let b_keys = bob.signer.pubkeys().role_keys(PqRole::Funding);
				let ordered =
					if funding_tree.local_first { [a_keys, b_keys] } else { [b_keys, a_keys] };
				verify_p2mr_witness_for_mode(mode, false, &close_tx, &funding_txout, &ordered, &[]);
			}
		}
	}

	#[test]
	fn pq_splice_protocol_rotates_funding_gen_and_updates_balances() {
		// Depth 2 = 4 stateful funding signatures so we trigger low-counter rotation quickly.
		let (mut alice, mut bob, _, _) = open_connected_pair(2);
		assert_eq!(alice.funding_gen(), 0);
		assert_eq!(alice.shrincs_funding_remaining(), Some(3));
		assert!(alice.needs_funding_key_rotation(DEFAULT_SHRINCS_ROTATION_THRESHOLD));
		assert!(!alice.needs_funding_key_rotation(2));

		// 1. 0-sat pure key-rotation splice (gen 0 -> gen 1) with wire roundtrips.
		let init0 = alice.initiate_pq_splice(0, 1000).unwrap();
		assert!(alice.has_pending_splice());
		let mut init_wire = Vec::new();
		PqWireMessage::SpliceInit(init0.clone()).write(&mut init_wire).unwrap();
		let decoded_init = match PqWireMessage::read_for_type(PQ_MSG_SPLICE_INIT, &mut &init_wire[..])
			.unwrap()
			.unwrap()
		{
			PqWireMessage::SpliceInit(m) => m,
			_ => panic!("expected SpliceInit"),
		};
		assert_eq!(decoded_init, init0);

		let ack0 = bob.receive_pq_splice_init(&decoded_init).unwrap();
		let mut ack_wire = Vec::new();
		PqWireMessage::SpliceAck(ack0.clone()).write(&mut ack_wire).unwrap();
		let decoded_ack = match PqWireMessage::read_for_type(PQ_MSG_SPLICE_ACK, &mut &ack_wire[..])
			.unwrap()
			.unwrap()
		{
			PqWireMessage::SpliceAck(m) => m,
			_ => panic!("expected SpliceAck"),
		};
		assert_eq!(decoded_ack, ack0);

		let new_tree_a = alice.receive_pq_splice_ack(&decoded_ack).unwrap();
		assert_eq!(new_tree_a.tree.script_pubkey.len(), 34);

		// Snapshot old keys/txout to verify the signed splice tx witness against gen-0 funding.
		let old_funding_txout = alice.funding_txout().unwrap();
		let old_tree = alice.funding_tree().unwrap();
		let old_a_keys = alice.signer.pubkeys().role_keys(PqRole::Funding);
		let old_b_keys = bob.signer.pubkeys().role_keys(PqRole::Funding);
		let old_ordered = if old_tree.local_first {
			[(old_a_keys.0.clone(), old_a_keys.1.clone(), old_a_keys.2.clone()), (old_b_keys.0.clone(), old_b_keys.1.clone(), old_b_keys.2.clone())]
		} else {
			[(old_b_keys.0.clone(), old_b_keys.1.clone(), old_b_keys.2.clone()), (old_a_keys.0.clone(), old_a_keys.1.clone(), old_a_keys.2.clone())]
		};

		let (_, locked_b) = bob.sign_pq_splice_tx(&[], &[], &[]).unwrap();
		let (_, locked_a) = alice.sign_pq_splice_tx(&[], &[], &[]).unwrap();
		let mut locked_wire = Vec::new();
		PqWireMessage::SpliceLocked(locked_b.clone()).write(&mut locked_wire).unwrap();
		let decoded_locked_b = match PqWireMessage::read_for_type(
			PQ_MSG_SPLICE_LOCKED,
			&mut &locked_wire[..],
		)
		.unwrap()
		.unwrap()
		{
			PqWireMessage::SpliceLocked(m) => m,
			_ => panic!("expected SpliceLocked"),
		};
		assert_eq!(decoded_locked_b, locked_b);

		let splice_tx_a = alice.finalize_and_lock_pq_splice(&decoded_locked_b, &[], &[], &[]).unwrap();
		let splice_tx_b = bob.finalize_and_lock_pq_splice(&locked_a, &[], &[], &[]).unwrap();
		assert_eq!(splice_tx_a.compute_txid(), splice_tx_b.compute_txid());
		assert_eq!(alice.funding_gen(), 1);
		assert_eq!(bob.funding_gen(), 1);
		assert_eq!(alice.shrincs_funding_remaining(), Some(4)); // refreshed to full capacity!
		assert_eq!(bob.shrincs_funding_remaining(), Some(4));
		assert!(!alice.has_pending_splice());

		// Cryptographically verify input 0 witness on the splice tx against old gen-0 P2MR script.
		let old_refs = [
			(&old_ordered[0].0, &old_ordered[0].1, &old_ordered[0].2),
			(&old_ordered[1].0, &old_ordered[1].1, &old_ordered[1].2),
		];
		verify_p2mr_witness_for_mode(
			PqChannelMode::Hybrid,
			false,
			&splice_tx_a,
			&old_funding_txout,
			&old_refs,
			&[],
		);

		// 2. Splice-in (+200,000 sats) across gen 1 -> gen 2, then verify post-splice coop close.
		let init1 = alice.initiate_pq_splice(200_000, 1000).unwrap();
		let ack1 = bob.receive_pq_splice_init(&init1).unwrap();
		alice.receive_pq_splice_ack(&ack1).unwrap();
		let (_, locked_b1) = bob.sign_pq_splice_tx(&[], &[], &[]).unwrap();
		let (_, locked_a1) = alice.sign_pq_splice_tx(&[], &[], &[]).unwrap();
		alice.finalize_and_lock_pq_splice(&locked_b1, &[], &[], &[]).unwrap();
		bob.finalize_and_lock_pq_splice(&locked_a1, &[], &[], &[]).unwrap();

		assert_eq!(alice.funding_gen(), 2);
		assert_eq!(alice.funding_satoshis, 1_200_000);
		assert_eq!(alice.snapshot.opener_msat, 1_100_000_000);
		assert_eq!(bob.funding_satoshis, 1_200_000);
		assert_eq!(bob.snapshot.opener_msat, 1_100_000_000);

		// Abort path leaves state untouched; over-splicing out is rejected.
		let _ = alice.initiate_pq_splice(-100_000, 1000).unwrap();
		assert!(alice.has_pending_splice());
		alice.abort_pq_splice();
		assert!(!alice.has_pending_splice());
		assert_eq!(alice.funding_gen(), 2);
		assert_eq!(
			alice.initiate_pq_splice(-5_000_000, 1000),
			Err(PqChannelError::InsufficientBalance)
		);

		// Cooperative close on gen-2 funding outpoint succeeds and verifies!
		let alice_spk = p2mr_script_pubkey(&[0x01; 32]);
		let bob_spk = p2mr_script_pubkey(&[0x02; 32]);
		let close_b = bob.sign_closing_tx(500, alice_spk.clone(), bob_spk.clone()).unwrap();
		let close_tx = alice.finalize_closing_tx(alice_spk, bob_spk, &close_b).unwrap();
		let g2_txout = alice.funding_txout().unwrap();
		let g2_tree = alice.funding_tree().unwrap();
		let g2_a = alice.signer.pubkeys().role_keys(PqRole::Funding);
		let g2_b = bob.signer.pubkeys().role_keys(PqRole::Funding);
		let g2_ordered = if g2_tree.local_first { [g2_a, g2_b] } else { [g2_b, g2_a] };
		verify_p2mr_witness_for_mode(
			PqChannelMode::Hybrid,
			false,
			&close_tx,
			&g2_txout,
			&g2_ordered,
			&[],
		);
	}
}
