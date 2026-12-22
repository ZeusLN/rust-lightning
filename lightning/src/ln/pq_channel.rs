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
use bitcoin::secp256k1::{PublicKey, XOnlyPublicKey};
use bitcoin::sighash::TapSighashType;
use bitcoin::transaction::{OutPoint, Transaction, TxIn, TxOut, Version};
use bitcoin::{Amount, Sequence, Txid, Witness};

use crate::ln::chan_utils::HTLCOutputInCommitment;
use crate::ln::chan_utils_p2mr::{
	build_closing_transaction, build_funding_tree, build_p2mr_claim_transaction,
	build_truc_commitment_transaction, build_truc_htlc_transaction, build_witness_1of1,
	build_witness_2of2, build_witness_funding_musig2_fast, build_witness_funding_musig2_triple,
	p2mr_sighash_p521, p2mr_sighash_secp, p2mr_sighash_shrincs, pq_commitment_obscure_factor,
	revocation_hash_from_secret, BuiltPqCommitmentTransaction, P2mrLeaf, P521PublicKey,
	PqChannelMode, PqCommitmentOutputKind, PqCommitmentParams, PqFundingTree, PqSignature,
	ShrincsPublicKey, P521_PUBLIC_KEY_SIZE, PQ_MAX_WIRE_HTLCS, SHRINCS_PUBLIC_KEY_SIZE,
};
use crate::ln::msgs::{DecodeError, Init, LightningError};
use crate::ln::peer_handler::CustomMessageHandler;
use crate::ln::pq_musig2::{
	combine_dual_ecc_musig2_partials, verify_dual_ecc_musig2_partial, DualLeafMusig2Nonces,
	DualLeafMusig2PartialSigs,
};
use crate::ln::types::ChannelId;
use crate::ln::wire::{CustomMessageReader, Type as WireType};
use crate::sign::pq::{
	verify_pq_signature, verify_shrincs_signature, PqChannelPublicKeys, PqChannelSigner,
	PqFundingLeafKind, PqRole, MAX_FUNDING_SHRINCS_DEPTH,
};
use crate::sync::Mutex;
use crate::types::features::{
	ChannelCryptoPolicy, ChannelCryptoType, ChannelTypeFeatures, InitFeatures, NodeFeatures,
	PqNegotiationError,
};
use crate::types::payment::{PaymentHash, PaymentPreimage};
use crate::util::ser::{LengthLimitedRead, Readable, Writeable, Writer};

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
/// Custom message ID for `pq_update_add_htlc` (carries optional ML-KEM PQ onion packet).
pub const PQ_MSG_UPDATE_ADD_HTLC: u16 = 33023;
/// Custom message ID for `pq_update_fulfill_htlc`.
pub const PQ_MSG_UPDATE_FULFILL_HTLC: u16 = 33025;
/// Custom message ID for `pq_update_fail_htlc`.
pub const PQ_MSG_UPDATE_FAIL_HTLC: u16 = 33027;
/// Custom message ID for `pq_shutdown` (exchanges closing scriptPubKey + emergency leaf flag).
pub const PQ_MSG_SHUTDOWN: u16 = 33029;
/// Custom message ID for `pq_update_noop` (turn-based commitment baton request).
pub const PQ_MSG_UPDATE_NOOP: u16 = 33031;
/// Custom message ID for `pq_yield` (turn-based commitment baton handoff).
pub const PQ_MSG_YIELD: u16 = 33033;
/// Custom message ID for `pq_channel_reestablish` (reconnect sync + exact signature replay).
pub const PQ_MSG_CHANNEL_REESTABLISH: u16 = 33035;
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
	/// Maximum concurrent HTLCs accepted by opener (`<= mode.max_accepted_htlcs()`).
	pub max_accepted_htlcs: u16,
	/// Opener's 5 hybrid `(XOnlyPublicKey, P521PublicKey, ShrincsPublicKey)` role keys.
	pub pubkeys: PqChannelPublicKeys,
	/// `SHA256(opener_per_commitment_secret(0))`.
	pub first_revocation_hash: [u8; 32],
	/// Opener's per-commitment depth-8 SHRINCS HTLC key for opener's commitment 0.
	pub first_htlc_shrincs_pubkey: ShrincsPublicKey,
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
	/// Maximum concurrent HTLCs accepted by accepter (`<= mode.max_accepted_htlcs()`).
	pub max_accepted_htlcs: u16,
	/// Accepter's 5 hybrid `(XOnlyPublicKey, P521PublicKey, ShrincsPublicKey)` role keys.
	pub pubkeys: PqChannelPublicKeys,
	/// `SHA256(accepter_per_commitment_secret(0))`.
	pub first_revocation_hash: [u8; 32],
	/// Accepter's per-commitment depth-8 SHRINCS HTLC key for accepter's commitment 0.
	pub first_htlc_shrincs_pubkey: ShrincsPublicKey,
	/// Accepter's dual-leaf MuSig2 public nonces for accepter's commitment 0 (`HashstoneTree`).
	pub first_nonces: Option<DualLeafMusig2Nonces>,
}

/// Wire payload for `pq_funding_created` (`33005`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqFundingCreatedMsg {
	/// Temporary channel identifier.
	pub channel_id: ChannelId,
	/// Funding transaction outpoint.
	pub funding_outpoint: OutPoint,
	/// Packed PQ funding signature for accepter's commitment 0 (single-leaf modes; empty for `HashstoneTree`).
	pub signature: Vec<u8>,
	/// Opener's ephemeral MuSig2 signing nonces for accepter's commitment 0 (`HashstoneTree`).
	pub signer_nonces: Option<DualLeafMusig2Nonces>,
	/// Opener's dual-leaf MuSig2 partial signatures for accepter's commitment 0 (`HashstoneTree`).
	pub musig2_partials: Option<DualLeafMusig2PartialSigs>,
	/// Opener's leaf-0 SHRINCS signature for accepter's commitment 0 emergency leaf (`HashstoneTree`).
	pub emergency_shrincs_sig: Vec<u8>,
	/// Opener's dual-leaf MuSig2 public nonces for opener's commitment 0 (`HashstoneTree`).
	pub next_nonces: Option<DualLeafMusig2Nonces>,
}

/// Wire payload for `pq_funding_signed` (`33007`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqFundingSignedMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Packed PQ funding signature for opener's commitment 0 (single-leaf modes; empty for `HashstoneTree`).
	pub signature: Vec<u8>,
	/// Accepter's ephemeral MuSig2 signing nonces for opener's commitment 0 (`HashstoneTree`).
	pub signer_nonces: Option<DualLeafMusig2Nonces>,
	/// Accepter's dual-leaf MuSig2 partial signatures for opener's commitment 0 (`HashstoneTree`).
	pub musig2_partials: Option<DualLeafMusig2PartialSigs>,
	/// Accepter's leaf-0 SHRINCS signature for opener's commitment 0 emergency leaf (`HashstoneTree`).
	pub emergency_shrincs_sig: Vec<u8>,
}

/// Wire payload for `pq_channel_ready` (`33009`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqChannelReadyMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// `SHA256(per_commitment_secret(1))`.
	pub next_revocation_hash: [u8; 32],
	/// Sender's per-commitment depth-8 SHRINCS HTLC key for sender's commitment 1.
	pub next_htlc_shrincs_pubkey: ShrincsPublicKey,
	/// Sender's dual-leaf MuSig2 public nonces for sender's commitment 1 (`HashstoneTree`).
	pub next_nonces: Option<DualLeafMusig2Nonces>,
}

/// Wire payload for `pq_commitment_signed` (`33011`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCommitmentSignedMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Commitment number being signed (equals SHRINCS leaf index `commitment_number`).
	pub commitment_number: u64,
	/// Packed PQ funding signature (single-leaf modes; empty for `HashstoneTree`).
	pub signature: Vec<u8>,
	/// Sender's ephemeral MuSig2 signing nonces for receiver's commitment `n` (`HashstoneTree`).
	pub signer_nonces: Option<DualLeafMusig2Nonces>,
	/// Sender's dual-leaf MuSig2 partial signatures for receiver's commitment `n` (`HashstoneTree`).
	pub musig2_partials: Option<DualLeafMusig2PartialSigs>,
	/// Sender's exact leaf-`n` SHRINCS signature for receiver's emergency funding leaf (`HashstoneTree`).
	pub emergency_shrincs_sig: Vec<u8>,
	/// Sender's per-commitment depth-8 SHRINCS HTLC key (`for_local = false`) for commitment `n`.
	pub signer_htlc_shrincs_pubkey: ShrincsPublicKey,
	/// Packed normal-path PQ HTLC signatures ordered by `htlc_id` ascending.
	pub htlc_signatures: Vec<(u64, Vec<u8>)>,
	/// Packed triple-bagged emergency HTLC signatures ordered by `htlc_id` ascending (`HashstoneTree`).
	pub emergency_htlc_signatures: Vec<(u64, Vec<u8>)>,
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
	/// Sender's per-commitment depth-8 SHRINCS HTLC key for sender's commitment `revoked + 2`.
	pub next_htlc_shrincs_pubkey: ShrincsPublicKey,
	/// Sender's dual-leaf MuSig2 public nonces for sender's commitment `revoked + 2` (`HashstoneTree`).
	pub next_nonces: Option<DualLeafMusig2Nonces>,
}

/// Wire payload for `pq_closing_signed` (`33015`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqClosingSignedMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Agreed closing transaction fee in satoshis.
	pub fee_satoshis: u64,
	/// Unbalanced closing leaf attempt index (`0` = `564 B`, `1` = `580 B`, etc.).
	pub close_attempt: u8,
	/// Packed PQ funding signature on the closing tx (single-leaf modes; empty for `HashstoneTree`).
	pub signature: Vec<u8>,
	/// Dual-leaf MuSig2 partial signatures on the closing transaction (`HashstoneTree`).
	pub musig2_partials: Option<DualLeafMusig2PartialSigs>,
	/// Unbalanced closing leaf SHRINCS signature (`564 B` on attempt 0) for `HashstoneTree`.
	pub emergency_shrincs_sig: Vec<u8>,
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
	/// Initiator's next-generation `ClosingBalanced` funding tree depth (`1..=20`).
	pub new_funding_shrincs_depth: u8,
	/// Initiator's dual-leaf MuSig2 public nonces for spending the old funding outpoint (`HashstoneTree`).
	pub splice_nonces: Option<DualLeafMusig2Nonces>,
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
	/// Responder's next-generation `ClosingBalanced` funding tree depth (`1..=20`).
	pub new_funding_shrincs_depth: u8,
	/// Responder's dual-leaf MuSig2 public nonces for spending the old funding outpoint (`HashstoneTree`).
	pub splice_nonces: Option<DualLeafMusig2Nonces>,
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
	/// Sender's wire-encoded [`PqSignature`] spending the old funding outpoint (single-leaf modes).
	pub splice_tx_signature: Vec<u8>,
	/// Sender's dual-leaf MuSig2 partial signatures on the splice transaction (`HashstoneTree`).
	pub musig2_partials: Option<DualLeafMusig2PartialSigs>,
	/// Sender's shallow closing-spine SHRINCS signature on the splice transaction (`HashstoneTree`).
	pub emergency_shrincs_sig: Vec<u8>,
}

/// Wire payload for `pq_update_add_htlc` (`33023`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqUpdateAddHtlcMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Monotonic HTLC identifier assigned by the offerer (even for opener, odd for accepter).
	pub htlc_id: u64,
	/// HTLC amount in millisatoshis.
	pub amount_msat: u64,
	/// SHA-256 payment hash.
	pub payment_hash: PaymentHash,
	/// CLTV expiry block height.
	pub cltv_expiry: u32,
	/// Optional serialized hybrid PQ onion packet (`PqOnionPacket::to_bytes()`).
	pub pq_onion_bytes: Vec<u8>,
}

/// Wire payload for `pq_update_fulfill_htlc` (`33025`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqUpdateFulfillHtlcMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// HTLC identifier being settled.
	pub htlc_id: u64,
	/// 32-byte SHA-256 payment preimage.
	pub payment_preimage: PaymentPreimage,
}

/// Wire payload for `pq_update_fail_htlc` (`33027`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqUpdateFailHtlcMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// HTLC identifier being failed.
	pub htlc_id: u64,
	/// Optional encrypted or diagnostic failure reason bytes.
	pub reason: Vec<u8>,
}

/// Wire payload for `pq_shutdown` (`33029`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqShutdownMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Sender's cooperative close destination scriptPubKey.
	pub scriptpubkey: ScriptBuf,
	/// Proposed closing transaction fee in satoshis.
	pub fee_satoshis: u64,
	/// When true on a `HashstoneTree` channel, close via the triple-bagged PQ emergency leaf.
	pub use_emergency_shrincs: bool,
	/// Sender's dual-leaf MuSig2 public nonces for cooperative close (`HashstoneTree`).
	pub closing_nonces: Option<DualLeafMusig2Nonces>,
}

/// Wire payload for `pq_update_noop` (`33031`), requesting the turn baton from a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqUpdateNoopMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
}

/// Wire payload for `pq_yield` (`33033`), passing the turn baton to the peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqYieldMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
}

/// Wire payload for `pq_channel_reestablish` (`33035`), synchronizing commitment indices,
/// turn state, and replaying cached signatures on reconnect without re-signing SHRINCS leaves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqChannelReestablishMsg {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Next local commitment number the sender expects to receive.
	pub next_commitment_number: u64,
	/// Next counterparty revocation number the sender expects to receive.
	pub next_revocation_number: u64,
	/// True if the sender's last turn (`Signed`, `Revoked`, or `Answered`) was interrupted mid-flight.
	pub turn_unfinished: bool,
	/// Last `per_commitment_secret` the sender received from the counterparty (zeroed if none).
	pub your_last_per_commitment_secret: [u8; 32],
	/// Sender's current revocation hash for `next_commitment_number`.
	pub my_current_revocation_hash: [u8; 32],
	/// Sender's per-commitment HTLC SHRINCS pubkey for `next_commitment_number`.
	pub my_current_htlc_shrincs_pubkey: ShrincsPublicKey,
	/// Sender's dual-leaf MuSig2 public nonces for `next_commitment_number` (`HashstoneTree`).
	pub my_next_nonces: Option<DualLeafMusig2Nonces>,
}

/// Envelope over all experimental PQ channel wire messages (`33001..=33035`).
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
	/// `pq_update_add_htlc` (`33023`).
	UpdateAddHtlc(PqUpdateAddHtlcMsg),
	/// `pq_update_fulfill_htlc` (`33025`).
	UpdateFulfillHtlc(PqUpdateFulfillHtlcMsg),
	/// `pq_update_fail_htlc` (`33027`).
	UpdateFailHtlc(PqUpdateFailHtlcMsg),
	/// `pq_shutdown` (`33029`).
	Shutdown(PqShutdownMsg),
	/// `pq_update_noop` (`33031`).
	UpdateNoop(PqUpdateNoopMsg),
	/// `pq_yield` (`33033`).
	Yield(PqYieldMsg),
	/// `pq_channel_reestablish` (`33035`).
	ChannelReestablish(PqChannelReestablishMsg),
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

fn write_opt_nonces<W: Writer>(
	w: &mut W, opt: &Option<DualLeafMusig2Nonces>,
) -> Result<(), crate::io::Error> {
	match opt {
		Some(n) => {
			1u8.write(w)?;
			n.write(w)
		},
		None => 0u8.write(w),
	}
}

fn read_opt_nonces<R: crate::io::Read>(
	r: &mut R,
) -> Result<Option<DualLeafMusig2Nonces>, DecodeError> {
	let tag: u8 = Readable::read(r)?;
	match tag {
		0 => Ok(None),
		1 => Ok(Some(Readable::read(r)?)),
		_ => Err(DecodeError::InvalidValue),
	}
}

fn write_opt_partials<W: Writer>(
	w: &mut W, opt: &Option<DualLeafMusig2PartialSigs>,
) -> Result<(), crate::io::Error> {
	match opt {
		Some(p) => {
			1u8.write(w)?;
			p.write(w)
		},
		None => 0u8.write(w),
	}
}

fn read_opt_partials<R: crate::io::Read>(
	r: &mut R,
) -> Result<Option<DualLeafMusig2PartialSigs>, DecodeError> {
	let tag: u8 = Readable::read(r)?;
	match tag {
		0 => Ok(None),
		1 => Ok(Some(Readable::read(r)?)),
		_ => Err(DecodeError::InvalidValue),
	}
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
				w.write_all(&m.first_htlc_shrincs_pubkey)?;
			},
			PqWireMessage::AcceptChannel(m) => {
				m.channel_id.write(w)?;
				write_bytes_u16(w, m.channel_type.le_flags())?;
				m.dust_limit_satoshis.write(w)?;
				m.to_self_delay.write(w)?;
				m.max_accepted_htlcs.write(w)?;
				m.pubkeys.write(w)?;
				w.write_all(&m.first_revocation_hash)?;
				w.write_all(&m.first_htlc_shrincs_pubkey)?;
				write_opt_nonces(w, &m.first_nonces)?;
			},
			PqWireMessage::FundingCreated(m) => {
				m.channel_id.write(w)?;
				m.funding_outpoint.txid.write(w)?;
				m.funding_outpoint.vout.write(w)?;
				write_bytes_u16(w, &m.signature)?;
				write_opt_nonces(w, &m.signer_nonces)?;
				write_opt_partials(w, &m.musig2_partials)?;
				write_bytes_u16(w, &m.emergency_shrincs_sig)?;
				write_opt_nonces(w, &m.next_nonces)?;
			},
			PqWireMessage::FundingSigned(m) => {
				m.channel_id.write(w)?;
				write_bytes_u16(w, &m.signature)?;
				write_opt_nonces(w, &m.signer_nonces)?;
				write_opt_partials(w, &m.musig2_partials)?;
				write_bytes_u16(w, &m.emergency_shrincs_sig)?;
			},
			PqWireMessage::ChannelReady(m) => {
				m.channel_id.write(w)?;
				w.write_all(&m.next_revocation_hash)?;
				w.write_all(&m.next_htlc_shrincs_pubkey)?;
				write_opt_nonces(w, &m.next_nonces)?;
			},
			PqWireMessage::CommitmentSigned(m) => {
				m.channel_id.write(w)?;
				m.commitment_number.write(w)?;
				write_bytes_u16(w, &m.signature)?;
				write_opt_nonces(w, &m.signer_nonces)?;
				write_opt_partials(w, &m.musig2_partials)?;
				write_bytes_u16(w, &m.emergency_shrincs_sig)?;
				w.write_all(&m.signer_htlc_shrincs_pubkey)?;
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
				let ecount: u16 = m
					.emergency_htlc_signatures
					.len()
					.try_into()
					.map_err(|_| crate::io::ErrorKind::InvalidInput)?;
				ecount.write(w)?;
				for (hid, sig) in &m.emergency_htlc_signatures {
					hid.write(w)?;
					write_bytes_u16(w, sig)?;
				}
			},
			PqWireMessage::RevokeAndAck(m) => {
				m.channel_id.write(w)?;
				m.revoked_commitment_number.write(w)?;
				w.write_all(&m.per_commitment_secret)?;
				w.write_all(&m.next_revocation_hash)?;
				w.write_all(&m.next_htlc_shrincs_pubkey)?;
				write_opt_nonces(w, &m.next_nonces)?;
			},
			PqWireMessage::ClosingSigned(m) => {
				m.channel_id.write(w)?;
				m.fee_satoshis.write(w)?;
				m.close_attempt.write(w)?;
				write_bytes_u16(w, &m.signature)?;
				write_opt_partials(w, &m.musig2_partials)?;
				write_bytes_u16(w, &m.emergency_shrincs_sig)?;
			},
			PqWireMessage::SpliceInit(m) => {
				m.channel_id.write(w)?;
				m.new_funding_gen.write(w)?;
				w.write_all(&m.relative_satoshis.to_be_bytes())?;
				m.funding_feerate_per_kw.write(w)?;
				m.new_funding_secp.serialize().write(w)?;
				w.write_all(&m.new_funding_p521)?;
				w.write_all(&m.new_funding_shrincs)?;
				m.new_funding_shrincs_depth.write(w)?;
				write_opt_nonces(w, &m.splice_nonces)?;
			},
			PqWireMessage::SpliceAck(m) => {
				m.channel_id.write(w)?;
				m.new_funding_gen.write(w)?;
				m.new_funding_secp.serialize().write(w)?;
				w.write_all(&m.new_funding_p521)?;
				w.write_all(&m.new_funding_shrincs)?;
				m.new_funding_shrincs_depth.write(w)?;
				write_opt_nonces(w, &m.splice_nonces)?;
			},
			PqWireMessage::SpliceLocked(m) => {
				m.channel_id.write(w)?;
				m.new_funding_gen.write(w)?;
				m.new_funding_outpoint.txid.write(w)?;
				m.new_funding_outpoint.vout.write(w)?;
				write_bytes_u16(w, &m.splice_tx_signature)?;
				write_opt_partials(w, &m.musig2_partials)?;
				write_bytes_u16(w, &m.emergency_shrincs_sig)?;
			},
			PqWireMessage::UpdateAddHtlc(m) => {
				m.channel_id.write(w)?;
				m.htlc_id.write(w)?;
				m.amount_msat.write(w)?;
				w.write_all(&m.payment_hash.0)?;
				m.cltv_expiry.write(w)?;
				write_bytes_u16(w, &m.pq_onion_bytes)?;
			},
			PqWireMessage::UpdateFulfillHtlc(m) => {
				m.channel_id.write(w)?;
				m.htlc_id.write(w)?;
				w.write_all(&m.payment_preimage.0)?;
			},
			PqWireMessage::UpdateFailHtlc(m) => {
				m.channel_id.write(w)?;
				m.htlc_id.write(w)?;
				write_bytes_u16(w, &m.reason)?;
			},
			PqWireMessage::Shutdown(m) => {
				m.channel_id.write(w)?;
				write_bytes_u16(w, m.scriptpubkey.as_bytes())?;
				m.fee_satoshis.write(w)?;
				(m.use_emergency_shrincs as u8).write(w)?;
				write_opt_nonces(w, &m.closing_nonces)?;
			},
			PqWireMessage::UpdateNoop(m) => {
				m.channel_id.write(w)?;
			},
			PqWireMessage::Yield(m) => {
				m.channel_id.write(w)?;
			},
			PqWireMessage::ChannelReestablish(m) => {
				m.channel_id.write(w)?;
				m.next_commitment_number.write(w)?;
				m.next_revocation_number.write(w)?;
				(m.turn_unfinished as u8).write(w)?;
				w.write_all(&m.your_last_per_commitment_secret)?;
				w.write_all(&m.my_current_revocation_hash)?;
				w.write_all(&m.my_current_htlc_shrincs_pubkey)?;
				write_opt_nonces(w, &m.my_next_nonces)?;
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
			PqWireMessage::UpdateAddHtlc(_) => PQ_MSG_UPDATE_ADD_HTLC,
			PqWireMessage::UpdateFulfillHtlc(_) => PQ_MSG_UPDATE_FULFILL_HTLC,
			PqWireMessage::UpdateFailHtlc(_) => PQ_MSG_UPDATE_FAIL_HTLC,
			PqWireMessage::Shutdown(_) => PQ_MSG_SHUTDOWN,
			PqWireMessage::UpdateNoop(_) => PQ_MSG_UPDATE_NOOP,
			PqWireMessage::Yield(_) => PQ_MSG_YIELD,
			PqWireMessage::ChannelReestablish(_) => PQ_MSG_CHANNEL_REESTABLISH,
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
		let read_shrincs = |r: &mut R| -> Result<ShrincsPublicKey, DecodeError> {
			let mut k = [0u8; SHRINCS_PUBLIC_KEY_SIZE];
			r.read_exact(&mut k)?;
			Ok(k)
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
				let first_htlc_shrincs_pubkey = read_shrincs(r)?;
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
					first_htlc_shrincs_pubkey,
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
				let first_htlc_shrincs_pubkey = read_shrincs(r)?;
				let first_nonces = read_opt_nonces(r)?;
				PqWireMessage::AcceptChannel(PqAcceptChannelMsg {
					channel_id,
					channel_type,
					dust_limit_satoshis,
					to_self_delay,
					max_accepted_htlcs,
					pubkeys,
					first_revocation_hash,
					first_htlc_shrincs_pubkey,
					first_nonces,
				})
			},
			PQ_MSG_FUNDING_CREATED => {
				let channel_id = Readable::read(r)?;
				let txid: Txid = Readable::read(r)?;
				let vout: u32 = Readable::read(r)?;
				let signature = read_bytes_u16(r)?;
				let signer_nonces = read_opt_nonces(r)?;
				let musig2_partials = read_opt_partials(r)?;
				let emergency_shrincs_sig = read_bytes_u16(r)?;
				let next_nonces = read_opt_nonces(r)?;
				PqWireMessage::FundingCreated(PqFundingCreatedMsg {
					channel_id,
					funding_outpoint: OutPoint { txid, vout },
					signature,
					signer_nonces,
					musig2_partials,
					emergency_shrincs_sig,
					next_nonces,
				})
			},
			PQ_MSG_FUNDING_SIGNED => {
				let channel_id = Readable::read(r)?;
				let signature = read_bytes_u16(r)?;
				let signer_nonces = read_opt_nonces(r)?;
				let musig2_partials = read_opt_partials(r)?;
				let emergency_shrincs_sig = read_bytes_u16(r)?;
				PqWireMessage::FundingSigned(PqFundingSignedMsg {
					channel_id,
					signature,
					signer_nonces,
					musig2_partials,
					emergency_shrincs_sig,
				})
			},
			PQ_MSG_CHANNEL_READY => {
				let channel_id = Readable::read(r)?;
				let next_revocation_hash = read_hash(r)?;
				let next_htlc_shrincs_pubkey = read_shrincs(r)?;
				let next_nonces = read_opt_nonces(r)?;
				PqWireMessage::ChannelReady(PqChannelReadyMsg {
					channel_id,
					next_revocation_hash,
					next_htlc_shrincs_pubkey,
					next_nonces,
				})
			},
			PQ_MSG_COMMITMENT_SIGNED => {
				let channel_id = Readable::read(r)?;
				let commitment_number = Readable::read(r)?;
				let signature = read_bytes_u16(r)?;
				let signer_nonces = read_opt_nonces(r)?;
				let musig2_partials = read_opt_partials(r)?;
				let emergency_shrincs_sig = read_bytes_u16(r)?;
				let signer_htlc_shrincs_pubkey = read_shrincs(r)?;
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
				let ecount: u16 = Readable::read(r)?;
				if ecount > PQ_MAX_WIRE_HTLCS * 2 {
					return Err(DecodeError::InvalidValue);
				}
				let mut emergency_htlc_signatures = Vec::with_capacity(ecount as usize);
				for _ in 0..ecount {
					let hid = Readable::read(r)?;
					let sig = read_bytes_u16(r)?;
					emergency_htlc_signatures.push((hid, sig));
				}
				PqWireMessage::CommitmentSigned(PqCommitmentSignedMsg {
					channel_id,
					commitment_number,
					signature,
					signer_nonces,
					musig2_partials,
					emergency_shrincs_sig,
					signer_htlc_shrincs_pubkey,
					htlc_signatures,
					emergency_htlc_signatures,
				})
			},
			PQ_MSG_REVOKE_AND_ACK => {
				let channel_id = Readable::read(r)?;
				let revoked_commitment_number = Readable::read(r)?;
				let per_commitment_secret = read_hash(r)?;
				let next_revocation_hash = read_hash(r)?;
				let next_htlc_shrincs_pubkey = read_shrincs(r)?;
				let next_nonces = read_opt_nonces(r)?;
				PqWireMessage::RevokeAndAck(PqRevokeAndAckMsg {
					channel_id,
					revoked_commitment_number,
					per_commitment_secret,
					next_revocation_hash,
					next_htlc_shrincs_pubkey,
					next_nonces,
				})
			},
			PQ_MSG_CLOSING_SIGNED => {
				let channel_id = Readable::read(r)?;
				let fee_satoshis = Readable::read(r)?;
				let close_attempt = Readable::read(r)?;
				let signature = read_bytes_u16(r)?;
				let musig2_partials = read_opt_partials(r)?;
				let emergency_shrincs_sig = read_bytes_u16(r)?;
				PqWireMessage::ClosingSigned(PqClosingSignedMsg {
					channel_id,
					fee_satoshis,
					close_attempt,
					signature,
					musig2_partials,
					emergency_shrincs_sig,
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
				let new_funding_shrincs = read_shrincs(r)?;
				let new_funding_shrincs_depth: u8 = Readable::read(r)?;
				if new_funding_shrincs_depth == 0
					|| new_funding_shrincs_depth > MAX_FUNDING_SHRINCS_DEPTH
				{
					return Err(DecodeError::InvalidValue);
				}
				let splice_nonces = read_opt_nonces(r)?;
				PqWireMessage::SpliceInit(PqSpliceInitMsg {
					channel_id,
					new_funding_gen,
					relative_satoshis,
					funding_feerate_per_kw,
					new_funding_secp,
					new_funding_p521,
					new_funding_shrincs,
					new_funding_shrincs_depth,
					splice_nonces,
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
				let new_funding_shrincs = read_shrincs(r)?;
				let new_funding_shrincs_depth: u8 = Readable::read(r)?;
				if new_funding_shrincs_depth == 0
					|| new_funding_shrincs_depth > MAX_FUNDING_SHRINCS_DEPTH
				{
					return Err(DecodeError::InvalidValue);
				}
				let splice_nonces = read_opt_nonces(r)?;
				PqWireMessage::SpliceAck(PqSpliceAckMsg {
					channel_id,
					new_funding_gen,
					new_funding_secp,
					new_funding_p521,
					new_funding_shrincs,
					new_funding_shrincs_depth,
					splice_nonces,
				})
			},
			PQ_MSG_SPLICE_LOCKED => {
				let channel_id = Readable::read(r)?;
				let new_funding_gen = Readable::read(r)?;
				let txid: Txid = Readable::read(r)?;
				let vout: u32 = Readable::read(r)?;
				let splice_tx_signature = read_bytes_u16(r)?;
				let musig2_partials = read_opt_partials(r)?;
				let emergency_shrincs_sig = read_bytes_u16(r)?;
				PqWireMessage::SpliceLocked(PqSpliceLockedMsg {
					channel_id,
					new_funding_gen,
					new_funding_outpoint: OutPoint { txid, vout },
					splice_tx_signature,
					musig2_partials,
					emergency_shrincs_sig,
				})
			},
			PQ_MSG_UPDATE_ADD_HTLC => {
				let channel_id = Readable::read(r)?;
				let htlc_id = Readable::read(r)?;
				let amount_msat = Readable::read(r)?;
				let payment_hash = PaymentHash(read_hash(r)?);
				let cltv_expiry = Readable::read(r)?;
				let pq_onion_bytes = read_bytes_u16(r)?;
				PqWireMessage::UpdateAddHtlc(PqUpdateAddHtlcMsg {
					channel_id,
					htlc_id,
					amount_msat,
					payment_hash,
					cltv_expiry,
					pq_onion_bytes,
				})
			},
			PQ_MSG_UPDATE_FULFILL_HTLC => {
				let channel_id = Readable::read(r)?;
				let htlc_id = Readable::read(r)?;
				let payment_preimage = PaymentPreimage(read_hash(r)?);
				PqWireMessage::UpdateFulfillHtlc(PqUpdateFulfillHtlcMsg {
					channel_id,
					htlc_id,
					payment_preimage,
				})
			},
			PQ_MSG_UPDATE_FAIL_HTLC => {
				let channel_id = Readable::read(r)?;
				let htlc_id = Readable::read(r)?;
				let reason = read_bytes_u16(r)?;
				PqWireMessage::UpdateFailHtlc(PqUpdateFailHtlcMsg {
					channel_id,
					htlc_id,
					reason,
				})
			},
			PQ_MSG_SHUTDOWN => {
				let channel_id = Readable::read(r)?;
				let scriptpubkey = ScriptBuf::from_bytes(read_bytes_u16(r)?);
				let fee_satoshis = Readable::read(r)?;
				let emergency_byte: u8 = Readable::read(r)?;
				if emergency_byte > 1 {
					return Err(DecodeError::InvalidValue);
				}
				let closing_nonces = read_opt_nonces(r)?;
				PqWireMessage::Shutdown(PqShutdownMsg {
					channel_id,
					scriptpubkey,
					fee_satoshis,
					use_emergency_shrincs: emergency_byte == 1,
					closing_nonces,
				})
			},
			PQ_MSG_UPDATE_NOOP => {
				let channel_id = Readable::read(r)?;
				PqWireMessage::UpdateNoop(PqUpdateNoopMsg { channel_id })
			},
			PQ_MSG_YIELD => {
				let channel_id = Readable::read(r)?;
				PqWireMessage::Yield(PqYieldMsg { channel_id })
			},
			PQ_MSG_CHANNEL_REESTABLISH => {
				let channel_id = Readable::read(r)?;
				let next_commitment_number = Readable::read(r)?;
				let next_revocation_number = Readable::read(r)?;
				let turn_byte: u8 = Readable::read(r)?;
				if turn_byte > 1 {
					return Err(DecodeError::InvalidValue);
				}
				let your_last_per_commitment_secret = read_hash(r)?;
				let my_current_revocation_hash = read_hash(r)?;
				let my_current_htlc_shrincs_pubkey = read_shrincs(r)?;
				let my_next_nonces = read_opt_nonces(r)?;
				PqWireMessage::ChannelReestablish(PqChannelReestablishMsg {
					channel_id,
					next_commitment_number,
					next_revocation_number,
					turn_unfinished: turn_byte == 1,
					your_last_per_commitment_secret,
					my_current_revocation_hash,
					my_current_htlc_shrincs_pubkey,
					my_next_nonces,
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

/// Turn-based simplified commitment state (Delving Bitcoin #3575 / Rusty Russell).
///
/// Exactly one peer holds the baton at any time (`HoldIdle` -> `Building` -> `Signed` -> `Revoked`)
/// while the other follows (`WaitIdle` -> `Following` -> `Answered`), guaranteeing strict 1:1
/// `commitment_number == SHRINCS leaf_index` with zero concurrent commitment races.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqTurnState {
	/// We hold the turn baton and have no un-signed updates staged.
	HoldIdle,
	/// We hold the turn baton and have staged one or more updates not yet committed.
	Building,
	/// We sent `pq_commitment_signed` and are awaiting counterparty's `pq_revoke_and_ack`.
	Signed,
	/// We received counterparty's `pq_revoke_and_ack` and are awaiting their counter `pq_commitment_signed`.
	Revoked,
	/// Counterparty holds the turn baton and the channel is quiescent.
	WaitIdle,
	/// Counterparty is staging updates before `pq_commitment_signed`.
	Following,
	/// We answered counterparty's `pq_commitment_signed` with `pq_revoke_and_ack` + counter
	/// `pq_commitment_signed` and are awaiting counterparty's `pq_revoke_and_ack`.
	Answered,
}

impl PqTurnState {
	/// Returns true if we currently hold the baton and may stage new updates.
	pub fn holds_turn(self) -> bool {
		matches!(self, PqTurnState::HoldIdle | PqTurnState::Building)
	}

	/// Returns true if a commitment turn is currently mid-flight (needs replay on reconnect).
	pub fn is_unfinished(self) -> bool {
		matches!(self, PqTurnState::Signed | PqTurnState::Revoked | PqTurnState::Answered)
	}
}

/// Combined dual-leaf MuSig2 + remote SHRINCS funding witness material for a
/// [`PqChannelMode::HashstoneTree`] local commitment, ready for immediate unilateral broadcast
/// via either the fast ECC leaf or the triple-bagged PQ emergency leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredMusig2FundingSigs {
	/// Aggregated 64-byte secp256k1 BIP 340 Schnorr signature for the fast funding leaf.
	pub fast_secp_sig: [u8; 64],
	/// Aggregated P-521 Schnorr signature for the fast funding leaf.
	pub fast_p521_sig: Vec<u8>,
	/// Aggregated 64-byte secp256k1 BIP 340 Schnorr signature for the triple-bagged emergency leaf.
	pub emergency_secp_sig: [u8; 64],
	/// Aggregated P-521 Schnorr signature for the triple-bagged emergency leaf.
	pub emergency_p521_sig: Vec<u8>,
	/// Counterparty's verified exact-leaf SHRINCS funding signature for the emergency leaf.
	pub remote_emergency_shrincs_sig: Vec<u8>,
}

/// Stored local commitment signed by the counterparty, ready for emergency unilateral broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLocalCommitment {
	/// Commitment sequence number.
	pub commitment_number: u64,
	/// Snapshot for this commitment.
	pub snapshot: PqCommitmentSnapshot,
	/// Counterparty's per-commitment depth-8 SHRINCS HTLC key (`for_local = false`) for this commit.
	pub remote_htlc_shrincs_pubkey: ShrincsPublicKey,
	/// Counterparty's verified PQ funding signature (single-leaf modes; `None` for `HashstoneTree`).
	pub remote_funding_sig: Option<PqSignature>,
	/// Combined dual-leaf MuSig2 + remote SHRINCS funding sigs (`Some` for `HashstoneTree`).
	pub musig2_funding_sigs: Option<StoredMusig2FundingSigs>,
	/// Counterparty's verified normal-path PQ HTLC signatures keyed by HTLC id.
	pub remote_htlc_sigs: HashMap<u64, PqSignature>,
	/// Counterparty's verified triple-bagged emergency PQ HTLC signatures keyed by HTLC id
	/// (`HashstoneTree`).
	pub remote_emergency_htlc_sigs: HashMap<u64, PqSignature>,
}

/// Stored revoked counterparty commitment data used to construct instant hash-revocation penalties.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedRemoteCommitment {
	/// Revealed 32-byte `per_commitment_secret` preimage of the commitment's `revocation_hash`.
	pub per_commitment_secret: [u8; 32],
	/// Snapshot of that revoked counterparty commitment.
	pub snapshot: PqCommitmentSnapshot,
	/// Counterparty's per-commitment depth-8 SHRINCS HTLC key for that revoked commitment.
	pub remote_htlc_shrincs_pubkey: ShrincsPublicKey,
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
	remote_new_keys: Option<(XOnlyPublicKey, P521PublicKey, ShrincsPublicKey, u8)>,
	new_funding_tree: Option<PqFundingTree>,
	local_splice_sig: Option<(OutPoint, PqSignature)>,
	local_splice_nonce: Option<(u64, DualLeafMusig2Nonces)>,
	remote_splice_nonces: Option<DualLeafMusig2Nonces>,
	local_splice_musig2: Option<(OutPoint, DualLeafMusig2PartialSigs, Vec<u8>)>,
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
	next_opener_htlc_id: u64,
	next_accepter_htlc_id: u64,
	local_commit_num: u64,
	remote_commit_num: u64,
	/// Turn-based simplified commitment state machine.
	pub turn_state: PqTurnState,
	/// Optional override for whether the local node holds the initial turn (`None` falls back to
	/// canonical `local.funding_secp < remote.funding_secp`).
	local_initial_turn_override: Option<bool>,
	/// True if peer sent `pq_update_noop` requesting the baton while we were mid-turn.
	pub peer_requested_turn: bool,
	/// Latest stored counterparty-signed local commitment for emergency unilateral exit.
	pub latest_local_commitment: Option<StoredLocalCommitment>,
	/// Counterparty's active revocation hash for each `remote_commit_num`.
	remote_revocation_hashes: HashMap<u64, [u8; 32]>,
	/// Counterparty's per-commitment HTLC SHRINCS pubkey (`for_local = true` from peer's POV)
	/// for each `remote_commit_num`.
	remote_htlc_shrincs_pubkeys: HashMap<u64, ShrincsPublicKey>,
	/// Local MuSig2 secret nonce handle + public nonces reserved for receiving our local commit `n`.
	local_commit_nonces: HashMap<u64, (u64, DualLeafMusig2Nonces)>,
	/// Counterparty's MuSig2 public nonces for signing counterparty's commit `n`.
	remote_commit_nonces: HashMap<u64, DualLeafMusig2Nonces>,
	/// Local MuSig2 nonce handle + public nonces for cooperative close (`HashstoneTree`).
	local_closing_nonce: Option<(u64, DualLeafMusig2Nonces)>,
	/// Counterparty's MuSig2 public nonces for cooperative close (`HashstoneTree`).
	remote_closing_nonces: Option<DualLeafMusig2Nonces>,
	/// Cached local closing MuSig2 partials + SHRINCS sig keyed by `(fee, attempt)` so we never
	/// re-sign the same closing leaf twice.
	local_closing_musig2_cache: Option<(u64, u8, DualLeafMusig2PartialSigs, Vec<u8>)>,
	/// Exact last sent `pq_commitment_signed` (cached for reconnect replay without re-signing).
	cached_last_commitment_signed: Option<PqCommitmentSignedMsg>,
	/// Exact last sent `pq_revoke_and_ack` (cached for reconnect replay).
	cached_last_revoke_and_ack: Option<PqRevokeAndAckMsg>,
	/// Last `per_commitment_secret` revealed by the counterparty (for `pq_channel_reestablish`).
	last_remote_per_commitment_secret: [u8; 32],
	/// Next expected counterparty revocation number.
	next_remote_revocation_number: u64,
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
	/// and caps `max_accepted_htlcs <= mode.max_accepted_htlcs()`.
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
		let first_htlc_shrincs_pubkey = signer
			.per_commitment_htlc_shrincs_pubkey(0, true)
			.map_err(|_| PqChannelError::SignerError)?;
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
			first_htlc_shrincs_pubkey,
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
			next_opener_htlc_id: 0,
			next_accepter_htlc_id: 1,
			local_commit_num: 0,
			remote_commit_num: 0,
			turn_state: PqTurnState::WaitIdle,
			local_initial_turn_override: None,
			peer_requested_turn: false,
			latest_local_commitment: None,
			remote_revocation_hashes: new_hash_map(),
			remote_htlc_shrincs_pubkeys: new_hash_map(),
			local_commit_nonces: new_hash_map(),
			remote_commit_nonces: new_hash_map(),
			local_closing_nonce: None,
			remote_closing_nonces: None,
			local_closing_musig2_cache: None,
			cached_last_commitment_signed: None,
			cached_last_revoke_and_ack: None,
			last_remote_per_commitment_secret: [0u8; 32],
			next_remote_revocation_number: 0,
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
		let first_htlc_shrincs_pubkey = signer
			.per_commitment_htlc_shrincs_pubkey(0, true)
			.map_err(|_| PqChannelError::SignerError)?;
		let mut local_commit_nonces = new_hash_map();
		let first_nonces = if mode == PqChannelMode::HashstoneTree {
			let (handle, pub_nonces) = signer
				.create_funding_musig2_nonces(&open.pubkeys.funding_secp, &open.pubkeys.funding_p521)
				.map_err(|_| PqChannelError::SignerError)?;
			local_commit_nonces.insert(0, (handle, pub_nonces));
			Some(pub_nonces)
		} else {
			None
		};
		let accept = PqAcceptChannelMsg {
			channel_id: open.channel_id,
			channel_type: open.channel_type.clone(),
			dust_limit_satoshis,
			to_self_delay: remote_to_self_delay,
			max_accepted_htlcs: capped_htlcs,
			pubkeys: signer.pubkeys().clone(),
			first_revocation_hash,
			first_htlc_shrincs_pubkey,
			first_nonces,
		};
		let mut remote_revocation_hashes = new_hash_map();
		remote_revocation_hashes.insert(0, open.first_revocation_hash);
		let mut remote_htlc_shrincs_pubkeys = new_hash_map();
		remote_htlc_shrincs_pubkeys.insert(0, open.first_htlc_shrincs_pubkey);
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
			next_opener_htlc_id: 0,
			next_accepter_htlc_id: 1,
			local_commit_num: 0,
			remote_commit_num: 0,
			turn_state: PqTurnState::WaitIdle,
			local_initial_turn_override: None,
			peer_requested_turn: false,
			latest_local_commitment: None,
			remote_revocation_hashes,
			remote_htlc_shrincs_pubkeys,
			local_commit_nonces,
			remote_commit_nonces: new_hash_map(),
			local_closing_nonce: None,
			remote_closing_nonces: None,
			local_closing_musig2_cache: None,
			cached_last_commitment_signed: None,
			cached_last_revoke_and_ack: None,
			last_remote_per_commitment_secret: [0u8; 32],
			next_remote_revocation_number: 0,
			pending_remote_snapshots: new_hash_map(),
			revoked_remote_commitments: new_hash_map(),
			pending_splice: None,
		};
		Ok((state, accept))
	}

	/// Sets whether this node holds the initial turn baton when entering [`PqChannelPhase::Normal`]
	/// (typically `our_node_id.serialize() < remote_node_id.serialize()` per Rusty's rule).
	pub fn set_initial_turn_holder(&mut self, local_holds_first: bool) {
		self.local_initial_turn_override = Some(local_holds_first);
	}

	/// Returns the current [`PqTurnState`].
	pub fn turn_state(&self) -> PqTurnState {
		self.turn_state
	}

	fn compute_initial_turn_holder(&self) -> bool {
		if let Some(override_val) = self.local_initial_turn_override {
			return override_val;
		}
		if let Some(remote) = self.remote_pubkeys.as_ref() {
			self.signer.pubkeys().funding_secp.serialize() < remote.funding_secp.serialize()
		} else {
			self.is_opener
		}
	}

	/// Requests the turn baton from the counterparty by producing `pq_update_noop` (`33031`).
	pub fn request_turn(&self) -> Result<PqUpdateNoopMsg, PqChannelError> {
		if self.phase != PqChannelPhase::Normal {
			return Err(PqChannelError::InvalidState("channel not in Normal phase"));
		}
		Ok(PqUpdateNoopMsg { channel_id: self.channel_id })
	}

	/// Handles an inbound `pq_update_noop` (`33031`). If we are `HoldIdle`, immediately yields
	/// the baton (`HoldIdle -> WaitIdle`) and returns `Some(PqYieldMsg)`. Otherwise marks
	/// `peer_requested_turn = true` so we yield as soon as the current turn completes.
	pub fn receive_update_noop(
		&mut self, msg: &PqUpdateNoopMsg,
	) -> Result<Option<PqYieldMsg>, PqChannelError> {
		if msg.channel_id != self.channel_id {
			return Err(PqChannelError::InvalidState("channel_id mismatch"));
		}
		if self.phase != PqChannelPhase::Normal {
			return Err(PqChannelError::InvalidState("channel not in Normal phase"));
		}
		if self.turn_state == PqTurnState::HoldIdle {
			self.turn_state = PqTurnState::WaitIdle;
			self.peer_requested_turn = false;
			Ok(Some(PqYieldMsg { channel_id: self.channel_id }))
		} else {
			self.peer_requested_turn = true;
			Ok(None)
		}
	}

	/// Voluntarily yields the turn baton when `HoldIdle`, moving `HoldIdle -> WaitIdle`.
	pub fn yield_turn(&mut self) -> Result<PqYieldMsg, PqChannelError> {
		if self.phase != PqChannelPhase::Normal || self.turn_state != PqTurnState::HoldIdle {
			return Err(PqChannelError::InvalidState("cannot yield turn when not HoldIdle"));
		}
		self.turn_state = PqTurnState::WaitIdle;
		self.peer_requested_turn = false;
		Ok(PqYieldMsg { channel_id: self.channel_id })
	}

	/// Handles an inbound `pq_yield` (`33033`), taking the turn baton (`WaitIdle -> HoldIdle`).
	pub fn receive_yield(&mut self, msg: &PqYieldMsg) -> Result<(), PqChannelError> {
		if msg.channel_id != self.channel_id {
			return Err(PqChannelError::InvalidState("channel_id mismatch"));
		}
		if self.phase != PqChannelPhase::Normal {
			return Err(PqChannelError::InvalidState("channel not in Normal phase"));
		}
		if self.turn_state != PqTurnState::WaitIdle {
			return Err(PqChannelError::InvalidState("unexpected pq_yield when not WaitIdle"));
		}
		self.turn_state = PqTurnState::HoldIdle;
		Ok(())
	}

	/// Builds a `pq_channel_reestablish` (`33035`) message on reconnect.
	pub fn build_channel_reestablish(&mut self) -> Result<PqChannelReestablishMsg, PqChannelError> {
		let next_commit = self.local_commit_num + 1;
		let my_current_revocation_hash = self.signer.revocation_hash(next_commit);
		let my_current_htlc_shrincs_pubkey = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(next_commit, true)
			.map_err(|_| PqChannelError::SignerError)?;
		let my_next_nonces = if self.mode == PqChannelMode::HashstoneTree {
			Some(self.ensure_local_commit_nonces(next_commit)?)
		} else {
			None
		};
		Ok(PqChannelReestablishMsg {
			channel_id: self.channel_id,
			next_commitment_number: next_commit,
			next_revocation_number: self.next_remote_revocation_number,
			turn_unfinished: self.turn_state.is_unfinished(),
			your_last_per_commitment_secret: self.last_remote_per_commitment_secret,
			my_current_revocation_hash,
			my_current_htlc_shrincs_pubkey,
			my_next_nonces,
		})
	}

	/// Processes counterparty's `pq_channel_reestablish` (`33035`) and returns the exact cached
	/// wire messages (`pq_revoke_and_ack` and/or `pq_commitment_signed`) that must be
	/// retransmitted WITHOUT ever re-signing any SHRINCS leaf.
	pub fn receive_channel_reestablish(
		&mut self, msg: &PqChannelReestablishMsg,
	) -> Result<Vec<PqWireMessage>, PqChannelError> {
		if msg.channel_id != self.channel_id {
			return Err(PqChannelError::InvalidState("channel_id mismatch"));
		}
		// Refresh peer's next revocation hash, HTLC key, and MuSig2 nonces for their next commit.
		self.remote_revocation_hashes
			.insert(msg.next_commitment_number, msg.my_current_revocation_hash);
		self.remote_htlc_shrincs_pubkeys
			.insert(msg.next_commitment_number, msg.my_current_htlc_shrincs_pubkey);
		if let Some(nonces) = msg.my_next_nonces {
			self.remote_commit_nonces.insert(msg.next_commitment_number, nonces);
		}

		let mut replays: Vec<PqWireMessage> = Vec::new();
		// If peer has not yet received our last revoke_and_ack, replay exact cached message.
		if let Some(ref cached_raa) = self.cached_last_revoke_and_ack {
			if msg.next_revocation_number <= cached_raa.revoked_commitment_number {
				replays.push(PqWireMessage::RevokeAndAck(cached_raa.clone()));
			}
		}
		// If peer has not yet received our last commitment_signed, replay exact cached message
		// (never re-signing SHRINCS leaf `commitment_number`!).
		if let Some(ref cached_cs) = self.cached_last_commitment_signed {
			if msg.next_commitment_number == cached_cs.commitment_number {
				replays.push(PqWireMessage::CommitmentSigned(cached_cs.clone()));
			}
		}
		Ok(replays)
	}

	fn ensure_local_commit_nonces(
		&mut self, commit_num: u64,
	) -> Result<DualLeafMusig2Nonces, PqChannelError> {
		if let Some((_, pub_nonces)) = self.local_commit_nonces.get(&commit_num) {
			return Ok(*pub_nonces);
		}
		let remote = self
			.remote_pubkeys
			.as_ref()
			.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
		let (handle, pub_nonces) = self
			.signer
			.create_funding_musig2_nonces(&remote.funding_secp, &remote.funding_p521)
			.map_err(|_| PqChannelError::SignerError)?;
		self.local_commit_nonces.insert(commit_num, (handle, pub_nonces));
		Ok(pub_nonces)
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
		self.remote_htlc_shrincs_pubkeys.insert(0, accept.first_htlc_shrincs_pubkey);
		if self.mode == PqChannelMode::HashstoneTree {
			let nonces = accept
				.first_nonces
				.ok_or(PqChannelError::InvalidState("missing first_nonces for HashstoneTree"))?;
			self.remote_commit_nonces.insert(0, nonces);
		}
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
		let (local_splice_nonce, splice_nonces) = if self.mode == PqChannelMode::HashstoneTree {
			let remote = self
				.remote_pubkeys
				.as_ref()
				.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
			let (handle, pub_nonces) = self
				.signer
				.create_funding_musig2_nonces(&remote.funding_secp, &remote.funding_p521)
				.map_err(|_| PqChannelError::SignerError)?;
			(Some((handle, pub_nonces)), Some(pub_nonces))
		} else {
			(None, None)
		};
		let new_funding_shrincs_depth = self.signer.pubkeys().funding_shrincs_depth;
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
			local_splice_nonce,
			remote_splice_nonces: None,
			local_splice_musig2: None,
		});
		Ok(PqSpliceInitMsg {
			channel_id: self.channel_id,
			new_funding_gen,
			relative_satoshis,
			funding_feerate_per_kw,
			new_funding_secp: local_new_secp,
			new_funding_p521: local_new_p521,
			new_funding_shrincs: local_new_shrincs,
			new_funding_shrincs_depth,
			splice_nonces,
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
		let (local_splice_nonce, splice_nonces, remote_splice_nonces) =
			if self.mode == PqChannelMode::HashstoneTree {
				let remote_n = msg
					.splice_nonces
					.ok_or(PqChannelError::InvalidState("missing splice_nonces"))?;
				let remote = self
					.remote_pubkeys
					.as_ref()
					.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
				let (handle, pub_nonces) = self
					.signer
					.create_funding_musig2_nonces(&remote.funding_secp, &remote.funding_p521)
					.map_err(|_| PqChannelError::SignerError)?;
				(Some((handle, pub_nonces)), Some(pub_nonces), Some(remote_n))
			} else {
				(None, None, None)
			};
		let new_funding_tree = build_funding_tree(
			self.mode,
			&local_new_shrincs,
			&msg.new_funding_shrincs,
			&local_new_secp,
			&msg.new_funding_secp,
			&local_new_p521,
			&msg.new_funding_p521,
		);
		let new_funding_shrincs_depth = self.signer.pubkeys().funding_shrincs_depth;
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
				msg.new_funding_shrincs_depth,
			)),
			new_funding_tree: Some(new_funding_tree),
			local_splice_sig: None,
			local_splice_nonce,
			remote_splice_nonces,
			local_splice_musig2: None,
		});
		Ok(PqSpliceAckMsg {
			channel_id: self.channel_id,
			new_funding_gen: expected_gen,
			new_funding_secp: local_new_secp,
			new_funding_p521: local_new_p521,
			new_funding_shrincs: local_new_shrincs,
			new_funding_shrincs_depth,
			splice_nonces,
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
		if self.mode == PqChannelMode::HashstoneTree {
			let remote_n = msg
				.splice_nonces
				.ok_or(PqChannelError::InvalidState("missing splice_ack nonces"))?;
			pending.remote_splice_nonces = Some(remote_n);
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
		pending.remote_new_keys = Some((
			msg.new_funding_secp,
			msg.new_funding_p521,
			msg.new_funding_shrincs,
			msg.new_funding_shrincs_depth,
		));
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
		let mut spent = Vec::with_capacity(1 + spent_extra_outputs.len());
		spent.push(self.funding_txout()?);
		spent.extend_from_slice(spent_extra_outputs);

		if self.mode == PqChannelMode::HashstoneTree {
			let cached = self
				.pending_splice
				.as_ref()
				.and_then(|p| p.local_splice_musig2.as_ref())
				.and_then(|(op, partials, emerg_s)| {
					if *op == new_funding_outpoint {
						Some((*partials, emerg_s.clone()))
					} else {
						None
					}
				});
			let (partials, emergency_shrincs_sig) = match cached {
				Some(c) => c,
				None => {
					let (local_handle, remote_nonces) = {
						let pending = self.pending_splice.as_ref().unwrap();
						let (h, _) = pending
							.local_splice_nonce
							.ok_or(PqChannelError::InvalidState("missing local splice nonces"))?;
						let rn = pending
							.remote_splice_nonces
							.ok_or(PqChannelError::InvalidState("missing remote splice nonces"))?;
						(h, rn)
					};
					let emergency_leaf = old_tree
						.emergency_leaf
						.as_ref()
						.ok_or(PqChannelError::InvalidState("missing emergency funding leaf"))?;
					let (fast_secp, fast_p521, _) =
						Self::sighashes_for_leaf(&tx, &spent, &old_tree.pqc_leaf)?;
					let (emerg_secp, emerg_p521, emerg_shrincs) =
						Self::sighashes_for_leaf(&tx, &spent, emergency_leaf)?;
					let remote = self
						.remote_pubkeys
						.as_ref()
						.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
					let partials = self
						.signer
						.sign_funding_musig2_partials(
							local_handle,
							&remote.funding_secp,
							&remote.funding_p521,
							&remote_nonces,
							&fast_secp,
							&fast_p521,
							&emerg_secp,
							&emerg_p521,
						)
						.map_err(|_| PqChannelError::SignerError)?;
					let emerg_s = self
						.signer
						.sign_force_close_funding_shrincs(&emerg_shrincs, false)
						.map_err(|_| PqChannelError::SignerError)?;
					if let Some(pending) = self.pending_splice.as_mut() {
						pending.local_splice_musig2 =
							Some((new_funding_outpoint, partials, emerg_s.clone()));
					}
					(partials, emerg_s)
				},
			};
			return Ok((
				tx,
				PqSpliceLockedMsg {
					channel_id: self.channel_id,
					new_funding_gen,
					new_funding_outpoint,
					splice_tx_signature: Vec::new(),
					musig2_partials: Some(partials),
					emergency_shrincs_sig,
				},
			));
		}

		let cached_sig = self
			.pending_splice
			.as_ref()
			.and_then(|p| p.local_splice_sig.as_ref())
			.and_then(|(op, sig)| if *op == new_funding_outpoint { Some(sig.clone()) } else { None });
		let sig = match cached_sig {
			Some(sig) => sig,
			None => {
				let (sh_secp, sh_p521, sh_shrincs) =
					Self::sighashes_for_leaf(&tx, &spent, &old_tree.pqc_leaf)?;
				let sig = self
					.signer
					.sign_funding_p2mr_input(
						PqFundingLeafKind::ForceClose,
						&sh_secp,
						&sh_p521,
						&sh_shrincs,
						false,
					)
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
				musig2_partials: None,
				emergency_shrincs_sig: Vec::new(),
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
		let (remote_new_secp, remote_new_p521, remote_new_shrincs, remote_new_depth) = pending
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

		if self.mode == PqChannelMode::HashstoneTree {
			let remote_partials = remote_locked
				.musig2_partials
				.ok_or(PqChannelError::InvalidSignature("missing splice MuSig2 partials"))?;
			let (_, local_pub_nonces) = pending
				.local_splice_nonce
				.ok_or(PqChannelError::InvalidState("missing local splice nonces"))?;
			let remote_pub_nonces = pending
				.remote_splice_nonces
				.ok_or(PqChannelError::InvalidState("missing remote splice nonces"))?;
			let local_keys = self.signer.pubkeys();
			verify_dual_ecc_musig2_partial(
				&local_keys.funding_secp,
				&remote_old_keys.funding_secp,
				&local_keys.funding_p521,
				&remote_old_keys.funding_p521,
				&local_pub_nonces.fast,
				&remote_pub_nonces.fast,
				&sh_secp,
				&sh_p521,
				&remote_partials.fast,
			)
			.map_err(|_| PqChannelError::InvalidSignature("bad splice fast MuSig2 partial"))?;
			let local_partials = match pending.local_splice_musig2.as_ref() {
				Some((op, p, _)) if *op == expected_new_outpoint => *p,
				_ => {
					let (h, _) = pending.local_splice_nonce.unwrap();
					let emergency_leaf = old_tree.emergency_leaf.as_ref().unwrap();
					let (emerg_secp, emerg_p521, _) =
						Self::sighashes_for_leaf(&tx, &spent, emergency_leaf)?;
					self.signer
						.sign_funding_musig2_partials(
							h,
							&remote_old_keys.funding_secp,
							&remote_old_keys.funding_p521,
							&remote_pub_nonces,
							&sh_secp,
							&sh_p521,
							&emerg_secp,
							&emerg_p521,
						)
						.map_err(|_| PqChannelError::SignerError)?
				},
			};
			let (agg_secp, agg_p521) = combine_dual_ecc_musig2_partials(
				&local_keys.funding_secp,
				&remote_old_keys.funding_secp,
				&local_keys.funding_p521,
				&remote_old_keys.funding_p521,
				&local_pub_nonces.fast,
				&remote_pub_nonces.fast,
				&sh_secp,
				&sh_p521,
				&local_partials.fast,
				&remote_partials.fast,
			)
			.map_err(|_| PqChannelError::InvalidSignature("failed to combine splice MuSig2"))?;
			tx.input[0].witness =
				build_witness_funding_musig2_fast(&old_tree.pqc_leaf, &agg_secp, &agg_p521);
		} else {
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
				return Err(PqChannelError::InvalidSignature(
					"splice tx signature verification failed",
				));
			}

			let local_sig = match pending.local_splice_sig.as_ref() {
				Some((op, sig)) if *op == expected_new_outpoint => sig.clone(),
				_ => self
					.signer
					.sign_funding_p2mr_input(
						PqFundingLeafKind::ForceClose,
						&sh_secp,
						&sh_p521,
						&sh_shrincs,
						false,
					)
					.map_err(|_| PqChannelError::SignerError)?,
			};
			let (sig_first, sig_second) = if old_tree.local_first {
				(&local_sig, &remote_sig)
			} else {
				(&remote_sig, &local_sig)
			};
			tx.input[0].witness =
				build_witness_2of2(&old_tree.pqc_leaf, sig_first, sig_second, &[])
					.map_err(PqChannelError::InvalidState)?;
		}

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
		if let Some(remote) = self.remote_pubkeys.as_mut() {
			remote.funding_shrincs_depth = remote_new_depth;
		}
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
		revocation_hash: [u8; 32], holder_htlc_shrincs: &ShrincsPublicKey,
		remote_htlc_shrincs: &ShrincsPublicKey,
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
			holder_htlc_shrincs,
			holder_htlc_secp: &holder_keys.htlc_secp,
			holder_htlc_p521: &holder_keys.htlc_p521,
			remote_htlc_shrincs,
			remote_htlc_secp: &cp_keys.htlc_secp,
			remote_htlc_p521: &cp_keys.htlc_p521,
			remote_revocation_shrincs: &cp_keys.revocation_shrincs,
			remote_revocation_secp: &cp_keys.revocation_secp,
			remote_revocation_p521: &cp_keys.revocation_p521,
			htlcs: &htlcs,
		}))
	}

	fn sign_remote_commitment_funding(
		&self, commitment_number: u64, tx: &Transaction,
	) -> Result<
		(Vec<u8>, Option<DualLeafMusig2Nonces>, Option<DualLeafMusig2PartialSigs>, Vec<u8>),
		PqChannelError,
	> {
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];
		let (fast_secp, fast_p521, fast_shrincs) =
			Self::sighashes_for_leaf(tx, &spent, &funding_tree.pqc_leaf)?;

		if self.mode == PqChannelMode::HashstoneTree {
			let emergency_leaf = funding_tree
				.emergency_leaf
				.as_ref()
				.ok_or(PqChannelError::InvalidState("missing emergency funding leaf"))?;
			let (emerg_secp, emerg_p521, emerg_shrincs) =
				Self::sighashes_for_leaf(tx, &spent, emergency_leaf)?;
			let remote = self
				.remote_pubkeys
				.as_ref()
				.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
			let remote_nonces = *self
				.remote_commit_nonces
				.get(&commitment_number)
				.ok_or(PqChannelError::InvalidState("missing remote MuSig2 nonces for commit"))?;
			let (ephem_handle, signer_nonces) = self
				.signer
				.create_funding_musig2_nonces(&remote.funding_secp, &remote.funding_p521)
				.map_err(|_| PqChannelError::SignerError)?;
			let partials = self
				.signer
				.sign_funding_musig2_partials(
					ephem_handle,
					&remote.funding_secp,
					&remote.funding_p521,
					&remote_nonces,
					&fast_secp,
					&fast_p521,
					&emerg_secp,
					&emerg_p521,
				)
				.map_err(|_| PqChannelError::SignerError)?;
			let emerg_shrincs_sig = self
				.signer
				.sign_commitment_funding_shrincs(commitment_number, &emerg_shrincs, false)
				.map_err(|_| PqChannelError::SignerError)?;
			Ok((Vec::new(), Some(signer_nonces), Some(partials), emerg_shrincs_sig))
		} else {
			let sig = self
				.signer
				.sign_funding_p2mr_input(
					PqFundingLeafKind::Commitment(commitment_number),
					&fast_secp,
					&fast_p521,
					&fast_shrincs,
					false,
				)
				.map_err(|_| PqChannelError::SignerError)?;
			Ok((sig.to_wire_bytes(), None, None, Vec::new()))
		}
	}

	fn verify_and_store_local_commitment_funding(
		&mut self, commitment_number: u64, tx: &Transaction, wire_sig: &[u8],
		signer_nonces: Option<DualLeafMusig2Nonces>,
		remote_partials: Option<DualLeafMusig2PartialSigs>, emergency_shrincs_sig: &[u8],
	) -> Result<(Option<PqSignature>, Option<StoredMusig2FundingSigs>), PqChannelError> {
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];
		let (fast_secp, fast_p521, fast_shrincs) =
			Self::sighashes_for_leaf(tx, &spent, &funding_tree.pqc_leaf)?;
		let remote = self
			.remote_pubkeys
			.as_ref()
			.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;

		if self.mode == PqChannelMode::HashstoneTree {
			let emergency_leaf = funding_tree
				.emergency_leaf
				.as_ref()
				.ok_or(PqChannelError::InvalidState("missing emergency funding leaf"))?;
			let (emerg_secp, emerg_p521, emerg_shrincs) =
				Self::sighashes_for_leaf(tx, &spent, emergency_leaf)?;
			let remote_signer_nonces = signer_nonces
				.ok_or(PqChannelError::InvalidSignature("missing MuSig2 signer nonces"))?;
			let remote_partials = remote_partials
				.ok_or(PqChannelError::InvalidSignature("missing MuSig2 partial sigs"))?;
			if !verify_shrincs_signature(
				&remote.funding_shrincs,
				&emerg_shrincs,
				emergency_shrincs_sig,
			) {
				return Err(PqChannelError::InvalidSignature(
					"bad emergency funding SHRINCS signature",
				));
			}
			let (local_handle, local_pub_nonces) = self
				.local_commit_nonces
				.remove(&commitment_number)
				.ok_or(PqChannelError::InvalidState("missing local MuSig2 nonce for commit"))?;
			let local = self.signer.pubkeys();
			verify_dual_ecc_musig2_partial(
				&local.funding_secp,
				&remote.funding_secp,
				&local.funding_p521,
				&remote.funding_p521,
				&local_pub_nonces.fast,
				&remote_signer_nonces.fast,
				&fast_secp,
				&fast_p521,
				&remote_partials.fast,
			)
			.map_err(|_| PqChannelError::InvalidSignature("bad fast MuSig2 partial"))?;
			verify_dual_ecc_musig2_partial(
				&local.funding_secp,
				&remote.funding_secp,
				&local.funding_p521,
				&remote.funding_p521,
				&local_pub_nonces.emergency,
				&remote_signer_nonces.emergency,
				&emerg_secp,
				&emerg_p521,
				&remote_partials.emergency,
			)
			.map_err(|_| PqChannelError::InvalidSignature("bad emergency MuSig2 partial"))?;

			// Co-sign our own nonce handle immediately and combine into ready-to-broadcast sigs!
			let local_partials = self
				.signer
				.sign_funding_musig2_partials(
					local_handle,
					&remote.funding_secp,
					&remote.funding_p521,
					&remote_signer_nonces,
					&fast_secp,
					&fast_p521,
					&emerg_secp,
					&emerg_p521,
				)
				.map_err(|_| PqChannelError::SignerError)?;
			let (fast_secp_sig, fast_p521_sig) = combine_dual_ecc_musig2_partials(
				&local.funding_secp,
				&remote.funding_secp,
				&local.funding_p521,
				&remote.funding_p521,
				&local_pub_nonces.fast,
				&remote_signer_nonces.fast,
				&fast_secp,
				&fast_p521,
				&local_partials.fast,
				&remote_partials.fast,
			)
			.map_err(|_| PqChannelError::InvalidSignature("fast MuSig2 combine failed"))?;
			let (emergency_secp_sig, emergency_p521_sig) = combine_dual_ecc_musig2_partials(
				&local.funding_secp,
				&remote.funding_secp,
				&local.funding_p521,
				&remote.funding_p521,
				&local_pub_nonces.emergency,
				&remote_signer_nonces.emergency,
				&emerg_secp,
				&emerg_p521,
				&local_partials.emergency,
				&remote_partials.emergency,
			)
			.map_err(|_| PqChannelError::InvalidSignature("emergency MuSig2 combine failed"))?;

			Ok((
				None,
				Some(StoredMusig2FundingSigs {
					fast_secp_sig,
					fast_p521_sig,
					emergency_secp_sig,
					emergency_p521_sig,
					remote_emergency_shrincs_sig: emergency_shrincs_sig.to_vec(),
				}),
			))
		} else {
			let remote_sig = PqSignature::from_wire_bytes(self.mode, wire_sig, false)
				.map_err(PqChannelError::InvalidSignature)?;
			if !verify_pq_signature(
				self.mode,
				&remote.funding_secp,
				&remote.funding_p521,
				&remote.funding_shrincs,
				&fast_secp,
				&fast_p521,
				&fast_shrincs,
				&remote_sig,
			) {
				return Err(PqChannelError::InvalidSignature("bad commitment funding signature"));
			}
			Ok((Some(remote_sig), None))
		}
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
		let remote_htlc0 = *self
			.remote_htlc_shrincs_pubkeys
			.get(&0)
			.ok_or(PqChannelError::InvalidState("missing remote htlc pubkey 0"))?;
		let our_remote_htlc0 = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(0, false)
			.map_err(|_| PqChannelError::SignerError)?;
		let built = self.build_commitment_for(
			false,
			0,
			&self.snapshot,
			remote_rev0,
			&remote_htlc0,
			&our_remote_htlc0,
		)?;
		let (signature, signer_nonces, musig2_partials, emergency_shrincs_sig) =
			self.sign_remote_commitment_funding(0, &built.tx)?;
		let next_nonces = if self.mode == PqChannelMode::HashstoneTree {
			Some(self.ensure_local_commit_nonces(0)?)
		} else {
			None
		};
		self.pending_remote_snapshots.insert(0, self.snapshot.clone());
		Ok(PqFundingCreatedMsg {
			channel_id: self.channel_id,
			funding_outpoint,
			signature,
			signer_nonces,
			musig2_partials,
			emergency_shrincs_sig,
			next_nonces,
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
		if self.mode == PqChannelMode::HashstoneTree {
			let op_nonces = msg
				.next_nonces
				.ok_or(PqChannelError::InvalidState("missing opener commit 0 nonces"))?;
			self.remote_commit_nonces.insert(0, op_nonces);
		}
		let local_rev0 = self.signer.revocation_hash(0);
		let local_htlc0 = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(0, true)
			.map_err(|_| PqChannelError::SignerError)?;
		let remote_static_htlc = self.remote_pubkeys.as_ref().unwrap().htlc_shrincs;
		let local_commit0 = self.build_commitment_for(
			true,
			0,
			&self.snapshot,
			local_rev0,
			&local_htlc0,
			&remote_static_htlc,
		)?;
		let (remote_funding_sig, musig2_funding_sigs) = self
			.verify_and_store_local_commitment_funding(
				0,
				&local_commit0.tx,
				&msg.signature,
				msg.signer_nonces,
				msg.musig2_partials,
				&msg.emergency_shrincs_sig,
			)?;

		self.latest_local_commitment = Some(StoredLocalCommitment {
			commitment_number: 0,
			snapshot: self.snapshot.clone(),
			remote_htlc_shrincs_pubkey: remote_static_htlc,
			remote_funding_sig,
			musig2_funding_sigs,
			remote_htlc_sigs: new_hash_map(),
			remote_emergency_htlc_sigs: new_hash_map(),
		});

		// Sign opener's commitment 0.
		let remote_rev0 = *self.remote_revocation_hashes.get(&0).unwrap();
		let remote_htlc0 = *self.remote_htlc_shrincs_pubkeys.get(&0).unwrap();
		let our_remote_htlc0 = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(0, false)
			.map_err(|_| PqChannelError::SignerError)?;
		let remote_commit0 = self.build_commitment_for(
			false,
			0,
			&self.snapshot,
			remote_rev0,
			&remote_htlc0,
			&our_remote_htlc0,
		)?;
		let (signature, signer_nonces, musig2_partials, emergency_shrincs_sig) =
			self.sign_remote_commitment_funding(0, &remote_commit0.tx)?;
		self.pending_remote_snapshots.insert(0, self.snapshot.clone());
		self.phase = PqChannelPhase::AwaitingReady;
		Ok(PqFundingSignedMsg {
			channel_id: self.channel_id,
			signature,
			signer_nonces,
			musig2_partials,
			emergency_shrincs_sig,
		})
	}

	/// Opener: verifies accepter's `pq_funding_signed` on local commitment 0.
	pub fn receive_funding_signed(
		&mut self, msg: &PqFundingSignedMsg,
	) -> Result<(), PqChannelError> {
		if !self.is_opener || self.phase != PqChannelPhase::AwaitingFunding {
			return Err(PqChannelError::InvalidState("opener not awaiting funding_signed"));
		}
		let local_rev0 = self.signer.revocation_hash(0);
		let local_htlc0 = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(0, true)
			.map_err(|_| PqChannelError::SignerError)?;
		let remote_static_htlc = self.remote_pubkeys.as_ref().unwrap().htlc_shrincs;
		let local_commit0 = self.build_commitment_for(
			true,
			0,
			&self.snapshot,
			local_rev0,
			&local_htlc0,
			&remote_static_htlc,
		)?;
		let (remote_funding_sig, musig2_funding_sigs) = self
			.verify_and_store_local_commitment_funding(
				0,
				&local_commit0.tx,
				&msg.signature,
				msg.signer_nonces,
				msg.musig2_partials,
				&msg.emergency_shrincs_sig,
			)?;
		self.latest_local_commitment = Some(StoredLocalCommitment {
			commitment_number: 0,
			snapshot: self.snapshot.clone(),
			remote_htlc_shrincs_pubkey: remote_static_htlc,
			remote_funding_sig,
			musig2_funding_sigs,
			remote_htlc_sigs: new_hash_map(),
			remote_emergency_htlc_sigs: new_hash_map(),
		});
		self.phase = PqChannelPhase::AwaitingReady;
		Ok(())
	}

	/// Produces `pq_channel_ready` carrying `revocation_hash(1)`, per-commitment HTLC key 1,
	/// and dual-leaf MuSig2 nonces for local commitment 1 (`HashstoneTree`).
	pub fn build_channel_ready(&mut self) -> Result<PqChannelReadyMsg, PqChannelError> {
		if self.phase != PqChannelPhase::AwaitingReady && self.phase != PqChannelPhase::Normal {
			return Err(PqChannelError::InvalidState("not awaiting channel_ready"));
		}
		let next_htlc_shrincs_pubkey = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(1, true)
			.map_err(|_| PqChannelError::SignerError)?;
		let next_nonces = if self.mode == PqChannelMode::HashstoneTree {
			Some(self.ensure_local_commit_nonces(1)?)
		} else {
			None
		};
		Ok(PqChannelReadyMsg {
			channel_id: self.channel_id,
			next_revocation_hash: self.signer.revocation_hash(1),
			next_htlc_shrincs_pubkey,
			next_nonces,
		})
	}

	/// Processes counterparty's `pq_channel_ready`, storing `remote_revocation_hash(1)`,
	/// per-commitment HTLC key 1, MuSig2 nonces 1, and transitioning to [`PqChannelPhase::Normal`]
	/// with deterministic initial turn assignment.
	pub fn receive_channel_ready(&mut self, msg: &PqChannelReadyMsg) -> Result<(), PqChannelError> {
		if self.phase != PqChannelPhase::AwaitingReady {
			return Err(PqChannelError::InvalidState("not awaiting channel_ready"));
		}
		self.remote_revocation_hashes.insert(1, msg.next_revocation_hash);
		self.remote_htlc_shrincs_pubkeys.insert(1, msg.next_htlc_shrincs_pubkey);
		if self.mode == PqChannelMode::HashstoneTree {
			let nonces = msg
				.next_nonces
				.ok_or(PqChannelError::InvalidState("missing next_nonces in channel_ready"))?;
			self.remote_commit_nonces.insert(1, nonces);
		}
		self.turn_state = if self.compute_initial_turn_holder() {
			PqTurnState::HoldIdle
		} else {
			PqTurnState::WaitIdle
		};
		self.phase = PqChannelPhase::Normal;
		Ok(())
	}

	/// Adds an HTLC to the channel snapshot, enforcing `max_accepted_htlcs` per direction.
	///
	/// Opener HTLCs receive even IDs (`0, 2, 4, ...`) and accepter HTLCs receive odd IDs
	/// (`1, 3, 5, ...`), eliminating ID collisions across turn-based queuing.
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
		let id = if offered_by_opener {
			let id = self.next_opener_htlc_id;
			self.next_opener_htlc_id += 2;
			id
		} else {
			let id = self.next_accepter_htlc_id;
			self.next_accepter_htlc_id += 2;
			id
		};
		self.snapshot.htlcs.push(PqHtlc {
			id,
			offered_by_opener,
			amount_msat,
			payment_hash,
			cltv_expiry,
		});
		if offered_by_opener == self.is_opener && self.turn_state == PqTurnState::HoldIdle {
			self.turn_state = PqTurnState::Building;
		} else if offered_by_opener != self.is_opener && self.turn_state == PqTurnState::WaitIdle {
			self.turn_state = PqTurnState::Following;
		}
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
		if self.turn_state == PqTurnState::HoldIdle {
			self.turn_state = PqTurnState::Building;
		} else if self.turn_state == PqTurnState::WaitIdle {
			self.turn_state = PqTurnState::Following;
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
		if self.turn_state == PqTurnState::HoldIdle {
			self.turn_state = PqTurnState::Building;
		} else if self.turn_state == PqTurnState::WaitIdle {
			self.turn_state = PqTurnState::Following;
		}
		Ok(())
	}

	/// Signs the counterparty's next TRUC v3 commitment (`remote_commit_num + 1`) and all of its
	/// non-trimmed HTLC-timeout / HTLC-success transactions.
	///
	/// For [`PqChannelMode::HashstoneTree`], ALWAYS dual-signs BOTH the fast ECC leaf and the
	/// triple-bagged PQ emergency leaf (funding + every HTLC) using exact leaf `commitment_number`
	/// and per-commitment depth-8 SHRINCS HTLC keys. Caches the exact message for reconnect replay.
	pub fn sign_next_remote_commitment(&mut self) -> Result<PqCommitmentSignedMsg, PqChannelError> {
		if self.phase != PqChannelPhase::Normal {
			return Err(PqChannelError::InvalidState("channel not in Normal phase"));
		}
		let next_num = self.remote_commit_num + 1;
		let remote_rev = *self.remote_revocation_hashes.get(&next_num).ok_or(
			PqChannelError::InvalidState("missing remote revocation hash for next commit"),
		)?;
		let remote_htlc_pk = *self.remote_htlc_shrincs_pubkeys.get(&next_num).ok_or(
			PqChannelError::InvalidState("missing remote per-commit HTLC pubkey"),
		)?;
		let signer_htlc_shrincs_pubkey = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(next_num, false)
			.map_err(|_| PqChannelError::SignerError)?;
		let built = self.build_commitment_for(
			false,
			next_num,
			&self.snapshot,
			remote_rev,
			&remote_htlc_pk,
			&signer_htlc_shrincs_pubkey,
		)?;
		let (signature, signer_nonces, musig2_partials, emergency_shrincs_sig) =
			self.sign_remote_commitment_funding(next_num, &built.tx)?;

		let commit_txid = built.tx.compute_txid();
		let to_local_spk = self.to_local_spk_for(false, remote_rev)?;

		let mut htlc_signatures: Vec<(u64, Vec<u8>)> = Vec::new();
		let mut emergency_htlc_signatures: Vec<(u64, Vec<u8>)> = Vec::new();
		let mut htlc_slot: u8 = 0;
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
				// Even leaf `2 * htlc_slot` is dedicated to 2-of-2 HTLC pre-signing on peer commit.
				let leaf_idx = htlc_slot.checked_mul(2).ok_or(PqChannelError::TooManyHtlcs)?;
				let h_sig = self
					.signer
					.sign_per_commitment_htlc_input(
						next_num,
						false,
						leaf_idx,
						false,
						&h_sh_secp,
						&h_sh_p521,
						&h_sh_shrincs,
						false,
					)
					.map_err(|_| PqChannelError::SignerError)?;
				htlc_signatures.push((h_id, h_sig.to_wire_bytes()));

				// On HashstoneTree, ALSO sign the triple-bagged emergency HTLC leaf!
				if self.mode == PqChannelMode::HashstoneTree {
					let emerg_leaf = if htlc.offered {
						tree.emergency_timeout_leaf.as_ref()
					} else {
						tree.emergency_success_leaf.as_ref()
					}
					.ok_or(PqChannelError::InvalidState("missing emergency HTLC leaf"))?;
					let (eh_secp, eh_p521, eh_shrincs) =
						Self::sighashes_for_leaf(&htlc_tx, &h_spent, emerg_leaf)?;
					let eh_sig = self
						.signer
						.sign_per_commitment_htlc_input(
							next_num,
							false,
							leaf_idx,
							true,
							&eh_secp,
							&eh_p521,
							&eh_shrincs,
							false,
						)
						.map_err(|_| PqChannelError::SignerError)?;
					emergency_htlc_signatures.push((h_id, eh_sig.to_wire_bytes()));
				}
				htlc_slot = htlc_slot.checked_add(1).ok_or(PqChannelError::TooManyHtlcs)?;
			}
		}
		htlc_signatures.sort_by_key(|(hid, _)| *hid);
		emergency_htlc_signatures.sort_by_key(|(hid, _)| *hid);

		self.remote_commit_num = next_num;
		self.pending_remote_snapshots.insert(next_num, self.snapshot.clone());
		match self.turn_state {
			PqTurnState::HoldIdle | PqTurnState::Building => {
				self.turn_state = PqTurnState::Signed;
			},
			PqTurnState::WaitIdle | PqTurnState::Following => {
				self.turn_state = PqTurnState::Answered;
			},
			_ => {},
		}

		let msg = PqCommitmentSignedMsg {
			channel_id: self.channel_id,
			commitment_number: next_num,
			signature,
			signer_nonces,
			musig2_partials,
			emergency_shrincs_sig,
			signer_htlc_shrincs_pubkey,
			htlc_signatures,
			emergency_htlc_signatures,
		};
		self.cached_last_commitment_signed = Some(msg.clone());
		Ok(msg)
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
	/// and every HTLC, including both fast MuSig2 and triple-bagged PQ emergency leaves on
	/// `HashstoneTree`), updates our stored local commitment, and revokes the previous local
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
		let local_htlc_pk = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(expected_num, true)
			.map_err(|_| PqChannelError::SignerError)?;
		let built = self.build_commitment_for(
			true,
			expected_num,
			&self.snapshot,
			local_rev,
			&local_htlc_pk,
			&msg.signer_htlc_shrincs_pubkey,
		)?;

		let (remote_funding_sig, musig2_funding_sigs) = self
			.verify_and_store_local_commitment_funding(
				expected_num,
				&built.tx,
				&msg.signature,
				msg.signer_nonces,
				msg.musig2_partials,
				&msg.emergency_shrincs_sig,
			)?;

		let remote = self.remote_pubkeys.as_ref().unwrap();
		let commit_txid = built.tx.compute_txid();
		let to_local_spk = self.to_local_spk_for(true, local_rev)?;
		let sig_map: HashMap<u64, &Vec<u8>> =
			msg.htlc_signatures.iter().map(|(id, sig)| (*id, sig)).collect();
		let emerg_sig_map: HashMap<u64, &Vec<u8>> =
			msg.emergency_htlc_signatures.iter().map(|(id, sig)| (*id, sig)).collect();
		let mut verified_htlc_sigs: HashMap<u64, PqSignature> = new_hash_map();
		let mut verified_emergency_htlc_sigs: HashMap<u64, PqSignature> = new_hash_map();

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
					&msg.signer_htlc_shrincs_pubkey,
					&h_sh_secp,
					&h_sh_p521,
					&h_sh_shrincs,
					&parsed_sig,
				) {
					return Err(PqChannelError::InvalidSignature("bad HTLC signature"));
				}
				verified_htlc_sigs.insert(h_id, parsed_sig);

				if self.mode == PqChannelMode::HashstoneTree {
					let raw_esig = emerg_sig_map.get(&h_id).ok_or(
						PqChannelError::InvalidSignature("missing emergency HTLC signature"),
					)?;
					let parsed_esig = PqSignature::from_wire_bytes(self.mode, raw_esig, false)
						.map_err(PqChannelError::InvalidSignature)?;
					if !matches!(parsed_esig, PqSignature::TripleBagged { .. }) {
						return Err(PqChannelError::InvalidSignature(
							"emergency HTLC signature must be triple-bagged",
						));
					}
					let emerg_leaf = if htlc.offered {
						tree.emergency_timeout_leaf.as_ref()
					} else {
						tree.emergency_success_leaf.as_ref()
					}
					.ok_or(PqChannelError::InvalidState("missing emergency HTLC leaf"))?;
					let (eh_secp, eh_p521, eh_shrincs) =
						Self::sighashes_for_leaf(&htlc_tx, &h_spent, emerg_leaf)?;
					if !verify_pq_signature(
						self.mode,
						&remote.htlc_secp,
						&remote.htlc_p521,
						&msg.signer_htlc_shrincs_pubkey,
						&eh_secp,
						&eh_p521,
						&eh_shrincs,
						&parsed_esig,
					) {
						return Err(PqChannelError::InvalidSignature(
							"bad emergency HTLC signature",
						));
					}
					verified_emergency_htlc_sigs.insert(h_id, parsed_esig);
				}
			}
		}

		if verified_htlc_sigs.len() != msg.htlc_signatures.len() {
			return Err(PqChannelError::InvalidSignature("unexpected extra HTLC signatures"));
		}
		if self.mode == PqChannelMode::HashstoneTree
			&& verified_emergency_htlc_sigs.len() != msg.emergency_htlc_signatures.len()
		{
			return Err(PqChannelError::InvalidSignature(
				"unexpected extra emergency HTLC signatures",
			));
		}

		let revoked_num = self.local_commit_num;
		self.local_commit_num = expected_num;
		self.latest_local_commitment = Some(StoredLocalCommitment {
			commitment_number: expected_num,
			snapshot: self.snapshot.clone(),
			remote_htlc_shrincs_pubkey: msg.signer_htlc_shrincs_pubkey,
			remote_funding_sig,
			musig2_funding_sigs,
			remote_htlc_sigs: verified_htlc_sigs,
			remote_emergency_htlc_sigs: verified_emergency_htlc_sigs,
		});

		if self.turn_state == PqTurnState::Revoked {
			self.turn_state = PqTurnState::HoldIdle;
		} else if self.turn_state == PqTurnState::WaitIdle {
			self.turn_state = PqTurnState::Following;
		}

		let next_commit = expected_num + 1;
		let next_htlc_shrincs_pubkey = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(next_commit, true)
			.map_err(|_| PqChannelError::SignerError)?;
		let next_nonces = if self.mode == PqChannelMode::HashstoneTree {
			Some(self.ensure_local_commit_nonces(next_commit)?)
		} else {
			None
		};
		let raa = PqRevokeAndAckMsg {
			channel_id: self.channel_id,
			revoked_commitment_number: revoked_num,
			per_commitment_secret: self.signer.per_commitment_secret(revoked_num),
			next_revocation_hash: self.signer.revocation_hash(next_commit),
			next_htlc_shrincs_pubkey,
			next_nonces,
		};
		self.cached_last_revoke_and_ack = Some(raa.clone());
		Ok(raa)
	}

	/// Verifies counterparty's `pq_revoke_and_ack`, stores the revealed revocation preimage
	/// for breach monitoring, and records the counterparty's next revocation hash, HTLC key,
	/// and MuSig2 nonces.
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
		self.last_remote_per_commitment_secret = msg.per_commitment_secret;
		if msg.revoked_commitment_number + 1 > self.next_remote_revocation_number {
			self.next_remote_revocation_number = msg.revoked_commitment_number + 1;
		}
		if let Some(revoked_snapshot) =
			self.pending_remote_snapshots.remove(&msg.revoked_commitment_number)
		{
			let remote_htlc_pk = self
				.remote_htlc_shrincs_pubkeys
				.get(&msg.revoked_commitment_number)
				.copied()
				.unwrap_or_else(|| self.remote_pubkeys.as_ref().unwrap().htlc_shrincs);
			self.revoked_remote_commitments.insert(
				msg.revoked_commitment_number,
				RevokedRemoteCommitment {
					per_commitment_secret: msg.per_commitment_secret,
					snapshot: revoked_snapshot,
					remote_htlc_shrincs_pubkey: remote_htlc_pk,
				},
			);
		}
		let next_remote = msg.revoked_commitment_number + 2;
		self.remote_revocation_hashes.insert(next_remote, msg.next_revocation_hash);
		self.remote_htlc_shrincs_pubkeys.insert(next_remote, msg.next_htlc_shrincs_pubkey);
		if self.mode == PqChannelMode::HashstoneTree {
			let nonces = msg
				.next_nonces
				.ok_or(PqChannelError::InvalidState("missing next_nonces in revoke_and_ack"))?;
			self.remote_commit_nonces.insert(next_remote, nonces);
		}
		match self.turn_state {
			PqTurnState::Signed => self.turn_state = PqTurnState::Revoked,
			PqTurnState::Answered => self.turn_state = PqTurnState::WaitIdle,
			_ => {},
		}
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
		self.local_commit_nonces.clear();
		self.remote_commit_nonces.clear();
		self.local_closing_nonce = None;
		self.remote_closing_nonces = None;
		self.local_closing_musig2_cache = None;
		self.funding_tree()
	}

	/// Generates (or returns cached) local dual-leaf MuSig2 nonces for cooperative close on
	/// [`PqChannelMode::HashstoneTree`] (`Ok(None)` for non-MuSig2 modes).
	pub fn prepare_closing_nonces(&mut self) -> Result<Option<DualLeafMusig2Nonces>, PqChannelError> {
		if self.mode != PqChannelMode::HashstoneTree {
			return Ok(None);
		}
		if let Some((_, pub_nonces)) = self.local_closing_nonce {
			return Ok(Some(pub_nonces));
		}
		let remote = self
			.remote_pubkeys
			.as_ref()
			.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
		let (handle, pub_nonces) = self
			.signer
			.create_funding_musig2_nonces(&remote.funding_secp, &remote.funding_p521)
			.map_err(|_| PqChannelError::SignerError)?;
		self.local_closing_nonce = Some((handle, pub_nonces));
		Ok(Some(pub_nonces))
	}

	/// Records the counterparty's dual-leaf MuSig2 closing nonces from `pq_shutdown`.
	pub fn receive_remote_closing_nonces(
		&mut self, nonces: DualLeafMusig2Nonces,
	) -> Result<(), PqChannelError> {
		self.remote_closing_nonces = Some(nonces);
		Ok(())
	}

	/// Signs a cooperative closing transaction for `close_attempt` (`0` = `564 B` shallow leaf,
	/// `1` = `580 B` RBF #1, etc.).
	///
	/// For [`PqChannelMode::HashstoneTree`], signs BOTH fast MuSig2 and triple-bagged emergency
	/// MuSig2 + `564 B` SHRINCS closing leaf (requires [`Self::prepare_closing_nonces`] and
	/// [`Self::receive_remote_closing_nonces`] to have completed).
	pub fn sign_closing_tx_attempt(
		&mut self, fee_satoshis: u64, close_attempt: u8, opener_spk: ScriptBuf,
		accepter_spk: ScriptBuf, force_stateless: bool,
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

		if self.mode == PqChannelMode::HashstoneTree {
			if let Some((f, a, partials, ref emerg_s)) = self.local_closing_musig2_cache {
				if f == fee_satoshis && a == close_attempt {
					return Ok(PqClosingSignedMsg {
						channel_id: self.channel_id,
						fee_satoshis,
						close_attempt,
						signature: Vec::new(),
						musig2_partials: Some(partials),
						emergency_shrincs_sig: emerg_s.clone(),
					});
				}
			}
			let emergency_leaf = funding_tree
				.emergency_leaf
				.as_ref()
				.ok_or(PqChannelError::InvalidState("missing emergency funding leaf"))?;
			let (emerg_secp, emerg_p521, emerg_shrincs) =
				Self::sighashes_for_leaf(&tx, &spent, emergency_leaf)?;
			let (local_handle, _) = self
				.local_closing_nonce
				.ok_or(PqChannelError::InvalidState("missing local closing MuSig2 nonces"))?;
			let remote_nonces = self
				.remote_closing_nonces
				.ok_or(PqChannelError::InvalidState("missing remote closing MuSig2 nonces"))?;
			let remote = self
				.remote_pubkeys
				.as_ref()
				.ok_or(PqChannelError::InvalidState("remote pubkeys unset"))?;
			let partials = self
				.signer
				.sign_funding_musig2_partials(
					local_handle,
					&remote.funding_secp,
					&remote.funding_p521,
					&remote_nonces,
					&sh_secp,
					&sh_p521,
					&emerg_secp,
					&emerg_p521,
				)
				.map_err(|_| PqChannelError::SignerError)?;
			let emerg_shrincs_sig = self
				.signer
				.sign_closing_funding_shrincs(close_attempt, &emerg_shrincs, force_stateless)
				.map_err(|_| PqChannelError::SignerError)?;
			self.local_closing_musig2_cache =
				Some((fee_satoshis, close_attempt, partials, emerg_shrincs_sig.clone()));
			return Ok(PqClosingSignedMsg {
				channel_id: self.channel_id,
				fee_satoshis,
				close_attempt,
				signature: Vec::new(),
				musig2_partials: Some(partials),
				emergency_shrincs_sig: emerg_shrincs_sig,
			});
		}

		let sig = self
			.signer
			.sign_funding_p2mr_input(
				PqFundingLeafKind::Closing(close_attempt),
				&sh_secp,
				&sh_p521,
				&sh_shrincs,
				force_stateless,
			)
			.map_err(|_| PqChannelError::SignerError)?;
		Ok(PqClosingSignedMsg {
			channel_id: self.channel_id,
			fee_satoshis,
			close_attempt,
			signature: sig.to_wire_bytes(),
			musig2_partials: None,
			emergency_shrincs_sig: Vec::new(),
		})
	}

	/// Signs cooperative closing transaction attempt 0 (`564 B` shallow closing leaf).
	pub fn sign_closing_tx(
		&mut self, fee_satoshis: u64, opener_spk: ScriptBuf, accepter_spk: ScriptBuf,
	) -> Result<PqClosingSignedMsg, PqChannelError> {
		self.sign_closing_tx_attempt(fee_satoshis, 0, opener_spk, accepter_spk, false)
	}

	/// Signs cooperative closing transaction attempt 0 for the triple-bagged quantum-emergency
	/// leaf of a [`PqChannelMode::HashstoneTree`] channel (carries both MuSig2 partials and
	/// the `564 B` unbalanced closing SHRINCS signature).
	pub fn sign_emergency_closing_tx(
		&mut self, fee_satoshis: u64, opener_spk: ScriptBuf, accepter_spk: ScriptBuf,
		force_stateless: bool,
	) -> Result<PqClosingSignedMsg, PqChannelError> {
		if self.mode != PqChannelMode::HashstoneTree {
			return Err(PqChannelError::InvalidChannelType);
		}
		self.sign_closing_tx_attempt(fee_satoshis, 0, opener_spk, accepter_spk, force_stateless)
	}

	/// Verifies counterparty's `pq_closing_signed`, signs locally, and returns the fully
	/// witnessed cooperative closing transaction.
	pub fn finalize_closing_tx(
		&mut self, opener_spk: ScriptBuf, accepter_spk: ScriptBuf, remote_msg: &PqClosingSignedMsg,
	) -> Result<Transaction, PqChannelError> {
		self.finalize_closing_tx_with_options(opener_spk, accepter_spk, remote_msg, None, false)
	}

	/// Variant of [`Self::finalize_closing_tx`] reusing a previously computed `local_sig`
	/// (for single-leaf modes) and supporting `use_emergency_pq` on [`PqChannelMode::HashstoneTree`].
	pub fn finalize_closing_tx_with_options(
		&mut self, opener_spk: ScriptBuf, accepter_spk: ScriptBuf, remote_msg: &PqClosingSignedMsg,
		local_sig_override: Option<&PqSignature>, use_emergency_pq: bool,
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
			opener_spk.clone(),
			accepter_sat,
			accepter_spk.clone(),
			dust,
		);
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];

		if self.mode == PqChannelMode::HashstoneTree {
			let remote_partials = remote_msg
				.musig2_partials
				.ok_or(PqChannelError::InvalidSignature("missing closing MuSig2 partials"))?;
			let emergency_leaf = funding_tree
				.emergency_leaf
				.as_ref()
				.ok_or(PqChannelError::InvalidState("missing emergency funding leaf"))?;
			let (fast_secp, fast_p521, _) =
				Self::sighashes_for_leaf(&tx, &spent, &funding_tree.pqc_leaf)?;
			let (emerg_secp, emerg_p521, emerg_shrincs) =
				Self::sighashes_for_leaf(&tx, &spent, emergency_leaf)?;

			// Ensure local partials + SHRINCS sig exist (reuses cache if already signed).
			let _ = self.sign_closing_tx_attempt(
				remote_msg.fee_satoshis,
				remote_msg.close_attempt,
				opener_spk,
				accepter_spk,
				false,
			)?;
			let (_, _, local_partials, local_emerg_shrincs) = self
				.local_closing_musig2_cache
				.clone()
				.ok_or(PqChannelError::InvalidState("missing local closing partials"))?;
			let (_, local_pub_nonces) = self
				.local_closing_nonce
				.ok_or(PqChannelError::InvalidState("missing local closing nonces"))?;
			let remote_pub_nonces = self
				.remote_closing_nonces
				.ok_or(PqChannelError::InvalidState("missing remote closing nonces"))?;
			let local = self.signer.pubkeys();
			let remote = self.remote_pubkeys.as_ref().unwrap();

			if use_emergency_pq {
				if !verify_shrincs_signature(
					&remote.funding_shrincs,
					&emerg_shrincs,
					&remote_msg.emergency_shrincs_sig,
				) {
					return Err(PqChannelError::InvalidSignature(
						"bad emergency closing SHRINCS signature",
					));
				}
				let (agg_secp, agg_p521) = combine_dual_ecc_musig2_partials(
					&local.funding_secp,
					&remote.funding_secp,
					&local.funding_p521,
					&remote.funding_p521,
					&local_pub_nonces.emergency,
					&remote_pub_nonces.emergency,
					&emerg_secp,
					&emerg_p521,
					&local_partials.emergency,
					&remote_partials.emergency,
				)
				.map_err(|_| {
					PqChannelError::InvalidSignature("bad emergency closing MuSig2 partials")
				})?;
				let (s1, s2) = if funding_tree.local_first {
					(local_emerg_shrincs.as_slice(), remote_msg.emergency_shrincs_sig.as_slice())
				} else {
					(remote_msg.emergency_shrincs_sig.as_slice(), local_emerg_shrincs.as_slice())
				};
				tx.input[0].witness =
					build_witness_funding_musig2_triple(emergency_leaf, &agg_secp, &agg_p521, s1, s2);
			} else {
				let (agg_secp, agg_p521) = combine_dual_ecc_musig2_partials(
					&local.funding_secp,
					&remote.funding_secp,
					&local.funding_p521,
					&remote.funding_p521,
					&local_pub_nonces.fast,
					&remote_pub_nonces.fast,
					&fast_secp,
					&fast_p521,
					&local_partials.fast,
					&remote_partials.fast,
				)
				.map_err(|_| PqChannelError::InvalidSignature("bad fast closing MuSig2 partials"))?;
				tx.input[0].witness =
					build_witness_funding_musig2_fast(&funding_tree.pqc_leaf, &agg_secp, &agg_p521);
			}
			self.phase = PqChannelPhase::Closed;
			return Ok(tx);
		}

		let remote_sig = PqSignature::from_wire_bytes(self.mode, &remote_msg.signature, false)
			.map_err(PqChannelError::InvalidSignature)?;
		let active_leaf = &funding_tree.pqc_leaf;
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
		let local_sig = match local_sig_override {
			Some(sig) => sig.clone(),
			None => self
				.signer
				.sign_funding_p2mr_input(
					PqFundingLeafKind::Closing(remote_msg.close_attempt),
					&sh_secp,
					&sh_p521,
					&sh_shrincs,
					false,
				)
				.map_err(|_| PqChannelError::SignerError)?,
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

	/// Variant of [`Self::finalize_closing_tx`] reusing a previously computed `local_sig`.
	pub fn finalize_closing_tx_with_local_sig(
		&mut self, opener_spk: ScriptBuf, accepter_spk: ScriptBuf, remote_msg: &PqClosingSignedMsg,
		local_sig_override: Option<&PqSignature>,
	) -> Result<Transaction, PqChannelError> {
		self.finalize_closing_tx_with_options(
			opener_spk,
			accepter_spk,
			remote_msg,
			local_sig_override,
			false,
		)
	}

	/// Signs our latest stored TRUC v3 local commitment for unilateral force close via the
	/// normal leaf (delegates to [`Self::build_holder_force_close_with_emergency`] with
	/// `use_emergency_pq = false`).
	pub fn build_holder_force_close(
		&mut self, destination_spk: ScriptBuf, preimages: &HashMap<PaymentHash, PaymentPreimage>,
		claim_fee_sat: u64, force_stateless: bool,
	) -> Result<HolderForceCloseBundle, PqChannelError> {
		self.build_holder_force_close_with_emergency(
			destination_spk,
			preimages,
			claim_fee_sat,
			force_stateless,
			false,
		)
	}

	/// Signs our latest stored TRUC v3 local commitment for unilateral force close, selecting
	/// either the fast ECC leaf (`use_emergency_pq = false`) or the triple-bagged PQ emergency
	/// leaf (`use_emergency_pq = true`, always ready on [`PqChannelMode::HashstoneTree`] because
	/// every commitment update dual-signs both leaves!).
	pub fn build_holder_force_close_with_emergency(
		&mut self, destination_spk: ScriptBuf, preimages: &HashMap<PaymentHash, PaymentPreimage>,
		claim_fee_sat: u64, force_stateless: bool, use_emergency_pq: bool,
	) -> Result<HolderForceCloseBundle, PqChannelError> {
		let stored = self
			.latest_local_commitment
			.clone()
			.ok_or(PqChannelError::InvalidState("no stored local commitment"))?;
		let rev_hash = self.signer.revocation_hash(stored.commitment_number);
		let local_htlc_pk = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(stored.commitment_number, true)
			.map_err(|_| PqChannelError::SignerError)?;
		let mut built = self.build_commitment_for(
			true,
			stored.commitment_number,
			&stored.snapshot,
			rev_hash,
			&local_htlc_pk,
			&stored.remote_htlc_shrincs_pubkey,
		)?;
		let funding_tree = self.funding_tree()?;
		let spent = [self.funding_txout()?];

		if self.mode == PqChannelMode::HashstoneTree {
			let musig = stored
				.musig2_funding_sigs
				.as_ref()
				.ok_or(PqChannelError::InvalidState("missing stored MuSig2 funding sigs"))?;
			if use_emergency_pq {
				let emergency_leaf = funding_tree
					.emergency_leaf
					.as_ref()
					.ok_or(PqChannelError::InvalidState("missing emergency funding leaf"))?;
				let (_, _, emerg_shrincs) =
					Self::sighashes_for_leaf(&built.tx, &spent, emergency_leaf)?;
				let local_shrincs = self
					.signer
					.sign_force_close_funding_shrincs(&emerg_shrincs, force_stateless)
					.map_err(|_| PqChannelError::SignerError)?;
				let (s1, s2) = if funding_tree.local_first {
					(local_shrincs.as_slice(), musig.remote_emergency_shrincs_sig.as_slice())
				} else {
					(musig.remote_emergency_shrincs_sig.as_slice(), local_shrincs.as_slice())
				};
				built.tx.input[0].witness = build_witness_funding_musig2_triple(
					emergency_leaf,
					&musig.emergency_secp_sig,
					&musig.emergency_p521_sig,
					s1,
					s2,
				);
			} else {
				built.tx.input[0].witness = build_witness_funding_musig2_fast(
					&funding_tree.pqc_leaf,
					&musig.fast_secp_sig,
					&musig.fast_p521_sig,
				);
			}
		} else {
			let remote_funding_sig = stored
				.remote_funding_sig
				.as_ref()
				.ok_or(PqChannelError::InvalidState("missing remote funding sig"))?;
			let (sh_secp, sh_p521, sh_shrincs) =
				Self::sighashes_for_leaf(&built.tx, &spent, &funding_tree.pqc_leaf)?;
			let local_sig = self
				.signer
				.sign_funding_p2mr_input(
					PqFundingLeafKind::ForceClose,
					&sh_secp,
					&sh_p521,
					&sh_shrincs,
					force_stateless,
				)
				.map_err(|_| PqChannelError::SignerError)?;
			let (sig1, sig2) = if funding_tree.local_first {
				(&local_sig, remote_funding_sig)
			} else {
				(remote_funding_sig, &local_sig)
			};
			built.tx.input[0].witness = build_witness_2of2(&funding_tree.pqc_leaf, sig1, sig2, &[])
				.map_err(PqChannelError::InvalidSignature)?;
		}

		let commit_txid = built.tx.compute_txid();
		let to_local_spk = self.to_local_spk_for(true, rev_hash)?;
		let mut p2a_anchor: Option<OutPoint> = None;
		let mut to_local_claim_tx: Option<Transaction> = None;
		let mut htlc_txs: Vec<Transaction> = Vec::new();
		let mut htlc_slot: u8 = 0;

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
						let leaf = if use_emergency_pq && self.mode == PqChannelMode::HashstoneTree {
							tree.delayed_emergency_leaf.as_ref().unwrap_or(&tree.delayed_leaf)
						} else {
							&tree.delayed_leaf
						};
						let (c_secp, c_p521, c_shrincs) =
							Self::sighashes_for_leaf(&claim, &c_spent, leaf)?;
						let c_sig = if use_emergency_pq && self.mode == PqChannelMode::HashstoneTree
						{
							self.signer
								.sign_p2mr_emergency_input(
									PqRole::DelayedPayment,
									&c_secp,
									&c_p521,
									&c_shrincs,
									force_stateless,
								)
								.map_err(|_| PqChannelError::SignerError)?
						} else {
							self.signer
								.sign_p2mr_input(
									PqRole::DelayedPayment,
									&c_secp,
									&c_p521,
									&c_shrincs,
									force_stateless,
								)
								.map_err(|_| PqChannelError::SignerError)?
						};
						claim.input[0].witness = build_witness_1of1(leaf, &c_sig, &[]);
						to_local_claim_tx = Some(claim);
					}
				},
				PqCommitmentOutputKind::Htlc { htlc, tree } => {
					let slot = htlc_slot;
					htlc_slot = htlc_slot.saturating_add(1);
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
						let use_emerg_htlc =
							use_emergency_pq && self.mode == PqChannelMode::HashstoneTree;
						let remote_htlc_sig = if use_emerg_htlc {
							stored.remote_emergency_htlc_sigs.get(&h_id)
						} else {
							stored.remote_htlc_sigs.get(&h_id)
						};
						if let Some(remote_htlc_sig) = remote_htlc_sig {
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
							let leaf = if use_emerg_htlc {
								if htlc.offered {
									tree.emergency_timeout_leaf.as_ref().unwrap_or(&tree.timeout_leaf)
								} else {
									tree.emergency_success_leaf.as_ref().unwrap_or(&tree.success_leaf)
								}
							} else if htlc.offered {
								&tree.timeout_leaf
							} else {
								&tree.success_leaf
							};
							let h_spent = [built.tx.output[vout].clone()];
							let (h_secp, h_p521, h_shrincs) =
								Self::sighashes_for_leaf(&htx, &h_spent, leaf)?;
							let local_htlc_sig = self
								.signer
								.sign_per_commitment_htlc_input(
									stored.commitment_number,
									true,
									slot,
									use_emerg_htlc,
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
	/// our funding outpoint (delegates to [`Self::handle_counterparty_commitment_with_emergency`]
	/// with `use_emergency_pq = false`).
	pub fn handle_counterparty_commitment(
		&self, observed_tx: &Transaction, destination_spk: ScriptBuf,
		preimages: &HashMap<PaymentHash, PaymentPreimage>, claim_fee_sat: u64,
		force_stateless: bool,
	) -> Result<CounterpartyCloseOutcome, PqChannelError> {
		self.handle_counterparty_commitment_with_emergency(
			observed_tx,
			destination_spk,
			preimages,
			claim_fee_sat,
			force_stateless,
			false,
		)
	}

	/// On-chain monitor handler supporting triple-bagged quantum-emergency sweeps on
	/// [`PqChannelMode::HashstoneTree`] when `use_emergency_pq = true`.
	pub fn handle_counterparty_commitment_with_emergency(
		&self, observed_tx: &Transaction, destination_spk: ScriptBuf,
		preimages: &HashMap<PaymentHash, PaymentPreimage>, claim_fee_sat: u64,
		force_stateless: bool, use_emergency_pq: bool,
	) -> Result<CounterpartyCloseOutcome, PqChannelError> {
		let funding_outpoint =
			self.funding_outpoint.ok_or(PqChannelError::InvalidState("funding outpoint unset"))?;
		if observed_tx.input.len() != 1 || observed_tx.input[0].previous_output != funding_outpoint
		{
			return Err(PqChannelError::UnknownCommitment);
		}
		let commit_num = self.decode_commitment_number(observed_tx)?;
		let commit_txid = observed_tx.compute_txid();
		let use_emerg = use_emergency_pq && self.mode == PqChannelMode::HashstoneTree;
		let our_remote_htlc_pk = self
			.signer
			.per_commitment_htlc_shrincs_pubkey(commit_num, false)
			.map_err(|_| PqChannelError::SignerError)?;

		// Check whether this commitment number was revoked (BREACH!).
		if let Some(revoked) = self.revoked_remote_commitments.get(&commit_num) {
			let rev_hash = revocation_hash_from_secret(&revoked.per_commitment_secret);
			let rebuilt = self.build_commitment_for(
				false,
				commit_num,
				&revoked.snapshot,
				rev_hash,
				&revoked.remote_htlc_shrincs_pubkey,
				&our_remote_htlc_pk,
			)?;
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
								let leaf = if use_emerg {
									tree.revoke_emergency_leaf.as_ref().unwrap_or(&tree.revoke_leaf)
								} else {
									&tree.revoke_leaf
								};
								let (sh_secp, sh_p521, sh_shrincs) =
									Self::sighashes_for_leaf(&penalty, &spent, leaf)?;
								let sig = if use_emerg {
									self.signer
										.sign_p2mr_emergency_input(
											PqRole::Revocation,
											&sh_secp,
											&sh_p521,
											&sh_shrincs,
											force_stateless,
										)
										.map_err(|_| PqChannelError::SignerError)?
								} else {
									self.signer
										.sign_p2mr_input(
											PqRole::Revocation,
											&sh_secp,
											&sh_p521,
											&sh_shrincs,
											force_stateless,
										)
										.map_err(|_| PqChannelError::SignerError)?
								};
								penalty.input[0].witness = build_witness_1of1(
									leaf,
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
								let leaf = if use_emerg {
									tree.emergency_revoke_leaf.as_ref().unwrap_or(&tree.revoke_leaf)
								} else {
									&tree.revoke_leaf
								};
								let (sh_secp, sh_p521, sh_shrincs) =
									Self::sighashes_for_leaf(&penalty, &spent, leaf)?;
								let sig = if use_emerg {
									self.signer
										.sign_p2mr_emergency_input(
											PqRole::Revocation,
											&sh_secp,
											&sh_p521,
											&sh_shrincs,
											force_stateless,
										)
										.map_err(|_| PqChannelError::SignerError)?
								} else {
									self.signer
										.sign_p2mr_input(
											PqRole::Revocation,
											&sh_secp,
											&sh_p521,
											&sh_shrincs,
											force_stateless,
										)
										.map_err(|_| PqChannelError::SignerError)?
								};
								penalty.input[0].witness = build_witness_1of1(
									leaf,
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
		let remote_htlc_pk = self
			.remote_htlc_shrincs_pubkeys
			.get(&commit_num)
			.copied()
			.unwrap_or_else(|| self.remote_pubkeys.as_ref().unwrap().htlc_shrincs);
		let rebuilt = self.build_commitment_for(
			false,
			commit_num,
			snap,
			rev_hash,
			&remote_htlc_pk,
			&our_remote_htlc_pk,
		)?;
		let mut to_remote_tx = None;
		let mut htlc_claim_txs = Vec::new();
		let mut p2a_anchor = None;
		let mut htlc_slot: u8 = 0;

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
							let leaf = if use_emerg {
								tree.emergency_leaf.as_ref().unwrap_or(&tree.pqc_leaf)
							} else {
								&tree.pqc_leaf
							};
							let (sh_secp, sh_p521, sh_shrincs) =
								Self::sighashes_for_leaf(&claim, &spent, leaf)?;
							let sig = if use_emerg {
								self.signer
									.sign_p2mr_emergency_input(
										PqRole::Payment,
										&sh_secp,
										&sh_p521,
										&sh_shrincs,
										force_stateless,
									)
									.map_err(|_| PqChannelError::SignerError)?
							} else {
								self.signer
									.sign_p2mr_input(
										PqRole::Payment,
										&sh_secp,
										&sh_p521,
										&sh_shrincs,
										force_stateless,
									)
									.map_err(|_| PqChannelError::SignerError)?
							};
							claim.input[0].witness = build_witness_1of1(leaf, &sig, &[]);
							to_remote_tx = Some(claim);
						}
					}
				},
				PqCommitmentOutputKind::Htlc { htlc, tree } => {
					let slot = htlc_slot;
					htlc_slot = htlc_slot.saturating_add(1);
					let Some(tx_out) = observed_tx.output.get(vout) else { continue };
					if tx_out.script_pubkey != tree.tree.script_pubkey
						|| out.amount_sat <= claim_fee_sat + self.local_dust_limit_sat
					{
						continue;
					}
					// Odd leaf `2 * slot + 1` is dedicated to direct 1-of-1 HTLC claims on peer commit.
					let direct_leaf_idx = slot.saturating_mul(2).saturating_add(1);
					if htlc.offered {
						let Some(preimage) = preimages.get(&htlc.payment_hash) else { continue };
						let mut claim = build_p2mr_claim_transaction(
							OutPoint { txid: commit_txid, vout: vout as u32 },
							Sequence::ENABLE_RBF_NO_LOCKTIME,
							LockTime::ZERO,
							out.amount_sat - claim_fee_sat,
							destination_spk.clone(),
						);
						let spent = [tx_out.clone()];
						let leaf = if use_emerg {
							tree.emergency_success_leaf.as_ref().unwrap_or(&tree.success_leaf)
						} else {
							&tree.success_leaf
						};
						let (sh_secp, sh_p521, sh_shrincs) =
							Self::sighashes_for_leaf(&claim, &spent, leaf)?;
						let sig = self
							.signer
							.sign_per_commitment_htlc_input(
								commit_num,
								false,
								direct_leaf_idx,
								use_emerg,
								&sh_secp,
								&sh_p521,
								&sh_shrincs,
								force_stateless,
							)
							.map_err(|_| PqChannelError::SignerError)?;
						claim.input[0].witness =
							build_witness_1of1(leaf, &sig, &[&preimage.0[..]]);
						htlc_claim_txs.push(claim);
					} else {
						let mut claim = build_p2mr_claim_transaction(
							OutPoint { txid: commit_txid, vout: vout as u32 },
							Sequence::ENABLE_RBF_NO_LOCKTIME,
							LockTime::from_consensus(htlc.cltv_expiry),
							out.amount_sat - claim_fee_sat,
							destination_spk.clone(),
						);
						let spent = [tx_out.clone()];
						let leaf = if use_emerg {
							tree.emergency_timeout_leaf.as_ref().unwrap_or(&tree.timeout_leaf)
						} else {
							&tree.timeout_leaf
						};
						let (sh_secp, sh_p521, sh_shrincs) =
							Self::sighashes_for_leaf(&claim, &spent, leaf)?;
						let sig = self
							.signer
							.sign_per_commitment_htlc_input(
								commit_num,
								false,
								direct_leaf_idx,
								use_emerg,
								&sh_secp,
								&sh_p521,
								&sh_shrincs,
								force_stateless,
							)
							.map_err(|_| PqChannelError::SignerError)?;
						claim.input[0].witness = build_witness_1of1(leaf, &sig, &[]);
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

/// Factory producing a [`PqChannelSigner`] for each newly initiated or accepted PQ channel.
///
/// Local wallets (such as `ldk-node`) implement this with `InMemoryPqChannelSigner` backed by a
/// durable `ShrincsCounterStore`; remote-signer nodes (such as `zeus-vls` / `zln`) implement this
/// with `VlsPqChannelSigner` delegating `SetupPqChannel` (`30015`) and signing RPCs to VLS.
pub trait PqChannelSignerFactory: Send + Sync {
	/// Concrete per-channel PQ signer type.
	type Signer: PqChannelSigner + Send + Sync;

	/// Creates and initializes a PQ signer for `(counterparty_node_id, channel_id, mode)`.
	fn create_signer(
		&self, counterparty_node_id: PublicKey, channel_id: ChannelId, mode: PqChannelMode,
	) -> Result<Self::Signer, PqChannelError>;
}

/// Configuration for [`PqChannelManager`].
#[derive(Clone, Debug)]
pub struct PqChannelManagerConfig {
	/// Local node public key used for deterministic lesser-node-id initial turn tiebreaking.
	/// When `None`, falls back to canonical `funding_secp` lexicographic ordering.
	pub our_node_id: Option<PublicKey>,
	/// Default channel crypto policy used for outbound opens when no override is provided.
	pub default_policy: ChannelCryptoPolicy,
	/// Local dust limit advertised in `pq_open_channel` / `pq_accept_channel`.
	pub dust_limit_satoshis: u64,
	/// CSV delay imposed on the counterparty's `to_local` output.
	pub to_self_delay: u16,
	/// Maximum concurrent HTLCs accepted per direction (clamped to the mode wire cap).
	pub max_accepted_htlcs: u16,
	/// When true, inbound `pq_open_channel` requests meeting `min_funding_satoshis` are accepted
	/// automatically; when false, [`PqChannelEvent::OpenChannelRequest`] is emitted for manual
	/// approval via [`PqChannelManager::accept_inbound_channel`].
	pub auto_accept_inbound: bool,
	/// Minimum channel funding capacity accepted for inbound opens.
	pub min_funding_satoshis: u64,
	/// Optional default cooperative-close destination script used when responding automatically to
	/// a peer's `pq_shutdown`.
	pub default_closing_script: Option<ScriptBuf>,
}

impl Default for PqChannelManagerConfig {
	fn default() -> Self {
		Self {
			our_node_id: None,
			default_policy: ChannelCryptoPolicy::HashstonePreferred {
				preferred: ChannelCryptoType::P2mrHashstoneTree,
				allow_fallback_tiers: true,
				allow_classical_fallback: false,
			},
			dust_limit_satoshis: 546,
			to_self_delay: 144,
			max_accepted_htlcs: PQ_MAX_WIRE_HTLCS,
			auto_accept_inbound: true,
			min_funding_satoshis: 1_000,
			default_closing_script: None,
		}
	}
}

/// Summary snapshot of a managed PQ channel returned by [`PqChannelManager::list_channels`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqChannelDetails {
	/// Channel identifier.
	pub channel_id: ChannelId,
	/// Connected counterparty node public key.
	pub counterparty_node_id: PublicKey,
	/// Negotiated post-quantum channel crypto type.
	pub channel_crypto_type: ChannelCryptoType,
	/// Current lifecycle phase.
	pub phase: PqChannelPhase,
	/// True if this node opened the channel.
	pub is_opener: bool,
	/// Channel funding capacity in satoshis.
	pub funding_satoshis: u64,
	/// Funding transaction outpoint once generated.
	pub funding_outpoint: Option<OutPoint>,
	/// Local balance in millisatoshis.
	pub local_balance_msat: u64,
	/// Remote balance in millisatoshis.
	pub remote_balance_msat: u64,
	/// Number of currently in-flight HTLCs.
	pub active_htlcs: usize,
	/// Active funding key rotation generation (`0` initially, incremented per splice).
	pub funding_gen: u32,
	/// Remaining compact stateful SHRINCS signatures on the active funding key (`None` if
	/// stateless-only mode or operating in stateless fallback).
	pub shrincs_funding_remaining: Option<u64>,
}

/// Asynchronous events emitted by [`PqChannelManager`] for the host node / wallet / LSP to act on.
#[derive(Clone, Debug)]
pub enum PqChannelEvent {
	/// An inbound `pq_open_channel` arrived when `auto_accept_inbound` is false.
	OpenChannelRequest {
		/// Peer proposing the PQ channel.
		counterparty_node_id: PublicKey,
		/// Proposed channel identifier.
		channel_id: ChannelId,
		/// Requested PQ channel type features.
		channel_type: ChannelTypeFeatures,
		/// Funding capacity in satoshis.
		funding_satoshis: u64,
		/// Initial push amount in millisatoshis.
		push_msat: u64,
	},
	/// Opener received `pq_accept_channel`; the host wallet must fund `output_script` (BIP 360
	/// witness v2 P2MR `OP_2 <32B>`) with `channel_value_satoshis` and call
	/// [`PqChannelManager::funding_transaction_generated`].
	FundingGenerationReady {
		/// Counterparty node public key.
		counterparty_node_id: PublicKey,
		/// Channel identifier.
		channel_id: ChannelId,
		/// Required funding output value in satoshis.
		channel_value_satoshis: u64,
		/// 34-byte BIP 360 witness v2 P2MR `OP_2 <32B>` funding scriptPubKey.
		output_script: ScriptBuf,
		/// Negotiated PQ channel type.
		channel_type: ChannelTypeFeatures,
	},
	/// Both peers exchanged `pq_channel_ready` and the channel is active (`Normal`).
	ChannelReady {
		/// Counterparty node public key.
		counterparty_node_id: PublicKey,
		/// Channel identifier.
		channel_id: ChannelId,
		/// Confirmed funding outpoint.
		funding_outpoint: OutPoint,
		/// Negotiated PQ channel type.
		channel_type: ChannelTypeFeatures,
	},
	/// An inbound HTLC arrived over `pq_update_add_htlc`, optionally carrying an ML-KEM-768
	/// `PqOnionPacket` payload.
	HtlcReceived {
		/// Counterparty node public key.
		counterparty_node_id: PublicKey,
		/// Channel identifier.
		channel_id: ChannelId,
		/// Assigned HTLC identifier.
		htlc_id: u64,
		/// Amount in millisatoshis.
		amount_msat: u64,
		/// SHA-256 payment hash.
		payment_hash: PaymentHash,
		/// CLTV expiry block height.
		cltv_expiry: u32,
		/// Optional serialized `PqOnionPacket`.
		pq_onion_bytes: Vec<u8>,
	},
	/// Counterparty settled one of our outbound HTLCs with `payment_preimage`.
	HtlcFulfilled {
		/// Counterparty node public key.
		counterparty_node_id: PublicKey,
		/// Channel identifier.
		channel_id: ChannelId,
		/// Settled HTLC identifier.
		htlc_id: u64,
		/// Revealed SHA-256 payment preimage.
		payment_preimage: PaymentPreimage,
	},
	/// Counterparty failed one of our outbound HTLCs.
	HtlcFailed {
		/// Counterparty node public key.
		counterparty_node_id: PublicKey,
		/// Channel identifier.
		channel_id: ChannelId,
		/// Failed HTLC identifier.
		htlc_id: u64,
		/// Failure reason bytes.
		reason: Vec<u8>,
	},
	/// Cooperative close succeeded; the fully witnessed P2MR closing transaction is ready to
	/// broadcast on Bitcoin.
	ClosingTxReadyToBroadcast {
		/// Counterparty node public key.
		counterparty_node_id: PublicKey,
		/// Channel identifier.
		channel_id: ChannelId,
		/// Fully witnessed cooperative closing transaction.
		closing_tx: Transaction,
		/// True when spent via the SHRINCS quantum-emergency leaf on `HashstoneTree`.
		emergency_shrincs_leaf: bool,
	},
	/// Splice negotiation completed `pq_splice_ack` and is ready to sign and lock.
	SpliceReadyToSign {
		/// Counterparty node public key.
		counterparty_node_id: PublicKey,
		/// Channel identifier.
		channel_id: ChannelId,
		/// Target funding generation (`funding_gen + 1`).
		new_funding_gen: u32,
		/// New 34-byte BIP 360 witness v2 P2MR `OP_2 <32B>` funding scriptPubKey.
		new_funding_script: ScriptBuf,
	},
	/// Splice transaction was co-signed and locked to `new_funding_outpoint`.
	SpliceTxReadyToBroadcast {
		/// Counterparty node public key.
		counterparty_node_id: PublicKey,
		/// Channel identifier.
		channel_id: ChannelId,
		/// New active funding generation.
		new_funding_gen: u32,
		/// New funding outpoint (`vout = 0` on `splice_tx`).
		new_funding_outpoint: OutPoint,
		/// Co-signed splice transaction (input 0 witnessed with old P2MR funding tree).
		splice_tx: Transaction,
	},
}

#[derive(Clone, Debug)]
enum QueuedPqUpdate {
	AddHtlc {
		expected_htlc_id: u64,
		amount_msat: u64,
		payment_hash: PaymentHash,
		cltv_expiry: u32,
		pq_onion_bytes: Vec<u8>,
	},
	FulfillHtlc {
		htlc_id: u64,
		payment_preimage: PaymentPreimage,
	},
	FailHtlc {
		htlc_id: u64,
		reason: Vec<u8>,
	},
}

struct ManagedPqChannel<S: PqChannelSigner> {
	counterparty_node_id: PublicKey,
	state: PqChannelState<S>,
	local_ready_sent: bool,
	remote_ready_received: bool,
	awaiting_counter_commit: bool,
	queued_updates: Vec<QueuedPqUpdate>,
	next_queued_local_htlc_id: u64,
	turn_requested_sent: bool,
	local_closing_spk: Option<ScriptBuf>,
	remote_closing_spk: Option<ScriptBuf>,
	closing_fee_sat: Option<u64>,
	closing_emergency: bool,
	local_closing_sig: Option<PqSignature>,
	local_closing_sent: bool,
	pending_remote_closing_sig: Option<PqClosingSignedMsg>,
	pending_remote_splice_locked: Option<PqSpliceLockedMsg>,
}

struct PqChannelManagerInner<S: PqChannelSigner> {
	config: PqChannelManagerConfig,
	connected_peers: HashMap<PublicKey, InitFeatures>,
	channels: HashMap<ChannelId, ManagedPqChannel<S>>,
	pending_inbound_opens: HashMap<ChannelId, (PublicKey, PqOpenChannelMsg)>,
	pending_messages: Vec<(PublicKey, PqWireMessage)>,
	pending_events: Vec<PqChannelEvent>,
}

/// Live BOLT 1 custom-message protocol driver (`33001..=33029`) orchestrating Hashcover /
/// Hashstone P2MR + TRUC v3 channels directly over [`crate::ln::peer_handler::PeerManager`].
///
/// Composes cleanly alongside `LiquidityManager` via
/// [`crate::ln::peer_handler::CompositeCustomMessageHandler`] and
/// [`crate::ln::peer_handler::OptionalCustomMessageHandler`].
pub struct PqChannelManager<F: PqChannelSignerFactory> {
	signer_factory: F,
	inner: Mutex<PqChannelManagerInner<F::Signer>>,
}

impl<F: PqChannelSignerFactory> PqChannelManager<F> {
	/// Constructs a new [`PqChannelManager`] with the given configuration and signer factory.
	pub fn new(config: PqChannelManagerConfig, signer_factory: F) -> Self {
		Self {
			signer_factory,
			inner: Mutex::new(PqChannelManagerInner {
				config,
				connected_peers: new_hash_map(),
				channels: new_hash_map(),
				pending_inbound_opens: new_hash_map(),
				pending_messages: Vec::new(),
				pending_events: Vec::new(),
			}),
		}
	}

	/// Returns the PQ channel [`InitFeatures`] advertised by this manager.
	pub fn advertised_init_features(&self) -> InitFeatures {
		let mut f = InitFeatures::empty();
		let policy = self.inner.lock().unwrap().config.default_policy;
		if !matches!(policy, ChannelCryptoPolicy::ClassicalOnly) {
			f.set_p2mr_hashcover_hybrid_optional();
			f.set_p2mr_hashcover_shrincs_optional();
			f.set_p2mr_hashstone_triple_optional();
			f.set_p2mr_hashstone_p521_shrincs_optional();
			f.set_p2mr_hashstone_ecc_p521_optional();
			f.set_p2mr_hashstone_p521_optional();
			f.set_p2mr_hashstone_tree_optional();
			f.set_anchor_zero_fee_commitments_optional();
		}
		f
	}

	/// Updates the default cooperative-close destination script used when responding to a peer's
	/// `pq_shutdown` request.
	pub fn set_default_closing_script(&self, script: Option<ScriptBuf>) {
		self.inner.lock().unwrap().config.default_closing_script = script;
	}

	/// Returns the `InitFeatures` received from a currently connected peer, if known.
	pub fn peer_init_features(&self, peer_node_id: &PublicKey) -> Option<InitFeatures> {
		self.inner.lock().unwrap().connected_peers.get(peer_node_id).cloned()
	}

	/// Drains all pending [`PqChannelEvent`]s emitted by protocol transitions.
	pub fn get_and_clear_pending_events(&self) -> Vec<PqChannelEvent> {
		let mut inner = self.inner.lock().unwrap();
		core::mem::take(&mut inner.pending_events)
	}

	/// Returns summary details for all tracked PQ channels.
	pub fn list_channels(&self) -> Vec<PqChannelDetails> {
		let inner = self.inner.lock().unwrap();
		inner
			.channels
			.values()
			.map(|entry| {
				let s = &entry.state;
				let (local_balance_msat, remote_balance_msat) = if s.is_opener {
					(s.snapshot.opener_msat, s.snapshot.accepter_msat)
				} else {
					(s.snapshot.accepter_msat, s.snapshot.opener_msat)
				};
				PqChannelDetails {
					channel_id: s.channel_id,
					counterparty_node_id: entry.counterparty_node_id,
					channel_crypto_type: s.channel_crypto_type(),
					phase: s.phase,
					is_opener: s.is_opener,
					funding_satoshis: s.funding_satoshis,
					funding_outpoint: s.funding_outpoint,
					local_balance_msat,
					remote_balance_msat,
					active_htlcs: s.snapshot.htlcs.len(),
					funding_gen: s.funding_gen(),
					shrincs_funding_remaining: s.shrincs_funding_remaining(),
				}
			})
			.collect()
	}

	/// Initiates an outbound PQ channel to a connected peer and queues `pq_open_channel` (`33001`).
	pub fn initiate_channel(
		&self, counterparty_node_id: PublicKey, channel_id: ChannelId, funding_satoshis: u64,
		push_msat: u64, policy_override: Option<ChannelCryptoPolicy>,
	) -> Result<ChannelTypeFeatures, PqChannelError> {
		let our_init = self.advertised_init_features();
		let (their_init, policy, dust, delay, max_htlcs, our_node_id) = {
			let inner = self.inner.lock().unwrap();
			if inner.channels.contains_key(&channel_id) {
				return Err(PqChannelError::InvalidState("duplicate channel_id"));
			}
			let their_init = inner
				.connected_peers
				.get(&counterparty_node_id)
				.cloned()
				.ok_or(PqChannelError::InvalidState("peer not connected"))?;
			let policy = policy_override.unwrap_or(inner.config.default_policy);
			(
				their_init,
				policy,
				inner.config.dust_limit_satoshis,
				inner.config.to_self_delay,
				inner.config.max_accepted_htlcs,
				inner.config.our_node_id,
			)
		};

		let negotiated = ChannelTypeFeatures::negotiate_for_policy(
			policy,
			&our_init,
			&their_init,
			ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies(),
		)
		.map_err(PqChannelError::NegotiationFailed)?;
		let mode = PqChannelMode::from_crypto_type(negotiated.channel_crypto_type())
			.ok_or(PqChannelError::InvalidChannelType)?;

		let signer = self.signer_factory.create_signer(counterparty_node_id, channel_id, mode)?;
		let (mut state, open_msg) = PqChannelState::new_outbound(
			channel_id,
			policy,
			&our_init,
			&their_init,
			funding_satoshis,
			push_msat,
			dust,
			delay,
			max_htlcs.min(mode.max_accepted_htlcs()),
			signer,
		)?;
		if let Some(our_id) = our_node_id {
			state.set_initial_turn_holder(our_id.serialize() < counterparty_node_id.serialize());
		}

		let mut inner = self.inner.lock().unwrap();
		if inner.channels.contains_key(&channel_id) {
			return Err(PqChannelError::InvalidState("duplicate channel_id"));
		}
		inner.channels.insert(
			channel_id,
			ManagedPqChannel {
				counterparty_node_id,
				state,
				local_ready_sent: false,
				remote_ready_received: false,
				awaiting_counter_commit: false,
				queued_updates: Vec::new(),
				next_queued_local_htlc_id: 0,
				turn_requested_sent: false,
				local_closing_spk: None,
				remote_closing_spk: None,
				closing_fee_sat: None,
				closing_emergency: false,
				local_closing_sig: None,
				local_closing_sent: false,
				pending_remote_closing_sig: None,
				pending_remote_splice_locked: None,
			},
		);
		inner.pending_messages.push((counterparty_node_id, PqWireMessage::OpenChannel(open_msg)));
		Ok(negotiated)
	}

	/// Manually accepts a pending inbound PQ channel request emitted when `auto_accept_inbound` is
	/// false, queueing `pq_accept_channel` (`33003`).
	pub fn accept_inbound_channel(&self, channel_id: ChannelId) -> Result<(), PqChannelError> {
		let (counterparty_node_id, open_msg, dust, delay, max_htlcs, our_node_id) = {
			let mut inner = self.inner.lock().unwrap();
			let (peer, msg) = inner
				.pending_inbound_opens
				.remove(&channel_id)
				.ok_or(PqChannelError::InvalidState("no pending inbound open for channel_id"))?;
			(
				peer,
				msg,
				inner.config.dust_limit_satoshis,
				inner.config.to_self_delay,
				inner.config.max_accepted_htlcs,
				inner.config.our_node_id,
			)
		};
		let mode = PqChannelMode::from_crypto_type(open_msg.channel_type.channel_crypto_type())
			.ok_or(PqChannelError::InvalidChannelType)?;
		let signer = self.signer_factory.create_signer(counterparty_node_id, channel_id, mode)?;
		let (mut state, accept_msg) = PqChannelState::accept_inbound(
			&open_msg,
			dust,
			delay,
			max_htlcs.min(mode.max_accepted_htlcs()),
			signer,
		)?;
		if let Some(our_id) = our_node_id {
			state.set_initial_turn_holder(our_id.serialize() < counterparty_node_id.serialize());
		}
		let mut inner = self.inner.lock().unwrap();
		inner.channels.insert(
			channel_id,
			ManagedPqChannel {
				counterparty_node_id,
				state,
				local_ready_sent: false,
				remote_ready_received: false,
				awaiting_counter_commit: false,
				queued_updates: Vec::new(),
				next_queued_local_htlc_id: 1,
				turn_requested_sent: false,
				local_closing_spk: None,
				remote_closing_spk: None,
				closing_fee_sat: None,
				closing_emergency: false,
				local_closing_sig: None,
				local_closing_sent: false,
				pending_remote_closing_sig: None,
				pending_remote_splice_locked: None,
			},
		);
		inner.pending_messages.push((counterparty_node_id, PqWireMessage::AcceptChannel(accept_msg)));
		Ok(())
	}

	/// Supplies the constructed BIP 360 P2MR funding outpoint for an outbound channel after
	/// handling [`PqChannelEvent::FundingGenerationReady`], queueing `pq_funding_created` (`33005`).
	pub fn funding_transaction_generated(
		&self, channel_id: ChannelId, funding_outpoint: OutPoint,
	) -> Result<(), PqChannelError> {
		let mut inner = self.inner.lock().unwrap();
		let entry = inner
			.channels
			.get_mut(&channel_id)
			.ok_or(PqChannelError::InvalidState("unknown channel_id"))?;
		let fc = entry.state.create_funding(funding_outpoint)?;
		let peer = entry.counterparty_node_id;
		inner.pending_messages.push((peer, PqWireMessage::FundingCreated(fc)));
		Ok(())
	}

	/// Marks the funding transaction as confirmed (or 0-conf trusted) and queues `pq_channel_ready`
	/// (`33009`). Once both sides have sent `pq_channel_ready`, transitions to `Normal` and emits
	/// [`PqChannelEvent::ChannelReady`].
	pub fn mark_funding_confirmed(&self, channel_id: ChannelId) -> Result<(), PqChannelError> {
		let mut inner = self.inner.lock().unwrap();
		let (peer, ready_msg, emit_ready) = {
			let entry = inner
				.channels
				.get_mut(&channel_id)
				.ok_or(PqChannelError::InvalidState("unknown channel_id"))?;
			if entry.local_ready_sent {
				return Ok(());
			}
			let ready_msg = entry.state.build_channel_ready()?;
			entry.local_ready_sent = true;
			let emit = if entry.remote_ready_received && entry.state.phase == PqChannelPhase::Normal
			{
				entry.state.funding_outpoint.map(|op| PqChannelEvent::ChannelReady {
					counterparty_node_id: entry.counterparty_node_id,
					channel_id,
					funding_outpoint: op,
					channel_type: entry.state.channel_type.clone(),
				})
			} else {
				None
			};
			(entry.counterparty_node_id, ready_msg, emit)
		};
		inner.pending_messages.push((peer, PqWireMessage::ChannelReady(ready_msg)));
		if let Some(ev) = emit_ready {
			inner.pending_events.push(ev);
		}
		Ok(())
	}

	fn flush_queued_updates_if_holding_turn(
		entry: &mut ManagedPqChannel<F::Signer>, out_msgs: &mut Vec<(PublicKey, PqWireMessage)>,
	) -> Result<(), PqChannelError> {
		if entry.queued_updates.is_empty() {
			// If peer asked for the turn while we were busy, yield now that we are HoldIdle.
			if entry.state.turn_state == PqTurnState::HoldIdle && entry.state.peer_requested_turn {
				let y = entry.state.yield_turn()?;
				out_msgs.push((entry.counterparty_node_id, PqWireMessage::Yield(y)));
			}
			return Ok(());
		}
		if entry.state.turn_state == PqTurnState::HoldIdle {
			let peer = entry.counterparty_node_id;
			let cid = entry.state.channel_id;
			let updates = core::mem::take(&mut entry.queued_updates);
			for upd in updates {
				match upd {
					QueuedPqUpdate::AddHtlc {
						expected_htlc_id,
						amount_msat,
						payment_hash,
						cltv_expiry,
						pq_onion_bytes,
					} => {
						let offered_by_opener = entry.state.is_opener;
						let assigned = entry.state.add_htlc(
							offered_by_opener,
							amount_msat,
							payment_hash,
							cltv_expiry,
						)?;
						debug_assert_eq!(assigned, expected_htlc_id);
						out_msgs.push((
							peer,
							PqWireMessage::UpdateAddHtlc(PqUpdateAddHtlcMsg {
								channel_id: cid,
								htlc_id: assigned,
								amount_msat,
								payment_hash,
								cltv_expiry,
								pq_onion_bytes,
							}),
						));
					},
					QueuedPqUpdate::FulfillHtlc { htlc_id, payment_preimage } => {
						entry.state.fulfill_htlc(htlc_id, &payment_preimage)?;
						out_msgs.push((
							peer,
							PqWireMessage::UpdateFulfillHtlc(PqUpdateFulfillHtlcMsg {
								channel_id: cid,
								htlc_id,
								payment_preimage,
							}),
						));
					},
					QueuedPqUpdate::FailHtlc { htlc_id, reason } => {
						entry.state.fail_htlc(htlc_id)?;
						out_msgs.push((
							peer,
							PqWireMessage::UpdateFailHtlc(PqUpdateFailHtlcMsg {
								channel_id: cid,
								htlc_id,
								reason,
							}),
						));
					},
				}
			}
			let cs_msg = entry.state.sign_next_remote_commitment()?;
			entry.awaiting_counter_commit = true;
			entry.turn_requested_sent = false;
			out_msgs.push((peer, PqWireMessage::CommitmentSigned(cs_msg)));
		} else if entry.state.turn_state == PqTurnState::WaitIdle && !entry.turn_requested_sent {
			let noop = entry.state.request_turn()?;
			entry.turn_requested_sent = true;
			out_msgs.push((entry.counterparty_node_id, PqWireMessage::UpdateNoop(noop)));
		}
		Ok(())
	}

	/// Offers an outbound HTLC (optionally carrying a serialized `PqOnionPacket`).
	///
	/// Under turn-based simplified commitments, if we hold the turn baton (`HoldIdle`),
	/// immediately queues `pq_update_add_htlc` + `pq_commitment_signed`; otherwise queues the
	/// update and requests the baton via `pq_update_noop` (`33031`).
	pub fn send_htlc(
		&self, channel_id: ChannelId, amount_msat: u64, payment_hash: PaymentHash,
		cltv_expiry: u32, pq_onion_bytes: Vec<u8>,
	) -> Result<u64, PqChannelError> {
		let mut inner = self.inner.lock().unwrap();
		let mut out_msgs = Vec::new();
		let htlc_id = {
			let entry = inner
				.channels
				.get_mut(&channel_id)
				.ok_or(PqChannelError::InvalidState("unknown channel_id"))?;
			if entry.state.phase != PqChannelPhase::Normal {
				return Err(PqChannelError::InvalidState("channel not in Normal phase"));
			}
			let assigned_id = entry.next_queued_local_htlc_id;
			entry.next_queued_local_htlc_id += 2;
			entry.queued_updates.push(QueuedPqUpdate::AddHtlc {
				expected_htlc_id: assigned_id,
				amount_msat,
				payment_hash,
				cltv_expiry,
				pq_onion_bytes,
			});
			Self::flush_queued_updates_if_holding_turn(entry, &mut out_msgs)?;
			assigned_id
		};
		inner.pending_messages.extend(out_msgs);
		Ok(htlc_id)
	}

	/// Settles an inbound HTLC with its SHA-256 `payment_preimage` (requesting the turn baton
	/// via `pq_update_noop` automatically if the peer currently holds the turn).
	pub fn fulfill_htlc(
		&self, channel_id: ChannelId, htlc_id: u64, payment_preimage: PaymentPreimage,
	) -> Result<(), PqChannelError> {
		let mut inner = self.inner.lock().unwrap();
		let mut out_msgs = Vec::new();
		{
			let entry = inner
				.channels
				.get_mut(&channel_id)
				.ok_or(PqChannelError::InvalidState("unknown channel_id"))?;
			if entry.state.phase != PqChannelPhase::Normal {
				return Err(PqChannelError::InvalidState("channel not in Normal phase"));
			}
			entry
				.queued_updates
				.push(QueuedPqUpdate::FulfillHtlc { htlc_id, payment_preimage });
			Self::flush_queued_updates_if_holding_turn(entry, &mut out_msgs)?;
		}
		inner.pending_messages.extend(out_msgs);
		Ok(())
	}

	/// Fails an inbound HTLC (requesting the turn baton via `pq_update_noop` automatically if
	/// the peer currently holds the turn).
	pub fn fail_htlc(
		&self, channel_id: ChannelId, htlc_id: u64, reason: Vec<u8>,
	) -> Result<(), PqChannelError> {
		let mut inner = self.inner.lock().unwrap();
		let mut out_msgs = Vec::new();
		{
			let entry = inner
				.channels
				.get_mut(&channel_id)
				.ok_or(PqChannelError::InvalidState("unknown channel_id"))?;
			if entry.state.phase != PqChannelPhase::Normal {
				return Err(PqChannelError::InvalidState("channel not in Normal phase"));
			}
			entry.queued_updates.push(QueuedPqUpdate::FailHtlc { htlc_id, reason });
			Self::flush_queued_updates_if_holding_turn(entry, &mut out_msgs)?;
		}
		inner.pending_messages.extend(out_msgs);
		Ok(())
	}

	/// Builds a unilateral holder force-close bundle for `channel_id`, selecting either the fast
	/// leaf (`use_emergency_pq = false`) or the triple-bagged PQ emergency leaf
	/// (`use_emergency_pq = true`, always pre-signed on `HashstoneTree`).
	pub fn force_close_channel(
		&self, channel_id: ChannelId, destination_spk: ScriptBuf,
		preimages: &HashMap<PaymentHash, PaymentPreimage>, claim_fee_sat: u64,
		force_stateless: bool, use_emergency_pq: bool,
	) -> Result<HolderForceCloseBundle, PqChannelError> {
		let mut inner = self.inner.lock().unwrap();
		let entry = inner
			.channels
			.get_mut(&channel_id)
			.ok_or(PqChannelError::InvalidState("unknown channel_id"))?;
		entry.state.build_holder_force_close_with_emergency(
			destination_spk,
			preimages,
			claim_fee_sat,
			force_stateless,
			use_emergency_pq,
		)
	}

	/// Initiates cooperative closure of `channel_id` to `local_scriptpubkey`, optionally selecting
	/// the triple-bagged PQ quantum-emergency leaf (`use_emergency_shrincs = true`) on
	/// `HashstoneTree` channels, and queues `pq_shutdown` (`33029`).
	pub fn close_channel(
		&self, channel_id: ChannelId, local_scriptpubkey: ScriptBuf, fee_satoshis: u64,
		use_emergency_shrincs: bool,
	) -> Result<(), PqChannelError> {
		let mut inner = self.inner.lock().unwrap();
		let (peer, shutdown_msg, maybe_closing_sig, maybe_event) = {
			let entry = inner
				.channels
				.get_mut(&channel_id)
				.ok_or(PqChannelError::InvalidState("unknown channel_id"))?;
			if !entry.state.snapshot.htlcs.is_empty() {
				return Err(PqChannelError::InvalidState(
					"cannot cooperatively close with active HTLCs",
				));
			}
			if use_emergency_shrincs && entry.state.mode != PqChannelMode::HashstoneTree {
				return Err(PqChannelError::InvalidChannelType);
			}
			let closing_nonces = entry.state.prepare_closing_nonces()?;
			entry.local_closing_spk = Some(local_scriptpubkey.clone());
			entry.closing_fee_sat = Some(fee_satoshis);
			entry.closing_emergency = use_emergency_shrincs;

			let shutdown_msg = PqShutdownMsg {
				channel_id,
				scriptpubkey: local_scriptpubkey,
				fee_satoshis,
				use_emergency_shrincs,
				closing_nonces,
			};
			let (sig_msg, ev) = Self::maybe_advance_cooperative_close(entry)?;
			(entry.counterparty_node_id, shutdown_msg, sig_msg, ev)
		};
		inner.pending_messages.push((peer, PqWireMessage::Shutdown(shutdown_msg)));
		if let Some(sig) = maybe_closing_sig {
			inner.pending_messages.push((peer, PqWireMessage::ClosingSigned(sig)));
		}
		if let Some(ev) = maybe_event {
			inner.pending_events.push(ev);
		}
		Ok(())
	}

	/// Initiates a Milestone M5 PQ splice (0-sat key rotation, splice-in, or splice-out) and
	/// queues `pq_splice_init` (`33017`).
	pub fn initiate_splice(
		&self, channel_id: ChannelId, relative_satoshis: i64, funding_feerate_per_kw: u32,
	) -> Result<(), PqChannelError> {
		let mut inner = self.inner.lock().unwrap();
		let (peer, init_msg) = {
			let entry = inner
				.channels
				.get_mut(&channel_id)
				.ok_or(PqChannelError::InvalidState("unknown channel_id"))?;
			let init_msg = entry.state.initiate_pq_splice(relative_satoshis, funding_feerate_per_kw)?;
			(entry.counterparty_node_id, init_msg)
		};
		inner.pending_messages.push((peer, PqWireMessage::SpliceInit(init_msg)));
		Ok(())
	}

	/// Signs and queues `pq_splice_locked` (`33021`) for a pending splice (and finalizes
	/// immediately if the counterparty's `pq_splice_locked` already arrived).
	pub fn sign_and_lock_splice(
		&self, channel_id: ChannelId, extra_inputs: &[TxIn], extra_outputs: &[TxOut],
		spent_extra_outputs: &[TxOut],
	) -> Result<Option<Transaction>, PqChannelError> {
		let mut inner = self.inner.lock().unwrap();
		let (peer, locked_msg, maybe_tx, maybe_ev) = {
			let entry = inner
				.channels
				.get_mut(&channel_id)
				.ok_or(PqChannelError::InvalidState("unknown channel_id"))?;
			let (_unsigned, locked_msg) = entry
				.state
				.sign_pq_splice_tx(extra_inputs, extra_outputs, spent_extra_outputs)?;
			let mut finalized_tx = None;
			let mut ev = None;
			if let Some(remote_locked) = entry.pending_remote_splice_locked.take() {
				let tx = entry.state.finalize_and_lock_pq_splice(
					&remote_locked,
					extra_inputs,
					extra_outputs,
					spent_extra_outputs,
				)?;
				let new_op = entry.state.funding_outpoint.unwrap();
				ev = Some(PqChannelEvent::SpliceTxReadyToBroadcast {
					counterparty_node_id: entry.counterparty_node_id,
					channel_id,
					new_funding_gen: entry.state.funding_gen(),
					new_funding_outpoint: new_op,
					splice_tx: tx.clone(),
				});
				finalized_tx = Some(tx);
			}
			(entry.counterparty_node_id, locked_msg, finalized_tx, ev)
		};
		inner.pending_messages.push((peer, PqWireMessage::SpliceLocked(locked_msg)));
		if let Some(ev) = maybe_ev {
			inner.pending_events.push(ev);
		}
		Ok(maybe_tx)
	}

	fn maybe_advance_cooperative_close(
		entry: &mut ManagedPqChannel<F::Signer>,
	) -> Result<(Option<PqClosingSignedMsg>, Option<PqChannelEvent>), PqChannelError> {
		let (Some(local_spk), Some(remote_spk), Some(fee)) = (
			entry.local_closing_spk.clone(),
			entry.remote_closing_spk.clone(),
			entry.closing_fee_sat,
		) else {
			return Ok((None, None));
		};
		let (opener_spk, accepter_spk) = if entry.state.is_opener {
			(local_spk, remote_spk)
		} else {
			(remote_spk, local_spk)
		};

		let mut outgoing_sig = None;
		if !entry.local_closing_sent {
			let sig = if entry.closing_emergency {
				entry.state.sign_emergency_closing_tx(
					fee,
					opener_spk.clone(),
					accepter_spk.clone(),
					false,
				)?
			} else {
				entry.state.sign_closing_tx(fee, opener_spk.clone(), accepter_spk.clone())?
			};
			if entry.state.mode != PqChannelMode::HashstoneTree {
				let parsed = PqSignature::from_wire_bytes(entry.state.mode, &sig.signature, false)
					.map_err(PqChannelError::InvalidSignature)?;
				entry.local_closing_sig = Some(parsed);
			}
			entry.local_closing_sent = true;
			outgoing_sig = Some(sig);
		}

		let mut ready_event = None;
		if let Some(remote_sig) = entry.pending_remote_closing_sig.take() {
			let local_sig = entry.local_closing_sig.as_ref();
			let tx = entry.state.finalize_closing_tx_with_options(
				opener_spk,
				accepter_spk,
				&remote_sig,
				local_sig,
				entry.closing_emergency,
			)?;
			ready_event = Some(PqChannelEvent::ClosingTxReadyToBroadcast {
				counterparty_node_id: entry.counterparty_node_id,
				channel_id: entry.state.channel_id,
				closing_tx: tx,
				emergency_shrincs_leaf: entry.closing_emergency,
			});
		}

		Ok((outgoing_sig, ready_event))
	}
}

impl<F: PqChannelSignerFactory> CustomMessageReader for PqChannelManager<F> {
	type CustomMessage = PqWireMessage;

	fn read<R: LengthLimitedRead>(
		&self, message_type: u16, buffer: &mut R,
	) -> Result<Option<Self::CustomMessage>, DecodeError> {
		PqWireMessage::read_for_type(message_type, buffer)
	}
}

impl<F: PqChannelSignerFactory> CustomMessageHandler for PqChannelManager<F> {
	fn handle_custom_message(
		&self, msg: Self::CustomMessage, sender_node_id: PublicKey,
	) -> Result<(), LightningError> {
		let map_err = |e: PqChannelError| LightningError {
			err: format!("PQ channel protocol error from {}: {:?}", sender_node_id, e),
			action: crate::ln::msgs::ErrorAction::IgnoreError,
		};

		match msg {
			PqWireMessage::OpenChannel(open) => {
				let (auto_accept, min_funding, dust, delay, max_htlcs, our_node_id) = {
					let inner = self.inner.lock().unwrap();
					if inner.channels.contains_key(&open.channel_id)
						|| inner.pending_inbound_opens.contains_key(&open.channel_id)
					{
						return Err(map_err(PqChannelError::InvalidState("duplicate channel_id")));
					}
					(
						inner.config.auto_accept_inbound,
						inner.config.min_funding_satoshis,
						inner.config.dust_limit_satoshis,
						inner.config.to_self_delay,
						inner.config.max_accepted_htlcs,
						inner.config.our_node_id,
					)
				};
				if open.funding_satoshis < min_funding {
					return Err(map_err(PqChannelError::InsufficientBalance));
				}
				if !auto_accept {
					let mut inner = self.inner.lock().unwrap();
					inner.pending_events.push(PqChannelEvent::OpenChannelRequest {
						counterparty_node_id: sender_node_id,
						channel_id: open.channel_id,
						channel_type: open.channel_type.clone(),
						funding_satoshis: open.funding_satoshis,
						push_msat: open.push_msat,
					});
					inner.pending_inbound_opens.insert(open.channel_id, (sender_node_id, open));
					return Ok(());
				}
				let mode = PqChannelMode::from_crypto_type(open.channel_type.channel_crypto_type())
					.ok_or_else(|| map_err(PqChannelError::InvalidChannelType))?;
				let signer = self
					.signer_factory
					.create_signer(sender_node_id, open.channel_id, mode)
					.map_err(map_err)?;
				let (mut state, accept_msg) = PqChannelState::accept_inbound(
					&open,
					dust,
					delay,
					max_htlcs.min(mode.max_accepted_htlcs()),
					signer,
				)
				.map_err(map_err)?;
				if let Some(our_id) = our_node_id {
					state.set_initial_turn_holder(our_id.serialize() < sender_node_id.serialize());
				}
				let mut inner = self.inner.lock().unwrap();
				inner.channels.insert(
					open.channel_id,
					ManagedPqChannel {
						counterparty_node_id: sender_node_id,
						state,
						local_ready_sent: false,
						remote_ready_received: false,
						awaiting_counter_commit: false,
						queued_updates: Vec::new(),
						next_queued_local_htlc_id: 1,
						turn_requested_sent: false,
						local_closing_spk: None,
						remote_closing_spk: None,
						closing_fee_sat: None,
						closing_emergency: false,
						local_closing_sig: None,
						local_closing_sent: false,
						pending_remote_closing_sig: None,
						pending_remote_splice_locked: None,
					},
				);
				inner
					.pending_messages
					.push((sender_node_id, PqWireMessage::AcceptChannel(accept_msg)));
			},
			PqWireMessage::AcceptChannel(accept) => {
				let mut inner = self.inner.lock().unwrap();
				let ev = {
					let entry = inner
						.channels
						.get_mut(&accept.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					let tree = entry.state.receive_accept(&accept).map_err(map_err)?;
					PqChannelEvent::FundingGenerationReady {
						counterparty_node_id: sender_node_id,
						channel_id: accept.channel_id,
						channel_value_satoshis: entry.state.funding_satoshis,
						output_script: tree.tree.script_pubkey,
						channel_type: entry.state.channel_type.clone(),
					}
				};
				inner.pending_events.push(ev);
			},
			PqWireMessage::FundingCreated(fc) => {
				let mut inner = self.inner.lock().unwrap();
				let fs = {
					let entry = inner
						.channels
						.get_mut(&fc.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry.state.receive_funding_created(&fc).map_err(map_err)?
				};
				inner.pending_messages.push((sender_node_id, PqWireMessage::FundingSigned(fs)));
			},
			PqWireMessage::FundingSigned(fs) => {
				let mut inner = self.inner.lock().unwrap();
				let entry = inner
					.channels
					.get_mut(&fs.channel_id)
					.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
				if entry.counterparty_node_id != sender_node_id {
					return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
				}
				entry.state.receive_funding_signed(&fs).map_err(map_err)?;
			},
			PqWireMessage::ChannelReady(ready) => {
				let mut inner = self.inner.lock().unwrap();
				let emit = {
					let entry = inner
						.channels
						.get_mut(&ready.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry.state.receive_channel_ready(&ready).map_err(map_err)?;
					entry.remote_ready_received = true;
					if entry.local_ready_sent {
						entry.state.funding_outpoint.map(|op| PqChannelEvent::ChannelReady {
							counterparty_node_id: sender_node_id,
							channel_id: ready.channel_id,
							funding_outpoint: op,
							channel_type: entry.state.channel_type.clone(),
						})
					} else {
						None
					}
				};
				if let Some(ev) = emit {
					inner.pending_events.push(ev);
				}
			},
			PqWireMessage::UpdateAddHtlc(add) => {
				let mut inner = self.inner.lock().unwrap();
				let ev = {
					let entry = inner
						.channels
						.get_mut(&add.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					let offered_by_opener = !entry.state.is_opener;
					let assigned_id = entry
						.state
						.add_htlc(
							offered_by_opener,
							add.amount_msat,
							add.payment_hash,
							add.cltv_expiry,
						)
						.map_err(map_err)?;
					if assigned_id != add.htlc_id {
						return Err(map_err(PqChannelError::InvalidHtlc("htlc_id mismatch")));
					}
					PqChannelEvent::HtlcReceived {
						counterparty_node_id: sender_node_id,
						channel_id: add.channel_id,
						htlc_id: assigned_id,
						amount_msat: add.amount_msat,
						payment_hash: add.payment_hash,
						cltv_expiry: add.cltv_expiry,
						pq_onion_bytes: add.pq_onion_bytes,
					}
				};
				inner.pending_events.push(ev);
			},
			PqWireMessage::UpdateFulfillHtlc(fulfill) => {
				let mut inner = self.inner.lock().unwrap();
				let ev = {
					let entry = inner
						.channels
						.get_mut(&fulfill.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry
						.state
						.fulfill_htlc(fulfill.htlc_id, &fulfill.payment_preimage)
						.map_err(map_err)?;
					PqChannelEvent::HtlcFulfilled {
						counterparty_node_id: sender_node_id,
						channel_id: fulfill.channel_id,
						htlc_id: fulfill.htlc_id,
						payment_preimage: fulfill.payment_preimage,
					}
				};
				inner.pending_events.push(ev);
			},
			PqWireMessage::UpdateFailHtlc(fail) => {
				let mut inner = self.inner.lock().unwrap();
				let ev = {
					let entry = inner
						.channels
						.get_mut(&fail.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry.state.fail_htlc(fail.htlc_id).map_err(map_err)?;
					PqChannelEvent::HtlcFailed {
						counterparty_node_id: sender_node_id,
						channel_id: fail.channel_id,
						htlc_id: fail.htlc_id,
						reason: fail.reason,
					}
				};
				inner.pending_events.push(ev);
			},
			PqWireMessage::CommitmentSigned(cs) => {
				let mut inner = self.inner.lock().unwrap();
				let mut out_msgs = Vec::new();
				{
					let entry = inner
						.channels
						.get_mut(&cs.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					let raa = entry.state.receive_commitment_signed(&cs).map_err(map_err)?;
					out_msgs.push((sender_node_id, PqWireMessage::RevokeAndAck(raa)));
					if entry.awaiting_counter_commit {
						entry.awaiting_counter_commit = false;
						Self::flush_queued_updates_if_holding_turn(entry, &mut out_msgs)
							.map_err(map_err)?;
					} else {
						let counter_cs =
							entry.state.sign_next_remote_commitment().map_err(map_err)?;
						out_msgs
							.push((sender_node_id, PqWireMessage::CommitmentSigned(counter_cs)));
					}
				}
				inner.pending_messages.extend(out_msgs);
			},
			PqWireMessage::RevokeAndAck(raa) => {
				let mut inner = self.inner.lock().unwrap();
				let mut out_msgs = Vec::new();
				{
					let entry = inner
						.channels
						.get_mut(&raa.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry.state.receive_revoke_and_ack(&raa).map_err(map_err)?;
					Self::flush_queued_updates_if_holding_turn(entry, &mut out_msgs)
						.map_err(map_err)?;
				}
				inner.pending_messages.extend(out_msgs);
			},
			PqWireMessage::Shutdown(shutdown) => {
				let mut inner = self.inner.lock().unwrap();
				let default_spk = inner.config.default_closing_script.clone();
				let (reply_shutdown, sig_msg, ev) = {
					let entry = inner
						.channels
						.get_mut(&shutdown.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry.remote_closing_spk = Some(shutdown.scriptpubkey.clone());
					if let Some(nonces) = shutdown.closing_nonces {
						entry.state.receive_remote_closing_nonces(nonces).map_err(map_err)?;
					}
					if entry.closing_fee_sat.is_none() {
						entry.closing_fee_sat = Some(shutdown.fee_satoshis);
					}
					if shutdown.use_emergency_shrincs {
						entry.closing_emergency = true;
					}
					let mut reply_shutdown = None;
					if entry.local_closing_spk.is_none() {
						if let Some(spk) = default_spk {
							let closing_nonces =
								entry.state.prepare_closing_nonces().map_err(map_err)?;
							entry.local_closing_spk = Some(spk.clone());
							reply_shutdown = Some(PqShutdownMsg {
								channel_id: shutdown.channel_id,
								scriptpubkey: spk,
								fee_satoshis: entry.closing_fee_sat.unwrap_or(shutdown.fee_satoshis),
								use_emergency_shrincs: entry.closing_emergency,
								closing_nonces,
							});
						}
					}
					let (sig_msg, ev) =
						Self::maybe_advance_cooperative_close(entry).map_err(map_err)?;
					(reply_shutdown, sig_msg, ev)
				};
				if let Some(rs) = reply_shutdown {
					inner.pending_messages.push((sender_node_id, PqWireMessage::Shutdown(rs)));
				}
				if let Some(sig) = sig_msg {
					inner.pending_messages.push((sender_node_id, PqWireMessage::ClosingSigned(sig)));
				}
				if let Some(ev) = ev {
					inner.pending_events.push(ev);
				}
			},
			PqWireMessage::ClosingSigned(cs) => {
				let mut inner = self.inner.lock().unwrap();
				let (sig_msg, ev) = {
					let entry = inner
						.channels
						.get_mut(&cs.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry.pending_remote_closing_sig = Some(cs);
					Self::maybe_advance_cooperative_close(entry).map_err(map_err)?
				};
				if let Some(sig) = sig_msg {
					inner.pending_messages.push((sender_node_id, PqWireMessage::ClosingSigned(sig)));
				}
				if let Some(ev) = ev {
					inner.pending_events.push(ev);
				}
			},
			PqWireMessage::SpliceInit(init) => {
				let mut inner = self.inner.lock().unwrap();
				let ack = {
					let entry = inner
						.channels
						.get_mut(&init.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry.state.receive_pq_splice_init(&init).map_err(map_err)?
				};
				inner.pending_messages.push((sender_node_id, PqWireMessage::SpliceAck(ack)));
			},
			PqWireMessage::SpliceAck(ack) => {
				let mut inner = self.inner.lock().unwrap();
				let ev = {
					let entry = inner
						.channels
						.get_mut(&ack.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					let new_tree = entry.state.receive_pq_splice_ack(&ack).map_err(map_err)?;
					PqChannelEvent::SpliceReadyToSign {
						counterparty_node_id: sender_node_id,
						channel_id: ack.channel_id,
						new_funding_gen: ack.new_funding_gen,
						new_funding_script: new_tree.tree.script_pubkey,
					}
				};
				inner.pending_events.push(ev);
			},
			PqWireMessage::SpliceLocked(locked) => {
				let mut inner = self.inner.lock().unwrap();
				let entry = inner
					.channels
					.get_mut(&locked.channel_id)
					.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
				if entry.counterparty_node_id != sender_node_id {
					return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
				}
				entry.pending_remote_splice_locked = Some(locked);
			},
			PqWireMessage::UpdateNoop(noop) => {
				let mut inner = self.inner.lock().unwrap();
				let maybe_yield = {
					let entry = inner
						.channels
						.get_mut(&noop.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry.state.receive_update_noop(&noop).map_err(map_err)?
				};
				if let Some(y) = maybe_yield {
					inner.pending_messages.push((sender_node_id, PqWireMessage::Yield(y)));
				}
			},
			PqWireMessage::Yield(y) => {
				let mut inner = self.inner.lock().unwrap();
				let mut out_msgs = Vec::new();
				{
					let entry = inner
						.channels
						.get_mut(&y.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry.state.receive_yield(&y).map_err(map_err)?;
					entry.turn_requested_sent = false;
					Self::flush_queued_updates_if_holding_turn(entry, &mut out_msgs)
						.map_err(map_err)?;
				}
				inner.pending_messages.extend(out_msgs);
			},
			PqWireMessage::ChannelReestablish(reest) => {
				let mut inner = self.inner.lock().unwrap();
				let replays = {
					let entry = inner
						.channels
						.get_mut(&reest.channel_id)
						.ok_or_else(|| map_err(PqChannelError::InvalidState("unknown channel_id")))?;
					if entry.counterparty_node_id != sender_node_id {
						return Err(map_err(PqChannelError::InvalidState("peer mismatch")));
					}
					entry.state.receive_channel_reestablish(&reest).map_err(map_err)?
				};
				for r in replays {
					inner.pending_messages.push((sender_node_id, r));
				}
			},
		}
		Ok(())
	}

	fn get_and_clear_pending_msg(&self) -> Vec<(PublicKey, Self::CustomMessage)> {
		let mut inner = self.inner.lock().unwrap();
		core::mem::take(&mut inner.pending_messages)
	}

	fn peer_disconnected(&self, their_node_id: PublicKey) {
		self.inner.lock().unwrap().connected_peers.remove(&their_node_id);
	}

	fn peer_connected(
		&self, their_node_id: PublicKey, msg: &Init, _inbound: bool,
	) -> Result<(), ()> {
		let mut inner = self.inner.lock().unwrap();
		inner.connected_peers.insert(their_node_id, msg.features.clone());
		let mut reestablish_msgs = Vec::new();
		for entry in inner.channels.values_mut() {
			if entry.counterparty_node_id == their_node_id
				&& entry.state.phase == PqChannelPhase::Normal
			{
				if let Ok(reest) = entry.state.build_channel_reestablish() {
					reestablish_msgs
						.push((their_node_id, PqWireMessage::ChannelReestablish(reest)));
				}
			}
		}
		inner.pending_messages.extend(reestablish_msgs);
		Ok(())
	}

	fn provided_node_features(&self) -> NodeFeatures {
		self.advertised_init_features().to_context()
	}

	fn provided_init_features(&self, _their_node_id: PublicKey) -> InitFeatures {
		self.advertised_init_features()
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
			(PqChannelMode::HashstoneTree, true) => PqChannelMode::TripleBagged,
			(PqChannelMode::HashstoneTree, false) => PqChannelMode::EccP521,
			(other, _) => other,
		};
		// HashstoneTree 2-of-2 funding leaves (102 B fast or 202 B triple-bagged) use MuSig2-aggregated ECC legs!
		if mode == PqChannelMode::HashstoneTree
			&& expected_keys.len() == 2
			&& expected_extra_top.is_empty()
			&& (script_bytes.len() == 102 || script_bytes.len() == 202)
		{
			let agg_secp =
				crate::ln::pq_musig2::secp_musig2_agg_key(expected_keys[0].0, expected_keys[1].0)
					.unwrap();
			let agg_p521 =
				crate::ln::pq_musig2::p521_musig2_agg_key(expected_keys[0].1, expected_keys[1].1)
					.unwrap();
			if !emergency {
				assert_eq!(stack.len(), 2, "fast MuSig2 funding witness expects [p521_agg, secp_agg]");
				let mut secp_arr = [0u8; 64];
				secp_arr.copy_from_slice(stack[1]);
				let agg_sig = PqSignature::EccP521 { secp: secp_arr, p521: stack[0].to_vec() };
				assert!(verify_pq_signature(
					PqChannelMode::EccP521,
					&agg_secp,
					&agg_p521,
					expected_keys[0].2,
					&sh_secp,
					&sh_p521,
					&sh_shrincs,
					&agg_sig,
				));
				return;
			} else {
				assert_eq!(
					stack.len(),
					4,
					"triple-bagged MuSig2+SHRINCS funding witness expects [s2, s1, p521_agg, secp_agg]"
				);
				let mut secp_arr = [0u8; 64];
				secp_arr.copy_from_slice(stack[3]);
				let agg_sig = PqSignature::EccP521 { secp: secp_arr, p521: stack[2].to_vec() };
				assert!(verify_pq_signature(
					PqChannelMode::EccP521,
					&agg_secp,
					&agg_p521,
					expected_keys[0].2,
					&sh_secp,
					&sh_p521,
					&sh_shrincs,
					&agg_sig,
				));
				assert!(verify_shrincs_signature(expected_keys[0].2, &sh_shrincs, stack[1]));
				assert!(verify_shrincs_signature(expected_keys[1].2, &sh_shrincs, stack[0]));
				return;
			}
		}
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

			// HashstoneTree always dual-signs both leaves (consuming leaf 0 on commit 0),
			// whereas pure ECC/P-521 modes never touch SHRINCS.
			if !mode.has_shrincs_path() {
				assert_eq!(alice.shrincs_funding_remaining(), None);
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

			// For HashstoneTree, exchange closing MuSig2 nonces and verify BOTH fast MuSig2
			// close AND triple-bagged emergency close (with 564 B unbalanced closing SHRINCS sigs!).
			if mode == PqChannelMode::HashstoneTree {
				// 8 - 3 commitments (0, 1, 2) = 5 commitment leaves remaining!
				assert_eq!(alice.shrincs_funding_remaining(), Some(5));
				let na = alice.prepare_closing_nonces().unwrap().unwrap();
				let nb = bob.prepare_closing_nonces().unwrap().unwrap();
				alice.receive_remote_closing_nonces(nb).unwrap();
				bob.receive_remote_closing_nonces(na).unwrap();

				let close_emerg_b = bob
					.sign_emergency_closing_tx(500, alice_spk.clone(), bob_spk.clone(), false)
					.unwrap();
				assert_eq!(close_emerg_b.emergency_shrincs_sig.len(), 564);
				let close_emerg_tx = alice
					.finalize_closing_tx_with_options(
						alice_spk.clone(),
						bob_spk.clone(),
						&close_emerg_b,
						None,
						true,
					)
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
				// Closing uses the unbalanced right spine, so commitment capacity stays at 5!
				assert_eq!(alice.shrincs_funding_remaining(), Some(5));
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

	#[cfg(feature = "pq_p2p")]
	#[test]
	fn live_peermanager_pqnoise_coexistence_and_pq_channel_e2e() {
		use crate::ln::peer_handler::{
			CompositeCustomMessageHandler, ErroringMessageHandler, IgnoringMessageHandler,
			MessageHandler, OptionalCustomMessageHandler, PeerManager, SocketDescriptor,
		};
		use crate::ln::pq_onion::{
			construct_pq_onion_packet, peel_pq_onion_hop, PqOnionHopSpec, PqOnionPacket,
			PqPeeledHop,
		};
		use crate::ln::pq_transport::PqTransportKeypair;
		use crate::sign::{KeysManager, NodeSigner, Recipient};
		use crate::util::test_utils::TestLogger;
		use bitcoin::secp256k1::SecretKey;

		#[derive(Clone)]
		struct TestDesc {
			id: u16,
			out: Arc<Mutex<Vec<u8>>>,
		}
		impl PartialEq for TestDesc {
			fn eq(&self, other: &Self) -> bool {
				self.id == other.id
			}
		}
		impl Eq for TestDesc {}
		impl core::hash::Hash for TestDesc {
			fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
				self.id.hash(state);
			}
		}
		impl SocketDescriptor for TestDesc {
			fn send_data(&mut self, data: &[u8], _continue_read: bool) -> usize {
				self.out.lock().unwrap().extend_from_slice(data);
				data.len()
			}
			fn disconnect_socket(&mut self) {}
		}

		struct InMemFactory {
			seed_prefix: u8,
			depth: u8,
		}
		impl PqChannelSignerFactory for InMemFactory {
			type Signer = InMemoryPqChannelSigner;
			fn create_signer(
				&self, _cp: PublicKey, cid: ChannelId, mode: PqChannelMode,
			) -> Result<Self::Signer, PqChannelError> {
				let mut seed = [self.seed_prefix; 32];
				seed[..16].copy_from_slice(&cid.0[..16]);
				let store = Arc::new(InMemoryShrincsCounterStore::new());
				InMemoryPqChannelSigner::new_with_depth(seed, mode, self.depth, 0, store)
					.map_err(|_| PqChannelError::SignerError)
			}
		}

		let km_a = Arc::new(KeysManager::new(&[0x11; 32], 1_700_000_000, 0, true));
		let km_b = Arc::new(KeysManager::new(&[0x22; 32], 1_700_000_000, 0, true));
		let km_c = Arc::new(KeysManager::new(&[0x33; 32], 1_700_000_000, 0, true));
		let id_a = km_a.get_node_id(Recipient::Node).unwrap();
		let id_b = km_b.get_node_id(Recipient::Node).unwrap();
		let id_c = km_c.get_node_id(Recipient::Node).unwrap();

		let pq_kp_a = PqTransportKeypair::derive_from_seed(&[0x11; 32]);
		let pq_kp_b = PqTransportKeypair::derive_from_seed(&[0x22; 32]);

		let bob_close_spk = p2mr_script_pubkey(&[0xbb; 32]);
		let alice_close_spk = p2mr_script_pubkey(&[0xaa; 32]);

		let pq_mgr_a = Arc::new(PqChannelManager::new(
			PqChannelManagerConfig {
				our_node_id: Some(id_a),
				default_closing_script: Some(alice_close_spk.clone()),
				..Default::default()
			},
			InMemFactory { seed_prefix: 0x11, depth: 3 },
		));
		let pq_mgr_b = Arc::new(PqChannelManager::new(
			PqChannelManagerConfig {
				our_node_id: Some(id_b),
				default_closing_script: Some(bob_close_spk.clone()),
				..Default::default()
			},
			InMemFactory { seed_prefix: 0x22, depth: 3 },
		));

		let make_pm = |km: Arc<KeysManager>,
		               pq_mgr: Option<Arc<PqChannelManager<InMemFactory>>>,
		               kp: Option<PqTransportKeypair>,
		               ephem: u8| {
			let pm = PeerManager::new(
				MessageHandler {
					chan_handler: ErroringMessageHandler::new(),
					route_handler: IgnoringMessageHandler {},
					onion_message_handler: IgnoringMessageHandler {},
					custom_message_handler: CompositeCustomMessageHandler::new(
						IgnoringMessageHandler {},
						OptionalCustomMessageHandler(pq_mgr),
					),
					send_only_message_handler: IgnoringMessageHandler {},
				},
				1_700_000_000,
				&[ephem; 32],
				Arc::new(TestLogger::new()),
				km,
			);
			pm.set_pq_transport_keypair(kp);
			pm
		};

		let pm_a = make_pm(km_a, Some(pq_mgr_a.clone()), Some(pq_kp_a.clone()), 0x41);
		let pm_b = make_pm(km_b, Some(pq_mgr_b.clone()), Some(pq_kp_b.clone()), 0x42);
		let pm_c = make_pm(km_c, None, None, 0x43);

		// Helper to pump wire buffers between two PeerManagers until quiescent.
		let pump = |pm1: &PeerManager<_, _, _, _, _, _, _, _>,
		            d1: &mut TestDesc,
		            pm2: &PeerManager<_, _, _, _, _, _, _, _>,
		            d2: &mut TestDesc| {
			for _ in 0..16 {
				pm1.process_events();
				pm2.process_events();
				let b1 = core::mem::take(&mut *d1.out.lock().unwrap());
				let b2 = core::mem::take(&mut *d2.out.lock().unwrap());
				if b1.is_empty() && b2.is_empty() {
					break;
				}
				if !b1.is_empty() {
					pm2.read_event(d2, &b1).unwrap();
				}
				if !b2.is_empty() {
					pm1.read_event(d1, &b2).unwrap();
				}
			}
		};

		// 1. Alice connects to Bob using LIVE hybrid PQNoise (version 0x01)!
		let mut desc_ab = TestDesc { id: 1, out: Arc::new(Mutex::new(Vec::new())) };
		let mut desc_ba = TestDesc { id: 2, out: Arc::new(Mutex::new(Vec::new())) };
		let act1_pq = pm_a
			.new_outbound_connection_pq(id_b, pq_kp_b.encapsulation_key_bytes(), desc_ab.clone(), None)
			.unwrap();
		assert_eq!(act1_pq.len(), crate::ln::pq_transport::PQ_ACT_ONE_LEN);
		pm_b.new_inbound_connection(desc_ba.clone(), None).unwrap();
		// Feed Act 1 in two chunks (first 60 bytes then remainder) to test streaming 0x01 upgrade!
		pm_b.read_event(&mut desc_ba, &act1_pq[..60]).unwrap();
		pm_b.read_event(&mut desc_ba, &act1_pq[60..]).unwrap();
		pump(&pm_a, &mut desc_ab, &pm_b, &mut desc_ba);

		assert_eq!(pm_a.peer_uses_pq_transport(&id_b), Some(true));
		assert_eq!(pm_b.peer_uses_pq_transport(&id_a), Some(true));
		let peer_b_view = pm_a.peer_by_node_id(&id_b).expect("Alice connected to Bob");
		assert!(peer_b_view.init_features.supports_pq_transport_mlkem());
		assert!(peer_b_view.init_features.supports_pq_onion_mlkem());
		assert!(peer_b_view.init_features.supports_p2mr_hashstone_tree());

		// 2. Charlie connects to the SAME inbound Bob using classical BOLT 8 (0x00) simultaneously!
		let mut desc_cb = TestDesc { id: 3, out: Arc::new(Mutex::new(Vec::new())) };
		let mut desc_bc = TestDesc { id: 4, out: Arc::new(Mutex::new(Vec::new())) };
		let act1_classical = pm_c.new_outbound_connection(id_b, desc_cb.clone(), None).unwrap();
		assert_eq!(act1_classical.len(), 50);
		pm_b.new_inbound_connection(desc_bc.clone(), None).unwrap();
		pm_b.read_event(&mut desc_bc, &act1_classical).unwrap();
		pump(&pm_c, &mut desc_cb, &pm_b, &mut desc_bc);

		assert_eq!(pm_b.peer_uses_pq_transport(&id_c), Some(false));
		assert_eq!(pm_c.peer_uses_pq_transport(&id_b), Some(false));

		// 3. Alice opens a live HashstoneTree PQ channel to Bob over the encrypted PQNoise link!
		let cid = ChannelId([0xee; 32]);
		let negotiated = pq_mgr_a
			.initiate_channel(id_b, cid, 1_000_000, 100_000_000, None)
			.unwrap();
		assert_eq!(negotiated.channel_crypto_type(), ChannelCryptoType::P2mrHashstoneTree);
		pump(&pm_a, &mut desc_ab, &pm_b, &mut desc_ba);

		let events_a = pq_mgr_a.get_and_clear_pending_events();
		let funding_spk = match events_a.as_slice() {
			[PqChannelEvent::FundingGenerationReady { output_script, channel_value_satoshis, .. }] => {
				assert_eq!(*channel_value_satoshis, 1_000_000);
				assert_eq!(output_script.len(), 34);
				assert_eq!(output_script.as_bytes()[0], 0x52); // OP_2 witness v2 P2MR
				output_script.clone()
			},
			other => panic!("expected FundingGenerationReady, got {:?}", other),
		};
		assert_eq!(funding_spk.len(), 34);

		// Fund & mark confirmed on both peers.
		let outpoint = OutPoint { txid: Txid::from_slice(&[0x77; 32]).unwrap(), vout: 0 };
		pq_mgr_a.funding_transaction_generated(cid, outpoint).unwrap();
		pump(&pm_a, &mut desc_ab, &pm_b, &mut desc_ba);
		pq_mgr_a.mark_funding_confirmed(cid).unwrap();
		pq_mgr_b.mark_funding_confirmed(cid).unwrap();
		pump(&pm_a, &mut desc_ab, &pm_b, &mut desc_ba);

		assert!(pq_mgr_a
			.get_and_clear_pending_events()
			.iter()
			.any(|e| matches!(e, PqChannelEvent::ChannelReady { .. })));
		assert!(pq_mgr_b
			.get_and_clear_pending_events()
			.iter()
			.any(|e| matches!(e, PqChannelEvent::ChannelReady { .. })));

		// 4. Send an HTLC carrying a real ML-KEM-768 PqOnionPacket over live PQNoise!
		let preimage = PaymentPreimage([0x5a; 32]);
		let payment_hash = PaymentHash(*Sha256::hash(&preimage.0).as_byte_array());
		let hop_payload = b"shrincsnet-live-pq-onion-payload".to_vec();
		let (pq_onion, _) = construct_pq_onion_packet(
			&[PqOnionHopSpec {
				node_id: id_b,
				mlkem_ek: pq_kp_b.encapsulation_key_bytes(),
				payload: hop_payload.clone(),
				encaps_seed: [0x62; 32],
			}],
			&SecretKey::from_slice(&[0x61; 32]).unwrap(),
			&payment_hash.0,
		)
		.unwrap();
		let mut pq_onion_wire = Vec::new();
		pq_onion.write(&mut pq_onion_wire).unwrap();
		let htlc_id = pq_mgr_a
			.send_htlc(cid, 50_000_000, payment_hash, 500_000, pq_onion_wire)
			.unwrap();
		pump(&pm_a, &mut desc_ab, &pm_b, &mut desc_ba);

		// Bob receives the HTLC, decapsulates the ML-KEM-768 PQ onion, and fulfills!
		let events_b = pq_mgr_b.get_and_clear_pending_events();
		match events_b.as_slice() {
			[PqChannelEvent::HtlcReceived {
				htlc_id: recv_id,
				amount_msat,
				pq_onion_bytes,
				..
			}] => {
				assert_eq!(*recv_id, htlc_id);
				assert_eq!(*amount_msat, 50_000_000);
				let decoded_onion = PqOnionPacket::read(&mut &pq_onion_bytes[..]).unwrap();
				let km_b_peel = KeysManager::new(&[0x22; 32], 1_700_000_000, 0, true);
				let peeled =
					peel_pq_onion_hop(&decoded_onion, &km_b_peel, &pq_kp_b, &payment_hash.0)
						.unwrap();
				match peeled {
					PqPeeledHop::Final { payload, .. } => assert_eq!(payload, hop_payload),
					other => panic!("expected Final PQ onion hop, got {:?}", other),
				}
			},
			other => panic!("expected HtlcReceived, got {:?}", other),
		}

		pq_mgr_b.fulfill_htlc(cid, htlc_id, preimage).unwrap();
		pump(&pm_a, &mut desc_ab, &pm_b, &mut desc_ba);
		assert!(pq_mgr_a
			.get_and_clear_pending_events()
			.iter()
			.any(|e| matches!(e, PqChannelEvent::HtlcFulfilled { payment_preimage, .. } if *payment_preimage == preimage)));

		let chans_a = pq_mgr_a.list_channels();
		assert_eq!(chans_a.len(), 1);
		assert_eq!(chans_a[0].local_balance_msat, 850_000_000);
		assert_eq!(chans_a[0].remote_balance_msat, 150_000_000);
		// HashstoneTree always dual-signs both leaves (commits 0, 1, 2 consumed 3 of 8 leaves).
		assert_eq!(chans_a[0].shrincs_funding_remaining, Some(5));

		// 5. Cooperatively close over live PQNoise using the triple-bagged PQ emergency leaf!
		pq_mgr_a.close_channel(cid, alice_close_spk, 500, true).unwrap();
		pump(&pm_a, &mut desc_ab, &pm_b, &mut desc_ba);

		let close_ev_a = pq_mgr_a.get_and_clear_pending_events();
		let close_ev_b = pq_mgr_b.get_and_clear_pending_events();
		let tx_a = match close_ev_a.as_slice() {
			[PqChannelEvent::ClosingTxReadyToBroadcast {
				closing_tx,
				emergency_shrincs_leaf,
				..
			}] => {
				assert!(*emergency_shrincs_leaf);
				closing_tx.clone()
			},
			other => panic!("expected ClosingTxReadyToBroadcast on Alice, got {:?}", other),
		};
		let tx_b = match close_ev_b.as_slice() {
			[PqChannelEvent::ClosingTxReadyToBroadcast {
				closing_tx,
				emergency_shrincs_leaf,
				..
			}] => {
				assert!(*emergency_shrincs_leaf);
				closing_tx.clone()
			},
			other => panic!("expected ClosingTxReadyToBroadcast on Bob, got {:?}", other),
		};
		assert_eq!(tx_a.compute_txid(), tx_b.compute_txid());
		assert_eq!(pq_mgr_a.list_channels()[0].phase, PqChannelPhase::Closed);
		// Cooperative close uses the shallow 564 B unbalanced closing spine, leaving commitment leaves at 5!
		assert_eq!(pq_mgr_a.list_channels()[0].shrincs_funding_remaining, Some(5));
	}

	#[test]
	fn hashstone_tree_unilateral_fast_and_triple_bagged_emergency_force_close_with_htlcs() {
		let (mut alice, mut bob, _, _) =
			open_connected_pair_with_mode(PqChannelMode::HashstoneTree, 3);

		// Add an HTLC on commitment #1 so both fast and triple-bagged emergency leaves are dual-signed.
		let preimage = PaymentPreimage([0x4c; 32]);
		let payment_hash = PaymentHash(*Sha256::hash(&preimage.0).as_byte_array());
		alice.add_htlc(true, 45_000_000, payment_hash, 500_000).unwrap();
		bob.add_htlc(true, 45_000_000, payment_hash, 500_000).unwrap();

		let cs_ab = alice.sign_next_remote_commitment().unwrap();
		let PqWireMessage::CommitmentSigned(cs_ab) =
			wire_roundtrip(&PqWireMessage::CommitmentSigned(cs_ab))
		else {
			unreachable!()
		};
		assert_eq!(cs_ab.htlc_signatures.len(), 1);
		assert_eq!(cs_ab.emergency_htlc_signatures.len(), 1);
		let raa_ba = bob.receive_commitment_signed(&cs_ab).unwrap();
		alice.receive_revoke_and_ack(&raa_ba).unwrap();

		let cs_ba = bob.sign_next_remote_commitment().unwrap();
		let raa_ab = alice.receive_commitment_signed(&cs_ba).unwrap();
		bob.receive_revoke_and_ack(&raa_ab).unwrap();

		let funding_txout = alice.funding_txout().unwrap();
		let funding_tree = alice.funding_tree().unwrap();
		let a_pub = alice.signer.pubkeys().clone();
		let b_pub = bob.signer.pubkeys().clone();
		let a_keys = a_pub.role_keys(PqRole::Funding);
		let b_keys = b_pub.role_keys(PqRole::Funding);
		let ordered = if funding_tree.local_first { [a_keys, b_keys] } else { [b_keys, a_keys] };

		let dest_a = p2mr_script_pubkey(&[0xaa; 32]);
		let dest_b = p2mr_script_pubkey(&[0xbb; 32]);
		let empty_preimages = new_hash_map();

		// 1. Alice unilaterally force-closes via the TRIPLE-BAGGED PQ EMERGENCY leaf!
		let emerg_bundle = alice
			.build_holder_force_close_with_emergency(dest_a, &empty_preimages, 500, false, true)
			.unwrap();
		verify_p2mr_witness_for_mode(
			PqChannelMode::HashstoneTree,
			true,
			&emerg_bundle.commitment_tx,
			&funding_txout,
			&ordered,
			&[],
		);
		// Verify Alice's local emergency funding SHRINCS sig used the 564 B shallow closing leaf!
		let wit_lens: Vec<usize> =
			emerg_bundle.commitment_tx.input[0].witness.iter().map(|w| w.len()).collect();
		assert!(wit_lens.contains(&564), "expected 564 B shallow SHRINCS sig: {:?}", wit_lens);

		// Verify triple-bagged delayed to_local claim tx!
		let to_local_tx = emerg_bundle.to_local_claim_tx.expect("emergency to_local claim");
		let to_local_vout = to_local_tx.input[0].previous_output.vout as usize;
		let a_del = alice.signer.pubkeys().role_keys(PqRole::DelayedPayment);
		verify_p2mr_witness_for_mode(
			PqChannelMode::HashstoneTree,
			true,
			&to_local_tx,
			&emerg_bundle.commitment_tx.output[to_local_vout],
			&[a_del],
			&[],
		);

		// Verify triple-bagged HTLC-timeout tx using per-commitment depth-8 HTLC SHRINCS keys!
		assert_eq!(emerg_bundle.htlc_txs.len(), 1);
		let htlc_tx = &emerg_bundle.htlc_txs[0];
		let htlc_vout = htlc_tx.input[0].previous_output.vout as usize;
		let a_htlc_shrincs = alice.signer.per_commitment_htlc_shrincs_pubkey(1, true).unwrap();
		let b_htlc_shrincs = bob.signer.per_commitment_htlc_shrincs_pubkey(1, false).unwrap();
		let a_htlc_keys = (
			&alice.signer.pubkeys().htlc_secp,
			&alice.signer.pubkeys().htlc_p521,
			&a_htlc_shrincs,
		);
		let b_htlc_keys = (
			&bob.signer.pubkeys().htlc_secp,
			&bob.signer.pubkeys().htlc_p521,
			&b_htlc_shrincs,
		);
		verify_p2mr_witness_for_mode(
			PqChannelMode::HashstoneTree,
			true,
			htlc_tx,
			&emerg_bundle.commitment_tx.output[htlc_vout],
			&[a_htlc_keys, b_htlc_keys],
			&[],
		);

		// 2. Bob unilaterally force-closes via the FAST MuSig2 leaf!
		let fast_bundle = bob
			.build_holder_force_close_with_emergency(dest_b, &empty_preimages, 500, false, false)
			.unwrap();
		verify_p2mr_witness_for_mode(
			PqChannelMode::HashstoneTree,
			false,
			&fast_bundle.commitment_tx,
			&funding_txout,
			&ordered,
			&[],
		);
	}

	#[test]
	fn turn_based_baton_passing_and_reconnect_exact_replay() {
		let (mut alice, mut bob, _, _) =
			open_connected_pair_with_mode(PqChannelMode::HashstoneTree, 3);
		// Exactly one peer starts HoldIdle and the other WaitIdle!
		assert_ne!(alice.turn_state(), bob.turn_state());
		let (holder, waiter) = if alice.turn_state() == PqTurnState::HoldIdle {
			(&mut alice, &mut bob)
		} else {
			(&mut bob, &mut alice)
		};
		assert_eq!(holder.turn_state(), PqTurnState::HoldIdle);
		assert_eq!(waiter.turn_state(), PqTurnState::WaitIdle);

		// Waiter requests the turn baton via pq_update_noop -> holder yields via pq_yield!
		let noop = waiter.request_turn().unwrap();
		let PqWireMessage::UpdateNoop(noop) = wire_roundtrip(&PqWireMessage::UpdateNoop(noop))
		else {
			unreachable!()
		};
		let y = holder.receive_update_noop(&noop).unwrap().expect("immediate yield");
		let PqWireMessage::Yield(y) = wire_roundtrip(&PqWireMessage::Yield(y)) else {
			unreachable!()
		};
		waiter.receive_yield(&y).unwrap();
		assert_eq!(holder.turn_state(), PqTurnState::WaitIdle);
		assert_eq!(waiter.turn_state(), PqTurnState::HoldIdle);

		// New holder starts a turn, signs commitment #1, then disconnects BEFORE delivery!
		let preimage = PaymentPreimage([0x55; 32]);
		let payment_hash = PaymentHash(*Sha256::hash(&preimage.0).as_byte_array());
		let offered_by_opener = waiter.is_opener;
		waiter.add_htlc(offered_by_opener, 10_000_000, payment_hash, 500_000).unwrap();
		holder.add_htlc(offered_by_opener, 10_000_000, payment_hash, 500_000).unwrap();
		assert_eq!(waiter.turn_state(), PqTurnState::Building);

		let orig_cs = waiter.sign_next_remote_commitment().unwrap();
		assert_eq!(waiter.turn_state(), PqTurnState::Signed);
		let rem_before_reestablish = waiter.shrincs_funding_remaining();

		// Reconnect: both sides exchange pq_channel_reestablish; waiter replays exact cached CS
		// WITHOUT consuming any additional SHRINCS leaf!
		let reest_holder = holder.build_channel_reestablish().unwrap();
		let PqWireMessage::ChannelReestablish(reest_holder) =
			wire_roundtrip(&PqWireMessage::ChannelReestablish(reest_holder))
		else {
			unreachable!()
		};
		let replays = waiter.receive_channel_reestablish(&reest_holder).unwrap();
		assert_eq!(waiter.shrincs_funding_remaining(), rem_before_reestablish);
		assert_eq!(replays.len(), 1);
		let PqWireMessage::CommitmentSigned(replayed_cs) = &replays[0] else {
			panic!("expected cached CommitmentSigned replay");
		};
		assert_eq!(replayed_cs, &orig_cs);

		// Delivering the replayed CS completes the turn cleanly!
		let raa = holder.receive_commitment_signed(replayed_cs).unwrap();
		waiter.receive_revoke_and_ack(&raa).unwrap();
		let counter_cs = holder.sign_next_remote_commitment().unwrap();
		let final_raa = waiter.receive_commitment_signed(&counter_cs).unwrap();
		holder.receive_revoke_and_ack(&final_raa).unwrap();
		assert_eq!(waiter.turn_state(), PqTurnState::HoldIdle);
		assert_eq!(holder.turn_state(), PqTurnState::WaitIdle);
	}
}
