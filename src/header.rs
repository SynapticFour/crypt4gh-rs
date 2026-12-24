use std::collections::HashSet;

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{self, ChaCha20Poly1305, Key, KeyInit, Nonce};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::le_u32;

use crate::kx::{Keypair, PublicKey, SecretKey};
use crate::Keys;

use super::SEGMENT_SIZE;
use crate::error::Crypt4GHError;
const MAGIC_NUMBER: &[u8; 8] = b"crypt4gh";
const VERSION: u32 = 1;

#[derive(PartialEq)]
enum HeaderPacketType {
	DataEnc = 0,
	EditList = 1,
}

impl HeaderPacketType {
	/// Four-byte little-endian packet type, as written in a header packet.
	fn to_bytes(&self) -> Vec<u8> {
		match self {
			Self::DataEnc => 0_u32,
			Self::EditList => 1_u32,
		}
		.to_le_bytes()
		.to_vec()
	}

	fn from_bytes(bytes: &[u8]) -> Option<Self> {
		match le_u32(bytes)? {
			0 => Some(Self::DataEnc),
			1 => Some(Self::EditList),
			_ => None,
		}
	}
}

struct HeaderPackets {
	/// Bodies of data_encryption_parameters packets (method and session key); wiped on drop.
	data_enc_packets: Zeroizing<Vec<Vec<u8>>>,
	edit_list_packet: Option<Vec<u8>>,
}

/// Data encryption method `chacha20_ietf_poly1305` (format version 1).
pub const DATA_METHOD_CHACHA20: u32 = 0;
/// Data encryption method `chacha20_ietf_poly1305_with_AEAD` (hts-specs PR #736, draft):
/// each segment authenticates `sequence_number + index` as additional data.
pub const DATA_METHOD_CHACHA20_AEAD: u32 = 1;

/// A data key from a `data_encryption_parameters` packet. The key is wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct DataKey {
	/// The 32-byte ChaCha20-Poly1305 key.
	pub key: [u8; 32],
	/// `Some` in AEAD mode: the sequence number paired with this key.
	pub sequence_number: Option<u64>,
}

impl Drop for DataKey {
	fn drop(&mut self) {
		self.key.zeroize();
	}
}

impl zeroize::ZeroizeOnDrop for DataKey {}

impl std::fmt::Debug for DataKey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("DataKey")
			.field("key", &"<redacted>")
			.field("sequence_number", &self.sequence_number)
			.finish()
	}
}

impl DataKey {
	/// A version-1 key (no sequence number).
	pub fn plain(key: [u8; 32]) -> Self {
		Self {
			key,
			sequence_number: None,
		}
	}

	/// True in AEAD mode.
	pub fn is_aead(&self) -> bool {
		self.sequence_number.is_some()
	}

	/// The additional authenticated data for the segment at `index` in this file.
	pub(crate) fn aad(&self, index: u64) -> [u8; 8] {
		self.sequence_number
			.map_or([0; 8], |sequence| sequence.wrapping_add(index).to_le_bytes())
	}
}

/// Contains the parsed data of the packets
pub struct DecryptedHeaderPackets {
	/// The 32-byte data keys, in the order of their packets
	pub data_enc_packets: Vec<Vec<u8>>,
	/// The same keys with their sequence numbers (AEAD mode)
	pub data_keys: Vec<DataKey>,
	/// The packets that are an edit list
	pub edit_list_packet: Option<Vec<u64>>,
}

/// Contains the basic information of the header.
#[derive(Serialize, Deserialize, Debug)]
pub struct HeaderInfo {
	/// A “magic” string for file type identification. It should be the ASCII representation of the string "crypt4gh".
	pub magic_number: [u8; 8],
	/// A version number (four-byte little-endian). The current version is 1.
	pub version: u32,
	/// The number of packets that the header contains.
	pub packets_count: u32,
}

/// Constructs an encrypted data packet
pub fn make_packet_data_enc(encryption_method: usize, session_key: &[u8; 32]) -> Vec<u8> {
	[
		HeaderPacketType::DataEnc.to_bytes(),
		(encryption_method as u32).to_le_bytes().to_vec(),
		session_key.to_vec(),
	]
	.concat()
}

/// Constructs an edit list packet
pub fn make_packet_data_edit_list(edit_list: Vec<usize>) -> Vec<u8> {
	[
		HeaderPacketType::EditList.to_bytes(),
		(edit_list.len() as u32).to_le_bytes().to_vec(),
		edit_list
			.into_iter()
			.flat_map(|n| (n as u64).to_le_bytes().to_vec())
			.collect(),
	]
	.concat()
}

fn encrypt_x25519_chacha20_poly1305(
	data: &[u8],
	seckey: &[u8],
	recipient_pubkey: &[u8],
) -> Result<Vec<u8>, Crypt4GHError> {
	let server_sk = SecretKey::try_from(seckey.get(..SecretKey::BYTES).unwrap_or_default())
		.map_err(|_| Crypt4GHError::BadClientPrivateKey)?;
	let client_pk = PublicKey::try_from(recipient_pubkey).map_err(|_| Crypt4GHError::BadServerPublicKey)?;

	let pubkey = server_sk.public_key();

	log::debug!("   public key({}): {:02x?}", pubkey.as_ref().len(), pubkey.as_ref());
	log::debug!(
		"   recipient public key({}): {:02x?}",
		recipient_pubkey.len(),
		recipient_pubkey
	);

	// TODO: Make sure this doesn't exceed 2^32 executions, otherwise implement a counter and/or other countermeasures against repeats
	let mut nonce = Nonce::default();
	crate::keys::random_bytes(&mut nonce)?;

	let keypair = Keypair::from(server_sk);
	let server_session_keys = keypair
		.session_keys_from(&client_pk)
		.map_err(|_| Crypt4GHError::BadSharedKey)?;
	let shared_key = Zeroizing::new(Key::from(*server_session_keys.rx.as_ref()));

	let cipher = ChaCha20Poly1305::new(&shared_key);

	let ciphertext = cipher
		.encrypt(&nonce, data)
		.map_err(|err| Crypt4GHError::UnableToEncryptPacket(err.to_string()))?;

	Ok([pubkey.as_ref(), nonce.as_slice(), ciphertext.as_slice()].concat())
}

/// Computes the encrypted part, using all keys
///
/// Given a set of keys and a vector of bytes, it iterates the keys and for every valid key (key.method == 0), it encrypts the packet.
/// It uses chacha20 and poly1305 to encrypt the packet. It returns a set of encrypted segments that represent the packet for every key.
///
/// * `packet` is a vector of bytes of information to be encrypted
/// * `keys` is a unique collection of keys with `key.method` == 0
pub fn encrypt(packet: &[u8], keys: &HashSet<Keys>) -> Result<Vec<Vec<u8>>, Crypt4GHError> {
	keys.iter()
		.filter(|key| key.method == 0)
		.map(
			|key| match encrypt_x25519_chacha20_poly1305(packet, &key.privkey, &key.recipient_pubkey) {
				Ok(session_key) => Ok([u32::from(key.method).to_le_bytes().to_vec(), session_key].concat()),
				Err(e) => Err(e),
			},
		)
		.collect()
}

/// Serializes the header.
///
/// Returns [ Magic "crypt4gh" + version + packet count + header packets... ] serialized.
pub fn serialize(packets: Vec<Vec<u8>>) -> Vec<u8> {
	log::info!("Serializing the header ({} packets)", packets.len());
	[
		MAGIC_NUMBER.to_vec(),
		{ VERSION }.to_le_bytes().to_vec(),
		(packets.len() as u32).to_le_bytes().to_vec(),
		packets
			.into_iter()
			.flat_map(|packet| [((packet.len() + 4) as u32).to_le_bytes().to_vec(), packet].concat())
			.collect::<Vec<u8>>(),
	]
	.concat()
}

fn decrypt(
	encrypted_packets: Vec<Vec<u8>>,
	keys: &[Keys],
	sender_pubkey: &Option<Vec<u8>>,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
	let mut decrypted_packets: Vec<Vec<u8>> = Vec::new();
	let mut opened_by = Vec::new();
	let mut ignored_packets = Vec::new();

	for packet in encrypted_packets {
		match decrypt_packet(&packet, keys, sender_pubkey) {
			Ok((key_index, mut decrypted_packet)) => {
				// A file for several recipients holds each packet once per recipient. With the keys of
				// more than one of them, keep one copy: two edit lists would be an error.
				let is_copy = opened_by
					.iter()
					.zip(&decrypted_packets)
					.any(|(&other, packet)| other != key_index && *packet == decrypted_packet);
				if is_copy {
					decrypted_packet.zeroize();
				} else {
					opened_by.push(key_index);
					decrypted_packets.push(decrypted_packet);
				}
			},
			Err(e) => {
				log::warn!("Ignoring packet because: {}", e);
				ignored_packets.push(packet);
			},
		}
	}

	(decrypted_packets, ignored_packets)
}

/// Decrypts a header packet with the first of `keys` that opens it. Returns the key's index and
/// the plaintext, or the error of the last key tried.
fn decrypt_packet(
	packet: &[u8],
	keys: &[Keys],
	sender_pubkey: &Option<Vec<u8>>,
) -> Result<(usize, Vec<u8>), Crypt4GHError> {
	let packet_encryption_method = le_u32(packet).ok_or(Crypt4GHError::ReadPacketEncryptionMethod)?;

	log::debug!("Header Packet Encryption Method: {}", packet_encryption_method);

	let mut error = Crypt4GHError::UnableToEncryptPacket("Error encrypting".to_string());
	for (index, key) in keys.iter().enumerate() {
		if packet_encryption_method != u32::from(key.method) {
			continue;
		}

		match packet_encryption_method {
			0 => match decrypt_x25519_chacha20_poly1305(&packet[4..], &key.privkey, sender_pubkey) {
				Ok(plaintext_packet) => return Ok((index, plaintext_packet)),
				Err(e) => error = e,
			},
			n => return Err(Crypt4GHError::BadHeaderEncryptionMethod(n)),
		}
	}
	Err(error)
}

fn decrypt_x25519_chacha20_poly1305(
	encrypted_part: &[u8],
	privkey: &[u8],
	sender_pubkey: &Option<Vec<u8>>,
) -> Result<Vec<u8>, Crypt4GHError> {
	// 32-byte peer public key + 12-byte nonce, then ciphertext and tag.
	if encrypted_part.len() < 44 {
		return Err(Crypt4GHError::UnableToDecryptBlock(
			encrypted_part.to_vec(),
			"header packet too short".to_string(),
		));
	}
	let peer_pubkey = &encrypted_part[0..32];

	if sender_pubkey.is_some() && sender_pubkey.clone().unwrap().as_slice() != peer_pubkey {
		return Err(Crypt4GHError::InvalidPeerPubPkey);
	}

	let nonce = Nonce::try_from(&encrypted_part[32..44]).map_err(|_| Crypt4GHError::NoNonce)?;
	let packet_data = &encrypted_part[44..];

	let client_sk = SecretKey::try_from(privkey.get(..SecretKey::BYTES).unwrap_or_default())
		.map_err(|_| Crypt4GHError::BadClientPrivateKey)?;
	let server_pk = PublicKey::try_from(peer_pubkey).map_err(|_| Crypt4GHError::BadServerPublicKey)?;

	let keypair = Keypair::from(client_sk);
	let client_session_keys = keypair
		.session_keys_to(&server_pk)
		.map_err(|_| Crypt4GHError::BadSharedKey)?;
	let shared_key = Zeroizing::new(Key::from(*client_session_keys.tx.as_ref()));

	let cipher = ChaCha20Poly1305::new(&shared_key);

	log::debug!("    peer pubkey: {:02x?}", peer_pubkey);
	log::debug!("    nonce: {:02x?}", nonce);
	log::debug!("    encrypted data ({}): {:02x?}", packet_data.len(), packet_data);

	let plaintext = cipher
		.decrypt(&nonce, packet_data)
		.map_err(|err| Crypt4GHError::UnableToDecryptBlock(packet_data.to_vec(), err.to_string()))?;

	Ok(plaintext)
}

/// Splits decrypted header packets by type. The input is wiped: it holds session keys.
fn partition_packets(packets: Vec<Vec<u8>>) -> Result<HeaderPackets, Crypt4GHError> {
	let mut packets = Zeroizing::new(packets);
	let mut enc_packets = Zeroizing::new(Vec::new());
	let mut edits = None;

	for packet in packets.iter() {
		let packet_type = HeaderPacketType::from_bytes(packet).ok_or(Crypt4GHError::InvalidPacketType)?;

		match packet_type {
			HeaderPacketType::DataEnc => {
				enc_packets.push(packet[4..].to_vec());
			},
			HeaderPacketType::EditList => {
				match edits {
					None => edits = Some(packet[4..].to_vec()),
					Some(_) => return Err(Crypt4GHError::TooManyEditListPackets),
				};
			},
		}
	}
	packets.zeroize();

	Ok(HeaderPackets {
		data_enc_packets: enc_packets,
		edit_list_packet: edits,
	})
}

/// `data_encryption_parameters` body (spec 3.2.3): method, then the 32-byte key, and in AEAD mode
/// an `le_uint64` sequence number. Anything after that is padding (spec 3.2.1) and is ignored.
fn parse_enc_packet(packet: &[u8]) -> Result<DataKey, Crypt4GHError> {
	let key = |range: std::ops::Range<usize>| -> Result<[u8; 32], Crypt4GHError> {
		packet
			.get(range)
			.and_then(|k| <[u8; 32]>::try_from(k).ok())
			.ok_or(Crypt4GHError::NoKey)
	};
	match le_u32(packet) {
		Some(DATA_METHOD_CHACHA20) => Ok(DataKey::plain(key(4..36)?)),
		Some(DATA_METHOD_CHACHA20_AEAD) => {
			let sequence = packet
				.get(36..44)
				.and_then(|n| <[u8; 8]>::try_from(n).ok())
				.ok_or(Crypt4GHError::NoKey)?;
			Ok(DataKey {
				key: key(4..36)?,
				sequence_number: Some(u64::from_le_bytes(sequence)),
			})
		},
		Some(method) => Err(Crypt4GHError::UnsupportedEncryptionMethod(method)),
		None => Err(Crypt4GHError::NoKey),
	}
}

/// Constructs a `data_encryption_parameters` packet for AEAD mode (hts-specs PR #736, draft).
pub fn make_packet_data_enc_aead(session_key: &[u8; 32], sequence_number: u64) -> Vec<u8> {
	[
		HeaderPacketType::DataEnc.to_bytes(),
		DATA_METHOD_CHACHA20_AEAD.to_le_bytes().to_vec(),
		session_key.to_vec(),
		sequence_number.to_le_bytes().to_vec(),
	]
	.concat()
}

/// `data_edit_list` body (spec 3.2.4): `number_lengths`, then that many `le_uint64` lengths.
/// Anything after them is padding (spec 3.2.1) and is ignored.
fn parse_edit_list_packet(packet: &[u8]) -> Result<Vec<u64>, Crypt4GHError> {
	let nb_lengths = le_u32(packet).ok_or(Crypt4GHError::NoEditListLength)? as usize;
	log::debug!("Edit list length: {}", nb_lengths);

	let lengths = packet
		.get(4..)
		.and_then(|rest| rest.get(..nb_lengths.checked_mul(8)?))
		.ok_or(Crypt4GHError::InvalidEditList)?;

	let (lengths, rest) = lengths.as_chunks::<8>();
	debug_assert!(rest.is_empty());
	Ok(lengths.iter().map(|n| u64::from_le_bytes(*n)).collect())
}

/// Gets data packets and edit list packets from the encrypted packets.
///
/// Decrypts the encrypted packets and partitions the encrypted packets in two groups,
/// the data packets and the edit list packets. Finally, it parses the packets.
pub fn deconstruct_header_body(
	encrypted_packets: Vec<Vec<u8>>,
	keys: &[Keys],
	sender_pubkey: &Option<Vec<u8>>,
) -> Result<DecryptedHeaderPackets, Crypt4GHError> {
	let (packets, _) = decrypt(encrypted_packets, keys, sender_pubkey);

	if packets.is_empty() {
		return Err(Crypt4GHError::NoSupportedEncryptionMethod);
	}

	let HeaderPackets {
		data_enc_packets,
		edit_list_packet,
	} = partition_packets(packets)?;

	// Spec 2.4 and 3.3.3: at least one data_encryption_parameters packet must be readable.
	if data_enc_packets.is_empty() {
		return Err(Crypt4GHError::NoSupportedEncryptionMethod);
	}

	let data_keys = data_enc_packets
		.iter()
		.map(|d| parse_enc_packet(d))
		.collect::<Result<Vec<_>, Crypt4GHError>>()?;

	// Spec 3.3.3 (SHOULD) and the AEAD draft (MUST): all data keys use the same method.
	if data_keys.iter().any(DataKey::is_aead) && !data_keys.iter().all(DataKey::is_aead) {
		return Err(Crypt4GHError::MixedDataEncryptionMethods);
	}

	let edit_list = match edit_list_packet {
		Some(packet) => Some(parse_edit_list_packet(&packet)?),
		None => None,
	};

	Ok(DecryptedHeaderPackets {
		data_enc_packets: data_keys.iter().map(|k| k.key.to_vec()).collect(),
		data_keys,
		edit_list_packet: edit_list,
	})
}

/// Deserializes the data info from the header bytes.
///
/// Reads the magic number, the version and the number of packets from the bytes.
pub fn deconstruct_header_info(
	header_info_file: &[u8; std::mem::size_of::<HeaderInfo>()],
) -> Result<HeaderInfo, Crypt4GHError> {
	let header_info =
		// The array is exactly 16 bytes, so these reads cannot fail.
		HeaderInfo {
			magic_number: header_info_file[0..8].try_into().expect("8-byte magic"),
			version: le_u32(&header_info_file[8..]).expect("4-byte version"),
			packets_count: le_u32(&header_info_file[12..]).expect("4-byte packet count"),
		};

	if &header_info.magic_number != MAGIC_NUMBER {
		return Err(Crypt4GHError::MagicStringError);
	}

	if header_info.version != VERSION {
		return Err(Crypt4GHError::InvalidCrypt4GHVersion(header_info.version));
	}

	Ok(header_info)
}

/// Reencrypts the header.
///
/// Decrypts the header using the `keys` and then, encrypts the content again for every
/// key in `recipient_keys`. If trim is specified, the packets that cannot be decrypted are discarded.
pub fn reencrypt(
	header_packets: Vec<Vec<u8>>,
	keys: &[Keys],
	recipient_keys: &HashSet<Keys>,
	trim: bool,
) -> Result<Vec<Vec<u8>>, Crypt4GHError> {
	log::info!("Reencrypting the header");

	let (decrypted_packets, mut ignored_packets) = decrypt(header_packets, keys, &None);
	let decrypted_packets = Zeroizing::new(decrypted_packets);

	if decrypted_packets.is_empty() {
		Err(Crypt4GHError::NoValidHeaderPacket)
	} else {
		let mut packets = Vec::new();
		for packet in decrypted_packets.iter() {
			packets.extend(encrypt(packet, recipient_keys)?);
		}

		if !trim {
			packets.append(&mut ignored_packets);
		}

		Ok(packets)
	}
}

/// Plaintext intervals `[start, end)` that an edit list keeps (spec 4.2); `None` is open-ended.
fn kept_intervals(edits: &[u64]) -> Vec<(u64, Option<u64>)> {
	if edits.is_empty() {
		return vec![(0, None)];
	}
	let mut kept = Vec::new();
	let mut pos = 0_u64;
	let mut lengths = edits.iter().copied();
	while let Some(discard) = lengths.next() {
		pos = pos.saturating_add(discard);
		match lengths.next() {
			None => kept.push((pos, None)),
			Some(keep) => {
				let end = pos.saturating_add(keep);
				if keep > 0 {
					kept.push((pos, Some(end)));
				}
				pos = end;
			},
		}
	}
	kept
}

/// For `rearrange`: which data segments to copy (inclusive index ranges, `None` = to the end)
/// and the edit list for the new file, so that decrypting the new file yields bytes
/// `[range_start, range_start + range_span)` of what the old file decrypts to (after its own
/// edit list, if any).
fn plan_rearrangement(
	existing_edits: &[u64],
	range_start: u64,
	range_span: Option<u64>,
) -> (Vec<(u64, Option<u64>)>, Vec<u64>) {
	let segment = SEGMENT_SIZE as u64;
	let range_end = range_span.map(|span| range_start.saturating_add(span));

	// Map the requested output range back onto plaintext intervals of the old file.
	let mut wanted = Vec::new();
	let mut out_pos = 0_u64; // position in the old file's edited output
	for (start, end) in kept_intervals(existing_edits) {
		let len = end.map(|end| end - start);
		let out_end = len.map(|len| out_pos + len);
		let lo = range_start.max(out_pos);
		let hi = match (range_end, out_end) {
			(Some(a), Some(b)) => Some(a.min(b)),
			(a, b) => a.or(b),
		};
		if hi.is_none_or(|hi| lo < hi) {
			// The old edit list comes from the file: a forged one can start near 2^64. No data exists
			// there, so saturated positions select nothing.
			let first = start.saturating_add(lo - out_pos);
			let end = hi.map(|hi| start.saturating_add(hi - out_pos));
			if end.is_none_or(|end| first < end) {
				wanted.push((first, end));
			}
		}
		match out_end {
			Some(out_end) => out_pos = out_end,
			None => break,
		}
	}

	// Segments covering those intervals, merged.
	let mut kept_segments: Vec<(u64, Option<u64>)> = Vec::new();
	for &(start, end) in &wanted {
		let first = start / segment;
		let last = end.map(|end| (end - 1) / segment);
		match kept_segments.last_mut() {
			Some((_, prev_last)) if prev_last.is_none_or(|prev| first <= prev + 1) => {
				*prev_last = match (*prev_last, last) {
					(Some(a), Some(b)) => Some(a.max(b)),
					_ => None,
				};
			},
			_ => kept_segments.push((first, last)),
		}
	}

	// Plaintext position in the new file of a position in a kept segment of the old file.
	let new_position = |pos: u64| -> u64 {
		let index = pos / segment;
		let mut dropped = 0;
		let mut next = 0;
		for &(first, last) in &kept_segments {
			if index < first {
				break;
			}
			dropped += first - next;
			next = last.map_or(u64::MAX, |last| last + 1);
		}
		pos - dropped * segment
	};

	let mut edit_list = Vec::new();
	let mut cursor = 0_u64;
	for &(start, end) in &wanted {
		let new_start = new_position(start);
		edit_list.push(new_start - cursor);
		match end {
			Some(end) => {
				let len = end - start;
				edit_list.push(len);
				cursor = new_start + len;
			},
			None => break,
		}
	}
	if wanted.is_empty() {
		// Nothing of the range exists: keep no segment and output nothing.
		edit_list = vec![0, 0];
	}

	(kept_segments, edit_list)
}

/// Gets the packages to rearrange.
///
/// Rearranges the edit list in accordance to the range. It returns the data packets
/// along with an oracle that decides if the next packet should be kept (starting by the first).
pub fn rearrange<'a>(
	header_packets: Vec<Vec<u8>>,
	keys: Vec<Keys>,
	range_start: usize,
	range_span: Option<usize>,
	sender_pubkey: &Option<Vec<u8>>,
) -> Result<(Vec<Vec<u8>>, impl Iterator<Item = bool> + 'a), Crypt4GHError> {
	// `None` means "to the end"; only an explicit empty span is invalid.
	// (`range_span <= Some(0)` was also true for `None`.)
	if range_span == Some(0) {
		return Err(Crypt4GHError::InvalidRangeSpan(range_span));
	}

	log::info!("Rearranging the header");

	log::debug!("    Start coordinate: {}", range_start);
	range_span.map_or_else(
		|| {
			log::debug!("    End coordinate: EOF");
		},
		|span| {
			log::debug!("    End coordinate: {}", range_start + span);
		},
	);
	log::debug!("    Segment size: {}", SEGMENT_SIZE);

	if range_start == 0 && range_span.is_none() {
		return Err(Crypt4GHError::Done);
	}

	let (decrypted_packets, _) = decrypt(header_packets, &keys, sender_pubkey);

	if decrypted_packets.is_empty() {
		return Err(Crypt4GHError::NoValidHeaderPacket);
	}

	let HeaderPackets {
		data_enc_packets,
		edit_list_packet,
	} = partition_packets(decrypted_packets)?;

	// Cutting an AEAD file needs one key packet per kept run, with shifted sequence numbers, and a
	// closing segment; see docs/NEXT.md.
	if data_enc_packets
		.iter()
		.any(|p| le_u32(p) == Some(DATA_METHOD_CHACHA20_AEAD))
	{
		return Err(Crypt4GHError::AeadRearrangeUnsupported);
	}

	let existing_edits = match edit_list_packet {
		Some(packet) => parse_edit_list_packet(&packet)?,
		None => Vec::new(),
	};

	let (kept_segments, edit_list) =
		plan_rearrangement(&existing_edits, range_start as u64, range_span.map(|span| span as u64));

	log::debug!("Kept segments: {:?}", kept_segments);
	log::debug!("New edit list: {:?}", edit_list);

	let segment_oracle = (0_u64..).map(move |index| {
		kept_segments
			.iter()
			.any(|&(first, last)| index >= first && last.is_none_or(|last| index <= last))
	});

	let edit_packet = make_packet_data_edit_list(edit_list.into_iter().map(|n| n as usize).collect());

	log::info!("Reencrypting all packets");

	let mut packets = Zeroizing::new(
		data_enc_packets
			.iter()
			.map(|packet| [HeaderPacketType::DataEnc.to_bytes(), packet.clone()].concat())
			.collect::<Vec<Vec<u8>>>(),
	);

	packets.push(edit_packet);

	let hash_keys = keys.into_iter().collect::<HashSet<Keys>>();

	// One header packet per packet and key.
	let mut final_packets = Vec::new();
	for packet in packets.iter() {
		final_packets.extend(encrypt(packet, &hash_keys)?);
	}

	Ok((final_packets, segment_oracle))
}

#[cfg(test)]
mod tests {

	use super::*;

	/// Edit lists and ranges up to the largest values: no overflow, and the new edit list keeps at
	/// most the requested number of bytes.
	#[test]
	fn plan_rearrangement_survives_extreme_values() {
		const M: u64 = u64::MAX;
		let values = [0, 1, 5, 65_535, 65_536, 65_537, M / 2, M - 65_536, M - 1, M];
		let mut lists = vec![vec![]];
		let mut longest = lists.clone();
		for _ in 0..4 {
			longest = longest
				.iter()
				.flat_map(|list| values.map(|value| [&list[..], &[value]].concat()))
				.collect();
			lists.extend(longest.clone());
		}
		for list in &lists {
			for start in values {
				for span in [None, Some(1), Some(5), Some(100_000), Some(M)] {
					let (_, edits) = plan_rearrangement(list, start, span);
					if let Some(span) = span {
						assert_eq!(edits.len() % 2, 0, "{list:?} {start} {span}");
						let kept: u128 = edits.iter().skip(1).step_by(2).map(|&n| u128::from(n)).sum();
						assert!(kept <= u128::from(span), "{list:?} {start} {span}");
					}
				}
			}
		}
	}

	#[test]
	fn enum_serialization_0() {
		assert_eq!(HeaderPacketType::DataEnc.to_bytes(), 0_u32.to_le_bytes());
	}

	#[test]
	fn enum_serialization_1() {
		assert_eq!(HeaderPacketType::EditList.to_bytes(), 1_u32.to_le_bytes());
	}
}
