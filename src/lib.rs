//! Bob wants to send a message to Alice, containing sensitive data. Bob uses [`Crypt4GH`, the Global Alliance approved secure method for sharing human genetic data][ga4gh].
//! crypt4gh, a Python tool to encrypt, decrypt or re-encrypt files, according to the [GA4GH encryption file format](http://samtools.github.io/hts-specs/crypt4gh.pdf).
//! [![How `Crypt4GH` works](https://i.imgur.com/5czeods.png)][ga4gh]
//!
//! To learn more about the format visit the [`Crypt4GH` CLI & Format Documentation][format-docs]
//!
//! [format-docs]: https://ega-archive.github.io/crypt4gh-rust/
//! [ga4gh]: https://www.ga4gh.org/news/crypt4gh-a-secure-method-for-sharing-human-genetic-data/

// TODO: Remove comment in the future
// #![warn(missing_docs)]
#![warn(rustdoc::missing_doc_code_examples)]
#![allow(
	clippy::missing_errors_doc,
	clippy::missing_panics_doc,
	clippy::module_name_repetitions,
	clippy::must_use_candidate,
	clippy::cast_possible_truncation,
	clippy::similar_names,
	clippy::implicit_hasher,
	clippy::redundant_else
)]

use std::collections::HashSet;
use std::io::{self, Read, Write};

use header::{DataKey, DecryptedHeaderPackets};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{self, ChaCha20Poly1305, Key, KeyInit, Nonce};

use crate::error::Crypt4GHError;
use zeroize::{Zeroize, Zeroizing};

/// Generate and parse a `Crypt4GH` header.
pub mod header;

/// Utility to read Crypt4GH-formatted keys.
pub mod keys;

/// X25519 key exchange (`crypto_kx` replacement on curve25519-dalek 5).
pub mod kx;

/// `Crypt4GH` Errors.
pub mod error;

/// Reads a little-endian `u32` from the first four bytes, the integer layout
/// the Crypt4GH format uses. `None` if `bytes` is shorter.
pub(crate) fn le_u32(bytes: &[u8]) -> Option<u32> {
	Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
}

/// Header packet length field minus its own four bytes.
fn packet_body_length(length_buffer: [u8; 4]) -> Result<u32, Crypt4GHError> {
	let length = u32::from_le_bytes(length_buffer);
	length.checked_sub(4).ok_or_else(|| {
		Crypt4GHError::ParseHeaderPacketLengthError(
			format!("packet length {length} is shorter than its 4-byte length field").into(),
		)
	})
}

/// Reads the header (spec 3.1): checks magic number and version, then returns the header
/// packets without their length fields. A packet is read as it arrives rather than allocated at
/// its announced length, and all packets together may not exceed [`MAX_HEADER_SIZE`], so neither
/// a forged length nor a stream that delivers it can make the reader allocate gigabytes.
fn read_header_packets(read_buffer: &mut impl Read) -> Result<Vec<Vec<u8>>, Crypt4GHError> {
	let mut temp_buf = [0_u8; 16];
	read_buffer
		.read_exact(&mut temp_buf)
		.map_err(|e| Crypt4GHError::ReadHeaderError(e.into()))?;
	let header_info = header::deconstruct_header_info(&temp_buf)?;

	let mut budget = MAX_HEADER_SIZE;
	(0..header_info.packets_count)
		.map(|_| {
			let mut length_buffer = [0_u8; 4];
			read_buffer
				.read_exact(&mut length_buffer)
				.map_err(|e| Crypt4GHError::ReadHeaderPacketLengthError(e.into()))?;
			let length = u64::from(packet_body_length(length_buffer)?);
			// The length field counts too: it bounds the number of packets.
			budget = budget.checked_sub(length + 4).ok_or_else(|| {
				Crypt4GHError::ParseHeaderPacketLengthError(
					format!("header packets exceed {MAX_HEADER_SIZE} bytes").into(),
				)
			})?;

			let mut packet = Vec::new();
			read_buffer
				.take(length)
				.read_to_end(&mut packet)
				.map_err(|e| Crypt4GHError::ReadHeaderPacketDataError(e.into()))?;
			if packet.len() as u64 != length {
				return Err(Crypt4GHError::ReadHeaderPacketDataError(
					format!("header packet is {} bytes, expected {length}", packet.len()).into(),
				));
			}
			Ok(packet)
		})
		.collect()
}

const CHUNK_SIZE: usize = 4096;

/// Largest header accepted when reading, in bytes: all header packets including their length
/// fields. The specification sets no limit. 16 MiB holds about 150 000 recipients, or an edit
/// list of two million lengths.
pub const MAX_HEADER_SIZE: u64 = 16 * 1024 * 1024;

/// Size of the encrypted segments.
pub const SEGMENT_SIZE: usize = 65_536;
const CIPHER_DIFF: usize = 28;
const CIPHER_SEGMENT_SIZE: usize = SEGMENT_SIZE + CIPHER_DIFF;

/// Write buffer wrapper.
/// * offset: Start writing on position = `offset`
/// * limit: Write a maximum of `limit` bytes at the time
/// * `write_buffer`: Write buffer
pub struct WriteInfo<'a, W: Write> {
	offset: usize,
	limit: Option<usize>,
	write_buffer: &'a mut W,
}

impl<'a, W: Write> WriteInfo<'a, W> {
	/// Creates a new `WriteInfo`
	pub fn new(offset: usize, limit: Option<usize>, write_buffer: &'a mut W) -> Self {
		Self {
			offset,
			limit,
			write_buffer,
		}
	}

	/// Writes `data`, the next bytes of the plaintext stream. The first `offset`
	/// bytes of the stream are skipped once (not once per call); after that at
	/// most `limit` bytes are written in total.
	fn write_all(&mut self, data: &[u8]) -> Result<(), Crypt4GHError> {
		let skip = self.offset.min(data.len());
		self.offset -= skip;
		let data = &data[skip..];
		match &mut self.limit {
			Some(limit) => {
				let n = (*limit).min(data.len());
				self.write_buffer.write_all(&data[..n])?;
				*limit -= n;
			},
			None => self.write_buffer.write_all(data)?,
		}
		Ok(())
	}

	/// True once `limit` bytes have been written.
	fn is_full(&self) -> bool {
		self.limit == Some(0)
	}
}

#[derive(PartialEq, Eq, Hash, Clone)]
/// Key information. `privkey` is overwritten with zeros when the value is dropped.
pub struct Keys {
	/// Method used for the key encryption.
	/// > Only method 0 is supported.
	pub method: u8,
	/// Secret key of the encryptor / decryptor (your key).
	pub privkey: Vec<u8>,
	/// Public key of the recipient (the key you want to encrypt for).
	pub recipient_pubkey: Vec<u8>,
}

impl Drop for Keys {
	fn drop(&mut self) {
		self.privkey.zeroize();
	}
}

impl zeroize::ZeroizeOnDrop for Keys {}

/// Shows the method and the public key, never the secret key.
impl std::fmt::Debug for Keys {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Keys")
			.field("method", &self.method)
			.field("privkey", &format_args!("<{} bytes, redacted>", self.privkey.len()))
			.field("recipient_pubkey", &self.recipient_pubkey)
			.finish()
	}
}

/// Reads from the `read_buffer` and writes the encrypted data to `write_buffer`.
///
/// Reads from the `read_buffer` and writes the encrypted data (for every `recipient_key`) to `write_buffer`.
/// If the range is specified, it will only encrypt the bytes from `range_start` to `range_start` + `range_span`.
/// In case that `range_span` is none, it will encrypt from `range_start` to the end of the input.
/// `Some(0)` is an error, as in [`decrypt`] and [`rearrange`]; nothing is read or written.
pub fn encrypt<R: Read, W: Write>(
	recipient_keys: &HashSet<Keys>,
	read_buffer: &mut R,
	write_buffer: &mut W,
	range_start: usize,
	range_span: Option<usize>,
) -> Result<(), Crypt4GHError> {
	encrypt_with_mode(
		recipient_keys,
		read_buffer,
		write_buffer,
		range_start,
		range_span,
		false,
	)
}

/// Like [`encrypt`], in AEAD mode (data encryption method 1, hts-specs PR #736, a draft that is
/// not part of format version 1). Each segment authenticates its position, and the file ends
/// with a segment shorter than a full one, so lost, reordered or cut-off segments are detected.
///
/// Experimental: other Crypt4GH implementations cannot read these files yet.
#[cfg(feature = "experimental-aead")]
pub fn encrypt_aead<R: Read, W: Write>(
	recipient_keys: &HashSet<Keys>,
	read_buffer: &mut R,
	write_buffer: &mut W,
	range_start: usize,
	range_span: Option<usize>,
) -> Result<(), Crypt4GHError> {
	encrypt_with_mode(recipient_keys, read_buffer, write_buffer, range_start, range_span, true)
}

fn encrypt_with_mode<R: Read, W: Write>(
	recipient_keys: &HashSet<Keys>,
	read_buffer: &mut R,
	write_buffer: &mut W,
	range_start: usize,
	range_span: Option<usize>,
	aead: bool,
) -> Result<(), Crypt4GHError> {
	if recipient_keys.is_empty() {
		return Err(Crypt4GHError::NoRecipients);
	}

	// Upstream treated an empty span as "the whole file" and encrypted everything.
	if range_span == Some(0) {
		return Err(Crypt4GHError::InvalidRangeSpan(range_span));
	}

	log::info!("Encrypting the file");
	log::debug!("    Start Coordinate: {}", range_start);

	// Seek
	if range_start > 0 {
		log::info!("Forwarding to position: {}", range_start);
	}

	io::copy(&mut read_buffer.by_ref().take(range_start as u64), &mut io::sink())
		.map_err(|e| Crypt4GHError::NotEnoughInput(range_start, e.into()))?;

	log::debug!("    Span: {:?}", range_span);

	log::info!("Creating Crypt4GH header");

	let mut session_key = Zeroizing::new([0_u8; 32]);
	keys::random_bytes(session_key.as_mut_slice())?;

	// AEAD mode: the first segment authenticates `sequence_number`, the next one plus one, and so
	// on. The data key is unique per file, so any start works; 0 keeps files reproducible in tests.
	let sequence_number: u64 = 0;
	let header_bytes = if aead {
		let packet = Zeroizing::new(header::make_packet_data_enc_aead(&session_key, sequence_number));
		header::serialize(header::encrypt(&packet, recipient_keys)?)
	} else {
		encrypt_header(recipient_keys, &Some(*session_key))?
	};

	log::debug!("header length: {}", header_bytes.len());

	write_buffer.write_all(&header_bytes)?;

	log::info!("Streaming content");

	// SynapticFour: one fresh random nonce per segment (Crypt4GH spec 3.3).
	// Upstream drew a single nonce here and reused it for every segment.
	let key = Zeroizing::new(Key::from(*session_key));
	let fresh_nonce = || -> Result<Nonce, Crypt4GHError> {
		let mut nonce = Nonce::default();
		keys::random_bytes(&mut nonce)?;
		Ok(nonce)
	};

	let mut segment = Vec::with_capacity(SEGMENT_SIZE);
	let mut remaining = range_span;
	let mut index: u64 = 0;
	loop {
		let wanted = remaining.map_or(SEGMENT_SIZE, |left| left.min(SEGMENT_SIZE));

		// `read` may return less than a segment before the end of the input (pipes, sockets),
		// so only a segment that stays short after reading to the limit is the last one.
		segment.clear();
		let segment_len = read_buffer.by_ref().take(wanted as u64).read_to_end(&mut segment)?;
		if segment_len == 0 {
			if aead {
				// The plaintext ended on a segment boundary (or is empty): close the file with an
				// empty segment, so a reader can tell the end from a cut.
				let aad = sequence_number.wrapping_add(index).to_le_bytes();
				write_buffer.write_all(&encrypt_segment_aad(&[], fresh_nonce()?, &key, &aad)?)?;
			}
			break;
		}

		if aead {
			let aad = sequence_number.wrapping_add(index).to_le_bytes();
			write_buffer.write_all(&encrypt_segment_aad(&segment, fresh_nonce()?, &key, &aad)?)?;
		} else {
			write_buffer.write_all(&encrypt_segment(&segment, fresh_nonce()?, &key)?)?;
		}
		index = index.wrapping_add(1);

		if segment_len < SEGMENT_SIZE {
			break;
		}
		remaining = remaining.map(|left| left - segment_len);
	}

	log::info!("Encryption Successful");
	Ok(())
}

/// Builds a header with a random session key
///
/// Returns the encrypted header bytes
pub fn encrypt_header(
	recipient_keys: &HashSet<Keys>,
	session_key: &Option<[u8; 32]>,
) -> Result<Vec<u8>, Crypt4GHError> {
	let encryption_method = 0;

	let mut session_key_or_new = Zeroizing::new([0_u8; 32]);
	match session_key {
		Some(key) => session_key_or_new.copy_from_slice(key),
		None => keys::random_bytes(session_key_or_new.as_mut_slice()).map_err(|_| Crypt4GHError::NoKey)?,
	}

	// The packet holds the session key in plain text until it is encrypted.
	let header_content = Zeroizing::new(header::make_packet_data_enc(encryption_method, &session_key_or_new));
	let header_packets = header::encrypt(&header_content, recipient_keys)?;
	let header_bytes = header::serialize(header_packets);
	Ok(header_bytes)
}

/// Encrypts a segment.
///
/// Returns [ nonce + `encrypted_data` ].
pub fn encrypt_segment(data: &[u8], nonce: Nonce, key: &Key) -> Result<Vec<u8>, Crypt4GHError> {
	let cipher = ChaCha20Poly1305::new(key);
	let ciphertext = cipher
		.encrypt(&nonce, data)
		.map_err(|_| Crypt4GHError::NoSupportedEncryptionMethod)?;
	Ok([nonce.to_vec(), ciphertext].concat())
}

/// Encrypts a segment with additional authenticated data (AEAD mode).
///
/// Returns [ nonce + `encrypted_data` ].
pub fn encrypt_segment_aad(data: &[u8], nonce: Nonce, key: &Key, aad: &[u8]) -> Result<Vec<u8>, Crypt4GHError> {
	let ciphertext = ChaCha20Poly1305::new(key)
		.encrypt(&nonce, Payload { msg: data, aad })
		.map_err(|_| Crypt4GHError::NoSupportedEncryptionMethod)?;
	Ok([nonce.to_vec(), ciphertext].concat())
}

/// Reads from the `read_buffer` and writes the decrypted data to `write_buffer`.
///
/// Reads from the `read_buffer` and writes the decrypted data to `write_buffer`.
/// If the range is specified, it will only write the `range_span` decrypted bytes starting at `range_start`.
/// In case that `range_span` is none, it will write from `range_start` to the end of the input.
/// `Some(0)` is an error.
/// If `sender_pubkey` is specified the program will check that the `recipient_key` in the message
/// is the same as the `sender_pubkey`.
pub fn decrypt<R: Read, W: Write>(
	keys: &[Keys],
	read_buffer: &mut R,
	write_buffer: &mut W,
	range_start: usize,
	range_span: Option<usize>,
	sender_pubkey: &Option<Vec<u8>>,
) -> Result<(), Crypt4GHError> {
	range_span.map_or_else(
		|| {
			log::info!("Decrypting file | Range: [{}, EOF)", range_start);
		},
		|span| {
			log::info!(
				"Decrypting file | Range: [{}, {})",
				range_start,
				range_start.saturating_add(span)
			);
		},
	);

	let encrypted_packets = read_header_packets(read_buffer)?;

	let DecryptedHeaderPackets {
		data_enc_packets: mut raw_keys,
		data_keys: session_keys,
		edit_list_packet: edit_list,
	} = header::deconstruct_header_body(encrypted_packets, keys, sender_pubkey)?;
	raw_keys.zeroize();

	range_span.map_or_else(
		|| {
			log::info!("Slicing from {} | Keeping all bytes", range_start);
		},
		|span| {
			log::info!("Slicing from {} | Keeping {} bytes", range_start, span);
		},
	);

	if range_span.is_some() && range_span.unwrap() == 0 {
		return Err(Crypt4GHError::InvalidRangeSpan(range_span));
	}

	let mut write_info = WriteInfo::new(range_start, range_span, write_buffer);

	body_decrypt_edited(read_buffer, &session_keys, &mut write_info, edit_list, range_start)?;

	log::info!("Decryption Over");
	Ok(())
}

/// One step of `ApplyEditList` (spec section 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edit {
	/// Drop this many more plaintext bytes.
	Discard(u64),
	/// Pass this many more plaintext bytes through.
	Keep(u64),
	/// The list ended after a discard: keep everything that follows.
	KeepRest,
	/// The list ended after a keep: nothing more is output.
	Done,
}

/// Applies an edit list to the plaintext stream, one segment at a time. The lengths alternate
/// between bytes to discard and bytes to keep, starting with a discard. Lengths may be zero and
/// may run past the end of the data, exactly as in the specification's algorithm.
struct EditList {
	lengths: std::vec::IntoIter<u64>,
	state: Edit,
}

impl EditList {
	fn new(lengths: Vec<u64>) -> Self {
		let mut lengths = lengths.into_iter();
		let state = lengths.next().map_or(Edit::KeepRest, Edit::Discard);
		let mut edits = Self { lengths, state };
		edits.advance();
		edits
	}

	/// Moves past finished (zero-length) steps.
	fn advance(&mut self) {
		loop {
			self.state = match self.state {
				Edit::Discard(0) => self.lengths.next().map_or(Edit::KeepRest, Edit::Keep),
				Edit::Keep(0) => self.lengths.next().map_or(Edit::Done, Edit::Discard),
				_ => return,
			};
		}
	}

	fn is_done(&self) -> bool {
		self.state == Edit::Done
	}

	/// Passes the kept parts of `segment` to `output`.
	fn apply<W: Write>(&mut self, mut segment: &[u8], output: &mut WriteInfo<W>) -> Result<(), Crypt4GHError> {
		while !segment.is_empty() {
			let available = segment.len() as u64;
			match &mut self.state {
				Edit::Discard(n) => {
					let k = (*n).min(available);
					segment = &segment[k as usize..];
					*n -= k;
				},
				Edit::Keep(n) => {
					let k = (*n).min(available);
					output.write_all(&segment[..k as usize])?;
					segment = &segment[k as usize..];
					*n -= k;
				},
				Edit::KeepRest => {
					output.write_all(segment)?;
					segment = &[];
				},
				Edit::Done => return Ok(()),
			}
			self.advance();
		}
		Ok(())
	}
}

/// Decrypts the data segments (spec 4.1), applies the edit list if there is one (spec 4.2),
/// then the requested range (`output`'s offset and limit). Stops reading once nothing more
/// can be output.
fn body_decrypt_edited<W: Write>(
	mut read_buffer: impl Read,
	session_keys: &[DataKey],
	output: &mut WriteInfo<W>,
	edit_list: Option<Vec<u64>>,
	range_start: usize,
) -> Result<(), Crypt4GHError> {
	let edit_list = edit_list.unwrap_or_default();

	let aead = session_keys.iter().any(DataKey::is_aead);
	// Index of the next segment in this file; part of the authenticated data in AEAD mode.
	let mut index: u64 = 0;

	// Without an edit list, plaintext position = segment index * 64 KiB, so whole segments
	// before the range can be skipped unread (spec 4.1, seg_start).
	if edit_list.is_empty() && range_start >= SEGMENT_SIZE {
		let start_segment = range_start / SEGMENT_SIZE;
		log::info!("Fast-forwarding {} segments", start_segment);
		let skipped = std::io::copy(
			&mut read_buffer.by_ref().take((start_segment * CIPHER_SEGMENT_SIZE) as u64),
			&mut std::io::sink(),
		)
		.map_err(|e| Crypt4GHError::BadStartRange(e.into()))?;
		if skipped < (start_segment * CIPHER_SEGMENT_SIZE) as u64 {
			// The range starts after the end of the data: nothing to output.
			return Ok(());
		}
		// The skipped segments are not written, so only the rest of the offset remains.
		output.offset -= start_segment * SEGMENT_SIZE;
		index = start_segment as u64;
	}

	let mut edits = EditList::new(edit_list);
	// AEAD mode: the file must end with a segment shorter than a full one (an empty one if the
	// plaintext ends on a segment boundary). Reaching the end after a full segment means the file
	// was cut at a segment boundary. Stopping early (range or edit list satisfied) reads no
	// further, so the end is not checked then.

	while !edits.is_done() && !output.is_full() {
		let mut chunk = Vec::with_capacity(CIPHER_SEGMENT_SIZE);
		let n = read_buffer
			.by_ref()
			.take(CIPHER_SEGMENT_SIZE as u64)
			.read_to_end(&mut chunk)
			.map_err(|e| Crypt4GHError::ReadBlockError(e.into()))?;

		if n == 0 {
			if aead {
				return Err(Crypt4GHError::AeadTruncated);
			}
			break;
		}

		let segment = decrypt_block(&chunk, session_keys, index)?;
		index = index.wrapping_add(1);
		edits.apply(&segment, output)?;

		if n < CIPHER_SEGMENT_SIZE {
			break;
		}
	}

	Ok(())
}

/// Decrypts the specified content read using the keys provided.
///
/// Reads the bytes of the buffer and decrypts it using the `session_keys`, then applies
/// `edit_list` as described in the Crypt4GH specification (section 4.2) and writes the
/// result through `output`.
pub fn body_decrypt_parts<W: Write>(
	read_buffer: impl Read,
	session_keys: Vec<Vec<u8>>,
	mut output: WriteInfo<W>,
	edit_list: Vec<u64>,
) -> Result<(), Crypt4GHError> {
	let keys = plain_keys(&session_keys);
	body_decrypt_edited(read_buffer, &keys, &mut output, Some(edit_list), 0)
}

/// Version-1 data keys from raw 32-byte keys. Keys of another length can never decrypt and are
/// dropped.
fn plain_keys(session_keys: &[Vec<u8>]) -> Vec<DataKey> {
	session_keys
		.iter()
		.filter_map(|k| <[u8; 32]>::try_from(k.as_slice()).ok().map(DataKey::plain))
		.collect()
}

/// Decrypts the content read using the keys provided.
///
/// Reads the bytes of the buffer and decrypts it using the `session_keys`.
/// Writes the decrypted bytes using the write buffer provided. It skips
/// the first `range_start` bytes.
pub fn body_decrypt<W: Write>(
	read_buffer: impl Read,
	session_keys: &[Vec<u8>],
	output: &mut WriteInfo<W>,
	range_start: usize,
) -> Result<(), Crypt4GHError> {
	body_decrypt_edited(read_buffer, &plain_keys(session_keys), output, None, range_start)
}

/// Like [`body_decrypt`], with data keys that may carry AEAD sequence numbers.
pub fn body_decrypt_keys<W: Write>(
	read_buffer: impl Read,
	data_keys: &[DataKey],
	output: &mut WriteInfo<W>,
	edit_list: Option<Vec<u64>>,
	range_start: usize,
) -> Result<(), Crypt4GHError> {
	body_decrypt_edited(read_buffer, data_keys, output, edit_list, range_start)
}

/// Reads and returns the first successfully decrypted block, iterating through all the session keys against one ciphersegment.
/// `index` is the segment's position in this file; in AEAD mode each key authenticates
/// `sequence_number + index` as additional data (hts-specs PR #736).
fn decrypt_block(ciphersegment: &[u8], session_keys: &[DataKey], index: u64) -> Result<Vec<u8>, Crypt4GHError> {
	//log::debug!("Decrypt_block()'s the cyphersegment is: {:#?}", ciphersegment);
	if ciphersegment.len() < 12 {
		return Err(Crypt4GHError::UnableToWrapNonce);
	}
	let (nonce_slice, data) = ciphersegment.split_at(12);
	let nonce_bytes: [u8; 12] = nonce_slice.try_into().map_err(|_| Crypt4GHError::UnableToWrapNonce)?;

	session_keys
		.iter()
		.find_map(|data_key| {
			let key = Zeroizing::new(Key::from(data_key.key));
			let nonce = Nonce::from(nonce_bytes);
			let aad = data_key.aad(index);
			let aad: &[u8] = if data_key.is_aead() { &aad } else { &[] };
			ChaCha20Poly1305::new(&key)
				.decrypt(&nonce, Payload { msg: data, aad })
				.ok()
		})
		.ok_or(Crypt4GHError::UnableToDecryptBlock(
			ciphersegment.to_vec(),
			"error decrypting block".to_string(),
		))
}

/// Reads from the `read_buffer` and writes the reencrypted data to `write_buffer`.
///
/// Reads from the `read_buffer` and writes the reencrypted data to `write_buffer`.
/// It will decrypt the message using the key in `keys` and then reencrypt it for the
/// recipient keys specified in `recipient_keys`. If `trim` is true, it will discard
/// the packages that cannot be decrypted.
pub fn reencrypt<R: Read, W: Write>(
	keys: &[Keys],
	recipient_keys: &HashSet<Keys>,
	read_buffer: &mut R,
	write_buffer: &mut W,
	trim: bool,
) -> Result<(), Crypt4GHError> {
	let header_packets = read_header_packets(read_buffer)?;

	let packets = header::reencrypt(header_packets, keys, recipient_keys, trim)?;
	write_buffer.write_all(&header::serialize(packets))?;

	log::info!("Streaming the remainder of the file");

	loop {
		let mut buf = Vec::with_capacity(CHUNK_SIZE);
		let data = read_buffer.by_ref().take(CHUNK_SIZE as u64).read_to_end(&mut buf);

		match data {
			Ok(0) => break,
			Ok(n) => write_buffer.write_all(&buf[0..n])?,
			Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
			Err(e) => return Err(Crypt4GHError::ReadRemainderError(e.into())),
		}
	}

	log::info!("Reencryption successful");

	Ok(())
}

/// Reads from the `read_buffer` and writes the rearranged data to `write_buffer`.
///
/// Reads from the `read_buffer` and writes the rearranged data to `write_buffer`.
/// If the range is specified, it will only rearrange the bytes from `range_start` to `range_start` + `range_span`.
/// In case that `range_span` is none, it will rearrange from `range_start` to the end of the input.
pub fn rearrange<R: Read, W: Write>(
	keys: Vec<Keys>,
	read_buffer: &mut R,
	write_buffer: &mut W,
	range_start: usize,
	range_span: Option<usize>,
) -> Result<(), Crypt4GHError> {
	let header_packets = read_header_packets(read_buffer)?;

	let (packets, mut segment_oracle) = header::rearrange(header_packets, keys, range_start, range_span, &None)?;
	write_buffer.write_all(&header::serialize(packets))?;

	log::info!("Streaming the remainder of the file");

	loop {
		let mut buf = Vec::with_capacity(SEGMENT_SIZE + CIPHER_DIFF);
		let data = read_buffer
			.by_ref()
			.take((SEGMENT_SIZE + CIPHER_DIFF) as u64)
			.read_to_end(&mut buf)?;

		let keep_segment = segment_oracle.next().unwrap();

		log::debug!("Keep segment: {:?}", keep_segment);

		match data {
			0 => break,
			n => {
				if keep_segment {
					write_buffer.write_all(&buf[0..n])?;
				}
			},
			// Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
			// Err(e) => return Err(Crypt4GHError::ReadRemainderError(e.into())),
		}
	}

	log::info!("Rearrangement successful");

	Ok(())
}
