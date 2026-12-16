// SPDX-License-Identifier: Apache-2.0
//! Data segments (GA4GH Crypt4GH spec, section 3.3).
//!
//! Every segment must carry its own random nonce: reusing one nonce under the
//! session key breaks ChaCha20-Poly1305 (the XOR of two plaintext segments
//! leaks and segments can be forged). Moved from Ferrum's
//! `crates/ferrum-crypt4gh/tests/segment_nonces.rs` and rewritten against this
//! crate's API.

use std::collections::HashSet;

use crypt4gh::Keys;

const SEGMENT: usize = 65_536;
const CIPHER_SEGMENT: usize = 12 + SEGMENT + 16;

/// Length of the header: magic(8) + version(4) + packet count(4) + packets.
fn header_len(c4gh: &[u8]) -> usize {
	assert_eq!(&c4gh[..8], b"crypt4gh");
	let count = u32::from_le_bytes(c4gh[12..16].try_into().unwrap()) as usize;
	let mut pos = 16;
	for _ in 0..count {
		pos += u32::from_le_bytes(c4gh[pos..pos + 4].try_into().unwrap()) as usize;
	}
	pos
}

fn segment_nonces(c4gh: &[u8]) -> Vec<[u8; 12]> {
	c4gh[header_len(c4gh)..]
		.chunks(CIPHER_SEGMENT)
		.map(|seg| seg[..12].try_into().unwrap())
		.collect()
}

struct Pair {
	sk: Vec<u8>,
	pk: Vec<u8>,
}

fn pair() -> Pair {
	let skpk = crypt4gh::keys::generate_private_key().expect("generate key");
	Pair {
		sk: skpk[..32].to_vec(),
		pk: skpk[32..].to_vec(),
	}
}

fn encrypt(pk: &[u8], plaintext: &[u8]) -> Vec<u8> {
	let ephemeral = crypt4gh::keys::generate_private_key().expect("generate ephemeral key");
	let recipients = HashSet::from([Keys {
		method: 0,
		privkey: ephemeral[..32].to_vec(),
		recipient_pubkey: pk.to_vec(),
	}]);
	let mut out = Vec::new();
	crypt4gh::encrypt(&recipients, &mut &plaintext[..], &mut out, 0, None).expect("encrypt");
	out
}

fn decrypt(
	p: &Pair,
	ciphertext: &[u8],
	start: usize,
	span: Option<usize>,
) -> Result<Vec<u8>, crypt4gh::error::Crypt4GHError> {
	let keys = [Keys {
		method: 0,
		privkey: p.sk.clone(),
		recipient_pubkey: p.pk.clone(),
	}];
	let mut out = Vec::new();
	crypt4gh::decrypt(&keys, &mut &ciphertext[..], &mut out, start, span, &None)?;
	Ok(out)
}

#[test]
fn every_segment_has_its_own_nonce() {
	let p = pair();
	// 5 full segments and a partial one.
	let plaintext: Vec<u8> = (0..(5 * SEGMENT + 1234)).map(|i| (i % 251) as u8).collect();
	let ciphertext = encrypt(&p.pk, &plaintext);

	let nonces = segment_nonces(&ciphertext);
	assert_eq!(nonces.len(), 6);
	let distinct: HashSet<_> = nonces.iter().collect();
	assert_eq!(distinct.len(), nonces.len(), "segment nonces repeat: {nonces:02x?}");

	assert_eq!(decrypt(&p, &ciphertext, 0, None).unwrap(), plaintext);
}

#[test]
fn a_tampered_segment_is_an_error() {
	let p = pair();
	let plaintext: Vec<u8> = (0..(3 * SEGMENT + 99)).map(|i| (i % 241) as u8).collect();
	let mut ciphertext = encrypt(&p.pk, &plaintext);
	// Flip one byte in the second segment.
	let at = header_len(&ciphertext) + CIPHER_SEGMENT + 100;
	ciphertext[at] ^= 0x01;
	assert!(
		decrypt(&p, &ciphertext, 0, None).is_err(),
		"tampered ciphertext must be rejected"
	);
}

#[test]
fn ranged_decryption_returns_the_requested_bytes() {
	let p = pair();
	let len = 3 * SEGMENT + 4321;
	let plaintext: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
	let ciphertext = encrypt(&p.pk, &plaintext);
	for (start, span) in [
		(0, 1),
		(123, 1877),
		(SEGMENT - 3, 6), // across a segment boundary
		(SEGMENT, 2 * SEGMENT),
		(len - 1, 1),
	] {
		let got = decrypt(&p, &ciphertext, start, Some(span)).unwrap();
		assert_eq!(got, plaintext[start..start + span], "range {start}+{span}");
	}
	// Without a span: from `start` to the end.
	for start in [123, SEGMENT, SEGMENT + 5, len - 1] {
		let got = decrypt(&p, &ciphertext, start, None).unwrap();
		assert_eq!(got, plaintext[start..], "range {start}..");
	}
}

#[test]
fn a_wrong_key_opens_nothing() {
	let (p, other) = (pair(), pair());
	let ciphertext = encrypt(&p.pk, b"for p only");
	assert!(decrypt(&other, &ciphertext, 0, None)
		.map(|v| v.is_empty())
		.unwrap_or(true));
}

/// Hands out at most `step` bytes per `read`, as a pipe or a socket may.
struct Trickle<'a> {
	data: &'a [u8],
	step: usize,
}

impl std::io::Read for Trickle<'_> {
	fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
		let n = self.step.min(buf.len());
		std::io::Read::read(&mut self.data, &mut buf[..n])
	}
}

fn try_encrypt(
	pk: &[u8],
	input: &mut impl std::io::Read,
	start: usize,
	span: Option<usize>,
) -> (Vec<u8>, Result<(), crypt4gh::error::Crypt4GHError>) {
	let ephemeral = crypt4gh::keys::generate_private_key().expect("generate ephemeral key");
	let recipients = HashSet::from([Keys {
		method: 0,
		privkey: ephemeral[..32].to_vec(),
		recipient_pubkey: pk.to_vec(),
	}]);
	let mut out = Vec::new();
	let result = crypt4gh::encrypt(&recipients, input, &mut out, start, span);
	(out, result)
}

/// `encrypt` took the first short read for the end of the input and reported success.
#[test]
fn short_reads_do_not_truncate_the_input() {
	let p = pair();
	let len = 2 * SEGMENT + 777;
	let plaintext: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
	for step in [1000, SEGMENT - 1, SEGMENT, len] {
		for (start, span) in [
			(0, None),
			(5, None),
			(0, Some(SEGMENT)),
			(10, Some(SEGMENT + 20)),
			(10, Some(len)), // past the end
		] {
			let mut input = Trickle { data: &plaintext, step };
			let (c4gh, result) = try_encrypt(&p.pk, &mut input, start, span);
			result.unwrap();
			let end = span.map_or(len, |span| len.min(start + span));
			assert!(
				decrypt(&p, &c4gh, 0, None).unwrap() == plaintext[start..end],
				"step {step}, range {start} {span:?}"
			);
			assert_eq!(segment_nonces(&c4gh).len(), (end - start).div_ceil(SEGMENT));
		}
	}
}

/// `encrypt` took an empty span for "no span" and encrypted the whole input.
#[test]
fn an_empty_span_is_an_error_and_writes_nothing() {
	let p = pair();
	let (out, result) = try_encrypt(&p.pk, &mut &[7_u8; 100][..], 10, Some(0));
	assert!(matches!(
		result,
		Err(crypt4gh::error::Crypt4GHError::InvalidRangeSpan(Some(0)))
	));
	assert!(out.is_empty());
}
