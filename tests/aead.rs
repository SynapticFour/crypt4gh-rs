//! AEAD mode (data encryption method 1, hts-specs PR #736 draft): segments are bound to their
//! position, and a file cut at a segment boundary is detected.
#![cfg(feature = "experimental-aead")]

use std::collections::HashSet;

use crypt4gh::error::Crypt4GHError;
use crypt4gh::{decrypt, encrypt, encrypt_aead, keys, rearrange, reencrypt, Keys, SEGMENT_SIZE};

const CIPHER_SEGMENT: usize = SEGMENT_SIZE + 28;

fn keypair() -> (Vec<u8>, Vec<u8>) {
	let both = keys::generate_private_key().unwrap();
	(both[..32].to_vec(), both[32..].to_vec())
}

fn recipients(sender_sk: &[u8], pks: &[&[u8]]) -> HashSet<Keys> {
	pks.iter()
		.map(|pk| Keys {
			method: 0,
			privkey: sender_sk.to_vec(),
			recipient_pubkey: pk.to_vec(),
		})
		.collect()
}

fn reader(sk: &[u8]) -> Vec<Keys> {
	vec![Keys {
		method: 0,
		privkey: sk.to_vec(),
		recipient_pubkey: vec![],
	}]
}

fn data(n: usize) -> Vec<u8> {
	(0..n).map(|i| (i * 31 % 251) as u8).collect()
}

fn header_len(file: &[u8]) -> usize {
	let count = u32::from_le_bytes(file[12..16].try_into().unwrap()) as usize;
	let mut pos = 16;
	for _ in 0..count {
		pos += u32::from_le_bytes(file[pos..pos + 4].try_into().unwrap()) as usize;
	}
	pos
}

fn seal(plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
	let (bob, _) = keypair();
	let (alice_sk, alice_pk) = keypair();
	let mut out = Vec::new();
	encrypt_aead(&recipients(&bob, &[&alice_pk]), &mut &plain[..], &mut out, 0, None).unwrap();
	(out, alice_sk)
}

fn open(file: &[u8], sk: &[u8], start: usize, span: Option<usize>) -> Result<Vec<u8>, Crypt4GHError> {
	let mut out = Vec::new();
	decrypt(&reader(sk), &mut &file[..], &mut out, start, span, &None)?;
	Ok(out)
}

#[test]
fn round_trips_at_every_boundary() {
	for n in [
		0,
		1,
		1000,
		SEGMENT_SIZE - 1,
		SEGMENT_SIZE,
		SEGMENT_SIZE + 1,
		2 * SEGMENT_SIZE,
		3 * SEGMENT_SIZE + 7,
	] {
		let plain = data(n);
		let (file, sk) = seal(&plain);
		assert_eq!(open(&file, &sk, 0, None).unwrap(), plain, "{n} bytes");
	}
}

#[test]
fn a_closing_empty_segment_follows_a_segment_boundary() {
	for (n, segments) in [(0, 1), (SEGMENT_SIZE - 1, 1), (SEGMENT_SIZE, 2), (2 * SEGMENT_SIZE, 3)] {
		let (file, _) = seal(&data(n));
		let body = file.len() - header_len(&file);
		assert_eq!(body, n + 28 * segments, "{n} bytes");
	}
}

#[test]
fn a_cut_at_a_segment_boundary_is_detected() {
	let (file, sk) = seal(&data(3 * SEGMENT_SIZE + 10));
	let h = header_len(&file);
	for kept in [0, 1, 2, 3] {
		let cut = &file[..h + kept * CIPHER_SEGMENT];
		assert!(
			matches!(open(cut, &sk, 0, None), Err(Crypt4GHError::AeadTruncated)),
			"{kept} segments kept"
		);
	}
	// The same cut in a version-1 file goes unnoticed (format limitation).
	let (bob, _) = keypair();
	let (alice_sk, alice_pk) = keypair();
	let mut v1 = Vec::new();
	encrypt(
		&recipients(&bob, &[&alice_pk]),
		&mut &data(3 * SEGMENT_SIZE)[..],
		&mut v1,
		0,
		None,
	)
	.unwrap();
	let cut = &v1[..header_len(&v1) + 2 * CIPHER_SEGMENT];
	assert_eq!(open(cut, &alice_sk, 0, None).unwrap().len(), 2 * SEGMENT_SIZE);
}

#[test]
fn dropping_the_closing_empty_segment_is_detected() {
	let (file, sk) = seal(&data(2 * SEGMENT_SIZE));
	let cut = &file[..file.len() - 28];
	assert!(matches!(open(cut, &sk, 0, None), Err(Crypt4GHError::AeadTruncated)));
}

#[test]
fn reordered_segments_are_detected() {
	let (file, sk) = seal(&data(3 * SEGMENT_SIZE));
	let h = header_len(&file);
	let mut swapped = file[..h].to_vec();
	swapped.extend_from_slice(&file[h + CIPHER_SEGMENT..h + 2 * CIPHER_SEGMENT]);
	swapped.extend_from_slice(&file[h..h + CIPHER_SEGMENT]);
	swapped.extend_from_slice(&file[h + 2 * CIPHER_SEGMENT..]);
	assert!(matches!(
		open(&swapped, &sk, 0, None),
		Err(Crypt4GHError::UnableToDecryptBlock(..))
	));
}

#[test]
fn a_segment_from_another_position_is_detected_in_a_range() {
	let (file, sk) = seal(&data(3 * SEGMENT_SIZE));
	let h = header_len(&file);
	// Segment 0 copied over segment 1: valid ciphertext, wrong position.
	let mut forged = file.clone();
	forged.copy_within(h..h + CIPHER_SEGMENT, h + CIPHER_SEGMENT);
	assert!(open(&forged, &sk, SEGMENT_SIZE + 5, Some(10)).is_err());
	assert_eq!(open(&forged, &sk, 5, Some(10)).unwrap(), data(15)[5..]);
}

#[test]
fn ranges_skip_segments_and_keep_their_positions() {
	let plain = data(4 * SEGMENT_SIZE + 99);
	let (file, sk) = seal(&plain);
	for (start, span) in [
		(0, Some(10)),
		(SEGMENT_SIZE - 3, Some(10)),
		(3 * SEGMENT_SIZE + 1, None),
		(2 * SEGMENT_SIZE, Some(SEGMENT_SIZE)),
	] {
		let end = span.map_or(plain.len(), |s| start + s);
		assert_eq!(
			open(&file, &sk, start, span).unwrap(),
			plain[start..end],
			"range {start} {span:?}"
		);
	}
}

#[test]
fn reencrypting_the_header_keeps_the_file_readable() {
	let plain = data(SEGMENT_SIZE + 5);
	let (file, alice) = seal(&plain);
	let (carol_sk, carol_pk) = keypair();
	let (sender, _) = keypair();
	let mut out = Vec::new();
	reencrypt(
		&reader(&alice),
		&recipients(&sender, &[&carol_pk]),
		&mut &file[..],
		&mut out,
		true,
	)
	.unwrap();
	assert_eq!(open(&out, &carol_sk, 0, None).unwrap(), plain);
}

#[test]
fn rearranging_is_refused_for_now() {
	let (file, sk) = seal(&data(3 * SEGMENT_SIZE));
	let result = rearrange(reader(&sk), &mut &file[..], &mut Vec::new(), 10, Some(100));
	assert!(matches!(result, Err(Crypt4GHError::AeadRearrangeUnsupported)));
}

#[test]
fn mixed_data_methods_are_refused() {
	use crypt4gh::header::{encrypt as seal_packet, make_packet_data_enc, make_packet_data_enc_aead, serialize};
	let (bob, _) = keypair();
	let (alice_sk, alice_pk) = keypair();
	let to_alice = recipients(&bob, &[&alice_pk]);
	let key = [7_u8; 32];
	let mut packets = seal_packet(&make_packet_data_enc(0, &key), &to_alice).unwrap();
	packets.extend(seal_packet(&make_packet_data_enc_aead(&[8; 32], 0), &to_alice).unwrap());
	let file = serialize(packets);
	assert!(matches!(
		open(&file, &alice_sk, 0, None),
		Err(Crypt4GHError::MixedDataEncryptionMethods)
	));
}
