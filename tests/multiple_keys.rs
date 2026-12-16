// SPDX-License-Identifier: Apache-2.0
//! Several keys at once: for reading (any of them may open a packet) and for writing.

use std::collections::HashSet;

use crypt4gh::error::Crypt4GHError;
use crypt4gh::Keys;

fn key() -> Keys {
	let skpk = crypt4gh::keys::generate_private_key().expect("generate key");
	Keys {
		method: 0,
		privkey: skpk[..32].to_vec(),
		recipient_pubkey: skpk[32..].to_vec(),
	}
}

fn plaintext() -> Vec<u8> {
	(0..200_000_u32).map(|i| (i * 31 % 251) as u8).collect()
}

fn encrypt(recipients: &[&Keys]) -> Vec<u8> {
	let recipients: HashSet<Keys> = recipients.iter().map(|&key| key.clone()).collect();
	let mut out = Vec::new();
	crypt4gh::encrypt(&recipients, &mut &plaintext()[..], &mut out, 0, None).unwrap();
	out
}

fn decrypt(keys: &[&Keys], c4gh: &[u8]) -> Result<Vec<u8>, Crypt4GHError> {
	let keys: Vec<Keys> = keys.iter().map(|&key| key.clone()).collect();
	let mut out = Vec::new();
	crypt4gh::decrypt(&keys, &mut &c4gh[..], &mut out, 0, None, &None)?;
	Ok(out)
}

fn rearrange(keys: &[&Keys], c4gh: &[u8], start: usize, span: usize) -> Vec<u8> {
	let keys = keys.iter().map(|&key| key.clone()).collect();
	let mut out = Vec::new();
	crypt4gh::rearrange(keys, &mut &c4gh[..], &mut out, start, Some(span)).unwrap();
	out
}

#[test]
fn any_of_the_keys_opens_a_file() {
	let (a, b, c) = (key(), key(), key());
	let c4gh = encrypt(&[&a]);
	for keys in [&[&a][..], &[&a, &b], &[&b, &a], &[&b, &c, &a]] {
		assert!(decrypt(keys, &c4gh).unwrap() == plaintext());
	}
	assert!(decrypt(&[&b, &c], &c4gh).is_err());
}

#[test]
fn rearranged_files_open_with_each_key() {
	let (a, b, other) = (key(), key(), key());
	// Across a segment boundary, so that segments are dropped too.
	let (start, span) = (65_530, 70_000);
	let expected = &plaintext()[start..start + span];
	// The file may be readable by one of the keys only, or by both.
	for c4gh in [encrypt(&[&a]), encrypt(&[&b]), encrypt(&[&a, &b])] {
		let rearranged = rearrange(&[&a, &b], &c4gh, start, span);
		// With both keys, the two copies of the edit list count as one.
		for keys in [&[&a][..], &[&b], &[&a, &b], &[&b, &a], &[&other, &b]] {
			assert!(decrypt(keys, &rearranged).unwrap() == expected);
		}
		assert!(decrypt(&[&other], &rearranged).is_err());

		// Again, on a file that has an edit list per key.
		let again = rearrange(&[&b, &a], &rearranged, 10, 100);
		for keys in [&[&a][..], &[&b], &[&a, &b]] {
			assert!(decrypt(keys, &again).unwrap() == expected[10..110]);
		}
	}
}

#[test]
fn reencrypt_uses_every_key() {
	let (a, b, reader) = (key(), key(), key());
	let mut out = Vec::new();
	crypt4gh::reencrypt(
		&[b, a.clone()],
		&HashSet::from([reader.clone()]),
		&mut &encrypt(&[&a])[..],
		&mut out,
		true,
	)
	.unwrap();
	assert!(decrypt(&[&reader], &out).unwrap() == plaintext());
	assert!(decrypt(&[&a], &out).is_err());
}

/// Two edit lists for the same reader stay an error (spec 3.2.4), also if they are identical.
#[test]
fn two_edit_lists_for_one_key_are_an_error() {
	let (a, b) = (key(), key());
	let to_a = HashSet::from([a.clone()]);
	let mut packets = crypt4gh::header::encrypt(&crypt4gh::header::make_packet_data_enc(0, &[9; 32]), &to_a).unwrap();
	for _ in 0..2 {
		let edits = crypt4gh::header::make_packet_data_edit_list(vec![0, 5]);
		packets.extend(crypt4gh::header::encrypt(&edits, &to_a).unwrap());
	}
	let c4gh = crypt4gh::header::serialize(packets);
	for keys in [&[&a][..], &[&b, &a], &[&a, &a]] {
		assert!(matches!(
			decrypt(keys, &c4gh),
			Err(Crypt4GHError::TooManyEditListPackets)
		));
	}
}
