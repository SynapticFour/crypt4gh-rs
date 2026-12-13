// SPDX-License-Identifier: Apache-2.0
//! Malformed headers are errors, not panics.

use crypt4gh::Keys;

fn decrypt(c4gh: &[u8]) -> Result<Vec<u8>, crypt4gh::error::Crypt4GHError> {
	let skpk = crypt4gh::keys::generate_private_key().unwrap();
	let keys = [Keys {
		method: 0,
		privkey: skpk[..32].to_vec(),
		recipient_pubkey: skpk[32..].to_vec(),
	}];
	let mut out = Vec::new();
	crypt4gh::decrypt(&keys, &mut &c4gh[..], &mut out, 0, None, &None)?;
	Ok(out)
}

fn header(packet_length: u32) -> Vec<u8> {
	[
		b"crypt4gh".to_vec(),
		1_u32.to_le_bytes().to_vec(),
		1_u32.to_le_bytes().to_vec(),
		packet_length.to_le_bytes().to_vec(),
	]
	.concat()
}

/// A packet length below 4 (the length field itself) used to underflow, which
/// panics with overflow checks on.
#[test]
fn a_packet_shorter_than_its_length_field_is_an_error() {
	for len in [0, 1, 3] {
		assert!(decrypt(&header(len)).is_err(), "packet length {len}");
	}
}

#[test]
fn a_wrong_magic_or_version_is_an_error() {
	let mut bad_magic = header(8);
	bad_magic[0] = b'X';
	assert!(decrypt(&bad_magic).is_err());
	let mut bad_version = header(8);
	bad_version[8] = 2;
	assert!(decrypt(&bad_version).is_err());
}
