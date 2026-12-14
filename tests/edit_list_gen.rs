#![allow(clippy::missing_panics_doc)]

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use chacha20poly1305::{self, Key, Nonce};
use crypt4gh::error::Crypt4GHError;

pub fn generate(
	sk: &str,
	recipient_pk: &str,
	input: &str,
	outfile: &mut File,
	passphrase: &str,
) -> Result<(), Crypt4GHError> {
	let parts = input.lines().collect::<Vec<_>>();
	let skips = parts.iter().copied().map(|_| 50000);

	let mut message = Vec::new();
	let mut edits = Vec::new();

	for (skip, part) in skips.into_iter().zip(parts.iter()) {
		let mut filler = vec![0_u8; skip];
		getrandom::fill(&mut filler).expect("random filler");
		message.extend(filler);
		message.extend(part.as_bytes().iter());
		edits.push(skip);
		edits.push(part.len());
	}

	log::debug!("Edits: {:?}", edits);

	// Fetch the keys

	log::debug!("SK: {:?}", sk);
	assert!(Path::new(sk).exists()); // TODO: Migrate to Crypt4GHError
	log::debug!("Recipient PK: {:?}", recipient_pk);
	assert!(Path::new(recipient_pk).exists(), "Edit list gen key not found"); // TODO: Migrate to Crypt4GHError

	let callback = Ok(passphrase.to_string());
	let seckey = crypt4gh::keys::get_private_key(PathBuf::from(sk), callback)?;
	let recipient_pubkey = crypt4gh::keys::get_public_key(PathBuf::from(recipient_pk))?;

	log::debug!("Sec: {:?}\n with length: {:?}", seckey, seckey.len());
	log::debug!(
		"Pub: {:?}\n with length: {:?}",
		recipient_pubkey,
		recipient_pubkey.len()
	);

	let keys = vec![crypt4gh::Keys {
		method: 0,
		privkey: seckey,
		recipient_pubkey,
	}]
	.into_iter()
	.collect();

	// Prepare encryption engine

	let encryption_method = 0; // Only choice for this version
							// We use one session key for all blocks
	let mut session_key = [0_u8; 32];
	getrandom::fill(&mut session_key).expect("random session key");

	// Output the header

	let packets = vec![
		crypt4gh::header::make_packet_data_enc(encryption_method, &session_key),
		crypt4gh::header::make_packet_data_edit_list(edits),
	];

	let header_packets: Vec<Vec<u8>> = packets
		.into_iter()
		.flat_map(|packet| crypt4gh::header::encrypt(&packet, &keys).unwrap())
		.collect();
	let mangled_header_packets = header_packets;
	let mangled_header_packets = crypt4gh::header::serialize(mangled_header_packets);
	outfile.write_all(&mangled_header_packets)?;

	log::debug!("header length: {}", mangled_header_packets.len());

	// Output the message
	for segment in message.chunks(crypt4gh::SEGMENT_SIZE) {
		let mut nonce = Nonce::default();
		getrandom::fill(&mut nonce).expect("random nonce");
		let key = Key::from(session_key);

		let encrypted_segment = crypt4gh::encrypt_segment(segment, nonce, &key)?;
		outfile.write_all(&encrypted_segment)?;
	}

	Ok(())
}
