// SPDX-License-Identifier: Apache-2.0
//! Interoperability with the Python reference implementation (crypt4gh 1.8.6).
//!
//! Moved from Ferrum's `crates/ferrum-crypt4gh/tests/interop.rs` and rewritten
//! against this crate's API. Fixtures and keys in tests/fixtures and tests/keys
//! are test-only; they were written by the Python reference.

use std::collections::HashSet;
use std::path::PathBuf;

use crypt4gh::Keys;

fn path(rel: &str) -> PathBuf {
	PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join(rel)
}

fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{x:02x}")).collect()
}

fn decrypt_with(privkey: Vec<u8>, ciphertext: &[u8]) -> Vec<u8> {
	let keys = [Keys {
		method: 0,
		privkey,
		recipient_pubkey: Vec::new(),
	}];
	let mut out = Vec::new();
	crypt4gh::decrypt(&keys, &mut &ciphertext[..], &mut out, 0, None, &None).expect("decrypt");
	out
}

/// Recipient keys as products build them: an ephemeral sender key, secret in
/// the first 32 bytes of `generate_private_key`.
fn recipient(pubkey: &[u8]) -> HashSet<Keys> {
	let ephemeral = crypt4gh::keys::generate_private_key().expect("generate ephemeral key");
	HashSet::from([Keys {
		method: 0,
		privkey: ephemeral[..32].to_vec(),
		recipient_pubkey: pubkey.to_vec(),
	}])
}

fn encrypt_for(pubkey: &[u8], plaintext: &[u8]) -> Vec<u8> {
	let mut out = Vec::new();
	crypt4gh::encrypt(&recipient(pubkey), &mut &plaintext[..], &mut out, 0, None).expect("encrypt");
	out
}

#[test]
fn decrypts_a_file_written_by_the_python_reference() {
	let sk = crypt4gh::keys::get_private_key(path("keys/python_ref_alice.sec"), Ok(String::new()))
		.expect("read python_ref_alice.sec");
	let ct = std::fs::read(path("fixtures/python_encrypted.c4gh")).unwrap();
	let expected = std::fs::read(path("fixtures/plaintext.txt")).unwrap();
	assert_eq!(decrypt_with(sk, &ct), expected);
}

/// The Python reference encrypted to an OpenSSH ed25519 public key; the matching
/// OpenSSH private key must open it (ed25519 to X25519 conversion as libsodium).
#[test]
fn decrypts_a_python_file_encrypted_to_an_openssh_key() {
	let sk = crypt4gh::keys::get_private_key(path("keys/openssh_test_ed25519"), Ok(String::new()))
		.expect("read OpenSSH key");
	let ct = std::fs::read(path("fixtures/python_encrypted_to_openssh.c4gh")).unwrap();
	let expected = std::fs::read(path("fixtures/plaintext.txt")).unwrap();
	assert_eq!(decrypt_with(sk, &ct), expected);
}

/// Encrypting to an OpenSSH public key must produce a file the matching OpenSSH
/// private key opens.
#[test]
fn openssh_recipient_roundtrip() {
	let pk = crypt4gh::keys::get_public_key(path("keys/openssh_test_ed25519.pub")).expect("read .pub");
	let sk = crypt4gh::keys::get_private_key(path("keys/openssh_test_ed25519"), Ok(String::new()))
		.expect("read OpenSSH key");
	let plaintext = b"crypt4gh-rs openssh roundtrip".to_vec();
	assert_eq!(decrypt_with(sk, &encrypt_for(&pk, &plaintext)), plaintext);
}

/// Passphrase-protected Crypt4GH private key written by the Python reference
/// (passphrase "field-test-passphrase"; test-only key).
const PY_PASSPHRASE_SK: &str = "a595a4b309328f412147e0d6d68ae660c6c81c308c482e1db660435c57606f77";

#[test]
fn python_passphrase_key_loads_with_the_right_passphrase() {
	let sk = crypt4gh::keys::get_private_key(path("keys/python_passphrase.sec"), Ok("field-test-passphrase".into()))
		.expect("load passphrase-protected key");
	assert_eq!(hex(&sk[..32]), PY_PASSPHRASE_SK);
	let pk = crypt4gh::keys::get_public_key(path("keys/python_passphrase.pub")).expect("read .pub");
	assert_eq!(crypt4gh::keys::get_public_key_from_private_key(&sk[..32]).unwrap(), pk);
}

#[test]
fn python_passphrase_key_rejects_a_wrong_passphrase() {
	for wrong in ["wrong", ""] {
		let res = crypt4gh::keys::get_private_key(path("keys/python_passphrase.sec"), Ok(wrong.into()));
		assert!(
			res.is_err(),
			"passphrase {wrong:?} must be rejected, got key {:?}",
			res.ok().map(|k| hex(&k[..32.min(k.len())]))
		);
	}
}

/// Plaintext of the edit-list fixtures: 140 000 bytes (three segments, the last one short).
fn edit_list_plaintext() -> Vec<u8> {
	(0..140_000_usize)
		.map(|i| (i % 251) as u8 ^ (i / 251 % 7) as u8)
		.collect()
}

fn python_ref_alice() -> Vec<u8> {
	crypt4gh::keys::get_private_key(path("keys/python_ref_alice.sec"), Ok(String::new()))
		.expect("read python_ref_alice.sec")
}

/// Edit lists written by the Python reference's header code (spec 3.2.4, 4.2): an even list
/// (ends after a keep) and an odd one (ends after a discard, so the rest is kept).
#[test]
fn decrypts_python_files_with_edit_lists() {
	let plain = edit_list_plaintext();
	let even = std::fs::read(path("fixtures/python_edit_list_even.c4gh")).unwrap();
	let want_even = [&plain[3..70_003], &plain[135_003..135_103]].concat();
	assert_eq!(
		decrypt_with(python_ref_alice(), &even),
		want_even,
		"[3, 70000, 65000, 100]"
	);

	let odd = std::fs::read(path("fixtures/python_edit_list_odd.c4gh")).unwrap();
	let want_odd = [&plain[65_537..65_547], &plain[65_552..]].concat();
	assert_eq!(decrypt_with(python_ref_alice(), &odd), want_odd, "[65537, 10, 5]");
}

/// `crypt4gh rearrange --range 65533-65543` from the Python reference: two whole segments and
/// an edit list. (The Python CLI keeps `end - start - 1` bytes.)
#[test]
fn decrypts_a_file_rearranged_by_the_python_reference() {
	let plain = edit_list_plaintext();
	let ct = std::fs::read(path("fixtures/python_rearranged.c4gh")).unwrap();
	assert_eq!(decrypt_with(python_ref_alice(), &ct), plain[65_533..65_542]);
}
