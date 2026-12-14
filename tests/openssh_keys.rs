// SPDX-License-Identifier: Apache-2.0
//! Passphrase-protected OpenSSH ed25519 private keys (bcrypt KDF, aes256-ctr,
//! the `ssh-keygen` default). The key in tests/keys is a test-only key; its
//! passphrase is below.

use std::path::PathBuf;

const PASSPHRASE: &str = "openssh-test-passphrase";

fn key(name: &str) -> PathBuf {
	PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/keys").join(name)
}

/// OpenSSH uses a big-endian counter for aes*-ctr. With a little-endian
/// counter every block after the first decrypted to garbage and loading
/// failed with "IO failed".
#[test]
fn passphrase_protected_openssh_key_loads() {
	let sk = crypt4gh::keys::get_private_key(key("openssh_aes256ctr_ed25519"), Ok(PASSPHRASE.into()))
		.expect("load passphrase-protected OpenSSH key");
	assert_eq!(sk.len(), 64, "secret key followed by public key");
	let pk = crypt4gh::keys::get_public_key(key("openssh_aes256ctr_ed25519.pub")).expect("read .pub");
	assert_eq!(
		&sk[32..],
		&pk[..],
		"public half must match the X25519 form of the .pub key"
	);
	assert_eq!(
		crypt4gh::keys::get_public_key_from_private_key(&sk[..32]).expect("derive public key"),
		pk,
		"public key derived from the secret half must match"
	);
}

/// Every AES cipher `ssh-keygen -Z` offers for the private section. CBC used to hit `todo!()`.
/// The keys were made with OpenSSH 9.6 (`ssh-keygen -t ed25519 -Z <cipher> -N <passphrase>`).
#[test]
fn openssh_keys_load_with_every_aes_cipher() {
	for cipher in [
		"aes128ctr",
		"aes192ctr",
		"aes256ctr",
		"aes128cbc",
		"aes192cbc",
		"aes256cbc",
	] {
		let name = format!("openssh_{cipher}_ed25519");
		// The error is not printed: it can carry passphrase-related data (CodeQL rust/cleartext-logging).
		let Ok(sk) = crypt4gh::keys::get_private_key(key(&name), Ok(PASSPHRASE.into())) else {
			panic!("{cipher}: the key did not load");
		};
		let pk = crypt4gh::keys::get_public_key(key(&format!("{name}.pub"))).expect("read .pub");
		assert_eq!(&sk[32..], &pk[..], "{cipher}: public half must match the .pub key");
		assert_eq!(
			crypt4gh::keys::get_public_key_from_private_key(&sk[..32]).expect("derive public key"),
			pk,
			"{cipher}: public key derived from the secret half must match"
		);
		assert!(
			crypt4gh::keys::get_private_key(key(&name), Ok("wrong".into())).is_err(),
			"{cipher}: wrong passphrase must be rejected"
		);
	}
}

/// A wrong passphrase must return an error, not panic and not a wrong key.
#[test]
fn wrong_passphrase_for_openssh_key_is_an_error() {
	for wrong in ["wrong", ""] {
		let res = crypt4gh::keys::get_private_key(key("openssh_aes256ctr_ed25519"), Ok(wrong.into()));
		assert!(res.is_err(), "passphrase {wrong:?} must be rejected");
	}
}
