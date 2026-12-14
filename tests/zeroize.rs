// SPDX-License-Identifier: Apache-2.0
//! Secret material is wiped when dropped (GA4GH Crypt4GH spec, section 5.1: "keys should also be
//! securely erased as soon as they are no longer needed"). Reading freed memory to check this
//! would be undefined behaviour, so these tests check the guarantees the types give instead.

use zeroize::ZeroizeOnDrop;

fn wipes_on_drop<T: ZeroizeOnDrop>() {}

/// The key types of this crate, and the cipher states it builds from keys, are all
/// `ZeroizeOnDrop`. If a dependency update dropped its `zeroize` feature, this would not compile.
#[test]
fn key_types_wipe_on_drop() {
	wipes_on_drop::<crypt4gh::Keys>();
	wipes_on_drop::<crypt4gh::kx::SecretKey>();
	wipes_on_drop::<crypt4gh::kx::SessionKey>();
	wipes_on_drop::<chacha20poly1305::ChaCha20Poly1305>();
	wipes_on_drop::<zeroize::Zeroizing<chacha20poly1305::Key>>();
}

/// `Keys` can be logged with `{:?}` without exposing the secret key.
#[test]
fn keys_debug_redacts_the_secret_key() {
	let keys = crypt4gh::Keys {
		method: 0,
		privkey: vec![0xAB; 32],
		recipient_pubkey: vec![0xCD; 32],
	};
	let shown = format!("{keys:?}");
	assert!(!shown.contains("171"), "secret key bytes printed: {shown}");
	assert!(shown.contains("32 bytes, redacted"), "{shown}");
	assert!(shown.contains("205"), "public key is still shown: {shown}");
}
