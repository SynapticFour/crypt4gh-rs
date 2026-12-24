//! Spike: the Crypt4GH library compiled to WebAssembly.
//! Whole-buffer API only; streaming comes later.

use std::collections::HashSet;

use crypt4gh::{keys, Keys};
use wasm_bindgen::prelude::*;

fn js_err(e: impl std::fmt::Display) -> JsError {
	JsError::new(&e.to_string())
}

/// Returns 64 bytes: 32-byte X25519 secret key followed by its public key.
#[wasm_bindgen(js_name = generateKeyPair)]
pub fn generate_key_pair() -> Result<Vec<u8>, JsError> {
	keys::generate_private_key().map_err(js_err)
}

/// Encrypts `plaintext` from `sender_sk` to one or more 32-byte recipient public keys (concatenated).
#[wasm_bindgen]
pub fn encrypt(plaintext: &[u8], sender_sk: &[u8], recipient_pks: &[u8]) -> Result<Vec<u8>, JsError> {
	if recipient_pks.is_empty() || !recipient_pks.len().is_multiple_of(32) {
		return Err(JsError::new("recipient public keys must be 32 bytes each"));
	}
	let recipients: HashSet<Keys> = recipient_pks
		.chunks(32)
		.map(|pk| Keys {
			method: 0,
			privkey: sender_sk.to_vec(),
			recipient_pubkey: pk.to_vec(),
		})
		.collect();
	let mut out = Vec::new();
	crypt4gh::encrypt(&recipients, &mut &plaintext[..], &mut out, 0, None).map_err(js_err)?;
	Ok(out)
}

/// Decrypts a Crypt4GH file with a 32-byte X25519 secret key.
/// `start`/`span` select a byte range of the plaintext (span 0 = to the end).
#[wasm_bindgen]
pub fn decrypt(ciphertext: &[u8], recipient_sk: &[u8], start: usize, span: usize) -> Result<Vec<u8>, JsError> {
	let keys = [Keys {
		method: 0,
		privkey: recipient_sk.to_vec(),
		recipient_pubkey: vec![],
	}];
	let mut out = Vec::new();
	let span = if span == 0 { None } else { Some(span) };
	crypt4gh::decrypt(&keys, &mut &ciphertext[..], &mut out, start, span, &None).map_err(js_err)?;
	Ok(out)
}
