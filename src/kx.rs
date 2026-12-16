// SPDX-License-Identifier: Apache-2.0
//! X25519 key exchange with libsodium `crypto_kx` session keys.
//!
//! Replaces the `crypto_kx` 0.2.1 crate (Ferrum, RUSTSEC-2026-0620): that crate
//! pins `curve25519-dalek` 4.x. This module keeps its API as used by this crate
//! and computes the same bytes on `curve25519-dalek` 5.1:
//!
//! * public key = X25519(secret, base point), secret clamped;
//! * shared = X25519(secret, peer public), secret clamped;
//! * `BLAKE2b-512(shared || client_pk || server_pk)`, split in two halves:
//!   the client's `tx` and the server's `rx` are the first half, the client's
//!   `rx` and the server's `tx` the second.
//!
//! Unlike `crypto_kx` 0.2.1, and like libsodium, an exchange whose shared secret is all zeros
//! is an error (RFC 7748, section 6.1): the peer's public key then has low order and anyone can
//! compute the session keys.
//!
//! Known-answer tests below were produced with `crypto_kx` 0.2.1.

use blake2::{Blake2b512, Digest};
use curve25519_dalek::MontgomeryPoint;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Wrong slice length for a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLength;

/// The peer's public key has low order: the shared secret would be all zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LowOrderPublicKey;

/// An X25519 secret key. Overwritten with zeros when dropped.
#[derive(Clone)]
pub struct SecretKey([u8; 32]);

impl Drop for SecretKey {
	fn drop(&mut self) {
		self.0.zeroize();
	}
}

impl ZeroizeOnDrop for SecretKey {}

impl SecretKey {
	pub const BYTES: usize = 32;

	pub fn public_key(&self) -> PublicKey {
		PublicKey(MontgomeryPoint::mul_base_clamped(self.0))
	}
}

impl From<[u8; 32]> for SecretKey {
	fn from(value: [u8; 32]) -> Self {
		Self(value)
	}
}

impl TryFrom<&[u8]> for SecretKey {
	type Error = InvalidLength;

	fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
		slice.try_into().map(Self).map_err(|_| InvalidLength)
	}
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(MontgomeryPoint);

impl PublicKey {
	pub const BYTES: usize = 32;
}

impl AsRef<[u8; 32]> for PublicKey {
	fn as_ref(&self) -> &[u8; 32] {
		self.0.as_bytes()
	}
}

impl From<[u8; 32]> for PublicKey {
	fn from(value: [u8; 32]) -> Self {
		Self(MontgomeryPoint(value))
	}
}

impl TryFrom<&[u8]> for PublicKey {
	type Error = InvalidLength;

	fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
		let bytes: [u8; 32] = slice.try_into().map_err(|_| InvalidLength)?;
		Ok(Self(MontgomeryPoint(bytes)))
	}
}

/// One 32-byte session key. Overwritten with zeros when dropped.
pub struct SessionKey([u8; 32]);

impl Drop for SessionKey {
	fn drop(&mut self) {
		self.0.zeroize();
	}
}

impl ZeroizeOnDrop for SessionKey {}

impl AsRef<[u8; 32]> for SessionKey {
	fn as_ref(&self) -> &[u8; 32] {
		&self.0
	}
}

pub struct ClientSessionKeys {
	pub rx: SessionKey,
	pub tx: SessionKey,
}

pub struct ServerSessionKeys {
	pub rx: SessionKey,
	pub tx: SessionKey,
}

pub struct Keypair {
	secret: SecretKey,
	public: PublicKey,
}

impl Keypair {
	pub fn public(&self) -> &PublicKey {
		&self.public
	}

	/// Client side: `tx` encrypts towards the server.
	pub fn session_keys_to(&self, server_pk: &PublicKey) -> Result<ClientSessionKeys, LowOrderPublicKey> {
		// crypto_kx: the client sends with the first half of the hash.
		let (first, second) = self.gen_session_keys(server_pk, &self.public, server_pk)?;
		Ok(ClientSessionKeys { tx: first, rx: second })
	}

	/// Server side: `rx` equals the client's `tx`.
	pub fn session_keys_from(&self, client_pk: &PublicKey) -> Result<ServerSessionKeys, LowOrderPublicKey> {
		// The server receives with the first half, what the client sends with.
		let (first, second) = self.gen_session_keys(client_pk, client_pk, &self.public)?;
		Ok(ServerSessionKeys { rx: first, tx: second })
	}

	fn gen_session_keys(
		&self,
		other_pk: &PublicKey,
		client_pk: &PublicKey,
		server_pk: &PublicKey,
	) -> Result<(SessionKey, SessionKey), LowOrderPublicKey> {
		let mut shared = other_pk.0.mul_clamped(self.secret.0);
		// Compares in constant time.
		if shared == MontgomeryPoint([0; 32]) {
			return Err(LowOrderPublicKey);
		}
		let mut hasher = Blake2b512::new();
		hasher.update(shared.as_bytes());
		hasher.update(client_pk.as_ref());
		hasher.update(server_pk.as_ref());
		shared.zeroize();
		let mut out = hasher.finalize();
		let mut keys = (SessionKey([0u8; 32]), SessionKey([0u8; 32]));
		keys.0 .0.copy_from_slice(&out[..32]);
		keys.1 .0.copy_from_slice(&out[32..]);
		out.as_mut_slice().zeroize();
		Ok(keys)
	}
}

impl From<SecretKey> for Keypair {
	fn from(secret: SecretKey) -> Self {
		let public = secret.public_key();
		Self { secret, public }
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn h(s: &str) -> [u8; 32] {
		let v: Vec<u8> = (0..s.len())
			.step_by(2)
			.map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
			.collect();
		v.try_into().unwrap()
	}

	// secret, peer secret, public(secret), public(peer), client tx, client rx,
	// client tx towards the raw peer bytes as a public key. From crypto_kx 0.2.1.
	const KAT: [[&str; 7]; 3] = [
		[
			"1111111111111111111111111111111111111111111111111111111111111111",
			"2222222222222222222222222222222222222222222222222222222222222222",
			"7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13",
			"0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20",
			"978ca0966b217c096a6ea3475f6ab898fcb7877fe9fd294fe596431b23ef063e",
			"92a738c1b7410e7ede45a05b163dc036a714aa22aebf78c476e7066c698fc341",
			"d208c8c4ec708fdb6c43254337f3490daa4c39b387ee870cd637a385d07d4732",
		],
		[
			"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"0101010101010101010101010101010101010101010101010101010101010101",
			"847c0d2c375234f365e660955187a3735a0f7613d1609d3a6a4d8c53aeaa5a22",
			"a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209",
			"c0bfdde6bf51067aa11d6e144498f8bd66151b3235cc043e6b1d0ba13891c26c",
			"66d6807f1b5340518ea93fd793b3acabbb703b65ac0905e340e0dcc5100289ea",
			"0bb69d0358d11f72676f85490640e410fccde8218ed983f9ce319b8b7b32f446",
		],
		[
			"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			"fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0",
			"8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f",
			"3ebcb692149344dc54e58160cf90bed9eea1dd14e81c8e91de557af7d7afd915",
			"75be323756be362faf17d11ca4d9def60cbc0399ee831e9159ba3c8b5d2857eb",
			"c0b1867af11f40ddbe08df9435852e3e644ff87b7eaa05478273237c37403dbb",
			"dfc695f1723cdaa02555e849822a487b76dbf00e75cd6f5347b32eabc85d1009",
		],
	];

	#[test]
	fn matches_crypto_kx_0_2_1() {
		for v in KAT {
			let a = Keypair::from(SecretKey::from(h(v[0])));
			let b = Keypair::from(SecretKey::from(h(v[1])));
			assert_eq!(a.public().as_ref(), &h(v[2]));
			assert_eq!(b.public().as_ref(), &h(v[3]));
			let client = a.session_keys_to(b.public()).unwrap();
			assert_eq!(client.tx.as_ref(), &h(v[4]));
			assert_eq!(client.rx.as_ref(), &h(v[5]));
			let server = b.session_keys_from(a.public()).unwrap();
			assert_eq!(server.rx.as_ref(), client.tx.as_ref());
			assert_eq!(server.tx.as_ref(), client.rx.as_ref());
			let raw = PublicKey::from(h(v[1]));
			assert_eq!(a.session_keys_to(&raw).unwrap().tx.as_ref(), &h(v[6]));
		}
	}

	/// The low-order points of curve25519 and its twist (the list libsodium refuses), each also
	/// with the top bit set, which X25519 ignores.
	#[test]
	fn rejects_low_order_public_keys() {
		let pair = Keypair::from(SecretKey::from([0x42; 32]));
		for point in [
			"0000000000000000000000000000000000000000000000000000000000000000",
			"0100000000000000000000000000000000000000000000000000000000000000",
			"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
			"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
			"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		] {
			for top_bit in [0, 0x80] {
				let mut bytes = h(point);
				bytes[31] |= top_bit;
				let peer = PublicKey::from(bytes);
				assert!(pair.session_keys_to(&peer).is_err(), "{bytes:02x?}");
				assert!(pair.session_keys_from(&peer).is_err(), "{bytes:02x?}");
			}
		}
	}

	#[test]
	fn rejects_wrong_lengths() {
		assert!(SecretKey::try_from(&[0u8; 31][..]).is_err());
		assert!(PublicKey::try_from(&[0u8; 33][..]).is_err());
	}
}
