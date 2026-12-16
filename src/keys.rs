#![warn(missing_docs)]
#![warn(rustdoc::missing_doc_code_examples)]

use crate::le_u32;
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeDecrypt, StreamCipher};

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use base64::engine::general_purpose;
use base64::Engine;

use crate::kx::{Keypair, SecretKey};

use aes::cipher::{KeyInit, KeyIvInit};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{self, ChaCha20Poly1305};

use curve25519_dalek::edwards::CompressedEdwardsY;
use sha2::{Digest, Sha512};

use crate::error::Crypt4GHError;
use zeroize::{Zeroize, Zeroizing};

const C4GH_MAGIC_WORD: &[u8; 7] = b"c4gh-v1";
const SSH_MAGIC_WORD: &[u8; 15] = b"openssh-key-v1\x00";

static KDFS: LazyLock<HashMap<&'static str, (usize, u32)>> = LazyLock::new(|| {
	[
		("scrypt", (16, 0)),
		("bcrypt", (16, 100)),
		("pbkdf2_hmac_sha256", (16, 100_000)),
	]
	.into_iter()
	.collect()
});

/// OpenSSH ciphers for encrypted private keys: (IV length, key length).
/// 3des-cbc and blowfish-cbc are not supported.
static CIPHER_INFO: LazyLock<HashMap<&'static str, (u64, u64)>> = LazyLock::new(|| {
	[
		("aes128-ctr", (16, 16)),
		("aes192-ctr", (16, 24)),
		("aes256-ctr", (16, 32)),
		("aes128-cbc", (16, 16)),
		("aes192-cbc", (16, 24)),
		("aes256-cbc", (16, 32)),
	]
	.into_iter()
	.collect()
});

fn read_lines(filename: &PathBuf) -> Result<Vec<String>, Crypt4GHError>
where
{
	let file = File::open(filename)?;
	// A read error is an error, not a shorter key file.
	Ok(BufReader::new(file).lines().collect::<Result<Vec<_>, _>>()?)
}

fn load_from_pem(filepath: &PathBuf) -> Result<Vec<u8>, Crypt4GHError> {
	// Read lines
	// Private key files are read here too, so the text is wiped after decoding.
	let lines = Zeroizing::new(
		read_lines(filepath).map_err(|e| Crypt4GHError::ReadLinesError(filepath.to_owned(), Box::new(e)))?,
	);

	// Check format
	if lines.len() < 3 {
		return Err(Crypt4GHError::InvalidPEMFormatLength(filepath.into()));
	}

	if !lines.first().unwrap().starts_with("-----BEGIN ") || !lines.last().unwrap().starts_with("-----END ") {
		return Err(Crypt4GHError::InvalidPEMHeaderOrFooter);
	}

	// Decode with base64
	let body = Zeroizing::new(lines[1..lines.len() - 1].join(""));
	general_purpose::STANDARD
		.decode(body.as_bytes())
		.map_err(move |e| Crypt4GHError::BadBase64Error(e.into()))
}

/// Longest string accepted in an OpenSSH key. Its 32-bit length field allows 4 GiB; the longest
/// string in a real ed25519 key is a few hundred bytes plus the comment.
const MAX_SSH_STRING: u32 = 1024 * 1024;

fn decode_string_ssh(stream: &mut impl BufRead) -> Result<Vec<u8>, Crypt4GHError> {
	// Get data len
	let mut slen = [0_u8; 4];
	stream.read_exact(&mut slen)?;
	let len = u32::from_be_bytes(slen);
	if len > MAX_SSH_STRING {
		return Err(Crypt4GHError::InvalidSSHKey);
	}

	// Get data
	let mut data = vec![0_u8; len as usize];
	stream.read_exact(data.as_mut_slice())?;

	Ok(data)
}

fn decode_string_c4gh(stream: &mut impl BufRead) -> Result<Vec<u8>, Crypt4GHError> {
	// Get data len
	let mut slen = [0_u8; 2];
	stream.read_exact(&mut slen)?;
	let len = u16::from_be_bytes(slen);

	// Get data
	let mut data = vec![0_u8; len as usize];
	stream.read_exact(data.as_mut_slice())?;

	Ok(data)
}

fn derive_key(
	alg: &str,
	passphrase: &str,
	salt: Option<Vec<u8>>,
	rounds: Option<u32>,
	dklen: usize,
) -> Result<Zeroizing<Vec<u8>>, Crypt4GHError> {
	let mut output = Zeroizing::new(vec![0_u8; dklen]);

	// A password-derived key without a salt (or, for bcrypt, without rounds) is weak.
	// Refuse it instead of falling back to an empty salt or zero rounds.
	match alg {
		"scrypt" => {
			let salt = salt.filter(|s| !s.is_empty()).ok_or(Crypt4GHError::ScryptParamsError)?;
			// The output length is the length of `output` (dklen).
			let params = scrypt::Params::new(14, 8, 1).map_err(|_| Crypt4GHError::ScryptParamsError)?;
			scrypt::scrypt(passphrase.as_bytes(), &salt, &params, &mut output)
				.map_err(|_| Crypt4GHError::ScryptParamsError)?
		},
		"bcrypt" => {
			let salt = salt.filter(|s| !s.is_empty()).ok_or(Crypt4GHError::BcryptPBKDFError)?;
			let rounds = rounds.filter(|r| *r > 0).ok_or(Crypt4GHError::BcryptPBKDFError)?;
			bcrypt_pbkdf::bcrypt_pbkdf(passphrase.as_bytes(), &salt, rounds, &mut output)
				.map_err(|_| Crypt4GHError::BcryptPBKDFError)?
		},
		unsupported_alg => return Err(Crypt4GHError::UnsupportedKdf(unsupported_alg.into())),
	};

	Ok(output)
}

fn parse_c4gh_private_key(
	mut stream: impl BufRead,
	callback: Result<String, Crypt4GHError>,
) -> Result<Vec<u8>, Crypt4GHError> {
	let kdfname = String::from_utf8(decode_string_c4gh(&mut stream)?)
		.map_err(|e| Crypt4GHError::UnsupportedKdf(e.to_string()))?;
	log::debug!("KDF: {}", kdfname);

	if kdfname != "none" && !KDFS.contains_key(kdfname.as_str()) {
		return Err(Crypt4GHError::InvalidCrypt4GHKey);
	}

	let mut rounds = None;
	let mut salt = None;
	let kdfoptions: Vec<u8>;

	if kdfname == "none" {
		log::debug!("Not Encrypted");
	} else {
		kdfoptions = decode_string_c4gh(&mut stream)?;
		if kdfoptions.len() < 4 {
			return Err(Crypt4GHError::InvalidCrypt4GHKey);
		}
		rounds = Some(u32::from_be_bytes([
			kdfoptions[0],
			kdfoptions[1],
			kdfoptions[2],
			kdfoptions[3],
		]));
		salt = Some(kdfoptions[4..].to_vec());
		log::debug!("Rounds: {}", rounds.unwrap());
	}

	let ciphername =
		String::from_utf8(decode_string_c4gh(&mut stream)?).map_err(|e| Crypt4GHError::BadCiphername(e.to_string()))?;
	log::debug!("Ciphername: {}", ciphername);

	let private_data = Zeroizing::new(decode_string_c4gh(&mut stream)?);

	if ciphername == "none" {
		return Ok(private_data.to_vec());
	}

	// Else, the data was encrypted
	if ciphername != "chacha20_poly1305" {
		return Err(Crypt4GHError::BadCiphername(ciphername));
	}

	let passphrase = Zeroizing::new(callback?);

	let shared_key = derive_key(&kdfname, &passphrase, salt, rounds, 32)?;

	if private_data.len() < 12 {
		return Err(Crypt4GHError::InvalidKeyFormat);
	}
	let nonce = chacha20poly1305::Nonce::try_from(&private_data[0..12]).map_err(|_| Crypt4GHError::NoNonce)?;
	let key =
		Zeroizing::new(chacha20poly1305::Key::try_from(shared_key.as_slice()).map_err(|_| Crypt4GHError::BadKey)?);
	let encrypted_data = &private_data[12..];

	// SynapticFour: decrypt and check the Poly1305 tag. Upstream called
	// `encrypt` here, which returns the right 32 bytes for the right passphrase
	// but never checks the tag, so a wrong passphrase gave a wrong key silently.
	let privkey_plain = ChaCha20Poly1305::new(&key)
		.decrypt(&nonce, encrypted_data)
		.map_err(|_| Crypt4GHError::InvalidKeyFormat)?;

	Ok(privkey_plain)
}

fn parse_ssh_private_key(
	mut stream: impl BufRead,
	callback: Result<String, Crypt4GHError>,
) -> Result<([u8; 32], [u8; 32]), Crypt4GHError> {
	let ciphername =
		String::from_utf8(decode_string_ssh(&mut stream)?).map_err(|e| Crypt4GHError::BadCiphername(e.to_string()))?;
	let kdfname =
		String::from_utf8(decode_string_ssh(&mut stream)?).map_err(|e| Crypt4GHError::BadKdfName(e.into()))?;
	let kdfoptions = decode_string_ssh(&mut stream)?;

	log::debug!("KDF: {}", kdfname);
	log::debug!("Ciphername: {}", ciphername);

	let mut salt: Option<Vec<u8>> = None;
	let mut rounds: Option<u32> = None;

	match kdfname.as_str() {
		"none" => {
			log::info!("Not Encrypted");
		},
		"bcrypt" => {
			if ciphername.as_str() == "none" {
				return Err(Crypt4GHError::InvalidSSHKey);
			} else {
				// Get salt
				let mut kdfoptions_cursor = Cursor::new(kdfoptions);
				salt = Some(decode_string_ssh(&mut kdfoptions_cursor)?);

				// Get rounds
				let mut buf = [0_u8; 4];
				kdfoptions_cursor
					.read_exact(&mut buf)
					.map_err(|_| Crypt4GHError::ReadRoundsError)?;
				rounds = Some(u32::from_be_bytes(buf));

				// Make sure kdfoptions are initialized to other values than 0
				if kdfoptions_cursor.read_exact(&mut [0_u8]).is_ok() {
					return Err(Crypt4GHError::BadKey);
				}

				// Log
				log::debug!("Rounds: {:?}", rounds);
			}
		},
		_ => return Err(Crypt4GHError::InvalidSSHKey),
	}

	// N keys
	let mut buf = [0_u8; 4];
	stream.read_exact(&mut buf).map_err(|_| Crypt4GHError::ReadSSHKeys)?;
	let n: u32 = u32::from_be_bytes(buf);
	log::debug!("Number of keys: {}", n);

	//  Apparently always 1: https://github.com/openssh/openssh-portable/blob/master/sshkey.c#L3857
	if n != 1 {
		return Err(Crypt4GHError::InvalidSSHKey);
	}

	// Ignore public keys
	decode_string_ssh(&mut stream)?;

	// Padded list of private keys
	let private_ciphertext = Zeroizing::new(decode_string_ssh(&mut stream)?);

	// There should be no more data to read
	if stream.read_exact(&mut [0_u8; 1]).is_ok() {
		return Err(Crypt4GHError::InvalidSSHKey);
	}

	if ciphername == "none" {
		// No need to unpad
		get_skpk_from_decrypted_private_blob(&private_ciphertext)
	} else {
		// Encrypted
		if salt.is_none() || rounds.is_none() {
			return Err(Crypt4GHError::InvalidSSHKey);
		}

		// The callback already returns a Crypt4GHError; wrapping it again in NoPassphrase added nothing.
		let passphrase = Zeroizing::new(callback?);

		let dklen = get_derived_key_length(&ciphername)?;
		log::debug!("Derived Key len: {}", dklen);

		let derived_key = derive_key(&kdfname, &passphrase, salt, rounds, dklen)?;

		let private_data = Zeroizing::new(decipher(&ciphername, &derived_key, &private_ciphertext)?);
		get_skpk_from_decrypted_private_blob(&private_data)
	}
}

fn decipher(ciphername: &str, data: &[u8], private_ciphertext: &[u8]) -> Result<Vec<u8>, Crypt4GHError> {
	let (ivlen, keylen) = CIPHER_INFO
		.get(ciphername)
		.ok_or_else(|| Crypt4GHError::BadCiphername(ciphername.into()))?;

	log::debug!("IV length and Key length: {} {}", ivlen, keylen);
	log::debug!(
		"Private ciphertext length and target ciphername block size: {} {}",
		private_ciphertext.len(),
		block_size(ciphername)?
	);

	if ((ivlen + keylen) as usize) != data.len() {
		return Err(Crypt4GHError::InvalidData(String::from(
			"IV length and Key length should match total data length",
		)));
	}

	if !private_ciphertext.len().is_multiple_of(block_size(ciphername)?) {
		return Err(Crypt4GHError::InvalidData(String::from(
			"Ciphertext does not match target cipher block size",
		)));
	}

	// Get params
	let key = &data[..*keylen as usize];
	let iv = &data[*keylen as usize..];
	let bad = || Crypt4GHError::BadCiphername(ciphername.into());

	let mut output = private_ciphertext.to_vec();

	// OpenSSH pads the private section itself, so CBC runs without padding.
	match ciphername {
		"aes128-ctr" => ctr::Ctr128BE::<aes::Aes128>::new_from_slices(key, iv)
			.map_err(|_| bad())?
			.apply_keystream(&mut output),
		"aes192-ctr" => ctr::Ctr128BE::<aes::Aes192>::new_from_slices(key, iv)
			.map_err(|_| bad())?
			.apply_keystream(&mut output),
		"aes256-ctr" => ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key, iv)
			.map_err(|_| bad())?
			.apply_keystream(&mut output),
		"aes128-cbc" => {
			cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
				.map_err(|_| bad())?
				.decrypt_padded::<NoPadding>(&mut output)
				.map_err(|_| bad())?;
		},
		"aes192-cbc" => {
			cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv)
				.map_err(|_| bad())?
				.decrypt_padded::<NoPadding>(&mut output)
				.map_err(|_| bad())?;
		},
		"aes256-cbc" => {
			cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
				.map_err(|_| bad())?
				.decrypt_padded::<NoPadding>(&mut output)
				.map_err(|_| bad())?;
		},
		_ => return Err(bad()),
	}

	Ok(output)
}

fn block_size(ciphername: &str) -> Result<usize, Crypt4GHError> {
	let (block_sz, _) = CIPHER_INFO
		.get(ciphername)
		.ok_or_else(|| Crypt4GHError::BadCiphername(ciphername.into()))?;
	Ok(*block_sz as usize)
}

fn get_derived_key_length(ciphername: &str) -> Result<usize, Crypt4GHError> {
	let (ivlen, keylen) = CIPHER_INFO
		.get(ciphername)
		.ok_or_else(|| Crypt4GHError::BadCiphername(ciphername.into()))?;
	Ok((ivlen + keylen) as usize)
}

fn get_skpk_from_decrypted_private_blob(blob: &[u8]) -> Result<([u8; 32], [u8; 32]), Crypt4GHError> {
	let check_number_1: u32 = le_u32(blob).ok_or(Crypt4GHError::ReadCheckNumber1Error)?;
	let check_number_2: u32 = le_u32(blob.get(4..).unwrap_or_default()).ok_or(Crypt4GHError::ReadCheckNumber2Error)?;
	// Differing check numbers mean the blob did not decrypt: wrong passphrase or a corrupt key.
	if check_number_1 != check_number_2 {
		return Err(Crypt4GHError::InvalidKeyFormat);
	}

	let mut stream = Cursor::new(&blob[8..]);

	// We should parse n keys, but n is 1
	decode_string_ssh(&mut stream)?; // ignore key name
	decode_string_ssh(&mut stream)?; // ignore pubkey

	let skpk = Zeroizing::new(decode_string_ssh(&mut stream)?);
	if skpk.len() != 64 {
		return Err(Crypt4GHError::InvalidKeyFormat);
	}

	let (sk, pk) = skpk.split_at(32);
	log::debug!("ed25519 pk: {:02x?}", pk.iter());

	let seckey = convert_ed25519_sk_to_curve25519(sk)?;

	let pubkey = convert_ed25519_pk_to_curve25519(pk)?;
	log::debug!("x25519 pk: {:02x?}", pubkey.iter());

	Ok((seckey, pubkey))
}

/// Reads and decodes the private key stored in `key_path`.
///
/// It supports `Crypt4GH` and OpenSSH private keys. Fails if it can not read the file
/// or if the key is not one of the two supported formats. Returns the decode key.
/// If the key is encrypted, passphrase should return the passphrase of the key.
pub fn get_private_key(key_path: PathBuf, passphrase: Result<String, Crypt4GHError>) -> Result<Vec<u8>, Crypt4GHError> {
	let data = Zeroizing::new(load_from_pem(&key_path)?);

	if data.starts_with(C4GH_MAGIC_WORD) {
		log::info!("Loading a Crypt4GH private key");
		let mut stream = BufReader::new(data.as_slice());
		stream
			.read_exact(&mut [0_u8; C4GH_MAGIC_WORD.len()])
			.map_err(|e| Crypt4GHError::ReadMagicWord(e.into()))?;
		parse_c4gh_private_key(stream, passphrase)
	} else if data.starts_with(SSH_MAGIC_WORD) {
		log::info!("Loading an OpenSSH private key");
		let mut stream = BufReader::new(data.as_slice());
		stream
			.read_exact(&mut [0_u8; SSH_MAGIC_WORD.len()])
			.map_err(|e| Crypt4GHError::ReadMagicWord(e.into()))?;
		let (mut seckey, pubkey) = parse_ssh_private_key(stream, passphrase)?;
		let skpk = [seckey, pubkey].concat();
		seckey.zeroize();
		Ok(skpk)
	} else {
		Err(Crypt4GHError::InvalidKeyFormat)
	}
}

/// Reads and decodes the public key stored in `key_path`.
///
/// It supports `Crypt4GH` and OpenSSH public keys. Fails if it can not read the file
/// or if the key is not one of the two supported formats. Returns the decoded key.
pub fn get_public_key(key_path: PathBuf) -> Result<Vec<u8>, Crypt4GHError> {
	// Read lines from public key file
	match read_lines(&key_path) {
		Ok(lines_vec) => {
			// Empty key
			if lines_vec.is_empty() {
				Err(Crypt4GHError::EmptyPublicKey(key_path))
			}
			// CRYPT4GH key
			else if lines_vec[0].contains("CRYPT4GH") {
				log::info!("Loading a Crypt4GH public key");
				general_purpose::STANDARD
					.decode(lines_vec.get(1).ok_or(Crypt4GHError::InvalidKeyFormat)?)
					.map_err(|e| Crypt4GHError::BadBase64Error(e.into()))
			}
			// SSH key
			else if lines_vec[0].starts_with("ssh-") {
				log::info!("Loading an OpenSSH public key");
				Ok(ssh_get_public_key(&lines_vec[0])?.to_vec())
			}
			// Unsupported key
			else {
				Err(Crypt4GHError::InvalidKeyFormat)
			}
		},
		Err(_) => {
			// Could not read lines
			Err(Crypt4GHError::ReadPublicKeyError)
		},
	}
}

fn ssh_get_public_key(line: &str) -> Result<[u8; 32], Crypt4GHError> {
	// "ssh-ed25519 <base64> [comment]"
	let encoded = line
		.strip_prefix("ssh-ed25519 ")
		.and_then(|rest| rest.split(' ').next())
		.ok_or(Crypt4GHError::InvalidSSHKey)?;

	let pkey = general_purpose::STANDARD
		.decode(encoded)
		.map_err(|e| Crypt4GHError::BadBase64Error(e.into()))?;
	let mut pkey_stream = Cursor::new(pkey);

	let key_type = decode_string_ssh(&mut pkey_stream)?;
	if key_type != b"ssh-ed25519" {
		return Err(Crypt4GHError::InvalidSSHKey);
	}

	let pubkey_bytes = decode_string_ssh(&mut pkey_stream)?;
	convert_ed25519_pk_to_curve25519(&pubkey_bytes)
}

/// OpenSSH ed25519 public key to X25519 (Montgomery u), as libsodium
/// `crypto_sign_ed25519_pk_to_curve25519` (used by the Python crypt4gh).
///
/// Rejects encodings that are not a curve point and small-order points.
fn convert_ed25519_pk_to_curve25519(ed25519_pk: &[u8]) -> Result<[u8; 32], Crypt4GHError> {
	let bytes: [u8; 32] = ed25519_pk.try_into().map_err(|_| Crypt4GHError::ConversionFailed)?;
	let point = CompressedEdwardsY(bytes)
		.decompress()
		.ok_or(Crypt4GHError::ConversionFailed)?;
	if point.is_small_order() {
		return Err(Crypt4GHError::ConversionFailed);
	}
	Ok(point.to_montgomery().to_bytes())
}

/// OpenSSH ed25519 secret seed to X25519 secret, as libsodium
/// `crypto_sign_ed25519_sk_to_curve25519`: first half of SHA-512(seed), clamped.
fn convert_ed25519_sk_to_curve25519(ed25519_sk: &[u8]) -> Result<[u8; 32], Crypt4GHError> {
	if ed25519_sk.len() != 32 {
		return Err(Crypt4GHError::ConversionFailed);
	}
	let mut digest = Sha512::digest(ed25519_sk);
	let mut curve_sk = [0_u8; 32];
	curve_sk.copy_from_slice(&digest[..32]);
	digest.as_mut_slice().zeroize();
	curve_sk[0] &= 248;
	curve_sk[31] &= 127;
	curve_sk[31] |= 64;
	Ok(curve_sk)
}

/// Generates a random privary key.
///
/// It generates 32 random bytes and calculates the public key using the curve25519 algorithm.
/// The resulting private key has a length of 64. The first 32 bytes belong to the secret key,
/// the last 32 bytes belong to the public key.
pub fn generate_private_key() -> Result<Vec<u8>, Crypt4GHError> {
	let mut seckey = Zeroizing::new(vec![0_u8; 32]);
	random_bytes(&mut seckey)?;
	let pubkey = get_public_key_from_private_key(&seckey)?;
	Ok([seckey.as_slice(), pubkey.as_slice()].concat())
}

/// Generates a pair of `Crypt4GH` keys.
///
/// It creates two files, one for the public key and another for the private key. It stores the
/// keys following the [`Crypt4GH` format](https://ega-archive.github.io/crypt4gh-rust/3_key_format.html).
/// The passphrase callback should return a string that will be used to encode the keys. You can add
/// an optional comment at the end of the keys.
///
/// On Unix only the owner can read and write the private key file (mode 0600).
pub fn generate_keys(
	seckey: PathBuf,
	pubkey: PathBuf,
	passphrase: Result<String, Crypt4GHError>,
	comment: Option<String>,
) -> Result<(), Crypt4GHError> {
	let skpk = Zeroizing::new(generate_private_key()?);
	let (sk, pk) = skpk.split_at(32);
	log::debug!("Public Key: {:02x?}", pk);

	// Everything that can fail without touching the disk comes first.
	let passphrase = Zeroizing::new(passphrase?);
	// Not encrypted when the passphrase is empty, so wiped as well.
	let sk_encrypted = Zeroizing::new(encode_private_key(sk, &passphrase, comment)?);
	let sk_base64 = Zeroizing::new(general_purpose::STANDARD.encode(sk_encrypted.as_slice()));

	let write_error =
		|path: &Path, e: std::io::Error| Crypt4GHError::UnableToWrite(format!("{}: {e}", path.display()).into());

	// The public key keeps the default permissions of File::create.
	File::create(&pubkey)
		.and_then(|mut file| {
			file.write_all(b"-----BEGIN CRYPT4GH PUBLIC KEY-----\n")?;
			file.write_all(general_purpose::STANDARD.encode(pk).as_bytes())?;
			file.write_all(b"\n-----END CRYPT4GH PUBLIC KEY-----\n")
		})
		.map_err(|e| write_error(&pubkey, e))?;

	create_private_file(&seckey)
		.and_then(|mut file| {
			file.write_all(b"-----BEGIN CRYPT4GH PRIVATE KEY-----\n")?;
			file.write_all(sk_base64.as_bytes())?;
			file.write_all(b"\n-----END CRYPT4GH PRIVATE KEY-----\n")
		})
		.map_err(|e| write_error(&seckey, e))
}

/// Creates (or empties) a file that only its owner can read and write: mode 0600 on Unix, set
/// before anything is written. Elsewhere the directory's permissions apply.
fn create_private_file(path: &Path) -> std::io::Result<File> {
	let mut options = OpenOptions::new();
	options.write(true).create(true).truncate(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
		let file = options.mode(0o600).open(path)?;
		// `mode` only applies to a new file; an existing one keeps its permissions.
		file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
		Ok(file)
	}
	#[cfg(not(unix))]
	options.open(path)
}

/// Fills `buf` from the operating system's random number generator.
pub(crate) fn random_bytes(buf: &mut [u8]) -> Result<(), Crypt4GHError> {
	getrandom::fill(buf).map_err(|_| Crypt4GHError::NoRandomNonce)
}

fn encode_string_c4gh(s: Option<&[u8]>) -> Vec<u8> {
	let string = s.unwrap_or(b"none");
	[(string.len() as u16).to_be_bytes().to_vec(), string.to_vec()].concat()
}

fn encode_private_key(skpk: &[u8], passphrase: &str, comment: Option<String>) -> Result<Vec<u8>, Crypt4GHError> {
	Ok(if passphrase.is_empty() {
		log::warn!("The private key is not encrypted");
		[
			C4GH_MAGIC_WORD.to_vec(),
			encode_string_c4gh(None), // KDF = None
			encode_string_c4gh(None), // Cipher = None
			encode_string_c4gh(Some(skpk)),
			match comment {
				Some(c) => encode_string_c4gh(Some(c.as_bytes())),
				None => [].to_vec(),
			},
		]
		.concat()
	} else {
		let kdfname = "scrypt";
		let (salt_size, rounds) = get_kdf(kdfname)?;

		let mut salt = vec![0; salt_size];
		random_bytes(&mut salt).map_err(|_| Crypt4GHError::NoRandomSalt)?;

		let mut nonce = chacha20poly1305::Nonce::default();
		random_bytes(&mut nonce)?;

		let derived_key = derive_key(kdfname, passphrase, Some(salt.clone()), Some(rounds), 32)?;
		let key =
			Zeroizing::new(chacha20poly1305::Key::try_from(derived_key.as_slice()).map_err(|_| Crypt4GHError::BadKey)?);

		// 32-byte secret key + 16-byte Poly1305 tag.
		let encrypted_key = ChaCha20Poly1305::new(&key)
			.encrypt(&nonce, skpk)
			.map_err(|_| Crypt4GHError::BadKey)?;
		if encrypted_key.len() != 48 {
			return Err(Crypt4GHError::BadKey);
		}

		[
			C4GH_MAGIC_WORD.to_vec(),
			encode_string_c4gh(Some(kdfname.as_bytes())),
			encode_string_c4gh(Some(&[{ rounds }.to_be_bytes().to_vec(), salt.to_vec()].concat())),
			encode_string_c4gh(Some(b"chacha20_poly1305")),
			encode_string_c4gh(Some(&[nonce.as_slice(), encrypted_key.as_slice()].concat())),
			match comment {
				Some(c) => encode_string_c4gh(Some(c.as_bytes())),
				None => [].to_vec(),
			},
		]
		.concat()
	})
}

fn get_kdf(kdfname: &str) -> Result<(usize, u32), Crypt4GHError> {
	KDFS.get(kdfname)
		.copied()
		.ok_or_else(|| Crypt4GHError::UnsupportedKdf(kdfname.into()))
}

/// Gets the public key from a private key
///
/// Computes the curve25519 `scalarmult_base` to the first 32 bytes of `sk`.
/// `sk` must be at least 32 bytes.
pub fn get_public_key_from_private_key(sk: &[u8]) -> Result<Vec<u8>, Crypt4GHError> {
	let secret_key = SecretKey::try_from(sk).map_err(|_| Crypt4GHError::BadServerPrivateKey)?;
	let keypair = Keypair::from(secret_key);
	let public_key = keypair.public();
	Ok(public_key.as_ref().to_vec())
}
#[cfg(test)]
mod openssh_ed25519_tests {
	use super::*;

	fn h(s: &str) -> [u8; 32] {
		let v: Vec<u8> = (0..s.len())
			.step_by(2)
			.map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
			.collect();
		v.try_into().unwrap()
	}

	// ed25519 seed 00..1f; expected X25519 values from Python crypt4gh 1.8.6
	// (libsodium) reading the same OpenSSH key.
	const SEED: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
	const ED_PK: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
	const X_PK: &str = "4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01";
	const X_SK: &str = "3894eea49c580aef816935762be049559d6d1440dede12e6a125f1841fff8e6f";

	#[test]
	fn public_key_matches_libsodium() {
		assert_eq!(convert_ed25519_pk_to_curve25519(&h(ED_PK)).unwrap(), h(X_PK));
	}

	#[test]
	fn secret_key_matches_libsodium() {
		assert_eq!(convert_ed25519_sk_to_curve25519(&h(SEED)).unwrap(), h(X_SK));
	}

	#[test]
	fn converted_pair_is_consistent() {
		let sk = convert_ed25519_sk_to_curve25519(&h(SEED)).unwrap();
		assert_eq!(get_public_key_from_private_key(&sk).unwrap(), h(X_PK).to_vec());
	}

	#[test]
	fn rejects_identity_and_bad_lengths() {
		let mut identity = [0u8; 32];
		identity[0] = 1; // Edwards identity (0, 1)
		assert!(convert_ed25519_pk_to_curve25519(&identity).is_err());
		assert!(convert_ed25519_pk_to_curve25519(&[0u8; 31]).is_err());
		assert!(convert_ed25519_sk_to_curve25519(&[0u8; 33]).is_err());
	}

	#[test]
	fn derive_key_refuses_missing_salt_or_rounds() {
		let salt = Some(vec![7_u8; 16]);
		for alg in ["scrypt", "bcrypt"] {
			assert!(derive_key(alg, "pw", None, Some(16), 32).is_err(), "{alg}: no salt");
			assert!(
				derive_key(alg, "pw", Some(vec![]), Some(16), 32).is_err(),
				"{alg}: empty salt"
			);
		}
		assert!(derive_key("bcrypt", "pw", salt.clone(), None, 32).is_err());
		assert!(derive_key("bcrypt", "pw", salt.clone(), Some(0), 32).is_err());
		assert_eq!(
			derive_key("bcrypt", "pw", salt.clone(), Some(16), 32).unwrap().len(),
			32
		);
		assert_eq!(derive_key("scrypt", "pw", salt, None, 32).unwrap().len(), 32);
	}

	#[test]
	fn malformed_public_keys_are_errors_not_panics() {
		let path = std::env::temp_dir().join(format!("crypt4gh-malformed-{}.pub", std::process::id()));
		for content in [
			"",
			"\n",
			"-----BEGIN CRYPT4GH PUBLIC KEY-----",
			"-----BEGIN CRYPT4GH PUBLIC KEY-----\n!!\n",
			"ssh",
			"ssh-",
			"ssh-rsa",
			"ssh-ed25519",
			"ssh-ed25519 ",
			"ssh-ed25519 AAAA",
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5",
			"ssh-\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
			"ss\u{20ac}",
		] {
			std::fs::write(&path, content).unwrap();
			assert!(get_public_key(path.clone()).is_err(), "{content:?}");
		}
		std::fs::remove_file(&path).unwrap();
	}

	#[test]
	fn oversized_ssh_string_is_refused() {
		// The announced bytes are all there, so only the limit can refuse them.
		let string = |len: u32| [&len.to_be_bytes()[..], &vec![0_u8; len as usize]].concat();
		assert!(decode_string_ssh(&mut Cursor::new(string(MAX_SSH_STRING))).is_ok());
		let res = decode_string_ssh(&mut Cursor::new(string(MAX_SSH_STRING + 1)));
		assert!(matches!(res, Err(Crypt4GHError::InvalidSSHKey)));
	}

	#[test]
	fn malformed_c4gh_kdfoptions_are_an_error_not_a_panic() {
		// kdfname "scrypt", then a 2-byte kdfoptions string (needs at least 4 bytes for rounds).
		let mut blob = Vec::new();
		blob.extend_from_slice(&6_u16.to_be_bytes());
		blob.extend_from_slice(b"scrypt");
		blob.extend_from_slice(&2_u16.to_be_bytes());
		blob.extend_from_slice(&[0, 0]);
		let res = parse_c4gh_private_key(Cursor::new(blob), Ok(String::from("pw")));
		assert!(matches!(res, Err(Crypt4GHError::InvalidCrypt4GHKey)));
	}
}
