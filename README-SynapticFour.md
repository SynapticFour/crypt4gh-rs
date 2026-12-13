# crypt4gh (vendored, EGA-archive main)

Vendored from [EGA-archive/crypt4gh-rust](https://github.com/EGA-archive/crypt4gh-rust) at commit
`2d41a17` (2024-02-01, "Merge pull request #3 from umccr/fix_rust_crypto_et_al"). Crate version
string `0.4.1`. Apache-2.0; the license text in `LICENSE` is upstream's, unchanged. Upstream
statements are listed in [NOTICE](NOTICE). Synaptic Four changes:

- Log lines that printed secret key material are removed (see NOTICE).
- The unused dependency `ed25519_to_curve25519` (GPL-3.0; only named in a code comment) is removed
  from `Cargo.toml`, so the vendored crate's dependency tree has no copyleft licence. `cargo deny
  check licenses` enforces this.
- `curve25519-dalek` 5.1 instead of 4.x (RUSTSEC-2026-0620). `crypto_kx` 0.2.1 pins 4.x and has no
  release on 5, so `src/kx.rs` implements the part of its API this crate uses (X25519, BLAKE2b-512
  session keys). Known-answer tests from `crypto_kx` 0.2.1 are in that file.
- OpenSSH ed25519 keys are converted to X25519 as libsodium does (`src/keys.rs`). Upstream copied the
  ed25519 bytes, so files encrypted to an OpenSSH key could not be decrypted. Tests in `src/keys.rs`
  carry values from the Python `crypt4gh` 1.8.6; `crates/ferrum-crypt4gh/tests/interop.rs` checks
  both directions.
- **Every data segment gets its own random nonce** (`src/lib.rs`, `encrypt`). Upstream drew one
  nonce before the segment loop and reused it for every 64 KiB segment under the same session key,
  which breaks ChaCha20-Poly1305 (the XOR of two plaintext segments leaks, and segments can be
  forged). The Crypt4GH specification requires a random nonce per segment. Files written before this
  change still decrypt; their bodies should be re-encrypted (docs/CRYPT4GH.md in Ferrum).
  `crates/ferrum-crypt4gh/tests/segment_nonces.rs` checks distinct nonces; the Python `crypt4gh`
  1.8.6 decrypts the new output.
- **Passphrase-protected Crypt4GH private keys are decrypted, not encrypted** (`src/keys.rs`).
  Upstream called `encrypt`, which yields the right key for the right passphrase but never checks the
  Poly1305 tag, so a wrong passphrase returned a wrong key without an error. Tests in
  `crates/ferrum-crypt4gh/tests/interop.rs` use a key written by the Python reference.

## Why this version

- The crates.io release `crypt4gh` 0.4.1 depends on `rust-crypto` (RUSTSEC-2022-0011, critical)
  and `sodiumoxide` (deprecated, libsodium C library).
- Upstream `main` since PR #3 (contributed by UMCCR, the htsget-rs authors) uses RustCrypto only:
  `chacha20poly1305`, `crypto_kx`, `curve25519-dalek`, `scrypt`, `bcrypt-pbkdf`, `aes`, `ctr`, `cbc`.
- htsget-rs (`htsget-config` / `htsget-storage` with the `experimental` feature, used by
  `ferrum-htsget` for Crypt4GH region tickets) is written against this API
  (`get_private_key(PathBuf, Result<String, _>)`, `get_public_key(PathBuf)`).

The earlier Synaptic Four fork (crates.io 0.4.1 with `rust-crypto` replaced, libsodium kept) is
superseded by this tree. The Crypt4GH file format is the same, so existing keys and encrypted
objects stay readable; `crates/ferrum-crypt4gh/tests` and `crates/ferrum-htsget/tests` cover
round trips, re-wrapping, ranges and region tickets.

Wired via `[patch.crates-io]` in the Ferrum workspace root `Cargo.toml`. This directory has no
`Cargo.lock`; the workspace lockfile is the only one.
