# Changes from upstream

This repository started from Ferrum's `third_party/crypt4gh` (SynapticFour/Ferrum `21425fd`), which was vendored from [EGA-archive/crypt4gh-rust](https://github.com/EGA-archive/crypt4gh-rust) at commit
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

## Changes made in this repository

- **Passphrase-protected OpenSSH keys load.** OpenSSH's `aes*-ctr` ciphers use a big-endian counter;
  the decoder used `ctr::Ctr128LE`, so every block after the first decrypted to garbage and
  `get_private_key` failed with "IO failed" for any key `ssh-keygen` wrote with a passphrase. A wrong
  passphrase hit `assert!` and panicked; it now returns `InvalidKeyFormat`. Tests:
  `tests/openssh_keys.rs`.
- **Ranged decryption returns the requested bytes.** `decrypt` ignored `range_start` within a segment
  when `range_span` was set, applied it to every segment when it was not, and did not reduce it after
  fast-forwarding. Tests: `tests/segments.rs`.
- **More key material removed from logs:** the sender's X25519 private key and the plaintext header
  packet (session key) in `src/header.rs`, the encrypted key blobs and the KDF-derived IV in
  `src/keys.rs`.
- **Command-line dependencies are optional** (`bin` feature): `clap`, `regex`, `rpassword`,
  `pretty_env_logger`.
- **The command-line test suite runs.** It needed key pairs that were gitignored and never generated;
  `encrypt_decrypt_ssh` read its ciphertext before writing it.
- **Format tests moved here from Ferrum** (`crates/ferrum-crypt4gh/tests`): Python interop and segment
  nonces, in `tests/interop.rs` and `tests/segments.rs`.

- **Housekeeping (v0.4.1-s4.2):** stable rustfmt configuration and formatting, all clippy warnings fixed (including `generate_keys` no longer making the public key file world-writable on Unix and `read_lines` no longer dropping read errors), `bincode` replaced by explicit little-endian reads, and a header packet length below 4 is an error instead of an overflow panic. CI checks formatting and clippy.
- **Security fixes from code scanning:** the `C4GH_PASSPHRASE` value can no longer end up in an
  error message (a non-UTF-8 value was printed to stderr); `derive_key` refuses a missing or empty
  salt and zero bcrypt rounds instead of falling back to them; malformed keys return errors instead
  of panicking. Workflows pass step outputs through `env:` and pin third-party actions to commits.
- **Current RustCrypto generation:** `aes` 0.9, `ctr` 0.10, `cbc` 0.2, `chacha20poly1305` 0.11,
  `sha2` 0.11, `blake2` 0.11, `scrypt` 0.12, `bcrypt-pbkdf` 0.11, all moved together so the tree
  has one `cipher`/`digest`/`aead` generation. `encrypt_segment` takes `chacha20poly1305` 0.11's
  `Nonce` and `Key` (no product calls it).
- **Random bytes come from the operating system** (`getrandom`). `rand` and `rand_chacha` are gone;
  they only seeded a ChaCha20 generator from the OS. `itertools` (unused) and `lazy_static`
  (`std::sync::LazyLock`) are removed too.
- **OpenSSH keys encrypted with aes-cbc load.** The three `aes*-cbc` ciphers hit `todo!()`; they
  are implemented with `cbc` and tested with keys from `ssh-keygen` 9.6 for every AES cipher
  (`tests/openssh_keys.rs`). `3des-cbc`, the unimplemented `pbkdf2_hmac_sha256` KDF and header
  encryption method 1 are errors instead of panics.
- **Conformance with the GA4GH specification** (hts-specs `crypt4gh.tex`, format version 1),
  checked by `tests/spec_conformance.rs`, which assembles files packet by packet as the
  specification describes them:
  - Edit lists (section 4.2) follow `ApplyEditList` exactly: empty lists, zero lengths, lists of
    odd length (keep the rest), and lengths past the end of the data. Before, 86 of the 102
    tested cases returned an error or panicked.
  - Padded header packets (section 3.2.1) are accepted: the data key is the 32 bytes after the
    method, not everything up to the end of the packet.
  - A header with no readable `data_encryption_parameters` packet is an error even when other
    packets could be read (sections 2.4 and 3.3.3).
  - `rearrange` works on files that already have an edit list (it combines the two) and with an
    open-ended range (`range_span <= Some(0)` was also true for `None`).
  - Header packets are read as they arrive instead of allocating their announced length.
  - Edit-list files written and rearranged by the Python reference 1.8.6 decrypt
    (`tests/interop.rs`), and the Python reference decrypts files this crate rearranges.
- **Secrets are wiped from memory** (spec 5.1: keys "should also be securely erased as soon as
  they are no longer needed"). `Keys` overwrites `privkey` when dropped, and its `Debug` output
  no longer shows it. The X25519 secret and session keys, the Diffie-Hellman result, data and
  derived keys, passphrases, decrypted private-key blobs, decrypted header packets and the text
  of private key files are wiped after use, and the RustCrypto cipher states with their
  `zeroize` features. Copies that callers make, and copies the compiler makes on the stack, are
  outside this crate's reach. `tests/zeroize.rs` checks that the key types are `ZeroizeOnDrop`.
- **Full input (after v0.4.1-s4.3).** `encrypt` took any read shorter than a segment for the end of
  the input, stopped there and reported success. Pipes, sockets and custom `Read` types return
  short reads at any time, so the output could lack the rest of the data; regular files normally
  do not. Files encrypted from such a source with an earlier version should be checked against
  the original's length. Tests: `tests/segments.rs`.
- **An empty span is an error in `encrypt`** as in `decrypt` and `rearrange`. `Some(0)` meant the
  whole input, and the command line produces it for `--range 10-11`. Callers that passed
  `Some(0)` for "everything" must pass `None`.
- **Private key files have mode 0600** from the moment they are created. `generate_keys` left
  them 0444, readable by every local user; keys written by earlier versions need `chmod 600`.
  It also returns `UnableToWrite` instead of panicking when a file cannot be written.
- **Limits on announced lengths.** All header packets together may be at most 16 MiB
  (`MAX_HEADER_SIZE`), a string in an OpenSSH key at most 1 MiB.
- **Command line:** a recipient key that does not exist is an error instead of being skipped, and
  `keygen` expands `~` in its default paths and creates `~/.c4gh` (0700). Tests:
  `tests/cli_safety.rs`.
- **Low-order public keys are refused** (`src/kx.rs`), as in libsodium. With such a key, for example
  32 zero bytes, the shared secret is all zeros and anyone can decrypt the file. `crypto_kx` 0.2.1
  does not check this. `session_keys_to` and `session_keys_from` return a `Result`.
- **`--range` must match `<start>` or `<start-end>` exactly.** `10:20` and `10-` meant "10 to the end",
  `abc50` meant 50.
- **Malformed public key files and private keys shorter than 32 bytes are errors instead of panics.**
- `encrypt` skips the bytes before `range_start` without keeping them in memory.
- **Every key is tried.** `decrypt`, `reencrypt` and `rearrange` tried only the first of several keys
  on each header packet, so a file for the second key did not open. `reencrypt` without `trim`
  therefore now re-encrypts the packets of every given key instead of passing the others' through.
- **`rearrange` with several keys** writes one header packet per key. It joined them into one packet
  that no key could open, and reported success. Tests: `tests/multiple_keys.rs`.
- A forged edit list with values near 2^64 no longer overflows in `rearrange`.
- `-v` no longer logs the salt and nonce of key files; logging the nonce panicked on a truncated key.

Products consume this repository through `[patch.crates-io]` with a pinned revision (see README).
