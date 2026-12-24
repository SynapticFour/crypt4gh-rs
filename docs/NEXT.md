# The `next` release line

> **Status: experimental.** AEAD mode (below) is implemented behind the `experimental-aead`
> feature; the rest is a plan. The WebAssembly spike in `wasm/` shows that the core builds for the
> browser. Nothing here is for products yet.
>
> Two tracks share this branch. Steps 1 to 3 below work inside the Crypt4GH container (version 1
> and the AEAD draft), so existing readers stay usable. **C4X** ([C4X.md](C4X.md)) is the new format
> built on the same core; its roadmap reuses the work here (WebAssembly, keys from bytes, streaming
> with seek, passkeys, plugins, post-quantum recipients) and adds object storage and enclaves.

A deliberately separate line of work on top of `main`. Goal: bring what makes age pleasant to use
(browser, passkeys, hardware keys, post-quantum recipients) to Crypt4GH without breaking the
format that htslib, htsjdk, the Python reference and the EGA/FEGA archives read today.

## Keeping it apart from the products

- Branch `next`. Fixes that also matter for `main` go to `main` first and are merged into `next`.
- Crate version `0.5.0-next.N`. Products require `crypt4gh = "0.4"`, so cargo never picks this
  line up by accident, `[patch.crates-io]` included.
- Tags `v0.5.0-next.N`. `scripts/bump-consumer.sh` only considers `v*-s4.*`, so no product gets a
  pull request for these tags. Never use `-s4.` in a `next` tag.
- Anything that writes files other implementations cannot read is behind a cargo feature named
  `experimental-*` and off by default. Reading stays as broad as possible.

## Rule for format changes

| Kind | Where | Readable by other tools? |
| --- | --- | --- |
| Key storage (passkey, hardware key holds or wraps the X25519 secret) | outside the file format | yes: files stay plain Crypt4GH v1 |
| New header packet encryption method (post-quantum hybrid, plugin) | header, new method number | no, until GA4GH assigns the number and others implement it |
| AEAD data mode with sequence numbers | data, method 1 + header packet type 2 | no, until the hts-specs draft is final |

Experimental method numbers are taken from a private range (proposal: `0x5334_0000` and up, "S4")
so they cannot collide with numbers GA4GH assigns later. Once a method is accepted in hts-specs,
the writer switches to the official number and the reader accepts both for a transition period.

## Step 1: core

- [x] **WebAssembly target.** Only `getrandom` needed its `wasm_js` backend
  (`crypto.getRandomValues`). Spike in `wasm/`: round trip, ranged read, refusal of wrong keys
  and tampered segments, interop with Python `crypt4gh` 1.8.6 in both directions.
- [ ] **Keys from bytes, not paths.** `get_private_key` / `get_public_key` take a `PathBuf`. Add
  `parse_private_key(&[u8], passphrase)` and `parse_public_key(&[u8])`; the path functions become
  thin wrappers. Needed in the browser, on mobile and for plugins.
- [ ] **Streaming API with seek.** A `Read + Seek` reader that maps plaintext offsets to segments
  (header length + n × 65 564) and decrypts only what is read; an incremental writer. In the
  browser this becomes a Web `ReadableStream`, reading remote files with HTTP range requests.
- [x] **Shared test vectors** live in their own repository,
  [crypt4gh-testkit](https://github.com/SynapticFour/crypt4gh-testkit), so any implementation can
  use them. First run: 77 of 78 pass (missing: `pbkdf2_hmac_sha256` private keys).
- [ ] **Run the testkit in CI** (`tests/testkit.rs`): vendor `testdata/` at a pinned tag (git
  subtree), decrypt every file vector and load every key vector, compare with `expect` and
  `payload`. A vector that fails is either fixed or listed with a reason. Same job for the WASM
  build, so the browser core passes the same vectors.
- [ ] **`pbkdf2_hmac_sha256` private keys**, the one testkit vector that fails today.
- [x] **AEAD mode**, as drafted in hts-specs PR #736: data encryption method 1 holds the key and an
  `le_uint64 sequence_number`; the segment at index `i` authenticates `sequence_number + i`; an
  empty segment closes a file that ends on a segment boundary. Reading is always on (version-1
  readers refuse these files cleanly); writing needs the `experimental-aead` feature
  (`encrypt_aead`). Mixed methods are refused. `tests/aead.rs`; crypt4gh-testkit
  `extensions/aead-draft-pr736/`: 17 of 17. The draft is not final, so neither is this.
- [ ] **Cutting AEAD files** (`rearrange`): one key packet per kept run of segments, with the
  sequence number shifted so original positions still authenticate, and an empty closing segment
  written by the party that cuts (it holds the data key). Refused with `AeadRearrangeUnsupported`
  until then.

## Step 2: browser and passkeys

- [ ] **npm package** from `wasm/`: `--target web` and `--target bundler`, the generated `.d.ts`,
  and a small hand-written TypeScript layer (see "TypeScript" below).
- [ ] **Passkey-protected private keys** (WebAuthn PRF). The PRF output for a per-key salt goes
  through HKDF-SHA256 to a key-encryption key that wraps the X25519 secret
  (ChaCha20-Poly1305, as the passphrase-protected format does). Stored as a Crypt4GH private key
  file with a new `kdfname`, e.g. `webauthn-prf`, holding the credential ID and salt in
  `kdfoptions`. Encrypted files are unchanged.
  - Other tools cannot open such a key file, so `export` re-wraps it with a passphrase.
  - A recovery path is mandatory: a second passkey or a printed recovery key, created at setup.
  - Known PRF gaps (third-party password managers, cross-device QR flows, some browser and
    security-key combinations) are listed in the README and checked at setup by deriving the
    key twice.

## Step 3: format extensions and plugins

- [ ] **Post-quantum hybrid recipient** (`experimental-pq`): X25519 + ML-KEM-768
  (RustCrypto `ml-kem`, pure Rust, builds for wasm), both shared secrets combined with HKDF into
  the key that encrypts the header packet. New public key type in the key file format. Proposed
  to GA4GH together with test vectors.
- [ ] **Plugin protocol** (`experimental-plugins`): like age plugins, a separate program
  `crypt4gh-plugin-<name>` talks to the library over stdin/stdout. On encryption it receives the
  32-byte data key and returns an opaque header packet body; on decryption the reverse. The
  header packet carries the plugin name, so a reader knows which program to ask. The browser
  build has no plugins; there passkeys cover hardware-bound keys.
- [ ] **Plugins**, in this order:
  1. **FIDO2** (`hmac-secret`, the same secret WebAuthn PRF exposes): the only one that also works
     in the browser, and the same security key opens a file on the command line.
  2. **YubiKey PIV**: ECDH on the key (P-256; X25519 needs firmware 5.7 or newer, to verify).
  3. **Secure Enclave** (macOS/iOS): P-256 only, needs a small Swift helper using CryptoKit.
  4. **TPM 2.0** (Linux/Windows): P-256 ECDH bound to the machine.
  The ECDH-based plugins (2–4) are P-256 recipients, so they need a P-256 header method as well.
  An alternative is to reuse existing age plugins through their protocol, so one YubiKey or
  Secure Enclave setup serves both formats. To be decided after the FIDO2 plugin.

## TypeScript

No second implementation of the cryptography. Everything that touches keys and data stays in the
Rust core, which is reviewed and tested once. `wasm-bindgen` generates the type declarations.

A thin TypeScript layer (a few hundred lines) is still needed for what only exists in JavaScript:

- the WebAuthn calls (`navigator.credentials.create/get` with the PRF extension);
- adapters between the core and Web Streams, `File`/`Blob` and `fetch` with range requests;
- loading the WASM module in browsers, bundlers, Node and Deno, and the npm package itself.

## Other languages (later)

From the same Rust core: Python via PyO3, Swift and Kotlin via UniFFI, C/C++/.NET via a C ABI
(`cbindgen`). Go stays native (the Go ecosystem avoids cgo); it should pass the shared test
vectors.
