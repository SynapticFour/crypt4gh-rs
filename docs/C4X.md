# C4X: Crypt4GH, extended (concept)

> **Status: idea and design notes, not a specification.** Name: **C4X** ("Crypt4GH, extended"),
> file extension `.c4x`. Nothing here is stable; the file layout will change. Comments welcome.

## Why

Crypt4GH version 1 has properties that few file encryption formats have:

1. **Random access by formula.** Plaintext byte `p` lives in segment `p / 65536`, at a fixed
   ciphertext offset. Readers fetch and decrypt only what they need.
2. **Re-sharing by rewriting the header.** Adding a recipient re-encrypts a few hundred bytes; the
   data is never decrypted or re-encrypted.
3. **Cutting without re-encryption.** An edit list plus whole segments gives a smaller file
   containing just a region, again without touching the data.
4. **Several data keys in one file.** Parts of a file can be readable by different people.
5. **Optional sender binding.** A writer that uses its long-term key instead of an ephemeral one
   lets the reader check who wrote the header.

These matter most where files are big, immutable and served by someone who should not read them:
object storage, CDNs, data archives, column and tile formats (Parquet, Zarr, Cloud-Optimized
GeoTIFF, PMTiles) read with HTTP range requests. Nothing about them is specific to genomics.

What holds version 1 back outside its niche:

- **Integrity.** Segments are not bound to their position or to their file; truncation at a segment
  boundary, reordering and splicing go unnoticed. The header has no integrity check, so packets can
  be dropped or added by anyone.
- **No key commitment.** ChaCha20-Poly1305 does not commit to its key, and readers try every data
  key on every segment. A writer can craft a file in which two recipients, holding packets with
  different data keys, decrypt different plaintexts from the same bytes.
- **Fixed 64 KiB segments.** Good for local files, small for object storage, where each request has
  a high fixed cost.
- **Recipients.** Only X25519. No passphrase, hardware key, passkey or post-quantum option.
- **Ambiguities** between implementations (see crypt4gh-testkit `docs/open-questions.md`).

C4X keeps the five properties, closes the gaps, and is designed for object storage first.

## Relation to Crypt4GH

| | Crypt4GH v1 | v1 + AEAD (draft PR #736) | C4X |
| --- | --- | --- | --- |
| Wire format | standard | method 1 in the v1 container | own magic, own layout |
| Read by existing tools | yes | no (refused cleanly) | no |
| Segments bound to position | no | yes | yes, and to the file |
| Truncation detected | no | yes | yes |
| Header integrity | no | no | yes |
| Key commitment | no | no | yes |
| Segment size | 64 KiB | 64 KiB | 64 KiB to 16 MiB, power of two |
| Detached headers, views | no | no | yes |

C4X tools read Crypt4GH v1 and v1+AEAD files too. Converting a v1 file to C4X needs the data
re-encrypted (the additional data changes); converting only the header is not possible.

## Design sketch

### 1. Body and headers are separate objects

A C4X object is an immutable **body** (the encrypted segments) and one or more **headers**. A header
can sit in front of the body in one file (like Crypt4GH) or be stored as its own small object
(`data.c4x` and `data.c4x.h/<share-id>`).

- Upload once, share many times: a new recipient, or a new group of recipients, is a new header
  object of a few hundred bytes. The body, which may be terabytes, is never rewritten.
- Body offsets do not depend on the header, so ranges of the body can be cached by a CDN for every
  reader alike.
- Taking a share away deletes its header. Anyone who already read the data key keeps it; strong
  revocation means re-encrypting the body under a new key (documented, not hidden).

### 2. Segments

- Segment size `S` is in the header (power of two, 64 KiB to 16 MiB, default 1 MiB for object
  storage). Plaintext byte `p` is in segment `p / S` at body offset `(p / S) * (S + 28)`.
- Each segment is ChaCha20-Poly1305 (or XChaCha20-Poly1305) under a **body key** derived from the
  data key with HKDF and the body's random 16-byte `body_id`.
- Additional data: `body_id || le64(index) || final_flag`. A segment is bound to its file and
  position; the last segment carries `final_flag = 1`. This is the AEAD draft's idea with the file
  bound in as well, and with an explicit final flag instead of the "short last segment" rule, so
  writers need no empty closing segment.
- Nonces can be counters (the body key is unique per body), which removes the need for a random
  number per segment, or random as today. To be decided with a security review.
- Segments are independent, so encryption parallelises and maps onto multipart uploads (parts of
  whole segments).

### 3. Header integrity and key commitment

- The header ends with a MAC over all header bytes, keyed from the data key (HKDF, label
  "c4x header"). Only someone who holds the data key can add, drop or change recipients; everyone
  else is detected. Re-sharing still works, because whoever re-shares has the data key.
- The header carries a key commitment `HMAC(data_key, "c4x commit")`. A reader checks it before
  using a key, so one ciphertext cannot mean different things to different recipients.
- One data key per body. Several keys for parts of a file become several bodies, or views (below)
  with their own body keys.

### 4. Views: cutting without copying

A **view header** describes a part of a body: runs of segment indexes to read, and an edit list in
bytes inside them. Segments keep their original index in the additional data, so a reader of the
view fetches exactly those byte ranges **from the original body object**. Nothing is copied.

- "Share chromosome X of this 200 GB file with Carol" becomes one small header object.
- The view says whether it includes the final segment. A view header is covered by the header MAC,
  so only data-key holders can create views, and a reader detects missing segments.
- For transport outside object storage, a view can still be materialised as one self-contained
  file (header plus the selected segments), like Crypt4GH's `rearrange`.

### 5. Optional ciphertext manifest

An optional list of segment hashes (or a Merkle root over them) in the header lets storage and
replication systems verify the body without any key: corruption, bit rot or a swapped object is
found by the storage layer, while it still cannot read anything.

### 6. Recipients

Header packets wrap the data key for a recipient. Planned packet types:

| Type | Notes |
| --- | --- |
| X25519 | as in Crypt4GH (BLAKE2b over the shared secret and both public keys) |
| X25519 + ML-KEM-768 | hybrid, post-quantum; RustCrypto `ml-kem`, builds for WebAssembly |
| passphrase | Argon2id (scrypt for compatibility) |
| WebAuthn PRF / FIDO2 hmac-secret | passkeys and security keys; same key on web and command line |
| plugin | external program over stdin/stdout, as age plugins: YubiKey PIV, TPM, Secure Enclave |
| enclave | an attested key inside a trusted execution environment (section 7) |

Sender binding stays optional: a header may carry the writer's long-term public key, which the
reader can check.

### 7. Enclaves and "zero knowledge"

"Zero knowledge" in the strict sense is a property of proofs. What C4X can offer is an
**operator-blind** service: the people running storage and servers never hold keys or plaintext.
There are two levels.

**A. Keys only on the clients (works with the format alone).** Storage holds bodies and headers.
Sharing happens on a client that holds the data key, which writes a new header. Keys can live in
passkeys, a security key, or the Apple Secure Enclave via a plugin. The server is operator-blind
already; it just cannot do anything with the data for you.

**B. A server that may use data without its operator seeing it (trusted execution).**
AWS Nitro Enclaves, AMD SEV-SNP and Intel TDX run code whose memory the host cannot read, and prove
which code runs (attestation). An enclave generates its key pair inside, and its public key is
published together with the attestation of the enclave image. Clients that verify the attestation
can add an **enclave recipient** to a header. The enclave can then:

- re-share on rules (grant a reader access to a view for 24 hours, with an audit log) without the
  operator ever handling a data key;
- serve views and ranges and re-encrypt them for the requester (an htsget-like service for any
  format);
- compute on the plaintext (search, statistics, conversion) and return only results, encrypted
  to the requester.

What this does not remove: trust moves to the CPU vendor and to the enclave code. That code must be
open, reproducibly built and its measurement published; side channels and availability remain
risks; the enclave key needs rotation and a recovery story. Apple's Secure Enclave is a key store on
a device, not a place to run such code, so it fits level A, not B.

## Name

**C4X**, spoken "C-four-X", short for "Crypt4GH, extended". It keeps the origin visible in the
file extension family (`.c4gh` → `.c4x`) and drops the genomics-specific "GH", since nothing in the
format is specific to genomics. Crates and packages: `c4x` (reference implementation),
`c4x-wasm` / `@synapticfour/c4x` (browser). "CNG" was considered and dropped: it is Microsoft's
"Cryptography API: Next Generation". Before the first public release: a trademark and package name
check (crates.io, npm, PyPI, Go modules).

## Roadmap

| Phase | Content | Where |
| --- | --- | --- |
| 0, done | AEAD mode (PR #736 draft) read and written in crypt4gh-rs `next` (`experimental-aead`); 17 extension vectors in crypt4gh-testkit, all passing | crypt4gh-rs, testkit |
| 1 | Cut AEAD files: one key packet per kept run with shifted sequence numbers, closing segment; vectors | crypt4gh-rs |
| 2 | C4X draft specification v0 (this document made precise), reference implementation as its own crate in this workspace, `extensions/c4x-draft/` vectors | crypt4gh-rs, testkit |
| 3 | Object storage: detached headers, views, range reader over HTTP for Rust and the browser (WASM) | crypt4gh-rs |
| 4 | Recipients: hybrid post-quantum, passphrase, WebAuthn PRF, plugin protocol | crypt4gh-rs |
| 5 | Enclave proof of concept: re-share service in a Nitro Enclave with attestation | separate repo |
| before "stable" | External security review of the specification and implementation | |
