# crypt4gh-rs

The [Crypt4GH](https://www.ga4gh.org/news_item/crypt4gh-a-secure-method-for-sharing-human-genetic-data/)
format library that Synaptic Four products share. It is a fork of
[EGA-archive/crypt4gh-rust](https://github.com/EGA-archive/crypt4gh-rust) `main` (the RustCrypto
port; no libsodium, no `rust-crypto`) with security and correctness fixes. Apache-2.0, like upstream.

The crate keeps the name `crypt4gh` and the version string `0.4.1`, so a workspace can replace the
crates.io release everywhere in its dependency graph, including inside other crates, with one
`[patch.crates-io]` entry. The crates.io name belongs to EGA; this repository is not published there.

## Using it

In the workspace root `Cargo.toml`, pin a tagged revision:

```toml
[patch.crates-io]
crypt4gh = { git = "https://github.com/SynapticFour/crypt4gh-rs", rev = "<commit of the tag>" }
```

Depend on it as usual (`crypt4gh = "0.4"`). If the workspace uses `cargo deny` with
`unknown-git = "deny"`, add `https://github.com/SynapticFour/crypt4gh-rs` to `allow-git`.

Because the version string is the same, a workspace without this patch silently builds the crates.io
release, which reuses one nonce for the whole file. Check for that in the workspace's CI:

```sh
if grep -A2 '^name = "crypt4gh"$' Cargo.lock | grep -q 'registry+'; then
  echo "crypt4gh comes from crates.io, not from SynapticFour/crypt4gh-rs" >&2; exit 1
fi
```

Do not pin `v0.4.1-s4.1` or `v0.4.1-s4.2`: they apply edit lists incorrectly. Tags up to and
including `v0.4.1-s4.3` can truncate input in `encrypt` (see
[docs/CHANGES-FROM-UPSTREAM.md](docs/CHANGES-FROM-UPSTREAM.md), "Full input").

The library does not compile the command-line tool's dependencies. The `crypt4gh` binary needs
`--features bin`.

## Changes from upstream

Listed with reasons in [docs/CHANGES-FROM-UPSTREAM.md](docs/CHANGES-FROM-UPSTREAM.md) and
[NOTICE](NOTICE). In short:

- a fresh random nonce for every data segment (upstream reused one nonce for the whole file, which
  breaks ChaCha20-Poly1305);
- passphrase-protected Crypt4GH keys are decrypted with a tag check, so a wrong passphrase is an
  error instead of a wrong key;
- passphrase-protected OpenSSH keys load with every AES cipher (big-endian AES-CTR counter, AES-CBC),
  and a wrong passphrase is an error instead of a panic;
- OpenSSH ed25519 keys are converted to X25519 as libsodium does;
- ranged decryption (`range_start`, `range_span`) returns the requested bytes;
- edit lists, padded header packets and multiple data keys follow the GA4GH specification
  (`tests/spec_conformance.rs`);
- `encrypt` reads its whole input from pipes and sockets, and an empty range is an error instead of
  the whole file;
- new private key files are readable by their owner only (0600);
- low-order public keys, malformed `--range` values and headers over 16 MiB are refused;
- no secret key material in logs, and secrets are wiped from memory after use;
- random bytes straight from the operating system; malformed keys are errors, not panics;
- `curve25519-dalek` 5.1 and the current RustCrypto crates, no GPL dependency, command-line
  dependencies optional.

The file format is unchanged: keys and files from other Crypt4GH implementations stay readable.
`tests/interop.rs` checks files and keys written by the Python reference implementation.

## Tests

```sh
cargo test                                      # library and format tests
cargo test --features bin -- --test-threads 1   # plus the command-line suite
```

The command-line suite generates its own Alice and Bob key pairs and calls `ssh-keygen` for the
OpenSSH cases.

## Releases

Fixes land on `main` and are tagged `v0.4.1-s4.N` (a GitHub release creates the tag). Products
move their `rev` to the new tag's commit automatically: each product calls the reusable workflow
[`.github/workflows/bump-consumer.yml`](.github/workflows/bump-consumer.yml) on a schedule. When a
newer tag exists it rewrites the pin with [`scripts/bump-consumer.sh`](scripts/bump-consumer.sh),
updates `Cargo.lock`, runs the product's own verification command and opens a pull request
`Move crypt4gh-rs to v0.4.1-s4.N`. Untagged commits on `main` are never picked up.

Each product repository must allow GitHub Actions to create pull requests: in that repository,
Settings → Actions → General → Workflow permissions → "Allow GitHub Actions to create and approve
pull requests". SynapticFour is a personal account, so this is set per repository, not once for the
account. Pull requests opened with `GITHUB_TOKEN` do not start the product's `pull_request` CI; the
verification step covers that, or pass a GitHub App token as the `token` secret.

Report security issues as described in [SECURITY.md](SECURITY.md).

The original upstream README is kept in [docs/UPSTREAM-README.md](docs/UPSTREAM-README.md).
