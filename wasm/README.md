# crypt4gh-wasm (spike)

The `crypt4gh` library compiled to WebAssembly, with a whole-buffer API
(`generateKeyPair`, `encrypt`, `decrypt` with a byte range). Part of the `next` release line, see
[../docs/NEXT.md](../docs/NEXT.md). Not for products yet.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cargo build -p crypt4gh-wasm --release --target wasm32-unknown-unknown
wasm-bindgen --target nodejs --out-dir wasm/pkg target/wasm32-unknown-unknown/release/crypt4gh_wasm.wasm
pip install crypt4gh==1.8.6        # Python reference, for the interop check
node wasm/test/roundtrip.mjs
```

`roundtrip.mjs` checks a round trip, a ranged read across a segment boundary, that a wrong key and a
tampered segment are refused, and both directions against the Python reference.
