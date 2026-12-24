// Spike test: WASM encrypt/decrypt, ranged decrypt, and interop with the Python reference.
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
const c4gh = createRequire(import.meta.url)("../pkg/crypt4gh_wasm.js");

const dir = mkdtempSync(join(tmpdir(), "c4gh-")); process.chdir(dir);
const interop = fileURLToPath(new URL("./interop.py", import.meta.url));
const b64 = (u) => Buffer.from(u).toString("base64");
const ok = (cond, msg) => { if (!cond) { console.error("FAIL", msg); process.exit(1); } console.log("ok  ", msg); };

const alice = c4gh.generateKeyPair(), bob = c4gh.generateKeyPair();
const aSk = alice.slice(0, 32), aPk = alice.slice(32), bSk = bob.slice(0, 32), bPk = bob.slice(32);

const plain = new Uint8Array(200_000); for (let i = 0; i < plain.length; i++) plain[i] = (i * 31 + 7) & 0xff;
let t = performance.now();
const enc = c4gh.encrypt(plain, bSk, aPk);
const tEnc = performance.now() - t; t = performance.now();
const dec = c4gh.decrypt(enc, aSk, 0, 0);
const tDec = performance.now() - t;
ok(Buffer.compare(Buffer.from(dec), Buffer.from(plain)) === 0, `round trip 200 kB (enc ${tEnc.toFixed(1)} ms, dec ${tDec.toFixed(1)} ms)`);

const part = c4gh.decrypt(enc, aSk, 70_000, 100);
ok(Buffer.compare(Buffer.from(part), Buffer.from(plain.slice(70_000, 70_100))) === 0, "ranged decrypt across a segment boundary");

let threw = false; try { c4gh.decrypt(enc, bSk, 0, 0); } catch { threw = true; }
ok(threw, "wrong key is refused");

const tampered = enc.slice(); tampered[tampered.length - 5] ^= 1;
threw = false; try { c4gh.decrypt(tampered, aSk, 0, 0); } catch { threw = true; }
ok(threw, "tampered segment is refused");

// Interop: WASM -> Python reference, Python reference -> WASM
writeFileSync("plain.bin", plain); writeFileSync("wasm.c4gh", enc);
writeFileSync("keys.json", JSON.stringify({ aSk: b64(aSk), aPk: b64(aPk), bSk: b64(bSk), bPk: b64(bPk) }));
execFileSync("python3", [interop], { stdio: "inherit" });
const fromPy = c4gh.decrypt(new Uint8Array(readFileSync("python.c4gh")), aSk, 0, 0);
ok(Buffer.compare(Buffer.from(fromPy), Buffer.from(plain)) === 0, "WASM decrypts a file written by the Python reference");
