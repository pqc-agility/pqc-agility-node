// Native backend against the Rust core, per algorithm: operations per second for field protect and
// open (through the Core facade, as an application calls it) and for single primitives.
//
//   node scripts/bench-native.mjs [seconds per measurement, default 1]
//
// Both run in this process on the same machine; the numbers compare the two backends here and
// are not a statement about other machines.
import crypto from "node:crypto";
import { Core } from "../src/index.js";

const SECONDS = Number(process.argv[2] ?? 1);
const BASE = { config_version: 1, io: "native", profile: "development" };
const core = new Core(BASE);
const native = new Core({ ...BASE, crypto: { backend: "native" } });
const b64 = (b) => Buffer.from(b).toString("base64");
const BINDING = { org_id: "0190f1a2-0000-7000-8000-00000000000a", key_label: "bench", key_version: 1 };
const PK = ["0190f1a2-0000-7000-8000-000000000001"];
const PLAINTEXT = "a field value of some forty bytes, typical";

function rate(f) {
  for (let i = 0; i < 3; i++) f(); // warm up
  const end = performance.now() + SECONDS * 1000;
  let n = 0;
  while (performance.now() < end) {
    f();
    n++;
  }
  return n / SECONDS;
}

const rows = [];
function compare(name, make) {
  const c = rate(make(core));
  const n = rate(make(native));
  rows.push({ name, core: c, native: n });
  console.log(`${name.padEnd(48)} core ${c.toFixed(0).padStart(7)}/s   native ${n.toFixed(0).padStart(7)}/s   native/core ${(n / c).toFixed(2)}`);
}

function keys(kem, auth) {
  const encryption = kem
    ? (() => {
        const k = core.callSync("generate_key", { algorithm: kem });
        return { binding: BINDING, status: "active", cipher: "AES-256-CTR", mode: "kem", algorithm: kem, public_key_b64: k.public_key_b64, private_key_b64: k.secret_b64 };
      })()
    : { binding: BINDING, status: "active", cipher: "AES-256-CTR", mode: "symmetric", key_b64: b64(crypto.randomBytes(32)) };
  const authentication = auth.startsWith("HMAC-")
    ? { binding: BINDING, status: "active", algorithm: auth, secret_b64: b64(crypto.randomBytes(64)) }
    : (() => {
        const k = core.callSync("generate_key", { algorithm: auth });
        return { binding: BINDING, status: "active", algorithm: auth, secret_b64: k.secret_b64, public_key_b64: k.public_key_b64 };
      })();
  return { encryption, authentication };
}

console.log(`Node.js ${process.versions.node}, OpenSSL ${process.versions.openssl}, ${SECONDS} s each\n`);
for (const [kem, auth] of [
  [null, "HMAC-SHA256"],
  [null, "ML-DSA-65"],
  [null, "MLDSA65-Ed25519-SHA512"],
  ["ML-KEM-768", "HMAC-SHA256"],
  ["X25519MLKEM768", "ML-DSA-65"],
]) {
  const k = keys(kem, auth);
  const label = `${kem ?? "AES-256-CTR"} + ${auth}`;
  compare(`protect_field  ${label}`, (c) => {
    const id = c.importFieldKeys(k.encryption, k.authentication);
    return () => c.protectField(id, "t", "c", PK, PLAINTEXT);
  });
  compare(`open_field     ${label}`, (c) => {
    const id = c.importFieldKeys(k.encryption, k.authentication);
    const v = c.protectField(id, "t", "c", PK, PLAINTEXT);
    return () => c.openField(id, "t", "c", PK, v);
  });
}

const message = b64(crypto.randomBytes(64));
for (const algorithm of ["ML-DSA-65", "ML-DSA-87", "MLDSA87-ECDSA-P384-SHA512"]) {
  const k = core.callSync("generate_key", { algorithm });
  compare(`sign           ${algorithm}`, (c) => () => c.callSync("sign", { algorithm, private_key_b64: k.secret_b64, message_b64: message }));
  const sig = core.callSync("sign", { algorithm, private_key_b64: k.secret_b64, message_b64: message }).signature_b64;
  compare(`verify         ${algorithm}`, (c) => () => c.callSync("verify", { algorithm, public_key_b64: k.public_key_b64, message_b64: message, signature_b64: sig }));
}
for (const algorithm of ["ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768"]) {
  const k = core.callSync("generate_key", { algorithm });
  compare(`encapsulate    ${algorithm}`, (c) => () => c.callSync("kem_encapsulate", { algorithm, public_key_b64: k.public_key_b64 }));
  const ct = core.callSync("kem_encapsulate", { algorithm, public_key_b64: k.public_key_b64 }).ciphertext_b64;
  compare(`decapsulate    ${algorithm}`, (c) => () => c.callSync("kem_decapsulate", { algorithm, private_key_b64: k.secret_b64, ciphertext_b64: ct }));
}
