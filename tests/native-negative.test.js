// Negative cross-checks: malformed, wrong-length and tampered input given to the native backend
// and to the Rust core must give the same result, or the same refusal with the same reason and
// message. Implementations of the same standards differ most at these edges, and a difference
// here would let a value be accepted by one backend and refused by the other. Needs the core of
// 0.2.0-beta.2 or later (0.2.0-beta.1 reported some of these refusals as provider_failure).
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";
import { Core } from "../src/index.js";
import { NativeCore } from "../src/native/core.js";

const CONFIG = { config_version: 1, io: "native", profile: "development" };
const rust = new Core(CONFIG);
const native = new NativeCore();

const b64 = (b) => Buffer.from(b).toString("base64");
const raw = (s) => Buffer.from(s, "base64");
const random = (n) => b64(crypto.randomBytes(n));
/** `s` with one bit flipped at byte `at` (negative: from the end). */
const flip = (s, at = 0) => {
  const b = raw(s);
  b[at < 0 ? b.length + at : at] ^= 0x01;
  return b64(b);
};
const cut = (s, n = 1) => b64(raw(s).subarray(0, -n));
const longer = (s) => b64(Buffer.concat([raw(s), Buffer.alloc(1)]));

/** The outcome of one call: the response, or the refusal's reason and message. */
function outcome(side, operation, request) {
  try {
    return side === "rust"
      ? { ok: rust.callSync(operation, request) }
      : { ok: JSON.parse(native.call(operation, JSON.stringify(request))) };
  } catch (e) {
    return { reason: e.reason, message: side === "rust" ? e.detail : e.message };
  }
}

/** Differences found in the current test; each test asserts at its end that there are none. */
let differences = [];
const differ = (what, n, r) => differences.push(`${what}: native ${JSON.stringify(n)} but core ${JSON.stringify(r)}`);
function none() {
  const found = differences;
  differences = [];
  assert.deepEqual(found, [], `\n${found.join("\n")}`);
}

/** Both sides give the same outcome. */
function same(operation, request, what) {
  const r = outcome("rust", operation, request);
  const n = outcome("native", operation, request);
  try {
    assert.deepEqual(n, r);
  } catch {
    differ(what, n, r);
  }
}

const keys = new Map();
const keyPair = (algorithm) => {
  if (!keys.has(algorithm)) keys.set(algorithm, rust.callSync("generate_key", { algorithm }));
  return keys.get(algorithm);
};

// The signature and KEM algorithms the default policy serves on their own (the classical ones are
// served only inside the hybrids and composites).
const SIGNATURES = ["ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-192s", "MLDSA65-Ed25519-SHA512", "MLDSA87-ECDSA-P384-SHA512", "MLDSA87-Ed448-SHAKE256"];
const KEMS = ["ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768"];
const served = (a) => native.provider.serves?.(a) ?? true;

test("signatures: tampered, cut, longer, empty, and keys of the wrong size or form", () => {
  differences = [];
  const message = random(64);
  for (const algorithm of SIGNATURES.filter(served)) {
    const k = keyPair(algorithm);
    const { signature_b64 } = rust.callSync("sign", { algorithm, private_key_b64: k.secret_b64, message_b64: message });
    const verify = (public_key_b64, sig, msg = message) => ({ algorithm, public_key_b64, message_b64: msg, signature_b64: sig });
    for (const [what, req] of [
      ["valid", verify(k.public_key_b64, signature_b64)],
      ["first byte flipped", verify(k.public_key_b64, flip(signature_b64, 0))],
      ["last byte flipped", verify(k.public_key_b64, flip(signature_b64, -1))],
      ["cut by one byte", verify(k.public_key_b64, cut(signature_b64))],
      ["one byte longer", verify(k.public_key_b64, longer(signature_b64))],
      ["empty signature", verify(k.public_key_b64, "")],
      ["other message", verify(k.public_key_b64, signature_b64, random(64))],
      ["public key flipped", verify(flip(k.public_key_b64, -1), signature_b64)],
      ["public key cut", verify(cut(k.public_key_b64), signature_b64)],
      ["public key longer", verify(longer(k.public_key_b64), signature_b64)],
      ["public key empty", verify("", signature_b64)],
      ["public key all 0xff", verify(b64(Buffer.alloc(raw(k.public_key_b64).length, 0xff)), signature_b64)],
      ["with a context it was not signed with", { ...verify(k.public_key_b64, signature_b64), context_b64: random(8) }],
      ["context of 256 bytes", { ...verify(k.public_key_b64, signature_b64), context_b64: random(256) }],
    ]) {
      same("verify", req, `${algorithm} verify, ${what}`);
    }
    for (const [what, key] of [
      ["cut", cut(k.secret_b64)],
      ["longer", longer(k.secret_b64)],
      ["empty", ""],
    ]) {
      same("sign", { algorithm, private_key_b64: key, message_b64: message }, `${algorithm} sign, private key ${what}`);
    }
    same("sign", { algorithm, private_key_b64: k.secret_b64, message_b64: message, context_b64: random(256) }, `${algorithm} sign, context of 256 bytes`);
  }
  none();
});

test("KEMs: tampered and wrong-size ciphertexts, and public keys that fail the input checks", () => {
  differences = [];
  for (const algorithm of KEMS.filter(served)) {
    const k = keyPair(algorithm);
    const e = rust.callSync("kem_encapsulate", { algorithm, public_key_b64: k.public_key_b64 });
    const decap = (ciphertext_b64, private_key_b64 = k.secret_b64) => ({ algorithm, private_key_b64, ciphertext_b64 });
    // ML-KEM rejects implicitly: a tampered ciphertext gives the same pseudo-random secret on both.
    for (const [what, req] of [
      ["valid", decap(e.ciphertext_b64)],
      ["first byte flipped", decap(flip(e.ciphertext_b64, 0))],
      ["last byte flipped", decap(flip(e.ciphertext_b64, -1))],
      ["cut by one byte", decap(cut(e.ciphertext_b64))],
      ["one byte longer", decap(longer(e.ciphertext_b64))],
      ["empty", decap("")],
      ["private key cut", decap(e.ciphertext_b64, cut(k.secret_b64))],
      ["private key longer", decap(e.ciphertext_b64, longer(k.secret_b64))],
    ]) {
      same("kem_decapsulate", req, `${algorithm} decapsulate, ${what}`);
    }
    const size = raw(k.public_key_b64).length;
    for (const [what, pk] of [
      ["cut", cut(k.public_key_b64)],
      ["longer", longer(k.public_key_b64)],
      ["empty", ""],
      ["all 0xff", b64(Buffer.alloc(size, 0xff))],
      ["all zero", b64(Buffer.alloc(size))],
    ]) {
      const r = outcome("rust", "kem_encapsulate", { algorithm, public_key_b64: pk });
      const n = outcome("native", "kem_encapsulate", { algorithm, public_key_b64: pk });
      // Encapsulation is randomized: compare refusals exactly, and that both accept or both refuse.
      if ("ok" in n !== "ok" in r || (!("ok" in r) && JSON.stringify(n) !== JSON.stringify(r))) {
        differ(`${algorithm} encapsulate, public key ${what}`, "ok" in n ? "accepted" : n, "ok" in r ? "accepted" : r);
      }
    }
  }
  none();
});

test("MACs, digests and the cipher: tampered and wrong-size tags and keys", () => {
  differences = [];
  for (const algorithm of ["HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512"]) {
    const key = random(64);
    const message = random(50);
    const { tag_b64 } = rust.callSync("mac", { algorithm, key_b64: key, data_b64: message });
    const check = (tag, k = key) => ({ algorithm, key_b64: k, data_b64: message, tag_b64: tag });
    for (const [what, req] of [
      ["valid", check(tag_b64)],
      ["flipped", check(flip(tag_b64, -1))],
      ["cut", check(cut(tag_b64))],
      ["longer", check(longer(tag_b64))],
      ["empty", check("")],
      ["empty key", check(tag_b64, "")],
    ]) {
      same("mac_verify", req, `${algorithm} mac_verify, ${what}`);
    }
    same("mac", { algorithm, key_b64: "", data_b64: message }, `${algorithm} mac, empty key`);
  }
  const key = random(32);
  const iv = random(16);
  const plaintext = random(40);
  for (const [what, k, i] of [
    ["key cut", cut(key), iv],
    ["key longer", longer(key), iv],
    ["iv cut", key, cut(iv)],
    ["iv longer", key, longer(iv)],
    ["empty key", "", iv],
  ]) {
    same("encrypt", { algorithm: "AES-256-CTR", key_b64: k, iv_b64: i, data_b64: plaintext }, `AES-256-CTR encrypt, ${what}`);
  }
  none();
});

test("fields: tampered stored values are refused with the same reason by both", () => {
  differences = [];
  const BINDING = { org_id: "0190f1a2-0000-7000-8000-00000000000a", key_label: "negative", key_version: 1 };
  const FIELD = { table: "patients", column: "mrn", record_pk: ["0190f1a2-0000-7000-8000-000000000001"] };
  for (const [kem, auth] of [
    [null, "HMAC-SHA512"],
    [null, "ML-DSA-65"],
    [null, "MLDSA87-ECDSA-P384-SHA512"],
    ["ML-KEM-768", "HMAC-SHA256"],
    ["X25519MLKEM768", "ML-DSA-65"],
  ]) {
    const k = auth.startsWith("HMAC-") ? null : keyPair(auth);
    const e = kem ? keyPair(kem) : null;
    const request = {
      encryption: e
        ? { binding: BINDING, status: "active", cipher: "AES-256-CTR", mode: "kem", algorithm: kem, public_key_b64: e.public_key_b64, private_key_b64: e.secret_b64 }
        : { binding: BINDING, status: "active", cipher: "AES-256-CTR", mode: "symmetric", key_b64: random(32) },
      authentication: k
        ? { binding: BINDING, status: "active", algorithm: auth, secret_b64: k.secret_b64, public_key_b64: k.public_key_b64 }
        : { binding: BINDING, status: "active", algorithm: auth, secret_b64: random(64) },
    };
    const ids = { rust: rust.callSync("import_field_keys", request).keys_id, native: JSON.parse(native.call("import_field_keys", JSON.stringify(request))).keys_id };
    const value = rust.callSync("protect_field", { keys_id: ids.rust, ...FIELD, plaintext_b64: random(20) });
    const tampered = Object.keys(value).filter((n) => n.endsWith("_b64") && typeof value[n] === "string");
    assert.ok(tampered.includes("ciphertext_b64"), Object.keys(value).join());
    const cases = [["as stored", value]];
    for (const name of tampered) {
      cases.push([`${name} flipped`, { ...value, [name]: flip(value[name], -1) }]);
      cases.push([`${name} cut`, { ...value, [name]: cut(value[name]) }]);
    }
    cases.push(["other row", value, { record_pk: ["0190f1a2-0000-7000-8000-000000000009"] }]);
    cases.push(["other column", value, { column: "email" }]);
    for (const [what, v, where = {}] of cases) {
      const req = (side) => ({ keys_id: ids[side], ...FIELD, ...where, value: v });
      const r = outcome("rust", "open_field", req("rust"));
      const n = outcome("native", "open_field", req("native"));
      if (JSON.stringify(n) !== JSON.stringify(r)) differ(`${kem ?? "AES-256-CTR"} with ${auth} open_field, ${what}`, n, r);
    }
  }
  none();
});
