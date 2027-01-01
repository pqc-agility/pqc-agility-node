// Key sets and the field operations of the core form, as the Rust core serves them
// (pqc-agility-ffi core_form.rs and lib.rs for the requests; pqc-agility-core crypto_core.rs for
// the cryptography): Mode A and Mode B fields with blind indexes, log fields, and Mode C subject
// fields. Fields are read in the core's order, so the first problem reported is the core's.

import crypto from "node:crypto";
import { CoreError, requestError, cryptoError } from "./errors.js";
import { JsonObject, JsonNumber } from "./json.js";
import { strField, optStr, b64Field, optB64 } from "./request.js";
import { REGISTRY } from "./registry.js";
import { KEY_SIZES, rawPublicKey } from "./der.js";
import {
  X25519_MLKEM768,
  isComposed,
  importHybrid,
  importComposite,
  hybridEncapsulate,
  hybridDecapsulate,
  compositeSign,
  compositeVerify,
} from "./composed.js";
import {
  dbFieldInput,
  blindIndexInput,
  logFieldInput,
  kemDekInfo,
  commitmentNonce,
  hkdfSha256,
} from "./formats.js";

const fail = (reason) => {
  throw cryptoError(reason);
};
const configError = (message) => new CoreError("invalid_config", message);
const get = (v, key) => (v instanceof JsonObject ? v.get(key) : undefined);

// ----------------------------------------------------------------------------- request parts

/** Refuses names a section does not define (lib.rs, only_keys): a configuration error. */
export function onlyKeys(v, section, allowed) {
  if (v === null) return;
  if (!(v instanceof JsonObject)) throw configError(`${section} must be an object`);
  for (const k of v.keys()) if (!allowed.includes(k)) throw configError(`${section}: unknown key ${k}`);
}

/** Refuses a stored value holding a name the library does not write (lib.rs, only_value_keys). */
function onlyValueKeys(v, allowed) {
  if (!(v instanceof JsonObject)) return;
  for (const k of v.keys()) {
    if (allowed.includes(k)) continue;
    const plain = k.length > 0 && Buffer.byteLength(k) <= 64 && /^[A-Za-z0-9_]+$/.test(k);
    throw new CoreError(
      "value_malformed",
      `the stored value ${plain ? `has the key ${k}` : "has a key"}, which the library does not write; it takes only ${allowed.join(", ")}`,
    );
  }
}

/** `key_version` or `row_version`: a number, or a string of ASCII digits (lib.rs, opt_version). */
export function optVersion(v, key) {
  const x = get(v, key);
  const bad = () => requestError(`${key} must be an unsigned integer`);
  if (typeof x === "string") {
    if (!/^[0-9]+$/.test(x)) throw bad();
    const n = BigInt(x);
    if (n > 0xffffffffn) throw bad();
    return Number(n);
  }
  if (x === undefined || x === null) return null;
  const n = x instanceof JsonNumber ? x.asU64() : undefined;
  if (n === undefined || n > 0xffffffffn) throw bad();
  return Number(n);
}

export function versionField(v, key) {
  const n = optVersion(v, key);
  if (n === null) throw requestError(`${key} is required`);
  return n;
}

export function binding(v) {
  const b = get(v, "binding");
  if (b === undefined) throw requestError("binding is required");
  return { org_id: optStr(b, "org_id"), key_label: strField(b, "key_label"), key_version: versionField(b, "key_version") };
}

const sameBinding = (a, b) => a.org_id === b.org_id && a.key_label === b.key_label && a.key_version === b.key_version;

export function object(v, key) {
  const x = get(v, key);
  if (!(x instanceof JsonObject)) throw requestError(`${key} is required`);
  return x;
}

function strings(v, key) {
  const x = get(v, key);
  if (x === undefined || x === null) return [];
  if (!Array.isArray(x)) throw requestError(`${key} must be an array`);
  return x.map((s) => {
    if (typeof s !== "string") throw requestError(`${key} must hold strings`);
    return s;
  });
}

const STATUSES = ["active", "verify_decrypt_only", "compromised_revoked", "disabled", "destroyed"];
function keyStatus(s) {
  if (!STATUSES.includes(s)) throw requestError("unknown key status");
  return s;
}
const canWrite = (status) => status === "active";
const canRead = (status) => status === "active" || status === "verify_decrypt_only";

export function fieldContext(v) {
  const record_pk = strings(v, "record_pk");
  if (record_pk.length === 0) throw requestError("record_pk is required");
  return { table: strField(v, "table"), column: strField(v, "column"), record_pk, row_version: optVersion(v, "row_version") };
}

export function logContext(v) {
  return { log_stream: strField(v, "log_stream"), field_name: strField(v, "field_name"), log_event_id: strField(v, "log_event_id") };
}

export function subjectRef(v) {
  return { data_subject_id: strField(v, "data_subject_id"), subject_key_id: strField(v, "subject_key_id") };
}

const VALUE_KEYS = ["binding", "ciphertext_b64", "signature_b64", "blind_index_b64", "row_version"];

export function valueFromJson(req) {
  const v = object(req, "value");
  onlyValueKeys(v, VALUE_KEYS);
  const b = get(v, "binding");
  if (b !== undefined) onlyValueKeys(b, ["org_id", "key_label", "key_version"]);
  const blindIndex = optB64(v, "blind_index_b64");
  return {
    binding: binding(v),
    stored: b64Field(v, "ciphertext_b64"),
    signature: b64Field(v, "signature_b64"),
    blindIndex,
    rowVersion: optVersion(v, "row_version"),
  };
}

const b64 = (b) => Buffer.from(b).toString("base64");

export function valueToJson(v) {
  return {
    binding: { org_id: v.binding.org_id, key_label: v.binding.key_label, key_version: v.binding.key_version },
    ciphertext_b64: b64(v.stored),
    signature_b64: b64(v.signature),
    blind_index_b64: v.blindIndex ? b64(v.blindIndex) : null,
    row_version: v.rowVersion,
  };
}

// ----------------------------------------------------------------------------- keys

const SYMMETRIC = new Set(["AES-256-CTR", "AES-256-KW", "KMAC256", "HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512"]);

/** A key imported from its stored bytes (key_import.rs): symmetric keys stay bytes; private
 * keys become KeyObjects (or the two parts of a hybrid or composite). With `publicKey`, a
 * single-algorithm private key must match it. */
export function importKey(p, algorithm, material, publicKey = null) {
  if (isComposed(algorithm)) {
    return algorithm === X25519_MLKEM768 ? importHybrid(p, material) : importComposite(p, algorithm, material);
  }
  if (SYMMETRIC.has(algorithm)) {
    p.checkSecret(algorithm, material);
    return Buffer.from(material);
  }
  p.require(algorithm);
  if (!(algorithm in KEY_SIZES) && algorithm !== "ECDSA-P384") throw cryptoError("provider_unavailable");
  const key = p.importPrivate(algorithm, material);
  if (publicKey) {
    const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
    if (sha(rawPublicKey(algorithm, key)) !== sha(publicKey)) fail("fingerprint_mismatch");
  }
  return key;
}

export function encryptionKey(p, v) {
  onlyKeys(v, "encryption", ["binding", "status", "cipher", "mode", "key_b64", "algorithm", "public_key_b64", "private_key_b64"]);
  const cipher = strField(v, "cipher");
  let mode;
  const m = strField(v, "mode");
  if (m === "symmetric") {
    mode = { kind: "symmetric", key: importKey(p, cipher, b64Field(v, "key_b64")) };
  } else if (m === "kem") {
    const algorithm = strField(v, "algorithm");
    const publicKey = b64Field(v, "public_key_b64");
    const priv = optB64(v, "private_key_b64");
    mode = { kind: "kem", algorithm, publicKey, privateKey: priv ? importKey(p, algorithm, priv, publicKey) : null };
  } else {
    throw requestError("encryption.mode must be symmetric or kem");
  }
  return { binding: binding(v), status: keyStatus(strField(v, "status")), cipher, mode };
}

export function authenticationKey(p, v) {
  onlyKeys(v, "authentication", ["binding", "status", "algorithm", "secret_b64", "public_key_b64"]);
  const algorithm = strField(v, "algorithm");
  const publicKey = optB64(v, "public_key_b64");
  const s = optB64(v, "secret_b64");
  const secret = s ? importKey(p, algorithm, s, publicKey) : null;
  if (!secret && !publicKey) throw requestError("authentication needs secret_b64, public_key_b64, or both");
  return { binding: binding(v), status: keyStatus(strField(v, "status")), algorithm, secret, publicKey };
}

export function blindIndexKeys(p, req) {
  if (!(req instanceof JsonObject) || !req.has("blind_index")) return [];
  const list = req.get("blind_index");
  if (!Array.isArray(list)) throw requestError("blind_index must be an array");
  if (list.length > 64) throw requestError("too many blind_index keys");
  return list.map((v) => {
    onlyKeys(v, "blind_index", ["binding", "status", "algorithm", "key_b64"]);
    const algorithm = strField(v, "algorithm");
    const b = binding(v);
    const status = keyStatus(strField(v, "status"));
    return { binding: b, status, algorithm, key: importKey(p, algorithm, b64Field(v, "key_b64")) };
  });
}

// ----------------------------------------------------------------------------- limits (limits.rs)

const MAX_FIELD_PLAINTEXT = 4 * 1024 * 1024;
const MAX_STORED_VALUE = MAX_FIELD_PLAINTEXT + 4 * 1024;
const MAX_SIGNATURE = 64 * 1024;
const MAX_BLIND_INDEX = 64;
const MAX_NAME = 128;
const MAX_RECORD_PK_PARTS = 16;
const MAX_RECORD_PK_PART = 255;
const len = (s) => Buffer.byteLength(s, "utf8");

export function checkPlaintext(plaintext) {
  if (plaintext.length > MAX_FIELD_PLAINTEXT) fail("invalid_input");
}

function checkValue(v) {
  if (v.stored.length > MAX_STORED_VALUE || v.signature.length > MAX_SIGNATURE || (v.blindIndex && v.blindIndex.length > MAX_BLIND_INDEX)) {
    fail("value_malformed");
  }
}

function checkFieldContext(ctx) {
  if (len(ctx.table) > MAX_NAME || len(ctx.column) > MAX_NAME || ctx.record_pk.length > MAX_RECORD_PK_PARTS || ctx.record_pk.some((x) => len(x) > MAX_RECORD_PK_PART)) {
    fail("invalid_input");
  }
}

function checkLogContext(ctx) {
  if (len(ctx.log_stream) > MAX_NAME || len(ctx.field_name) > MAX_NAME || len(ctx.log_event_id) > MAX_RECORD_PK_PART) fail("invalid_input");
}

// ----------------------------------------------------------------------------- cryptography (crypto_core.rs)

export function ivLength(cipher) {
  if (cipher === "AES-256-CTR") return 16;
  if (cipher === "XCHACHA20") return 24;
  return fail("algorithm_mismatch");
}

export function kemCiphertextLength(kem) {
  const n = { "ML-KEM-768": 1088, "ML-KEM-1024": 1568, [X25519_MLKEM768]: 1120 }[kem];
  return n ?? fail("algorithm_mismatch");
}

export const isMac = (a) => a.startsWith("HMAC-") || a === "KMAC256";

// Classical public-key algorithms protect nothing new on their own (Blueprint Section 7.2).
function requirePostQuantum(algorithm) {
  const entry = REGISTRY.get(algorithm);
  if (!entry || entry.category === null || entry.category === undefined) fail("algorithm_mismatch");
}

function checkWrite(keys) {
  if (!sameBinding(keys.encryption.binding, keys.authentication.binding)) fail("binding_mismatch");
  if (!canWrite(keys.encryption.status) || !canWrite(keys.authentication.status)) fail("key_status_not_usable");
}

function checkRead(keys, stored) {
  if (!sameBinding(keys.encryption.binding, stored) || !sameBinding(keys.authentication.binding, stored)) fail("binding_mismatch");
  if (!canRead(keys.encryption.status) || !canRead(keys.authentication.status)) fail("key_status_not_usable");
}

export function dataKeyForWrite(p, key) {
  if (key.mode.kind === "symmetric") return { kemCiphertext: null, dataKey: key.mode.key };
  const { algorithm, publicKey } = key.mode;
  requirePostQuantum(algorithm);
  let e;
  if (algorithm === X25519_MLKEM768) e = hybridEncapsulate(p, publicKey);
  else {
    p.require(algorithm);
    e = p.kemEncapsulate(algorithm, publicKey);
  }
  const info = kemDekInfo(key.binding, algorithm, publicKey, e.ciphertext);
  return { kemCiphertext: e.ciphertext, dataKey: hkdfSha256(e.sharedSecret, info) };
}

export function dataKeyForRead(p, key, kemCiphertext) {
  if (key.mode.kind === "symmetric") {
    if (kemCiphertext) fail("value_malformed");
    return key.mode.key;
  }
  const { algorithm, publicKey, privateKey } = key.mode;
  if (!privateKey) fail("decryption_key_missing");
  if (!kemCiphertext) fail("value_malformed");
  const info = kemDekInfo(key.binding, algorithm, publicKey, kemCiphertext);
  try {
    const z = algorithm === X25519_MLKEM768 ? hybridDecapsulate(p, privateKey, kemCiphertext) : p.kemDecapsulate(algorithm, privateKey, kemCiphertext);
    return hkdfSha256(z, info);
  } catch {
    return fail("decryption_failed");
  }
}

export function encrypt(p, key, plaintext) {
  const { kemCiphertext, dataKey } = dataKeyForWrite(p, key);
  const iv = p.randomBytes(ivLength(key.cipher));
  const ciphertext = p.encrypt(key.cipher, dataKey, iv, plaintext);
  return { kemCiphertext, iv, ciphertext };
}

export function decrypt(p, key, parts) {
  const dataKey = dataKeyForRead(p, key, parts.kemCiphertext);
  try {
    return p.decrypt(key.cipher, dataKey, parts.iv, parts.ciphertext);
  } catch {
    return fail("decryption_failed");
  }
}

const stored = (parts) => Buffer.concat([parts.kemCiphertext ?? Buffer.alloc(0), parts.iv, parts.ciphertext]);

export function split(key, bytes) {
  let rest = bytes;
  let kemCiphertext = null;
  if (key.mode.kind === "kem") {
    const n = kemCiphertextLength(key.mode.algorithm);
    if (rest.length < n) fail("value_malformed");
    kemCiphertext = rest.subarray(0, n);
    rest = rest.subarray(n);
  }
  const n = ivLength(key.cipher);
  if (rest.length < n) fail("value_malformed");
  return { kemCiphertext, iv: rest.subarray(0, n), ciphertext: rest.subarray(n) };
}

export function authenticate(p, key, input) {
  if (!key.secret) fail("algorithm_mismatch");
  if (isMac(key.algorithm)) return p.mac(key.algorithm, key.secret, input);
  requirePostQuantum(key.algorithm);
  if (isComposed(key.algorithm)) return compositeSign(p, key.algorithm, key.secret, input, Buffer.alloc(0));
  p.require(key.algorithm);
  return p.sign(key.algorithm, key.secret, input, Buffer.alloc(0));
}

export function verify(p, key, input, tag) {
  if (isMac(key.algorithm)) {
    if (!key.secret) fail("algorithm_mismatch");
    if (!p.macVerify(key.algorithm, key.secret, input, tag)) fail("mac_invalid");
    return;
  }
  if (!key.publicKey) fail("algorithm_mismatch");
  const valid = isComposed(key.algorithm)
    ? compositeVerify(p, key.algorithm, key.publicKey, input, tag, Buffer.alloc(0))
    : p.verify(key.algorithm, key.publicKey, input, tag, Buffer.alloc(0));
  if (!valid) fail("signature_invalid");
}

function blindIndex(p, key, table, column, normalized) {
  if (!isMac(key.algorithm)) fail("algorithm_mismatch");
  return p.mac(key.algorithm, key.key, blindIndexInput(key.binding, table, column, normalized));
}

function fieldInput(b, ctx, parts, subject) {
  checkFieldContext(ctx);
  return dbFieldInput(b, ctx, parts, subject);
}

function sealField(p, keys, ctx, parts, normalized, subject) {
  const input = fieldInput(keys.encryption.binding, ctx, parts, subject);
  const signature = authenticate(p, keys.authentication, input);
  let bi = null;
  if (normalized !== null) {
    const key = keys.blindIndex.find((k) => sameBinding(k.binding, keys.encryption.binding) && canWrite(k.status));
    if (!key) fail("key_status_not_usable");
    bi = blindIndex(p, key, ctx.table, ctx.column, normalized);
  }
  const body = stored(parts);
  return {
    binding: keys.encryption.binding,
    stored: subject ? Buffer.concat([subject.commitment, body]) : body,
    signature,
    blindIndex: bi,
    rowVersion: ctx.row_version,
  };
}

// ----------------------------------------------------------------------------- operations

export function protectField(p, keys, ctx, plaintext, normalized) {
  checkWrite(keys);
  checkPlaintext(plaintext);
  return sealField(p, keys, ctx, encrypt(p, keys.encryption, plaintext), normalized, null);
}

export function openField(p, keys, ctx, value) {
  checkRead(keys, value.binding);
  checkValue(value);
  const parts = split(keys.encryption, value.stored);
  verify(p, keys.authentication, fieldInput(value.binding, ctx, parts, null), value.signature);
  return decrypt(p, keys.encryption, parts);
}

export function blindIndexes(p, keys, table, column, normalized) {
  return keys.filter((k) => canRead(k.status)).map((k) => blindIndex(p, k, table, column, normalized));
}

export function protectLogField(p, keys, ctx, plaintext) {
  checkWrite(keys);
  checkPlaintext(plaintext);
  const parts = encrypt(p, keys.encryption, plaintext);
  checkLogContext(ctx);
  const signature = authenticate(p, keys.authentication, logFieldInput(keys.encryption.binding, ctx, parts));
  return { binding: keys.encryption.binding, stored: stored(parts), signature, blindIndex: null, rowVersion: null };
}

export function openLogField(p, keys, ctx, value) {
  checkRead(keys, value.binding);
  checkValue(value);
  const parts = split(keys.encryption, value.stored);
  checkLogContext(ctx);
  verify(p, keys.authentication, logFieldInput(value.binding, ctx, parts), value.signature);
  return decrypt(p, keys.encryption, parts);
}

// Mode C (Section 9.2): the value is encrypted with the data subject's key and signed with the
// purpose key's signature or MAC key; DB_FIELD_SUBJECT:v2 signs a commitment to the subject key.

const COMMITMENT_LEN = 32;

function subjectCommitment(p, cipher, subjectKey, subject) {
  const nonce = commitmentNonce(ivLength(cipher), subject);
  return p.encrypt(cipher, subjectKey, nonce, Buffer.alloc(COMMITMENT_LEN));
}

export function protectSubjectField(p, keys, subjectKey, subject, ctx, plaintext, normalized) {
  checkWrite(keys);
  checkPlaintext(plaintext);
  if (keys.encryption.mode.kind !== "symmetric") fail("policy_not_supported");
  const cipher = keys.encryption.cipher;
  const iv = p.randomBytes(ivLength(cipher));
  const ciphertext = p.encrypt(cipher, subjectKey, iv, plaintext);
  const commitment = subjectCommitment(p, cipher, subjectKey, subject);
  return sealField(p, keys, ctx, { kemCiphertext: null, iv, ciphertext }, normalized, { ...subject, commitment });
}

/** Verifies a Mode C value before the subject key is needed: `{ parts, commitment, subject }`. */
export function verifySubjectField(p, keys, subject, ctx, value) {
  checkRead(keys, value.binding);
  checkValue(value);
  if (keys.encryption.mode.kind !== "symmetric") fail("policy_not_supported");
  // v2: commitment || iv || ciphertext, with the commitment signed.
  if (value.stored.length >= COMMITMENT_LEN) {
    const commitment = value.stored.subarray(0, COMMITMENT_LEN);
    let parts = null;
    try {
      parts = split(keys.encryption, value.stored.subarray(COMMITMENT_LEN));
    } catch {
      parts = null;
    }
    if (parts) {
      const input = fieldInput(value.binding, ctx, parts, { ...subject, commitment });
      let ok = true;
      try {
        verify(p, keys.authentication, input, value.signature);
      } catch {
        ok = false;
      }
      if (ok) return { parts, commitment, subject };
    }
  }
  // v1: iv || ciphertext, written before the commitment existed.
  const parts = split(keys.encryption, value.stored);
  verify(p, keys.authentication, fieldInput(value.binding, ctx, parts, { ...subject, commitment: null }), value.signature);
  return { parts, commitment: null, subject };
}

export function decryptVerifiedSubjectField(p, keys, verified, subjectKey) {
  const cipher = keys.encryption.cipher;
  if (verified.commitment) {
    let actual;
    try {
      actual = subjectCommitment(p, cipher, subjectKey, verified.subject);
    } catch {
      fail("subject_key_mismatch");
    }
    if (actual.length !== verified.commitment.length || !crypto.timingSafeEqual(actual, verified.commitment)) {
      fail("subject_key_mismatch");
    }
  }
  try {
    return p.decrypt(cipher, subjectKey, verified.parts.iv, verified.parts.ciphertext);
  } catch {
    return fail("decryption_failed");
  }
}
