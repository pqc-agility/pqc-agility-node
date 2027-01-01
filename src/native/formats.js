// The signed inputs and derivation contexts of the specification, built as the Rust core builds
// them (pqc-agility-core encoding.rs, signed_inputs.rs, kem_dek.rs). Every field is a 4-byte
// big-endian length and its bytes; an absent field has length 0. A malformed input (a UUID not in
// canonical form, a key label outside the rules) is the core's `invalid_input`.

import crypto from "node:crypto";
import { cryptoError } from "./errors.js";

const invalid = () => cryptoError("invalid_input");

/** Canonical lowercase UUID (ids.rs, is_canonical_uuid). */
export const isCanonicalUuid = (s) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s);

/** Key label rules (ids.rs, validate_key_label): lowercase letters, digits, `.` `_` `:` `-`; a
 * letter or digit first; at most 200 bytes. */
export function validKeyLabel(label) {
  return /^[0-9a-z][0-9a-z._:-]*$/.test(label) && label.length <= 200;
}

// Field constructors.
export const utf8 = (s) => Buffer.from(s, "utf8");
export const uuid = (s) => {
  if (!isCanonicalUuid(s)) throw invalid();
  return utf8(s);
};
export const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
export const u64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};
export const bytes = (b) => Buffer.from(b);
export const ABSENT = Buffer.alloc(0);
export const opt = (f, v) => (v === null || v === undefined ? ABSENT : f(v));

/** The canonical encoding of a list of fields (each already a Buffer). */
export function canonical(fields) {
  const out = [];
  for (const f of fields) {
    out.push(u32(f.length), f);
  }
  return Buffer.concat(out);
}

function keyFields(binding) {
  if (!validKeyLabel(binding.key_label)) throw invalid();
  return [opt(uuid, binding.org_id), utf8(binding.key_label), u32(binding.key_version)];
}

function payloadFields(p) {
  return [opt(bytes, p.kemCiphertext), bytes(p.iv), bytes(p.ciphertext)];
}

/** `DB_FIELD:v1`, or `DB_FIELD_SUBJECT:v1` / `v2` for a Mode C value (with its subject key
 * commitment in v2). */
export function dbFieldInput(binding, ctx, payload, subject = null) {
  if (!validKeyLabel(binding.key_label)) throw invalid();
  if (ctx.record_pk.length === 0) throw invalid();
  let head;
  if (!subject) head = [utf8("DB_FIELD:v1"), opt(uuid, binding.org_id)];
  else {
    head = [
      utf8(subject.commitment ? "DB_FIELD_SUBJECT:v2" : "DB_FIELD_SUBJECT:v1"),
      opt(uuid, binding.org_id),
      uuid(subject.data_subject_id),
      uuid(subject.subject_key_id),
    ];
    if (subject.commitment) head.push(bytes(subject.commitment));
  }
  return canonical([
    ...head,
    utf8(binding.key_label),
    u32(binding.key_version),
    utf8(ctx.table),
    utf8(ctx.column),
    ...ctx.record_pk.map(utf8),
    opt(u32, ctx.row_version),
    ...payloadFields(payload),
  ]);
}

/** `BLIND_INDEX:v1`. */
export function blindIndexInput(binding, table, column, normalized) {
  return canonical([utf8("BLIND_INDEX:v1"), ...keyFields(binding), utf8(table), utf8(column), utf8(normalized)]);
}

/** `LOG_FIELD:v1`. */
export function logFieldInput(binding, ctx, payload) {
  return canonical([
    utf8("LOG_FIELD:v1"),
    ...keyFields(binding),
    utf8(ctx.log_stream),
    utf8(ctx.field_name),
    uuid(ctx.log_event_id),
    ABSENT, // row_version is not used for log fields
    ...payloadFields(payload),
  ]);
}

/** The `info` of `KEM_DEK:v1`. */
export function kemDekInfo(binding, algorithm, publicKey, kemCiphertext) {
  return canonical([
    utf8("KEM_DEK:v1"),
    ...keyFields(binding),
    utf8(algorithm),
    crypto.createHash("sha256").update(publicKey).digest(),
    bytes(kemCiphertext),
  ]);
}

/** The nonce of the Mode C subject key commitment: the first `ivLength` bytes of SHA-256 over
 * `PQCA-SUBJECT-KEY-COMMIT:v1`, the data subject, and the subject key identifier. */
export function commitmentNonce(ivLength, subject) {
  const input = canonical([utf8("PQCA-SUBJECT-KEY-COMMIT:v1"), uuid(subject.data_subject_id), uuid(subject.subject_key_id)]);
  return crypto.createHash("sha256").update(input).digest().subarray(0, ivLength);
}

/** HKDF-SHA-256 with an empty salt and a 32-byte output (RFC 5869), written out with HMAC:
 * node:crypto's hkdf refuses an `info` over 1024 bytes, and `KEM_DEK:v1` carries the KEM
 * ciphertext in its info (1088 to 1568 bytes). */
export function hkdfSha256(ikm, info) {
  const prk = crypto.createHmac("sha256", Buffer.alloc(32)).update(ikm).digest();
  return crypto.createHmac("sha256", prk).update(info).update(Buffer.from([1])).digest();
}
