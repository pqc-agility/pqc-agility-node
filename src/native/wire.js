// Wire envelopes (WIRE:v1), as the Rust core reads, seals and opens them (pqc-agility-core
// wire.rs and crypto_core.rs; pqc-agility-ffi core_form.rs for the requests).

import { CoreError, requestError, cryptoError } from "./errors.js";
import { JsonObject, JsonNumber, parseStrict, JsonDuplicateError, stringify } from "./json.js";
import { strField, optStr, b64Field, decodeBase64 } from "./request.js";
import { isCanonicalUuid, canonical, utf8, uuid, u32, u64, opt, bytes, ABSENT, validKeyLabel } from "./formats.js";
import { encrypt, decrypt, authenticate, verify, ivLength, kemCiphertextLength, object } from "./fields.js";

const fail = (reason) => {
  throw cryptoError(reason);
};
const get = (v, key) => (v instanceof JsonObject ? v.get(key) : undefined);

const MIN_EPOCH_US = 100_000_000_000_000n;
const MAX_WIRE_ENVELOPE = 16 * 1024 * 1024;
const MAX_WIRE_PAYLOAD = 8 * 1024 * 1024;
const MAX_WINDOW_SECONDS = 86_400;
const U64_MAX = 0xffffffffffffffffn;

const CHANNELS = ["b2b", "ws", "wt", "webhook"];
const FIELDS = [
  "v", "channel", "sender_org_id", "receiver_org_id", "signer_key_label", "signer_key_version",
  "recipient_key_label", "recipient_key_version", "message_id", "endpoint", "session_id",
  "stream_id", "sequence", "sent_datetime_epoch", "kem_ciphertext", "iv", "ciphertext", "signature",
];

// ----------------------------------------------------------------------------- envelope errors

/** A parse error, worded as the core words it: the Rust Debug form of EnvelopeError. */
class EnvelopeError extends Error {
  constructor(kind, field = null) {
    super(field === null ? kind : `${kind}(${debugString(field)})`);
  }
}
const missing = (k) => new EnvelopeError("Missing", k);
const invalidField = (k) => new EnvelopeError("Invalid", k);

// Rust's Debug form of a string: quoted, with \t \r \n \\ \" \0 escaped and other characters that
// Rust does not print (controls, format characters, separators) as \u{hex}.
function debugString(s) {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (ch === "\t") out += "\\t";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\\") out += "\\\\";
    else if (ch === '"') out += '\\"';
    else if (c === 0) out += "\\0";
    else if (c < 0x20 || (c >= 0x7f && c <= 0x9f) || c === 0xad || /[\p{Cf}\p{Zl}\p{Zp}\p{Cn}\p{Cs}\p{Co}]/u.test(ch) || (/\p{Zs}/u.test(ch) && c !== 0x20)) {
      out += `\\u{${c.toString(16)}}`;
    } else out += ch;
  }
  return `${out}"`;
}

// ----------------------------------------------------------------------------- reading

function parseU64(s) {
  const canonicalText = s === "0" || (s.length <= 20 && !s.startsWith("0") && /^[0-9]+$/.test(s));
  if (!canonicalText) return null;
  const n = BigInt(s);
  return n <= U64_MAX ? n : null;
}

function validEndpoint(s) {
  const i = s.indexOf(" ");
  if (i < 0) return false;
  const method = s.slice(0, i);
  const target = s.slice(i + 1);
  return method.length > 0 && /^[A-Z]+$/.test(method) && target.startsWith("/") && !/\s/u.test(target);
}

export function validateHeader(h) {
  const labelOk = (l) => l.length > 0 && Buffer.byteLength(l) <= 200;
  if (!isCanonicalUuid(h.sender_org_id)) throw invalidField("sender_org_id");
  if (!isCanonicalUuid(h.receiver_org_id)) throw invalidField("receiver_org_id");
  if (!labelOk(h.signer_key_label)) throw invalidField("signer_key_label");
  if (!labelOk(h.recipient_key_label)) throw invalidField("recipient_key_label");
  if (h.message_id !== null && !isCanonicalUuid(h.message_id)) throw invalidField("message_id");
  if (h.endpoint !== null && !validEndpoint(h.endpoint)) throw invalidField("endpoint");
  if (h.session_id !== null && (h.session_id.length === 0 || [...h.session_id].length > 255)) throw invalidField("session_id");
  if (h.channel === "b2b" || h.channel === "webhook") {
    if (h.message_id === null) throw missing("message_id");
    if (h.endpoint === null) throw missing("endpoint");
  } else {
    if (h.session_id === null) throw missing("session_id");
    if (h.sequence === null) throw missing("sequence");
    if (h.channel === "wt" && h.stream_id === null) throw missing("stream_id");
  }
}

/** Parses an envelope's JSON text (wire.rs, WireEnvelope::parse). */
export function parseEnvelope(text) {
  if (Buffer.byteLength(text) > MAX_WIRE_ENVELOPE) throw invalidField("envelope size");
  let obj;
  try {
    obj = parseStrict(text);
  } catch (e) {
    if (e instanceof JsonDuplicateError) throw invalidField("a field appears twice");
    throw new EnvelopeError("NotJson");
  }
  if (!(obj instanceof JsonObject)) throw new EnvelopeError("NotJson");
  for (const k of obj.keys()) if (!FIELDS.includes(k)) throw new EnvelopeError("UnknownField", k);
  const r = (k) => {
    const v = obj.get(k);
    return v === null ? undefined : v;
  };
  const string = (k) => {
    const v = r(k);
    if (v === undefined) return null;
    if (typeof v !== "string") throw invalidField(k);
    return v;
  };
  const requiredString = (k) => {
    const v = string(k);
    if (v === null) throw missing(k);
    return v;
  };
  const num32 = (k) => {
    const v = r(k);
    if (v === undefined) throw missing(k);
    const n = v instanceof JsonNumber ? v.asU64() : undefined;
    if (n === undefined || n > 0xffffffffn) throw invalidField(k);
    return Number(n);
  };
  const num64 = (k) => {
    const v = r(k);
    if (v === undefined) return null;
    if (typeof v !== "string") throw invalidField(k);
    const n = parseU64(v);
    if (n === null) throw invalidField(k);
    return n;
  };
  const bin = (k) => {
    const s = string(k);
    if (s === null) return null;
    const b = decodeBase64(s);
    if (b === null) throw invalidField(k);
    return b;
  };
  const requiredBin = (k) => {
    const b = bin(k);
    if (b === null) throw missing(k);
    return b;
  };
  if (string("v") !== "WIRE:v1") throw new EnvelopeError("UnknownVersion");
  const channel = requiredString("channel");
  if (!CHANNELS.includes(channel)) throw invalidField("channel");
  const header = {
    channel,
    sender_org_id: requiredString("sender_org_id"),
    receiver_org_id: requiredString("receiver_org_id"),
    signer_key_label: requiredString("signer_key_label"),
    signer_key_version: num32("signer_key_version"),
    recipient_key_label: requiredString("recipient_key_label"),
    recipient_key_version: num32("recipient_key_version"),
    message_id: string("message_id"),
    endpoint: string("endpoint"),
    session_id: string("session_id"),
    stream_id: num64("stream_id"),
    sequence: num64("sequence"),
    sent_datetime_epoch: num64("sent_datetime_epoch"),
  };
  if (header.sent_datetime_epoch === null) throw missing("sent_datetime_epoch");
  validateHeader(header);
  return {
    header,
    kemCiphertext: bin("kem_ciphertext"),
    iv: requiredBin("iv"),
    ciphertext: requiredBin("ciphertext"),
    signature: requiredBin("signature"),
  };
}

/** The `envelope` field of a request, parsed; a malformed envelope is `envelope_malformed`. */
export function envelopeField(req) {
  const text = strField(req, "envelope");
  try {
    return parseEnvelope(text);
  } catch (e) {
    if (e instanceof EnvelopeError) throw new CoreError("envelope_malformed", e.message);
    throw e;
  }
}

const b64 = (b) => Buffer.from(b).toString("base64");
const u64Text = (n) => (n === null ? null : n.toString());

export function envelopeJson(env) {
  const h = env.header;
  return stringify({
    v: "WIRE:v1",
    channel: h.channel,
    sender_org_id: h.sender_org_id,
    receiver_org_id: h.receiver_org_id,
    signer_key_label: h.signer_key_label,
    signer_key_version: h.signer_key_version,
    recipient_key_label: h.recipient_key_label,
    recipient_key_version: h.recipient_key_version,
    message_id: h.message_id,
    endpoint: h.endpoint,
    session_id: h.session_id,
    stream_id: u64Text(h.stream_id),
    sequence: u64Text(h.sequence),
    sent_datetime_epoch: h.sent_datetime_epoch.toString(),
    kem_ciphertext: env.kemCiphertext ? b64(env.kemCiphertext) : null,
    iv: b64(env.iv),
    ciphertext: b64(env.ciphertext),
    signature: b64(env.signature),
  });
}

export function headerJson(h) {
  return {
    channel: h.channel,
    sender_org_id: h.sender_org_id,
    receiver_org_id: h.receiver_org_id,
    signer_key_label: h.signer_key_label,
    signer_key_version: h.signer_key_version,
    recipient_key_label: h.recipient_key_label,
    recipient_key_version: h.recipient_key_version,
    message_id: h.message_id,
    endpoint: h.endpoint,
    session_id: h.session_id,
    stream_id: u64Text(h.stream_id),
    sequence: u64Text(h.sequence),
    sent_datetime_epoch: h.sent_datetime_epoch.toString(),
  };
}

// The request readers of core_form.rs (with its messages, unlike the envelope's).

/** A u64 from a JSON number or a decimal string, as Rust's `str::parse` reads one (core_form.rs,
 * opt_u64_any). */
export function optU64Any(v, key) {
  const x = get(v, key);
  const bad = () => requestError(`${key} must be an unsigned integer`);
  if (x === undefined || x === null) return null;
  if (typeof x === "string") {
    if (!/^\+?[0-9]+$/.test(x)) throw bad();
    const n = BigInt(x);
    if (n > U64_MAX) throw bad();
    return n;
  }
  const n = x instanceof JsonNumber ? x.asU64() : undefined;
  if (n === undefined) throw bad();
  return n;
}

function optU32Number(v, key) {
  const x = get(v, key);
  if (x === undefined || x === null) return null;
  const n = x instanceof JsonNumber ? x.asU64() : undefined;
  if (n === undefined || n > 0xffffffffn) throw requestError(`${key} must be an unsigned integer`);
  return Number(n);
}

function u32Field(v, key) {
  const n = optU32Number(v, key);
  if (n === null) throw requestError(`${key} is required`);
  return n;
}

export function channelOf(s) {
  if (!CHANNELS.includes(s)) throw requestError("channel must be b2b, ws, wt, or webhook");
  return s;
}

/** The `header` of a seal_wire request (core_form.rs, wire_header). */
export function wireHeader(req) {
  const h = object(req, "header");
  const header = {
    channel: channelOf(strField(h, "channel")),
    sender_org_id: strField(h, "sender_org_id"),
    receiver_org_id: strField(h, "receiver_org_id"),
    signer_key_label: strField(h, "signer_key_label"),
    signer_key_version: u32Field(h, "signer_key_version"),
    recipient_key_label: strField(h, "recipient_key_label"),
    recipient_key_version: u32Field(h, "recipient_key_version"),
    message_id: optStr(h, "message_id"),
    endpoint: optStr(h, "endpoint"),
    session_id: optStr(h, "session_id"),
    stream_id: optU64Any(h, "stream_id"),
    sequence: optU64Any(h, "sequence"),
    sent_datetime_epoch: optU64Any(h, "sent_datetime_epoch"),
  };
  if (header.sent_datetime_epoch === null) throw requestError("sent_datetime_epoch is required");
  return header;
}

export function boolField(v, key, fallback) {
  const x = get(v, key);
  if (x === undefined || x === null) return fallback;
  if (typeof x !== "boolean") throw requestError(`${key} must be a boolean`);
  return x;
}

// ----------------------------------------------------------------------------- sealing and opening

function signedInput(h, kemCiphertext, iv, ciphertext) {
  if (!validKeyLabel(h.signer_key_label) || !validKeyLabel(h.recipient_key_label)) fail("invalid_input");
  return canonical([
    utf8("WIRE:v1"),
    utf8(h.channel),
    uuid(h.sender_org_id),
    uuid(h.receiver_org_id),
    utf8(h.signer_key_label),
    u32(h.signer_key_version),
    utf8(h.recipient_key_label),
    u32(h.recipient_key_version),
    opt(uuid, h.message_id),
    opt(utf8, h.endpoint),
    opt(utf8, h.session_id),
    opt(u64, h.stream_id),
    opt(u64, h.sequence),
    u64(h.sent_datetime_epoch),
    kemCiphertext ? bytes(kemCiphertext) : ABSENT,
    bytes(iv),
    bytes(ciphertext),
  ]);
}

const sameBinding = (key, org, label, version) =>
  key.binding.org_id === org && key.binding.key_label === label && key.binding.key_version === version;

export function sealWire(p, keys, header, payload) {
  try {
    validateHeader(header);
  } catch (e) {
    if (e instanceof EnvelopeError) fail("envelope_malformed");
    throw e;
  }
  if (payload.length > MAX_WIRE_PAYLOAD) fail("invalid_input");
  if (header.sent_datetime_epoch < MIN_EPOCH_US) fail("invalid_input");
  if (
    !sameBinding(keys.signer, header.sender_org_id, header.signer_key_label, header.signer_key_version) ||
    !sameBinding(keys.recipient, header.receiver_org_id, header.recipient_key_label, header.recipient_key_version)
  ) {
    fail("binding_mismatch");
  }
  if (keys.signer.status !== "active" || keys.recipient.status !== "active") fail("key_status_not_usable");
  const parts = encrypt(p, keys.recipient, payload);
  const input = signedInput(header, parts.kemCiphertext, parts.iv, parts.ciphertext);
  const signature = authenticate(p, keys.signer, input);
  return { header, kemCiphertext: parts.kemCiphertext, iv: parts.iv, ciphertext: parts.ciphertext, signature };
}

const readable = (s) => s === "active" || s === "verify_decrypt_only";

export function openWire(p, keys, env, ctx) {
  const h = env.header;
  if (ctx.now < MIN_EPOCH_US || !(ctx.window >= 1 && ctx.window <= MAX_WINDOW_SECONDS)) fail("invalid_input");
  if (h.receiver_org_id !== ctx.receiver_org_id || h.channel !== ctx.channel) fail("context_mismatch");
  if (ctx.endpoint !== null && ctx.endpoint !== h.endpoint) fail("context_mismatch");
  if (
    !sameBinding(keys.signer, h.sender_org_id, h.signer_key_label, h.signer_key_version) ||
    !sameBinding(keys.recipient, h.receiver_org_id, h.recipient_key_label, h.recipient_key_version)
  ) {
    fail("binding_mismatch");
  }
  if (!readable(keys.signer.status) || !readable(keys.recipient.status)) fail("key_status_not_usable");
  const skew = ctx.now > h.sent_datetime_epoch ? ctx.now - h.sent_datetime_epoch : h.sent_datetime_epoch - ctx.now;
  if (skew > BigInt(ctx.window) * 1_000_000n) fail("stale_timestamp");
  if ((h.channel === "ws" || h.channel === "wt") && h.sequence !== null && ctx.lastSequence !== null && h.sequence <= ctx.lastSequence) {
    fail("sequence_not_increasing");
  }
  if (ctx.messageIdSeen) fail("replay_detected");
  const expectedKem = keys.recipient.mode.kind === "symmetric" ? null : kemCiphertextLength(keys.recipient.mode.algorithm);
  const kemLength = env.kemCiphertext ? env.kemCiphertext.length : null;
  if (kemLength !== expectedKem || env.iv.length !== ivLength(keys.recipient.cipher)) fail("envelope_malformed");
  verify(p, keys.signer, signedInput(h, env.kemCiphertext, env.iv, env.ciphertext), env.signature);
  const payload = decrypt(p, keys.recipient, { kemCiphertext: env.kemCiphertext, iv: env.iv, ciphertext: env.ciphertext });
  return { sender_org_id: h.sender_org_id, message_id: h.message_id, sequence: h.sequence, payload };
}

/** The open_wire request's context (core_form.rs). */
export function openContext(req) {
  const receiver_org_id = strField(req, "receiver_org_id");
  const channel = channelOf(strField(req, "channel"));
  const now = optU64Any(req, "now_datetime_epoch");
  if (now === null || now < MIN_EPOCH_US) {
    throw requestError("now_datetime_epoch is required: microseconds since the Unix epoch (at least 10^14)");
  }
  const w = optU64Any(req, "window_seconds");
  if (w === null || w < 1n || w > BigInt(MAX_WINDOW_SECONDS)) throw requestError("window_seconds is required: 1 to 86400 seconds");
  return {
    receiver_org_id,
    channel,
    now,
    window: Number(w),
    lastSequence: optU64Any(req, "last_sequence"),
    messageIdSeen: boolField(req, "message_id_seen", false),
    endpoint: optStr(req, "endpoint"),
  };
}

export { MIN_EPOCH_US, b64Field };
