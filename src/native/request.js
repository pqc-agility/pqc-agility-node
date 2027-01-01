// Reading request fields as the Rust core does (pqc-agility-ffi lib.rs and core_form.rs: str_field,
// opt_str, b64_field, u32_field), with the same messages. Requests are parsed by parseStrict
// (json.js): objects are JsonObject maps and numbers JsonNumber.

import { JsonNumber, JsonObject, parseStrict, JsonDuplicateError } from "./json.js";
import { requestError } from "./errors.js";

/** Largest request the core reads (limits.rs, MAX_WIRE_ENVELOPE). */
export const MAX_REQUEST = 16 * 1024 * 1024;

/** Parses a request's JSON text, with the core's messages. */
export function parseRequest(text) {
  if (Buffer.byteLength(text, "utf8") > MAX_REQUEST) throw requestError("request too large");
  try {
    return parseStrict(text);
  } catch (e) {
    if (e instanceof JsonDuplicateError) throw requestError("a name appears twice in one object of the request");
    throw requestError("request is not JSON");
  }
}

const get = (req, key) => (req instanceof JsonObject ? req.get(key) : undefined);

export function strField(req, key) {
  const v = get(req, key);
  if (typeof v !== "string") throw requestError(`${key} is required`);
  return v;
}

export function optStr(req, key) {
  const v = get(req, key);
  if (v === undefined || v === null) return null;
  if (typeof v !== "string") throw requestError(`${key} must be a string`);
  return v;
}

// Standard Base64 with padding, canonical (the Rust base64 crate's STANDARD engine refuses
// missing padding and non-zero trailing bits; Buffer.from(s, "base64") would accept both).
// A flat pattern: a grouped one makes V8's regular expressions recurse per group and overflow the
// stack on a value of a few megabytes. The round trip below makes the check exact.
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

export function decodeBase64(s) {
  if (s.length % 4 !== 0 || !BASE64.test(s)) return null;
  const bytes = Buffer.from(s, "base64");
  return bytes.toString("base64") === s ? bytes : null;
}

export function b64Field(req, key) {
  const bytes = decodeBase64(strField(req, key));
  if (bytes === null) throw requestError(`${key} is not Base64`);
  return bytes;
}

export function optB64(req, key) {
  return optStr(req, key) === null ? null : b64Field(req, key);
}

export function optU32(req, key) {
  const v = get(req, key);
  if (v === undefined || v === null) return null;
  const n = v instanceof JsonNumber ? v.asU64() : undefined;
  if (n === undefined || n > 0xffffffffn) throw requestError(`${key} must be an unsigned integer`);
  return Number(n);
}

export function u32Field(req, key) {
  const n = optU32(req, key);
  if (n === null) throw requestError(`${key} is required`);
  return n;
}
