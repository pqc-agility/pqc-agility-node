// FILE:v1 objects (Blueprint Section 9.4), as the Rust core seals, opens and verifies them
// (pqc-agility-core files.rs and file_format.rs; pqc-agility-ffi files.rs for the requests). The
// caller moves the bytes and pushes each chunk in; between calls the state of each file is held
// under a file_state_id.
//
// Object layout: "PQCF" || uint32_be(header_length) || header || E_0 || … || E_n || footer ||
// uint64_be(footer_length). Chunk i is AES-256-CTR at the base IV plus its block offset.

import crypto from "node:crypto";
import { CoreError, requestError, cryptoError } from "./errors.js";
import { strField, optStr, b64Field } from "./request.js";
import { isCanonicalUuid, validKeyLabel, canonical, utf8, uuid, u32, u64, opt, bytes } from "./formats.js";
import { authenticate, verify, kemCiphertextLength, dataKeyForWrite, dataKeyForRead } from "./fields.js";
import { optU64Any, boolField } from "./wire.js";

const fail = (reason) => {
  throw cryptoError(reason);
};
const malformed = () => fail("value_malformed");

const MAGIC = Buffer.from("PQCF");
const MAX_CHUNK_SIZE = 64 * 1024 * 1024;
const MAX_FFI_CHUNK = 8 * 1024 * 1024;
const MAX_FILES = 256;
const BLOCK = 16;
const U64_MAX = 0xffffffffffffffffn;

function checkChunkSize(n) {
  if (n === 0 || n % BLOCK !== 0 || n > MAX_CHUNK_SIZE) fail("invalid_input");
}

function chunkIv(baseIv, index, chunkSize) {
  if (baseIv.length !== 16) malformed();
  const blocks = index * BigInt(chunkSize / BLOCK);
  if (blocks > U64_MAX) malformed();
  const sum = (BigInt(`0x${baseIv.toString("hex")}`) + blocks) % (1n << 128n);
  return Buffer.from(sum.toString(16).padStart(32, "0"), "hex");
}

function decodeFields(b) {
  const out = [];
  let i = 0;
  while (i < b.length) {
    if (b.length - i < 4) return null;
    const n = b.readUInt32BE(i);
    i += 4;
    if (b.length - i < n) return null;
    out.push(b.subarray(i, i + n));
    i += n;
  }
  return out;
}

const text = (b) => {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch {
    return malformed();
  }
};
const beU32 = (b) => (b.length === 4 ? b.readUInt32BE(0) : malformed());
const beU64 = (b) => (b.length === 8 ? b.readBigUInt64BE(0) : malformed());

export function prefixLength(head) {
  if (head.length < 4 || !head.subarray(0, 4).equals(MAGIC)) malformed();
  if (head.length < 8) malformed();
  return head.readUInt32BE(4) + 8;
}

export const footerLength = (tail) => beU64(tail);

function parsePrefix(prefix) {
  if (prefix.length < 8 || prefix.length !== prefixLength(prefix.subarray(0, 8))) malformed();
  const headerBytes = prefix.subarray(8);
  const f = decodeFields(headerBytes);
  if (!f || f.length !== 10) malformed();
  const [tag, fileId, orgId, label, version, enc, ds, chunkSize, baseIv, kem] = f;
  if (!tag.equals(Buffer.from("FILE_HEADER:v1"))) malformed();
  const file_id = text(fileId);
  const org_id = orgId.length === 0 ? null : text(orgId);
  if (!isCanonicalUuid(file_id) || (org_id !== null && !isCanonicalUuid(org_id))) malformed();
  const size = beU32(chunkSize);
  checkChunkSize(size);
  return {
    file_id,
    binding: { org_id, key_label: text(label), key_version: beU32(version) },
    encryption_algorithm: text(enc),
    ds_algorithm: text(ds),
    chunk_size: size,
    base_iv: baseIv,
    kem_ciphertext: kem.length === 0 ? null : kem,
    header_bytes: headerBytes,
  };
}

function parseFooter(footer) {
  const f = decodeFields(footer);
  if (!f || f.length < 4) malformed();
  const [tag, count, total, ...rest] = f;
  const signature = rest[rest.length - 1];
  const hashes = rest.slice(0, -1);
  if (!tag.equals(Buffer.from("FILE_FOOTER:v1")) || BigInt(hashes.length) !== beU64(count)) malformed();
  if (hashes.some((h) => h.length !== 64)) malformed();
  return { hashes, total: beU64(total), signature };
}

function finalChunkLength(count, chunkSize, total) {
  if (count === 0n) malformed();
  const before = (count - 1n) * BigInt(chunkSize);
  if (before > U64_MAX || total < before) malformed();
  const last = total - before;
  if (last > BigInt(chunkSize) || (last === 0n && count > 1n)) malformed();
  return last;
}

function headerBytes(fileId, b, cipher, dsAlgorithm, chunkSize, baseIv, kemCiphertext) {
  if (!validKeyLabel(b.key_label)) fail("invalid_input");
  return canonical([
    utf8("FILE_HEADER:v1"),
    uuid(fileId),
    opt(uuid, b.org_id),
    utf8(b.key_label),
    u32(b.key_version),
    utf8(cipher),
    utf8(dsAlgorithm),
    u32(chunkSize),
    bytes(baseIv),
    opt(bytes, kemCiphertext),
  ]);
}

function chunkHash(fileId, index, isFinal, ciphertext) {
  const input = canonical([utf8("FILE_CHUNK:v1"), uuid(fileId), u64(index), Buffer.from([isFinal ? 1 : 0]), bytes(ciphertext)]);
  return crypto.createHash("sha512").update(input).digest();
}

function signedInput(fileId, header, hashes, total) {
  const all = crypto.createHash("sha512");
  for (const h of hashes) all.update(h);
  return canonical([
    utf8("FILE:v1"),
    uuid(fileId),
    crypto.createHash("sha512").update(header).digest(),
    u64(hashes.length),
    u64(total),
    all.digest(),
  ]);
}

function footerBytes(hashes, total, signature) {
  return canonical([utf8("FILE_FOOTER:v1"), u64(hashes.length), u64(total), ...hashes, bytes(signature)]);
}

const sameBinding = (a, b) => a.org_id === b.org_id && a.key_label === b.key_label && a.key_version === b.key_version;

function checkKeys(keys, write) {
  if (!sameBinding(keys.encryption.binding, keys.authentication.binding)) fail("binding_mismatch");
  const usable = (s) => (write ? s === "active" : s === "active" || s === "verify_decrypt_only");
  if (!usable(keys.encryption.status) || !usable(keys.authentication.status)) fail("key_status_not_usable");
}

function checkHeader(keys, h) {
  checkKeys(keys, false);
  if (!sameBinding(h.binding, keys.encryption.binding)) fail("binding_mismatch");
  if (
    h.encryption_algorithm !== keys.encryption.cipher ||
    h.ds_algorithm !== keys.authentication.algorithm ||
    h.encryption_algorithm !== "AES-256-CTR" ||
    h.base_iv.length !== 16
  ) {
    fail("algorithm_mismatch");
  }
  const expected = keys.encryption.mode.kind === "symmetric" ? null : kemCiphertextLength(keys.encryption.mode.algorithm);
  if ((h.kem_ciphertext ? h.kem_ciphertext.length : null) !== expected) malformed();
}

// ----------------------------------------------------------------------------- states

class Sealer {
  constructor(p, keys, fileId, chunkSize) {
    checkKeys(keys, true);
    checkChunkSize(chunkSize);
    if (keys.encryption.cipher !== "AES-256-CTR") fail("algorithm_mismatch");
    const { kemCiphertext, dataKey } = dataKeyForWrite(p, keys.encryption);
    this.baseIv = p.randomBytes(16);
    this.header = headerBytes(fileId, keys.encryption.binding, keys.encryption.cipher, keys.authentication.algorithm, chunkSize, this.baseIv, kemCiphertext);
    Object.assign(this, { p, keys, fileId, chunkSize, dataKey, hashes: [], total: 0n, sealedFinal: false });
  }

  prefix() {
    return Buffer.concat([MAGIC, u32(this.header.length), this.header]);
  }

  sealChunk(plaintext, isFinal) {
    const len = plaintext.length;
    const index = this.hashes.length;
    const valid = isFinal ? len <= this.chunkSize && (len > 0 || index === 0) : len === this.chunkSize;
    if (this.sealedFinal || !valid) fail("invalid_input");
    const iv = chunkIv(this.baseIv, BigInt(index), this.chunkSize);
    const ciphertext = this.p.encrypt(this.keys.encryption.cipher, this.dataKey, iv, plaintext);
    this.hashes.push(chunkHash(this.fileId, index, isFinal, ciphertext));
    this.total += BigInt(len);
    this.sealedFinal = isFinal;
    return ciphertext;
  }

  finish() {
    if (this.hashes.length === 0) this.sealChunk(Buffer.alloc(0), true);
    if (!this.sealedFinal) fail("invalid_input");
    const signature = authenticate(this.p, this.keys.authentication, signedInput(this.fileId, this.header, this.hashes, this.total));
    const footer = footerBytes(this.hashes, this.total, signature);
    return {
      suffix: Buffer.concat([footer, u64(footer.length)]),
      file_id: this.fileId,
      binding: this.keys.encryption.binding,
      signature,
      chunkCount: this.hashes.length,
      total: this.total,
    };
  }
}

class Opener {
  constructor(p, keys, prefix, footer) {
    const header = parsePrefix(prefix);
    checkHeader(keys, header);
    const parsed = parseFooter(footer);
    const count = BigInt(parsed.hashes.length);
    this.finalLength = finalChunkLength(count, header.chunk_size, parsed.total);
    verify(p, keys.authentication, signedInput(header.file_id, header.header_bytes, parsed.hashes, parsed.total), parsed.signature);
    this.dataKey = dataKeyForRead(p, keys.encryption, header.kem_ciphertext);
    Object.assign(this, { p, keys, header, hashes: parsed.hashes, total: parsed.total });
  }

  chunkLength(index) {
    const last = BigInt(this.hashes.length) - 1n;
    if (index < last) return BigInt(this.header.chunk_size);
    if (index === last) return this.finalLength;
    return fail("invalid_input");
  }

  location(index) {
    const len = this.chunkLength(index);
    const offset = index * BigInt(this.header.chunk_size) + BigInt(this.header.header_bytes.length + 8);
    if (offset > U64_MAX) malformed();
    return { offset, len };
  }

  chunksForRange(offset, length) {
    const end = offset + length;
    if (end > U64_MAX) malformed();
    if (length === 0n || end > this.total) fail("invalid_input");
    const size = BigInt(this.header.chunk_size);
    return { first: offset / size, last: (end - 1n) / size };
  }

  openChunk(index, ciphertext) {
    if (BigInt(ciphertext.length) !== this.chunkLength(index)) malformed();
    const isFinal = index + 1n === BigInt(this.hashes.length);
    const expected = this.hashes[Number(index)];
    if (!expected) malformed();
    if (!chunkHash(this.header.file_id, index, isFinal, ciphertext).equals(expected)) fail("signature_invalid");
    const iv = chunkIv(this.header.base_iv, index, this.header.chunk_size);
    try {
      return this.p.decrypt(this.keys.encryption.cipher, this.dataKey, iv, ciphertext);
    } catch {
      return fail("decryption_failed");
    }
  }
}

class StreamVerifier {
  constructor(p, keys, prefix) {
    const header = parsePrefix(prefix);
    checkHeader(keys, header);
    Object.assign(this, { p, keys, header, hashes: [], total: 0n, sawFinal: false });
  }

  update(ciphertext, isFinal) {
    const len = ciphertext.length;
    const size = this.header.chunk_size;
    if (this.sawFinal || (!isFinal && len !== size) || len > size) malformed();
    this.hashes.push(chunkHash(this.header.file_id, this.hashes.length, isFinal, ciphertext));
    this.total += BigInt(len);
    this.sawFinal = isFinal;
  }

  finish(footer) {
    const parsed = parseFooter(footer);
    const same = parsed.hashes.length === this.hashes.length && parsed.hashes.every((h, i) => h.equals(this.hashes[i]));
    if (!this.sawFinal || !same || parsed.total !== this.total) fail("signature_invalid");
    verify(this.p, this.keys.authentication, signedInput(this.header.file_id, this.header.header_bytes, this.hashes, this.total), parsed.signature);
  }
}

// ----------------------------------------------------------------------------- operations

const b64 = (b) => Buffer.from(b).toString("base64");
const bindingJson = (b) => ({ org_id: b.org_id, key_label: b.key_label, key_version: b.key_version });

function checkFileId(req, actual) {
  const expected = optStr(req, "file_id");
  if (expected !== null && expected !== actual) fail("context_mismatch");
}

function u32Number(req, key) {
  const v = req instanceof Map ? req.get(key) : undefined;
  if (v === undefined || v === null) throw requestError(`${key} is required`);
  const n = typeof v === "object" && typeof v.asU64 === "function" ? v.asU64() : undefined;
  if (n === undefined || n > 0xffffffffn) throw requestError(`${key} must be an unsigned integer`);
  return Number(n);
}

/** The file operations of the core form. `src` gives `newId()` and `fieldKeys(req)`; returns
 * the response object, or undefined for another operation. */
export class FileTable {
  constructor() {
    this.files = new Map();
  }

  /** Whether a file in progress still uses this key set (a released set stays usable by the
   * files started with it, as in the core). */
  uses(set) {
    for (const state of this.files.values()) if (state.keys === set) return true;
    return false;
  }

  #hold(src, state) {
    const id = src.newId();
    if (this.files.size >= MAX_FILES) throw requestError("too many files in progress; finish or close some");
    this.files.set(id, state);
    return id;
  }

  #state(req) {
    const s = this.files.get(strField(req, "file_state_id"));
    if (!s) throw new CoreError("file_not_found", "unknown file id (finished, closed, or never started)");
    return s;
  }

  #take(req) {
    const id = strField(req, "file_state_id");
    const s = this.files.get(id);
    if (!s) throw new CoreError("file_not_found", "unknown file id (finished, closed, or never started)");
    this.files.delete(id);
    return s;
  }

  #opener(req) {
    const s = this.files.get(strField(req, "file_state_id"));
    if (!(s instanceof Opener)) throw new CoreError("file_not_found", "unknown file id (finished, closed, or never started)");
    return s;
  }

  call(src, p, operation, req) {
    const wrong = () => requestError("file_state_id names another kind of file operation");
    const index = () => {
      const i = optU64Any(req, "index");
      if (i === null) throw requestError("index is required");
      return i;
    };
    switch (operation) {
      case "file_prefix_length":
        return { length: prefixLength(b64Field(req, "head_b64")) };
      case "file_footer_length":
        return { length: footerLength(b64Field(req, "tail_b64")).toString() };
      case "seal_file_start": {
        const chunkSize = u32Number(req, "chunk_size");
        if (chunkSize > MAX_FFI_CHUNK) throw requestError("chunk_size is at most 8 MiB through the C ABI");
        const keys = src.fieldKeys(req);
        const fileId = strField(req, "file_id");
        const sealer = new Sealer(p, keys, fileId, chunkSize);
        const prefix = sealer.prefix();
        return { file_state_id: this.#hold(src, sealer), prefix_b64: b64(prefix) };
      }
      case "seal_file_chunk": {
        const pt = b64Field(req, "plaintext_b64");
        const isFinal = boolField(req, "is_final", false);
        const s = this.#state(req);
        if (!(s instanceof Sealer)) throw wrong();
        return { ciphertext_b64: b64(s.sealChunk(pt, isFinal)) };
      }
      case "seal_file_finish": {
        const s = this.#take(req);
        if (!(s instanceof Sealer)) throw wrong();
        const f = s.finish();
        return {
          suffix_b64: b64(f.suffix),
          file_id: f.file_id,
          binding: bindingJson(f.binding),
          file_signature_b64: b64(f.signature),
          chunk_count: String(f.chunkCount),
          plaintext_length: f.total.toString(),
        };
      }
      case "open_file_start": {
        const prefix = b64Field(req, "prefix_b64");
        const keys = src.fieldKeys(req);
        const footer = b64Field(req, "footer_b64");
        const o = new Opener(p, keys, prefix, footer);
        checkFileId(req, o.header.file_id);
        const info = {
          file_id: o.header.file_id,
          binding: bindingJson(o.header.binding),
          chunk_count: String(o.hashes.length),
          chunk_size: o.header.chunk_size,
          plaintext_length: o.total.toString(),
        };
        info.file_state_id = this.#hold(src, o);
        return info;
      }
      case "open_file_chunk": {
        const o = this.#opener(req);
        const i = index();
        const ct = b64Field(req, "ciphertext_b64");
        return { plaintext_b64: b64(o.openChunk(i, ct)) };
      }
      case "file_chunk_location": {
        const o = this.#opener(req);
        const { offset, len } = o.location(index());
        return { offset: offset.toString(), length: len.toString() };
      }
      case "file_chunks_for_range": {
        const o = this.#opener(req);
        const offset = optU64Any(req, "offset") ?? 0n;
        const length = optU64Any(req, "length");
        if (length === null) throw requestError("length is required");
        const { first, last } = o.chunksForRange(offset, length);
        return { first: first.toString(), last: last.toString() };
      }
      case "verify_file_start": {
        const prefix = b64Field(req, "prefix_b64");
        const keys = src.fieldKeys(req);
        const v = new StreamVerifier(p, keys, prefix);
        checkFileId(req, v.header.file_id);
        return { file_state_id: this.#hold(src, v), chunk_size: v.header.chunk_size };
      }
      case "verify_file_chunk": {
        const ct = b64Field(req, "ciphertext_b64");
        const isFinal = boolField(req, "is_final", false);
        const s = this.#state(req);
        if (!(s instanceof StreamVerifier)) throw wrong();
        s.update(ct, isFinal);
        return {};
      }
      case "verify_file_finish": {
        const s = this.#take(req);
        if (!(s instanceof StreamVerifier)) throw wrong();
        s.finish(b64Field(req, "footer_b64"));
        return { valid: true };
      }
      case "file_close":
        return { closed: this.files.delete(strField(req, "file_state_id")) };
      default:
        return undefined;
    }
  }
}
