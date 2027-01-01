// The native backend's core handle: the same operations as the Rust core's sans-I/O handle
// (pqca_core_*), JSON request in and JSON response out, with the same errors.
//
// Plan 20 builds it in steps, each checked against spec/conformance/vectors/core-operations-v1.json:
// this step serves the provider form (single primitives) for the algorithms node:crypto offers.
// An operation not yet served natively fails with `provider_unavailable`, so `auto` can hand it to
// the Rust core.

import { CORE_OPERATIONS, CORE_FIELDS } from "./operations.js";
import { CoreError, requestError, providerUnavailable } from "./errors.js";
import { providerAllows, registryType } from "./registry.js";
import { parseRequest, strField, optStr, b64Field, optB64, u32Field } from "./request.js";
import { stringify, asCoreReceives } from "./json.js";
import * as F from "./fields.js";
import * as W from "./wire.js";
import { FileTable } from "./files.js";
import { NodeProvider } from "./provider.js";

/** The C ABI version whose operations and messages this handle follows (pinned core). */
export const ABI = "2.0";

/** Largest `random_bytes` request. */
const MAX_RANDOM = 1024 * 1024;

/** An unknown operation: the name is echoed only when it looks like one (core lib.rs). */
function unknownOperation(name) {
  const shown = name.length > 0 && name.length <= 40 && /^[a-z_]+$/.test(name);
  return requestError(shown ? `unknown operation ${name}` : "unknown operation (name not shown)");
}

// JSON text with names in byte order at every level, as serde_json writes it.
const respond = (fields) => stringify(fields);

/** Returned by a dispatcher for an operation it does not serve. */
const OTHER = Symbol("another operation");

/** Key sets held at once (core_form.rs, MAX_KEY_SETS), and verified Mode C values (MAX_VERIFIED). */
const MAX_KEY_SETS = 4096;
const MAX_VERIFIED = 1024;

const b64 = (bytes) => Buffer.from(bytes).toString("base64");

/** Zeroes the key bytes a released key set holds (symmetric keys, and the raw private keys the
 * core's provider form takes). Keys inside node:crypto KeyObjects live in OpenSSL and are freed
 * when collected; JavaScript cannot zero them. */
function wipe(value, depth = 0) {
  if (depth > 6 || value === null || typeof value !== "object") return;
  if (Buffer.isBuffer(value)) {
    value.fill(0);
    return;
  }
  for (const v of Array.isArray(value) ? value : Object.values(value)) wipe(v, depth + 1);
}

export class NativeCore {
  /** `options.provider` replaces the node:crypto provider (the conformance tests replay the
   * core's recorded randomness through it). */
  constructor(options = {}) {
    this.provider = options.provider ?? new NodeProvider();
    // Handle ids from a counter, as the core's reference vectors were recorded; UUIDv7 otherwise.
    this.counterIds = options.counterIds ? 1n : null;
    this.acceptV1SubjectValues = options.acceptV1SubjectValues ?? true;
    this.keySets = new Map();
    this.verified = new Map(); // insertion order is the core's eviction order
    this.files = new FileTable();
    this.fileKeys = { newId: () => this.#newId(), fieldKeys: (req) => this.#fieldKeys(req) };
  }

  #newId() {
    if (this.counterIds !== null) {
      const n = this.counterIds++;
      return `00000000-0000-7000-8000-${n.toString(16).padStart(12, "0")}`;
    }
    const b = Buffer.alloc(16);
    b.writeUIntBE(Date.now(), 0, 6);
    this.provider.randomBytes(10).copy(b, 6);
    b[6] = 0x70 | (b[6] & 0x0f);
    b[8] = 0x80 | (b[8] & 0x3f);
    const h = b.toString("hex");
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  }

  #hold(set) {
    const id = this.#newId();
    if (this.keySets.size >= MAX_KEY_SETS) throw requestError("too many key sets held; release unused ones");
    this.keySets.set(id, set);
    return id;
  }

  #keySet(req) {
    const set = this.keySets.get(strField(req, "keys_id"));
    if (!set) throw new CoreError("key_not_found", "unknown keys_id (released or never imported)");
    return set;
  }

  #fieldKeys(req) {
    const set = this.#keySet(req);
    if (set.kind !== "field") throw requestError("keys_id names wire keys, not field keys");
    return set;
  }

  #wireKeys(req) {
    const set = this.#keySet(req);
    if (set.kind !== "wire") throw requestError("keys_id names field keys, not wire keys");
    return set;
  }

  /** Runs one operation: returns the response's JSON text or throws a CoreError. */
  call(operation, requestJson) {
    if (operation === "operations") return respond({ abi: ABI, operations: [...CORE_OPERATIONS] });
    if (!CORE_OPERATIONS.includes(operation)) throw unknownOperation(operation);
    const req = parseRequest(asCoreReceives(requestJson));
    const allowed = CORE_FIELDS[operation];
    if (req instanceof Map) {
      // The smallest unknown name by bytes (JsonObject keeps names in byte order).
      for (const name of req.keys()) {
        if (!allowed.includes(name)) throw requestError(`request: unknown key ${name}`);
      }
    }
    let out = this.#fields(operation, req);
    if (out === OTHER) {
      const file = this.files.call(this.fileKeys, this.provider, operation, req);
      out = file !== undefined ? respond(file) : this.#provider(operation, req);
    }
    if (out === undefined) throw providerUnavailable();
    return out;
  }

  /** Key sets and field operations (core_form.rs, dispatch). */
  #fields(operation, req) {
    const p = this.provider;
    const plaintext = (bytes) => respond({ plaintext_b64: b64(bytes) });
    switch (operation) {
      case "import_field_keys": {
        const set = {
          kind: "field",
          encryption: F.encryptionKey(p, F.object(req, "encryption")),
          authentication: F.authenticationKey(p, F.object(req, "authentication")),
          blindIndex: F.blindIndexKeys(p, req),
        };
        return respond({ keys_id: this.#hold(set) });
      }
      case "import_wire_keys": {
        const set = {
          kind: "wire",
          signer: F.authenticationKey(p, F.object(req, "signer")),
          recipient: F.encryptionKey(p, F.object(req, "recipient")),
        };
        return respond({ keys_id: this.#hold(set) });
      }
      case "parse_wire":
        return respond({ header: W.headerJson(W.envelopeField(req).header) });
      case "seal_wire": {
        const keys = this.#wireKeys(req);
        const payload = b64Field(req, "payload_b64");
        const header = W.wireHeader(req);
        if (header.sent_datetime_epoch < W.MIN_EPOCH_US) {
          throw requestError("header.sent_datetime_epoch must be microseconds since the Unix epoch (at least 10^14)");
        }
        return respond({ envelope: W.envelopeJson(W.sealWire(p, keys, header, payload)) });
      }
      case "open_wire": {
        const keys = this.#wireKeys(req);
        const env = W.envelopeField(req);
        const o = W.openWire(p, keys, env, W.openContext(req));
        // The core appends payload_b64 after the sorted names.
        const head = respond({ sender_org_id: o.sender_org_id, message_id: o.message_id, sequence: o.sequence === null ? null : o.sequence.toString() });
        return `${head.slice(0, -1)},"payload_b64":"${b64(o.payload)}"}`;
      }
      case "release_keys": {
        const id = strField(req, "keys_id");
        const set = this.keySets.get(id);
        // A file in progress keeps using the set; its keys are left to the collector then.
        if (set && !this.files.uses(set)) wipe(set);
        return respond({ released: this.keySets.delete(id) });
      }
      case "protect_field": {
        const keys = this.#fieldKeys(req);
        const ctx = F.fieldContext(req);
        const pt = b64Field(req, "plaintext_b64");
        const normalized = optStr(req, "normalized_for_index");
        return respond(F.valueToJson(F.protectField(p, keys, ctx, pt, normalized)));
      }
      case "open_field": {
        const keys = this.#fieldKeys(req);
        const ctx = F.fieldContext(req);
        return plaintext(F.openField(p, keys, ctx, F.valueFromJson(req)));
      }
      case "blind_indexes": {
        const keys = this.#fieldKeys(req);
        const args = [strField(req, "table"), strField(req, "column"), strField(req, "normalized")];
        return respond({ blind_indexes_b64: F.blindIndexes(p, keys.blindIndex, ...args).map(b64) });
      }
      case "protect_log_field": {
        const keys = this.#fieldKeys(req);
        const pt = b64Field(req, "plaintext_b64");
        return respond(F.valueToJson(F.protectLogField(p, keys, F.logContext(req), pt)));
      }
      case "open_log_field": {
        const keys = this.#fieldKeys(req);
        const value = F.valueFromJson(req);
        return plaintext(F.openLogField(p, keys, F.logContext(req), value));
      }
      case "protect_subject_field": {
        const keys = this.#fieldKeys(req);
        const subjectKey = F.importKey(p, keys.encryption.cipher, b64Field(req, "subject_key_b64"));
        const subject = F.subjectRef(req);
        const pt = b64Field(req, "plaintext_b64");
        const ctx = F.fieldContext(req);
        const normalized = optStr(req, "normalized_for_index");
        return respond(F.valueToJson(F.protectSubjectField(p, keys, subjectKey, subject, ctx, pt, normalized)));
      }
      case "verify_subject_field": {
        const keys = this.#fieldKeys(req);
        const subject = F.subjectRef(req);
        const ctx = F.fieldContext(req);
        const verified = F.verifySubjectField(p, keys, subject, ctx, F.valueFromJson(req));
        const committed = verified.commitment !== null;
        if (!committed && !this.acceptV1SubjectValues) {
          throw new CoreError("subject_value_uncommitted", "value without a subject key commitment (subject_values.accept_v1 is false)");
        }
        const id = this.#newId();
        while (this.verified.size >= MAX_VERIFIED) this.verified.delete(this.verified.keys().next().value);
        this.verified.set(id, { keys, verified });
        return respond({ verified_id: id, committed });
      }
      case "decrypt_subject_field": {
        const id = strField(req, "verified_id");
        const entry = this.verified.get(id);
        this.verified.delete(id);
        if (!entry) throw new CoreError("not_verified", "unknown verified_id (used, dropped, or never verified)");
        const subjectKey = F.importKey(p, entry.keys.encryption.cipher, b64Field(req, "subject_key_b64"));
        return plaintext(F.decryptVerifiedSubjectField(p, entry.keys, entry.verified, subjectKey));
      }
      default:
        return OTHER;
    }
  }

  /** The provider form (core_form.rs, provider_op). */
  #provider(operation, req) {
    const p = this.provider;
    const alg = () => strField(req, "algorithm");
    switch (operation) {
      case "random_bytes": {
        const n = u32Field(req, "length");
        if (n === 0 || n > MAX_RANDOM) throw requestError("length must be between 1 and 1048576");
        return respond({ bytes_b64: b64(p.randomBytes(n)) });
      }
      case "generate_key": {
        const a = alg();
        const type = registryType(a) ?? "unknown";
        providerAllows(a, type);
        if (!["cipher", "kem", "signature", "mac"].includes(type)) {
          throw requestError("generate_key needs a key algorithm");
        }
        const { secret, publicKey } = p.generateKey(a);
        return respond({ secret_b64: b64(secret), public_key_b64: publicKey ? b64(publicKey) : null });
      }
      case "digest": {
        const a = alg();
        providerAllows(a, "hash");
        const data = b64Field(req, "data_b64");
        return respond({ digest_b64: b64(p.digest(a, data)) });
      }
      case "mac":
      case "mac_verify": {
        const a = alg();
        providerAllows(a, "mac");
        const key = b64Field(req, "key_b64");
        p.checkSecret(a, key);
        const data = b64Field(req, "data_b64");
        if (operation === "mac") return respond({ tag_b64: b64(p.mac(a, key, data)) });
        const tag = b64Field(req, "tag_b64");
        return respond({ valid: p.macVerify(a, key, data, tag) });
      }
      case "encrypt":
      case "decrypt": {
        const a = alg();
        providerAllows(a, "cipher");
        const key = b64Field(req, "key_b64");
        p.checkSecret(a, key);
        const iv = b64Field(req, "iv_b64");
        const data = b64Field(req, "data_b64");
        const out = operation === "encrypt" ? p.encrypt(a, key, iv, data) : p.decrypt(a, key, iv, data);
        return respond({ data_b64: b64(out) });
      }
      case "kem_encapsulate": {
        const a = alg();
        providerAllows(a, "kem");
        const pk = b64Field(req, "public_key_b64");
        const { ciphertext, sharedSecret } = p.kemEncapsulate(a, pk);
        return respond({ ciphertext_b64: b64(ciphertext), shared_secret_b64: b64(sharedSecret) });
      }
      case "kem_decapsulate": {
        const a = alg();
        providerAllows(a, "kem");
        const raw = b64Field(req, "private_key_b64");
        const key = p.importPrivate(a, raw);
        const ct = b64Field(req, "ciphertext_b64");
        return respond({ shared_secret_b64: b64(p.kemDecapsulate(a, key, ct)) });
      }
      case "sign": {
        const a = alg();
        providerAllows(a, "signature");
        const raw = b64Field(req, "private_key_b64");
        const key = p.importPrivate(a, raw);
        const msg = b64Field(req, "message_b64");
        const ctx = optB64(req, "context_b64") ?? Buffer.alloc(0);
        return respond({ signature_b64: b64(p.sign(a, key, msg, ctx)) });
      }
      case "verify": {
        const a = alg();
        providerAllows(a, "signature");
        const pk = b64Field(req, "public_key_b64");
        const msg = b64Field(req, "message_b64");
        const sig = b64Field(req, "signature_b64");
        const ctx = optB64(req, "context_b64") ?? Buffer.alloc(0);
        return respond({ valid: p.verify(a, pk, msg, sig, ctx) });
      }
      default:
        return undefined;
    }
  }
}

export { CoreError };
