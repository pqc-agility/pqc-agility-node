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
import { parseRequest, strField, b64Field, optB64, u32Field } from "./request.js";
import { NodeProvider } from "./provider.js";
import {
  X25519_MLKEM768,
  isComposed,
  importHybrid,
  hybridEncapsulate,
  hybridDecapsulate,
  importComposite,
  compositeSign,
  compositeVerify,
} from "./composed.js";

/** The C ABI version whose operations and messages this handle follows (pinned core). */
export const ABI = "2.0";

/** Largest `random_bytes` request. */
const MAX_RANDOM = 1024 * 1024;

/** An unknown operation: the name is echoed only when it looks like one (core lib.rs). */
function unknownOperation(name) {
  const shown = name.length > 0 && name.length <= 40 && /^[a-z_]+$/.test(name);
  return requestError(shown ? `unknown operation ${name}` : "unknown operation (name not shown)");
}

// JSON text with names in byte order, as serde_json writes them.
function respond(fields) {
  const names = Object.keys(fields).sort((a, b) => (Buffer.from(a) < Buffer.from(b) ? -1 : 1));
  return `{${names.map((n) => `${JSON.stringify(n)}:${JSON.stringify(fields[n])}`).join(",")}}`;
}

const b64 = (bytes) => Buffer.from(bytes).toString("base64");

export class NativeCore {
  /** `options.provider` replaces the node:crypto provider (the conformance tests replay the
   * core's recorded randomness through it). */
  constructor(options = {}) {
    this.provider = options.provider ?? new NodeProvider();
  }

  /** Runs one operation: returns the response's JSON text or throws a CoreError. */
  call(operation, requestJson) {
    if (operation === "operations") return respond({ abi: ABI, operations: [...CORE_OPERATIONS] });
    if (!CORE_OPERATIONS.includes(operation)) throw unknownOperation(operation);
    const req = parseRequest(requestJson);
    const allowed = CORE_FIELDS[operation];
    if (req instanceof Map) {
      // The smallest unknown name by bytes (JsonObject keeps names in byte order).
      for (const name of req.keys()) {
        if (!allowed.includes(name)) throw requestError(`request: unknown key ${name}`);
      }
    }
    const out = this.#provider(operation, req);
    if (out === undefined) throw providerUnavailable();
    return out;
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
        const { ciphertext, sharedSecret } = a === X25519_MLKEM768 ? hybridEncapsulate(p, pk) : p.kemEncapsulate(a, pk);
        return respond({ ciphertext_b64: b64(ciphertext), shared_secret_b64: b64(sharedSecret) });
      }
      case "kem_decapsulate": {
        const a = alg();
        providerAllows(a, "kem");
        const raw = b64Field(req, "private_key_b64");
        const hybrid = a === X25519_MLKEM768;
        const key = hybrid ? importHybrid(p, raw) : p.importPrivate(a, raw);
        const ct = b64Field(req, "ciphertext_b64");
        const secret = hybrid ? hybridDecapsulate(p, key, ct) : p.kemDecapsulate(a, key, ct);
        return respond({ shared_secret_b64: b64(secret) });
      }
      case "sign": {
        const a = alg();
        providerAllows(a, "signature");
        const raw = b64Field(req, "private_key_b64");
        const composed = isComposed(a);
        const key = composed ? importComposite(p, a, raw) : p.importPrivate(a, raw);
        const msg = b64Field(req, "message_b64");
        const ctx = optB64(req, "context_b64") ?? Buffer.alloc(0);
        const sig = composed ? compositeSign(p, a, key, msg, ctx) : p.sign(a, key, msg, ctx);
        return respond({ signature_b64: b64(sig) });
      }
      case "verify": {
        const a = alg();
        providerAllows(a, "signature");
        const pk = b64Field(req, "public_key_b64");
        const msg = b64Field(req, "message_b64");
        const sig = b64Field(req, "signature_b64");
        const ctx = optB64(req, "context_b64") ?? Buffer.alloc(0);
        const valid = isComposed(a) ? compositeVerify(p, a, pk, msg, sig, ctx) : p.verify(a, pk, msg, sig, ctx);
        return respond({ valid });
      }
      default:
        return undefined;
    }
  }
}

export { CoreError };
