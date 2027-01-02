// The backend map: which backend runs each algorithm, from the existing settings (Blueprint
// Section 6.4): `crypto.backend` (`core` by default, `native`, or `auto`), `crypto.provider_order`
// for `auto` (default `["core", "native"]`), and `crypto.algorithm_backends` pins; the environment
// variable PQCA_CRYPTO_BACKEND overrides `crypto.backend`. Overrides choose who runs an allowed
// algorithm and never widen what is allowed; a pin the native backend cannot serve refuses to
// start (fail closed).
//
// When any algorithm runs natively, the native core (core.js) applies the formats and rules, and
// each algorithm's primitives go to its backend: node:crypto, or the Rust core's provider form on
// the same core handle (Section 6.4, "A native backend running auto delegates individual
// algorithms through the provider form").

import { CoreError, cryptoError } from "./errors.js";
import { REGISTRY } from "./registry.js";
import { X25519_MLKEM768, isComposed } from "./composed.js";
import { checkSymmetricKey, NodeProvider } from "./provider.js";

const BACKENDS = ["core", "native"];
const config = (message) => new CoreError("invalid_config", message);

// The parts of each hybrid and composite, for what the native backend can serve.
const PARTS = {
  [X25519_MLKEM768]: ["ML-KEM-768", "X25519"],
  "MLDSA65-Ed25519-SHA512": ["ML-DSA-65", "Ed25519", "SHA-512"],
  "MLDSA87-ECDSA-P384-SHA512": ["ML-DSA-87", "ECDSA-P384", "SHA-512"],
  "MLDSA87-Ed448-SHAKE256": ["ML-DSA-87", "Ed448"],
};

// Registry algorithms node:crypto does not offer, or that the native backend does not serve yet.
const NOT_NATIVE = {
  KMAC256: "node:crypto has no KMAC",
  XCHACHA20: "not served by the native backend",
  "X-WING": "not served by the native backend",
  "HQC-KEM": "node:crypto has no HQC",
  "RSA-4096": "not served by the native backend",
  "AES-256-KW": "not served by the native backend",
};

/** Why the native backend cannot serve `algorithm` here, or null when it can. */
export function nativeGap(algorithm, served) {
  if (algorithm in NOT_NATIVE) return NOT_NATIVE[algorithm];
  // A function: the probe runs only when an algorithm needs it.
  if (typeof served === "function") served = served();
  if (algorithm === "HKDF-SHA-256") return served.has("HMAC-SHA256") ? null : "no HMAC-SHA256 in node:crypto";
  const parts = PARTS[algorithm] ?? [algorithm];
  const missing = parts.filter((p) => !served.has(p));
  return missing.length ? `this Node.js (OpenSSL ${process.versions.openssl}) has no ${missing.join(", ")}` : null;
}

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const byBytes = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));

/**
 * Reads and checks the three settings (the rules shared by every language, vectors
 * backend-map-v1), in this order: `crypto.backend` (PQCA_CRYPTO_BACKEND first when set and not
 * empty), `crypto.provider_order`, `crypto.algorithm_backends` (names in byte order). Returns
 * the settings and the configuration for the Rust core without them: they are the package's.
 */
export function parseBackends(cfg, env = process.env) {
  const crypto = isObject(cfg?.crypto) ? cfg.crypto : {};
  const fromEnv = typeof env.PQCA_CRYPTO_BACKEND === "string" && env.PQCA_CRYPTO_BACKEND !== "";
  const written = fromEnv ? env.PQCA_CRYPTO_BACKEND : crypto.backend;
  const backend = written === undefined ? "core" : written;
  if (!["core", "native", "auto"].includes(backend)) {
    throw config(`crypto.backend must be core, native, or auto${fromEnv ? " (PQCA_CRYPTO_BACKEND)" : ""}`);
  }
  const order = crypto.provider_order ?? ["core", "native"];
  if (!Array.isArray(order) || order.length === 0 || order.length > 2 || order.some((b) => !BACKENDS.includes(b)) || new Set(order).size !== order.length) {
    throw config("crypto.provider_order must list core and native, each at most once");
  }
  const written_pins = crypto.algorithm_backends ?? {};
  if (!isObject(written_pins)) throw config("crypto.algorithm_backends must be an object");
  const pins = [];
  for (const algorithm of Object.keys(written_pins).sort(byBytes)) {
    if (!REGISTRY.has(algorithm)) throw config(`crypto.algorithm_backends: ${algorithm} is not in the algorithm registry`);
    const b = written_pins[algorithm];
    if (!BACKENDS.includes(b)) throw config(`crypto.algorithm_backends: ${algorithm} must be core or native`);
    pins.push([algorithm, b]);
  }
  const requireValidated = crypto.require_validated_module === true;
  const asksNative = backend === "native" || (backend === "auto" && order[0] === "native") || pins.some(([, b]) => b === "native");

  // The Rust core reads the rest of the crypto section.
  let coreConfig = cfg;
  if (isObject(cfg?.crypto)) {
    const { backend: _b, provider_order: _o, algorithm_backends: _p, ...rest } = cfg.crypto;
    coreConfig = { ...cfg, crypto: rest };
  }
  return { backend, order, pins, requireValidated, asksNative, coreConfig };
}

/**
 * The backend of every registry algorithm, in registry order: its pin, else `core` or `native`
 * for those backends, else (auto) the first in `provider_order` that serves it; `none` where the
 * chosen backend cannot serve it. A pin its backend cannot serve refuses (fail closed), then
 * `require_validated_module` refuses a map with a native algorithm unless native is validated.
 * `served.core(a)` says whether the core serves `a`; `served.nativeGap(a)` why native cannot
 * (null when it can).
 */
export function resolveBackends(settings, served) {
  const serves = (b, a) => (b === "core" ? served.core(a) : b === "native" ? served.nativeGap(a) === null : false);
  for (const [a, b] of settings.pins) {
    if (!serves(b, a)) {
      const gap = b === "native" ? served.nativeGap(a) : null;
      throw config(`crypto.algorithm_backends: ${a} is pinned to ${b}, which cannot serve it${gap ? `: ${gap}` : ""}`);
    }
  }
  const pinned = new Map(settings.pins);
  const map = new Map();
  for (const a of REGISTRY.keys()) {
    let b;
    if (pinned.has(a)) b = pinned.get(a);
    else if (settings.backend === "auto") b = settings.order.find((x) => serves(x, a)) ?? "none";
    else b = settings.backend;
    map.set(a, b !== "none" && serves(b, a) ? b : "none");
  }
  if (settings.requireValidated && !served.nativeValidated && [...map.values()].includes("native")) {
    throw config("crypto.require_validated_module: the native backend is not a validated module; use the core");
  }
  return map;
}

// ----------------------------------------------------------------------------- the core's provider form

const buf = (s) => Buffer.from(s, "base64");
const b64 = (b) => Buffer.from(b).toString("base64");

/** Primitives through the Rust core's provider form (`random_bytes`, `mac`, `sign`, ...) on a
 * core handle. `call(operation, request)` returns the response object or throws a CoreError.
 * Through the provider form the core serves post-quantum, hybrid and composite algorithms at
 * security category 3 or above, MACs, hashes and the cipher. */
export class CoreProvider {
  static NAME = "pqc-agility-core";

  constructor(call) {
    this.call = call;
  }

  require() {}

  randomBytes(n) {
    return buf(this.call("random_bytes", { length: n }).bytes_b64);
  }

  digest(algorithm, data) {
    return buf(this.call("digest", { algorithm, data_b64: b64(data) }).digest_b64);
  }

  checkSecret(algorithm, key) {
    checkSymmetricKey(algorithm, key);
  }

  mac(algorithm, key, data) {
    return buf(this.call("mac", { algorithm, key_b64: b64(key), data_b64: b64(data) }).tag_b64);
  }

  macVerify(algorithm, key, data, tag) {
    return this.call("mac_verify", { algorithm, key_b64: b64(key), data_b64: b64(data), tag_b64: b64(tag) }).valid === true;
  }

  encrypt(algorithm, key, iv, data) {
    return buf(this.call("encrypt", { algorithm, key_b64: b64(key), iv_b64: b64(iv), data_b64: b64(data) }).data_b64);
  }

  decrypt(algorithm, key, iv, data) {
    return buf(this.call("decrypt", { algorithm, key_b64: b64(key), iv_b64: b64(iv), data_b64: b64(data) }).data_b64);
  }

  /** The provider form takes private keys with each call; the key is checked here once, with a
   * round trip, and with `publicKey` must match it (`fingerprint_mismatch`). */
  importPrivate(algorithm, raw, publicKey = null) {
    const key = { algorithm, raw: Buffer.from(raw) };
    const type = REGISTRY.get(algorithm)?.type;
    if (type === "kem") {
      if (publicKey) {
        const e = this.kemEncapsulate(algorithm, publicKey);
        if (!this.kemDecapsulate(algorithm, key, e.ciphertext).equals(e.sharedSecret)) throw cryptoError("fingerprint_mismatch");
      }
    } else if (type === "signature") {
      const probe = Buffer.from("pqc-agility key check");
      const sig = this.sign(algorithm, key, probe, Buffer.alloc(0));
      if (publicKey && !this.verify(algorithm, publicKey, probe, sig, Buffer.alloc(0))) {
        throw cryptoError("fingerprint_mismatch");
      }
    }
    return key;
  }

  kemEncapsulate(algorithm, publicKey) {
    const r = this.call("kem_encapsulate", { algorithm, public_key_b64: b64(publicKey) });
    return { ciphertext: buf(r.ciphertext_b64), sharedSecret: buf(r.shared_secret_b64) };
  }

  kemDecapsulate(algorithm, key, ciphertext) {
    return buf(this.call("kem_decapsulate", { algorithm, private_key_b64: b64(key.raw), ciphertext_b64: b64(ciphertext) }).shared_secret_b64);
  }

  sign(algorithm, key, message, context) {
    const req = { algorithm, private_key_b64: b64(key.raw), message_b64: b64(message) };
    if (context.length) req.context_b64 = b64(context);
    return buf(this.call("sign", req).signature_b64);
  }

  verify(algorithm, publicKey, message, signature, context) {
    const req = { algorithm, public_key_b64: b64(publicKey), message_b64: b64(message), signature_b64: b64(signature) };
    if (context.length) req.context_b64 = b64(context);
    return this.call("verify", req).valid === true;
  }

  /** HKDF-SHA-256 (empty salt, 32 bytes) through the core's HMAC-SHA256. */
  hkdfSha256(ikm, info) {
    const prk = this.mac("HMAC-SHA256", Buffer.alloc(32), ikm);
    return this.mac("HMAC-SHA256", prk, Buffer.concat([info, Buffer.from([1])]));
  }

  generateKey(algorithm) {
    const r = this.call("generate_key", { algorithm });
    return { secret: buf(r.secret_b64), publicKey: r.public_key_b64 ? buf(r.public_key_b64) : null };
  }
}

// ----------------------------------------------------------------------------- routing

const unavailable = () => cryptoError("provider_unavailable");

/** A provider that sends each algorithm to its backend in the map. Hybrids and composites go
 * whole to one backend. Randomness comes from the cipher's backend, key generation from the core
 * (native key generation comes later). */
export class RoutedProvider {
  constructor(map, native, core) {
    Object.assign(this, { map, native, core });
  }

  for(algorithm) {
    const b = this.map.get(algorithm) ?? "core";
    if (b === "native") return this.native;
    if (b === "core") return this.core;
    throw unavailable();
  }

  require(a) {
    this.for(a).require(a);
  }

  randomBytes(n) {
    return this.for("AES-256-CTR").randomBytes(n);
  }

  digest(a, data) {
    return this.for(a).digest(a, data);
  }

  checkSecret(a, key) {
    this.for(a).checkSecret(a, key);
  }

  mac(a, key, data) {
    return this.for(a).mac(a, key, data);
  }

  macVerify(a, key, data, tag) {
    return this.for(a).macVerify(a, key, data, tag);
  }

  encrypt(a, key, iv, data) {
    return this.for(a).encrypt(a, key, iv, data);
  }

  decrypt(a, key, iv, data) {
    return this.for(a).decrypt(a, key, iv, data);
  }

  importPrivate(a, raw, publicKey = null) {
    return this.for(a).importPrivate(a, raw, publicKey);
  }

  kemEncapsulate(a, pk) {
    return this.for(a).kemEncapsulate(a, pk);
  }

  kemDecapsulate(a, key, ct) {
    return this.for(a).kemDecapsulate(a, key, ct);
  }

  sign(a, key, message, context) {
    return this.for(a).sign(a, key, message, context);
  }

  verify(a, pk, message, signature, context) {
    return this.for(a).verify(a, pk, message, signature, context);
  }

  hkdfSha256(ikm, info) {
    return this.for("HKDF-SHA-256").hkdfSha256(ikm, info);
  }

  // Keys are made by the Rust core, whichever backend uses them (Blueprint 6.4).
  generateKey(a) {
    return this.core.generateKey(a);
  }
}

export { NodeProvider, isComposed };
