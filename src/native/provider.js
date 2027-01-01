// The native cryptographic provider: each primitive through node:crypto (OpenSSL underneath),
// with the rules of the Rust core's OpenSSL provider (pqc-agility-provider-openssl): the same key
// formats and lengths, the same refusals, and verification that answers false rather than failing
// on a key or signature it cannot read.
//
// Keys come in and go out as raw bytes in their stored formats (see der.js). Randomness,
// encapsulations and signatures go through three methods only (randomBytes, kemEncapsulate, sign),
// so the conformance tests can replay the core's recorded values in their place.
//
// JavaScript cannot wipe memory reliably: buffers holding keys are filled with zeros when the
// provider is done with them, but copies the engine made earlier may stay until they are
// collected. The Rust core (the default backend) does not have this limit.

import crypto from "node:crypto";
import { privateKeyFromRaw, publicKeyFromRaw, p384PrivateKey, p384PublicKey, KEY_SIZES } from "./der.js";
import { providerInvalid, providerUnavailable } from "./errors.js";

const HASHES = Object.freeze({ "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512" });
const HMACS = Object.freeze({ "HMAC-SHA256": "sha256", "HMAC-SHA384": "sha384", "HMAC-SHA512": "sha512" });
const MIN_HMAC_KEY = 32;

const KEMS = new Set(["ML-KEM-768", "ML-KEM-1024", "X25519"]);
const PQ_SIGNATURES = new Set(["ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s"]);
const CLASSICAL_SIGNATURES = new Set(["Ed25519", "Ed448", "ECDSA-P384"]);

/** Runs `f`, turning any failure into the core's `invalid_input`. */
function orInvalid(f) {
  try {
    return f();
  } catch {
    throw providerInvalid();
  }
}

/** Runs `f`, answering false on any failure (a key or signature that cannot be read). */
function orFalse(f) {
  try {
    return f();
  } catch {
    return false;
  }
}

export class NodeProvider {
  /** The name this provider gives itself in the startup report and the inventory. */
  static NAME = "node:crypto";

  /** Algorithms this provider serves, checked by running each one (see probe.js). */
  constructor(served = null) {
    this.served = served;
  }

  /** Throws `provider_unavailable` unless this provider serves `algorithm`. */
  require(algorithm) {
    if (this.served ? !this.served.has(algorithm) : !isKnown(algorithm)) throw providerUnavailable();
  }

  randomBytes(n) {
    return crypto.randomBytes(n);
  }

  digest(algorithm, data) {
    // SHAKE256-512: the composite MLDSA87-Ed448-SHAKE256's prehash, outside the registry.
    if (algorithm === "SHAKE256-512") return crypto.createHash("shake256", { outputLength: 64 }).update(data).digest();
    this.require(algorithm);
    const name = HASHES[algorithm];
    if (!name) throw providerUnavailable();
    return crypto.createHash(name).update(data).digest();
  }

  /** Checks a symmetric key's length, as the core does when it imports one. */
  checkSecret(algorithm, key) {
    this.require(algorithm);
    if (algorithm in HMACS) {
      if (key.length < MIN_HMAC_KEY) throw providerInvalid();
    } else if (key.length !== 32) {
      throw providerInvalid();
    }
  }

  mac(algorithm, key, data) {
    this.checkSecret(algorithm, key);
    const name = HMACS[algorithm];
    if (!name) throw providerUnavailable(); // KMAC256: node:crypto has none (the core serves it)
    return crypto.createHmac(name, key).update(data).digest();
  }

  macVerify(algorithm, key, data, tag) {
    const expected = this.mac(algorithm, key, data);
    return expected.length === tag.length && crypto.timingSafeEqual(expected, tag);
  }

  /** AES-256-CTR; decryption is the same operation. */
  encrypt(algorithm, key, iv, data) {
    this.checkSecret(algorithm, key);
    if (algorithm !== "AES-256-CTR") throw providerUnavailable();
    if (iv.length !== 16) throw providerInvalid();
    const c = crypto.createCipheriv("aes-256-ctr", key, iv);
    return Buffer.concat([c.update(data), c.final()]);
  }

  decrypt(algorithm, key, iv, data) {
    return this.encrypt(algorithm, key, iv, data);
  }

  /** A private key in its stored format, checked and ready to use. */
  importPrivate(algorithm, raw) {
    this.require(algorithm);
    if (!KEMS.has(algorithm) && !PQ_SIGNATURES.has(algorithm) && !CLASSICAL_SIGNATURES.has(algorithm)) {
      throw providerUnavailable();
    }
    return orInvalid(() => (algorithm === "ECDSA-P384" ? p384PrivateKey(raw) : privateKeyFromRaw(algorithm, raw)));
  }

  /** Encapsulates to a raw public key: `{ ciphertext, sharedSecret }`. */
  kemEncapsulate(algorithm, publicKey) {
    this.require(algorithm);
    if (!KEMS.has(algorithm)) throw providerUnavailable();
    const peer = orInvalid(() => publicKeyFromRaw(algorithm, publicKey));
    if (algorithm === "X25519") {
      const eph = crypto.generateKeyPairSync("x25519");
      const sharedSecret = orInvalid(() => crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: peer }));
      const spki = eph.publicKey.export({ format: "der", type: "spki" });
      return { ciphertext: spki.subarray(spki.length - 32), sharedSecret };
    }
    const { ciphertext, sharedKey } = orInvalid(() => crypto.encapsulate(peer));
    return { ciphertext, sharedSecret: sharedKey };
  }

  /** Decapsulates with a private key from importPrivate. */
  kemDecapsulate(algorithm, privateKey, ciphertext) {
    if (algorithm === "X25519") {
      return orInvalid(() =>
        crypto.diffieHellman({ privateKey, publicKey: publicKeyFromRaw("X25519", ciphertext) }),
      );
    }
    if (!KEMS.has(algorithm)) throw providerInvalid();
    return orInvalid(() => crypto.decapsulate(privateKey, ciphertext));
  }

  /** Signs with a private key from importPrivate. */
  sign(algorithm, privateKey, message, context) {
    if (CLASSICAL_SIGNATURES.has(algorithm)) {
      if (context.length) throw providerInvalid();
      if (algorithm === "ECDSA-P384") return crypto.sign("sha384", message, privateKey);
      return crypto.sign(null, message, privateKey);
    }
    if (!PQ_SIGNATURES.has(algorithm)) throw providerInvalid();
    return orInvalid(() => crypto.sign(null, message, context.length ? { key: privateKey, context } : privateKey));
  }

  /** Verifies against a raw public key: false when the key or signature cannot be read. */
  verify(algorithm, publicKey, message, signature, context) {
    this.require(algorithm);
    if (CLASSICAL_SIGNATURES.has(algorithm)) {
      if (context.length) return false;
      if (algorithm === "ECDSA-P384") {
        return orFalse(() => crypto.verify("sha384", message, p384PublicKey(publicKey), signature));
      }
      return orFalse(() => crypto.verify(null, message, publicKeyFromRaw(algorithm, publicKey), signature));
    }
    if (!PQ_SIGNATURES.has(algorithm)) throw providerUnavailable();
    return orFalse(() => {
      const key = publicKeyFromRaw(algorithm, publicKey);
      return crypto.verify(null, message, context.length ? { key, context } : key, signature);
    });
  }

  /** A new key in its stored format. Not served natively yet (Plan 20): the core generates keys. */
  generateKey(algorithm) {
    this.require(algorithm);
    throw providerUnavailable();
  }
}

function isKnown(algorithm) {
  return (
    algorithm in HASHES ||
    algorithm in HMACS ||
    algorithm === "AES-256-CTR" ||
    algorithm in KEY_SIZES ||
    algorithm === "ECDSA-P384"
  );
}
