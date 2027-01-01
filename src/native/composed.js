// Post-quantum hybrids and composites, composed from their parts as the Rust core composes them
// (pqc-agility-core hybrid.rs and composite.rs). Each part goes through the provider's own
// primitives, so every encapsulation and signature is the provider's, in the core's order.
//
// X25519MLKEM768: private key = ML-KEM-768 decapsulation key || X25519 private key; public key
// and ciphertext = ML-KEM-768 part || X25519 part; the shared secret = ML-KEM secret || X25519
// secret (the order KEM_DEK:v1 uses).
//
// Composite signatures (draft-ietf-lamps-pq-composite-sigs): private key = ML-DSA seed ||
// classical private key; public key and signature = ML-DSA part || classical part. Both parts
// sign M' = prefix || label || len(ctx) || ctx || PH(message); ML-DSA with the label as its context.

import { providerInvalid, providerUnavailable } from "./errors.js";

export const X25519_MLKEM768 = "X25519MLKEM768";
const MLKEM768_PUBLIC = 1184;
const MLKEM768_CIPHERTEXT = 1088;
const X25519_LEN = 32;

const PREFIX = Buffer.from("CompositeAlgorithmSignatures2025");
const MLDSA_SEED_LEN = 32;

const COMBINATIONS = new Map(
  [
    ["MLDSA65-Ed25519-SHA512", "ML-DSA-65", "Ed25519", "SHA-512", 1952, 3309],
    ["MLDSA87-ECDSA-P384-SHA512", "ML-DSA-87", "ECDSA-P384", "SHA-512", 2592, 4627],
    ["MLDSA87-Ed448-SHAKE256", "ML-DSA-87", "Ed448", "SHAKE256-512", 2592, 4627],
  ].map(([name, pq, classical, ph, pqPublicLen, pqSignatureLen]) => [
    name,
    Object.freeze({ label: Buffer.from(`COMPSIG-${name}`), pq, classical, ph, pqPublicLen, pqSignatureLen }),
  ]),
);

/** Whether an algorithm is composed from two parts here. */
export function isComposed(algorithm) {
  return algorithm === X25519_MLKEM768 || COMBINATIONS.has(algorithm);
}

// ----------------------------------------------------------------------------- hybrid KEM

/** The hybrid private key's two parts, each imported by the provider. */
export function importHybrid(p, material) {
  if (material.length <= X25519_LEN) throw providerInvalid();
  const cut = material.length - X25519_LEN;
  return {
    pq: p.importPrivate("ML-KEM-768", material.subarray(0, cut)),
    classical: p.importPrivate("X25519", material.subarray(cut)),
  };
}

export function hybridEncapsulate(p, publicKey) {
  if (publicKey.length !== MLKEM768_PUBLIC + X25519_LEN) throw providerInvalid();
  const m = p.kemEncapsulate("ML-KEM-768", publicKey.subarray(0, MLKEM768_PUBLIC));
  const x = p.kemEncapsulate("X25519", publicKey.subarray(MLKEM768_PUBLIC));
  return {
    ciphertext: Buffer.concat([m.ciphertext, x.ciphertext]),
    sharedSecret: Buffer.concat([m.sharedSecret, x.sharedSecret]),
  };
}

export function hybridDecapsulate(p, key, ciphertext) {
  if (ciphertext.length !== MLKEM768_CIPHERTEXT + X25519_LEN) throw providerInvalid();
  const zm = p.kemDecapsulate("ML-KEM-768", key.pq, ciphertext.subarray(0, MLKEM768_CIPHERTEXT));
  const zx = p.kemDecapsulate("X25519", key.classical, ciphertext.subarray(MLKEM768_CIPHERTEXT));
  return Buffer.concat([zm, zx]);
}

// ----------------------------------------------------------------------------- composite signatures

function combination(algorithm) {
  const c = COMBINATIONS.get(algorithm);
  if (!c) throw providerUnavailable();
  return c;
}

function messageRepresentative(p, c, message, ctx) {
  if (ctx.length > 255) throw providerInvalid();
  return Buffer.concat([PREFIX, c.label, Buffer.from([ctx.length]), ctx, p.digest(c.ph, message)]);
}

export function importComposite(p, algorithm, material) {
  const c = combination(algorithm);
  if (material.length <= MLDSA_SEED_LEN) throw providerInvalid();
  return {
    pq: p.importPrivate(c.pq, material.subarray(0, MLDSA_SEED_LEN)),
    classical: p.importPrivate(c.classical, material.subarray(MLDSA_SEED_LEN)),
  };
}

export function compositeSign(p, algorithm, key, message, ctx) {
  const c = combination(algorithm);
  const m = messageRepresentative(p, c, message, ctx);
  return Buffer.concat([p.sign(c.pq, key.pq, m, c.label), p.sign(c.classical, key.classical, m, Buffer.alloc(0))]);
}

export function compositeVerify(p, algorithm, publicKey, message, signature, ctx) {
  const c = combination(algorithm);
  if (publicKey.length <= c.pqPublicLen || signature.length <= c.pqSignatureLen) return false;
  const m = messageRepresentative(p, c, message, ctx);
  const pqOk = p.verify(c.pq, publicKey.subarray(0, c.pqPublicLen), m, signature.subarray(0, c.pqSignatureLen), c.label);
  const classicalOk = p.verify(c.classical, publicKey.subarray(c.pqPublicLen), m, signature.subarray(c.pqSignatureLen), Buffer.alloc(0));
  return pqOk && classicalOk;
}
