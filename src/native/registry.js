// Algorithm registry: type and NIST IR 8547 security category. Generated from pqc-agility-core
// src/policy.rs (REGISTRY_CATEGORIES) at the pinned core, which matches crypto_algorithm_registry.

import { CoreError } from "./errors.js";

export const REGISTRY = Object.freeze(new Map([
  ["AES-256-CTR", Object.freeze({ type: "cipher", category: 5 })],
  ["XCHACHA20", Object.freeze({ type: "cipher", category: null })],
  ["ML-KEM-768", Object.freeze({ type: "kem", category: 3 })],
  ["ML-KEM-1024", Object.freeze({ type: "kem", category: 5 })],
  ["X25519", Object.freeze({ type: "kem", category: null })],
  ["X25519MLKEM768", Object.freeze({ type: "kem", category: 3 })],
  ["X-WING", Object.freeze({ type: "kem", category: 3 })],
  ["HQC-KEM", Object.freeze({ type: "kem", category: null })],
  ["ML-DSA-65", Object.freeze({ type: "signature", category: 3 })],
  ["ML-DSA-87", Object.freeze({ type: "signature", category: 5 })],
  ["SLH-DSA-SHA2-128s", Object.freeze({ type: "signature", category: 1 })],
  ["SLH-DSA-SHA2-192s", Object.freeze({ type: "signature", category: 3 })],
  ["SLH-DSA-SHA2-256s", Object.freeze({ type: "signature", category: 5 })],
  ["Ed25519", Object.freeze({ type: "signature", category: null })],
  ["Ed448", Object.freeze({ type: "signature", category: null })],
  ["ECDSA-P384", Object.freeze({ type: "signature", category: null })],
  ["RSA-4096", Object.freeze({ type: "signature", category: null })],
  ["MLDSA65-Ed25519-SHA512", Object.freeze({ type: "signature", category: 3 })],
  ["MLDSA87-ECDSA-P384-SHA512", Object.freeze({ type: "signature", category: 5 })],
  ["MLDSA87-Ed448-SHAKE256", Object.freeze({ type: "signature", category: 5 })],
  ["HMAC-SHA256", Object.freeze({ type: "mac", category: null })],
  ["HMAC-SHA384", Object.freeze({ type: "mac", category: null })],
  ["HMAC-SHA512", Object.freeze({ type: "mac", category: null })],
  ["KMAC256", Object.freeze({ type: "mac", category: null })],
  ["HKDF-SHA-256", Object.freeze({ type: "kdf", category: null })],
  ["AES-256-KW", Object.freeze({ type: "key_wrap", category: 5 })],
  ["SHA-512", Object.freeze({ type: "hash", category: 5 })],
  ["SHA-384", Object.freeze({ type: "hash", category: 4 })],
  ["SHA-256", Object.freeze({ type: "hash", category: 2 })],
]));

/** Minimum security category of KEMs, signatures and ciphers in the provider form. */
export const PROVIDER_FLOOR = 3;

/** The registry type of an algorithm, or undefined when it is not in the registry. */
export function registryType(algorithm) {
  return REGISTRY.get(algorithm)?.type;
}

/** Whether the provider form serves `algorithm` for an operation of type `type`
 * (core_form.rs, provider_allows). Throws the core's refusal otherwise. */
export function providerAllows(algorithm, type) {
  const entry = REGISTRY.get(algorithm);
  // A name outside the registry is not echoed: it may be a secret put in the wrong field.
  if (!entry) throw new CoreError("algorithm_not_served", "the algorithm is not in the algorithm registry");
  const refused = (why) => new CoreError("algorithm_not_served", `${algorithm}: ${why}`);
  if (entry.type !== type) throw refused(`is a ${entry.type}, not a ${type}`);
  if (type === "mac" || type === "hash") return;
  if (entry.category === null) throw refused("served only inside a hybrid or composite");
  if (entry.category < PROVIDER_FLOOR)
    throw refused(`security category ${entry.category} is below the minimum ${PROVIDER_FLOOR}`);
}
