// What this Node.js can do, found by running each algorithm once at startup rather than trusting
// version numbers: a build may link another OpenSSL, or leave an algorithm out. The native
// provider serves only what the probe found; anything else stays with the Rust core.

import crypto from "node:crypto";

const MESSAGE = Buffer.from("pqc-agility native backend probe");

// Each check makes fresh keys and does a round trip; a throw or a wrong answer means "not served".
const CHECKS = {
  "SHA-256": () => crypto.createHash("sha256").update(MESSAGE).digest().length === 32,
  "SHA-384": () => crypto.createHash("sha384").update(MESSAGE).digest().length === 48,
  "SHA-512": () => crypto.createHash("sha512").update(MESSAGE).digest().length === 64,
  "HMAC-SHA256": () => crypto.createHmac("sha256", crypto.randomBytes(32)).update(MESSAGE).digest().length === 32,
  "HMAC-SHA384": () => crypto.createHmac("sha384", crypto.randomBytes(48)).update(MESSAGE).digest().length === 48,
  "HMAC-SHA512": () => crypto.createHmac("sha512", crypto.randomBytes(64)).update(MESSAGE).digest().length === 64,
  "AES-256-CTR": () => {
    const key = crypto.randomBytes(32);
    const iv = crypto.randomBytes(16);
    const c = crypto.createCipheriv("aes-256-ctr", key, iv).update(MESSAGE);
    return crypto.createDecipheriv("aes-256-ctr", key, iv).update(c).equals(MESSAGE);
  },
  "ML-KEM-768": () => kem("ml-kem-768"),
  "ML-KEM-1024": () => kem("ml-kem-1024"),
  X25519: () => {
    const a = crypto.generateKeyPairSync("x25519");
    const b = crypto.generateKeyPairSync("x25519");
    return crypto
      .diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey })
      .equals(crypto.diffieHellman({ privateKey: b.privateKey, publicKey: a.publicKey }));
  },
  "ML-DSA-65": () => signature("ml-dsa-65", true),
  "ML-DSA-87": () => signature("ml-dsa-87", true),
  "SLH-DSA-SHA2-128s": () => present("slh-dsa-sha2-128s"),
  "SLH-DSA-SHA2-192s": () => present("slh-dsa-sha2-192s"),
  "SLH-DSA-SHA2-256s": () => present("slh-dsa-sha2-256s"),
  Ed25519: () => signature("ed25519", false),
  Ed448: () => signature("ed448", false),
  "ECDSA-P384": () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-384" });
    return crypto.verify("sha384", MESSAGE, publicKey, crypto.sign("sha384", MESSAGE, privateKey));
  },
};

function kem(type) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync(type);
  const { ciphertext, sharedKey } = crypto.encapsulate(publicKey);
  return crypto.decapsulate(privateKey, ciphertext).equals(sharedKey);
}

// With a context where the algorithm takes one (FIPS 204 and 205), since the core passes them.
function signature(type, withContext) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync(type);
  const context = Buffer.from("probe");
  const sign = withContext ? { key: privateKey, context } : privateKey;
  const verify = withContext ? { key: publicKey, context } : publicKey;
  const sig = crypto.sign(null, MESSAGE, sign);
  return crypto.verify(null, MESSAGE, verify, sig) && !crypto.verify(null, Buffer.from("other"), verify, sig);
}

// SLH-DSA signing takes 0.5 to 1 s for the "s" parameter sets, so the probe only makes a key;
// whether the results are right is checked by the reference vectors in CI, on each supported
// Node.js version, not at startup.
function present(type) {
  return crypto.generateKeyPairSync(type).privateKey.asymmetricKeyType === type;
}

// The probe runs once per process.
let cached = null;

/** `{ served, missing, node, openssl }`: the algorithms this Node.js serves natively, and for each
 * one it does not, why. KMAC256 is never served natively: node:crypto has no KMAC. */
export function probe() {
  if (cached) return cached;
  const served = new Set();
  const missing = new Map([["KMAC256", "node:crypto has no KMAC"]]);
  for (const [algorithm, check] of Object.entries(CHECKS)) {
    try {
      if (check()) served.add(algorithm);
      else missing.set(algorithm, "the round trip gave a wrong answer");
    } catch (e) {
      missing.set(algorithm, e?.code ?? "not available");
    }
  }
  cached = Object.freeze({
    served,
    missing,
    node: process.versions.node,
    openssl: process.versions.openssl,
  });
  return cached;
}
