// Key material in the stored formats (raw bytes, as the Rust core keeps them) turned into the DER
// structures node:crypto imports: SubjectPublicKeyInfo for public keys and PKCS #8 for private
// keys. Node.js 24 has no raw import for the post-quantum algorithms, so this is the one way in.
//
// Stored formats (the Rust OpenSSL provider, import_key): ML-DSA the 32-byte seed; ML-KEM the
// expanded decapsulation key; SLH-DSA the raw private key; Ed25519, Ed448 and X25519 the raw
// private key; ECDSA P-384 the SEC 1 DER private key. Public keys are raw, ECDSA P-384 an
// uncompressed point.

import crypto from "node:crypto";

// Object identifiers (DER contents, hex): NIST CSOR for ML-KEM, ML-DSA and SLH-DSA; RFC 8410 for
// the Edwards and Montgomery curves.
const OID = Object.freeze({
  "ML-KEM-768": "608648016503040402",
  "ML-KEM-1024": "608648016503040403",
  "ML-DSA-65": "608648016503040312",
  "ML-DSA-87": "608648016503040313",
  "SLH-DSA-SHA2-128s": "608648016503040314",
  "SLH-DSA-SHA2-192s": "608648016503040316",
  "SLH-DSA-SHA2-256s": "608648016503040318",
  X25519: "2b656e",
  Ed25519: "2b6570",
  Ed448: "2b6571",
});

// Fixed sizes of each algorithm's stored keys (FIPS 203, 204 and 205; RFC 7748 and 8032).
export const KEY_SIZES = Object.freeze({
  "ML-KEM-768": { private: 2400, public: 1184 },
  "ML-KEM-1024": { private: 3168, public: 1568 },
  "ML-DSA-65": { private: 32, public: 1952 },
  "ML-DSA-87": { private: 32, public: 2592 },
  "SLH-DSA-SHA2-128s": { private: 64, public: 32 },
  "SLH-DSA-SHA2-192s": { private: 96, public: 48 },
  "SLH-DSA-SHA2-256s": { private: 128, public: 64 },
  X25519: { private: 32, public: 32 },
  Ed25519: { private: 32, public: 32 },
  Ed448: { private: 57, public: 57 },
});

function length(n) {
  if (n < 0x80) return Buffer.from([n]);
  if (n < 0x100) return Buffer.from([0x81, n]);
  if (n < 0x10000) return Buffer.from([0x82, n >> 8, n & 0xff]);
  throw new RangeError("DER length");
}

function tlv(tag, body) {
  return Buffer.concat([Buffer.from([tag]), length(body.length), body]);
}

function algorithmIdentifier(algorithm) {
  const oid = OID[algorithm];
  if (!oid) throw new RangeError(`no OID for ${algorithm}`);
  return tlv(0x30, tlv(0x06, Buffer.from(oid, "hex")));
}

// The PKCS #8 privateKey field's contents for each family.
function privateKeyField(algorithm, raw) {
  if (algorithm.startsWith("ML-DSA-")) return tlv(0x80, raw); // seed [0] IMPLICIT
  if (algorithm.startsWith("ML-KEM-")) return tlv(0x04, raw); // expandedKey OCTET STRING
  if (algorithm.startsWith("SLH-DSA-")) return raw; // the raw key itself
  return tlv(0x04, raw); // CurvePrivateKey (RFC 8410)
}

/** A node:crypto private KeyObject from a stored raw private key; throws on a malformed key. */
export function privateKeyFromRaw(algorithm, raw) {
  const size = KEY_SIZES[algorithm];
  if (!size || raw.length !== size.private) throw new RangeError("private key length");
  const der = tlv(
    0x30,
    Buffer.concat([tlv(0x02, Buffer.from([0])), algorithmIdentifier(algorithm), tlv(0x04, privateKeyField(algorithm, raw))]),
  );
  return crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

/** A node:crypto public KeyObject from a stored raw public key; throws on a malformed key. */
export function publicKeyFromRaw(algorithm, raw) {
  const size = KEY_SIZES[algorithm];
  if (!size || raw.length !== size.public) throw new RangeError("public key length");
  const der = tlv(0x30, Buffer.concat([algorithmIdentifier(algorithm), tlv(0x03, Buffer.concat([Buffer.from([0]), raw]))]));
  return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
}

// ECDSA P-384: SEC 1 private keys as the core stores them, SPKI around an uncompressed point.
const P384_SPKI_PREFIX = Buffer.from("3076301006072a8648ce3d020106052b81040022036200", "hex");

// The one private key form the core accepts: an RFC 5915 ECPrivateKey with the 48-byte scalar and
// the curve, and no public key (the Rust OpenSSL provider, p384_from_der).
const P384_DER_PREFIX = Buffer.from("303e0201010430", "hex");
const P384_DER_SUFFIX = Buffer.from("a00706052b81040022", "hex");

export function p384PrivateKey(der) {
  const bytes = Buffer.from(der);
  if (
    bytes.length !== P384_DER_PREFIX.length + 48 + P384_DER_SUFFIX.length ||
    !bytes.subarray(0, P384_DER_PREFIX.length).equals(P384_DER_PREFIX) ||
    !bytes.subarray(bytes.length - P384_DER_SUFFIX.length).equals(P384_DER_SUFFIX)
  ) {
    throw new RangeError("P-384 private key form");
  }
  return crypto.createPrivateKey({ key: bytes, format: "der", type: "sec1" });
}

export function p384PublicKey(point) {
  if (point.length !== 97 || point[0] !== 0x04) throw new RangeError("P-384 point");
  return crypto.createPublicKey({ key: Buffer.concat([P384_SPKI_PREFIX, point]), format: "der", type: "spki" });
}

/** The raw public key of a private KeyObject (the last bytes of its SPKI BIT STRING). */
export function rawPublicKey(algorithm, privateKey) {
  const spki = crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const size = algorithm === "ECDSA-P384" ? 97 : KEY_SIZES[algorithm].public;
  return spki.subarray(spki.length - size);
}
