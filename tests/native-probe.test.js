// The startup probe: it finds what this Node.js serves by running each algorithm, and the native
// provider serves nothing else.
import assert from "node:assert/strict";
import { test } from "node:test";
import { probe } from "../src/native/probe.js";
import { NodeProvider } from "../src/native/provider.js";
import { CoreError } from "../src/native/errors.js";

const [major] = process.versions.node.split(".").map(Number);
const [osslMajor, osslMinor] = process.versions.openssl.split(".").map(Number);
const modern = major >= 24 && (osslMajor > 3 || (osslMajor === 3 && osslMinor >= 5));

test("the probe finds the algorithms of Node.js 24 with OpenSSL 3.5", { skip: !modern && "older Node.js or OpenSSL" }, () => {
  const p = probe();
  for (const a of ["SHA-256", "SHA-384", "SHA-512", "HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512", "AES-256-CTR",
    "ML-KEM-768", "ML-KEM-1024", "X25519", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s",
    "Ed25519", "Ed448", "ECDSA-P384"]) {
    assert.ok(p.served.has(a), `${a}: ${p.missing.get(a)}`);
  }
  assert.equal(p.missing.get("KMAC256"), "node:crypto has no KMAC");
  assert.equal(p.node, process.versions.node);
});

test("the provider refuses what the probe did not find", () => {
  const provider = new NodeProvider(new Set(["SHA-256"]));
  assert.equal(provider.digest("SHA-256", Buffer.from("abc")).toString("hex").slice(0, 8), "ba7816bf");
  assert.throws(
    () => provider.digest("SHA-512", Buffer.from("abc")),
    (e) => e instanceof CoreError && e.reason === "provider_unavailable",
  );
});
