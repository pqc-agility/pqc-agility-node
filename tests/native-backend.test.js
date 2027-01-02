// The native backend through the Core facade (Plan 20 preview): the existing settings choose who
// runs each algorithm, values interoperate with the Rust core whatever the map, and settings that
// cannot be served refuse to start.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { Core, Engine, PqcaError } from "../src/index.js";

const BASE = { config_version: 1, io: "native", profile: "development" };
const withCrypto = (c) => ({ ...BASE, crypto: c });
const b64 = (b) => Buffer.from(b).toString("base64");
const random = (n) => b64(crypto.randomBytes(n));
const BINDING = { org_id: "0190f1a2-0000-7000-8000-00000000000a", key_label: "patients", key_version: 1 };
const PK = ["0190f1a2-0000-7000-8000-000000000001"];

const reference = new Core(BASE);
const keyPair = (algorithm) => reference.callSync("generate_key", { algorithm });

function keySet(authAlgorithm) {
  const encryption = { binding: BINDING, status: "active", cipher: "AES-256-CTR", mode: "symmetric", key_b64: random(32) };
  let authentication;
  if (authAlgorithm.startsWith("HMAC-") || authAlgorithm === "KMAC256") {
    authentication = { binding: BINDING, status: "active", algorithm: authAlgorithm, secret_b64: random(authAlgorithm === "KMAC256" ? 32 : 64) };
  } else {
    const k = keyPair(authAlgorithm);
    authentication = { binding: BINDING, status: "active", algorithm: authAlgorithm, secret_b64: k.secret_b64, public_key_b64: k.public_key_b64 };
  }
  return { encryption, authentication };
}

/** Protects with one Core and opens with the other, both ways. */
function interoperates(a, b, authAlgorithm) {
  const { encryption, authentication } = keySet(authAlgorithm);
  const ka = a.importFieldKeys(encryption, authentication);
  const kb = b.importFieldKeys(encryption, authentication);
  for (const [from, kf, to, kt] of [[a, ka, b, kb], [b, kb, a, ka]]) {
    const value = from.protectField(kf, "patients", "mrn", PK, "MRN-0001");
    assert.equal(to.openField(kt, "patients", "mrn", PK, value).toString(), "MRN-0001");
  }
}

test("the default is the core, and nothing native is loaded", () => {
  const map = reference.backends();
  assert.ok(Object.values(map).every((b) => b === "core" || b === "none"));
  assert.equal(map["ML-DSA-65"], "core");
  // Each algorithm the core serves names its provider (with a library that reports them).
  assert.ok(reference.providers()["ML-DSA-65"].length > 0);
  assert.equal(reference.providers()["X-WING"], map["X-WING"] === "none" ? undefined : reference.providers()["X-WING"]);
});

test("providers() names node:crypto for native algorithms", () => {
  const auto = new Core(withCrypto({ backend: "auto", provider_order: ["native", "core"] }));
  assert.match(auto.providers()["ML-DSA-65"], /^node:crypto \(OpenSSL /);
  assert.equal(auto.backends().KMAC256, "core");
});

test("backend native: every algorithm node:crypto serves runs natively and interoperates", () => {
  const native = new Core(withCrypto({ backend: "native" }));
  const map = native.backends();
  assert.equal(map["ML-DSA-65"], "native");
  assert.equal(map["AES-256-CTR"], "native");
  assert.equal(map.KMAC256, "none");
  for (const a of ["HMAC-SHA512", "ML-DSA-65", "MLDSA87-ECDSA-P384-SHA512"]) interoperates(native, reference, a);
  // KMAC256 is not served under backend native: it is refused, not run elsewhere.
  const { encryption, authentication } = keySet("KMAC256");
  assert.throws(() => native.importFieldKeys(encryption, authentication), (e) => e instanceof PqcaError && e.reason === "provider_unavailable");
});

test("a pin to the core inside backend native goes through the core's provider form", () => {
  const mixed = new Core(withCrypto({ backend: "native", algorithm_backends: { "SLH-DSA-SHA2-192s": "core" } }));
  assert.equal(mixed.backends()["SLH-DSA-SHA2-192s"], "core");
  interoperates(mixed, reference, "SLH-DSA-SHA2-192s");
});

test("auto with native first falls back to the core for what node:crypto lacks (KMAC256)", () => {
  const auto = new Core(withCrypto({ backend: "auto", provider_order: ["native", "core"] }));
  assert.equal(auto.backends().KMAC256, "core");
  assert.equal(auto.backends()["ML-KEM-768"], "native");
  interoperates(auto, reference, "KMAC256");
  interoperates(auto, reference, "ML-DSA-87");
});

test("a pin to native changes only that algorithm", () => {
  const pinned = new Core(withCrypto({ algorithm_backends: { "ML-DSA-65": "native" } }));
  const native = Object.entries(pinned.backends()).filter(([, b]) => b === "native");
  assert.deepEqual(native, [["ML-DSA-65", "native"]]);
  interoperates(pinned, reference, "ML-DSA-65");
  interoperates(pinned, reference, "HMAC-SHA256");
});

test("PQCA_CRYPTO_BACKEND overrides crypto.backend", () => {
  process.env.PQCA_CRYPTO_BACKEND = "native";
  try {
    assert.equal(new Core(BASE).backends()["ML-KEM-1024"], "native");
  } finally {
    delete process.env.PQCA_CRYPTO_BACKEND;
  }
});

test("settings that cannot be served refuse to start (fail closed)", () => {
  const refused = (c, text) =>
    assert.throws(() => new Core(withCrypto(c)), (e) => e instanceof PqcaError && e.reason === "invalid_config" && e.message.includes(text));
  refused({ algorithm_backends: { KMAC256: "native" } }, "node:crypto has no KMAC");
  refused({ algorithm_backends: { "NOT-AN-ALGORITHM": "native" } }, "not in the algorithm registry");
  refused({ algorithm_backends: { "ML-DSA-65": "gpu" } }, "must be core or native");
  refused({ backend: "native", require_validated_module: true }, "not a validated module");
  refused({ backend: "fast" }, "crypto.backend must be core, native, or auto");
  refused({ backend: "auto", provider_order: ["native", "native"] }, "provider_order");
});

test("Engine says the native backend runs with Core in this preview", async () => {
  await assert.rejects(
    Engine.open({ ...BASE, io: "rust", crypto: { backend: "native" } }),
    (e) => e instanceof PqcaError && e.reason === "invalid_config" && e.message.includes("runs with Core (io native)"),
  );
});

test("keys released while a file is sealing still finish it correctly, as in the core", () => {
  const native = new Core(withCrypto({ backend: "native" }));
  const { encryption, authentication } = keySet("HMAC-SHA256");
  const id = native.importFieldKeys(encryption, authentication);
  const fileId = crypto.randomUUID();
  const start = native.callSync("seal_file_start", { keys_id: id, file_id: fileId, chunk_size: 64 });
  assert.equal(native.releaseKeys(id), true);
  const bytes = crypto.randomBytes(40);
  const chunk = native.callSync("seal_file_chunk", { file_state_id: start.file_state_id, plaintext_b64: b64(bytes), is_final: true }).ciphertext_b64;
  const suffix = Buffer.from(native.callSync("seal_file_finish", { file_state_id: start.file_state_id }).suffix_b64, "base64");
  const footer = b64(suffix.subarray(0, suffix.length - 8));
  const rid = reference.importFieldKeys(encryption, authentication);
  const opened = reference.callSync("open_file_start", { keys_id: rid, prefix_b64: start.prefix_b64, footer_b64: footer, file_id: fileId });
  const back = reference.callSync("open_file_chunk", { file_state_id: opened.file_state_id, index: 0, ciphertext_b64: chunk }).plaintext_b64;
  assert.equal(back, b64(bytes));
  // Without a file in progress, a released set is gone.
  const again = native.importFieldKeys(encryption, authentication);
  native.releaseKeys(again);
  assert.throws(() => native.protectField(again, "t", "c", PK, "x"), (e) => e.reason === "key_not_found");
});

test("one startup line on standard error when the native backend serves anything, none by default", () => {
  const script = (backend) => `
    import { Core } from ${JSON.stringify(new URL("../src/index.js", import.meta.url).href)};
    const cfg = ${JSON.stringify(BASE)};
    new Core({ ...cfg, crypto: { backend: ${JSON.stringify(backend)} } });
    new Core({ ...cfg, crypto: { backend: ${JSON.stringify(backend)} } });`;
  const run = (backend) =>
    spawnSync(process.execPath, ["--input-type=module", "-e", script(backend)], { encoding: "utf8", env: process.env });
  const native = run("native");
  assert.equal(native.status, 0, native.stderr);
  const lines = native.stderr.split("\n").filter((l) => l.startsWith("pqc-agility: native backend (preview): "));
  assert.equal(lines.length, 1, native.stderr);
  assert.match(lines[0], /^pqc-agility: native backend \(preview\): \d+ algorithms run in node:crypto \(OpenSSL /);
  const core = run("core");
  assert.equal(core.status, 0, core.stderr);
  assert.equal(core.stderr, "");
});

test("keys are made by the Rust core whatever the map says, and a value of the wrong type is refused", () => {
  using native = new Core(withCrypto({ backend: "native" }));
  assert.equal(native.backends().KMAC256, "none");
  assert.equal(native.generateKey("KMAC256")[0].length, 32);
  assert.throws(() => native.protectField("k", "t", "c", PK, { not: "bytes" }), { name: "PqcaError", reason: "invalid_request" });
});
