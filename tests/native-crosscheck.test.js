// Cross-checks both ways between the native backend and the Rust core, with real randomness:
// what one side protects, seals or signs, the other opens or verifies, for every kind of key the
// native backend serves. The reference vectors check the bytes with recorded randomness; these
// check that fresh values interoperate.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";
import { Core } from "../src/index.js";
import { NativeCore } from "../src/native/core.js";

const CONFIG = { config_version: 1, io: "native", profile: "development" };
const rust = new Core(CONFIG);
const native = new NativeCore();

const SIDES = {
  rust: (op, req) => rust.callSync(op, req),
  native: (op, req) => JSON.parse(native.call(op, JSON.stringify(req))),
};
const PAIRS = [
  ["native", "rust"],
  ["rust", "native"],
];

const b64 = (b) => Buffer.from(b).toString("base64");
const random = (n) => b64(crypto.randomBytes(n));
const ORG = "0190f1a2-0000-7000-8000-00000000000a";
const PARTNER = "0190f1a2-0000-7000-8000-00000000000b";
const binding = (org = ORG, key_label = "crosscheck") => ({ org_id: org, key_label, key_version: 1 });

// Keys made once by the Rust core, then imported by both sides.
const generated = new Map();
function keyPair(algorithm) {
  if (!generated.has(algorithm)) generated.set(algorithm, SIDES.rust("generate_key", { algorithm }));
  return generated.get(algorithm);
}

function authentication(algorithm, b = binding()) {
  if (algorithm.startsWith("HMAC-")) return { binding: b, status: "active", algorithm, secret_b64: random(64) };
  const k = keyPair(algorithm);
  return { binding: b, status: "active", algorithm, secret_b64: k.secret_b64, public_key_b64: k.public_key_b64 };
}

function encryption(kem, b = binding()) {
  if (!kem) return { binding: b, status: "active", cipher: "AES-256-CTR", mode: "symmetric", key_b64: random(32) };
  const k = keyPair(kem);
  return { binding: b, status: "active", cipher: "AES-256-CTR", mode: "kem", algorithm: kem, public_key_b64: k.public_key_b64, private_key_b64: k.secret_b64 };
}

// Mode A with a MAC and with each post-quantum signature; Mode B with each KEM.
const KEY_SETS = [
  [null, "HMAC-SHA512"],
  [null, "ML-DSA-65"],
  [null, "ML-DSA-87"],
  [null, "SLH-DSA-SHA2-192s"],
  [null, "MLDSA65-Ed25519-SHA512"],
  [null, "MLDSA87-ECDSA-P384-SHA512"],
  [null, "MLDSA87-Ed448-SHAKE256"],
  ["ML-KEM-768", "HMAC-SHA256"],
  ["ML-KEM-1024", "ML-DSA-87"],
  ["X25519MLKEM768", "MLDSA65-Ed25519-SHA512"],
];

/** The same key set imported on both sides: `{ rust, native }` keys ids. */
function importBoth(request) {
  return Object.fromEntries(Object.entries(SIDES).map(([name, call]) => [name, call("import_field_keys", request).keys_id]));
}

const FIELD = { table: "patients", column: "mrn", record_pk: ["0190f1a2-0000-7000-8000-000000000001"] };

for (const [kem, auth] of KEY_SETS) {
  test(`cross-check, fields, logs and files: ${kem ?? "AES-256-CTR"} with ${auth}`, () => {
    const ids = importBoth({
      encryption: encryption(kem),
      authentication: authentication(auth),
      blind_index: [{ binding: binding(), status: "active", algorithm: "HMAC-SHA256", key_b64: random(32) }],
    });
    for (const [from, to] of PAIRS) {
      const plaintext = random(37);
      const value = SIDES[from]("protect_field", { keys_id: ids[from], ...FIELD, plaintext_b64: plaintext, normalized_for_index: "mrn-0001" });
      assert.equal(SIDES[to]("open_field", { keys_id: ids[to], ...FIELD, value }).plaintext_b64, plaintext, `${from} → ${to}`);
      const indexes = SIDES[to]("blind_indexes", { keys_id: ids[to], table: FIELD.table, column: FIELD.column, normalized: "mrn-0001" });
      assert.deepEqual(indexes.blind_indexes_b64, [value.blind_index_b64]);

      const log = { log_stream: "audit", field_name: "email", log_event_id: "0190f1a2-0000-7000-8000-000000000002" };
      const logged = SIDES[from]("protect_log_field", { keys_id: ids[from], ...log, plaintext_b64: plaintext });
      assert.equal(SIDES[to]("open_log_field", { keys_id: ids[to], ...log, value: logged }).plaintext_b64, plaintext);

      if (!kem) {
        const subject = { data_subject_id: "0190f1a2-0000-7000-8000-000000000003", subject_key_id: "0190f1a2-0000-7000-8000-000000000004" };
        const subjectKey = random(32);
        const sealed = SIDES[from]("protect_subject_field", { keys_id: ids[from], ...FIELD, ...subject, subject_key_b64: subjectKey, plaintext_b64: plaintext });
        const v = SIDES[to]("verify_subject_field", { keys_id: ids[to], ...FIELD, ...subject, value: sealed });
        assert.equal(v.committed, true);
        assert.equal(SIDES[to]("decrypt_subject_field", { verified_id: v.verified_id, subject_key_b64: subjectKey }).plaintext_b64, plaintext);
      }

      // A file of three chunks, opened chunk by chunk and verified as a stream.
      const fileId = crypto.randomUUID();
      const bytes = crypto.randomBytes(150);
      const start = SIDES[from]("seal_file_start", { keys_id: ids[from], file_id: fileId, chunk_size: 64 });
      const chunks = [0, 64, 128].map((at, i) =>
        SIDES[from]("seal_file_chunk", { file_state_id: start.file_state_id, plaintext_b64: b64(bytes.subarray(at, at + 64)), is_final: i === 2 }).ciphertext_b64,
      );
      const suffix = Buffer.from(SIDES[from]("seal_file_finish", { file_state_id: start.file_state_id }).suffix_b64, "base64");
      const footer = b64(suffix.subarray(0, suffix.length - 8));
      const opened = SIDES[to]("open_file_start", { keys_id: ids[to], prefix_b64: start.prefix_b64, footer_b64: footer, file_id: fileId });
      const back = chunks.map((c, i) => Buffer.from(SIDES[to]("open_file_chunk", { file_state_id: opened.file_state_id, index: i, ciphertext_b64: c }).plaintext_b64, "base64"));
      assert.deepEqual(Buffer.concat(back), bytes);
      const v = SIDES[to]("verify_file_start", { keys_id: ids[to], prefix_b64: start.prefix_b64 });
      chunks.forEach((c, i) => SIDES[to]("verify_file_chunk", { file_state_id: v.file_state_id, ciphertext_b64: c, is_final: i === 2 }));
      assert.equal(SIDES[to]("verify_file_finish", { file_state_id: v.file_state_id, footer_b64: footer }).valid, true);
    }
  });
}

test("cross-check, wire envelopes both ways", () => {
  for (const [kem, auth] of [[null, "HMAC-SHA384"], ["ML-KEM-768", "ML-DSA-65"], ["X25519MLKEM768", "MLDSA87-ECDSA-P384-SHA512"]]) {
    const request = {
      signer: authentication(auth, binding(ORG, "signer")),
      recipient: encryption(kem, binding(PARTNER, "recipient")),
    };
    const ids = Object.fromEntries(Object.entries(SIDES).map(([name, call]) => [name, call("import_wire_keys", request).keys_id]));
    for (const [from, to] of PAIRS) {
      const now = BigInt(Date.now()) * 1000n;
      const header = {
        channel: "b2b",
        sender_org_id: ORG,
        receiver_org_id: PARTNER,
        signer_key_label: "signer",
        signer_key_version: 1,
        recipient_key_label: "recipient",
        recipient_key_version: 1,
        message_id: crypto.randomUUID(),
        endpoint: "POST /orders",
        sent_datetime_epoch: now.toString(),
      };
      const payload = random(300);
      const { envelope } = SIDES[from]("seal_wire", { keys_id: ids[from], header, payload_b64: payload });
      const opened = SIDES[to]("open_wire", {
        keys_id: ids[to],
        envelope,
        receiver_org_id: PARTNER,
        channel: "b2b",
        now_datetime_epoch: now.toString(),
        window_seconds: 300,
        endpoint: "POST /orders",
      });
      assert.equal(opened.payload_b64, payload, `${kem ?? "AES-256-CTR"} with ${auth}: ${from} → ${to}`);
      assert.deepEqual(SIDES[to]("parse_wire", { envelope }).header, SIDES[from]("parse_wire", { envelope }).header);
    }
  }
});

test("cross-check, primitives both ways", () => {
  const message = random(100);
  for (const algorithm of ["ML-DSA-65", "ML-DSA-87", "MLDSA65-Ed25519-SHA512", "MLDSA87-ECDSA-P384-SHA512", "MLDSA87-Ed448-SHAKE256"]) {
    const k = keyPair(algorithm);
    for (const [from, to] of PAIRS) {
      const { signature_b64 } = SIDES[from]("sign", { algorithm, private_key_b64: k.secret_b64, message_b64: message });
      assert.equal(SIDES[to]("verify", { algorithm, public_key_b64: k.public_key_b64, message_b64: message, signature_b64 }).valid, true);
    }
  }
  for (const algorithm of ["ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768"]) {
    const k = keyPair(algorithm);
    for (const [from, to] of PAIRS) {
      const e = SIDES[from]("kem_encapsulate", { algorithm, public_key_b64: k.public_key_b64 });
      const d = SIDES[to]("kem_decapsulate", { algorithm, private_key_b64: k.secret_b64, ciphertext_b64: e.ciphertext_b64 });
      assert.equal(d.shared_secret_b64, e.shared_secret_b64);
    }
  }
});
