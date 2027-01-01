// The sans-I/O core: keys resolved by the application, no database.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, open, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import { Core, PqcaError } from "../src/index.js";
import { CORE, b64, fieldKeys, uuid7 } from "./helpers.js";

test("operations are reported and others refused", () => {
  using core = new Core(CORE);
  const r = core.callSync("operations", {});
  assert.ok(r.operations.includes("protect_field"));
  assert.match(r.abi, /^\d+\.\d+$/);
});

test("fields, blind indexes, log fields and releasing keys", () => {
  using core = new Core(CORE);
  const [enc, auth] = fieldKeys();
  const bi = [{ binding: enc.binding, status: "active", algorithm: "HMAC-SHA256", key_b64: b64(randomBytes(32)) }];
  const keys = core.importFieldKeys(enc, auth, bi);
  const row = [uuid7()];
  const v = core.protectField(keys, "patients", "mrn", row, "MRN-0001", { normalizedForIndex: "mrn-0001" });
  assert.deepEqual(core.openField(keys, "patients", "mrn", row, v), Buffer.from("MRN-0001"));
  assert.deepEqual(core.blindIndexes(keys, "patients", "mrn", "mrn-0001"), [Buffer.from(v.blind_index_b64, "base64")]);
  assert.throws(() => core.openField(keys, "patients", "mrn", [uuid7()], v), (e) => e.reason === "mac_invalid");
  const logId = uuid7();
  const lv = core.protectLogField(keys, "api", "email", logId, Buffer.from("a@b.example"));
  assert.deepEqual(core.openLogField(keys, "api", "email", logId, lv), Buffer.from("a@b.example"));
  assert.equal(core.releaseKeys(keys), true);
  assert.throws(() => core.openField(keys, "patients", "mrn", row, v), (e) => e.reason === "key_not_found");
});

test("provider form: KEM, signatures, MAC, digest, random", () => {
  using core = new Core({ config_version: 1, profile: "development" });
  let [sk, pk] = core.generateKey("X25519MLKEM768");
  const [ct, ss] = core.kemEncapsulate("X25519MLKEM768", pk);
  assert.deepEqual(core.kemDecapsulate("X25519MLKEM768", sk, ct), ss);
  assert.equal(ss.length, 64);
  [sk, pk] = core.generateKey("MLDSA65-Ed25519-SHA512");
  const sig = core.sign("MLDSA65-Ed25519-SHA512", sk, Buffer.from("message"));
  assert.equal(core.verify("MLDSA65-Ed25519-SHA512", pk, Buffer.from("message"), sig), true);
  assert.equal(core.verify("MLDSA65-Ed25519-SHA512", pk, Buffer.from("other"), sig), false);
  assert.equal(core.mac("HMAC-SHA512", randomBytes(64), Buffer.from("d")).length, 64);
  assert.equal(core.digest("SHA-256", Buffer.from("abc")).toString("hex").slice(0, 8), "ba7816bf");
  assert.equal(core.randomBytes(16).length, 16);
  assert.throws(() => core.generateKey("Ed25519"), (e) => e.reason === "algorithm_not_served");
});

test("wire envelopes and Mode C subject fields", () => {
  using core = new Core({ config_version: 1, profile: "development" });
  const [sender, receiver] = [uuid7(), uuid7()];
  const [dsSk, dsPk] = core.generateKey("ML-DSA-65");
  const [kemSk, kemPk] = core.generateKey("ML-KEM-768");
  const sb = { org_id: sender, key_label: "pay-sign", key_version: 1 };
  const rb = { org_id: receiver, key_label: "pay-in", key_version: 1 };
  const recipient = (priv) => ({
    binding: rb, status: "active", cipher: "AES-256-CTR", mode: "kem", algorithm: "ML-KEM-768",
    public_key_b64: b64(kemPk), ...(priv ? { private_key_b64: b64(kemSk) } : {}),
  });
  const signer = (secret) => ({
    binding: sb, status: "active", algorithm: "ML-DSA-65", public_key_b64: b64(dsPk),
    ...(secret ? { secret_b64: b64(dsSk) } : {}),
  });
  const out = core.importWireKeys(signer(true), recipient(false));
  const inn = core.importWireKeys(signer(false), recipient(true));
  const now = Date.now() * 1000; // microseconds
  const header = {
    channel: "b2b", sender_org_id: sender, receiver_org_id: receiver, signer_key_label: "pay-sign",
    signer_key_version: 1, recipient_key_label: "pay-in", recipient_key_version: 1, message_id: uuid7(),
    endpoint: "POST /v1/payments", sent_datetime_epoch: now,
  };
  const payload = Buffer.from(JSON.stringify({ amount: "10.00" }));
  const env = core.sealWire(out, header, payload);
  assert.equal(core.parseWire(env).signer_key_label, "pay-sign");
  const opened = core.openWire(inn, env, receiver, "b2b", now, 300, { endpoint: "POST /v1/payments" });
  assert.deepEqual(opened.payload, payload);
  assert.throws(() => core.openWire(inn, env, receiver, "b2b", now, 300, { messageIdSeen: true }), (e) => e.reason === "replay_detected");

  const [enc, auth] = fieldKeys("records");
  const purpose = core.importFieldKeys(enc, auth);
  const [subjectKey] = core.generateKey("AES-256-CTR");
  const [row, ds, skId] = [[uuid7()], uuid7(), uuid7()];
  const v = core.protectSubjectField(purpose, "records", "diagnosis", row, ds, skId, subjectKey, "flu");
  let vid = core.verifySubjectField(purpose, "records", "diagnosis", row, ds, skId, v);
  assert.deepEqual(core.decryptSubjectField(vid, subjectKey), Buffer.from("flu"));
  assert.throws(() => core.decryptSubjectField(vid, subjectKey), (e) => e.reason === "not_verified");
  const [otherKey] = core.generateKey("AES-256-CTR");
  vid = core.verifySubjectField(purpose, "records", "diagnosis", row, ds, skId, v);
  assert.throws(() => core.decryptSubjectField(vid, otherKey), (e) => e.reason === "subject_key_mismatch");
});

async function withDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), "pqca-node-"));
  try {
    await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("files: sealed from a stream, opened from a file, changes refused", async () => {
  using core = new Core(CORE);
  const keys = core.importFieldKeys(...fieldKeys("docs"));
  await withDir(async (dir) => {
    for (const size of [0, 15, 4096, 4096 * 3 + 7]) {
      const data = randomBytes(size);
      const sealedPath = join(dir, `s${size}`);
      {
        await using dst = await open(sealedPath, "w");
        const info = await core.sealFile(keys, uuid7(), Readable.from([data.subarray(0, 100), data.subarray(100)]), dst, { chunkSize: 4096 });
        assert.equal(Number(info.plaintext_length), size);
      }
      const outPath = join(dir, `o${size}`);
      {
        await using src = await open(sealedPath, "r");
        await using dst = await open(outPath, "w");
        assert.equal(await core.openFile(keys, src, dst), size);
      }
      assert.deepEqual(await readFile(outPath), data);
    }
    const obj = await readFile(join(dir, `s${4096 * 3 + 7}`));
    obj[200] ^= 1;
    await writeFile(join(dir, "bad"), obj);
    await using src = await open(join(dir, "bad"), "r");
    const chunks = [];
    const sink = { write: (b) => chunks.push(Buffer.from(b)) };
    await assert.rejects(core.openFile(keys, src, sink), PqcaError);
  });
});

test("files: ranges, and whole_file or progressive opening", async () => {
  using core = new Core(CORE);
  const keys = core.importFieldKeys(...fieldKeys("docs"));
  await withDir(async (dir) => {
    const data = randomBytes(4096 * 3 + 7);
    const id = uuid7();
    const sealedPath = join(dir, "s");
    {
      await using dst = await open(sealedPath, "w");
      const info = await core.sealFile(keys, id, Readable.from([data]), dst, { chunkSize: 4096 });
      assert.equal(Number(info.object_length), (await readFile(sealedPath)).length);
    }
    const collect = () => {
      const parts = [];
      return { parts, sink: { write: (b) => parts.push(Buffer.from(b)) } };
    };
    for (const [offset, length] of [[0, 1], [4090, 20], [4096, 4096], [0, data.length], [data.length - 3, 3]]) {
      await using src = await open(sealedPath, "r");
      const { parts, sink } = collect();
      assert.equal(await core.openFileRange(keys, src, offset, length, sink, { fileId: id }), length);
      assert.deepEqual(Buffer.concat(parts), data.subarray(offset, offset + length));
    }
    for (const [offset, length] of [[data.length, 1], [5, 0]]) {
      await using src = await open(sealedPath, "r");
      await assert.rejects(core.openFileRange(keys, src, offset, length, collect().sink), (e) => e.reason === "invalid_input");
    }
    for (const mode of ["whole_file", "progressive"]) {
      await using src = await open(sealedPath, "r");
      const { parts, sink } = collect();
      assert.equal(await core.openFile(keys, src, sink, { fileId: id, mode }), data.length);
      assert.deepEqual(Buffer.concat(parts), data);
    }
    // A changed third chunk: whole_file writes nothing; progressive has written the first two.
    const obj = await readFile(sealedPath);
    obj[obj.length - 2000] ^= 1;
    await writeFile(join(dir, "changed"), obj);
    for (const [mode, written] of [["whole_file", 0], ["progressive", 8192]]) {
      await using src = await open(join(dir, "changed"), "r");
      const { parts, sink } = collect();
      await assert.rejects(core.openFile(keys, src, sink, { mode }), PqcaError);
      assert.equal(Buffer.concat(parts).length, written, mode);
    }
    await using src = await open(sealedPath, "r");
    await assert.rejects(core.openFile(keys, src, collect().sink, { mode: "later" }), (e) => e.reason === "invalid_request");
  });
});

test("files: with fileId, only that file opens; another valid file writes nothing", async () => {
  using core = new Core(CORE);
  const keys = core.importFieldKeys(...fieldKeys("docs"));
  await withDir(async (dir) => {
    const ids = [uuid7(), uuid7()];
    for (const [i, id] of ids.entries()) {
      await using dst = await open(join(dir, `f${i}`), "w");
      await core.sealFile(keys, id, Readable.from([randomBytes(5000 + i)]), dst, { chunkSize: 4096 });
    }
    {
      await using src = await open(join(dir, "f0"), "r");
      const written = [];
      assert.equal(await core.openFile(keys, src, { write: (b) => written.push(b) }, { fileId: ids[0] }), 5000);
    }
    await using src = await open(join(dir, "f1"), "r");
    const written = [];
    await assert.rejects(
      core.openFile(keys, src, { write: (b) => written.push(b) }, { fileId: ids[0] }),
      (e) => e instanceof PqcaError && e.reason === "context_mismatch",
    );
    assert.equal(written.length, 0);
    // The id in place of the options, or not a string, is refused rather than ignored.
    for (const bad of [ids[0], { fileId: 7 }, null]) {
      await assert.rejects(
        core.openFile(keys, src, { write: (b) => written.push(b) }, bad),
        (e) => e instanceof PqcaError && e.reason === "invalid_request",
      );
    }
    assert.equal(written.length, 0);
  });
});

test("files: short and inconsistent objects are refused before anything is written", async () => {
  using core = new Core(CORE);
  const keys = core.importFieldKeys(...fieldKeys("docs"));
  await withDir(async (dir) => {
    const sealedPath = join(dir, "good");
    {
      await using dst = await open(sealedPath, "w");
      await core.sealFile(keys, uuid7(), Readable.from([randomBytes(5000)]), dst, { chunkSize: 4096 });
    }
    const good = await readFile(sealedPath);
    const cases = [Buffer.alloc(0), good.subarray(0, 7), good.subarray(0, 15)];
    for (const flen of [BigInt(good.length - 8), BigInt(good.length), BigInt(good.length + 100), 2n ** 63n - 1n, 2n ** 64n - 1n]) {
      const tail = Buffer.alloc(8);
      tail.writeBigUInt64BE(flen);
      cases.push(Buffer.concat([good.subarray(0, -8), tail]));
    }
    cases.push(Buffer.concat([good.subarray(0, good.length >> 1), good.subarray(-8)]));
    for (const [i, obj] of cases.entries()) {
      const p = join(dir, `c${i}`);
      await writeFile(p, obj);
      await using src = await open(p, "r");
      const written = [];
      await assert.rejects(
        core.openFile(keys, src, { write: (b) => written.push(b) }),
        (e) => e instanceof PqcaError && ["invalid_request", "value_malformed", "size_limit_exceeded"].includes(e.reason),
      );
      assert.equal(Buffer.concat(written).length, 0);
    }
  });
});
