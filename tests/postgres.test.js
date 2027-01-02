// Provisioning, the engine and erasure end to end against PostgreSQL, each under its own role.
import assert from "node:assert/strict";
import { mkdtemp, open, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { randomBytes } from "node:crypto";
import { Readable } from "node:stream";
import { Engine, Erasure, PqcaError, Provisioning } from "../src/index.js";
import { WITH_PG, actor, config, roleEnv, uuid7 } from "./helpers.js";

const skip = WITH_PG ? false : "PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set";

describe("with PostgreSQL", { skip }, () => {
  test("erasure event chain", async () => {
    roleEnv("PQCA_NODE_ERA", "pqca_erase", "erase-test-only");
    await using erasure = await Erasure.open(config("PQCA_NODE_ERA"));
    const since = Date.now() * 1000; // microseconds
    const subject = uuid7();
    await erasure.setRetention(subject, "node-chain", actor(), { until: "2030-01-01" });
    // Two holds on one subject: each has its own record; releasing one leaves the other.
    const h1 = await erasure.setLegalHold(subject, "Litigation hold LH-1", actor());
    const h2 = await erasure.setLegalHold(subject, "Regulator hold RH-1", actor());
    assert.notEqual(h1.legalHoldId, h2.legalHoldId);
    const refused = { name: "PqcaError", reason: "invalid_request" };
    // A missing hold id or label (a misspelt property read gives undefined) is refused, never read
    // as "all"; so is a call in the beta.13 order (actor where the hold id goes).
    await assert.rejects(erasure.releaseLegalHold(subject, h1.legalHoldID, actor()), refused);
    await assert.rejects(erasure.releaseLegalHold(subject, null, actor()), refused);
    await assert.rejects(erasure.releaseLegalHold(subject, "", actor()), refused);
    await assert.rejects(erasure.releaseLegalHold(subject, actor(), { orgId: undefined }), refused);
    await assert.rejects(erasure.requestErasure(subject, undefined, "DSR-U", "2026-12-30", actor()), refused);
    await assert.rejects(erasure.requestErasure(subject, "DSR-U", "2026-12-30", actor()), refused);
    // Options: only a plain object with known names and values of the right type.
    await assert.rejects(erasure.releaseLegalHold(subject, h1.legalHoldId, actor(), { legalHoldId: h1.legalHoldId }), refused);
    await assert.rejects(erasure.releaseAllLegalHolds(subject, actor(), h1.legalHoldId), refused);
    // An "all" method with an extra argument (a label or hold id meant to narrow it) is refused.
    await assert.rejects(erasure.releaseAllLegalHolds(subject, actor(), {}, h1.legalHoldId), refused);
    await assert.rejects(erasure.requestErasureAllLabels(subject, "DSR-U", "2026-12-30", actor(), {}, "x"), refused);
    await assert.rejects(erasure.releaseAllLegalHolds(subject, actor(), new Map([["orgId", "x"]])), refused);
    await assert.rejects(erasure.setLegalHold(subject, "Hold", actor(), { orgId: 7 }), refused);
    assert.deepEqual(await erasure.releaseLegalHold(subject, h1.legalHoldId, actor()), {
      holdsReleased: 1,
      keys: 0,
    });
    assert.equal((await erasure.releaseAllLegalHolds(subject, actor())).holdsReleased, 1);
    const report = await erasure.verifyEventChain();
    assert.ok(report.events >= 5, JSON.stringify(report));
    assert.equal(report.unchainedBeforeUpgrade, 0);
    assert.match(report.lastRowHash, /^[0-9a-f]{64}$/);
    assert.ok(report.lastErasureEventId);
    // A report kept from an earlier verification is checked against the chain.
    assert.deepEqual(await erasure.verifyEventChainWith(report), report);
    await assert.rejects(erasure.verifyEventChainWith({ ...report, events: report.events + 1 }), { name: "PqcaError" });
    await assert.rejects(erasure.verifyEventChainWith({ events: "7", lastRowHash: report.lastRowHash }), refused);
    // A missing earlier report is refused, never read as "no earlier report"; so is a report
    // passed to the method without one.
    await assert.rejects(erasure.verifyEventChainWith(undefined), refused);
    await assert.rejects(erasure.verifyEventChainWith(null), refused);
    await assert.rejects(erasure.verifyEventChain(report), refused);
    // Replay checks the chain first; the counts cover the whole database.
    const replay = await erasure.replayErasureEvents(since, actor());
    assert.deepEqual(Object.keys(replay), ["keysDeleted", "holdChanges"]);
    // A time in milliseconds (as before 0.2.0), or in the future, is refused.
    for (const bad of [Math.floor(since / 1000), since + 3_600_000_000]) {
      await assert.rejects(erasure.replayErasureEvents(bad, actor()), refused);
    }
    // A retention rule of one label needs the label; the subject-wide rule has its own method.
    await assert.rejects(erasure.releaseRetention(subject, undefined, "node-chain", actor()), refused);
    await assert.rejects(erasure.releaseRetention(subject, "node-chain", actor(), { keyLabel: "x" }), refused);
    assert.equal(await erasure.releaseRetention(subject, "node-none", "node-chain", actor()), 0);
    await assert.rejects(erasure.releaseSubjectRetention(subject, "node-chain", actor(), {}, "node-none"), refused);
    assert.equal(await erasure.releaseSubjectRetention(subject, "node-chain", actor()), 1);
  });

  test("provision, protect, search, open", async () => {
    roleEnv("PQCA_NODE_POL", "pqca_pol", "pol-test-only");
    roleEnv("PQCA_NODE_PROV", "pqca_prov", "prov-test-only");
    roleEnv("PQCA_NODE_RT", "pqca_rt", "rt-test-only");
    const [org, service] = [uuid7(), `node-${uuid7().slice(24)}`];

    {
      await using admin = await Provisioning.open(config("PQCA_NODE_POL"));
      await admin.assignProfile("NIST_FIPS", "2026-01-01", actor(), { orgId: org });
    }
    let key;
    {
      await using prov = await Provisioning.open(config("PQCA_NODE_PROV"));
      const b = await prov.addKeyVersion("node-contact", actor(), { orgId: org, dsAlgorithm: "ML-DSA-65", blindIndexAlgorithm: "HMAC-SHA512" });
      assert.deepEqual([b.org_id, b.key_label, b.key_version], [org, "node-contact", 1]);
      await assert.rejects(
        prov.addKeyVersion("node-weak", actor(), { orgId: org, dsAlgorithm: "SLH-DSA-SHA2-128s" }),
        (e) => e.reason === "policy_refused",
      );
      await prov.upsertFieldPolicy(actor(), {
        service_name: service, table_name: "customers", column_name: "email", classification: "sensitive_searchable",
        key_label: "node-contact", blind_index_mode: "standalone", normalization_rule: "nfc_trim_lower",
      });
      assert.ok((await prov.verifyAuditChain()) >= 2);
      key = await prov.generateCheckpointKey();
      assert.ok(key.signer_key_id.startsWith("sha256:"));
      const bom = await prov.exportCbom();
      assert.deepEqual([bom.bomFormat, bom.specVersion], ["CycloneDX", "1.6"]);
      assert.ok(bom.components.map((c) => c.name).includes("node-contact v1 (encryption)"));
      assert.ok(!JSON.stringify(bom).includes(org));
      assert.ok(JSON.stringify(await prov.exportCbom({ includeTenants: true })).includes(org));
    }

    // Signed checkpoints, by the policy administration role only.
    const dir = await mkdtemp(join(tmpdir(), "pqca-node-"));
    try {
      const path = join(dir, "checkpoint-key.json");
      await writeFile(path, key.key_file, { mode: 0o600 });
      const signed = { signer: { kind: "key_file", path }, trusted_keys: { [key.signer_key_id]: key.public_key_b64 } };
      {
        await using admin = await Provisioning.open(config("PQCA_NODE_POL", { audit_checkpoints: signed }));
        const cp = await admin.writeCheckpoint();
        assert.equal(cp.signer_key_id, key.signer_key_id);
        assert.ok((await admin.checkpoints()).some((c) => JSON.stringify(c) === JSON.stringify(cp)));
        assert.ok((await admin.verifyAuditChainWith([cp])) >= 2);
        // The whole report: what the checkpoints covered, and the stored ones without a copy.
        const others = (await admin.checkpoints()).map((c) => c.checkpoint_id).filter((id) => id !== cp.checkpoint_id);
        const audit = await admin.verifyAuditChainReport([cp], { minCheckpoints: 1 });
        assert.deepEqual(audit, {
          events: audit.events, checkpointsChecked: 1, checkpointCoveredEvents: cp.event_count,
          checkpointsSkipped: [], storedNotInCopies: others,
        });
        assert.ok(audit.events >= cp.event_count);
        assert.equal(typeof cp.event_count, "number"); // integers in the JSON form (0.2.0)
        assert.ok(cp.last_event_id);
        const forged = { ...cp, event_count: cp.event_count + 1 };
        await assert.rejects(admin.verifyAuditChainWith([forged]), PqcaError);
        // The coverage rule: the checkpoint covers its events, not more.
        assert.ok((await admin.verifyAuditChainWith([cp], { minCheckpoints: 1, minCoveredEvents: cp.event_count })) >= 2);
        await assert.rejects(admin.verifyAuditChainWith([cp], { minCheckpoints: 2 }), { name: "PqcaError", reason: "store_data_invalid" });
        await assert.rejects(admin.verifyAuditChainWith([cp], { minCoveredEvents: cp.event_count + 1 }), { name: "PqcaError", reason: "store_data_invalid" });
        await assert.rejects(admin.verifyAuditChainWith([cp], { minCheckpoints: -1 }), { name: "PqcaError", reason: "invalid_request" });
        // The field name before 0.2.0 is refused.
        const { last_event_id: last, ...rest } = cp;
        await assert.rejects(admin.verifyAuditChainWith([{ ...rest, last_audit_event_id: last }]), { name: "PqcaError", reason: "invalid_request" });
      }
      {
        await using prov = await Provisioning.open(config("PQCA_NODE_PROV", { audit_checkpoints: signed }));
        await assert.rejects(prov.writeCheckpoint(), PqcaError);
      }
      // The same signer serves the erasure event chain, under the erasure operator's role.
      {
        roleEnv("PQCA_NODE_ERA", "pqca_erase", "erase-test-only");
        await using erasure = await Erasure.open(config("PQCA_NODE_ERA", { audit_checkpoints: signed }));
        const report = await erasure.verifyEventChain();
        const cp = await erasure.writeErasureCheckpoint();
        assert.equal(cp.chain_name, "data_subject_erasure_events");
        assert.equal(cp.event_count, report.events);
        assert.ok((await erasure.erasureCheckpoints()).some((c) => JSON.stringify(c) === JSON.stringify(cp)));
        // Stored checkpoints too: those of other runs in a shared database are under keys not
        // trusted here, and are refused.
        const stored = await erasure.erasureCheckpoints();
        const covered = { checkpointCoveredEvents: report.events, checkpointsSkipped: [] };
        if (stored.every((c) => c.signer_key_id === key.signer_key_id)) {
          const checked = await erasure.verifyEventChainWithCheckpoints([cp], { includeStored: true, previous: report });
          // The kept copy and its row are one checkpoint.
          assert.deepEqual(checked, { ...report, ...covered, checkpointsChecked: stored.length });
        } else {
          await assert.rejects(erasure.verifyEventChainWithCheckpoints([cp], { includeStored: true }), PqcaError);
        }
        // Copies without the stored rows: the report names the stored checkpoints not among them.
        const missing = stored.map((c) => c.checkpoint_id).filter((id) => id !== cp.checkpoint_id);
        assert.deepEqual(
          await erasure.verifyEventChainWithCheckpoints([cp], { previous: report }),
          { ...report, ...covered, checkpointsChecked: 1, storedNotInCopies: missing },
        );
        await assert.rejects(erasure.verifyEventChainWithCheckpoints([cp], { minCheckpoints: 2 }), { name: "PqcaError", reason: "store_data_invalid" });
        await assert.rejects(erasure.verifyEventChainWithCheckpoints([cp], { minCoveredEvents: 1.5 }), { name: "PqcaError", reason: "invalid_request" });
        // The replay checks the chain against the checkpoints first, with the same rule.
        const since = Date.now() * 1000 - 60_000_000; // microseconds, a minute ago
        const replayed = await erasure.replayErasureEvents(since, actor(), { checkpoints: [cp], includeStored: false, minCheckpoints: 1 });
        assert.deepEqual(Object.keys(replayed), ["keysDeleted", "holdChanges"]);
        await assert.rejects(
          erasure.replayErasureEvents(since, actor(), { checkpoints: [cp], includeStored: false, minCheckpoints: 2 }),
          { name: "PqcaError", reason: "store_data_invalid" },
        );
        await assert.rejects(erasure.replayErasureEvents(since, actor(), { checkpoint: [cp] }), { name: "PqcaError", reason: "invalid_request" });
        const past = { ...cp, event_count: report.events + 1 };
        await assert.rejects(erasure.verifyEventChainWithCheckpoints([past]), PqcaError);
        const refused = { name: "PqcaError", reason: "invalid_request" };
        await assert.rejects(erasure.verifyEventChainWithCheckpoints(cp), refused);
        await assert.rejects(erasure.verifyEventChainWithCheckpoints([cp], { previous: null }), refused);
        await assert.rejects(erasure.verifyEventChainWithCheckpoints([cp], { include_stored: true }), refused);
        // No checkpoint to check is refused, never passed as checked.
        await assert.rejects(erasure.verifyEventChainWithCheckpoints([]), refused);
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }

    const engine = await Engine.open(config("PQCA_NODE_RT", { required: ["AES-256-CTR", "ML-DSA-65", "HMAC-SHA512"], service_name: service }));
    // The engine runs everything in the core in this preview, and names the core's providers.
    assert.ok(Object.values(engine.backends()).every((b) => b === "core" || b === "none"));
    assert.equal(engine.backends()["ML-DSA-65"], "core");
    assert.ok(Object.keys(engine.providers()).every((a) => engine.backends()[a] === "core"));
    const row = uuid7();
    const stored = await engine.protectField("customers", "email", [row], "Alice@Example.com", { orgId: org });
    assert.equal(stored.key_label, "node-contact");
    assert.ok(stored.blind_index);
    const q = await engine.blindIndexQuery("customers", "email", "  ALICE@example.COM ", { orgId: org });
    assert.ok(q.includes(stored.blind_index));
    assert.deepEqual(await engine.openField("customers", "email", [row], stored), Buffer.from("Alice@Example.com"));
    await assert.rejects(
      engine.countSubjectValues({ kind: "sidecar", table: "crypto_envelopes" }, "customers", "email", { orgId: org }),
      (e) => e.reason === "policy_not_supported",
    );
    await assert.rejects(engine.openField("customers", "email", [uuid7()], stored), PqcaError);
    const sig = stored.signature;
    const tampered = { ...stored, signature: sig.slice(0, -2) + (sig.endsWith("AA") ? "BB" : "AA") };
    await assert.rejects(engine.openField("customers", "email", [row], tampered), (e) => !e.message.includes("Alice"));
    await assert.rejects(engine.call("no_such_operation", {}), (e) => e.reason === "unsupported");
    // Failures are counted for monitoring (an unknown operation is not an engine failure).
    const counts = await engine.securityCounts();
    assert.equal(counts.failures, 3);
    assert.deepEqual(counts.by_operation, { count_subject_values: 1, open_field: 2 });
    assert.equal(counts.by_reason.policy_not_supported, 1);
    // Cached keys dropped at once (one label, then all) reload on the next use.
    await engine.invalidateKeys({ keyLabel: "node-contact", orgId: org });
    await engine.invalidateKeys();
    assert.deepEqual(await engine.openField("customers", "email", [row], stored), Buffer.from("Alice@Example.com"));
    await assert.rejects(engine.invalidateKeys({ orgId: org }), (e) => e.reason === "invalid_request");

    // Files by key label: the engine resolves the keys and makes the file_id.
    const fdir = await mkdtemp(join(tmpdir(), "pqca-node-files-"));
    try {
      const document = randomBytes(3 * 4096 + 7);
      const sealedPath = join(fdir, "sealed");
      let info;
      {
        const dst = await open(sealedPath, "w");
        try {
          info = await engine.protectFile(Readable.from([document]), dst, "node-contact", { orgId: org, chunkSize: 4096 });
        } finally {
          await dst.close();
        }
      }
      assert.equal(Number(info.chunk_count), 4);
      assert.equal(Number(info.object_length), (await readFile(sealedPath)).length);
      const opened = async (fn) => {
        const src = await open(sealedPath, "r");
        const parts = [];
        try {
          const n = await fn(src, { write: (b) => parts.push(Buffer.from(b)) });
          return [n, Buffer.concat(parts)];
        } finally {
          await src.close();
        }
      };
      for (const mode of ["whole_file", "progressive"]) {
        const [n, bytes] = await opened((src, sink) => engine.openFile(src, sink, "node-contact", { mode, fileId: info.file_id }));
        assert.equal(n, document.length);
        assert.deepEqual(bytes, document);
      }
      const [n, bytes] = await opened((src, sink) => engine.openFileRange(src, 4090, 20, sink, "node-contact", { fileId: info.file_id }));
      assert.equal(n, 20);
      assert.deepEqual(bytes, document.subarray(4090, 4110));
      await assert.rejects(opened((src, sink) => engine.openFile(src, sink, "node-other")), (e) => e.reason === "binding_mismatch");
      await assert.rejects(
        opened((src, sink) => engine.openFile(src, sink, "node-contact", { fileId: uuid7() })),
        (e) => e.reason === "context_mismatch",
      );
    } finally {
      await rm(fdir, { recursive: true, force: true });
    }

    // Many calls at once share the handle, and the event loop keeps running meanwhile.
    const delay = monitorEventLoopDelay({ resolution: 10 });
    delay.enable();
    const n = 200;
    const values = await Promise.all(
      Array.from({ length: n }, async (_, i) => {
        const pk = [uuid7()];
        const v = await engine.protectField("customers", "email", pk, `u${i}@example.com`, { orgId: org });
        return (await engine.openField("customers", "email", pk, v)).toString();
      }),
    );
    delay.disable();
    assert.deepEqual(values.sort(), Array.from({ length: n }, (_, i) => `u${i}@example.com`).sort());
    // Event-loop delay stays far below one database round trip per call (the calls ran on worker threads).
    assert.ok(delay.max / 1e6 < 250, `event loop blocked for ${delay.max / 1e6} ms`);

    engine.close();
    await assert.rejects(engine.protectField("customers", "email", ["x"], "x"), (e) => e.reason === "closed");
  });

  test("transition actions: listed, moved by the policy role, refused for provisioning", async () => {
    roleEnv("PQCA_NODE_APOL", "pqca_pol", "pol-test-only");
    roleEnv("PQCA_NODE_APROV", "pqca_prov", "prov-test-only");
    const org = uuid7();
    await using admin = await Provisioning.open(config("PQCA_NODE_APOL"));
    await using prov = await Provisioning.open(config("PQCA_NODE_APROV"));
    // A new key version is checked against the tenant's profile, so the tenant needs one.
    await admin.assignProfile("NIST_FIPS", "2026-01-01", actor(), { orgId: org });
    await prov.addKeyVersion("node-pre-hybrid", actor(), { orgId: org });
    // The tenant then follows a profile that asks for hybrids: version 1 draws findings.
    await admin.assignProfile("EU_BSI_HYBRID", "2026-12-01", actor(), { orgId: org });
    const report = await admin.evaluatePolicy("2026-12-25", actor());
    assert.equal(report.closed, 0);
    const mine = await admin.listActions({ orgId: org, keyLabel: "node-pre-hybrid" });
    assert.ok(mine.length > 0, JSON.stringify(report));
    assert.ok(mine.every((a) => a.state === "proposed" && a.key_version === 1));
    assert.deepEqual(await admin.listActions({ orgId: org, keyLabel: "node-pre-hybrid", limit: 1 }), mine.slice(0, 1));
    await admin.setActionState(mine[0].action_id, "approved", "rotate to a hybrid", actor());
    const approved = await admin.listActions({ orgId: org, keyLabel: "node-pre-hybrid", states: ["approved"] });
    assert.deepEqual(approved.map((a) => a.action_id), [mine[0].action_id]);
    assert.equal(approved[0].state_reason, "rotate to a hybrid");
    await assert.rejects(admin.setActionState(mine[0].action_id, "proposed", "undo", actor()), (e) => e.reason === "transition_not_allowed");
    await assert.rejects(admin.listActions({ limit: 0 }), (e) => e.reason === "invalid_request");
    const seen = await prov.listActions({ orgId: org, keyLabel: "node-pre-hybrid", states: ["proposed", "approved"] });
    assert.equal(seen.length, mine.length);
    await assert.rejects(prov.setActionState(mine[0].action_id, "done", "rotated", actor()), (e) => e.reason === "store_refused");
  });

  test("Mode C and messages between two organizations", async () => {
    roleEnv("PQCA_NODE_WPOL", "pqca_pol", "pol-test-only");
    roleEnv("PQCA_NODE_WPROV", "pqca_prov", "prov-test-only");
    roleEnv("PQCA_NODE_WRT", "pqca_rt", "rt-test-only");
    const [sender, receiver, service] = [uuid7(), uuid7(), `node-w-${uuid7().slice(24)}`];
    {
      await using admin = await Provisioning.open(config("PQCA_NODE_WPOL"));
      for (const org of [sender, receiver]) await admin.assignProfile("NIST_FIPS", "2026-01-01", actor(), { orgId: org });
    }
    {
      await using prov = await Provisioning.open(config("PQCA_NODE_WPROV"));
      await prov.addKeyVersion("node-subj", actor(), { orgId: sender, subjectKek: true });
      await prov.upsertFieldPolicy(actor(), {
        service_name: service, table_name: "patients", column_name: "diagnosis", classification: "sensitive",
        key_label: "node-subj", data_subject_scope: true,
      });
      await prov.addKeyVersion("node-out", actor(), { orgId: sender });
      await prov.addKeyVersion("node-in", actor(), { orgId: receiver, kemAlgorithm: "ML-KEM-768" });
    }
    let signPub, kemPub;
    {
      await using engine = await Engine.open(config("PQCA_NODE_WRT", { service_name: service }));
      const [row, subject] = [[uuid7()], uuid7()];
      const v = await engine.protectSubjectField("patients", "diagnosis", row, "flu", subject, { orgId: sender });
      assert.deepEqual(await engine.openSubjectField("patients", "diagnosis", row, v, subject), Buffer.from("flu"));
      await assert.rejects(engine.openSubjectField("patients", "diagnosis", row, v, uuid7()), PqcaError);
      signPub = await engine.publicKeys("node-out", 1, { orgId: sender });
      kemPub = await engine.publicKeys("node-in", 1, { orgId: receiver });
      assert.ok(signPub.signature);
      assert.equal(kemPub.encryption.kem_algorithm, "ML-KEM-768");
    }
    let toReceiver;
    {
      await using prov = await Provisioning.open(config("PQCA_NODE_WPROV"));
      toReceiver = await prov.registerCounterparty(receiver, "Receiver Bank", actor(), { orgId: sender });
      await prov.importCounterpartyKeys(toReceiver, "node-in", 1, actor(), { encryption: kemPub.encryption });
      await prov.upsertWireChannelPolicy(actor(), {
        org_id: sender, counterparty_id: toReceiver, channel: "b2b", direction: "outbound",
        signer_key_label: "node-out", recipient_key_label: "node-in", replay_window_seconds: 300,
      });
      const fromSender = await prov.registerCounterparty(sender, "Sender Bank", actor(), { orgId: receiver });
      await prov.importCounterpartyKeys(fromSender, "node-out", 1, actor(), { signature: signPub.signature });
      await prov.upsertWireChannelPolicy(actor(), {
        org_id: receiver, counterparty_id: fromSender, channel: "b2b", direction: "inbound",
        signer_key_label: "node-out", recipient_key_label: "node-in", replay_window_seconds: 300,
      });
    }
    await using engine = await Engine.open(config("PQCA_NODE_WRT", { service_name: service }));
    const messageId = uuid7();
    const env = await engine.sealWire("b2b", sender, '{"amount":"10.00"}', {
      counterpartyId: toReceiver, messageId, endpoint: "POST /v1/payments",
    });
    const opened = await engine.openWire(env, "b2b", receiver, { endpoint: "POST /v1/payments" });
    assert.deepEqual(opened.payload, Buffer.from('{"amount":"10.00"}'));
    assert.deepEqual([opened.sender_org_id, opened.message_id], [sender, messageId]);
    await assert.rejects(engine.openWire(env, "b2b", receiver, { endpoint: "POST /v1/payments" }), (e) => e.reason === "replay_detected");
    await assert.rejects(engine.openWire(env, "b2b", receiver, { endpoint: "POST /v1/refunds" }), (e) => e.reason === "context_mismatch");
  });

  // Erasure end to end: one label now; every label, with one kept by a retention rule until the
  // daily job erases it; erased values no longer open, kept ones do; a reinstated label takes new values.
  test("erasure of subject fields: now, deferred by retention, the daily job, reinstatement", async () => {
    roleEnv("PQCA_NODE_WPOL", "pqca_pol", "pol-test-only");
    roleEnv("PQCA_NODE_WPROV", "pqca_prov", "prov-test-only");
    roleEnv("PQCA_NODE_WRT", "pqca_rt", "rt-test-only");
    roleEnv("PQCA_NODE_ERA", "pqca_erase", "erase-test-only");
    const [org, service] = [uuid7(), `node-e-${uuid7().slice(24)}`];
    {
      await using admin = await Provisioning.open(config("PQCA_NODE_WPOL"));
      await admin.assignProfile("NIST_FIPS", "2026-01-01", actor(), { orgId: org });
    }
    {
      await using prov = await Provisioning.open(config("PQCA_NODE_WPROV"));
      for (const [label, column] of [["node-contact-c", "email"], ["node-kyc-c", "tax_id"]]) {
        await prov.addKeyVersion(label, actor(), { orgId: org, subjectKek: true });
        await prov.upsertFieldPolicy(actor(), {
          service_name: service, table_name: "people", column_name: column, classification: "sensitive",
          key_label: label, data_subject_scope: true,
        });
      }
    }
    const [subject, row] = [uuid7(), [uuid7()]];
    await using engine = await Engine.open(config("PQCA_NODE_WRT", { service_name: service }));
    await using erasure = await Erasure.open(config("PQCA_NODE_ERA"));
    const opens = async (column, value, refused = "key_not_found") => {
      try {
        return (await engine.openSubjectField("people", column, row, value, subject)).toString();
      } catch (e) {
        assert.equal(e.reason, refused);
        return null;
      }
    };

    const email = await engine.protectSubjectField("people", "email", row, "a@example.com", subject, { orgId: org });
    const taxId = await engine.protectSubjectField("people", "tax_id", row, "ABCDE1234F", subject, { orgId: org });
    await erasure.setRetention(subject, "AML record keeping", actor(), { orgId: org, keyLabel: "node-kyc-c", until: "2031-12-31" });

    const one = await erasure.requestErasure(subject, "node-contact-c", "NODE-DSR-1", "2026-12-31", actor(), { orgId: org });
    assert.deepEqual([one.erased, one.deferred, one.completed], [["node-contact-c"], [], true]);
    assert.equal(await opens("email", email), null);
    assert.equal(await opens("tax_id", taxId), "ABCDE1234F");

    const every = await erasure.requestErasureAllLabels(subject, "NODE-DSR-2", "2026-12-31", actor(), { orgId: org });
    assert.deepEqual(every.erased, []);
    assert.deepEqual(every.deferred.map((d) => [d.key_label, d.until, d.legal_hold]), [["node-kyc-c", "2031-12-31", false]]);
    assert.equal(every.completed, false);

    // The daily job (it serves every request in the database): nothing of this subject while the
    // rule runs; the tax ID once it has ended.
    const job = async (today) => {
      const mine = [];
      for (let i = 0; i < 50; i++) {
        const batch = await simulated.processDue(today, actor(), { simulateFutureDate: true });
        if (batch.length === 0) return mine;
        mine.push(...batch.filter((e) => e.data_subject_id === subject));
      }
      assert.fail("processDue kept erasing");
    };
    // A day after the clock's date is refused unless the caller moves time forward on purpose: it
    // would erase the tax ID five years early.
    const early = { name: "PqcaError", reason: "invalid_request" };
    await assert.rejects(erasure.processDue("2032-01-01", actor()), early);
    await assert.rejects(erasure.requestErasureAllLabels(subject, "NODE-DSR-3", "2032-01-01", actor(), { orgId: org }), early);
    await assert.rejects(erasure.processDue("2032-01-01", actor(), { simulateFutureDate: "yes" }), early);
    // A simulated date needs erasure.allow_simulated_dates (tests only), and that must be a boolean.
    await assert.rejects(erasure.processDue("2032-01-01", actor(), { simulateFutureDate: true }),
      (e) => e.reason === "invalid_request" && e.message.includes("erasure.allow_simulated_dates"));
    await assert.rejects(Erasure.open(config("PQCA_NODE_ERA", { erasure: { allow_simulated_dates: "true" } })),
      (e) => e.reason === "invalid_config" && e.message.includes("erasure.allow_simulated_dates"));
    await using simulated = await Erasure.open(config("PQCA_NODE_ERA", { erasure: { allow_simulated_dates: true } }));
    assert.equal(await opens("tax_id", taxId), "ABCDE1234F");

    // Today in the library's time zone (none configured: the UTC date), and the job without a date.
    // A named zone (UTC+14 here) moves today and makes the refusal exact; an abbreviation is
    // refused when the service starts.
    const day = (offset) => new Date(Date.now() + 86400000 * offset).toISOString().slice(0, 10);
    assert.ok([day(0), day(-1)].includes(await erasure.today()));
    assert.equal(await erasure.timeZone(), null);
    assert.ok(Array.isArray(await erasure.processDueToday(actor(), { limit: 1 })));
    await assert.rejects(erasure.processDueToday(actor(), { simulateFutureDate: true }), early);
    {
      await using zoned = await Erasure.open(config("PQCA_NODE_ERA", { time_zone: "Pacific/Kiritimati" }));
      assert.equal(await zoned.timeZone(), "Pacific/Kiritimati");
      const local = await zoned.today();
      assert.ok([day(0), day(1), day(-1)].includes(local));
      const tomorrow = new Date(Date.parse(`${local}T00:00:00Z`) + 86400000).toISOString().slice(0, 10);
      await assert.rejects(zoned.processDue(tomorrow, actor()), early);
    }
    for (const zone of ["IST", "+05:30", "asia/kolkata"]) {
      await assert.rejects(Erasure.open(config("PQCA_NODE_ERA", { time_zone: zone })),
        (e) => e.reason === "invalid_config" && e.message.includes("time_zone: "));
    }
    // The 0.1.0 place of the setting is refused, not ignored.
    await assert.rejects(Erasure.open(config("PQCA_NODE_ERA", { erasure: { time_zone: "Asia/Kolkata" } })),
      (e) => e.reason === "invalid_config");
    assert.deepEqual(await job("2031-12-30"), []);
    assert.equal(await opens("tax_id", taxId), "ABCDE1234F");
    assert.deepEqual((await job("2032-01-01")).map((e) => [e.request_id, e.org_id, e.key_label]),
      [[every.request_id, org, "node-kyc-c"]]);
    assert.equal(await opens("tax_id", taxId), null);

    // Reinstated (undoing a mistaken erasure): new values, under a new key.
    assert.equal(await erasure.reinstate(subject, "node-contact-c", actor(), { orgId: org }), 1);
    const again = await engine.protectSubjectField("people", "email", row, "b@example.com", subject, { orgId: org });
    assert.equal(await opens("email", again), "b@example.com");
    // A value from before the erasure stays refused. The value does not name its subject key, so
    // it is checked against the new key and fails as signature_invalid.
    assert.equal(await opens("email", email, "signature_invalid"), null);
  });
});
