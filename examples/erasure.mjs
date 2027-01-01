// Erasure with per-data-subject keys (Mode C): a customer asks to be forgotten.
//
// Each customer's values are protected under their own key, wrapped by a key-encryption key.
// Destroying the customer's key makes every copy of those values unreadable, including copies in
// backups and replicas, without finding and deleting each one.
//
// Retention rules come first: here the marketing email can be erased at once, while the tax ID
// must be kept for anti-money-laundering record keeping until 2031. The erasure request erases
// what it can now and defers the rest; a scheduled job (processDue) completes it later. A legal
// hold keeps every label until it is released.
//
// The erasure service runs under its own database user (PQCA_ERASE). Running services hold
// resolved keys for cache.key_ttl_seconds (default 300), so an erasure takes effect in them within
// that time; this example sets 0 so the effect shows at once.
//
// Run: examples/run.sh erasure (see the README).
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Actor, Engine, Erasure, PqcaError, Provisioning } from "@pqc-agility/pqc-agility";

const config = JSON.parse(await readFile(configFile(), "utf8"));
config.cache = { key_ttl_seconds: 0 };
const org = newId();
const actor = (reference) => new Actor(newId(), newId(), reference);

// ---- Setup (once): one label per category of personal data, each with a key-encryption key
{
  await using admin = await Provisioning.open(withDatabase(config, "PQCA_POL"));
  await admin.assignProfile("NIST_FIPS", "2026-01-01", actor("CHG-1003"), { orgId: org });
}
{
  await using provisioning = await Provisioning.open(withDatabase(config, "PQCA_PROV"));
  for (const [label, column] of [["marketing-pii", "newsletter_email"], ["kyc-pii", "tax_id"]]) {
    await provisioning.addKeyVersion(label, actor("CHG-1003"), {
      orgId: org, dsAlgorithm: "HMAC-SHA512",
      subjectKek: true, // wraps each customer's own key
    });
    await provisioning.upsertFieldPolicy(actor("CHG-1003"), {
      service_name: "customer-service", table_name: "customers", column_name: column,
      classification: "sensitive", key_label: label,
      data_subject_scope: true, // one key per customer
    });
  }
}

await using engine = await Engine.open(config);
// This example moves time forward to 2032, so its erasure service allows simulated dates. Never
// set allow_simulated_dates where erasure runs on real data.
await using erasure = await Erasure.open({
  ...withDatabase(config, "PQCA_ERASE"),
  erasure: { allow_simulated_dates: true },
});

// ---- The application protects the customer's values under the customer's own keys
const customer = newId(); // the data subject
const email = await engine.protectSubjectField("customers", "newsletter_email", [customer], "alice@example.com", customer, { orgId: org });
const taxId = await engine.protectSubjectField("customers", "tax_id", [customer], "ABCDE1234F", customer, { orgId: org });

async function opens(column, value) {
  try {
    return (await engine.openSubjectField("customers", column, [customer], value, customer)).toString();
  } catch (e) {
    if (!(e instanceof PqcaError)) throw e;
    return `refused (${e.reason})`;
  }
}

// ---- A legal hold keeps everything; released, erasure can go ahead
const hold = await erasure.setLegalHold(customer, "Litigation hold LH-12", actor("LH-12"), { orgId: org });
let decision = await erasure.requestErasureAllLabels(customer, "DSR-2026-000", "2026-12-22", actor("DSR-2026-000"), { orgId: org });
console.log(`legal hold ${hold.legalHoldId} on ${hold.keys} keys: erased now ${JSON.stringify(decision.erased)}`);
await erasure.cancelRequest(decision.request_id, "superseded", actor("DSR-2026-000"));
await erasure.releaseLegalHold(customer, hold.legalHoldId, actor("LH-12"), { orgId: org });

// ---- The erasure service: retention first, then the customer's request
const operator = actor("DSR-2026-001");
await erasure.setRetention(customer, "AML record keeping", operator, { orgId: org, keyLabel: "kyc-pii", until: "2031-12-31" });
decision = await erasure.requestErasureAllLabels(customer, "DSR-2026-001", "2026-12-22", operator, { orgId: org });
console.log(`erased now: ${JSON.stringify(decision.erased)}`);
for (const d of decision.deferred) console.log(`kept: ${d.key_label} until ${d.until ?? "its retention ends"}`);

// The marketing email no longer opens; the tax ID still does.
const emailNow = await opens("newsletter_email", email);
console.log(`newsletter email: ${emailNow}`);
if (!emailNow.startsWith("refused")) throw new Error("an erased value opened");
console.log(`tax ID: ${await opens("tax_id", taxId)}`);

// In production, a daily job runs processDueToday(...) (today's date in the library's time_zone) over
// every pending request and reports the labels it erased, so the application can clear their blind
// indexes. A shared database may hold other pending requests, so this example processes only its
// own: the same request again, dated the first day after the retention ends, returns the existing
// request and erases the rest. A request passes today's date (erasure.today()): a later day is
// refused, as it would erase data early. This example moves time forward to 2032, so it asks for
// that explicitly.
const done = await erasure.requestErasureAllLabels(customer, "DSR-2026-001", "2032-01-01", operator, { orgId: org, simulateFutureDate: true });
console.log(`erased on 2032-01-01: ${JSON.stringify(done.erased)}`);
const taxNow = await opens("tax_id", taxId);
console.log(`tax ID: ${taxNow}`);
if (!taxNow.startsWith("refused")) throw new Error("an erased value opened");

// ---- Evidence: a signed checkpoint of the erasure event chain
// Every erasure and hold is an event in a hash chain. A checkpoint signs the chain's position
// with a key the database cannot use, so someone with database access cannot rebuild or shorten
// the chain unnoticed. In production the signer is a KMS key (audit_checkpoints.signer) and the
// trusted public keys come from configuration; this example generates a key file for itself.
const key = await (async () => {
  await using provisioning = await Provisioning.open(withDatabase(config, "PQCA_PROV"));
  return await provisioning.generateCheckpointKey(); // await: the handle closes when this block ends
})();
const dir = await mkdtemp(join(tmpdir(), "pqca-example-"));
try {
  const path = join(dir, "checkpoint-key.json");
  await writeFile(path, key.key_file, { mode: 0o600 });
  await using evidence = await Erasure.open({
    ...withDatabase(config, "PQCA_ERASE"),
    audit_checkpoints: { signer: { kind: "key_file", path }, trusted_keys: { [key.signer_key_id]: key.public_key_b64 } },
  });
  const checkpoint = await evidence.writeErasureCheckpoint(); // keep a copy outside the database
  const report = await evidence.verifyEventChainWithCheckpoints([checkpoint]);
  console.log(`erasure event chain intact: ${report.events} events, ${report.checkpointsChecked} checkpoint checked`);
} finally {
  await rm(dir, { recursive: true, force: true });
}

function configFile() {
  return process.env.PQCA_CONFIG || new URL("config/development.json", import.meta.url);
}

function withDatabase(config, prefix) {
  return { ...config, database: { ...config.database, env_prefix: prefix } };
}

function newId() {
  const b = randomBytes(16);
  b.writeUIntBE(Date.now(), 0, 6);
  b[6] = 0x70 | (b[6] & 0x0f);
  b[8] = 0x80 | (b[8] & 0x3f);
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
