// The public-key envelope: a field protected with a key pair (X25519MLKEM768 and ML-DSA-65)
// instead of a shared key, for example where many services write a value and few may read it.
//
// Run: examples/run.sh envelope (see the README).
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Actor, Engine, Provisioning } from "@pqc-agility/pqc-agility";

const config = JSON.parse(await readFile(configFile(), "utf8"));
const org = newId();
const actor = new Actor(newId(), newId(), "CHG-1002");

// ---- Setup (once)
{
  await using admin = await Provisioning.open(withDatabase(config, "PQCA_POL"));
  await admin.assignProfile("NIST_FIPS", "2026-01-01", actor, { orgId: org });
}
{
  await using provisioning = await Provisioning.open(withDatabase(config, "PQCA_PROV"));
  await provisioning.addKeyVersion("customer-intake", actor, {
    orgId: org,
    // The public-key envelope: a key pair instead of a shared encryption key.
    kemAlgorithm: "X25519MLKEM768", dsAlgorithm: "ML-DSA-65",
  });
  await provisioning.upsertFieldPolicy(actor, {
    service_name: "customer-service", table_name: "customers_example", column_name: "date_of_birth",
    classification: "sensitive", key_label: "customer-intake", blind_index_mode: "none",
  });
}

// ---- Protect (what the writer does) and open (what the reader does)
await using engine = await Engine.open(config);
const row = [newId()];
const stored = await engine.protectField("customers_example", "date_of_birth", row, "1990-04-17", { orgId: org });
// The stored value carries its key encapsulation (1,120 bytes for X25519MLKEM768) and the
// ML-DSA-65 signature (3,309 bytes), encoded as text.
console.log(`stored: value ${stored.ciphertext.length} characters, signature ${stored.signature.length} characters`);
const opened = await engine.openField("customers_example", "date_of_birth", row, stored);
console.log(`date of birth: ${opened.toString()}`);

// Every value has its own data key: the same date protected twice looks different.
const again = await engine.protectField("customers_example", "date_of_birth", row, "1990-04-17", { orgId: org });
console.log(`same date, different stored value: ${again.ciphertext !== stored.ciphertext}`);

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
