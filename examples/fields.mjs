// Protect, search, and open a field: a customer's email address.
//
// Setup, done once by the provisioning service: a policy profile for the tenant, a key version,
// and a field policy. Then the application protects the email before it writes the row, finds the
// row by email through the blind index, and opens the value it reads back.
//
// Everything starts from one configuration file (config/development.json). Each part reads its
// database connection from the environment under its own prefix, so each connects as its own
// database user with only the rights it needs: PQCA_POL (policy administration), PQCA_PROV
// (provisioning), and PQCA_DB (the application). The application writes and reads its rows with
// its own database driver; here the stored form is kept in a variable.
//
// Run: examples/run.sh fields (see the README).
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Actor, Engine, PqcaError, Provisioning } from "@pqc-agility/pqc-agility";

const config = JSON.parse(await readFile(configFile(), "utf8"));
const org = newId(); // the tenant
const actor = new Actor(newId(), newId(), "CHG-1001");

// ---- Setup (once): policy, key version, field policy

// The policy administrator assigns a policy profile to the tenant.
{
  await using admin = await Provisioning.open(withDatabase(config, "PQCA_POL"));
  await admin.assignProfile("NIST_FIPS", "2026-01-01", actor, { orgId: org });
}

// The provisioning service creates the keys and says how the column is protected.
{
  await using provisioning = await Provisioning.open(withDatabase(config, "PQCA_PROV"));
  const binding = await provisioning.addKeyVersion("customer-pii", actor, {
    orgId: org, dsAlgorithm: "HMAC-SHA512", blindIndexAlgorithm: "HMAC-SHA512",
  });
  console.log(`key version ${binding.key_version} of ${binding.key_label}`);
  await provisioning.upsertFieldPolicy(actor, {
    service_name: "customer-service", table_name: "customers_example", column_name: "email",
    classification: "sensitive_searchable", key_label: "customer-pii", blind_index_mode: "standalone",
    normalization_rule: "nfc_trim_lower", // search ignores case and surrounding spaces
  });
}

// ---- The application: protect, search, open

await using engine = await Engine.open(config);

// Protect the email before writing the row: the stored form goes into the row's columns.
const customer = newId();
const stored = await engine.protectField("customers_example", "email", [customer], "alice@example.com", { orgId: org });

// Find the row by email: one blind index per usable key version.
// SELECT ... WHERE org_id = $1 AND email_bi = ANY($2)
const search = await engine.blindIndexQuery("customers_example", "email", " Alice@Example.com", { orgId: org });
if (!search.includes(stored.blind_index)) throw new Error("the blind index does not find the row");
console.log(`found customer ${customer} by email`);

// Open the value read back: the signature is checked before decryption.
const plaintext = await engine.openField("customers_example", "email", [customer], stored);
console.log(`email: ${plaintext.toString()}`);

// A value moved to another row does not open: the row's key is part of what is signed.
try {
  await engine.openField("customers_example", "email", [newId()], stored);
  throw new Error("a moved value opened");
} catch (e) {
  if (!(e instanceof PqcaError)) throw e;
  console.log(`moved to another row: refused (${e.reason})`);
}

/** The configuration file: PQCA_CONFIG, or the development example next to this file. */
function configFile() {
  return process.env.PQCA_CONFIG || new URL("config/development.json", import.meta.url);
}

/** The same configuration, connecting under another environment prefix (another database user).
 * In a deployment, the provisioning service has its own configuration file. */
function withDatabase(config, prefix) {
  return { ...config, database: { ...config.database, env_prefix: prefix } };
}

/** A UUIDv7. */
function newId() {
  const b = randomBytes(16);
  b.writeUIntBE(Date.now(), 0, 6);
  b[6] = 0x70 | (b[6] & 0x0f);
  b[8] = 0x80 | (b[8] & 0x3f);
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
