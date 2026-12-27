// Once, before the servers start: a tenant with a policy profile, a key version, and the field
// policy the servers use (as in examples/fields.mjs). Prints the tenant id.
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { Actor, Provisioning } from "../src/index.js";

const config = JSON.parse(readFileSync(new URL("../examples/config/development.json", import.meta.url), "utf8"));
const withDatabase = (prefix) => ({ ...config, database: { ...config.database, env_prefix: prefix } });
const org = randomUUID();
const actor = new Actor(randomUUID(), randomUUID(), "IT-1");
{
  await using admin = await Provisioning.open(withDatabase("PQCA_POL"));
  await admin.assignProfile("NIST_FIPS", "2026-01-01", actor, { orgId: org });
}
{
  await using provisioning = await Provisioning.open(withDatabase("PQCA_PROV"));
  await provisioning.addKeyVersion("customer-pii", actor, { orgId: org, dsAlgorithm: "HMAC-SHA512", blindIndexAlgorithm: "HMAC-SHA512" });
  await provisioning.upsertFieldPolicy(actor, {
    service_name: "customer-service", table_name: "customers_example", column_name: "email",
    classification: "sensitive_searchable", key_label: "customer-pii", blind_index_mode: "standalone",
    normalization_rule: "nfc_trim_lower",
  });
}
console.log(org);
