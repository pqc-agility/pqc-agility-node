// Compiled with `npm run check-types` (tsc --noEmit): the declarations describe a usable API.
import { Actor, Core, Engine, PqcaError, Provisioning, version, type TransitionAction } from "../src/index.js";

async function main(): Promise<void> {
  const v: string = version();
  const actor = new Actor("0190f1a2-0000-7000-8000-000000000001", "0190f1a2-0000-7000-8000-000000000002");
  await using engine = await Engine.open({ config_version: 1, profile: "development", io: "rust" });
  const stored = await engine.protectField("customers", "email", ["c-1"], "alice@example.com", { orgId: "o" });
  const label: string = stored.key_label;
  const plain: Buffer = await engine.openField("customers", "email", ["c-1"], stored);
  const indexes: string[] = await engine.blindIndexQuery("customers", "email", "alice@example.com");
  await using prov = await Provisioning.open({ config_version: 1 });
  const actions: TransitionAction[] = await prov.listActions({ keyLabel: "customer-pii", limit: 10 });
  if (actions[0]) await prov.setActionState(actions[0].action_id, "approved", "rotate", actor);
  using core = new Core({ config_version: 1, profile: "development", io: "native" });
  const [sk, pk] = core.generateKey("ML-DSA-65");
  const sig: Buffer = core.sign("ML-DSA-65", sk, "message");
  const ok: boolean = pk !== null && core.verify("ML-DSA-65", pk, "message", sig);
  try {
    await engine.openField("t", "c", ["x"], {});
  } catch (e) {
    if (e instanceof PqcaError) console.log(e.reason, e.correlationId);
  }
  console.log(v, label, plain.length, indexes.length, ok);
}
void main;
