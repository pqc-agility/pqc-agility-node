// Messages between two organizations: a bank sends a payment instruction to a partner bank.
//
// The message travels as a WIRE:v1 envelope: the payload is encrypted to the receiver's public
// key (key encapsulation with X25519MLKEM768, a post-quantum hybrid) and signed with the sender's
// ML-DSA-65 key. The receiver checks the signature, the endpoint the message was meant for, and
// that it has not seen the message before (replay protection), then decrypts.
//
// Each organization publishes its public keys and registers the other as a counterparty with a
// channel policy. Both organizations share one database here; in practice each runs its own and
// exchanges public keys out of band.
//
// Run: examples/run.sh messages (see the README).
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Actor, Engine, PqcaError, Provisioning } from "@pqc-agility/pqc-agility";

const ENDPOINT = "POST /v1/payments";
const config = JSON.parse(await readFile(configFile(), "utf8"));
const [sender, receiver] = [newId(), newId()];
const actor = new Actor(newId(), newId(), "CHG-1005");

// ---- Setup (once): each organization's own keys
{
  await using admin = await Provisioning.open(withDatabase(config, "PQCA_POL"));
  for (const org of [sender, receiver]) await admin.assignProfile("NIST_FIPS", "2026-01-01", actor, { orgId: org });
}
let signing, receiving;
{
  await using provisioning = await Provisioning.open(withDatabase(config, "PQCA_PROV"));
  // The sender signs with "payments-out"; the receiver decrypts with "payments-in".
  signing = await provisioning.addKeyVersion("payments-out", actor, { orgId: sender, dsAlgorithm: "ML-DSA-65" });
  receiving = await provisioning.addKeyVersion("payments-in", actor, {
    orgId: receiver, kemAlgorithm: "X25519MLKEM768", dsAlgorithm: "ML-DSA-65",
  });
}

// ---- Each organization publishes its public keys (sent to the other out of band).
let senderKeys, receiverKeys;
{
  await using engine = await Engine.open(config);
  senderKeys = await engine.publicKeys("payments-out", signing.key_version, { orgId: sender });
  receiverKeys = await engine.publicKeys("payments-in", receiving.key_version, { orgId: receiver });
}

// ---- Each registers the other, imports its public keys, and sets the channel policy.
let toReceiver;
{
  await using provisioning = await Provisioning.open(withDatabase(config, "PQCA_PROV"));
  toReceiver = await provisioning.registerCounterparty(receiver, "Receiver Bank", actor, { orgId: sender });
  await provisioning.importCounterpartyKeys(toReceiver, "payments-in", receiving.key_version, actor, { encryption: receiverKeys.encryption });
  const fromSender = await provisioning.registerCounterparty(sender, "Sender Bank", actor, { orgId: receiver });
  await provisioning.importCounterpartyKeys(fromSender, "payments-out", signing.key_version, actor, { signature: senderKeys.signature });
  for (const [org, counterparty, direction] of [[sender, toReceiver, "outbound"], [receiver, fromSender, "inbound"]]) {
    await provisioning.upsertWireChannelPolicy(actor, {
      org_id: org, counterparty_id: counterparty, channel: "b2b", direction,
      signer_key_label: "payments-out", recipient_key_label: "payments-in", replay_window_seconds: 300,
    });
  }
}

await using engine = await Engine.open(config);
// ---- The sender seals a message for the receiver.
const envelope = await engine.sealWire("b2b", sender, '{"amount":"10.00","currency":"EUR"}', {
  counterpartyId: toReceiver, messageId: newId(), endpoint: ENDPOINT,
});
console.log(`envelope: ${envelope.length} bytes of JSON`);

// ---- The receiver opens it at the endpoint it was meant for.
const opened = await engine.openWire(envelope, "b2b", receiver, { endpoint: ENDPOINT });
const who = opened.sender_org_id === sender ? "the sender bank" : "someone else";
console.log(`from ${who}: ${opened.payload.toString()}`);

// The same message again is a replay; at another endpoint it is out of context.
for (const [label, endpoint] of [["sent again", ENDPOINT], ["at another endpoint", "POST /v1/refunds"]]) {
  try {
    await engine.openWire(envelope, "b2b", receiver, { endpoint });
    throw new Error(`a message opened ${label}`);
  } catch (e) {
    if (!(e instanceof PqcaError)) throw e;
    console.log(`${label}: refused (${e.reason})`);
  }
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
