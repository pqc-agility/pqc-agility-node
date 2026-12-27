// What every framework test server does, the way an application should: the handles are opened
// once per process (each cluster worker is its own process), Core calls return directly, and
// Engine calls run on Node's worker pool. With a database (PQCA_DB_HOST), every request also
// protects and opens a field with Engine, as its own database user.
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { Worker } from "node:worker_threads";
import { Core, Engine, version } from "../src/index.js";

const config = JSON.parse(readFileSync(new URL("../examples/config/development.json", import.meta.url), "utf8"));
const core = new Core({ config_version: 1, profile: "development" });
const [privateKey, publicKey] = core.generateKey("ML-DSA-65");
const engine = process.env.PQCA_DB_HOST ? await Engine.open(config) : null;

/** With a database: protects the message as a field and opens it again. */
async function fieldRoundTrip(data) {
  if (!engine) return "none";
  const row = randomUUID();
  const stored = await engine.protectField("customers_example", "email", [row], data, { orgId: process.env.PQCA_IT_ORG });
  const opened = await engine.openField("customers_example", "email", [row], stored);
  return Buffer.compare(Buffer.from(opened), Buffer.from(data)) === 0 ? "opened" : "wrong";
}

export async function work(message) {
  const data = new TextEncoder().encode(message);
  const valid = core.verify("ML-DSA-65", publicKey, data, core.sign("ML-DSA-65", privateKey, data));
  return `valid=${valid} field=${await fieldRoundTrip(data)} version=${version()} pid=${process.pid}`;
}

// Two worker threads, each with its own Core: the library used from threads of one process.
const threadCode = `
  import { parentPort } from "node:worker_threads";
  const { Core } = await import(${JSON.stringify(new URL("../src/index.js", import.meta.url).href)});
  const core = new Core({ config_version: 1, profile: "development" });
  const [sk, pk] = core.generateKey("ML-DSA-65");
  parentPort.on("message", ({ id, message }) => {
    const data = new TextEncoder().encode(message);
    parentPort.postMessage({ id, valid: core.verify("ML-DSA-65", pk, data, core.sign("ML-DSA-65", sk, data)) });
  });`;
const threads = [0, 1].map(() => {
  const w = new Worker(threadCode, { eval: true, type: "module" });
  w.unref();
  return w;
});
const waiting = new Map();
let next = 0;
for (const w of threads) {
  w.on("message", ({ id, valid }) => { waiting.get(id)(valid); waiting.delete(id); });
}

export async function workInThread(message) {
  const id = next++;
  const valid = await new Promise((resolve) => {
    waiting.set(id, resolve);
    threads[id % threads.length].postMessage({ id, message });
  });
  const field = await fieldRoundTrip(new TextEncoder().encode(message));
  return `valid=${valid} field=${field} version=${version()} pid=${process.pid}`;
}
