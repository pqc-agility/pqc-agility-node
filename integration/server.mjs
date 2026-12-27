// Starts Express or Fastify on port 18120 with WORKERS cluster worker processes:
//   node server.mjs express|fastify
import cluster from "node:cluster";

const framework = process.argv[2];
const workers = Number(process.env.WORKERS || 2);

if (cluster.isPrimary) {
  for (let i = 0; i < workers; i++) cluster.fork();
  let listening = 0;
  cluster.on("listening", () => { if (++listening === workers) console.log("all workers listening"); });
  cluster.on("exit", (_w, code) => { if (code) process.exit(code); });
  process.on("SIGTERM", () => { for (const w of Object.values(cluster.workers)) w.kill(); process.exit(0); });
} else {
  const { work, workInThread } = await import("./common.mjs");
  const reply = async (fn, message) => fn(String(message ?? "hello"));
  if (framework === "express") {
    const { default: express } = await import("express");
    const app = express();
    app.get("/sign", async (req, res) => res.type("text/plain").send(await reply(work, req.query.message)));
    app.get("/sign-thread", async (req, res) => res.type("text/plain").send(await reply(workInThread, req.query.message)));
    app.get("/ready", (_req, res) => res.send("ready"));
    app.listen(18120, "127.0.0.1");
  } else if (framework === "fastify") {
    const { default: Fastify } = await import("fastify");
    const app = Fastify();
    app.get("/sign", async (req, rep) => rep.type("text/plain").send(await reply(work, req.query.message)));
    app.get("/sign-thread", async (req, rep) => rep.type("text/plain").send(await reply(workInThread, req.query.message)));
    app.get("/ready", async () => "ready");
    await app.listen({ port: 18120, host: "127.0.0.1" });
  } else {
    throw new Error(`unknown framework ${framework}`);
  }
}
