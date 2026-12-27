// Calls a running server: REQUESTS requests, CONCURRENCY at a time, over the paths given; every
// answer must be valid (and the field opened when a database is used), from at least
// MIN_PROCESSES processes.   node check.mjs http://127.0.0.1:18120 /sign /sign-thread
const [base, ...paths] = process.argv.slice(2);
const requests = Number(process.env.REQUESTS || 400);
const concurrency = Number(process.env.CONCURRENCY || 16);
const minProcesses = Number(process.env.MIN_PROCESSES || 1);
const field = process.env.PQCA_DB_HOST ? "opened" : "none";
const pids = new Set();
const failures = [];
let i = 0;
async function lane() {
  while (i < requests) {
    const n = i++;
    const path = paths[n % paths.length];
    try {
      const r = await fetch(`${base}${path}?message=${encodeURIComponent(`message ${n}`)}`);
      const text = await r.text();
      if (r.status !== 200 || !text.startsWith(`valid=true field=${field} `)) failures.push(`${path}: ${r.status} ${text.slice(0, 200)}`);
      else pids.add(text.split("pid=")[1]);
    } catch (e) {
      failures.push(`${path}: ${e.message}`);
    }
  }
}
await Promise.all(Array.from({ length: concurrency }, lane));
console.log(`${base}: ${requests - failures.length} of ${requests} answers valid, from ${pids.size} processes`);
if (failures.length) console.log(failures.slice(0, 10).join("\n"));
if (failures.length || pids.size < minProcesses) process.exit(1);
