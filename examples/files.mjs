// Protect a file: sealed in chunks, each chunk verified before its plaintext is written, and the
// whole file signed (ML-DSA-65). Keys come from the application, so no database is needed.
//
// Run: examples/run.sh files (no database needed).
import { randomBytes } from "node:crypto";
import { mkdtemp, open, readFile, rm, writeFile } from "node:fs/promises";
import { createReadStream } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Core, PqcaError } from "@pqc-agility/pqc-agility";

using core = new Core({ config_version: 1, profile: "development", io: "native" });
// One key version's keys, as the application's secrets store would hold them.
const binding = { org_id: newId(), key_label: "documents", key_version: 1 };
const [signingKey, publicKey] = core.generateKey("ML-DSA-65");
const keys = core.importFieldKeys(
  { binding, status: "active", cipher: "AES-256-CTR", mode: "symmetric", key_b64: b64(randomBytes(32)) },
  { binding, status: "active", algorithm: "ML-DSA-65", public_key_b64: b64(publicKey), secret_b64: b64(signingKey) },
);

const dir = await mkdtemp(join(tmpdir(), "pqca-files-"));
try {
  // ---- Protect a 3 MB document, streamed from disk.
  const document = Buffer.from(Array.from({ length: 3_000_000 }, (_, i) => i % 251));
  await writeFile(join(dir, "report.pdf"), document);
  const info = await withFile(join(dir, "report.pdf.sealed"), "w", (out) =>
    core.sealFile(keys, newId(), createReadStream(join(dir, "report.pdf")), out),
  );
  console.log(`protected ${info.plaintext_length} bytes as ${info.chunk_count} chunks, file ${info.file_id}`);

  // ---- Open it: every chunk verifies before its plaintext is written.
  await withFile(join(dir, "report.pdf.sealed"), "r", (src) =>
    withFile(join(dir, "opened.pdf"), "w", (dst) => core.openFile(keys, src, dst)),
  );
  console.log(`opened: same bytes: ${(await readFile(join(dir, "opened.pdf"))).equals(document)}`);

  // ---- Change one byte: the file no longer opens.
  const changed = await readFile(join(dir, "report.pdf.sealed"));
  changed[changed.length >> 1] ^= 1;
  await writeFile(join(dir, "changed.sealed"), changed);
  try {
    await withFile(join(dir, "changed.sealed"), "r", (src) => core.openFile(keys, src, { write() {} }));
    throw new Error("a changed file opened");
  } catch (e) {
    if (!(e instanceof PqcaError)) throw e;
    console.log(`one byte changed: refused (${e.reason})`);
  }
} finally {
  await rm(dir, { recursive: true, force: true });
}

/** Opens a file for the length of `fn`, and closes it after `fn` has finished. */
async function withFile(path, mode, fn) {
  await using handle = await open(path, mode);
  return await fn(handle);
}

function b64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

function newId() {
  const b = randomBytes(16);
  b.writeUIntBE(Date.now(), 0, 6);
  b[6] = 0x70 | (b[6] & 0x0f);
  b[8] = 0x80 | (b[8] & 0x3f);
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
