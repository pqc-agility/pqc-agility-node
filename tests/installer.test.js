// The installer, without a network: platform names, the hash check, and unpacking.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { Installer, platform } from "../src/installer.js";

/** A ustar archive of the given files. */
function tar(files) {
  const blocks = [];
  for (const [name, data, type = "0"] of files) {
    const h = Buffer.alloc(512);
    h.write(name, 0, "utf8");
    h.write("0000644\0", 100);
    h.write("0000000\0", 108);
    h.write("0000000\0", 116);
    h.write(data.length.toString(8).padStart(11, "0") + "\0", 124);
    h.write("00000000000\0", 136);
    h.write("        ", 148);
    h.write(type, 156);
    h.write("ustar\0" + "00", 257);
    let sum = 0;
    for (const b of h) sum += b;
    h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
    blocks.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

const sha = (b) => createHash("sha256").update(b).digest("hex");

test("platform names", () => {
  assert.equal(platform("linux", "x64", false), "x86_64-linux-gnu");
  assert.equal(platform("linux", "arm64", true), "aarch64-linux-musl");
  assert.equal(platform("darwin", "arm64"), "aarch64-macos");
  assert.equal(platform("win32", "x64"), "x86_64-windows");
  assert.throws(() => platform("win32", "arm64"), (e) => e.reason === "unsupported_platform");
  assert.throws(() => platform("freebsd", "x64"), (e) => e.reason === "unsupported_platform");
});

test("the release address", () => {
  const i = new Installer({ release: "v0.1.0-beta.6", sha256: {} }, "x");
  assert.equal(
    i.url("x86_64-linux-gnu"),
    "https://github.com/pqc-agility/pqc-agility-rust/releases/download/v0.1.0-beta.6/pqc-agility-c-0.1.0-beta.6-x86_64-linux-gnu.tar.gz",
  );
  assert.throws(() => i.sha256("x86_64-linux-gnu"), (e) => e.reason === "unsupported_platform");
});

test("only an archive with the expected SHA-256 is unpacked", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pqca-inst-"));
  try {
    const folder = "pqc-agility-c-0.1.0-beta.6-x86_64-linux-gnu";
    const lib = Buffer.from("not really a library");
    const good = tar([[`${folder}/README.md`, Buffer.from("x")], [`${folder}/libpqc_agility.so`, lib]]);
    const plat = "x86_64-linux-gnu";
    const other = tar([[`${folder}/libpqc_agility.so`, Buffer.from("something else")]]);
    const i = new Installer({ release: "v0.1.0-beta.6", sha256: { [plat]: sha(good) } }, join(dir, "native"));
    await assert.rejects(i.install(plat, other), (e) => e.reason === "hash_mismatch");
    await assert.rejects(readdir(join(dir, "native")), { code: "ENOENT" });
    const path = await i.install(plat, good);
    assert.deepEqual(await readFile(path), lib);
    assert.deepEqual(await readdir(join(dir, "native")), ["libpqc_agility.so"]);

    const missing = tar([[`${folder}/other.so`, lib]]);
    const j = new Installer({ release: "v0.1.0-beta.6", sha256: { [plat]: sha(missing) } }, join(dir, "native2"));
    await assert.rejects(j.install(plat, missing), (e) => e.reason === "invalid_archive");
    const notGzip = Buffer.from("plain");
    const k = new Installer({ release: "v0.1.0-beta.6", sha256: { [plat]: sha(notGzip) } }, join(dir, "native3"));
    await assert.rejects(k.install(plat, notGzip), (e) => e.reason === "invalid_archive");
    // A link with the library's name is not a regular file.
    const link = tar([[`${folder}/libpqc_agility.so`, Buffer.alloc(0), "2"]]);
    const l = new Installer({ release: "v0.1.0-beta.6", sha256: { [plat]: sha(link) } }, join(dir, "native4"));
    await assert.rejects(l.install(plat, link), (e) => e.reason === "invalid_archive");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
