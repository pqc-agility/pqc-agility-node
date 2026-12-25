// Installs the native library of the Rust core into this package's lib/native folder: used by
// `npx pqca-install`.
//
// native.json names one release of the Rust repository and the SHA-256 of its archive for each
// platform. An archive with another hash is never unpacked.

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readdirSync } from "node:fs";
import { chmod, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { PqcaError } from "./errors.js";

const RELEASES = "https://github.com/pqc-agility/pqc-agility-rust/releases/download/";
const MAX_BYTES = 64 * 1024 * 1024;
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

/** Alpine Linux and others with musl instead of glibc. */
function isMusl() {
  const header = process.report?.getReport?.().header;
  if (header && "glibcVersionRuntime" in header) return false;
  try {
    return readdirSync("/lib").some((f) => f.startsWith("ld-musl-"));
  } catch {
    return false;
  }
}

/** The release name of a platform, such as `x86_64-linux-gnu`; by default, of this one. */
export function platform(os = process.platform, arch = process.arch, musl = null) {
  const a = { x64: "x86_64", arm64: "aarch64" }[arch];
  const o = { linux: (musl ?? isMusl()) ? "linux-musl" : "linux-gnu", darwin: "macos", win32: "windows" }[os];
  if (!a || !o || (o === "windows" && a !== "x86_64")) {
    throw new PqcaError("unsupported_platform", `there is no library for ${os} ${arch}; build it and set PQCA_LIBRARY`);
  }
  return `${a}-${o}`;
}

function fileName(plat) {
  if (plat.endsWith("windows")) return "pqc_agility.dll";
  if (plat.endsWith("macos")) return "libpqc_agility.dylib";
  return "libpqc_agility.so";
}

export class Installer {
  /** @param native {release, sha256: {platform: hex}} */
  constructor(native, libDir) {
    this.native = native;
    this.libDir = libDir;
  }

  /** The installer of this package. */
  static async ofPackage() {
    const native = JSON.parse(await readFile(join(ROOT, "native.json"), "utf8"));
    return new Installer(native, join(ROOT, "lib", "native"));
  }

  #folder(plat) {
    return `pqc-agility-c-${this.native.release.slice(1)}-${plat}`;
  }

  /** The address of a platform's archive. */
  url(plat) {
    return `${RELEASES}${this.native.release}/${this.#folder(plat)}.tar.gz`;
  }

  /** The expected SHA-256 of a platform's archive. */
  sha256(plat) {
    const expected = this.native.sha256?.[plat];
    if (typeof expected !== "string" || !/^[0-9a-f]{64}$/.test(expected)) {
      throw new PqcaError("unsupported_platform", `native.json has no SHA-256 for ${plat}`);
    }
    return expected;
  }

  /** Downloads a platform's archive (HTTPS, at most 64 MiB); install() checks it. */
  async download(plat) {
    const url = this.url(plat);
    let res;
    try {
      res = await fetch(url, { redirect: "follow", headers: { "user-agent": "pqca-install" }, signal: AbortSignal.timeout(120_000) });
    } catch (e) {
      throw new PqcaError("download_failed", `could not download ${url} (${e.message}); download it another way and pass it with --from`);
    }
    if (!res.ok || !res.url.startsWith("https://")) {
      throw new PqcaError("download_failed", `could not download ${url} (HTTP ${res.status}); download it another way and pass it with --from`);
    }
    const parts = [];
    let total = 0;
    for await (const part of res.body) {
      total += part.length;
      if (total > MAX_BYTES) throw new PqcaError("download_failed", `${url} is larger than ${MAX_BYTES} bytes`);
      parts.push(part);
    }
    return Buffer.concat(parts);
  }

  /** Checks an archive's SHA-256, then unpacks the library; resolves to the library's path. */
  async install(plat, archive) {
    const expected = Buffer.from(this.sha256(plat), "hex");
    const actual = createHash("sha256").update(archive).digest();
    if (!timingSafeEqual(expected, actual)) {
      throw new PqcaError(
        "hash_mismatch",
        `the archive's SHA-256 is ${actual.toString("hex")}, not ${expected.toString("hex")}; nothing was installed`,
      );
    }
    const name = fileName(plat);
    const library = member(archive, `${this.#folder(plat)}/${name}`);
    await mkdir(this.libDir, { recursive: true });
    const target = join(this.libDir, name);
    // Written beside the target, then renamed: a running application never sees half a file.
    const temporary = `${target}.${randomBytes(6).toString("hex")}`;
    try {
      await writeFile(temporary, library, { mode: 0o644 });
      await rename(temporary, target);
    } catch (e) {
      await rm(temporary, { force: true });
      throw new PqcaError("io_error", `cannot write ${target} (${e.code ?? e.message}); is the library in use?`);
    }
    await chmod(target, 0o644).catch(() => {});
    return target;
  }

  /** Whether this package already has a library installed. */
  installed(plat) {
    return existsSync(join(this.libDir, fileName(plat)));
  }
}

/** One regular file of a gzipped tar archive. */
function member(archive, path) {
  let tar;
  try {
    tar = gunzipSync(archive, { maxOutputLength: 4 * MAX_BYTES });
  } catch {
    throw new PqcaError("invalid_archive", "the archive is not a gzip file");
  }
  for (let at = 0; at + 512 <= tar.length; ) {
    const header = tar.subarray(at, at + 512);
    const size = parseInt(header.subarray(124, 136).toString("latin1").replace(/[\0 ]+/g, " ").trim() || "0", 8);
    if (!Number.isSafeInteger(size) || size < 0) break;
    const name = header.subarray(0, 100).toString("utf8").replace(/\0.*$/s, "");
    const type = header[156];
    if (name === path && (type === 0x30 || type === 0) && size > 0 && at + 512 + size <= tar.length) {
      return Buffer.from(tar.subarray(at + 512, at + 512 + size));
    }
    at += 512 + Math.ceil(size / 512) * 512;
  }
  throw new PqcaError("invalid_archive", `the archive does not contain ${path}`);
}
