// Loads the PQC Agility C library through Koffi (no compiler needed).
//
// The declarations below mirror crates/pqc-agility-ffi/include/pqc_agility.h; a test checks that
// they declare the same functions. Strings the library returns are read, then released with
// pqca_string_free, which wipes them (responses may hold plaintext).

import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import koffi from "koffi";
import { PqcaError } from "./errors.js";
import { PLATFORMS, packageName, platform } from "./platforms.js";

/** The C ABI major version this package is written for (PQCA_ABI_MAJOR in the header). */
export const ABI_MAJOR = 2;
export const PQCA_OK = 0;

// Koffi runs each native call on a stack it allocates, with a guard page below it. The library
// connects, negotiates TLS and computes post-quantum signatures within one call: in our tests it
// needed between 128 and 256 KiB, and with Koffi's default of 128 KiB for asynchronous calls it
// stopped with SIGSEGV at the guard page. Every call gets 8 MiB, what a native thread usually
// has: the memory is reserved, and only the pages a call touches are used.
export const STACK_BYTES = 8 * 1024 * 1024;
const MIN_STACK_BYTES = 1024 * 1024;

function configureStacks() {
  try {
    koffi.config({ ...koffi.config(), sync_stack_size: STACK_BYTES, async_stack_size: STACK_BYTES });
  } catch {
    // Koffi accepts settings only before its first call; another package may have used it already.
  }
  const c = koffi.config();
  if (c.sync_stack_size < MIN_STACK_BYTES || c.async_stack_size < MIN_STACK_BYTES) {
    throw new Error(
      `Koffi's native call stacks are too small for the PQC Agility library (sync ${c.sync_stack_size}, ` +
        `async ${c.async_stack_size} bytes; at least ${MIN_STACK_BYTES} needed): import @pqc-agility/pqc-agility before ` +
        "any other package makes Koffi calls, or set koffi.config sync_stack_size and async_stack_size first",
    );
  }
}
configureStacks();

/** The handle kinds of the C ABI. */
export const KINDS = ["engine", "provisioning", "erasure", "core"];

// The C declarations as Koffi reads them. Requests are passed as NUL-terminated buffers
// (const uint8_t *) the caller wipes afterwards; returned strings come back as pointers (void *,
// a BigInt) to be read and freed once. A test maps these back to the header's types.
export const PROTOTYPES = {
  version: "const char *pqca_version(void)",
  abiMajor: "int pqca_abi_major(void)",
  free: "void pqca_string_free(void *s)",
};
for (const kind of KINDS) {
  PROTOTYPES[kind] = {
    open: `int pqca_${kind}_open(const uint8_t *config_json, _Out_ uint64_t *out, _Out_ void **error_json)`,
    close: `void pqca_${kind}_close(uint64_t handle)`,
    call:
      `int pqca_${kind}_call(uint64_t handle, const uint8_t *operation, const uint8_t *request_json, ` +
      `_Out_ void **response_json, _Out_ void **error_json)`,
  };
}

function libraryName() {
  if (process.platform === "win32") return "pqc_agility.dll";
  if (process.platform === "darwin") return "libpqc_agility.dylib";
  return "libpqc_agility.so";
}

/** The library in this platform's package (installed with this one by npm), or null. */
function fromPlatformPackage() {
  let plat;
  try {
    plat = platform();
  } catch {
    return null;
  }
  try {
    const manifest = createRequire(import.meta.url).resolve(`${packageName(plat)}/package.json`);
    const path = join(dirname(manifest), "lib", PLATFORMS[plat].file);
    return existsSync(path) ? path : null;
  } catch {
    return null;
  }
}

/**
 * The library path: PQCA_LIBRARY if set; else one pqca-install placed in this package (offline
 * installs); else the one in this platform's package, which npm installs with this package.
 */
export function locate() {
  const explicit = process.env.PQCA_LIBRARY;
  if (explicit) return explicit;
  const installed = join(dirname(fileURLToPath(import.meta.url)), "..", "lib", "native", libraryName());
  if (existsSync(installed)) return installed;
  const packaged = fromPlatformPackage();
  if (packaged) return packaged;
  let expected = "";
  try {
    expected = ` (npm installs ${packageName(platform())} with this package; it is missing, for example after --omit=optional or --no-optional)`;
  } catch {
    expected = " (there is no prebuilt library for this platform)";
  }
  throw new Error(
    `PQC Agility library not found${expected}: reinstall, run "npx pqca-install", or set PQCA_LIBRARY to ${libraryName()}`,
  );
}

function load() {
  const path = locate();
  const so = koffi.load(path);
  let major;
  try {
    major = so.func(PROTOTYPES.abiMajor)();
  } catch {
    major = 1; // 0.1.0-beta.4 and older report no ABI version
  }
  if (major !== ABI_MAJOR) {
    throw new Error(
      `the PQC Agility library at ${path} has C ABI ${major}; this package needs C ABI ` +
        `${ABI_MAJOR}: install the library released with this package`,
    );
  }
  const fns = { version: so.func(PROTOTYPES.version), free: so.func(PROTOTYPES.free) };
  for (const kind of KINDS) {
    fns[kind] = {
      open: so.func(PROTOTYPES[kind].open),
      close: so.func(PROTOTYPES[kind].close),
      call: so.func(PROTOTYPES[kind].call),
    };
  }
  return fns;
}

export const lib = load();

/** Reads and frees (wipes) a string returned by the library; null for a null pointer. */
export function take(ptr) {
  if (ptr === null || ptr === undefined || ptr === 0n || ptr === 0) return null;
  try {
    return koffi.decode.string(ptr);
  } finally {
    lib.free(ptr);
  }
}

/** A NUL-terminated UTF-8 copy of text, for one call; wipe it with buffer.fill(0) afterwards. */
export function cstr(text) {
  // The library reads a C string only up to its first NUL: refuse rather than cut the text short.
  if (text.includes("\0")) throw new PqcaError("invalid_request", "text contains a NUL character");
  const n = Buffer.byteLength(text, "utf8");
  const b = Buffer.alloc(n + 1);
  b.write(text, 0, n, "utf8");
  return b;
}
