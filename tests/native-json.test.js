// The native backend's strict JSON reader against the Rust core's, on the same texts: each text
// is sent to the C ABI as a Core request, and the core's answer says how Rust read it (not JSON,
// a repeated name, or parsed). The native reader must read every text the same way.

import { test } from "node:test";
import assert from "node:assert/strict";
import { lib, take, cstr } from "../src/ffi.js";
import { parseStrict, asCoreReceives, JsonSyntaxError, JsonDuplicateError } from "../src/native/json.js";

function openCore() {
  const out = [null];
  const err = [null];
  const cfg = cstr(JSON.stringify({ config_version: 1, profile: "development", io: "native" }));
  assert.equal(lib.core.open(cfg, out, err), 0, take(err[0]) ?? "");
  return out[0];
}

/** How the Rust core reads a request text: "syntax", "duplicate", or "ok". */
function rustReads(core, text) {
  const resp = [null];
  const err = [null];
  // The text as raw bytes, past cstr's NUL check, to see what the core reads.
  const raw = Buffer.alloc(Buffer.byteLength(text, "utf8") + 1);
  raw.write(text, 0, "utf8");
  const code = lib.core.call(core, cstr("digest"), raw, resp, err);
  take(resp[0]);
  if (code === 0) return "ok";
  const e = JSON.parse(take(err[0]));
  if (e.message === "request is not JSON") return "syntax";
  if (e.message === "a name appears twice in one object of the request") return "duplicate";
  return "ok";
}

/** How the native reader reads it, given the text as the core receives it. */
function nativeReads(text) {
  try {
    parseStrict(asCoreReceives(text));
    return "ok";
  } catch (e) {
    if (e instanceof JsonSyntaxError) return "syntax";
    if (e instanceof JsonDuplicateError) return "duplicate";
    throw e;
  }
}

const nest = (d, open, close, inner = "1") => open.repeat(d) + inner + close.repeat(d);

const CORPUS = [
  "", " ", "{}", "[]", "null", "true", "false", "0", "-0", "1", "-1", "01", "1.", ".5", "1.5",
  "1e5", "1E+5", "1e-5", "1e", "1e400", "-1e400", "1e308", "123456789012345678901234567890",
  "9".repeat(310), "9".repeat(400), "18446744073709551615", "18446744073709551616", "+1",
  "NaN", "Infinity", "\"a\"", "\"\\u0041\"", "\"\\ud83d\\ude00\"", "\"\\ud83d\"", "\"\\ude00\"",
  "\"\\ud83d\\u0041\"", "\"\\uD83D\\uDE00\"", "\"\\x41\"", "\"\\'\"", "\"\t\"", "\"\u0001\"",
  "\"\u007f\"", "\"é\"", "\"😀\"", "\"\ud800\"", "\"a\udc00b\"", "\ufeff{}", "{} ", " {}\n",
  "{}{}", "{} x", "{\"a\":1,}", "[1,]", "[,1]", "{,}", "{\"a\" 1}", "{a:1}", "{'a':1}",
  "{\"a\":1,\"a\":2}", "{\"a\":1,\"b\":{\"c\":1,\"c\":1}}", "[{\"x\":1,\"x\":1}]",
  "{\"a\":1,\"A\":2}", "{\"\\u0061\":1,\"a\":2}", "{\"a\":{},\"b\":[]}", "[1 2]", "[1\n,\n2]",
  "\r\n{}\t", "{\"a\":tru}", "{\"a\":nul}", "{\"a\":True}", "[\"\\/\"]", "[\"\\b\\f\\n\\r\\t\"]",
  nest(126, "[", "]"), nest(127, "[", "]"), nest(128, "[", "]"), nest(129, "[", "]"),
  nest(127, "{\"a\":", "}"), nest(128, "{\"a\":", "}"), nest(64, "[{\"a\":", "}]"),
];

// Mutations of valid requests: deletions, insertions, and replacements of single characters.
function mutations(seed, count) {
  let s = seed >>> 0;
  const rnd = (n) => {
    s = (s * 1103515245 + 12345) >>> 0;
    return s % n;
  };
  const bases = [
    '{"algorithm":"SHA-256","data_b64":"YWJj"}',
    '{"a":[1,2.5,-3e2,{"b":null,"c":true}],"d":"x\\u00e9\\n"}',
    '{"keys_id":"x","table":"t","record_pk":["1","2"],"row_version":7}',
  ];
  const alphabet = ['"', "{", "}", "[", "]", ":", ",", "\\", "u", "0", "1", "e", "-", ".", " ",
    "a", "\n", "\u0000", "é", "\ud83d", "\ude00"];
  const out = [];
  for (let k = 0; k < count; k++) {
    let t = bases[rnd(bases.length)];
    for (let m = 1 + rnd(3); m > 0; m--) {
      const at = rnd(t.length + 1);
      const op = rnd(3);
      const ch = alphabet[rnd(alphabet.length)];
      if (op === 0) t = t.slice(0, at) + t.slice(at + 1);
      else if (op === 1) t = t.slice(0, at) + ch + t.slice(at);
      else t = t.slice(0, at) + ch + t.slice(at + 1);
    }
    out.push(t);
  }
  return out;
}

test("the strict JSON reader reads every text as the Rust core does", () => {
  const core = openCore();
  try {
    const texts = [...CORPUS, ...mutations(20261225, 20000)];
    const differences = [];
    for (const t of texts) {
      const r = rustReads(core, t);
      const n = nativeReads(t);
      if (r !== n) differences.push({ text: JSON.stringify(t).slice(0, 120), rust: r, native: n });
    }
    assert.deepEqual(differences, []);
  } finally {
    lib.core.close(core);
  }
});
