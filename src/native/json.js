// Strict JSON for requests and wire envelopes, as the Rust core reads them
// (pqc-agility-core src/json.rs over serde_json): a name repeated within one object is refused,
// nesting is limited as serde_json limits it, and numbers keep their literal text so that
// "7", "7.0" and "7e0" are told apart exactly as Rust tells them apart.
//
// Objects are returned as JsonObject (a Map from name to value), arrays as JS arrays, numbers as
// JsonNumber, strings as JS strings, and true, false and null as themselves.

export class JsonSyntaxError extends Error {}
export class JsonDuplicateError extends Error {}

/** A JSON number with its literal text. */
export class JsonNumber {
  constructor(text) {
    this.text = text;
  }

  /** The value as an unsigned 64-bit integer (BigInt), or undefined, like serde_json's as_u64. */
  asU64() {
    if (!/^(0|[1-9][0-9]*)$/.test(this.text)) return undefined;
    const v = BigInt(this.text);
    return v <= 0xffffffffffffffffn ? v : undefined;
  }
}

/** A JSON object: names in the order serde_json's map keeps them (sorted by UTF-8 bytes). */
export class JsonObject extends Map {}

// serde_json's recursion limit: 128, decremented on entering an array or object, an error at 0.
const DEPTH = 128;

export function parseStrict(text) {
  let i = 0;
  let depth = DEPTH;
  const n = text.length;

  const fail = () => {
    throw new JsonSyntaxError("not JSON");
  };
  const ws = () => {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  };
  const literal = (word, value) => {
    if (text.startsWith(word, i)) {
      i += word.length;
      return value;
    }
    return fail();
  };
  const hex4 = () => {
    if (i + 4 > n) fail();
    const h = text.slice(i, i + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(h)) fail();
    i += 4;
    return parseInt(h, 16);
  };
  const string = () => {
    i++; // opening quote
    let out = "";
    let start = i;
    for (;;) {
      if (i >= n) fail();
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        out += text.slice(start, i);
        i++;
        return out;
      }
      if (c < 0x20) fail();
      if (c >= 0xd800 && c <= 0xdfff) {
        // A lone surrogate in the input text cannot be UTF-8; Rust strings never hold one.
        const next = text.charCodeAt(i + 1);
        if (c <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
          i += 2;
          continue;
        }
        fail();
      }
      if (c === 0x5c) {
        out += text.slice(start, i);
        i++;
        if (i >= n) fail();
        const e = text[i++];
        switch (e) {
          case '"': out += '"'; break;
          case "\\": out += "\\"; break;
          case "/": out += "/"; break;
          case "b": out += "\b"; break;
          case "f": out += "\f"; break;
          case "n": out += "\n"; break;
          case "r": out += "\r"; break;
          case "t": out += "\t"; break;
          case "u": {
            const u = hex4();
            if (u >= 0xd800 && u <= 0xdbff) {
              // A high surrogate must be followed by an escaped low surrogate.
              if (text[i] !== "\\" || text[i + 1] !== "u") fail();
              i += 2;
              const low = hex4();
              if (low < 0xdc00 || low > 0xdfff) fail();
              out += String.fromCharCode(u, low);
            } else if (u >= 0xdc00 && u <= 0xdfff) {
              fail();
            } else {
              out += String.fromCharCode(u);
            }
            break;
          }
          default: fail();
        }
        start = i;
        continue;
      }
      i++;
    }
  };
  const number = () => {
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i, i + 4096));
    if (!m || m[0].length === 0 || m[0] === "-") fail();
    const raw = m[0];
    i += raw.length;
    // serde_json refuses a number that is out of range for f64.
    if (!Number.isFinite(Number(raw))) fail();
    return new JsonNumber(raw);
  };
  const enter = () => {
    depth -= 1;
    if (depth === 0) fail();
  };
  const value = () => {
    ws();
    if (i >= n) fail();
    const c = text[i];
    if (c === "{") {
      enter();
      i++;
      const obj = new JsonObject();
      ws();
      if (text[i] === "}") {
        i++;
        depth += 1;
        return obj;
      }
      for (;;) {
        ws();
        if (text[i] !== '"') fail();
        const key = string();
        ws();
        if (text[i] !== ":") fail();
        i++;
        const v = value();
        if (obj.has(key)) throw new JsonDuplicateError("a name appears twice in one object");
        obj.set(key, v);
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "}") {
          i++;
          break;
        }
        fail();
      }
      depth += 1;
      return sortObject(obj);
    }
    if (c === "[") {
      enter();
      i++;
      const arr = [];
      ws();
      if (text[i] === "]") {
        i++;
        depth += 1;
        return arr;
      }
      for (;;) {
        arr.push(value());
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "]") {
          i++;
          break;
        }
        fail();
      }
      depth += 1;
      return arr;
    }
    if (c === '"') return string();
    if (c === "t") return literal("true", true);
    if (c === "f") return literal("false", false);
    if (c === "n") return literal("null", null);
    if (c === "-" || (c >= "0" && c <= "9")) return number();
    return fail();
  };

  const v = value();
  ws();
  if (i !== n) fail();
  return v;
}

const encoder = new TextEncoder();

/** Compares two strings by their UTF-8 bytes, as Rust orders String keys. */
export function compareUtf8(a, b) {
  const x = encoder.encode(a);
  const y = encoder.encode(b);
  const len = Math.min(x.length, y.length);
  for (let k = 0; k < len; k++) {
    if (x[k] !== y[k]) return x[k] - y[k];
  }
  return x.length - y.length;
}

function sortObject(obj) {
  const keys = [...obj.keys()].sort(compareUtf8);
  const sorted = new JsonObject();
  for (const k of keys) sorted.set(k, obj.get(k));
  return sorted;
}

/**
 * Serializes a value as serde_json's to_string does: objects with names in UTF-8 byte order,
 * no spaces, strings escaped as serde_json escapes them.
 */
export function stringify(v) {
  if (v === null || v === undefined) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "string") return quote(v);
  if (typeof v === "bigint") return v.toString();
  if (typeof v === "number") {
    if (!Number.isInteger(v)) throw new TypeError("only integers are written");
    return String(v);
  }
  if (v instanceof JsonNumber) return v.text;
  if (Array.isArray(v)) return `[${v.map(stringify).join(",")}]`;
  const entries = v instanceof Map ? [...v.entries()] : Object.entries(v);
  entries.sort((a, b) => compareUtf8(a[0], b[0]));
  return `{${entries.map(([k, x]) => `${quote(k)}:${stringify(x)}`).join(",")}}`;
}

// serde_json escapes ", \, and control characters: \b \t \n \f \r by name, others as \u00XX
// (lowercase hex). Everything else, including non-ASCII, is written as is.
function quote(s) {
  let out = '"';
  let start = 0;
  for (let k = 0; k < s.length; k++) {
    const c = s.charCodeAt(k);
    let esc;
    if (c === 0x22) esc = '\\"';
    else if (c === 0x5c) esc = "\\\\";
    else if (c < 0x20) {
      esc = { 8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r" }[c] ??
        `\\u00${c.toString(16).padStart(2, "0")}`;
    } else continue;
    out += s.slice(start, k) + esc;
    start = k + 1;
  }
  return `${out}${s.slice(start)}"`;
}

/**
 * The request text as the Rust core receives it through the C ABI: UTF-8 encoded (a lone
 * surrogate becomes U+FFFD) and NUL-terminated (text after a NUL character is not seen). The
 * native backend reads requests through this, so it sees exactly what the core sees.
 */
export function asCoreReceives(text) {
  const utf8 = Buffer.from(text, "utf8").toString("utf8");
  const nul = utf8.indexOf("\u0000");
  return nul === -1 ? utf8 : utf8.slice(0, nul);
}
