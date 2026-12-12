// Canonical JSON (RFC 8785 JCS restricted to the JSON subset sov objects use:
// null, booleans, safe integers, strings, arrays, objects) and content addressing.
import { createHash } from 'node:crypto';

export function canonical(value) {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean': return value ? 'true' : 'false';
    case 'number':
      if (!Number.isSafeInteger(value)) throw new Error(`canonical: only safe integers are allowed, got ${value}`);
      return String(value);
    case 'string': return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) throw new Error('canonical: only plain objects are allowed');
      // JCS sorts keys by UTF-16 code units, which is JavaScript's default string order.
      const keys = Object.keys(value).sort();
      return '{' + keys.filter(k => value[k] !== undefined).map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
    }
    default: throw new Error(`canonical: unsupported type ${typeof value}`);
  }
}

export const sha256hex = (bytes) => createHash('sha256').update(bytes).digest('hex');
export const canonicalBytes = (obj) => Buffer.from(canonical(obj), 'utf8');
export const hashOf = (obj) => 'sha256:' + sha256hex(canonicalBytes(obj));
export const isHash = (s) => typeof s === 'string' && /^sha256:[0-9a-f]{64}$/.test(s);
export const b64u = (buf) => Buffer.from(buf).toString('base64url');
export const unb64u = (s) => Buffer.from(s, 'base64url');

// Deep-freeze-free structural clone via canonical form (also validates the value).
export const clone = (obj) => JSON.parse(canonical(obj));
