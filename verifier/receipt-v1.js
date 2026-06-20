// TunnelMind Receipt Format v1.0 — Worker signer.
//
// Reference: https://tunnelmind.ai/standards/receipt-format/v1
//
// Worker-side companion to scry-server/src/lib/receipt_v1.js. Both implementations
// use the WebCrypto SubtleCrypto API for Ed25519 + SHA-256, so the bytes-on-the-wire
// are identical regardless of which producing service signs.
//
// Inputs (Worker secrets, set via `wrangler secret put`):
//   - env.TUNNELMIND_RECEIPT_SIGNING_KEY     — PKCS#8 DER base64 (Ed25519 private)
//   - env.TUNNELMIND_RECEIPT_SIGNING_KEY_ID  — e.g. "tm-receipt-2026-05"
//
// Public surface:
//   - wrapReceipt(env, payload, opts)  → Promise<Receipt>
//   - keyAvailable(env)                → Promise<boolean>

// ── JCS (RFC 8785) — identical to scry-server impl ────────────────────────────

function encodeString(s) {
  let out = '"';
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp === 0x22 || cp === 0x5c) out += '\\' + ch;
    else if (cp === 0x08) out += '\\b';
    else if (cp === 0x09) out += '\\t';
    else if (cp === 0x0a) out += '\\n';
    else if (cp === 0x0c) out += '\\f';
    else if (cp === 0x0d) out += '\\r';
    else if (cp < 0x20) out += '\\u' + cp.toString(16).padStart(4, '0');
    else out += ch;
  }
  return out + '"';
}

export function canonicalize(value) {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error(`JCS: non-finite number ${value}`);
    return String(value);
  }
  if (typeof value === 'string') return encodeString(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  if (typeof value === 'object') {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return '{' + keys.map((k) => encodeString(k) + ':' + canonicalize(value[k])).join(',') + '}';
  }
  throw new Error(`JCS: unsupported type ${typeof value}`);
}

export function canonicalizeBytes(value) {
  return new TextEncoder().encode(canonicalize(value));
}

// ── primitives ────────────────────────────────────────────────────────────────

const hex = (buf) =>
  Array.from(new Uint8Array(buf)).map((x) => x.toString(16).padStart(2, '0')).join('');

export async function sha256HexPrefixed(bytes) {
  return '0x' + hex(await crypto.subtle.digest('SHA-256', bytes));
}

export function uuidv7(now = Date.now()) {
  const ms = BigInt(now);
  const r = crypto.getRandomValues(new Uint8Array(10));
  const b = new Uint8Array(16);
  b[0] = Number((ms >> 40n) & 0xffn);
  b[1] = Number((ms >> 32n) & 0xffn);
  b[2] = Number((ms >> 24n) & 0xffn);
  b[3] = Number((ms >> 16n) & 0xffn);
  b[4] = Number((ms >> 8n) & 0xffn);
  b[5] = Number(ms & 0xffn);
  b[6] = 0x70 | (r[0] & 0x0f);
  b[7] = r[1];
  b[8] = 0x80 | (r[2] & 0x3f);
  b[9] = r[3];
  for (let i = 10; i < 16; i++) b[i] = r[i - 6];
  const h = hex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

// ── lazy, per-isolate key cache ────────────────────────────────────────────────

let _priv = null;
let _pubB64 = null;

async function loadPrivateKey(env) {
  if (_priv !== null) return _priv;
  if (!env?.TUNNELMIND_RECEIPT_SIGNING_KEY) { _priv = false; return false; }
  try {
    const der = Uint8Array.from(atob(env.TUNNELMIND_RECEIPT_SIGNING_KEY), (c) => c.charCodeAt(0));
    _priv = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, false, ['sign']);
  } catch (e) {
    console.error('receipt-v1: private-key import failed:', e.message);
    _priv = false;
  }
  return _priv;
}

async function derivePublicKeyB64(env) {
  if (_pubB64 !== null) return _pubB64;
  if (!env?.TUNNELMIND_RECEIPT_SIGNING_KEY) { _pubB64 = false; return false; }
  try {
    const der = Uint8Array.from(atob(env.TUNNELMIND_RECEIPT_SIGNING_KEY), (c) => c.charCodeAt(0));
    const k = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
    const jwk = await crypto.subtle.exportKey('jwk', k);
    const x = jwk.x.replace(/-/g, '+').replace(/_/g, '/');
    _pubB64 = x + '=='.slice(0, (4 - (x.length % 4)) % 4);
  } catch (e) {
    console.error('receipt-v1: public-key derivation failed:', e.message);
    _pubB64 = false;
  }
  return _pubB64;
}

export async function keyAvailable(env) {
  return (await loadPrivateKey(env)) !== false && !!env?.TUNNELMIND_RECEIPT_SIGNING_KEY_ID;
}

async function sign(env, bytes) {
  const k = await loadPrivateKey(env);
  if (!k) throw new Error('TUNNELMIND_RECEIPT_SIGNING_KEY is not configured');
  const sig = await crypto.subtle.sign('Ed25519', k, bytes);
  // base64 encode
  let bin = '';
  const bytesView = new Uint8Array(sig);
  for (let i = 0; i < bytesView.length; i++) bin += String.fromCharCode(bytesView[i]);
  return btoa(bin);
}

/**
 * Sign arbitrary bytes with the receipt signing key. Returns the same shape
 * the receipt envelope's `signature` field uses, minus `algorithm` (caller
 * decides whether to spread or include).
 *
 * Used for inline artifact signatures (e.g., analyst config bundles) where
 * the consumer wants a standalone verifiable signature outside the receipt
 * envelope. Same key, different scope.
 */
export async function signBytes(env, bytes) {
  const keyId = env?.TUNNELMIND_RECEIPT_SIGNING_KEY_ID;
  if (!keyId) throw new Error('TUNNELMIND_RECEIPT_SIGNING_KEY_ID is not configured');
  const publicKey = await derivePublicKeyB64(env);
  if (!publicKey) throw new Error('could not derive public key');
  const value = await sign(env, bytes);
  return { algorithm: 'Ed25519', key_id: keyId, public_key: publicKey, value };
}

const RECEIPT_VERSION = '1.0';
const DEFAULT_ATTESTATION_STRENGTH = 'software';

/**
 * Wrap any payload as a TunnelMind Receipt v1.0.
 *
 * @param {object} env — Worker env (needs TUNNELMIND_RECEIPT_SIGNING_KEY[_ID])
 * @param {any} payload — the API response to wrap
 * @param {object} opts
 *   @param {string} opts.lens — "scry" | "sigil" | "tracker" | "oai"
 *   @param {string} opts.endpoint — request path
 *   @param {string} opts.nodeOai — OAI of the producing node
 *   @param {string} [opts.subject]
 *   @param {string} [opts.attestationStrength]
 *   @param {object} [opts.previousReceipt]
 *   @param {number} [opts.sequence]
 *   @param {object} [opts.extensions]
 *   @param {object} [opts.timestampProof]
 */
export async function wrapReceipt(env, payload, opts) {
  if (!opts || !opts.lens || !opts.endpoint || !opts.nodeOai) {
    throw new Error('wrapReceipt: opts.lens, opts.endpoint, and opts.nodeOai are required');
  }
  const keyId = env?.TUNNELMIND_RECEIPT_SIGNING_KEY_ID;
  if (!keyId) throw new Error('TUNNELMIND_RECEIPT_SIGNING_KEY_ID is not configured');
  const publicKey = await derivePublicKeyB64(env);
  if (!publicKey) throw new Error('could not derive public key');

  const payload_hash = await sha256HexPrefixed(canonicalizeBytes(payload));

  const receipt = {
    receipt_version: RECEIPT_VERSION,
    receipt_id: uuidv7(),
    timestamp: new Date().toISOString(),
    timestamp_proof: opts.timestampProof || { method: 'none' },
    source: {
      lens:     opts.lens,
      endpoint: opts.endpoint,
      node_id:  opts.nodeOai,
    },
    attestation_strength: opts.attestationStrength || DEFAULT_ATTESTATION_STRENGTH,
    payload_hash,
    payload,
    chain: {
      previous_receipt_hash: opts.previousReceipt
        ? await sha256HexPrefixed(new TextEncoder().encode(opts.previousReceipt.signature.value))
        : null,
      sequence: typeof opts.sequence === 'number' ? opts.sequence : 0,
    },
    signature: {
      algorithm:  'Ed25519',
      key_id:     keyId,
      public_key: publicKey,
    },
  };
  if (opts.subject)    receipt.subject = opts.subject;
  if (opts.extensions) receipt.extensions = opts.extensions;

  const signingObject = { ...receipt };
  delete signingObject.payload;
  signingObject.signature = { ...receipt.signature };
  receipt.signature.value = await sign(env, canonicalizeBytes(signingObject));
  return receipt;
}
