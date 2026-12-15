// Shared helpers for the local Worker pentest harness. TEST ONLY: every key made
// here is throwaway and signs nothing real.
import crypto from "node:crypto";

const subtle = crypto.webcrypto.subtle;
const encoder = new TextEncoder();

export const OID_APPLE_LEAF = "1.2.840.113635.100.6.11.1";
export const OID_APPLE_INTERMEDIATE = "1.2.840.113635.100.6.2.1";

// --- minimal DER writer (same shape as cloudflare/license-issuer/test/apple-test-ca.mjs) ---
function tlv(tag, body) {
  const len = body.length;
  let head;
  if (len < 0x80) head = [len];
  else if (len < 0x100) head = [0x81, len];
  else if (len < 0x10000) head = [0x82, len >> 8, len & 0xff];
  else head = [0x83, len >> 16, (len >> 8) & 0xff, len & 0xff];
  return Uint8Array.from([tag, ...head, ...body]);
}
const concat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));
const seq = (...items) => tlv(0x30, concat(...items));
const set = (...items) => tlv(0x31, concat(...items));
function integer(bytes) {
  let b = [...bytes];
  while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.slice(1);
  if (b[0] & 0x80) b = [0, ...b];
  return tlv(0x02, Uint8Array.from(b));
}
function oid(text) {
  const parts = text.split(".").map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    const chunk = [];
    let v = part;
    do {
      chunk.unshift(v & 0x7f);
      v = Math.floor(v / 128);
    } while (v > 0);
    for (let i = 0; i < chunk.length - 1; i++) chunk[i] |= 0x80;
    out.push(...chunk);
  }
  return tlv(0x06, Uint8Array.from(out));
}
const generalizedTime = (ms) =>
  tlv(0x18, encoder.encode(new Date(ms).toISOString().replace(/[-:T]/g, "").slice(0, 14) + "Z"));
const name = (cn) => seq(set(seq(oid("2.5.4.3"), tlv(0x0c, encoder.encode(cn)))));
const ALG = { "SHA-256": "1.2.840.10045.4.3.2", "SHA-384": "1.2.840.10045.4.3.3" };
function rawToDer(raw) {
  const half = raw.length / 2;
  return seq(integer(raw.subarray(0, half)), integer(raw.subarray(half)));
}
async function makeCert({ subject, issuer, publicKey, signingKey, hash, oids, notBefore, notAfter, serial }) {
  const spki = new Uint8Array(await subtle.exportKey("spki", publicKey));
  const algorithm = seq(oid(ALG[hash]));
  const extensions = oids.map((o) => seq(oid(o), tlv(0x04, Uint8Array.from([0x05, 0x00]))));
  const tbs = seq(
    tlv(0xa0, integer([2])),
    integer([serial]),
    algorithm,
    name(issuer),
    seq(generalizedTime(notBefore), generalizedTime(notAfter)),
    name(subject),
    spki,
    ...(extensions.length ? [tlv(0xa3, seq(...extensions))] : []),
  );
  const raw = new Uint8Array(await subtle.sign({ name: "ECDSA", hash }, signingKey, tbs));
  return seq(tbs, algorithm, tlv(0x03, concat([0], rawToDer(raw))));
}
const keyPair = (curve) => subtle.generateKey({ name: "ECDSA", namedCurve: curve }, true, ["sign", "verify"]);

// A throwaway Apple-like chain. Returns {rootSha256, x5c, leafJwk} (all JSON-safe).
export async function makeAppleLikeCa() {
  const [rootKeys, intKeys, leafKeys] = await Promise.all([keyPair("P-384"), keyPair("P-256"), keyPair("P-256")]);
  const notBefore = Date.parse("2020-01-01T00:00:00Z");
  const notAfter = notBefore + 20 * 365 * 24 * 3600 * 1000;
  const root = await makeCert({ subject: "Harness Root", issuer: "Harness Root", publicKey: rootKeys.publicKey, signingKey: rootKeys.privateKey, hash: "SHA-384", oids: [], notBefore, notAfter, serial: 1 });
  const intermediate = await makeCert({ subject: "Harness WWDR", issuer: "Harness Root", publicKey: intKeys.publicKey, signingKey: rootKeys.privateKey, hash: "SHA-384", oids: [OID_APPLE_INTERMEDIATE], notBefore, notAfter, serial: 2 });
  const leaf = await makeCert({ subject: "Harness StoreKit", issuer: "Harness WWDR", publicKey: leafKeys.publicKey, signingKey: intKeys.privateKey, hash: "SHA-256", oids: [OID_APPLE_LEAF], notBefore, notAfter, serial: 3 });
  const rootSha256 = Buffer.from(await subtle.digest("SHA-256", root)).toString("hex");
  return {
    rootSha256,
    x5c: [leaf, intermediate, root].map((b) => Buffer.from(b).toString("base64")),
    leafJwk: await subtle.exportKey("jwk", leafKeys.privateKey),
  };
}

const b64url = (bytes) => Buffer.from(bytes).toString("base64url");

export async function signAppleJws(ca, payload, headerExtra = {}) {
  const key = await subtle.importKey("jwk", ca.leafJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const header = b64url(encoder.encode(JSON.stringify({ alg: "ES256", x5c: ca.x5c, ...headerExtra })));
  const body = b64url(encoder.encode(JSON.stringify(payload)));
  const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(`${header}.${body}`));
  return `${header}.${body}.${b64url(new Uint8Array(sig))}`;
}

// RS256 JWT with a PEM private key (Google OIDC stand-in).
export function signRs256(pemPrivate, header, claims) {
  const input = `${b64url(encoder.encode(JSON.stringify(header)))}.${b64url(encoder.encode(JSON.stringify(claims)))}`;
  const sig = crypto.sign("sha256", Buffer.from(input), pemPrivate);
  return `${input}.${b64url(sig)}`;
}

export function hmacHex(secret, message) {
  return crypto.createHmac("sha256", secret).update(message).digest("hex");
}

export function paddleSignature(secret, body, ts = Math.floor(Date.now() / 1000)) {
  return `ts=${ts};h1=${hmacHex(secret, `${ts}:${body}`)}`;
}

export const randomClaim = () => crypto.randomBytes(32).toString("base64url");
