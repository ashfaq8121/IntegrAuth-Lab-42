import { base64UrlDecode, base64UrlDecodeToString, base64UrlEncode, base64UrlEncodeString } from "./base64url";
import type { SessionData } from "./types";

// We keep our own session, separate from the Lab's OIDC session, on purpose:
// this app's login state must survive independent of how the IdP names its
// session, and it's what "maintain your own session cookie after login"
// asks for. The cookie is signed (HMAC-SHA256) so tampering with the payload
// invalidates it, but it is NOT encrypted — treat it as visible-but-unforgeable,
// same trust model as a JWT. Only non-sensitive claims (sub, email, sid,
// the raw id_token for logout) go in; never a password or client secret.

const COOKIE_NAME = "rp_session";
const MAX_AGE_SECONDS = 60 * 60; // 1 hour, matches typical short-lived ID token lifetimes

async function hmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function sign(payload: string, secret: string): Promise<string> {
  const key = await hmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  return base64UrlEncode(new Uint8Array(sig));
}

export async function createSessionCookie(data: SessionData, secret: string): Promise<string> {
  const payload = base64UrlEncodeString(JSON.stringify(data));
  const signature = await sign(payload, secret);
  const value = `${payload}.${signature}`;
  const attrs = [
    `${COOKIE_NAME}=${value}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax", // Lax, not Strict: the OIDC redirect back from the IdP is a top-level
    // cross-site GET navigation, and Strict would drop our cookie on that
    // exact request — the callback needs the state/nonce cookie to be sent.
    `Max-Age=${MAX_AGE_SECONDS}`,
  ];
  return attrs.join("; ");
}

export function clearSessionCookieHeader(): string {
  return [`${COOKIE_NAME}=`, "Path=/", "HttpOnly", "Secure", "SameSite=Lax", "Max-Age=0"].join("; ");
}

function parseCookies(cookieHeader: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    out[key] = value;
  }
  return out;
}

export async function readSessionFromRequest(request: Request, secret: string): Promise<SessionData | null> {
  const cookies = parseCookies(request.headers.get("cookie"));
  const raw = cookies[COOKIE_NAME];
  if (!raw) return null;
  const dotIndex = raw.lastIndexOf(".");
  if (dotIndex === -1) return null;
  const payload = raw.slice(0, dotIndex);
  const signature = raw.slice(dotIndex + 1);
  const expected = await sign(payload, secret);
  if (!timingSafeEqual(signature, expected)) return null;
  try {
    return JSON.parse(base64UrlDecodeToString(payload)) as SessionData;
  } catch {
    return null;
  }
}

function timingSafeEqual(a: string, b: string): boolean {
  const aBytes = base64UrlDecode(a.length ? a : "AA");
  const bBytes = base64UrlDecode(b.length ? b : "AA");
  if (a.length !== b.length) return false; // length differs -> mismatched already, no need to hide via bytes
  let diff = 0;
  const len = Math.max(aBytes.length, bBytes.length);
  for (let i = 0; i < len; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

// --- Short-lived transaction state (state/nonce/verifier) held across the
// redirect to the IdP and back. Also a signed cookie, much shorter-lived.

export interface TxnState {
  state: string;
  nonce: string;
  codeVerifier: string;
  createdAt: number;
}

const TXN_COOKIE_NAME = "rp_txn";
const TXN_MAX_AGE_SECONDS = 10 * 60; // ample for a human to complete a login, single-use regardless

export async function createTxnCookie(txn: TxnState, secret: string): Promise<string> {
  const payload = base64UrlEncodeString(JSON.stringify(txn));
  const signature = await sign(payload, secret);
  const value = `${payload}.${signature}`;
  return [
    `${TXN_COOKIE_NAME}=${value}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax",
    `Max-Age=${TXN_MAX_AGE_SECONDS}`,
  ].join("; ");
}

export function clearTxnCookieHeader(): string {
  return [`${TXN_COOKIE_NAME}=`, "Path=/", "HttpOnly", "Secure", "SameSite=Lax", "Max-Age=0"].join("; ");
}

export async function readTxnFromRequest(request: Request, secret: string): Promise<TxnState | null> {
  const cookies = parseCookies(request.headers.get("cookie"));
  const raw = cookies[TXN_COOKIE_NAME];
  if (!raw) return null;
  const dotIndex = raw.lastIndexOf(".");
  if (dotIndex === -1) return null;
  const payload = raw.slice(0, dotIndex);
  const signature = raw.slice(dotIndex + 1);
  const expected = await sign(payload, secret);
  if (!timingSafeEqual(signature, expected)) return null;
  try {
    const txn = JSON.parse(base64UrlDecodeToString(payload)) as TxnState;
    if (Date.now() / 1000 - txn.createdAt > TXN_MAX_AGE_SECONDS) return null;
    return txn;
  } catch {
    return null;
  }
}
