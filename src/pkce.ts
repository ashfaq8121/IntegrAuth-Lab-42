import { base64UrlEncode } from "./base64url";

// RFC 7636 PKCE, S256 only — the plain method is not offered by this client.
// We never persist the verifier anywhere but the caller's session cookie;
// it is single-use and bound to the request that created it.

export function randomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export async function generatePkcePair(): Promise<{ verifier: string; challenge: string }> {
  const verifier = randomToken(32); // 43-128 chars required by RFC 7636; 32 bytes -> 43 chars
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = base64UrlEncode(new Uint8Array(digest));
  return { verifier, challenge };
}
