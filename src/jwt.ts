import { base64UrlDecode, base64UrlDecodeToString } from "./base64url";
import type { IdTokenClaims, Jwk, JwksDocument } from "./types";

// Manual ID-token verification — no jose, no jsonwebtoken, nothing that does
// this for us. We only ever import ES256 (ECDSA P-256) keys via WebCrypto's
// native subtle.importKey/verify; there is no hand-rolled crypto primitive
// here, only hand-rolled ORCHESTRATION of the standard primitives, which is
// what the assignment asks us to actually understand.

export interface DecodedJwt {
  header: { alg: string; kid?: string; typ?: string };
  payload: IdTokenClaims;
  signingInput: string; // "header.payload", exactly the bytes that were signed
  signatureB64Url: string;
}

export class JwtValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "JwtValidationError";
  }
}

export function decodeJwt(token: string): DecodedJwt {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new JwtValidationError("malformed_token: expected header.payload.signature");
  }
  const [headerB64, payloadB64, signatureB64Url] = parts;
  let header: DecodedJwt["header"];
  let payload: IdTokenClaims;
  try {
    header = JSON.parse(base64UrlDecodeToString(headerB64));
    payload = JSON.parse(base64UrlDecodeToString(payloadB64));
  } catch {
    throw new JwtValidationError("malformed_token: header/payload is not valid JSON");
  }
  return {
    header,
    payload,
    signingInput: `${headerB64}.${payloadB64}`,
    signatureB64Url,
  };
}

function findKey(jwks: JwksDocument, kid: string | undefined): Jwk {
  const candidates = kid ? jwks.keys.filter((k) => k.kid === kid) : jwks.keys;
  if (candidates.length === 0) {
    throw new JwtValidationError(`unknown_kid: no matching key for kid=${kid ?? "(none)"}`);
  }
  return candidates[0];
}

// EC P-256 signatures from a JWS are raw (r || s), 32 bytes each — NOT DER.
// WebCrypto's ECDSA verify with { name: "ECDSA", hash: "SHA-256" } expects
// exactly that raw r||s concatenation, so no ASN.1 unwrapping is needed here.
async function importEs256PublicKey(jwk: Jwk): Promise<CryptoKey> {
  if (jwk.kty !== "EC" || jwk.crv !== "P-256") {
    throw new JwtValidationError(`unsupported_key: expected EC/P-256, got ${jwk.kty}/${jwk.crv}`);
  }
  return crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
}

export interface VerifyOptions {
  issuer: string;
  audience: string;
  nonce?: string; // pass the nonce we generated for this login; omit only for flows with none by design
  clockToleranceSeconds?: number;
}

/**
 * Verifies signature, then iss/aud/exp/nonce. Throws JwtValidationError with
 * a specific reason on the first failed check — never partial-trusts a token
 * that fails any single one of these.
 */
export async function verifyIdToken(
  token: string,
  jwks: JwksDocument,
  opts: VerifyOptions
): Promise<IdTokenClaims> {
  const { header, payload, signingInput, signatureB64Url } = decodeJwt(token);

  if (header.alg !== "ES256") {
    throw new JwtValidationError(`unexpected_alg: expected ES256, got ${header.alg}`);
  }

  const jwk = findKey(jwks, header.kid);
  const publicKey = await importEs256PublicKey(jwk);
  const signature = base64UrlDecode(signatureB64Url);
  const data = new TextEncoder().encode(signingInput);

  const signatureValid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    signature,
    data
  );
  if (!signatureValid) {
    throw new JwtValidationError("signature_invalid: ID token signature does not verify against JWKS");
  }

  if (payload.iss !== opts.issuer) {
    throw new JwtValidationError(`iss_mismatch: expected ${opts.issuer}, got ${payload.iss}`);
  }

  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(opts.audience)) {
    throw new JwtValidationError(`aud_mismatch: expected ${opts.audience}, got ${aud.join(",")}`);
  }

  const now = Math.floor(Date.now() / 1000);
  const tolerance = opts.clockToleranceSeconds ?? 60;
  if (typeof payload.exp !== "number" || payload.exp + tolerance < now) {
    throw new JwtValidationError(`token_expired: exp=${payload.exp}, now=${now}`);
  }

  if (opts.nonce !== undefined) {
    if (payload.nonce !== opts.nonce) {
      throw new JwtValidationError("nonce_mismatch: ID token nonce does not match the one we sent");
    }
  }

  return payload;
}
