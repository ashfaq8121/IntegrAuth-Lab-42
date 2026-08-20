import { describe, expect, it } from "vitest";
import { base64UrlEncode, base64UrlEncodeString } from "../src/base64url";
import { JwtValidationError, verifyIdToken } from "../src/jwt";
import type { JwksDocument } from "../src/types";

// No live network anywhere in this file: we mint our own ES256 keypair with
// WebCrypto, sign our own test tokens, and verify against a JWKS we built
// ourselves in-memory. This is exactly the shape of the Lab's real tokens
// (ES256, EC P-256, JWK-formatted public key) without depending on the Lab
// being reachable to run the test suite.

const ISSUER = "https://lab.integrauth.com";
const AUDIENCE = "test-client-id";
const KID = "test-key-1";

async function makeKeyPairAndJwks(): Promise<{ privateKey: CryptoKey; jwks: JwksDocument }> {
  const keyPair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const publicJwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as JsonWebKey;
  const jwks: JwksDocument = {
    keys: [
      {
        kty: "EC",
        crv: "P-256",
        x: publicJwk.x!,
        y: publicJwk.y!,
        kid: KID,
        alg: "ES256",
        use: "sig",
      },
    ],
  };
  return { privateKey: keyPair.privateKey, jwks };
}

async function signToken(
  privateKey: CryptoKey,
  claims: Record<string, unknown>,
  headerOverrides: Record<string, unknown> = {}
): Promise<string> {
  const header = { alg: "ES256", typ: "JWT", kid: KID, ...headerOverrides };
  const headerB64 = base64UrlEncodeString(JSON.stringify(header));
  const payloadB64 = base64UrlEncodeString(JSON.stringify(claims));
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    new TextEncoder().encode(signingInput)
  );
  const sigB64 = base64UrlEncode(new Uint8Array(signature));
  return `${signingInput}.${sigB64}`;
}

function baseClaims(overrides: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: ISSUER,
    sub: "user-123",
    aud: AUDIENCE,
    iat: now,
    exp: now + 300,
    nonce: "expected-nonce",
    ...overrides,
  };
}

describe("verifyIdToken — happy path", () => {
  it("accepts a validly signed, unexpired token with matching iss/aud/nonce", async () => {
    const { privateKey, jwks } = await makeKeyPairAndJwks();
    const token = await signToken(privateKey, baseClaims());

    const claims = await verifyIdToken(token, jwks, {
      issuer: ISSUER,
      audience: AUDIENCE,
      nonce: "expected-nonce",
    });

    expect(claims.sub).toBe("user-123");
    expect(claims.iss).toBe(ISSUER);
  });

  it("accepts aud as an array containing our client_id", async () => {
    const { privateKey, jwks } = await makeKeyPairAndJwks();
    const token = await signToken(privateKey, baseClaims({ aud: [AUDIENCE, "other-client"] }));

    const claims = await verifyIdToken(token, jwks, { issuer: ISSUER, audience: AUDIENCE });
    expect(claims.sub).toBe("user-123");
  });
});

describe("verifyIdToken — rejections", () => {
  it("rejects a tampered payload (signature no longer matches)", async () => {
    const { privateKey, jwks } = await makeKeyPairAndJwks();
    const token = await signToken(privateKey, baseClaims());

    // Flip the subject after signing, exactly like an attacker editing the
    // payload segment of an intercepted JWT.
    const [headerB64, , sigB64] = token.split(".");
    const tamperedPayload = base64UrlEncodeString(
      JSON.stringify(baseClaims({ sub: "attacker-controlled-id" }))
    );
    const tamperedToken = `${headerB64}.${tamperedPayload}.${sigB64}`;

    await expect(
      verifyIdToken(tamperedToken, jwks, { issuer: ISSUER, audience: AUDIENCE, nonce: "expected-nonce" })
    ).rejects.toThrow(JwtValidationError);
  });

  it("rejects an expired token even with a valid signature", async () => {
    const { privateKey, jwks } = await makeKeyPairAndJwks();
    const now = Math.floor(Date.now() / 1000);
    const token = await signToken(privateKey, baseClaims({ iat: now - 700, exp: now - 400 }));

    await expect(
      verifyIdToken(token, jwks, { issuer: ISSUER, audience: AUDIENCE, clockToleranceSeconds: 60 })
    ).rejects.toThrow(/token_expired/);
  });

  it("rejects a token signed with a key not present in the JWKS", async () => {
    const { jwks } = await makeKeyPairAndJwks();
    const otherKeyPair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const token = await signToken(otherKeyPair.privateKey, baseClaims(), { kid: "unknown-key" });

    await expect(
      verifyIdToken(token, jwks, { issuer: ISSUER, audience: AUDIENCE })
    ).rejects.toThrow(/unknown_kid/);
  });

  it("rejects a wrong issuer", async () => {
    const { privateKey, jwks } = await makeKeyPairAndJwks();
    const token = await signToken(privateKey, baseClaims({ iss: "https://evil.example" }));

    await expect(
      verifyIdToken(token, jwks, { issuer: ISSUER, audience: AUDIENCE })
    ).rejects.toThrow(/iss_mismatch/);
  });

  it("rejects a wrong audience", async () => {
    const { privateKey, jwks } = await makeKeyPairAndJwks();
    const token = await signToken(privateKey, baseClaims({ aud: "someone-elses-client" }));

    await expect(
      verifyIdToken(token, jwks, { issuer: ISSUER, audience: AUDIENCE })
    ).rejects.toThrow(/aud_mismatch/);
  });

  it("rejects a mismatched nonce (replay of a code meant for a different login attempt)", async () => {
    const { privateKey, jwks } = await makeKeyPairAndJwks();
    const token = await signToken(privateKey, baseClaims({ nonce: "some-other-nonce" }));

    await expect(
      verifyIdToken(token, jwks, { issuer: ISSUER, audience: AUDIENCE, nonce: "expected-nonce" })
    ).rejects.toThrow(/nonce_mismatch/);
  });

  it("rejects a token with an unsupported alg (e.g. alg:none downgrade attack)", async () => {
    const { privateKey, jwks } = await makeKeyPairAndJwks();
    const token = await signToken(privateKey, baseClaims(), { alg: "none" });

    await expect(
      verifyIdToken(token, jwks, { issuer: ISSUER, audience: AUDIENCE })
    ).rejects.toThrow(/unexpected_alg/);
  });
});
