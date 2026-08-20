import { describe, expect, it } from "vitest";
import { base64UrlDecode, base64UrlEncode } from "../src/base64url";
import { generatePkcePair, randomToken } from "../src/pkce";

describe("base64url", () => {
  it("round-trips arbitrary bytes with no padding characters", () => {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const encoded = base64UrlEncode(bytes);
    expect(encoded).not.toMatch(/[+/=]/);
    expect(base64UrlDecode(encoded)).toEqual(bytes);
  });
});

describe("PKCE", () => {
  it("produces a verifier of valid RFC 7636 length and a matching S256 challenge", async () => {
    const { verifier, challenge } = await generatePkcePair();
    expect(verifier.length).toBeGreaterThanOrEqual(43);
    expect(verifier.length).toBeLessThanOrEqual(128);

    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const expectedChallenge = base64UrlEncode(new Uint8Array(digest));
    expect(challenge).toBe(expectedChallenge);
  });

  it("generates a different verifier every call (single-use, unguessable)", async () => {
    const a = await generatePkcePair();
    const b = await generatePkcePair();
    expect(a.verifier).not.toBe(b.verifier);
  });

  it("randomToken never repeats across calls in practice", () => {
    const seen = new Set(Array.from({ length: 50 }, () => randomToken()));
    expect(seen.size).toBe(50);
  });
});
