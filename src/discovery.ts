import type { JwksDocument, OidcConfiguration } from "./types";

// Discovery is fetched fresh on every request that needs it (Workers are
// stateless between invocations and short-lived, so there's no long-running
// process to cache in-memory across requests safely without KV). This keeps
// the client honest to "don't hard-code endpoints" — if the Lab ever moves
// an endpoint, this app picks it up automatically instead of drifting.

export async function fetchOidcConfiguration(issuer: string): Promise<OidcConfiguration> {
  const url = new URL("/.well-known/openid-configuration", issuer).toString();
  const res = await fetch(url, { headers: { accept: "application/json" } });
  if (!res.ok) {
    throw new Error(`discovery_failed: ${res.status} ${res.statusText} fetching ${url}`);
  }
  const config = (await res.json()) as OidcConfiguration;
  if (!config.authorization_endpoint || !config.token_endpoint || !config.jwks_uri) {
    throw new Error("discovery_incomplete: missing required endpoints in discovery document");
  }
  return config;
}

export async function fetchJwks(jwksUri: string): Promise<JwksDocument> {
  const res = await fetch(jwksUri, { headers: { accept: "application/json" } });
  if (!res.ok) {
    throw new Error(`jwks_fetch_failed: ${res.status} ${res.statusText} fetching ${jwksUri}`);
  }
  return (await res.json()) as JwksDocument;
}
