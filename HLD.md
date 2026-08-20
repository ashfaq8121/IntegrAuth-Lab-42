# High-Level Design — integrauth-oidc-rp

## Goal

Act as an OpenID Connect Relying Party against IntegrAuth Lab's provider,
running the authorization-code flow with PKCE end to end on Cloudflare
Workers, validating the ID token ourselves rather than trusting a library to
do it silently.

## Components

- **`src/discovery.ts`** — fetches `/.well-known/openid-configuration` and
  the JWKS document. Never hard-codes an endpoint URL beyond the issuer root.
- **`src/pkce.ts`** — generates the PKCE verifier/challenge pair (S256) and
  random `state`/`nonce` values.
- **`src/session.ts`** — two signed, HttpOnly cookies:
  - `rp_txn` — short-lived, holds `state`/`nonce`/`code_verifier` between
    the redirect out and the callback in.
  - `rp_session` — the app's own logged-in session, independent of the
    Lab's own session.
- **`src/tokenClient.ts`** — POSTs the authorization code to the token
  endpoint (form-encoded) and calls `/oidc/userinfo`.
- **`src/jwt.ts`** — decodes and verifies the ID token: ES256 signature via
  WebCrypto against a JWK pulled from the JWKS by `kid`, then `iss`, `aud`,
  `exp`, and `nonce` checks, in that order, throwing a specific
  `JwtValidationError` on the first failure.
- **`src/index.ts`** — the Worker's routing and orchestration:
  `/`, `/login`, `/callback`, `/logout`.

## Sequence diagram — full login

```mermaid
sequenceDiagram
    actor User
    participant Browser
    participant RP as This Worker (RP)
    participant Lab as IntegrAuth Lab (OP)

    User->>Browser: Click "Sign in"
    Browser->>RP: GET /login
    RP->>Lab: GET /.well-known/openid-configuration
    Lab-->>RP: authorization_endpoint, token_endpoint, jwks_uri, ...
    RP->>RP: generate PKCE verifier + S256 challenge, state, nonce
    RP-->>Browser: 302 to authorization_endpoint<br/>+ Set-Cookie rp_txn (state, nonce, verifier)
    Browser->>Lab: GET /authorize?...&code_challenge=...&state=...&nonce=...
    Lab->>User: Consent screen
    User->>Lab: Approve
    Lab-->>Browser: 302 to redirect_uri?code=...&state=...
    Browser->>RP: GET /callback?code=...&state=...<br/>(cookie: rp_txn)
    RP->>RP: compare returned state to rp_txn.state
    RP->>Lab: POST /oidc/token<br/>grant_type=authorization_code, code, code_verifier, client_secret
    Lab-->>RP: access_token + id_token (ES256 JWT)
    RP->>Lab: GET jwks_uri
    Lab-->>RP: JWKS (public keys)
    RP->>RP: verify id_token signature, iss, aud, exp, nonce
    RP->>Lab: GET /oidc/userinfo (Bearer access_token)
    Lab-->>RP: sub, email, email_verified
    RP-->>Browser: 302 to /<br/>+ Set-Cookie rp_session (sub, email, id_token)<br/>+ clear rp_txn
    Browser->>RP: GET /
    RP-->>Browser: "Signed in as ..." page
```

## Sequence diagram — logout

```mermaid
sequenceDiagram
    actor User
    participant Browser
    participant RP as This Worker (RP)
    participant Lab as IntegrAuth Lab (OP)

    User->>Browser: Click "Sign out"
    Browser->>RP: GET /logout (cookie: rp_session)
    RP->>Lab: GET /.well-known/openid-configuration
    Lab-->>RP: end_session_endpoint
    RP-->>Browser: 302 to end_session_endpoint?id_token_hint=...<br/>+ clear rp_session cookie
    Browser->>Lab: GET /oidc/logout?id_token_hint=...
    Lab-->>Browser: session ended, redirect back to app
```

## Trust boundaries

- The **client secret** and **session-signing key** live only as Worker
  secrets (`wrangler secret put`), never in `wrangler.toml`, never in the
  repo.
- The **ID token's signature** is the only thing that makes its claims
  trustworthy; everything downstream (the session cookie, the "signed in as"
  page) depends on `verifyIdToken` having actually run and passed.
- The **session cookie is signed, not encrypted** — its contents (sub,
  email, sid, the raw id_token for logout) are treated as visible-but-not-
  forgeable, matching a JWT's own trust model.

## Known simplifications (see DECISIONS.md for the reasoning)

- No refresh-token handling — sessions simply expire and require re-login.
- Discovery and JWKS are fetched fresh per request rather than cached in
  Workers KV, trading a little latency for zero cache-invalidation logic.
