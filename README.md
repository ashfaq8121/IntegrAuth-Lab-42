# integrauth-oidc-rp

A minimal OpenID Connect **Relying Party** for [IntegrAuth Lab](https://lab.integrauth.com),
built on Cloudflare Workers. The core flow — discovery, PKCE, the authorization-code
exchange, and ID-token validation — is hand-written against WebCrypto; no OIDC/JWT
library is used for that path.

See [`HLD.md`](./HLD.md) for the design and a sequence diagram, and
[`DECISIONS.md`](./DECISIONS.md) for the trade-offs behind specific choices.

## Prerequisites

- Node.js 18+ and npm
- A Cloudflare account (only needed for `wrangler deploy`; `wrangler dev` works without deploying)
- An IntegrAuth Lab invite code to register an OAuth client (email akhil@integrauth.com)

## 1. Register your client

1. Sign in to the Lab, go to **Account → Your apps**, and register a new app using your invite code.
2. Set its **redirect URI** to `http://localhost:8787/callback` for local dev
   (add your deployed URL's `/callback` too once you deploy).
3. Note the **client_id** and **client_secret** it gives you.

## 2. Configure

Non-secret config lives in `wrangler.toml` under `[vars]`:

```toml
[vars]
OIDC_ISSUER = "https://lab.integrauth.com"
OIDC_CLIENT_ID = "your-client-id-here"
OIDC_REDIRECT_URI = "http://localhost:8787/callback"
OIDC_SCOPE = "openid email"
```

Secrets are **never** committed. Set them locally with a `.dev.vars` file
(gitignored) for `wrangler dev`:

```
# .dev.vars
OIDC_CLIENT_SECRET=your-client-secret-here
SESSION_SECRET=any-long-random-string-for-signing-cookies
```

For a real deployment, set them with Wrangler instead:

```bash
wrangler secret put OIDC_CLIENT_SECRET
wrangler secret put SESSION_SECRET
```

## 3. Run locally

```bash
npm install
npm run dev
```

Visit `http://localhost:8787`, click **Sign in with IntegrAuth Lab**, approve the
scopes, and you'll land back on `/` with your `sub` and `email` shown — proof
the ID token was fetched, verified against the Lab's live JWKS, and turned
into a local session.

## 4. Run the tests

```bash
npm test
```

These are fully offline: the tests generate their own ES256 keypair, sign
their own test JWTs, and verify against a JWKS built in-memory — no network
call to the Lab is made or needed to run the suite.

## 5. Deploy

```bash
wrangler deploy
```

Update `OIDC_REDIRECT_URI` in `wrangler.toml` (or an `[env.production]`
block) to your deployed URL's `/callback`, and add that same URL to the
client's registered redirect URIs in the Lab.

## Routes

| Route       | What it does                                                             |
|-------------|---------------------------------------------------------------------------|
| `GET /`     | Shows sign-in link, or the signed-in user's `sub`/`email` if a session exists |
| `GET /login`| Starts the flow: PKCE + state + nonce, redirects to the Lab's `authorization_endpoint` |
| `GET /callback` | Verifies `state`, exchanges the code, verifies the ID token, calls `/oidc/userinfo`, sets the session cookie |
| `GET /logout`  | Clears the local session and redirects to the Lab's `end_session_endpoint` with `id_token_hint` |
