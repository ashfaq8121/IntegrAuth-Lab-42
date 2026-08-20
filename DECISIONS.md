# Decisions

## Why no OIDC/JWT library for the core flow

The assignment specifically asks for hand-rolled discovery, PKCE, and ID
token verification, so that the flow is *understood*, not just imported. The
one thing I deliberately did **not** hand-roll is the actual cryptography —
`crypto.subtle.verify` (WebCrypto) does the ECDSA math. Writing my own
ECDSA/SHA-256 would trade a well-audited native implementation for a
hand-rolled one, which is a strictly worse trust trade for zero learning
value beyond "I can implement ECDSA," which isn't the point of this
assignment.

## Why client_secret_post instead of HTTP Basic

Both are valid per RFC 6749 §2.3.1 and the Lab accepts either. I chose
`client_secret_post` (secret in the form body) because it keeps every token
request parameter in one place (the body), which made the exchange easier
to log and debug during development. HTTP Basic is an equally correct
choice; swapping would be a one-line change in `tokenClient.ts`.

## Why two separate cookies (`rp_txn` and `rp_session`) instead of one

`rp_txn` holds one-time, short-lived data (`state`, `nonce`,
`code_verifier`) that must not survive past a single login attempt.
`rp_session` holds the actual logged-in session and should persist across
many requests. Merging them would mean either leaking transaction secrets
into the long-lived session cookie, or clearing session data every time a
login transaction completes — both worse than just keeping the lifetimes
separate from the start.

## Why `SameSite=Lax` and not `Strict`

The callback from the Lab back to `/callback` is a top-level, cross-site GET
navigation (the browser is being redirected *from* lab.integrauth.com *to*
this app). `SameSite=Strict` cookies are not sent on that exact kind of
navigation in most browsers, which would silently break the `rp_txn` cookie
carrying `state`/`nonce`/`verifier` right when it's needed most. `Lax` still
blocks the cookie from being sent on cross-site POSTs or subresource
requests (the actual CSRF-relevant cases), so it's the correct choice here,
not just the convenient one.

## Why the session cookie is signed but not encrypted

Everything stored in it (`sub`, `email`, `sid`, the raw `id_token`) is data
the user already legitimately possesses or that a resource server would show
them anyway — none of it is a secret *from the user*. What matters is that
the *app* can trust it wasn't tampered with client-side, which an
HMAC-SHA256 signature guarantees. Encrypting it too would add complexity
(key management for encryption vs. signing) without closing a real threat
in this specific app.

## Why discovery + JWKS are fetched per-request instead of cached

Workers instances are short-lived and there is no built-in shared in-memory
cache across invocations. The "correct" production answer is Workers KV
with a TTL, but that adds a stateful dependency and cache-invalidation
surface that this assignment's scope doesn't need. The trade-off is an
extra two fetches per login (worth it, since login is infrequent and not
latency-critical) versus real caching infrastructure I'd add before this
went anywhere near real traffic.

## Why no refresh-token flow

The assignment's scope is "sign in, validate the token, maintain a session,
sign out" — not building a long-lived background token-refresh system. The
Lab's `offline_access` scope isn't requested, so no refresh token is issued
in the first place; sessions simply expire after an hour and the user signs
in again. Adding silent refresh would be the natural next step for a
production app, not for this exercise.

## Why `act`/agent-delegation (RFC 8693, Practical 11) is out of scope here

That's a separate token-exchange grant type between a confidential agent
client and the authorization server — a different flow with a different
actor, not something a browser-facing RP like this one performs. It's
covered as its own practical rather than folded into this assignment.
