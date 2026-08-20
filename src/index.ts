import { fetchJwks, fetchOidcConfiguration } from "./discovery";
import { JwtValidationError, verifyIdToken } from "./jwt";
import { generatePkcePair, randomToken } from "./pkce";
import {
  clearSessionCookieHeader,
  clearTxnCookieHeader,
  createSessionCookie,
  createTxnCookie,
  readSessionFromRequest,
  readTxnFromRequest,
} from "./session";
import { exchangeCodeForTokens, fetchUserInfo } from "./tokenClient";
import type { Env } from "./types";

function html(body: string, init: ResponseInit = {}): Response {
  return new Response(page(body), {
    headers: { "content-type": "text/html; charset=utf-8" },
    ...init,
  });
}

function page(body: string): string {
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>Minimal OIDC RP</title>
<style>
  body{font-family:system-ui,sans-serif;max-width:640px;margin:48px auto;line-height:1.5;padding:0 16px}
  pre{background:#f4f4f4;padding:12px;border-radius:6px;overflow-x:auto}
  a.button{display:inline-block;background:#4f46e5;color:#fff;padding:10px 16px;border-radius:6px;text-decoration:none}
  code{background:#f4f4f4;padding:2px 5px;border-radius:4px}
</style></head>
<body>${body}</body></html>`;
}

function errorPage(reason: string, detail: string): Response {
  return html(
    `<h1>Sign-in failed</h1><p><strong>${escapeHtml(reason)}</strong></p><pre>${escapeHtml(detail)}</pre><p><a href="/">Start over</a></p>`,
    { status: 400 }
  );
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c] as string));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    try {
      switch (url.pathname) {
        case "/":
          return await handleHome(request, env);
        case "/login":
          return await handleLogin(request, env);
        case "/callback":
          return await handleCallback(request, env);
        case "/logout":
          return await handleLogout(request, env);
        default:
          return new Response("Not found", { status: 404 });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return errorPage("unhandled_error", message);
    }
  },
};

async function handleHome(request: Request, env: Env): Promise<Response> {
  const session = await readSessionFromRequest(request, env.SESSION_SECRET);
  if (!session) {
    return html(`
      <h1>Minimal OIDC Relying Party</h1>
      <p>Not signed in.</p>
      <a class="button" href="/login">Sign in with IntegrAuth Lab</a>
    `);
  }
  return html(`
    <h1>Signed in</h1>
    <p><strong>sub:</strong> <code>${escapeHtml(session.sub)}</code></p>
    <p><strong>email:</strong> <code>${escapeHtml(session.email ?? "(not granted)")}</code></p>
    <p><a class="button" href="/logout">Sign out</a></p>
  `);
}

async function handleLogin(_request: Request, env: Env): Promise<Response> {
  const config = await fetchOidcConfiguration(env.OIDC_ISSUER);
  const { verifier, challenge } = await generatePkcePair();
  const state = randomToken(24);
  const nonce = randomToken(24);

  const txnCookie = await createTxnCookie(
    { state, nonce, codeVerifier: verifier, createdAt: Math.floor(Date.now() / 1000) },
    env.SESSION_SECRET
  );

  const authUrl = new URL(config.authorization_endpoint);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", env.OIDC_CLIENT_ID);
  authUrl.searchParams.set("redirect_uri", env.OIDC_REDIRECT_URI);
  authUrl.searchParams.set("scope", env.OIDC_SCOPE);
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("nonce", nonce);
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  return new Response(null, {
    status: 302,
    headers: { location: authUrl.toString(), "set-cookie": txnCookie },
  });
}

async function handleCallback(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const error = url.searchParams.get("error");
  if (error) {
    return errorPage("authorization_error", url.searchParams.get("error_description") ?? error);
  }

  const code = url.searchParams.get("code");
  const returnedState = url.searchParams.get("state");
  if (!code || !returnedState) {
    return errorPage("missing_params", "callback is missing code or state");
  }

  const txn = await readTxnFromRequest(request, env.SESSION_SECRET);
  if (!txn) {
    return errorPage("txn_missing_or_expired", "no matching transaction cookie — state cannot be verified");
  }

  // state check happens before anything else touches the network: a
  // mismatched or replayed state must never reach the token exchange.
  if (returnedState !== txn.state) {
    return errorPage("state_mismatch", "returned state does not match the one issued for this login");
  }

  const config = await fetchOidcConfiguration(env.OIDC_ISSUER);

  const tokens = await exchangeCodeForTokens({
    tokenEndpoint: config.token_endpoint,
    code,
    redirectUri: env.OIDC_REDIRECT_URI,
    clientId: env.OIDC_CLIENT_ID,
    clientSecret: env.OIDC_CLIENT_SECRET,
    codeVerifier: txn.codeVerifier,
  });

  const jwks = await fetchJwks(config.jwks_uri);

  let claims;
  try {
    claims = await verifyIdToken(tokens.id_token, jwks, {
      issuer: config.issuer,
      audience: env.OIDC_CLIENT_ID,
      nonce: txn.nonce,
    });
  } catch (err) {
    if (err instanceof JwtValidationError) {
      return errorPage("id_token_invalid", err.message);
    }
    throw err;
  }

  // UserInfo is a second, independent confirmation of identity bound to the
  // access token — not strictly required once the ID token verifies, but the
  // assignment asks for it and it's a useful cross-check in practice.
  const userinfo = await fetchUserInfo(config.userinfo_endpoint, tokens.access_token);

  const sessionCookie = await createSessionCookie(
    {
      sub: claims.sub,
      email: (userinfo.email as string | undefined) ?? claims.email,
      sid: claims.sid as string | undefined,
      idToken: tokens.id_token,
      issuedAt: Math.floor(Date.now() / 1000),
    },
    env.SESSION_SECRET
  );

  const headers = new Headers({ location: "/" });
  headers.append("set-cookie", sessionCookie);
  headers.append("set-cookie", clearTxnCookieHeader());
  return new Response(null, { status: 302, headers });
}

async function handleLogout(request: Request, env: Env): Promise<Response> {
  const session = await readSessionFromRequest(request, env.SESSION_SECRET);
  const headers = new Headers();
  headers.append("set-cookie", clearSessionCookieHeader());

  if (session?.idToken) {
    try {
      const config = await fetchOidcConfiguration(env.OIDC_ISSUER);
      if (config.end_session_endpoint) {
        const logoutUrl = new URL(config.end_session_endpoint);
        logoutUrl.searchParams.set("id_token_hint", session.idToken);
        logoutUrl.searchParams.set("post_logout_redirect_uri", new URL("/", env.OIDC_REDIRECT_URI).toString());
        headers.set("location", logoutUrl.toString());
        return new Response(null, { status: 302, headers });
      }
    } catch {
      // If discovery fails at logout time, still clear the local session below —
      // a broken IdP should never trap the user in a "logged in forever" state.
    }
  }

  headers.set("location", "/");
  return new Response(null, { status: 302, headers });
}
