import type { TokenResponse, UserInfo } from "./types";

// Form-encoded, not JSON — OAuth2/OIDC token endpoints speak
// application/x-www-form-urlencoded (RFC 6749 §4.1.3). We authenticate with
// client_secret_post here (secret in the body) since that's the simplest to
// audit; HTTP Basic is an equally valid choice the Lab also accepts.

export async function exchangeCodeForTokens(params: {
  tokenEndpoint: string;
  code: string;
  redirectUri: string;
  clientId: string;
  clientSecret: string;
  codeVerifier: string;
}): Promise<TokenResponse> {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: params.code,
    redirect_uri: params.redirectUri,
    client_id: params.clientId,
    client_secret: params.clientSecret,
    code_verifier: params.codeVerifier,
  });

  const res = await fetch(params.tokenEndpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });

  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`token_exchange_failed: ${res.status} ${res.statusText} ${text}`);
  }
  return (await res.json()) as TokenResponse;
}

export async function fetchUserInfo(userinfoEndpoint: string, accessToken: string): Promise<UserInfo> {
  const res = await fetch(userinfoEndpoint, {
    headers: { authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) {
    throw new Error(`userinfo_failed: ${res.status} ${res.statusText}`);
  }
  return (await res.json()) as UserInfo;
}
