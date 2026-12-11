/** OAuth2 support for a single-user, locally hosted Navigator. */
import { readFile, writeFile, rename, unlink } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import {
  checkPortalRequest,
  filterPortalResponse,
  filteringEnabled,
  StudyAccessDenied,
  withoutStudyChecks,
} from "./studyAccess.js";

export interface OAuthOptions {
  tokenUrl: string;
  clientId: string;
  clientSecretFile: string;
  refreshTokenFile: string;
}

/** Accept cBioPortal's downloaded `token: ...` file or a plain token. */
export function parseRefreshToken(text: string): string {
  const value = text.trim();
  const matches = [...value.matchAll(/^\s*token\s*:\s*(\S+)\s*$/gm)];
  const token = matches.length === 1 ? matches[0][1] : value;
  if (!token || /\s/.test(token)) {
    throw new Error(
      "Invalid offline token file; use the local portal Download Token file.",
    );
  }
  return token;
}

function validateUrl(value: string): URL {
  const url = new URL(value);
  if (
    !["http:", "https:"].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.hash ||
    url.search
  ) {
    throw new Error(
      "Portal and OAuth URLs must be HTTP(S) URLs without credentials, query or fragment.",
    );
  }
  return url;
}

/** Supplies the bearer token sent to the cBioPortal API. */
export interface TokenProvider {
  getAccessToken(): Promise<string>;
  invalidate(tokenUsed: string): void;
}

/**
 * Sends the downloaded Data Access Token itself, which is what cBioPortal
 * expects with `dat.method=oauth2`: the portal exchanges this offline token
 * with Keycloak on every request and rejects pre-exchanged access tokens.
 * The file is re-read after a 401, so a replaced token needs no restart.
 */
export class DataAccessTokenProvider implements TokenProvider {
  private token?: string;

  constructor(private tokenFile: string) {}

  invalidate(tokenUsed: string): void {
    if (tokenUsed === this.token) this.token = undefined;
  }

  async getAccessToken(): Promise<string> {
    if (!this.token) {
      let text: string;
      try {
        text = await readFile(this.tokenFile, "utf8");
      } catch {
        throw new Error("Cannot read the Data Access Token file.");
      }
      this.token = parseRefreshToken(text);
    }
    return this.token;
  }
}

export class OAuthTokenProvider implements TokenProvider {
  private accessToken?: string;
  private refreshAt = 0;
  private pending?: Promise<string>;

  constructor(
    private options: OAuthOptions,
    private now: () => number = Date.now,
  ) {
    validateUrl(options.tokenUrl);
  }

  invalidate(tokenUsed: string): void {
    // A late 401 must not invalidate a newer token another request obtained.
    if (tokenUsed === this.accessToken) this.refreshAt = 0;
  }

  async getAccessToken(): Promise<string> {
    if (this.accessToken && this.now() < this.refreshAt)
      return this.accessToken;
    if (!this.pending) {
      this.pending = this.refresh().finally(() => {
        this.pending = undefined;
      });
    }
    return this.pending;
  }

  private async refresh(): Promise<string> {
    const startedAt = this.now();
    const refreshToken = parseRefreshToken(
      await readFile(this.options.refreshTokenFile, "utf8"),
    );
    const clientSecret = (
      await readFile(this.options.clientSecretFile, "utf8")
    ).trim();
    if (!clientSecret) throw new Error("OAuth client secret file is empty.");

    let response: Response;
    try {
      response = await fetch(this.options.tokenUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
        },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: this.options.clientId,
          client_secret: clientSecret,
          refresh_token: refreshToken,
        }),
        redirect: "manual",
        signal: AbortSignal.timeout(15000),
      });
    } catch {
      throw new Error(
        "Cannot reach the OAuth token endpoint; check Keycloak networking and the configured URL.",
      );
    }
    if (!response.ok) {
      await response.body?.cancel();
      const hint =
        response.status === 400
          ? "The offline token may be expired or revoked; download a new one and run setup again."
          : response.status === 401
            ? "Check the OAuth client ID and client secret."
            : "Check Keycloak and the configured token endpoint.";
      // Never include a token response or request body in MCP errors/logs.
      throw new Error(
        `OAuth refresh failed (HTTP ${response.status}). ${hint}`,
      );
    }
    let data: {
      access_token?: unknown;
      refresh_token?: unknown;
      expires_in?: unknown;
      token_type?: unknown;
    };
    try {
      data = await response.json();
    } catch {
      throw new Error("OAuth endpoint returned invalid JSON.");
    }
    if (
      !data ||
      typeof data.access_token !== "string" ||
      !data.access_token ||
      /\s/.test(data.access_token) ||
      typeof data.expires_in !== "number" ||
      !Number.isFinite(data.expires_in) ||
      data.expires_in <= 0 ||
      (data.token_type !== undefined &&
        String(data.token_type).toLowerCase() !== "bearer")
    ) {
      throw new Error(
        "OAuth endpoint did not return a valid bearer access token and expiry.",
      );
    }
    if (data.refresh_token !== undefined) {
      if (
        typeof data.refresh_token !== "string" ||
        !data.refresh_token ||
        /\s/.test(data.refresh_token)
      ) {
        throw new Error("OAuth endpoint returned an invalid refresh token.");
      }
      if (data.refresh_token !== refreshToken) {
        // This is a private COPY of the download, in a writable directory mount.
        // Persist rotation atomically so container recreation keeps working.
        const temporary = `${this.options.refreshTokenFile}.${randomUUID()}.tmp`;
        try {
          await writeFile(temporary, data.refresh_token + "\n", {
            mode: 0o600,
            flag: "wx",
          });
          await rename(temporary, this.options.refreshTokenFile);
        } catch {
          throw new Error(
            "Cannot save the rotated offline token; check write permissions on the auth directory.",
          );
        } finally {
          await unlink(temporary).catch(() => {});
        }
      }
    }
    this.accessToken = data.access_token;
    const lifetime = data.expires_in * 1000;
    this.refreshAt = startedAt + lifetime - Math.min(30000, lifetime * 0.1);
    return this.accessToken;
  }
}

export interface PortalAuth {
  provider: TokenProvider;
  apiBaseUrl: string;
}

let configuredAuth: PortalAuth | undefined;

export function getPortalAuth(): PortalAuth | undefined {
  if (configuredAuth) return configuredAuth;
  const datFile = process.env.CBIOPORTAL_DATA_ACCESS_TOKEN_FILE;
  if (datFile) {
    const apiBaseUrl = process.env.CBIOPORTAL_API_URL;
    if (!apiBaseUrl)
      throw new Error(
        "Missing CBIOPORTAL_API_URL for Data Access Token authentication.",
      );
    validateUrl(apiBaseUrl);
    configuredAuth = {
      apiBaseUrl,
      provider: new DataAccessTokenProvider(datFile),
    };
    return configuredAuth;
  }
  const required = [
    "CBIOPORTAL_API_URL",
    "CBIOPORTAL_OAUTH_TOKEN_URL",
    "CBIOPORTAL_OAUTH_CLIENT_ID",
    "CBIOPORTAL_OAUTH_CLIENT_SECRET_FILE",
    "CBIOPORTAL_OAUTH_REFRESH_TOKEN_FILE",
  ] as const;
  if (!required.slice(1).some((name) => process.env[name])) return undefined;
  for (const name of required) {
    if (!process.env[name])
      throw new Error(`Missing ${name} for OAuth authentication.`);
  }
  validateUrl(process.env.CBIOPORTAL_API_URL!);
  configuredAuth = {
    apiBaseUrl: process.env.CBIOPORTAL_API_URL!,
    provider: new OAuthTokenProvider({
      tokenUrl: process.env.CBIOPORTAL_OAUTH_TOKEN_URL!,
      clientId: process.env.CBIOPORTAL_OAUTH_CLIENT_ID!,
      clientSecretFile: process.env.CBIOPORTAL_OAUTH_CLIENT_SECRET_FILE!,
      refreshTokenFile: process.env.CBIOPORTAL_OAUTH_REFRESH_TOKEN_FILE!,
    }),
  };
  return configuredAuth;
}

export function assertPortalTarget(value: string, apiBaseUrl: string): void {
  const target = new URL(value);
  const base = validateUrl(apiBaseUrl);
  const apiPath = base.pathname.replace(/\/$/, "") + "/api/";
  if (
    target.origin !== base.origin ||
    !target.pathname.startsWith(apiPath) ||
    target.username ||
    target.password
  ) {
    throw new Error(
      "Refusing to send portal credentials outside the configured cBioPortal API.",
    );
  }
}

function jsonOrText(body: RequestInit["body"] | string): unknown {
  if (typeof body !== "string") return body ?? undefined;
  try {
    return JSON.parse(body);
  } catch {
    return body;
  }
}

/**
 * For JSON session requests; disable redirects and retry only a rejected 401.
 * With per-user study filtering, the request and response are checked too.
 */
export async function portalFetch(
  url: string,
  init: RequestInit = {},
): Promise<Response> {
  if (!filteringEnabled()) return portalFetchUnchecked(url, init);
  if (
    init.body !== undefined &&
    init.body !== null &&
    typeof init.body !== "string"
  )
    throw new StudyAccessDenied(); // only JSON strings can be checked
  await checkPortalRequest(url, undefined, jsonOrText(init.body));
  const response = await portalFetchUnchecked(url, init);
  const text = await response.text();
  await filterPortalResponse(url, init.method ?? "GET", jsonOrText(text));
  return new Response(text, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

/** Every study id in the portal, read with the service token (catalog for the checks). */
export async function fetchStudyCatalog(): Promise<string[]> {
  const auth = getPortalAuth();
  if (!auth) throw new Error("No portal token configured.");
  const base = auth.apiBaseUrl.replace(/\/$/, "");
  const response = await withoutStudyChecks(() =>
    portalFetchUnchecked(`${base}/api/studies?projection=SUMMARY`, {
      headers: { Accept: "application/json" },
    }),
  );
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error(`Study catalog request failed (HTTP ${response.status}).`);
  }
  const studies = (await response.json()) as Array<{ studyId?: unknown }>;
  return studies
    .map((study) => study.studyId)
    .filter((id): id is string => typeof id === "string" && id !== "");
}

async function portalFetchUnchecked(
  url: string,
  init: RequestInit = {},
): Promise<Response> {
  const auth = getPortalAuth();
  if (auth) assertPortalTarget(url, auth.apiBaseUrl);
  for (let attempt = 0; attempt < 2; attempt++) {
    const token = auth ? await auth.provider.getAccessToken() : undefined;
    const headers = new Headers(init.headers);
    if (token) headers.set("Authorization", `Bearer ${token}`);
    let response: Response;
    try {
      response = await fetch(url, {
        ...init,
        headers,
        redirect: "manual",
        signal: init.signal ?? AbortSignal.timeout(30000),
      });
    } catch {
      throw new Error(
        "Cannot reach the cBioPortal session API; check portal networking.",
      );
    }
    if (response.status === 401 && auth && token && attempt === 0) {
      await response.body?.cancel();
      auth.provider.invalidate(token);
      continue;
    }
    return response;
  }
  throw new Error("cBioPortal authentication failed.");
}
