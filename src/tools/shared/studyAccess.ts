/**
 * Per-user study filtering for a shared portal token.
 *
 * When Navigator talks to cBioPortal with one service token that can read
 * every study, this module makes sure each chat user only sees their own
 * studies. It is the only thing that does so (the portal sees the service
 * account), so it fails closed everywhere:
 *
 * - Identity: the chat (LibreChat) sends the user's email with a shared
 *   secret (`x-cbioportal-mcp-bridge-secret`), the same headers the
 *   cbioportal-mcp Database MCP uses. Requests without it are refused.
 * - Allowed studies: read per MCP request from the `user_study` view of the
 *   chat ClickHouse (synced from Keycloak roles; groups and ALL are expanded
 *   there): public rows (email '') plus the caller's rows, still valid.
 * - Enforcement: every portal call (generated API client and session API)
 *   is checked twice. The request must not mention a study the user may not
 *   read; the response must not contain one. The study list is trimmed
 *   instead. Any error means no access.
 *
 * Settings: NAVIGATOR_STUDY_FILTERING (on|off; required with a portal token
 * in HTTP mode), NAVIGATOR_BRIDGE_SECRET, NAVIGATOR_GRANTS_CLICKHOUSE_URL,
 * NAVIGATOR_GRANTS_CLICKHOUSE_USER, NAVIGATOR_GRANTS_CLICKHOUSE_PASSWORD(_FILE),
 * NAVIGATOR_GRANTS_CLICKHOUSE_DATABASE.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";

export type FilteringMode = "on" | "off";

export interface StudyAccessConfig {
  mode: FilteringMode;
  bridgeSecret?: string;
  grantsUrl?: string;
  grantsUser?: string;
  grantsPassword?: string;
  grantsDatabase?: string;
}

/** Looks up the studies an email may read (public studies included). */
export type GrantsSource = (email: string) => Promise<Set<string>>;
/** Lists every study id in the portal, using the service token. */
export type StudyCatalog = () => Promise<string[]>;

export class StudyAccessDenied extends Error {
  constructor() {
    // Never name the study: that would itself leak that it exists.
    super(
      "This study is not available to you. Ask a portal administrator for access.",
    );
    this.name = "StudyAccessDenied";
  }
}

interface RequestContext {
  email: string;
  allowed?: Promise<Set<string>>;
  catalog?: Promise<string[]>;
}

// The catalog request itself must not be checked (it lists every study).
const unchecked = new AsyncLocalStorage<boolean>();

/** Run a portal call without the study checks (only for the catalog). */
export function withoutStudyChecks<T>(fn: () => T): T {
  return unchecked.run(true, fn);
}

function checksApply(): boolean {
  return filteringEnabled() && !unchecked.getStore();
}

const context = new AsyncLocalStorage<RequestContext>();
let config: StudyAccessConfig | undefined;
let grantsSource: GrantsSource | undefined;
let studyCatalog: StudyCatalog | undefined;

const EMAIL = /^[^@\s,;]+@[^@\s,;]+\.[^@\s,;.]+$/;

/**
 * Read and validate the settings once at startup.
 * @param hasPortalToken whether Navigator sends a portal token (DAT/OAuth)
 * @param transport "http" or "stdio"
 */
export function initStudyAccess(
  hasPortalToken: boolean,
  transport: string,
  env: NodeJS.ProcessEnv = process.env,
): StudyAccessConfig {
  const raw = env.NAVIGATOR_STUDY_FILTERING;
  if (raw !== undefined && raw !== "on" && raw !== "off") {
    throw new Error("NAVIGATOR_STUDY_FILTERING must be 'on' or 'off'.");
  }
  if (raw === undefined && hasPortalToken && transport === "http") {
    // A shared token without filtering shows every chat user the token
    // owner's studies; make that an explicit choice.
    throw new Error(
      "NAVIGATOR_STUDY_FILTERING must be set ('on' or 'off') when Navigator uses a portal token over HTTP.",
    );
  }
  const mode: FilteringMode = raw === "on" ? "on" : "off";
  if (mode === "off") {
    config = { mode };
    return config;
  }
  if (transport !== "http") {
    throw new Error("NAVIGATOR_STUDY_FILTERING=on needs MCP_TRANSPORT=http.");
  }
  if (!hasPortalToken) {
    throw new Error(
      "NAVIGATOR_STUDY_FILTERING=on needs a portal token (CBIOPORTAL_DATA_ACCESS_TOKEN_FILE or OAuth).",
    );
  }
  const password = env.NAVIGATOR_GRANTS_CLICKHOUSE_PASSWORD_FILE
    ? readFileSync(env.NAVIGATOR_GRANTS_CLICKHOUSE_PASSWORD_FILE, "utf8").trim()
    : env.NAVIGATOR_GRANTS_CLICKHOUSE_PASSWORD;
  const next: StudyAccessConfig = {
    mode,
    bridgeSecret: env.NAVIGATOR_BRIDGE_SECRET,
    grantsUrl: env.NAVIGATOR_GRANTS_CLICKHOUSE_URL,
    grantsUser: env.NAVIGATOR_GRANTS_CLICKHOUSE_USER,
    grantsPassword: password,
    grantsDatabase:
      env.NAVIGATOR_GRANTS_CLICKHOUSE_DATABASE || "cbioportal_chat",
  };
  for (const [name, value] of [
    ["NAVIGATOR_BRIDGE_SECRET", next.bridgeSecret],
    ["NAVIGATOR_GRANTS_CLICKHOUSE_URL", next.grantsUrl],
    ["NAVIGATOR_GRANTS_CLICKHOUSE_USER", next.grantsUser],
    ["NAVIGATOR_GRANTS_CLICKHOUSE_PASSWORD(_FILE)", next.grantsPassword],
  ] as const) {
    if (!value || !value.trim() || value.includes("${")) {
      throw new Error(`${name} is required with NAVIGATOR_STUDY_FILTERING=on.`);
    }
  }
  if (!/^[A-Za-z0-9_]+$/.test(next.grantsDatabase!)) {
    throw new Error("NAVIGATOR_GRANTS_CLICKHOUSE_DATABASE is not a valid name.");
  }
  config = next;
  grantsSource ??= clickHouseGrants(next);
  return config;
}

export function filteringEnabled(): boolean {
  return config?.mode === "on";
}

/** For tests and alternative deployments. */
export function setStudyAccessSources(
  grants: GrantsSource | undefined,
  catalog: StudyCatalog | undefined,
): void {
  grantsSource = grants;
  studyCatalog = catalog;
}

export function setStudyCatalog(catalog: StudyCatalog): void {
  studyCatalog = catalog;
}

/** Reset module state (tests). */
export function resetStudyAccess(): void {
  config = undefined;
  grantsSource = undefined;
  studyCatalog = undefined;
}

function sameSecret(supplied: string, expected: string): boolean {
  const a = Buffer.from(supplied, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

type HeaderValue = string | string[] | undefined;

function single(value: HeaderValue): string | undefined {
  // Repeated headers are ambiguous: refuse them.
  return typeof value === "string" ? value : undefined;
}

/**
 * The verified caller email from the chat's headers, or undefined.
 * Requires the shared secret, a user id and x-user-email-verified=true.
 */
export function verifiedEmail(
  headers: Record<string, HeaderValue>,
): string | undefined {
  const secret = config?.bridgeSecret;
  const supplied = single(headers["x-cbioportal-mcp-bridge-secret"]);
  const email = single(headers["x-user-email"])?.trim().toLowerCase();
  const userId = single(headers["x-user-id"])?.trim();
  const verified = single(headers["x-user-email-verified"])?.trim();
  if (!secret || !supplied || !sameSecret(supplied, secret)) return undefined;
  if (verified !== "true" || !userId || !email || !EMAIL.test(email))
    return undefined;
  return email;
}

/** Run an MCP request on behalf of a verified user. */
export function runAsUser<T>(email: string, fn: () => T): T {
  return context.run({ email }, fn);
}

function current(): RequestContext {
  const ctx = context.getStore();
  if (!ctx) throw new StudyAccessDenied();
  return ctx;
}

/** Lower-cased ids of the studies the current user may read (cached per request). */
export async function allowedStudies(): Promise<Set<string>> {
  const ctx = current();
  if (!grantsSource) throw new StudyAccessDenied();
  ctx.allowed ??= grantsSource(ctx.email).then(
    (ids) => new Set([...ids].map((id) => id.toLowerCase())),
  );
  try {
    return await ctx.allowed;
  } catch {
    throw new StudyAccessDenied();
  }
}

/** Every study id in the portal, lower-cased (fetched once per MCP request,
 * so a study added a minute ago is already known). */
async function catalog(): Promise<Set<string>> {
  const ctx = current();
  if (!studyCatalog) throw new StudyAccessDenied();
  ctx.catalog ??= studyCatalog().then((ids) => {
    if (!ids.length) throw new Error("empty study catalog");
    return [...new Set(ids.map((id) => id.toLowerCase()))];
  });
  try {
    return new Set(await ctx.catalog);
  } catch {
    throw new StudyAccessDenied();
  }
}

/**
 * The study a token belongs to: the study id itself, or the longest study id
 * it starts with followed by "_" (molecular profiles, sample lists, ...).
 */
export function owningStudy(
  token: string,
  studies: Set<string>,
): string | undefined {
  const value = token.toLowerCase();
  if (studies.has(value)) return value;
  for (let end = value.lastIndexOf("_"); end > 0; end = value.lastIndexOf("_", end - 1)) {
    const prefix = value.slice(0, end);
    if (studies.has(prefix)) return prefix;
  }
  return undefined;
}

/** All strings in a value, split on separators used in session payloads. */
export function tokens(value: unknown, out: Set<string> = new Set()): Set<string> {
  if (typeof value === "string") {
    for (const part of value.split(/[\s,;&=?/:"'()[\]{}]+/)) {
      if (part) out.add(part);
    }
  } else if (Array.isArray(value)) {
    for (const item of value) tokens(item, out);
  } else if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      tokens(key, out);
      tokens(item, out);
    }
  }
  return out;
}

async function assertNoForbidden(...values: unknown[]): Promise<void> {
  const allowed = await allowedStudies();
  const studies = await catalog();
  for (const token of tokens(values)) {
    const study = owningStudy(token, studies);
    if (study && !allowed.has(study)) throw new StudyAccessDenied();
  }
}

/** Before a portal call: refuse if it mentions a study the user may not read. */
export async function checkPortalRequest(
  url: string,
  query: unknown,
  body: unknown,
): Promise<void> {
  if (!checksApply()) return;
  const parsed = new URL(url);
  const path = parsed.pathname
    .split("/")
    .map((part) => {
      try {
        return decodeURIComponent(part);
      } catch {
        return part;
      }
    });
  const search = [...parsed.searchParams.entries()];
  await assertNoForbidden(path, search, query, body);
}

function isStudyList(url: string, method: string): boolean {
  return (
    method.toUpperCase() === "GET" &&
    /\/api\/studies\/?$/.test(new URL(url).pathname)
  );
}

/**
 * After a portal call: the study list is trimmed to the allowed studies; any
 * other response that contains a forbidden study is refused.
 */
export async function filterPortalResponse<T>(
  url: string,
  method: string,
  body: T,
): Promise<T> {
  if (!checksApply()) return body;
  if (isStudyList(url, method)) {
    if (!Array.isArray(body)) throw new StudyAccessDenied();
    const allowed = await allowedStudies();
    return body.filter(
      (study) =>
        typeof study?.studyId === "string" &&
        allowed.has(study.studyId.toLowerCase()),
    ) as T;
  }
  await assertNoForbidden(body);
  return body;
}

/** Grants from the chat ClickHouse `user_study` view (HTTP interface). */
export function clickHouseGrants(settings: StudyAccessConfig): GrantsSource {
  return async (email: string) => {
    const url = new URL(settings.grantsUrl!);
    url.searchParams.set("database", settings.grantsDatabase!);
    // Bound as a query parameter, never spliced into the SQL.
    url.searchParams.set("param_email", email);
    url.searchParams.set("default_format", "JSONEachRow");
    let response: Response;
    try {
      response = await fetch(url, {
        method: "POST",
        headers: {
          "X-ClickHouse-User": settings.grantsUser!,
          "X-ClickHouse-Key": settings.grantsPassword!,
        },
        body:
          "SELECT DISTINCT cancer_study_identifier AS id FROM user_study " +
          "WHERE (email = '' OR email = {email:String}) AND valid_until > now64(3)",
        signal: AbortSignal.timeout(10000),
      });
    } catch {
      throw new Error("Cannot reach the study grants database.");
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Study grants query failed (HTTP ${response.status}).`);
    }
    const text = await response.text();
    const ids = new Set<string>();
    for (const line of text.split("\n")) {
      if (!line.trim()) continue;
      const row = JSON.parse(line) as { id?: unknown };
      if (typeof row.id === "string" && row.id) ids.add(row.id);
    }
    return ids;
  };
}
