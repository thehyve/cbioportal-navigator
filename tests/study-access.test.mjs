// Per-user study filtering (src/tools/shared/studyAccess.ts): a shared portal
// token must never show a chat user a study they may not read.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CBioPortalAPI, CBioPortalAPIInternal } from "cbioportal-ts-api-client";

const dir = await mkdtemp(join(tmpdir(), "navigator-access-test-"));
await writeFile(join(dir, "dat"), "token: service-token\n");

// Fake portal: three studies; brca_tcga is a prefix of brca_tcga_pub on purpose.
const STUDIES = ["brca_tcga", "brca_tcga_pub", "acc_tcga"];
const portal = { hits: [], sessionStudies: "brca_tcga_pub" };
const server = http.createServer(async (req, res) => {
  let body = "";
  for await (const part of req) body += part;
  const url = new URL(req.url, "http://localhost");
  portal.hits.push({ method: req.method, path: url.pathname, body });
  res.setHeader("Content-Type", "application/json");
  if (url.pathname === "/api/studies")
    return res.end(JSON.stringify(STUDIES.map((studyId) => ({ studyId }))));
  const study = url.pathname.match(/^\/api\/studies\/([^/]+)$/);
  if (study) return res.end(JSON.stringify({ studyId: study[1] }));
  if (url.pathname === "/api/molecular-profiles/fetch")
    return res.end(
      JSON.stringify([{ molecularProfileId: "brca_tcga_pub_mutations", studyId: "brca_tcga_pub" }]),
    );
  if (url.pathname === "/api/filtered-samples/fetch")
    // A misbehaving endpoint that returns another study's samples.
    return res.end(JSON.stringify([{ sampleId: "S1", studyId: JSON.parse(body).leak ?? "brca_tcga_pub" }]));
  if (url.pathname.startsWith("/api/session/main_session/"))
    return res.end(JSON.stringify({ id: "s1", data: { cancer_study_list: portal.sessionStudies } }));
  if (url.pathname === "/api/session/main_session")
    return res.end(JSON.stringify({ id: "s1" }));
  res.end("[]");
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${server.address().port}`;

// Fake grants database (ClickHouse HTTP interface).
const grantsDb = { requests: [], status: 200 };
const ch = http.createServer(async (req, res) => {
  let body = "";
  for await (const part of req) body += part;
  const url = new URL(req.url, "http://localhost");
  grantsDb.requests.push({ url, body, headers: req.headers });
  if (grantsDb.status !== 200) {
    res.writeHead(grantsDb.status);
    return res.end("error");
  }
  const email = url.searchParams.get("param_email");
  const rows = email === "alice@example.org" ? ["BRCA_TCGA_PUB"] : [];
  res.end(rows.map((id) => JSON.stringify({ id }) + "\n").join(""));
});
await new Promise((resolve) => ch.listen(0, "127.0.0.1", resolve));
const chUrl = `http://127.0.0.1:${ch.address().port}/`;

test.after(async () => {
  for (const s of [server, ch]) {
    s.closeAllConnections();
    await new Promise((resolve) => s.close(resolve));
  }
  await rm(dir, { recursive: true, force: true });
});

Object.assign(process.env, {
  CBIOPORTAL_API_URL: base,
  CBIOPORTAL_DATA_ACCESS_TOKEN_FILE: join(dir, "dat"),
});
const access = await import("../src/tools/shared/studyAccess.ts");
const { authenticateApiClient } = await import("../src/tools/shared/authenticatedApiClient.ts");
const { portalFetch, fetchStudyCatalog } = await import("../src/tools/shared/portalAuth.ts");

const filteringEnv = {
  NAVIGATOR_STUDY_FILTERING: "on",
  NAVIGATOR_BRIDGE_SECRET: "bridge-secret",
  NAVIGATOR_GRANTS_CLICKHOUSE_URL: chUrl,
  NAVIGATOR_GRANTS_CLICKHOUSE_USER: "cbio_chat_navigator",
  NAVIGATOR_GRANTS_CLICKHOUSE_PASSWORD: "ch-password",
};

function enableFiltering() {
  access.resetStudyAccess();
  access.initStudyAccess(true, "http", filteringEnv);
  access.setStudyCatalog(fetchStudyCatalog);
}

function clients() {
  const api = new CBioPortalAPI(base);
  const internal = new CBioPortalAPIInternal(base);
  authenticateApiClient(api);
  authenticateApiClient(internal);
  return { api, internal };
}

const asAlice = (fn) => access.runAsUser("alice@example.org", fn);
const denied = (error) => error instanceof Error && /not available to you/.test(error.message);

test("startup: a portal token over HTTP needs an explicit filtering choice", () => {
  access.resetStudyAccess();
  assert.throws(() => access.initStudyAccess(true, "http", {}), /must be set/);
  assert.equal(access.initStudyAccess(false, "http", {}).mode, "off");
  assert.equal(access.initStudyAccess(true, "stdio", {}).mode, "off");
  assert.throws(() => access.initStudyAccess(true, "http", { NAVIGATOR_STUDY_FILTERING: "yes" }), /'on' or 'off'/);
  assert.throws(
    () => access.initStudyAccess(true, "http", { ...filteringEnv, NAVIGATOR_BRIDGE_SECRET: "" }),
    /NAVIGATOR_BRIDGE_SECRET is required/,
  );
  assert.throws(
    () => access.initStudyAccess(true, "http", { ...filteringEnv, NAVIGATOR_BRIDGE_SECRET: "${CBIOPORTAL_MCP_BRIDGE_SECRET}" }),
    /NAVIGATOR_BRIDGE_SECRET is required/,
  );
  assert.throws(() => access.initStudyAccess(true, "stdio", filteringEnv), /MCP_TRANSPORT=http/);
  assert.throws(() => access.initStudyAccess(false, "http", filteringEnv), /needs a portal token/);
});

test("identity: only verified emails with the right secret are accepted", () => {
  enableFiltering();
  const ok = {
    "x-cbioportal-mcp-bridge-secret": "bridge-secret",
    "x-user-email": " Alice@Example.org ",
    "x-user-id": "u1",
    "x-user-email-verified": "true",
  };
  assert.equal(access.verifiedEmail(ok), "alice@example.org");
  for (const change of [
    { "x-cbioportal-mcp-bridge-secret": "wrong" },
    { "x-cbioportal-mcp-bridge-secret": undefined },
    { "x-user-email-verified": "false" },
    { "x-user-id": "" },
    { "x-user-email": "a@b.org, c@d.org" },
    { "x-user-email": ["alice@example.org", "bob@example.org"] },
  ]) {
    assert.equal(access.verifiedEmail({ ...ok, ...change }), undefined, JSON.stringify(change));
  }
});

test("owning study: profile ids belong to the longest matching study id", () => {
  const studies = new Set(STUDIES);
  assert.equal(access.owningStudy("brca_tcga_pub_mutations", studies), "brca_tcga_pub");
  assert.equal(access.owningStudy("brca_tcga_mutations", studies), "brca_tcga");
  assert.equal(access.owningStudy("ACC_TCGA", studies), "acc_tcga");
  assert.equal(access.owningStudy("BRCA1", studies), undefined);
});

test("study list is trimmed to the user's studies", async () => {
  enableFiltering();
  const { api } = clients();
  const studies = await asAlice(() => api.getAllStudiesUsingGET({}));
  assert.deepEqual(studies.map((s) => s.studyId), ["brca_tcga_pub"]);
  // The grants query binds the caller's email as a parameter, never inline.
  const last = grantsDb.requests.at(-1);
  assert.equal(last.url.searchParams.get("param_email"), "alice@example.org");
  assert.match(last.body, /email = \{email:String\}/);
  assert.doesNotMatch(last.body, /alice/);
  assert.equal(last.headers["x-clickhouse-user"], "cbio_chat_navigator");
});

test("requests that mention a forbidden study never reach the portal", async () => {
  enableFiltering();
  const { api, internal } = clients();
  assert.equal((await asAlice(() => api.getStudyUsingGET({ studyId: "brca_tcga_pub" }))).studyId, "brca_tcga_pub");
  const before = portal.hits.length;
  await assert.rejects(asAlice(() => api.getStudyUsingGET({ studyId: "brca_tcga" })), denied);
  await assert.rejects(asAlice(() => api.getStudyUsingGET({ studyId: "ACC_TCGA" })), denied);
  await assert.rejects(
    asAlice(() => api.fetchMolecularProfilesUsingPOST({ molecularProfileFilter: { molecularProfileIds: ["acc_tcga_mutations"] } })),
    denied,
  );
  await assert.rejects(
    asAlice(() => internal.fetchFilteredSamplesUsingPOST({ studyViewFilter: { studyIds: ["brca_tcga_pub", "acc_tcga"] } })),
    denied,
  );
  // Only catalog reads (GET /api/studies) happened, no data request for a forbidden study.
  assert.ok(portal.hits.slice(before).every((h) => h.path === "/api/studies"));
  // An allowed profile id whose prefix is a forbidden study id is fine.
  const profiles = await asAlice(() =>
    api.fetchMolecularProfilesUsingPOST({ molecularProfileFilter: { molecularProfileIds: ["brca_tcga_pub_mutations"] } }),
  );
  assert.equal(profiles.length, 1);
});

test("responses that contain a forbidden study are refused", async () => {
  enableFiltering();
  const { internal } = clients();
  await assert.rejects(
    asAlice(() => internal.fetchFilteredSamplesUsingPOST({ studyViewFilter: { studyIds: ["brca_tcga_pub"], leak: "acc_tcga" } })),
    denied,
  );
});

test("session API: request bodies and stored sessions are checked", async () => {
  enableFiltering();
  await assert.rejects(
    asAlice(() =>
      portalFetch(`${base}/api/session/main_session`, {
        method: "POST",
        body: JSON.stringify({ cancer_study_list: "brca_tcga_pub,acc_tcga" }),
      }),
    ),
    denied,
  );
  const created = await asAlice(() =>
    portalFetch(`${base}/api/session/main_session`, {
      method: "POST",
      body: JSON.stringify({ cancer_study_list: "brca_tcga_pub" }),
    }),
  );
  assert.equal((await created.json()).id, "s1");
  portal.sessionStudies = "brca_tcga_pub,acc_tcga";
  await assert.rejects(asAlice(() => portalFetch(`${base}/api/session/main_session/s1`)), denied);
  portal.sessionStudies = "brca_tcga_pub";
});

test("fail closed: no identity, unknown user, or grants database down", async () => {
  enableFiltering();
  const { api } = clients();
  await assert.rejects(api.getAllStudiesUsingGET({}), denied); // no runAsUser context
  assert.deepEqual(await access.runAsUser("nobody@example.org", () => api.getAllStudiesUsingGET({})), []);
  grantsDb.status = 500;
  try {
    await assert.rejects(asAlice(() => api.getAllStudiesUsingGET({})), denied);
  } finally {
    grantsDb.status = 200;
  }
});

test("filtering off leaves Navigator unchanged", async () => {
  access.resetStudyAccess();
  access.initStudyAccess(true, "http", { NAVIGATOR_STUDY_FILTERING: "off" });
  const { api } = clients();
  assert.deepEqual((await api.getAllStudiesUsingGET({})).map((s) => s.studyId), STUDIES);
});
