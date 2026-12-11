import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtemp, writeFile, readFile, stat, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CBioPortalAPI, CBioPortalAPIInternal } from "cbioportal-ts-api-client";
import {
  DataAccessTokenProvider,
  OAuthTokenProvider,
  parseRefreshToken,
} from "../src/tools/shared/portalAuth.ts";
import { authenticateApiClient } from "../src/tools/shared/authenticatedApiClient.ts";

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), "navigator-auth-test-"));
  const state = {
    issued: 0,
    refresh: "offline-0",
    requests: [],
    deny: 0,
    tokenStatus: 200,
    redirect: false,
    targetHits: 0,
  };
  await writeFile(join(dir, "secret"), "dummy-client-secret");
  await writeFile(join(dir, "refresh"), "token: offline-0\n");
  const server = http.createServer(async (req, res) => {
    let body = "";
    for await (const part of req) body += part;
    const url = new URL(req.url, "http://localhost");
    res.setHeader("Content-Type", "application/json");
    if (url.pathname === "/token") {
      if (state.tokenStatus !== 200) {
        res.writeHead(state.tokenStatus);
        res.end(JSON.stringify({ error_description: "SECRET-MUST-NOT-LEAK" }));
        return;
      }
      const form = new URLSearchParams(body);
      assert.equal(form.get("grant_type"), "refresh_token");
      assert.equal(form.get("client_id"), "cbioportal_api");
      assert.equal(form.get("client_secret"), "dummy-client-secret");
      assert.equal(form.get("refresh_token"), state.refresh);
      state.issued++;
      state.refresh = `offline-${state.issued}`;
      res.end(
        JSON.stringify({
          access_token: `access-${state.issued}`,
          refresh_token: state.refresh,
          expires_in: 100,
          token_type: "Bearer",
        }),
      );
    } else if (url.pathname === "/target") {
      state.targetHits++;
      res.end("{}");
    } else {
      state.requests.push({
        url: req.url,
        body,
        authorization: req.headers.authorization,
      });
      if (state.redirect) {
        res.writeHead(307, { Location: "/target" });
        res.end("{}");
        return;
      }
      if (state.deny-- > 0) {
        res.writeHead(401);
        res.end('{"secret":"SECRET-MUST-NOT-LEAK"}');
        return;
      }
      assert.equal(req.headers.authorization, `Bearer access-${state.issued}`);
      res.setHeader("total-count", "7");
      if (url.pathname.includes("/session/"))
        res.end(JSON.stringify({ id: "saved-local-session" }));
      else if (url.pathname === "/api/studies")
        res.end(
          JSON.stringify([{ studyId: "local_study", name: "Local study" }]),
        );
      else res.end("[]");
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const options = {
    tokenUrl: base + "/token",
    clientId: "cbioportal_api",
    clientSecretFile: join(dir, "secret"),
    refreshTokenFile: join(dir, "refresh"),
  };
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  });
  return { state, base, options };
}

test("downloaded token parsing rejects ambiguous input", () => {
  assert.equal(parseRefreshToken(" token: abc.def\n"), "abc.def");
  assert.equal(parseRefreshToken("abc.def\n"), "abc.def");
  assert.throws(() => parseRefreshToken("token: a\ntoken: b"));
});

test("concurrent requests share refresh; expiry and restart use persisted rotated tokens", async (t) => {
  const { state, options } = await fixture(t);
  let now = 1000;
  const provider = new OAuthTokenProvider(options, () => now);
  assert.deepEqual(
    await Promise.all(
      Array.from({ length: 10 }, () => provider.getAccessToken()),
    ),
    Array(10).fill("access-1"),
  );
  assert.equal(state.issued, 1);
  assert.equal(
    (await readFile(options.refreshTokenFile, "utf8")).trim(),
    "offline-1",
  );
  assert.equal((await stat(options.refreshTokenFile)).mode & 0o777, 0o600);
  now += 91000;
  assert.equal(await provider.getAccessToken(), "access-2");
  assert.equal(
    await new OAuthTokenProvider(options).getAccessToken(),
    "access-3",
  );
});

test("actual public/internal generated clients preserve JSON, query and response headers", async (t) => {
  const { state, base, options } = await fixture(t);
  const auth = { apiBaseUrl: base, provider: new OAuthTokenProvider(options) };
  const api = new CBioPortalAPI(base),
    internal = new CBioPortalAPIInternal(base);
  authenticateApiClient(api, auth);
  authenticateApiClient(internal, auth);
  const response = await api.getAllStudiesUsingGETWithHttpInfo({ pageSize: 2 });
  assert.equal(response.body[0].studyId, "local_study");
  assert.equal(response.header["total-count"], "7");
  await internal.fetchFilteredSamplesUsingPOST({
    studyViewFilter: { studyIds: ["local_study"] },
  });
  assert.match(state.requests[0].url, /pageSize=2/);
  assert.deepEqual(JSON.parse(state.requests[1].body), {
    studyIds: ["local_study"],
  });
  assert.equal(state.issued, 1);
});

test("401 refresh retries once; repeated 401 errors contain no credentials", async (t) => {
  const { state, base, options } = await fixture(t);
  const api = new CBioPortalAPI(base);
  authenticateApiClient(api, {
    apiBaseUrl: base,
    provider: new OAuthTokenProvider(options),
  });
  state.deny = 1;
  assert.equal((await api.getAllStudiesUsingGET({}))[0].studyId, "local_study");
  assert.equal(state.issued, 2);
  state.deny = 100;
  await assert.rejects(api.getAllStudiesUsingGET({}), (error) => {
    assert.match(error.message, /HTTP 401/);
    assert.doesNotMatch(
      JSON.stringify(error) + error.message,
      /access-|offline-|SECRET|Authorization/,
    );
    return true;
  });
  assert.equal(state.requests.length, 4);
  assert.equal(state.issued, 3);
});

test("domain overrides and redirects cannot forward credentials elsewhere", async (t) => {
  const { state, base, options } = await fixture(t);
  const api = new CBioPortalAPI(base);
  authenticateApiClient(api, {
    apiBaseUrl: base,
    provider: new OAuthTokenProvider(options),
  });
  await assert.rejects(
    api.getAllStudiesUsingGET({ $domain: "http://127.0.0.1:1" }),
    /outside the configured/,
  );
  assert.equal(state.issued, 0);
  state.redirect = true;
  await assert.rejects(api.getAllStudiesUsingGET({}), /HTTP 307/);
  assert.equal(state.targetHits, 0);
});

test("OAuth failure responses are redacted", async (t) => {
  const { state, options } = await fixture(t);
  state.tokenStatus = 400;
  await assert.rejects(
    new OAuthTokenProvider(options).getAccessToken(),
    (error) => {
      assert.match(error.message, /HTTP 400/);
      assert.doesNotMatch(error.message, /SECRET-MUST-NOT-LEAK/);
      return true;
    },
  );
});

test("main/comparison sessions use the same authentication and local browser links", async (t) => {
  const { state, base, options } = await fixture(t);
  Object.assign(process.env, {
    CBIOPORTAL_API_URL: base,
    CBIOPORTAL_BASE_URL: "https://localhost-alt",
    CBIOPORTAL_OAUTH_TOKEN_URL: options.tokenUrl,
    CBIOPORTAL_OAUTH_CLIENT_ID: options.clientId,
    CBIOPORTAL_OAUTH_CLIENT_SECRET_FILE: options.clientSecretFile,
    CBIOPORTAL_OAUTH_REFRESH_TOKEN_FILE: options.refreshTokenFile,
  });
  const { MainSessionClient } =
    await import("../src/tools/resultsView/mainSessionClient.ts");
  const { ComparisonSessionClient } =
    await import("../src/tools/groupComparison/comparisonSessionClient.ts");
  const { buildCBioPortalPageUrl } =
    await import("../src/tools/shared/cbioportalUrlBuilder.ts");
  const { initPrompts, loadPrompt } =
    await import("../src/tools/shared/promptLoader.ts");
  assert.equal(
    (
      await new MainSessionClient(base).createSession({
        cancer_study_list: "local_study",
        gene_list: "BRAF: MUT",
        case_set_id: "-1",
      })
    ).id,
    "saved-local-session",
  );
  assert.equal(
    (
      await new ComparisonSessionClient(base).createSession({
        groups: [],
        origin: ["local_study"],
      })
    ).id,
    "saved-local-session",
  );
  assert.equal(state.issued, 1);
  assert.ok(state.requests.every((r) => r.authorization === "Bearer access-1"));
  assert.match(
    buildCBioPortalPageUrl({
      pathname: "/results",
      query: { session_id: "saved-local-session" },
    }),
    /^https:\/\/localhost-alt\/results\?/,
  );
  initPrompts();
  assert.doesNotMatch(
    loadPrompt("navigator/resolve-and-route"),
    /https:\/\/www\.cbioportal\.org/,
  );
});

test("Data Access Token mode sends the downloaded token and re-reads it after a 401", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "navigator-dat-test-"));
  const file = join(dir, "dat");
  await writeFile(file, "token: offline-old\n");
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push(req.headers.authorization);
    res.setHeader("Content-Type", "application/json");
    if (req.headers.authorization !== "Bearer offline-new") {
      res.writeHead(401);
      res.end("{}");
      return;
    }
    res.end(JSON.stringify([{ studyId: "local_study" }]));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const api = new CBioPortalAPI(base);
  authenticateApiClient(api, {
    apiBaseUrl: base,
    provider: new DataAccessTokenProvider(file),
  });
  // Token replaced on disk while running: the 401 triggers one re-read.
  await writeFile(file, "token: offline-new\n");
  const provider = new DataAccessTokenProvider(file);
  await writeFile(file, "token: offline-old\n");
  assert.equal(await provider.getAccessToken(), "offline-old");
  await writeFile(file, "token: offline-new\n");
  provider.invalidate("offline-old");
  assert.equal(await provider.getAccessToken(), "offline-new");
  const studies = await api.getAllStudiesUsingGET({});
  assert.equal(studies[0].studyId, "local_study");
  assert.deepEqual(seen, ["Bearer offline-new"]);
  await assert.rejects(
    new DataAccessTokenProvider(join(dir, "missing")).getAccessToken(),
    /Cannot read the Data Access Token file/,
  );
});
