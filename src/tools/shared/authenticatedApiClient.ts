/** Adapter for the generated request contract in cbioportal-ts-api-client 0.9.80. */
import { createRequire } from "node:module";
import {
  assertPortalTarget,
  getPortalAuth,
  type PortalAuth,
} from "./portalAuth.js";
import { checkPortalRequest, filterPortalResponse } from "./studyAccess.js";

// Resolve the transport from the generated client's dependencies, not a global hook.
const require = createRequire(import.meta.url);
const clientRequire = createRequire(
  require.resolve("cbioportal-ts-api-client"),
);
const { Request } = clientRequire("superagent");

type GeneratedRequest = (
  method: string,
  url: string,
  body: unknown,
  headers: Record<string, string>,
  query: Record<string, unknown>,
  form: Record<string, unknown>,
  reject: (error: Error) => void,
  resolve: (response: any) => void,
  errorHandlers: Array<(error: Error) => void>,
) => void;

/** Keep SuperAgent response/query semantics, including META response headers. */
export function authenticateApiClient(
  client: object,
  auth: PortalAuth | undefined = getPortalAuth(),
): void {
  if (!auth) return;
  // The package exposes no public header hook. This narrowly scoped adapter is
  // version-pinned and exercised against both real generated clients in tests.
  const generated = client as { request: GeneratedRequest };
  if (
    typeof generated.request !== "function" ||
    generated.request.length !== 9
  ) {
    throw new Error(
      "Unsupported generated API client request contract; expected cbioportal-ts-api-client 0.9.80.",
    );
  }
  generated.request = (
    method,
    url,
    body,
    headers,
    query,
    form,
    reject,
    resolve,
    errorHandlers,
  ) => {
    const run = async () => {
      assertPortalTarget(url, auth.apiBaseUrl);
      // Per-user study filtering (no-op when NAVIGATOR_STUDY_FILTERING=off).
      await checkPortalRequest(url, query, body);
      for (let attempt = 0; attempt < 2; attempt++) {
        const token = await auth.provider.getAccessToken();
        const result = await new Promise<{ error: any; response: any }>(
          (done) => {
            const req = new Request(method, url)
              .query(query)
              .redirects(0)
              .timeout({ response: 15000, deadline: 30000 });
            for (const [key, value] of Object.entries(headers))
              req.set(key, value);
            req.set("Authorization", `Bearer ${token}`);
            if (body !== undefined && body !== null) {
              req.send(body);
              if (typeof body === "object" && !Buffer.isBuffer(body))
                req.set("Content-Type", "application/json");
            }
            if (Object.keys(form).length) req.type("form").send(form);
            req.end((error: any, response: any) => done({ error, response }));
          },
        );
        const status = result.response?.status ?? result.error?.status;
        if (status === 401 && attempt === 0) {
          auth.provider.invalidate(token);
          continue;
        }
        if (result.error || !result.response?.ok) {
          // Raw SuperAgent errors can contain Authorization headers.
          throw new Error(
            status
              ? `cBioPortal API request failed (HTTP ${status}).`
              : "Cannot reach the cBioPortal API; check portal networking.",
          );
        }
        result.response.body = await filterPortalResponse(
          url,
          method,
          result.response.body,
        );
        return result.response;
      }
      throw new Error("cBioPortal authentication failed.");
    };
    void run().then(resolve, (error: unknown) => {
      const safeError =
        error instanceof Error
          ? error
          : new Error("cBioPortal API request failed.");
      reject(safeError);
      for (const handler of errorHandlers) handler(safeError);
    });
  };
}
