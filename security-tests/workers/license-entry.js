// Harness entry for the licence Worker under `wrangler dev --local`. It runs the
// unchanged production `handle()` and only swaps the outbound fetch (the
// `deps.fetch` seam the Worker already has) for a mock, so no request leaves the
// machine: Paddle, Google, Apple and ntfy are answered here. TEST ONLY.
import { handle, runVoidedSync } from "./src/index.js";

const outbound = []; // every outbound call this isolate made: {method, host, path}

function json(value, status = 200) {
  return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
}

// Play purchase tokens: the prefix picks the purchase the fake Google returns.
function playPurchase(token) {
  const id = token.replace(/^[a-z]+-/, "").slice(0, 40);
  const orderId = `GPA.${id}`;
  if (token.startsWith("ok-")) return { orderId, purchaseState: 0, consumptionState: 0, acknowledgementState: 1 };
  if (token.startsWith("void-")) return { orderId, purchaseState: 1, consumptionState: 0, acknowledgementState: 1 };
  if (token.startsWith("unack-")) return { orderId, purchaseState: 0, consumptionState: 0, acknowledgementState: 0 };
  if (token.startsWith("test-")) return { orderId, purchaseState: 0, consumptionState: 0, acknowledgementState: 1, purchaseType: 0 };
  if (token.startsWith("badorder-")) return { orderId: "x' OR 1=1 --", purchaseState: 0, consumptionState: 0, acknowledgementState: 1 };
  if (token.startsWith("fail-")) return 500;
  return 404;
}

function mockFetch(env) {
  return async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : (input.url ?? String(input)));
    const method = init.method ?? "GET";
    outbound.push({ method, host: url.host, path: url.pathname });
    if (outbound.length > 5000) outbound.splice(0, 1000);
    if (url.host === "api.paddle.com" && url.pathname.startsWith("/customers/")) {
      const id = decodeURIComponent(url.pathname.slice("/customers/".length));
      if (id === "ctm_fail") return json({ error: "boom" }, 500);
      const nameById = { ctm_xss: "<script>alert(1)</script>\"'><img src=x onerror=alert(2)>" };
      return json({ data: { id, email: `${id}@example.test`, name: nameById[id] ?? "Harness Buyer" } });
    }
    if (url.host === "oauth2.googleapis.com" && url.pathname === "/token") return json({ access_token: "harness-access", expires_in: 3600 });
    if (url.host === "www.googleapis.com" && url.pathname === "/oauth2/v3/certs") return json(JSON.parse(env.HARNESS_JWKS));
    if (url.host === "androidpublisher.googleapis.com") {
      if (url.pathname.endsWith("/purchases/voidedpurchases")) return json({ voidedPurchases: [] });
      const m = /\/purchases\/products\/pro_unlimited\/tokens\/(.+)$/.exec(url.pathname);
      if (m) {
        const p = playPurchase(decodeURIComponent(m[1]));
        return typeof p === "number" ? json({}, p) : json({ kind: "androidpublisher#productPurchase", ...p });
      }
    }
    if (url.host === "ntfy.harness.invalid") return new Response("ok", { status: 200 });
    throw new Error(`harness: blocked outbound request to ${url.host}`);
  };
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/__harness/outbound") {
      if (request.method === "DELETE") outbound.length = 0;
      return json(outbound);
    }
    const appleRootSha256 = env.HARNESS_APPLE_ROOT_SHA256 || undefined;
    return handle(request, env, { ctx, fetch: mockFetch(env), appleRootSha256 });
  },
  scheduled(controller, env, ctx) {
    ctx.waitUntil(runVoidedSync(env, { fetch: mockFetch(env) }));
  },
};
