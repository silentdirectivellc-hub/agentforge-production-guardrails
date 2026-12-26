/**
 * Open-Core Skeleton: Cloudflare Workers + Polar.sh MoR Webhook Route Contract
 *
 * The full AgentForge Pro Kit ($79 one-time at https://bm13-agentforge.pages.dev/) adds:
 *   - Constant-time Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`) HMAC-SHA256 verifier
 *   - Multi-signature key rotation + ±300s replay window rejection
 *   - Offline-verifiable HMAC-signed `AFK-PRO-...` license key issuer + KV idempotency + refund revocation
 *   - 7-case Node 20 Web Crypto test suite (`test_worker.mjs`)
 */

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return json({ status: "ok", mode: "open-core-skeleton" });
    }
    if (request.method === "POST" && url.pathname === "/webhooks/polar") {
      const hasHeaders =
        Boolean(request.headers.get("webhook-id")) &&
        Boolean(request.headers.get("webhook-timestamp")) &&
        Boolean(request.headers.get("webhook-signature"));
      if (!hasHeaders) {
        return json({ error: "Missing Standard Webhooks headers" }, 401);
      }
      return json(
        {
          error: "HMAC-SHA256 verification & KV license issuance implemented in AgentForge Pro Kit",
          upgradeUrl: "https://bm13-agentforge.pages.dev/",
        },
        501
      );
    }
    return json({ error: "Not found" }, 404);
  },
};
