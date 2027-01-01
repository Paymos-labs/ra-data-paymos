import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";

import {
  createPaymosDataProvider,
  PaymosHttpError,
  REDACTED,
} from "../dist/esm/index.js";
import {
  buildPaymosWebhookSignatureHeader,
  buildProblemDetailsHttpResponse,
  createPaymosProxyHandler,
  createProblemDetails,
  isSafeProblemCode,
  normalizeApiBaseUrl,
  parsePaymosWebhookEvent,
  parseProblemDetails,
  parseStrictJsonObject,
  signPaymosRequest,
  validateApiKeyPair,
  validateProblemTypeUri,
  verifyPaymosWebhookSignature,
  verifyWebhookHttpRequest,
} from "../dist/esm/server.js";

const NOW = 1_700_000_000;
const TEST_PAYMENT_KEY = "pk_test_proxy_key";
const TEST_PAYMENT_SECRET = "sk_test_proxy_pay_sec";
const TEST_PAYOUT_KEY = "rk_test_proxy_key";
const TEST_PAYOUT_SECRET = "sk_test_proxy_out_sec";
const TEST_WEBHOOK_SECRET = ["whsec", "ra", "unit", "primary"].join("_");
const TEST_WEBHOOK_PREV = ["whsec", "ra", "unit", "prev"].join("_");

const SAMPLE_WEBHOOK_BODY = JSON.stringify({
  event_id: "evt_ra_1",
  event_type: "invoice.paid",
  version: 1,
  occurred_at: NOW,
  data: { invoice_id: "inv_ra_1", status: "paid", is_test: false },
});

function listenServer(server) {
  return new Promise((resolvePromise, rejectPromise) => {
    server.once("error", rejectPromise);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolvePromise(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function closeServer(server) {
  return new Promise((resolvePromise) => {
    server.close(() => resolvePromise());
  });
}

test("signer: strict base URL lock, sk_live_*/sk_test_* ONLY (rejects rs_*), and shared /v1/... routes", () => {
  assert.equal(normalizeApiBaseUrl(), "https://api.paymos.io");
  assert.equal(normalizeApiBaseUrl("https://api.paymos.io/"), "https://api.paymos.io");
  assert.throws(() => normalizeApiBaseUrl("https://evil.example"));
  assert.throws(() => normalizeApiBaseUrl("http://127.0.0.1:8080"));
  assert.throws(() =>
    normalizeApiBaseUrl("http://127.0.0.1:8080", { allowLoopbackHttp: "true" }),
  );
  assert.equal(
    normalizeApiBaseUrl("http://127.0.0.1:8080", { allowLoopbackHttp: true }),
    "http://127.0.0.1:8080",
  );
  assert.equal(
    normalizeApiBaseUrl("http://localhost:8080", { allowLoopbackHttp: true }),
    "http://localhost:8080",
  );
  assert.equal(
    normalizeApiBaseUrl("http://[::1]:9000", { allowLoopbackHttp: true }),
    "http://[::1]:9000",
  );
  for (const bad of [
    "http://0177.0.0.1:8080",
    "http://127.0.0.2:8080",
    "http://[::ffff:127.0.0.1]:8080",
    "http://localhost.:8080",
    "http://evil.localhost:8080",
  ]) {
    assert.throws(() => normalizeApiBaseUrl(bad, { allowLoopbackHttp: true }), `Expected rejection for ${bad}`);
  }

  // Secrets MUST ALWAYS be sk_live_* or sk_test_*, NEVER rs_*!
  assert.deepEqual(validateApiKeyPair("rk_test_1", "sk_test_1"), {
    scope: "payout",
    environment: "test",
  });
  assert.deepEqual(validateApiKeyPair("rk_live_1", "sk_live_demo"), {
    scope: "payout",
    environment: "live",
  });
  assert.throws(() => validateApiKeyPair("rk_test_1", "rs_test_1"));
  assert.throws(() => validateApiKeyPair("rk_live_1", "rs_live_1"));
  assert.throws(() => validateApiKeyPair("wgt_pub", "sk_test_1"));
  assert.throws(() => validateApiKeyPair("pk_live_1", "sk_test_1"));

  // Production and Sandbox share the SAME /v1/... routes; only simulation lives under /v1/sandbox/...
  const sandboxBal = signPaymosRequest({
    apiKey: "rk_test_1",
    apiSecret: "sk_test_1",
    timestamp: NOW,
    method: "GET",
    path: "/v1/balances",
  });
  assert.equal(sandboxBal.scope, "payout");
  assert.equal(sandboxBal.environment, "test");

  // Non-simulation /v1/sandbox/balances is NOT a valid route!
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "rk_test_1",
      apiSecret: "sk_test_1",
      timestamp: NOW,
      method: "GET",
      path: "/v1/sandbox/balances",
    }),
  );

  // Real sandbox simulation route succeeds with matching test key scope
  const simInv = signPaymosRequest({
    apiKey: "pk_test_1",
    apiSecret: "sk_test_1",
    timestamp: NOW,
    method: "POST",
    path: "/v1/sandbox/invoices/inv_1/simulate-payment",
    body: '{"stage":"paid"}',
  });
  assert.equal(simInv.scope, "payment");

  // Unsigned /v1/time, live key hitting sandbox sim, wrong role, and path anomalies fail closed
  assert.throws(() =>
    signPaymosRequest({ apiKey: "pk_test_1", apiSecret: "sk_test_1", timestamp: NOW, method: "GET", path: "/v1/time" }),
  );
  assert.throws(() =>
    signPaymosRequest({ apiKey: "pk_test_1", apiSecret: "sk_test_1", timestamp: NOW, method: "GET", path: "/v1/%74ime" }),
  );
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_live_1",
      apiSecret: "sk_live_demo",
      timestamp: NOW,
      method: "POST",
      path: "/v1/sandbox/invoices/inv_1/simulate-payment",
    }),
  );
  assert.throws(() =>
    signPaymosRequest({ apiKey: "pk_test_1", apiSecret: "sk_test_1", timestamp: NOW, method: "GET", path: "/v1/withdrawals" }),
  );
  assert.throws(() =>
    signPaymosRequest({ apiKey: "rk_test_1", apiSecret: "sk_test_1", timestamp: NOW, method: "GET", path: "/v1/invoices" }),
  );
  assert.throws(() =>
    signPaymosRequest({ apiKey: "pk_test_1", apiSecret: "sk_test_1", timestamp: NOW, method: "GET", path: "/v1/invoices;jsessionid=1" }),
  );
  assert.throws(() =>
    signPaymosRequest({ apiKey: "pk_test_1", apiSecret: "sk_test_1", timestamp: NOW, method: "GET", path: "/v1//invoices" }),
  );
  assert.throws(() =>
    signPaymosRequest({ apiKey: "pk_test_1", apiSecret: "sk_test_1", timestamp: NOW, method: "GET", path: "/v1/invoices/pk_" }),
  );
});

test("proxy + DataProvider end-to-end over real Node http servers with HMAC verification & role isolation", async () => {
  const upstreamLog = [];
  const upstreamServer = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const reqUrl = new URL(req.url, "http://127.0.0.1");
      const keyIsPayout = reqUrl.pathname.startsWith("/v1/balances") || reqUrl.pathname.startsWith("/v1/withdrawals");
      const expectedSigned = signPaymosRequest({
        apiKey: keyIsPayout ? TEST_PAYOUT_KEY : TEST_PAYMENT_KEY,
        apiSecret: keyIsPayout ? TEST_PAYOUT_SECRET : TEST_PAYMENT_SECRET,
        timestamp: req.headers["x-request-timestamp"],
        method: req.method,
        path: reqUrl.pathname,
        query: reqUrl.search,
        body: rawBody,
      });

      upstreamLog.push({
        method: req.method,
        path: reqUrl.pathname,
        query: reqUrl.search,
        authMatch: req.headers.authorization === expectedSigned.authorization,
        userAgent: req.headers["user-agent"],
        cookieForwarded: "cookie" in req.headers,
      });

      if (req.headers.authorization !== expectedSigned.authorization) {
        res.writeHead(401, { "Content-Type": "application/problem+json; charset=utf-8" });
        res.end(JSON.stringify({ type: "about:blank", title: "Unauthorized", status: 401, detail: "Bad HMAC" }));
        return;
      }

      if (req.method === "GET" && reqUrl.pathname === "/v1/invoices") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(
          JSON.stringify({
            items: [
              {
                invoice_id: "inv_e2e_1",
                project_id: "prj_1",
                status: "paid",
                is_final: true,
                is_test: true,
                created_at: NOW,
              },
            ],
            next_cursor: null,
          }),
        );
        return;
      }

      if (req.method === "GET" && reqUrl.pathname === "/v1/balances") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify([{ currency: "USDT", available: "500.00" }]));
        return;
      }

      if (req.method === "POST" && reqUrl.pathname === "/v1/refunds") {
        res.writeHead(201, { "Content-Type": "application/json; charset=utf-8" });
        res.end(
          JSON.stringify({
            withdrawal_id: "wdr_ref_e2e",
            invoice_id: "inv_e2e_1",
            mode: "full",
            amount: "10.00",
            currency: "USDT",
            network: "TON",
            status: "created",
            first_sender: "0:abc",
            created_at: NOW,
            type: "refund",
            project_id: "prj_1",
          }),
        );
        return;
      }

      res.writeHead(404, { "Content-Type": "application/problem+json; charset=utf-8" });
      res.end(JSON.stringify({ type: "about:blank", title: "Not Found", status: 404, detail: "Not found" }));
    });
  });

  const upstreamUrl = await listenServer(upstreamServer);
  const proxy = createPaymosProxyHandler({
    paymentKey: TEST_PAYMENT_KEY,
    paymentSecret: TEST_PAYMENT_SECRET,
    payoutKey: TEST_PAYOUT_KEY,
    payoutSecret: TEST_PAYOUT_SECRET,
    baseUrl: upstreamUrl,
    allowLoopbackHttp: true,
    basePath: "/api/paymos",
    allowMutations: true,
    allowRefunds: true,
    allowPayouts: true,
    authenticate: () => true,
    nowSeconds: () => NOW,
  });

  const bffServer = createServer((req, res) => {
    void proxy.handleNodeRequest(req, res);
  });
  const bffUrl = await listenServer(bffServer);

  try {
    const dp = createPaymosDataProvider({
      proxyBaseUrl: `${bffUrl}/api/paymos`,
      allowLoopbackHttp: true,
      headers: { "X-Admin-Session": "sess-1" },
    });

    const invoices = await dp.getList("invoices", { filter: { status: "paid" } });
    assert.equal(invoices.data.length, 1);
    assert.equal(invoices.data.at(0)?.id, "inv_e2e_1");

    const balances = await dp.getList("balances", {});
    assert.equal(balances.data.at(0)?.id, "USDT");
    assert.equal(balances.data.at(0)?.available, "500.00");

    const refund = await dp.create("refunds", {
      data: { invoice_id: "inv_e2e_1", mode: "full", external_order_id: "ref-e2e-1" },
    });
    assert.equal(refund.data.id, "wdr_ref_e2e");

    // Verify all 3 upstream requests had valid HMAC signatures and canonical User-Agent
    assert.equal(upstreamLog.length, 3);
    for (const entry of upstreamLog) {
      assert.equal(entry.authMatch, true);
      assert.match(entry.userAgent, /^paymos-ra-data-provider\/\d+\.\d+\.\d+$/);
      assert.equal(entry.cookieForwarded, false);
    }

    // Verify Web Fetch Request/Response adapter too
    const webRes = await proxy.handleWebRequest(
      new Request("https://admin.merchant.example/api/paymos/v1/balances", { method: "GET" }),
    );
    assert.equal(webRes.status, 200);
    assert.equal(webRes.headers.get("x-content-type-options"), "nosniff");
    assert.equal(webRes.headers.get("cache-control"), "no-store");
  } finally {
    await closeServer(bffServer);
    await closeServer(upstreamServer);
  }
});

test("proxy security: route-vs-role isolation, env mismatch, redirects, caps, auth hook, and secret redaction", async () => {
  // Rejects mixed live/test environments across dual keys
  assert.throws(() =>
    createPaymosProxyHandler({
      paymentKey: "pk_live_1",
      paymentSecret: "sk_live_demo",
      payoutKey: "rk_test_1",
      payoutSecret: "sk_test_1",
      authenticate: () => true,
    }),
  );

  // Payment-only proxy blocks payout routes with 403 BEFORE upstream fetch
  let fetchCalled = 0;
  const paymentOnlyProxy = createPaymosProxyHandler({
    apiKey: TEST_PAYMENT_KEY,
    apiSecret: TEST_PAYMENT_SECRET,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    allowMutations: true,
    allowPayouts: true,
    authenticate: () => true,
    fetch: async () => {
      fetchCalled += 1;
      return new Response("{}", { status: 200 });
    },
  });

  const deniedWdr = await paymentOnlyProxy.handleProxyRequest({
    method: "POST",
    url: "/v1/withdrawals",
    headers: { "content-type": "application/json" },
    body: '{"amount":"10.00"}',
  });
  assert.equal(deniedWdr.status, 403);
  assert.equal(JSON.parse(deniedWdr.body).code, "payout_key_required");
  assert.equal(fetchCalled, 0);

  // Payout-only proxy blocks payment routes with 403 BEFORE upstream fetch
  const payoutOnlyProxy = createPaymosProxyHandler({
    apiKey: TEST_PAYOUT_KEY,
    apiSecret: TEST_PAYOUT_SECRET,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    allowMutations: true,
    allowPayouts: true,
    authenticate: () => true,
    fetch: async () => {
      fetchCalled += 1;
      return new Response("{}", { status: 200 });
    },
  });

  const deniedInv = await payoutOnlyProxy.handleProxyRequest({
    method: "POST",
    url: "/v1/invoices",
    headers: { "content-type": "application/json" },
    body: '{"amount":"10.00"}',
  });
  assert.equal(deniedInv.status, 403);
  assert.equal(JSON.parse(deniedInv.body).code, "payment_key_required");
  assert.equal(fetchCalled, 0);

  // Upstream 3xx redirect fails closed with 502 (never follows redirect with HMAC creds!)
  const redirectProxy = createPaymosProxyHandler({
    apiKey: TEST_PAYMENT_KEY,
    apiSecret: TEST_PAYMENT_SECRET,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    authenticate: () => true,
    fetch: async (_url, init) => {
      assert.equal(init?.redirect, "manual");
      return new Response(null, { status: 302, headers: { Location: "https://evil.example" } });
    },
  });
  const redirectRes = await redirectProxy.handleProxyRequest({
    method: "GET",
    url: "/v1/invoices",
    headers: {},
  });
  assert.equal(redirectRes.status, 502);
  assert.equal(JSON.parse(redirectRes.body).code, "upstream_redirect_forbidden");

  // Upstream error accidentally containing secret is redacted in proxy RFC 9457 response
  const leakyUpstreamProxy = createPaymosProxyHandler({
    apiKey: TEST_PAYMENT_KEY,
    apiSecret: TEST_PAYMENT_SECRET,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    authenticate: () => true,
    fetch: async () =>
      new Response(
        JSON.stringify({
          type: "about:blank",
          title: "Bad Request",
          status: 400,
          detail: `Failed with ${TEST_PAYMENT_SECRET}`,
          code: "validation_failed",
        }),
        { status: 400, headers: { "Content-Type": "application/problem+json" } },
      ),
  });
  const leakyRes = await leakyUpstreamProxy.handleProxyRequest({
    method: "GET",
    url: "/v1/invoices",
    headers: {},
  });
  assert.equal(leakyRes.status, 400);
  assert.equal(leakyRes.body.includes(TEST_PAYMENT_SECRET), false);
  assert.equal(leakyRes.body.includes(REDACTED), true);

  // Authenticate hook, allowedResources, allowMutations=false, method override, >1 MiB cap
  const restrictedProxy = createPaymosProxyHandler({
    apiKey: TEST_PAYMENT_KEY,
    apiSecret: TEST_PAYMENT_SECRET,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    allowedResources: ["invoices"],
    allowMutations: false,
    authenticate: (req) => req.headers["x-ok"] === "yes",
    fetch: async () => new Response('{"items":[],"next_cursor":null}', { status: 200 }),
  });

  const unauth = await restrictedProxy.handleProxyRequest({
    method: "GET",
    url: "/v1/invoices",
    headers: {},
  });
  assert.equal(unauth.status, 401);

  const disallowedRes = await restrictedProxy.handleProxyRequest({
    method: "GET",
    url: "/v1/refunds",
    headers: { "x-ok": "yes" },
  });
  assert.equal(disallowedRes.status, 403);
  assert.equal(JSON.parse(disallowedRes.body).code, "resource_not_allowed");

  const readOnlyPost = await restrictedProxy.handleProxyRequest({
    method: "POST",
    url: "/v1/invoices",
    headers: { "x-ok": "yes", "content-type": "application/json" },
    body: '{"amount":"10.00"}',
  });
  assert.equal(readOnlyPost.status, 405);

  const overrideMethod = await restrictedProxy.handleProxyRequest({
    method: "GET",
    url: "/v1/invoices?_method=DELETE",
    headers: { "x-ok": "yes" },
  });
  assert.equal(overrideMethod.status, 405);

  const hugeBody = await paymentOnlyProxy.handleProxyRequest({
    method: "POST",
    url: "/v1/invoices",
    headers: { "content-type": "application/json" },
    body: "a".repeat(1_048_577),
  });
  assert.equal(hugeBody.status, 413);
});

test("webhook verifier & strict RFC 8259 / RFC 9457 ProblemDetails edge cases", () => {
  const sig = buildPaymosWebhookSignatureHeader({
    secret: TEST_WEBHOOK_SECRET,
    timestamp: NOW,
    rawBody: SAMPLE_WEBHOOK_BODY,
  });

  // Framing precedence: 405 -> 413 -> 415 CE -> 400 -> 415 CT -> 401 -> 400 JSON
  const r405 = verifyWebhookHttpRequest({
    method: "post",
    headers: { "content-type": "application/json", "x-webhook-signature": sig },
    rawBody: "x".repeat(2_000_000),
    secret: TEST_WEBHOOK_SECRET,
    nowSeconds: NOW,
  });
  assert.equal(r405.ok, false);
  if (!r405.ok) {
    assert.equal(r405.response.status, 405);
    assert.equal(r405.response.headers.Allow, "POST");
  }

  // Dual-secret rotation works, but empty primary secret ALWAYS fails closed with 401
  const prevSig = buildPaymosWebhookSignatureHeader({
    secret: TEST_WEBHOOK_PREV,
    timestamp: NOW,
    rawBody: SAMPLE_WEBHOOK_BODY,
  });
  const rEmptyPrimary = verifyWebhookHttpRequest({
    method: "POST",
    headers: { "content-type": "application/json", "x-webhook-signature": prevSig },
    rawBody: SAMPLE_WEBHOOK_BODY,
    secret: "",
    previousSecret: TEST_WEBHOOK_PREV,
    nowSeconds: NOW,
  });
  assert.equal(rEmptyPrimary.ok, false);
  if (!rEmptyPrimary.ok) assert.equal(rEmptyPrimary.response.status, 401);

  const rDualOk = verifyWebhookHttpRequest({
    method: "POST",
    headers: { "content-type": "application/json", "x-webhook-signature": prevSig },
    rawBody: SAMPLE_WEBHOOK_BODY,
    secret: TEST_WEBHOOK_SECRET,
    previousSecret: TEST_WEBHOOK_PREV,
    nowSeconds: NOW,
  });
  assert.equal(rDualOk.ok, true);

  // Tolerance 0 is explicitly permitted
  assert.equal(
    verifyPaymosWebhookSignature({
      secret: TEST_WEBHOOK_SECRET,
      signatureHeader: sig,
      rawBody: SAMPLE_WEBHOOK_BODY,
      nowSeconds: NOW,
      toleranceSeconds: 0,
    }).valid,
    true,
  );
  assert.equal(
    verifyPaymosWebhookSignature({
      secret: TEST_WEBHOOK_SECRET,
      signatureHeader: sig,
      rawBody: SAMPLE_WEBHOOK_BODY,
      nowSeconds: NOW + 1,
      toleranceSeconds: 0,
    }).valid,
    false,
  );

  // Strict RFC 8259 JSON rejections
  assert.equal(parseStrictJsonObject('{"a":1,"\\u0061":2}').ok, false);
  assert.equal(parseStrictJsonObject('{"__proto__":{}}').ok, false);
  assert.equal(parseStrictJsonObject('{"a":'.repeat(33) + "1" + "}".repeat(33)).ok, false);
  assert.equal(parseStrictJsonObject(`{"n":${"9".repeat(65)}}`).ok, false);
  assert.equal(parseStrictJsonObject('{"n":1e9999}').ok, false);
  assert.equal(parseStrictJsonObject('{"s":"\\uD800"}').ok, false);

  // ProblemDetails URI & header protection
  assert.equal(validateProblemTypeUri("about:blank"), "about:blank");
  assert.equal(validateProblemTypeUri("https://example.com/err#a#b"), null);
  assert.equal(validateProblemTypeUri("https://user@example.com/err"), null);
  assert.equal(isSafeProblemCode("pk_test_bad"), false);

  const httpRes = buildProblemDetailsHttpResponse({
    status: 405,
    code: "method_not_allowed",
    title: "Method Not Allowed",
    detail: "POST only.",
    extraHeaders: {
      Allow: "POST",
      "content-type": "text/html",
      "CACHE-CONTROL": "public",
      "x-content-type-options": "off",
    },
  });
  assert.equal(httpRes.headers["Content-Type"], "application/problem+json; charset=utf-8");
  assert.equal(httpRes.headers["X-Content-Type-Options"], "nosniff");
  assert.equal(httpRes.headers["Cache-Control"], "no-store");
  assert.equal(httpRes.headers.Allow, "POST");
  assert.ok(parseProblemDetails(httpRes.body, undefined, null));
  assert.equal(createProblemDetails(null).status, 500);
  assert.equal(parsePaymosWebhookEvent(SAMPLE_WEBHOOK_BODY, null).ok, true);
  assert.ok(new PaymosHttpError(httpRes.problem) instanceof Error);
});

test("[CRITICAL-1, HIGH-1, HIGH-2, HIGH-6, MEDIUM-3, MEDIUM-4] Proxy Round-1 hostile audit regressions", async () => {
  let upstreamHits = 0;
  const dualProxy = createPaymosProxyHandler({
    paymentKey: TEST_PAYMENT_KEY,
    paymentSecret: TEST_PAYMENT_SECRET,
    payoutKey: TEST_PAYOUT_KEY,
    payoutSecret: TEST_PAYOUT_SECRET,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    basePath: "/api/paymos",
    allowedResources: ["invoices"], // balances is disabled!
    allowMutations: true,
    authenticate: () => true,
    fetch: async () => {
      upstreamHits += 1;
      return new Response('{"items":[],"next_cursor":null}', { status: 200 });
    },
  });

  // CRITICAL-1: Absolute-form URL path traversal, backslashes, basePath bypass, and fragments MUST fail closed
  for (const evilUrl of [
    "http://127.0.0.1/api/paymos/v1/invoices/../balances",
    "HTTP://127.0.0.1/api/paymos/v1/invoices/../balances",
    "http://127.0.0.1/api/paymos/v1/invoices\\..\\balances",
    "http://127.0.0.1/other/../api/paymos/v1/invoices",
    "http://127.0.0.1/api/paymos/v1/invoices#frag",
    "http://127.0.0.1/api/paymos/v1/invoices/%2e%2e/balances",
    "/other/../api/paymos/v1/invoices",
    "/other/%2e%2e/api/paymos/v1/invoices",
  ]) {
    const res = await dualProxy.handleProxyRequest({
      method: "GET",
      url: evilUrl,
      headers: {},
    });
    assert.equal(res.status, 404, `CRITICAL-1 failed to reject ${evilUrl} (got ${res.status})`);
  }
  assert.equal(upstreamHits, 0);

  // MEDIUM-3: Strict boolean validation for allowMutations, allowRefunds, allowPayouts, and allowSandboxSimulation
  assert.throws(
    () =>
      createPaymosProxyHandler({
        apiKey: TEST_PAYMENT_KEY,
        apiSecret: TEST_PAYMENT_SECRET,
        allowMutations: "false",
        authenticate: () => true,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosProxyHandler({
        apiKey: TEST_PAYMENT_KEY,
        apiSecret: TEST_PAYMENT_SECRET,
        allowRefunds: "true",
        authenticate: () => true,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosProxyHandler({
        apiKey: TEST_PAYMENT_KEY,
        apiSecret: TEST_PAYMENT_SECRET,
        allowPayouts: "true",
        authenticate: () => true,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosProxyHandler({
        apiKey: TEST_PAYMENT_KEY,
        apiSecret: TEST_PAYMENT_SECRET,
        allowSandboxSimulation: "true",
        authenticate: () => true,
      }),
    RangeError,
  );

  // HIGH-6: Transfer-Encoding validation (GET rejects any TE; POST rejects invalid TE) & 6-pass _method check
  const teGet = await dualProxy.handleProxyRequest({
    method: "GET",
    url: "/api/paymos/v1/invoices",
    headers: { "transfer-encoding": "chunked" },
  });
  assert.equal(teGet.status, 400);
  assert.equal(JSON.parse(teGet.body).code, "invalid_transfer_encoding");

  const teBadPost = await dualProxy.handleProxyRequest({
    method: "POST",
    url: "/api/paymos/v1/invoices",
    headers: { "transfer-encoding": "gzip", "content-type": "application/json" },
    body: '{"amount":"10.00"}',
  });
  assert.equal(teBadPost.status, 400);
  assert.equal(JSON.parse(teBadPost.body).code, "invalid_transfer_encoding");

  const multiEncodedMethod = await dualProxy.handleProxyRequest({
    method: "GET",
    url: "/api/paymos/v1/invoices?%255fmethod=DELETE",
    headers: {},
  });
  assert.equal(multiEncodedMethod.status, 405);

  // HIGH-1: Upstream stream failure returns RFC 9457 502 upstream_unreachable (never uncaught or raw err.message)
  const brokenUpstreamProxy = createPaymosProxyHandler({
    apiKey: TEST_PAYMENT_KEY,
    apiSecret: TEST_PAYMENT_SECRET,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    allowMutations: true,
    authenticate: () => true,
    fetch: async () => {
      const broken = new ReadableStream({
        pull() {
          throw new Error("RAW_UPSTREAM_SENSITIVE_DETAIL");
        },
      });
      return new Response(broken, { status: 200, headers: { "Content-Type": "application/json" } });
    },
  });
  const streamFailRes = await brokenUpstreamProxy.handleProxyRequest({
    method: "GET",
    url: "/v1/invoices",
    headers: {},
  });
  assert.equal(streamFailRes.status, 502);
  assert.equal(JSON.parse(streamFailRes.body).code, "upstream_unreachable");
  assert.equal(streamFailRes.body.includes("RAW_UPSTREAM_SENSITIVE_DETAIL"), false);

  // HIGH-1: Web Fetch incoming stream read failure returns RFC 9457 400 invalid_body
  const brokenReq = new Request("https://admin.merchant.example/v1/invoices", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: new ReadableStream({
      pull() {
        throw new Error("BROKEN_CLIENT_STREAM_SECRET");
      },
    }),
    duplex: "half",
  });
  const webStreamFail = await brokenUpstreamProxy.handleWebRequest(brokenReq);
  assert.equal(webStreamFail.status, 400);
  const webFailText = await webStreamFail.text();
  assert.equal(JSON.parse(webFailText).code, "invalid_body");
  assert.equal(webFailText.includes("BROKEN_CLIENT_STREAM_SECRET"), false);

  // HIGH-2: handleWebRequest rejects disallowed method / oversized CL / bad CE BEFORE reading body
  const makeUnpulledStream = (onPull) =>
    new ReadableStream(
      {
        pull() {
          onPull();
          throw new Error("should not be read");
        },
      },
      { highWaterMark: 0 },
    );

  let bodyReadAttempted = false;
  const req405 = new Request("https://admin.merchant.example/v1/invoices", {
    method: "DELETE",
    body: makeUnpulledStream(() => {
      bodyReadAttempted = true;
    }),
    duplex: "half",
  });
  const web405 = await brokenUpstreamProxy.handleWebRequest(req405);
  assert.equal(web405.status, 405);
  assert.equal(bodyReadAttempted, false);
  assert.equal(req405.bodyUsed, false);

  const req413 = new Request("https://admin.merchant.example/v1/invoices", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Length": "999999999999999999999999",
    },
    body: makeUnpulledStream(() => {
      bodyReadAttempted = true;
    }),
    duplex: "half",
  });
  const web413 = await brokenUpstreamProxy.handleWebRequest(req413);
  assert.equal(web413.status, 413);
  assert.equal(bodyReadAttempted, false);
  assert.equal(req413.bodyUsed, false);

  const req415 = new Request("https://admin.merchant.example/v1/invoices", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Encoding": "gzip",
    },
    body: makeUnpulledStream(() => {
      bodyReadAttempted = true;
    }),
    duplex: "half",
  });
  const web415 = await brokenUpstreamProxy.handleWebRequest(req415);
  assert.equal(web415.status, 415);
  assert.equal(bodyReadAttempted, false);
  assert.equal(req415.bodyUsed, false);

  // HIGH-2: handleNodeRequest resolves cleanly (no hang!) when req emits premature 'close' / destroy()
  const { EventEmitter } = await import("node:events");
  const fakeReq = Object.assign(new EventEmitter(), {
    method: "POST",
    url: "/v1/invoices",
    headers: { "content-type": "application/json" },
    destroyed: false,
    readableEnded: false,
    complete: false,
    pause() {},
  });
  let writtenStatus = 0;
  let writtenBody = "";
  const fakeRes = {
    writableEnded: false,
    destroyed: false,
    writeHead(status) {
      writtenStatus = status;
    },
    end(body) {
      writtenBody = String(body ?? "");
      this.writableEnded = true;
    },
  };
  const nodePromise = brokenUpstreamProxy.handleNodeRequest(fakeReq, fakeRes);
  setImmediate(() => {
    fakeReq.destroyed = true;
    fakeReq.emit("close");
  });
  await nodePromise;
  assert.equal(writtenStatus, 400);
  assert.equal(JSON.parse(writtenBody).code, "invalid_body");
  assert.equal(fakeReq.listenerCount("data"), 0);
  assert.equal(fakeReq.listenerCount("close"), 0);

  // MEDIUM-4: Upstream wire HTTP status (403) preserved even when ProblemDetails body claims status 400
  const statusMismatchProxy = createPaymosProxyHandler({
    apiKey: TEST_PAYMENT_KEY,
    apiSecret: TEST_PAYMENT_SECRET,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    authenticate: () => true,
    fetch: async () =>
      new Response(
        JSON.stringify({
          type: "about:blank",
          title: "Bad Request",
          status: 400,
          detail: "Body claims 400",
          code: "validation_failed",
        }),
        { status: 403, headers: { "Content-Type": "application/problem+json" } },
      ),
  });
  const preserved403 = await statusMismatchProxy.handleProxyRequest({
    method: "GET",
    url: "/v1/invoices",
    headers: {},
  });
  assert.equal(preserved403.status, 403);
  assert.equal(JSON.parse(preserved403.body).status, 403);
});

test("Class 1 security hardening: mandatory authenticate (RangeError), fail-closed 401, and default false allowMutations/allowRefunds/allowPayouts gates", async () => {
  // 1. Omitting authenticate or passing non-function throws RangeError at construction time
  for (const badAuth of [undefined, null, true, "admin", {}]) {
    assert.throws(
      () =>
        createPaymosProxyHandler({
          apiKey: TEST_PAYMENT_KEY,
          apiSecret: TEST_PAYMENT_SECRET,
          ...(badAuth !== undefined ? { authenticate: badAuth } : {}),
        }),
      RangeError,
    );
  }

  // 2. Default options: read-only invoices/channels allowed; POST -> 405 mutations_disabled; refunds -> 403 refunds_disabled; balances/withdrawals -> 403 payouts_disabled
  let upstreamHits = 0;
  const defaultDualProxy = createPaymosProxyHandler({
    paymentKey: TEST_PAYMENT_KEY,
    paymentSecret: TEST_PAYMENT_SECRET,
    payoutKey: TEST_PAYOUT_KEY,
    payoutSecret: TEST_PAYOUT_SECRET,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    authenticate: (req) => {
      const token = req.headers["x-admin-token"];
      if (token === "throw") throw new Error("INTERNAL_AUTH_FAILURE");
      if (token === "truthy") return "yes";
      return token === "valid";
    },
    fetch: async () => {
      upstreamHits += 1;
      return new Response('{"items":[],"next_cursor":null}', { status: 200 });
    },
  });

  // Unauthenticated, throwing, and non-boolean truthy authenticate results all fail closed with 401
  for (const headers of [{}, { "x-admin-token": "wrong" }, { "x-admin-token": "throw" }, { "x-admin-token": "truthy" }]) {
    const res = await defaultDualProxy.handleProxyRequest({
      method: "GET",
      url: "/v1/invoices",
      headers,
    });
    assert.equal(res.status, 401);
    assert.equal(JSON.parse(res.body).code, "unauthorized");
    assert.equal(res.body.includes("INTERNAL_AUTH_FAILURE"), false);
  }
  assert.equal(upstreamHits, 0);

  // Authenticated GET /v1/invoices succeeds
  const okInvoices = await defaultDualProxy.handleProxyRequest({
    method: "GET",
    url: "/v1/invoices",
    headers: { "x-admin-token": "valid" },
  });
  assert.equal(okInvoices.status, 200);
  assert.equal(upstreamHits, 1);

  // Default allowMutations: false -> POST returns 405 mutations_disabled (Allow: GET) BEFORE 413/415 framing!
  const defaultPost = await defaultDualProxy.handleProxyRequest({
    method: "POST",
    url: "/v1/invoices",
    headers: { "x-admin-token": "valid", "content-type": "application/json" },
    body: '{"amount":"10.00"}',
  });
  assert.equal(defaultPost.status, 405);
  assert.equal(JSON.parse(defaultPost.body).code, "mutations_disabled");
  assert.equal(defaultPost.headers.Allow, "GET");

  const webDefaultPostOversized = await defaultDualProxy.handleWebRequest(
    new Request("https://admin.merchant.example/v1/invoices", {
      method: "POST",
      headers: {
        "x-admin-token": "valid",
        "Content-Type": "text/plain",
        "Content-Length": "999999999",
      },
    }),
  );
  assert.equal(webDefaultPostOversized.status, 405);
  assert.equal(webDefaultPostOversized.headers.get("allow"), "GET");
  assert.equal((await webDefaultPostOversized.json()).code, "mutations_disabled");

  // Default allowRefunds: false -> GET /v1/refunds and /v1/refunds/:id return 403 refunds_disabled (RFC 9457)
  for (const url of ["/v1/refunds", "/v1/refunds/wdr_1"]) {
    const res = await defaultDualProxy.handleProxyRequest({
      method: "GET",
      url,
      headers: { "x-admin-token": "valid" },
    });
    assert.equal(res.status, 403);
    assert.equal(res.headers["Content-Type"], "application/problem+json; charset=utf-8");
    assert.equal(res.headers["X-Content-Type-Options"], "nosniff");
    assert.equal(res.headers["Cache-Control"], "no-store");
    assert.equal(JSON.parse(res.body).code, "refunds_disabled");
  }

  // Default allowPayouts: false -> GET /v1/balances and /v1/withdrawals return 403 payouts_disabled (RFC 9457)
  for (const url of ["/v1/balances", "/v1/withdrawals", "/v1/withdrawals/wdr_1"]) {
    const res = await defaultDualProxy.handleProxyRequest({
      method: "GET",
      url,
      headers: { "x-admin-token": "valid" },
    });
    assert.equal(res.status, 403);
    assert.equal(res.headers["Content-Type"], "application/problem+json; charset=utf-8");
    assert.equal(res.headers["X-Content-Type-Options"], "nosniff");
    assert.equal(res.headers["Cache-Control"], "no-store");
    assert.equal(JSON.parse(res.body).code, "payouts_disabled");
  }
  assert.equal(upstreamHits, 1);

  // 3. Opt-in allowMutations: true still keeps allowRefunds and allowPayouts disabled by default (403)
  let mutHits = 0;
  const mutOnlyProxy = createPaymosProxyHandler({
    paymentKey: TEST_PAYMENT_KEY,
    paymentSecret: TEST_PAYMENT_SECRET,
    payoutKey: TEST_PAYOUT_KEY,
    payoutSecret: TEST_PAYOUT_SECRET,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    allowMutations: true,
    authenticate: () => true,
    fetch: async () => {
      mutHits += 1;
      return new Response('{"invoice_id":"inv_1"}', { status: 201 });
    },
  });

  const postRefundDenied = await mutOnlyProxy.handleProxyRequest({
    method: "POST",
    url: "/v1/refunds",
    headers: { "content-type": "application/json" },
    body: '{"invoice_id":"inv_1","mode":"full","external_order_id":"ref-1"}',
  });
  assert.equal(postRefundDenied.status, 403);
  assert.equal(JSON.parse(postRefundDenied.body).code, "refunds_disabled");

  const postWithdrawalDenied = await mutOnlyProxy.handleProxyRequest({
    method: "POST",
    url: "/v1/withdrawals",
    headers: { "content-type": "application/json" },
    body: '{"amount":"10.00"}',
  });
  assert.equal(postWithdrawalDenied.status, 403);
  assert.equal(JSON.parse(postWithdrawalDenied.body).code, "payouts_disabled");

  const cancelWithdrawalDenied = await mutOnlyProxy.handleProxyRequest({
    method: "POST",
    url: "/v1/withdrawals/wdr_1/cancel",
    headers: {},
  });
  assert.equal(cancelWithdrawalDenied.status, 403);
  assert.equal(JSON.parse(cancelWithdrawalDenied.body).code, "payouts_disabled");
  assert.equal(mutHits, 0);

  // Regular invoice mutation succeeds with allowMutations: true
  const postInvoiceOk = await mutOnlyProxy.handleProxyRequest({
    method: "POST",
    url: "/v1/invoices",
    headers: { "content-type": "application/json" },
    body: '{"project_id":"prj_1","amount":"10.00","currency":"USD","external_order_id":"ord-1"}',
  });
  assert.equal(postInvoiceOk.status, 201);
  assert.equal(mutHits, 1);
});
