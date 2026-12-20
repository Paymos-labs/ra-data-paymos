import assert from "node:assert/strict";
import test from "node:test";

import {
  createPaymosDataProvider,
  isBrowserOrWorkerRuntime,
  normalizeProxyBaseUrl,
  PaymosBrowserCredentialError,
  PaymosHttpError,
  REDACTED,
} from "../dist/esm/index.js";

function jsonResponse(body, status = 200, contentType = "application/json; charset=utf-8") {
  return new Response(typeof body === "string" ? body : JSON.stringify(body), {
    status,
    headers: { "Content-Type": contentType },
  });
}

test("browser security guard: rejects apiKey/apiSecret, direct Paymos origins, and credential headers", async () => {
  // Rejects apiKey/apiSecret even in Node and in simulated browser/WebWorker realms
  assert.throws(
    () =>
      createPaymosDataProvider({
        proxyBaseUrl: "/api/paymos",
        apiKey: "pk_test_demo",
      }),
    (err) => err instanceof PaymosBrowserCredentialError && err.code === "browser_credentials_forbidden",
  );

  assert.throws(
    () =>
      createPaymosDataProvider({
        proxyBaseUrl: "/api/paymos",
        apiSecret: "sk_test_demo",
      }),
    (err) => err instanceof PaymosBrowserCredentialError && !err.message.includes("sk_test_demo"),
  );

  // Simulated browser window & WebWorker importScripts detection
  const origWindow = globalThis.window;
  const origImportScripts = globalThis.importScripts;
  try {
    globalThis.window = {};
    assert.equal(isBrowserOrWorkerRuntime(), true);
    assert.throws(
      () =>
        createPaymosDataProvider({
          proxyBaseUrl: "/api/paymos",
          apiKey: "pk_live_demo",
          apiSecret: "sk_live_demo",
        }),
      PaymosBrowserCredentialError,
    );
    delete globalThis.window;
    globalThis.importScripts = () => {};
    assert.equal(isBrowserOrWorkerRuntime(), true);
  } finally {
    if (origWindow === undefined) delete globalThis.window;
    else globalThis.window = origWindow;
    if (origImportScripts === undefined) delete globalThis.importScripts;
    else globalThis.importScripts = origImportScripts;
  }

  // Rejects direct Paymos hosts in browser mode
  for (const forbidden of [
    "https://api.paymos.io",
    "https://checkout.paymos.io",
    "https://pay.paymos.io",
    "https://app.paymos.io",
  ]) {
    assert.throws(() => normalizeProxyBaseUrl(forbidden), PaymosBrowserCredentialError);
  }

  // Enforces strict boolean loopback opt-in ONLY for canonical loopback hosts
  assert.equal(normalizeProxyBaseUrl("/api/paymos/"), "/api/paymos");
  assert.equal(normalizeProxyBaseUrl("https://admin.merchant.example/api/paymos/"), "https://admin.merchant.example/api/paymos");
  assert.throws(() => normalizeProxyBaseUrl("http://127.0.0.1:3001/api/paymos"));
  assert.throws(() =>
    normalizeProxyBaseUrl("http://127.0.0.1:3001/api/paymos", { allowLoopbackHttp: "true" }),
  );
  assert.equal(
    normalizeProxyBaseUrl("http://127.0.0.1:3001/api/paymos/", { allowLoopbackHttp: true }),
    "http://127.0.0.1:3001/api/paymos",
  );
  assert.equal(
    normalizeProxyBaseUrl("http://localhost:3001/api/paymos", { allowLoopbackHttp: true }),
    "http://localhost:3001/api/paymos",
  );
  assert.equal(
    normalizeProxyBaseUrl("http://[::1]:3001/api/paymos", { allowLoopbackHttp: true }),
    "http://[::1]:3001/api/paymos",
  );
  for (const bad of [
    "http://0177.0.0.1:3001",
    "http://127.1:3001",
    "http://[::ffff:127.0.0.1]:3001",
    "http://localhost.:3001",
    "http://evil.example/api",
    "//evil.example/api",
    "/api/../secret",
    "javascript:alert(1)",
  ]) {
    assert.throws(() => normalizeProxyBaseUrl(bad, { allowLoopbackHttp: true }), `Expected rejection for ${bad}`);
  }

  // Rejects Paymos credentials smuggled through static or dynamic headers
  assert.throws(
    () =>
      createPaymosDataProvider({
        proxyBaseUrl: "/api/paymos",
        headers: { Authorization: "HMAC-SHA256 pk_test_1:abc" },
        fetch: async () => jsonResponse({}),
      }),
    PaymosBrowserCredentialError,
  );

  const dpDynHeader = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    getHeaders: () => ({ "X-Custom": "sk_test_leaked" }),
    fetch: async () => jsonResponse({ items: [], next_cursor: null }),
  });
  await assert.rejects(() => dpDynHeader.getList("invoices", {}), PaymosBrowserCredentialError);
});

test("invoices: getList cursor pagination, getOne, getMany, create, delete (cancel), immutable update", async () => {
  const calls = [];
  const dp = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    fetch: async (url, init) => {
      calls.push({ url, method: init?.method, body: init?.body });

      if (init?.method === "GET" && url === "/api/paymos/v1/invoices?limit=2&status=paid") {
        return jsonResponse({
          items: [
            { invoice_id: "inv_1", project_id: "prj_1", status: "paid", is_final: true, is_test: true, created_at: 1700000001 },
            { invoice_id: "inv_2", project_id: "prj_1", status: "paid", is_final: true, is_test: true, created_at: 1700000002 },
          ],
          next_cursor: "cur_page2",
        });
      }
      if (init?.method === "GET" && url === "/api/paymos/v1/invoices?cursor=cur_page2&limit=2&status=paid") {
        return jsonResponse({
          items: [
            { invoice_id: "inv_3", project_id: "prj_1", status: "paid", is_final: true, is_test: true, created_at: 1700000003 },
          ],
          next_cursor: null,
        });
      }
      if (init?.method === "GET" && url === "/api/paymos/v1/invoices/inv_1") {
        return jsonResponse({
          invoice_id: "inv_1",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://checkout.paymos.io/invoice/inv_1",
          created_at: 1700000001,
        });
      }
      if (init?.method === "GET" && url === "/api/paymos/v1/invoices/inv_bad_url") {
        return jsonResponse({
          invoice_id: "inv_bad_url",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://phishing.example/invoice/inv_bad_url",
          created_at: 1700000001,
        });
      }
      if (init?.method === "POST" && url === "/api/paymos/v1/invoices") {
        return jsonResponse(
          {
            invoice_id: "inv_new_1",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_new_1",
            created_at: 1700000010,
          },
          201,
        );
      }
      if (init?.method === "POST" && url === "/api/paymos/v1/invoices/inv_1/cancel") {
        return jsonResponse({
          invoice_id: "inv_1",
          project_id: "prj_1",
          status: "cancelled",
          is_final: true,
          is_test: true,
          created_at: 1700000001,
        });
      }
      return jsonResponse(
        { type: "about:blank", title: "Not Found", status: 404, detail: "Missing", code: "not_found" },
        404,
        "application/problem+json; charset=utf-8",
      );
    },
  });

  // Page 1 -> caches cursor for page 2
  const p1 = await dp.getList("invoices", {
    pagination: { page: 1, perPage: 2 },
    filter: { status: "paid" },
  });
  assert.equal(p1.data.length, 2);
  assert.equal(p1.data.at(0)?.id, "inv_1");
  assert.deepEqual(p1.pageInfo, { hasNextPage: true, hasPreviousPage: false });
  assert.equal(p1.meta.nextCursor, "cur_page2");

  // Page 2 -> uses cached cursor
  const p2 = await dp.getList("invoices", {
    pagination: { page: 2, perPage: 2 },
    filter: { status: "paid" },
  });
  assert.equal(p2.data.length, 1);
  assert.equal(p2.data.at(0)?.id, "inv_3");
  assert.deepEqual(p2.pageInfo, { hasNextPage: false, hasPreviousPage: true });

  // getOne + checkout URL validation
  const one = await dp.getOne("invoices", { id: "inv_1" });
  assert.equal(one.data.id, "inv_1");
  assert.equal(one.data.payment_url, "https://checkout.paymos.io/invoice/inv_1");

  // Spoofed checkout URL rejected fail-closed!
  await assert.rejects(
    () => dp.getOne("invoices", { id: "inv_bad_url" }),
    (err) => err instanceof PaymosHttpError && err.status === 502 && err.code === "invalid_checkout_url",
  );

  // getMany deduplicates and preserves order
  const many = await dp.getMany("invoices", { ids: ["inv_1", "inv_1"] });
  assert.equal(many.data.length, 2);
  assert.equal(many.data.at(0)?.id, "inv_1");

  // create validates canonical decimal amounts (rejects floats and excess precision)
  await assert.rejects(
    () => dp.create("invoices", { data: { project_id: "prj_1", amount: 10.5, currency: "USD" } }),
    (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "validation_failed",
  );
  const created = await dp.create("invoices", {
    data: { project_id: "prj_1", amount: "49.00", currency: "USD", external_order_id: "ord-1" },
  });
  assert.equal(created.data.id, "inv_new_1");

  // delete -> POST /v1/invoices/{id}/cancel
  const cancelled = await dp.delete("invoices", { id: "inv_1", meta: { reason: "Customer requested" } });
  assert.equal(cancelled.data.status, "cancelled");
  const lastCall = calls.at(-1);
  assert.equal(lastCall?.url, "/api/paymos/v1/invoices/inv_1/cancel");
  assert.deepEqual(JSON.parse(String(lastCall?.body)), { reason: "Customer requested" });

  // update fails closed with RFC 9457 PaymosHttpError (405)
  await assert.rejects(
    () => dp.update("invoices", { id: "inv_1", data: { status: "paid" }, previousData: { id: "inv_1" } }),
    (err) => err instanceof PaymosHttpError && err.status === 405 && err.code === "operation_not_supported",
  );
});

test("balances, withdrawals, payment-channels, and refunds resource behaviors", async () => {
  const dp = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    fetch: async (url, init) => {
      if (url === "/api/paymos/v1/balances") {
        return jsonResponse([
          { currency: "USDT", available: "1250.50" },
          { currency: "XAUT", available: "0.250000" },
        ]);
      }
      if (init?.method === "POST" && url === "/api/paymos/v1/withdrawals") {
        return jsonResponse(
          {
            withdrawal_id: "wdr_1",
            status: "created",
            is_final: false,
            is_test: true,
            amount: "100.00",
            currency: "USDT",
            network: "TRC20",
            destination_address: "TAddr1",
            created_at: 1700000000,
          },
          201,
        );
      }
      if (init?.method === "POST" && url === "/api/paymos/v1/payment-channels/pch_1/block") {
        return jsonResponse({ id: "pch_1", external_id: "cust_1", status: "blocked" });
      }
      if (init?.method === "POST" && url === "/api/paymos/v1/refunds") {
        return jsonResponse(
          {
            withdrawal_id: "wdr_ref_1",
            invoice_id: "inv_1",
            mode: "full",
            amount: "10.00",
            currency: "USDT",
            network: "TON",
            status: "created",
            first_sender: "0:abc",
            created_at: 1700000000,
            type: "refund",
            project_id: "prj_1",
          },
          201,
        );
      }
      if (init?.method === "GET" && url === "/api/paymos/v1/refunds?invoice_id=inv_1&limit=20") {
        return jsonResponse({
          items: [
            {
              withdrawal_id: "wdr_ref_1",
              invoice_id: "inv_1",
              mode: "full",
              amount: "10.00",
              currency: "USDT",
              network: "TON",
              status: "completed",
              first_sender: "0:abc",
              created_at: 1700000000,
              type: "refund",
              project_id: "prj_1",
            },
          ],
          next_cursor: null,
        });
      }
      return jsonResponse({ type: "about:blank", title: "Not Found", status: 404, detail: "Missing" }, 404);
    },
  });

  // Balances getList + getOne + read-only enforcement
  const balList = await dp.getList("balances", { sort: { field: "currency", order: "ASC" } });
  assert.equal(balList.total, 2);
  assert.equal(balList.data.at(0)?.id, "USDT");
  assert.equal(balList.data.at(1)?.id, "XAUT");

  const xaut = await dp.getOne("balances", { id: "xaut" });
  assert.equal(xaut.data.available, "0.250000");

  await assert.rejects(
    () => dp.getOne("balances", { id: "BTC" }),
    (err) => err instanceof PaymosHttpError && err.status === 404 && err.code === "balance_not_found",
  );
  await assert.rejects(
    () => dp.create("balances", { data: { currency: "USDT", available: "1.00" } }),
    (err) => err instanceof PaymosHttpError && err.status === 405,
  );

  // Withdrawals reject deposit-only NEAR and SUI early!
  for (const depositOnly of ["NEAR", "SUI"]) {
    await assert.rejects(
      () =>
        dp.create("withdrawals", {
          data: {
            currency: "USDT",
            network: depositOnly,
            amount: "10.00",
            destination_address: "addr",
            external_order_id: "w-1",
          },
        }),
      (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "unsupported_withdrawal_network",
    );
  }
  const wdr = await dp.create("withdrawals", {
    data: {
      currency: "USDT",
      network: "TRC20",
      amount: "100.00",
      destination_address: "TAddr1",
      external_order_id: "w-2",
    },
  });
  assert.equal(wdr.data.id, "wdr_1");

  // Payment channel custom block action
  const blocked = await dp.blockPaymentChannel("pch_1");
  assert.equal(blocked.data.status, "blocked");

  // Refunds: rejects forbidden client-supplied fields per contract.json
  for (const forbiddenField of ["amount", "currency", "network", "destination_address", "address", "parts"]) {
    await assert.rejects(
      () =>
        dp.create("refunds", {
          data: {
            invoice_id: "inv_1",
            mode: "full",
            external_order_id: "r-1",
            [forbiddenField]: "bad",
          },
        }),
      (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "validation_failed",
    );
  }
  const refund = await dp.create("refunds", {
    data: { invoice_id: "inv_1", mode: "full", external_order_id: "r-ok-1" },
  });
  assert.equal(refund.data.id, "wdr_ref_1");

  // getManyReference on refunds by invoice_id
  const invRefunds = await dp.getManyReference("refunds", {
    target: "invoice_id",
    id: "inv_1",
    pagination: { page: 1, perPage: 20 },
    sort: { field: "created_at", order: "DESC" },
    filter: {},
  });
  assert.equal(invRefunds.data.length, 1);
  assert.equal(invRefunds.data.at(0)?.id, "wdr_ref_1");
});

test("RFC 9457 ProblemDetails error mapping redacts secrets and populates fieldErrors", async () => {
  const leakedSecret = ["sk", "test", "secretValue999"].join("_");
  const dp = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    fetch: async () =>
      jsonResponse(
        {
          type: "https://paymos.io/docs/errors/codes#validation_failed",
          title: "Bad Request",
          status: 400,
          detail: `Invalid request using ${leakedSecret}`,
          code: "validation_failed",
          errors: [
            {
              code: "field_required",
              field: "destination_address",
              message: `Address missing (${leakedSecret})`,
            },
          ],
        },
        400,
        "application/problem+json; charset=utf-8",
      ),
  });

  await assert.rejects(
    () => dp.getOne("invoices", { id: "inv_1" }),
    (err) => {
      assert.ok(err instanceof PaymosHttpError);
      assert.equal(err.status, 400);
      assert.equal(err.code, "validation_failed");
      assert.equal(err.message.includes("secretValue999"), false);
      assert.equal(err.message.includes(REDACTED), true);
      assert.equal(err.body.detail.includes("secretValue999"), false);
      assert.equal(err.problemDetails.status, 400);
      assert.equal(err.fieldErrors?.destination_address?.includes("secretValue999"), false);
      assert.equal(err.fieldErrors?.destination_address?.includes(REDACTED), true);
      return true;
    },
  );
});

test("[HIGH-1, HIGH-3, HIGH-4, MEDIUM-1, MEDIUM-2, MEDIUM-4] DataProvider Round-1 hostile audit regressions", async () => {
  // HIGH-3: Direct paymos.io and arbitrary *.paymos.io hosts rejected
  for (const hostUrl of ["https://paymos.io", "https://merchant.paymos.io/api", "https://foo.bar.paymos.io"]) {
    assert.throws(() => normalizeProxyBaseUrl(hostUrl), PaymosBrowserCredentialError);
  }

  // HIGH-3: Forbidden credential header names, Authorization HMAC separator variants, non-plain headers, credentials object
  const dynApiKeyHdr = ["x", "api", "key"].join("-");
  const dynPaymosHdr = ["x", "paymos", "custom"].join("-");
  for (const badHeaders of [
    { [dynApiKeyHdr]: "abc" },
    { "x-webhook-signature": "t=1,v1=abc" },
    { [dynPaymosHdr]: "abc" },
    { "x-custom-api-key": "abc" },
    { "x-custom-api-secret": "abc" },
    { "x-custom-webhook-secret": "abc" },
    { Authorization: "HMAC-SHA256:abc" },
  ]) {
    assert.throws(
      () =>
        createPaymosDataProvider({
          proxyBaseUrl: "/api/paymos",
          headers: badHeaders,
          fetch: async () => jsonResponse({}),
        }),
      PaymosBrowserCredentialError,
    );
  }

  // Non-plain headers & prototype-polluting keys rejected
  assert.throws(() =>
    createPaymosDataProvider({
      proxyBaseUrl: "/api/paymos",
      headers: ["bad"],
      fetch: async () => jsonResponse({}),
    }),
  );
  const protoHeaders = Object.create(null);
  protoHeaders.constructor = "bad";
  assert.throws(() =>
    createPaymosDataProvider({
      proxyBaseUrl: "/api/paymos",
      headers: protoHeaders,
      fetch: async () => jsonResponse({}),
    }),
  );

  // Invalid options.credentials (object or unknown string) throws PaymosBrowserCredentialError
  assert.throws(
    () =>
      createPaymosDataProvider({
        proxyBaseUrl: "/api/paymos",
        credentials: { key: "x" },
        fetch: async () => jsonResponse({}),
      }),
    PaymosBrowserCredentialError,
  );
  assert.throws(
    () =>
      createPaymosDataProvider({
        proxyBaseUrl: "/api/paymos",
        defaultCancelReason: "use pk_test_leaked123",
        fetch: async () => jsonResponse({}),
      }),
    PaymosBrowserCredentialError,
  );

  // HIGH-3: Credentials smuggled via params.meta rejected across methods
  const dpMeta = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    fetch: async () => jsonResponse({ items: [], next_cursor: null }),
  });
  await assert.rejects(
    () => dpMeta.getList("invoices", { meta: { apiKey: "pk_test_1" } }),
    PaymosBrowserCredentialError,
  );
  await assert.rejects(
    () => dpMeta.getOne("invoices", { id: "inv_1", meta: { note: "sk_test_leaked" } }),
    PaymosBrowserCredentialError,
  );
  await assert.rejects(
    () => dpMeta.getList("invoices", { meta: { cursor: "pk_test_cur" } }),
    PaymosBrowserCredentialError,
  );

  // HIGH-1: Mid-body stream exception wrapped cleanly in PaymosHttpError (no raw err.message leak), AbortError preserved
  const dpStreamErr = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    fetch: async () => {
      const brokenStream = new ReadableStream({
        pull() {
          throw new Error("INTERNAL_SOCKET_SECRET_PATH");
        },
      });
      return new Response(brokenStream, { status: 200, headers: { "Content-Type": "application/json" } });
    },
  });
  await assert.rejects(
    () => dpStreamErr.getOne("invoices", { id: "inv_1" }),
    (err) =>
      err instanceof PaymosHttpError &&
      err.status === 502 &&
      err.code === "proxy_stream_error" &&
      !err.message.includes("INTERNAL_SOCKET_SECRET_PATH"),
  );

  const ac = new AbortController();
  const dpAbort = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    fetch: async () => {
      const abortStream = new ReadableStream({
        pull() {
          ac.abort();
          const e = new Error("Aborted");
          e.name = "AbortError";
          throw e;
        },
      });
      return new Response(abortStream, { status: 200 });
    },
  });
  await assert.rejects(
    () => dpAbort.getOne("invoices", { id: "inv_1", signal: ac.signal }),
    (err) => err instanceof Error && err.name === "AbortError",
  );

  // HIGH-4: Rejects floating-point numbers on financial fields (top-level & nested)
  for (const [resource, path, payload] of [
    ["invoices", "/api/paymos/v1/invoices/inv_1", { invoice_id: "inv_1", amount: 10.5 }],
    [
      "invoices",
      "/api/paymos/v1/invoices/inv_2",
      { invoice_id: "inv_2", order: { amount: 47.0, products: [{ unit_amount: 24.5 }] } },
    ],
    [
      "invoices",
      "/api/paymos/v1/invoices/inv_3",
      { invoice_id: "inv_3", payment: { expected: 10.5 } },
    ],
    ["balances", "/api/paymos/v1/balances", [{ currency: "USDT", available: 12.34 }]],
    [
      "payment-channel-deposits",
      "/api/paymos/v1/payment-channel-deposits/pcd_1",
      { id: "pcd_1", gross: 10.5 },
    ],
  ]) {
    const dpFloat = createPaymosDataProvider({
      proxyBaseUrl: "/api/paymos",
      fetch: async (u) => {
        assert.equal(u, path);
        return jsonResponse(payload);
      },
    });
    const op = resource === "balances" ? dpFloat.getList("balances", {}) : dpFloat.getOne(resource, { id: path.split("/").at(-1) });
    await assert.rejects(
      () => op,
      (err) => err instanceof PaymosHttpError && err.status === 502 && err.code === "invalid_upstream_record",
    );
  }

  // HIGH-4: Create invoices validates products[].unit_amount; create refunds rejects non-string mode
  await assert.rejects(
    () =>
      dpMeta.create("invoices", {
        data: {
          project_id: "prj_1",
          amount: "47.00",
          currency: "USD",
          external_order_id: "ord-p1",
          products: [{ title: "Item", quantity: 1, unit_amount: 24.5 }],
        },
      }),
    (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "validation_failed",
  );
  await assert.rejects(
    () =>
      dpMeta.create("invoices", {
        data: {
          project_id: "prj_1",
          amount: "100",
          currency: "JPY",
          external_order_id: "ord-p2",
          products: [{ title: "Item", quantity: 1, unit_amount: "10.5" }],
        },
      }),
    (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "validation_failed",
  );
  for (const badMode of [123, null, true, {}, "partial"]) {
    await assert.rejects(
      () =>
        dpMeta.create("refunds", {
          data: { invoice_id: "inv_1", mode: badMode, external_order_id: "r-bad" },
        }),
      (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "validation_failed",
    );
  }

  // MEDIUM-1: encodeSafeId rejects undefined/null/NaN/Infinity/1.5/Object.create(null) cleanly
  for (const badId of [undefined, null, Number.NaN, Number.POSITIVE_INFINITY, 1.5, Object.create(null)]) {
    await assert.rejects(
      () => dpMeta.getOne("invoices", { id: badId }),
      (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "invalid_identifier",
    );
    await assert.rejects(
      () => dpMeta.getOne("balances", { id: badId }),
      (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "invalid_identifier",
    );
  }

  // MEDIUM-2: Lone surrogate in filter array, invalid meta.cursor, balances sort safety, getManyReference empty id
  await assert.rejects(
    () => dpMeta.getList("invoices", { filter: { status: ["paid\uD800"] } }),
    (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "validation_failed",
  );
  await assert.rejects(
    () => dpMeta.getList("invoices", { meta: { cursor: "cur\n1" } }),
    (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "invalid_cursor",
  );
  await assert.rejects(
    () => dpMeta.getList("invoices", { meta: { cursor: "cur\uD800" } }),
    (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "invalid_cursor",
  );
  await assert.rejects(
    () =>
      dpMeta.getManyReference("refunds", {
        target: "invoice_id",
        id: "",
        pagination: { page: 1, perPage: 20 },
        sort: { field: "created_at", order: "DESC" },
        filter: {},
      }),
    (err) => err instanceof PaymosHttpError && err.status === 400 && err.code === "invalid_identifier",
  );

  // Balances sort ignores prototype properties and null-proto nested objects cleanly
  const dpBalSort = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    fetch: async () =>
      jsonResponse([
        { currency: "USDT", available: "10.00", extra: { nested: true } },
        { currency: "USDC", available: "20.00", extra: { nested: false } },
      ]),
  });
  const sortedProto = await dpBalSort.getList("balances", { sort: { field: "toString", order: "ASC" } });
  assert.equal(sortedProto.data.length, 2);
  const sortedObj = await dpBalSort.getList("balances", { sort: { field: "extra", order: "ASC" } });
  assert.equal(sortedObj.data.length, 2);

  // MEDIUM-4: Wire HTTP status (401/403) is preserved even when JSON body says status: 400
  const dpWireStatus = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    fetch: async () =>
      jsonResponse(
        { type: "about:blank", title: "Bad", status: 400, detail: "Spoofed body status", code: "spoof" },
        401,
        "application/problem+json; charset=utf-8",
      ),
  });
  await assert.rejects(
    () => dpWireStatus.getOne("invoices", { id: "inv_1" }),
    (err) => err instanceof PaymosHttpError && err.status === 401 && err.problemDetails.status === 401,
  );

  // Round-2 LOW polish: Headers instances fail loudly with RangeError (never silently ignored)
  assert.throws(
    () =>
      createPaymosDataProvider({
        proxyBaseUrl: "/api/paymos",
        headers: new Headers({ "X-Trace": "1" }),
        fetch: async () => jsonResponse({}),
      }),
    RangeError,
  );
  const dpDynamicHeadersObj = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    getHeaders: () => new Headers({ "X-Trace": "1" }),
    fetch: async () => jsonResponse({ id: "inv_1" }),
  });
  await assert.rejects(() => dpDynamicHeadersObj.getOne("invoices", { id: "inv_1" }), RangeError);

  // Round-2 LOW polish: assertNoEmbeddedCredentials walks up to depth 32 (catches depth 24!)
  const nestObject = (depth, leaf) => {
    let cur = leaf;
    for (let i = 0; i < depth; i += 1) {
      cur = { wrap: cur };
    }
    return cur;
  };
  const deepCred = nestObject(24, ["sk", "test", "deepSecret24"].join("_"));
  assert.throws(
    () =>
      createPaymosDataProvider({
        proxyBaseUrl: "/api/paymos",
        extra: deepCred,
        fetch: async () => jsonResponse({}),
      }),
    PaymosBrowserCredentialError,
  );
  await assert.rejects(
    () => dpMeta.getOne("invoices", { id: "inv_1", meta: deepCred }),
    PaymosBrowserCredentialError,
  );

  // Round-2 LOW polish: assertNoNumericFinancialFields walks up to depth 32 (catches depth 24!)
  const deepFloatInvoice = { id: "inv_deep", metadata: nestObject(24, { amount: 12.34 }) };
  const dpDeepFloat = createPaymosDataProvider({
    proxyBaseUrl: "/api/paymos",
    fetch: async () => jsonResponse(deepFloatInvoice),
  });
  await assert.rejects(
    () => dpDeepFloat.getOne("invoices", { id: "inv_deep" }),
    (err) => err instanceof PaymosHttpError && err.status === 502 && err.code === "invalid_upstream_record",
  );
});
