# @paymos/ra-data-provider

Zero-runtime-dependency TypeScript **React-Admin DataProvider** (`>=4.0.0 <6.0.0`) and **Node.js / Web Fetch BFF HMAC-SHA256 Proxy** for [Paymos](https://paymos.io/) — a custodial crypto payment processor with unified double-entry merchant balances per asset.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Why Dual-Mode Architecture?

Browser code in a React-Admin SPA must **never** hold Paymos API signing secrets (`sk_live_*` / `sk_test_*`). `@paymos/ra-data-provider` ships two strictly separated entrypoints in one zero-dependency package:

1. **`@paymos/ra-data-provider` (Browser-Safe Default Entrypoint):**
   - Contains **zero** `node:*`, `Buffer`, or `process` imports — works cleanly in Vite, Webpack, esbuild, and Rollup browser bundles.
   - Structural TypeScript `DataProvider` compatible with both React-Admin v4 and v5 with **zero** runtime or emitted `.d.ts` imports of `react-admin`.
   - Connects **only** to your own BFF proxy (`proxyBaseUrl`), throwing `PaymosBrowserCredentialError` if `apiKey` or `apiSecret` is ever passed in browser code.
   - Translates Paymos RFC 9457 `application/problem+json` responses into React-Admin-compatible `PaymosHttpError` (`status`, `message`, `body`, `problemDetails`, `fieldErrors`) with all secrets redacted in linear `O(N)` time.
2. **`@paymos/ra-data-provider/server` (Node.js BFF Proxy, Signer & Webhook Verifier):**
   - Signs upstream requests to `https://api.paymos.io` using canonical `Authorization: HMAC-SHA256 {api_key}:{base64_hmac}` and `X-Request-Timestamp`.
   - Strictly enforces **route-vs-role isolation** (`pk_*` Payment keys for invoices, payment channels, channel deposits, and refunds; `rk_*` Payout keys for balances and withdrawals).
   - Provides native adapters for Web Fetch (`Request`/`Response` — Next.js App Router, Remix, SvelteKit, Astro, Hono) and Node.js `http` (`IncomingMessage`/`ServerResponse` — Express, Fastify, Connect).
   - Includes constant-time dual-secret `X-Webhook-Signature` verification (`verifyWebhookHttpRequest`, `verifyPaymosWebhook`).

## Paymos Capabilities Supported

- **Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals).
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal and Payment Channel networks (`NEAR` and `SUI` are deposit-only).
- **Pricing Currencies:** 5 crypto assets + 45 ISO 4217 fiat currencies (`0`/`2`/`3` minor-unit decimals).
- **Pricing & Onboarding:** Standard **1.0%** incoming processing fee (down to **0.3%** on request for high-volume merchants; configurable `0–100%` payer pass-through), **0% Paymos withdrawal commission** (disclosed subsidised network fee only), and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. See [Paymos Pricing](https://paymos.io/pricing) and [Supported Currencies](https://paymos.io/docs/supported-currencies).
- **Single Shared API Host:** Production and Sandbox share `https://api.paymos.io` on the same `/v1/...` routes. Key prefixes (`pk_live_*`/`rk_live_*` vs `pk_test_*`/`rk_test_*`) select the environment, and signing secrets always use `sk_live_*` or `sk_test_*`. Only sandbox simulation endpoints live under `/v1/sandbox/...`.

## Installation

```bash
npm install @paymos/ra-data-provider
```

`react-admin` (`>=4.0.0 <6.0.0`) is an optional peer dependency; no extra runtime dependencies are installed.

## Quick Start

### 1. Mount the Server-Side BFF Proxy (`@paymos/ra-data-provider/server`)

#### Next.js App Router / Web Fetch (`app/api/paymos/[...path]/route.ts`)

```ts
import { createPaymosProxyHandler } from "@paymos/ra-data-provider/server";

const paymosProxy = createPaymosProxyHandler({
  paymentKey: process.env.PAYMOS_PAYMENT_KEY!, // pk_live_* or pk_test_*
  paymentSecret: process.env.PAYMOS_PAYMENT_SECRET!, // sk_live_* or sk_test_*
  payoutKey: process.env.PAYMOS_PAYOUT_KEY, // optional rk_live_* or rk_test_*
  payoutSecret: process.env.PAYMOS_PAYOUT_SECRET, // sk_live_* or sk_test_*
  basePath: "/api/paymos",
  // Required: throws RangeError if omitted; returning false or throwing fails closed with 401.
  async authenticate(req) {
    // Verify your operator session / RBAC before proxying to Paymos
    return verifyAdminSession(req.headers);
  },
  // Opt-in write & sensitive-resource gates (all default to false):
  // allowMutations: true, // otherwise POST routes return 405 mutations_disabled
  // allowRefunds: true,   // otherwise /v1/refunds* returns 403 refunds_disabled
  // allowPayouts: true,   // otherwise /v1/balances and /v1/withdrawals* return 403 payouts_disabled
});

export const GET = (request: Request) => paymosProxy.handleWebRequest(request);
export const POST = (request: Request) => paymosProxy.handleWebRequest(request);
```

#### Node.js `http` / Express

```ts
import http from "node:http";
import { createPaymosProxyHandler } from "@paymos/ra-data-provider/server";

const paymosProxy = createPaymosProxyHandler({
  apiKey: process.env.PAYMOS_PAYMENT_KEY!,
  apiSecret: process.env.PAYMOS_PAYMENT_SECRET!,
  basePath: "/api/paymos",
  // Required fail-closed operator authentication hook
  async authenticate(req) {
    return verifyAdminSession(req.headers);
  },
  // Mutations, refunds, and payouts are disabled by default (opt-in explicitly):
  allowMutations: true,
});

http.createServer((req, res) => {
  if (req.url?.startsWith("/api/paymos/")) {
    void paymosProxy.handleNodeRequest(req, res);
    return;
  }
  res.writeHead(404).end();
}).listen(3001);
```

### 2. Connect React-Admin in the Browser (`@paymos/ra-data-provider`)

```tsx
import { Admin, Resource, ListGuesser, ShowGuesser } from "react-admin";
import { createPaymosDataProvider } from "@paymos/ra-data-provider";

const dataProvider = createPaymosDataProvider({
  proxyBaseUrl: "/api/paymos",
  credentials: "same-origin",
});

export function App() {
  return (
    <Admin dataProvider={dataProvider}>
      <Resource name="invoices" list={ListGuesser} show={ShowGuesser} />
      <Resource name="balances" list={ListGuesser} show={ShowGuesser} />
      <Resource name="withdrawals" list={ListGuesser} show={ShowGuesser} />
      <Resource name="payment-channels" list={ListGuesser} show={ShowGuesser} />
      <Resource name="refunds" list={ListGuesser} show={ShowGuesser} />
    </Admin>
  );
}
```

## Resource Mapping

| React-Admin Resource | Key Role | `getList` | `getOne` | `getMany` | `create` | `delete` | `update` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `invoices` | Payment (`pk_*`) | `GET /v1/invoices` | `GET /v1/invoices/{id}` | Batched `getOne` | `POST /v1/invoices` | `POST /v1/invoices/{id}/cancel` | `405` (immutable) |
| `balances` | Payout (`rk_*`) | `GET /v1/balances` | Lookup by currency key | Lookup by keys | `405` (read-only) | `405` (read-only) | `405` (read-only) |
| `withdrawals` | Payout (`rk_*`) | `GET /v1/withdrawals` | `GET /v1/withdrawals/{id}` | Batched `getOne` | `POST /v1/withdrawals` | `POST /v1/withdrawals/{id}/cancel` | `405` (immutable) |
| `payment-channels` | Payment (`pk_*`) | `GET /v1/payment-channels` | `GET /v1/payment-channels/{id}` | Batched `getOne` | `POST /v1/payment-channels` | `405` | `405` (use `blockPaymentChannel` / `unblockPaymentChannel`) |
| `payment-channel-deposits` | Payment (`pk_*`) | `GET /v1/payment-channel-deposits` | `GET /v1/payment-channel-deposits/{id}` | Batched `getOne` | `405` (read-only) | `405` (read-only) | `405` (read-only) |
| `refunds` | Payment (`pk_*`) | `GET /v1/refunds` | `GET /v1/refunds/{id}` | Batched `getOne` | `POST /v1/refunds` | `405` | `405` (immutable) |

- **Cursor Pagination:** Forward-only Paymos cursors (`limit` 1–100, `cursor`, `next_cursor`) map cleanly to React-Admin `pageInfo: { hasNextPage, hasPreviousPage }` with an internal bounded per-filter cursor cache and explicit `meta.cursor` support.
- **Reference Fields:** `getManyReference` supports `<ReferenceManyField reference="refunds" target="invoice_id" />`, `<ReferenceManyField reference="payment-channel-deposits" target="payment_channel_id" />`, and `project_id` / `external_order_id` lookups.
- **Channel Block / Unblock:** Call `dataProvider.blockPaymentChannel(id)` or `dataProvider.unblockPaymentChannel(id)` to invoke `POST /v1/payment-channels/{id}/block` or `/unblock`.
- **Hosted Checkout URL Validation:** Returned invoice `payment_url` values are validated against canonical Paymos checkout origins (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).

## Webhook Verification (`@paymos/ra-data-provider/server`)

```ts
import { verifyWebhookHttpRequest } from "@paymos/ra-data-provider/server";

const result = verifyWebhookHttpRequest({
  method: req.method,
  url: req.url,
  headers: req.headers,
  rawBody, // exact raw UTF-8 Buffer/string before JSON parsing
  secret: process.env.PAYMOS_WEBHOOK_SECRET!,
  previousSecret: process.env.PAYMOS_WEBHOOK_PREVIOUS_SECRET, // optional rotation window
});

if (!result.ok) {
  // Ready-to-send RFC 9457 ProblemDetails response with nosniff + no-store
  return new Response(result.response.body, {
    status: result.response.status,
    headers: result.response.headers,
  });
}

// Verified Paymos event envelope (invoice.*, withdrawal.*, payment_channel.deposit.*)
console.log(result.event.event_id, result.event.event_type);
```

## Documentation & Resources

- [Paymos Homepage](https://paymos.io/)
- [Paymos API Overview](https://paymos.io/docs/overview)
- [Server SDKs & Integrations](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks) & [Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Error Codes Reference (RFC 9457)](https://paymos.io/docs/errors/codes)

## License

MIT © [Paymos Labs](https://paymos.io/)
