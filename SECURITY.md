# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Architecture

`@paymos/ra-data-provider` is built with zero third-party runtime dependencies and strict fail-closed invariants across both browser and server entrypoints:

- **Strict browser/server credential boundary:** The default `@paymos/ra-data-provider` entrypoint contains zero `node:*`, `Buffer`, or `process` imports and refuses any `apiKey`, `apiSecret`, or Paymos HMAC header with `PaymosBrowserCredentialError`. It connects strictly to a merchant-controlled BFF proxy (`proxyBaseUrl`) and refuses direct browser calls to `api.paymos.io`.
- **Server-side HMAC-SHA256 signing & route-vs-role isolation:** `@paymos/ra-data-provider/server` locks upstream requests to `https://api.paymos.io` by default (loopback `http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]` requires explicit strict boolean `allowLoopbackHttp: true`), accepts only `sk_live_*` / `sk_test_*` signing secrets (rejecting `rs_*` and `wgt_*`), enforces route-vs-role separation (`pk_*` vs `rk_*`) before any upstream call, disables HTTP redirects (`redirect: "manual"`), and caps request/response bodies at `1 MiB`.
- **RFC 8259 strict JSON & RFC 9457 ProblemDetails:** All incoming and upstream JSON payloads are parsed with bounded depth (`<= 32`), duplicate-key rejection (including `\uXXXX` escapes), prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`), numeric bounds, and lone-surrogate rejection. All HTTP errors emit canonical RFC 9457 `application/problem+json` envelopes with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **Constant-time dual-secret webhook verification:** `verifyWebhookHttpRequest` enforces strict HTTP framing precedence (`405` -> `413` -> `415 Content-Encoding` -> `400` -> `415 Content-Type` -> `401` -> `400` strict JSON) and branchless `crypto.timingSafeEqual` across all `(secret, v1)` pairs with a non-prefixed constant-work dummy HMAC key.
- **Linear-time `O(N)` secret redaction:** Every `PaymosHttpError` and proxy error response scrubs Paymos keys, signing secrets, webhook secrets, authorization tokens, and ECMA-48 ANSI/C1 control sequences via the bounded `O(N)` redactor.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (do not open public GitHub issues for undisclosed vulnerabilities). Include reproduction steps, affected version, and impact details.

For official Paymos integration documentation, see [https://paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify) and [https://paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks).
