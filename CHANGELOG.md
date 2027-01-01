# Changelog

All notable changes to `@paymos/ra-data-provider` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.3] - 2027-01-01

- fix(plugins): enforce fail-closed auth, refund/lock guards, and invoice ownership across 23 plugins

## [1.0.2] - 2026-12-31

- fix(ecosystem): align mirror keys with repo names and fix conformance/version tests in 5 mirrors

## [1.0.1] - 2026-12-30

- fix(ecosystem): onboard remaining 28 plugins to Paymos-labs with standalone CI and autorelease

## [1.0.0] - 2026-12-20

### Added

- Browser-safe React-Admin DataProvider (`@paymos/ra-data-provider`) with zero `node:*`, `Buffer`, or `process` imports and zero runtime dependencies, structurally compatible with React-Admin v4 and v5 (`>=4.0.0 <6.0.0`).
- Resource support for `invoices`, `balances`, `withdrawals`, `payment-channels`, `payment-channel-deposits`, and `refunds`, including cursor pagination (`pageInfo`), `getManyReference`, `blockPaymentChannel` / `unblockPaymentChannel`, Hosted Checkout URL allowlist validation, and `PaymosBrowserCredentialError` protection.
- Server-side BFF proxy handler (`createPaymosProxyHandler`), canonical HMAC-SHA256 request signer (`signPaymosRequest`), and constant-time dual-secret `X-Webhook-Signature` verifier (`verifyWebhookHttpRequest`, `verifyPaymosWebhook`) under `@paymos/ra-data-provider/server`.
- Canonical Paymos catalog (`4` stablecoins at `2dp` strictly separate from gold-backed `XAUT` at `6dp`, `13` deposit / `11` withdrawal networks, `45` ISO 4217 fiats, `9` invoice statuses, `18` webhook events), strict RFC 8259 JSON / RFC 9457 `ProblemDetails` (`PaymosHttpError`), and linear-time `O(N)` secret redactor.
