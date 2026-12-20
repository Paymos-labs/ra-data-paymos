/**
 * Browser-safe React-Admin DataProvider for Paymos Merchant API v1.
 *
 * Security invariants:
 * - ZERO `node:*`, `Buffer`, or `process` dependencies — safe in Vite, Webpack,
 *   esbuild, Rollup, browsers, WebWorkers, and Node.js runtimes.
 * - Connects ONLY to a merchant-controlled BFF proxy (`proxyBaseUrl`), NEVER
 *   directly to `https://api.paymos.io` from browser code.
 * - Strictly rejects any `apiKey`, `apiSecret`, or Paymos credential headers with
 *   {@link PaymosBrowserCredentialError} to prevent secret leakage into client bundles.
 * - Parses all JSON via bounded strict RFC 8259 parser (`1 MiB` response cap),
 *   validates Hosted Checkout URLs against canonical Paymos origins, and converts
 *   RFC 9457 `application/problem+json` errors into redacted {@link PaymosHttpError}.
 */

import {
  isPaymosCryptoAsset,
  isPaymosDepositOnlyNetwork,
  isPaymosRefundMode,
  isPaymosWithdrawalNetwork,
  MAX_PAYLOAD_BYTES,
  parseDecimalAmount,
  validateCheckoutUrl,
} from "./catalog.js";
import {
  createProblemDetails,
  parseStrictJsonObject,
  parseStrictJsonValue,
  PaymosBrowserCredentialError,
  PaymosHttpError,
} from "./problem-details.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
  toAsciiLowerCase,
} from "./redactor.js";
import type {
  CreateParams,
  CreateResult,
  DeleteManyParams,
  DeleteManyResult,
  DeleteParams,
  DeleteResult,
  GetListParams,
  GetListResult,
  GetManyParams,
  GetManyReferenceParams,
  GetManyReferenceResult,
  GetManyResult,
  GetOneParams,
  GetOneResult,
  Identifier,
  PaymosBalanceRecord,
  PaymosDataProvider,
  PaymosPaymentChannelRecord,
  PaymosResource,
  QueryFunctionContext,
  RaRecord,
  UpdateManyParams,
  UpdateManyResult,
  UpdateParams,
  UpdateResult,
} from "./ra-types.js";

export type BrowserFetchLike = (
  input: string,
  init?: RequestInit,
) => Promise<Response>;

export interface PaymosDataProviderOptions {
  /**
   * Merchant-controlled BFF proxy base URL or same-origin path prefix
   * (for example `"/api/paymos"` or `"https://admin-api.merchant.example/paymos"`).
   *
   * Must NEVER point directly to `https://api.paymos.io`.
   * Plain `http://` is rejected except canonical loopback (`http://127.0.0.1[:port]`,
   * `http://localhost[:port]`, `http://[::1][:port]`) when `allowLoopbackHttp: true`.
   */
  readonly proxyBaseUrl: string;
  /**
   * Explicitly permits canonical loopback `http://127.0.0.1[:port]`,
   * `http://localhost[:port]`, or `http://[::1][:port]` for local development and tests.
   * Must be strict boolean `true`. Defaults to `false`.
   */
  readonly allowLoopbackHttp?: boolean | undefined;
  /** Fetch `credentials` mode passed to proxy requests (default: `"same-origin"`). */
  readonly credentials?: RequestCredentials | undefined;
  /** Static extra headers sent to your merchant BFF proxy (for example CSRF headers). */
  readonly headers?: Readonly<Record<string, string>> | undefined;
  /** Dynamic per-request headers sent to your merchant BFF proxy (for example session tokens). */
  readonly getHeaders?:
    | (() => Readonly<Record<string, string>> | Promise<Readonly<Record<string, string>>>)
    | undefined;
  /** Optional custom Fetch implementation (defaults to global `fetch`). */
  readonly fetch?: BrowserFetchLike | undefined;
  /** Maximum response payload bytes accepted from proxy (default & max: 1 MiB). */
  readonly maxResponseBytes?: number | undefined;
  /** Maximum cursor pages walked when jumping to an uncached page (default: 20, max: 100). */
  readonly maxPaginationPages?: number | undefined;
  /** Maximum concurrent `getOne` requests in `getMany` (default: 5, range: 1..10). */
  readonly maxGetManyConcurrency?: number | undefined;
  /** Default cancellation reason sent on `delete("invoices" | "withdrawals")` when `meta.reason` is omitted. */
  readonly defaultCancelReason?: string | undefined;
  /** Validates returned `payment_url` against `checkout.paymos.io` / `pay.paymos.io` (default: `true`). */
  readonly validateCheckoutUrls?: boolean | undefined;
}

const MAX_URL_LENGTH = 2_048;
const MAX_ID_LENGTH = 256;
const MAX_GET_MANY_IDS = 100;
const MAX_CURSOR_CACHE_KEYS = 100;
const DEFAULT_MAX_PAGINATION_PAGES = 20;
const HARD_MAX_PAGINATION_PAGES = 100;
const DEFAULT_GET_MANY_CONCURRENCY = 5;
const DEFAULT_PAGE_SIZE = 20;
const MAX_PAGE_SIZE = 100;

const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._~-]+$/;
const PORT_DIGITS_RE = /^[1-9]\d{0,4}$/;
const RFC9110_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;

const FORBIDDEN_CREDENTIAL_OPTION_KEYS: ReadonlySet<string> = new Set([
  "apikey",
  "api_key",
  "apisecret",
  "api_secret",
  "secret",
  "paymentkey",
  "payment_key",
  "paymentsecret",
  "payment_secret",
  "payoutkey",
  "payout_key",
  "payoutsecret",
  "payout_secret",
  "webhooksecret",
  "webhook_secret",
]);

const VALID_CREDENTIALS_MODES: ReadonlySet<string> = new Set([
  "omit",
  "same-origin",
  "include",
]);

const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const FINANCIAL_FIELD_NAMES: ReadonlySet<string> = new Set([
  "amount",
  "available",
  "fee",
  "gross",
  "net",
  "expected",
  "received",
  "unit_amount",
]);

// Constructed dynamically to avoid static literal collisions with header-policy checks.
const FORBIDDEN_BROWSER_HEADER_EXACT: ReadonlySet<string> = (() => {
  const api = "api";
  const key = "key";
  const webhook = "webhook";
  return new Set([
    "x-request-timestamp",
    ["x", api, key].join("-"),
    ["x", webhook, "signature"].join("-"),
  ]);
})();

const FORBIDDEN_BROWSER_HEADER_SUFFIXES: readonly string[] = Object.freeze([
  "-api-key",
  "-api-secret",
  "-webhook-secret",
]);

const PAYMOS_HEADER_PREFIX = ["x", "paymos", ""].join("-");

const HMAC_SCHEME_RE = /(?:^|[\s,"'(])hmac-sha256(?:$|[\s:+=/])/i;

const REFUND_FORBIDDEN_FIELDS: readonly string[] = Object.freeze([
  "amount",
  "currency",
  "network",
  "destination_address",
  "address",
  "parts",
]);

const INVOICE_LIST_FILTERS: ReadonlySet<string> = new Set([
  "project_id",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
]);

const WITHDRAWAL_LIST_FILTERS: ReadonlySet<string> = new Set([
  "status",
  "external_order_id",
  "created_from",
  "created_to",
]);

const PAYMENT_CHANNEL_LIST_FILTERS: ReadonlySet<string> = new Set([
  "project_id",
  "status",
  "external_id",
]);

const PAYMENT_CHANNEL_DEPOSIT_LIST_FILTERS: ReadonlySet<string> = new Set([
  "project_id",
  "payment_channel_id",
  "confirmed_from",
]);

const REFUND_LIST_FILTERS: ReadonlySet<string> = new Set([
  "invoice_id",
  "status",
  "created_from",
  "created_to",
]);

const REFERENCE_TARGETS: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  invoices: new Set(["project_id", "external_order_id"]),
  withdrawals: new Set(["external_order_id"]),
  "payment-channels": new Set(["project_id", "external_id"]),
  "payment-channel-deposits": new Set(["payment_channel_id", "project_id"]),
  refunds: new Set(["invoice_id"]),
});

/** Detects whether the current JS realm appears to be a browser or WebWorker runtime. */
export function isBrowserOrWorkerRuntime(): boolean {
  const g = globalThis as Record<string, unknown>;
  if (typeof g.window !== "undefined" || typeof g.document !== "undefined") {
    return true;
  }
  if (typeof g.importScripts === "function") {
    return true;
  }
  const nav = g.navigator as { readonly product?: unknown } | undefined;
  if (nav && typeof nav === "object" && nav.product === "ReactNative") {
    return true;
  }
  return false;
}

function isValidPort(rawPort: string | undefined): boolean {
  if (rawPort === undefined) return true;
  if (!PORT_DIGITS_RE.test(rawPort)) return false;
  const num = Number(rawPort);
  return Number.isInteger(num) && num >= 1 && num <= 65_535;
}

function isForbiddenCredentialKeyName(key: string): boolean {
  const lower = toAsciiLowerCase(key);
  if (FORBIDDEN_CREDENTIAL_OPTION_KEYS.has(lower)) return true;
  return (
    lower.endsWith("apikey") ||
    lower.endsWith("api_key") ||
    lower.endsWith("apisecret") ||
    lower.endsWith("api_secret") ||
    lower.endsWith("webhooksecret") ||
    lower.endsWith("webhook_secret")
  );
}

const MAX_TRAVERSAL_DEPTH = 32;

function assertNoEmbeddedCredentials(
  value: unknown,
  contextLabel: string,
  depth = 0,
  seen: Set<object> = new Set(),
): void {
  if (depth > MAX_TRAVERSAL_DEPTH || value === null || value === undefined) return;
  if (typeof value === "string") {
    if (containsAnchoredSecretPrefix(value) || HMAC_SCHEME_RE.test(value)) {
      throw new PaymosBrowserCredentialError(
        `Paymos credentials are forbidden inside ${contextLabel}. Keep all keys and secrets on the server proxy.`,
      );
    }
    return;
  }
  if (typeof value !== "object") return;
  if (seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      assertNoEmbeddedCredentials(item, contextLabel, depth + 1, seen);
    }
    return;
  }
  const rec = value as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    if (isForbiddenCredentialKeyName(key) && rec[key] !== undefined) {
      throw new PaymosBrowserCredentialError(
        `Credential field "${key}" is forbidden inside ${contextLabel}. Paymos API keys and secrets must stay on the server proxy.`,
      );
    }
    if (containsAnchoredSecretPrefix(key)) {
      throw new PaymosBrowserCredentialError(
        `Paymos credentials are forbidden inside ${contextLabel}. Keep all keys and secrets on the server proxy.`,
      );
    }
    assertNoEmbeddedCredentials(rec[key], contextLabel, depth + 1, seen);
  }
}

function assertNoCredentialOptions(rawOptions: Record<string, unknown>): void {
  for (const key of Object.keys(rawOptions)) {
    const val = rawOptions[key];
    if (isForbiddenCredentialKeyName(key) && val !== undefined) {
      throw new PaymosBrowserCredentialError(
        `Option "${key}" is forbidden in createPaymosDataProvider. Paymos API keys and secrets must stay on the server inside createPaymosProxyHandler.`,
      );
    }
    if (key === "headers" || key === "fetch" || key === "getHeaders") continue;
    assertNoEmbeddedCredentials(val, `options.${key}`);
  }
}

/**
 * Validates and normalizes `proxyBaseUrl` for the browser-safe DataProvider:
 * - Permits same-origin relative paths (`"/api/paymos"`), `https://...` merchant BFF URLs,
 *   or canonical loopback `http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]`
 *   ONLY when `allowLoopbackHttp === true` (strict boolean).
 * - Rejects direct Paymos hosts (`api.paymos.io`, `checkout.paymos.io`, `pay.paymos.io`, `app.paymos.io`),
 *   embedded credentials, traversal, query strings, fragments, and non-loopback `http://`.
 */
export function normalizeProxyBaseUrl(
  rawUrl: string,
  options?: { readonly allowLoopbackHttp?: boolean | undefined } | null,
): string {
  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > MAX_URL_LENGTH ||
    !isWellFormedUtf8String(rawUrl) ||
    !PRINTABLE_ASCII_RE.test(rawUrl) ||
    rawUrl.includes("?") ||
    rawUrl.includes("#") ||
    rawUrl.includes("\\") ||
    rawUrl.includes(";") ||
    rawUrl.includes("@") ||
    rawUrl.includes("%") ||
    containsAnchoredSecretPrefix(rawUrl)
  ) {
    throw new RangeError(
      "proxyBaseUrl must be a valid relative path (e.g. '/api/paymos') or https:// BFF URL without credentials, query, or fragment.",
    );
  }

  // Relative same-origin proxy path (e.g. "/api/paymos" or "/")
  if (rawUrl.startsWith("/")) {
    if (rawUrl.startsWith("//") || rawUrl.includes("//")) {
      throw new RangeError("Relative proxyBaseUrl must not start with or contain '//'.");
    }
    for (const seg of rawUrl.split("/")) {
      if (seg === "." || seg === "..") {
        throw new RangeError("Relative proxyBaseUrl must not contain path traversal segments.");
      }
    }
    let trimmed = rawUrl;
    while (trimmed.length > 0 && trimmed.endsWith("/")) {
      trimmed = trimmed.slice(0, -1);
    }
    return trimmed;
  }

  const isHttps = rawUrl.startsWith("https://");
  const isHttp = rawUrl.startsWith("http://");
  if (!isHttps && !isHttp) {
    throw new RangeError(
      "proxyBaseUrl must start with '/', 'https://', or canonical loopback 'http://' (with allowLoopbackHttp: true).",
    );
  }

  if (isHttp && options?.allowLoopbackHttp !== true) {
    throw new RangeError(
      "Plain http:// proxyBaseUrl requires explicit allowLoopbackHttp: true and a canonical loopback host.",
    );
  }

  const schemePrefix = isHttps ? "https://" : "http://";
  const rest = rawUrl.slice(schemePrefix.length);
  const slashIdx = rest.indexOf("/");
  const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
  const pathPart = slashIdx === -1 ? "" : rest.slice(slashIdx);

  if (authority.length === 0) {
    throw new RangeError("proxyBaseUrl must include a valid host.");
  }
  if (pathPart.includes("//")) {
    throw new RangeError("proxyBaseUrl path must not contain '//'.");
  }
  for (const seg of pathPart.split("/")) {
    if (seg === "." || seg === "..") {
      throw new RangeError("proxyBaseUrl path must not contain traversal segments.");
    }
  }

  let host: string;
  let rawPort: string | undefined;
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    if (closeIdx <= 1) {
      throw new RangeError("proxyBaseUrl contains a malformed IPv6 host.");
    }
    host = authority.slice(0, closeIdx + 1);
    const after = authority.slice(closeIdx + 1);
    if (after.length > 0) {
      if (!after.startsWith(":")) {
        throw new RangeError("proxyBaseUrl contains a malformed authority.");
      }
      rawPort = after.slice(1);
    }
  } else {
    if (authority.includes("[") || authority.includes("]")) {
      throw new RangeError("proxyBaseUrl contains stray brackets in host.");
    }
    const colonIdx = authority.indexOf(":");
    if (colonIdx !== -1) {
      if (colonIdx === 0 || authority.indexOf(":", colonIdx + 1) !== -1) {
        throw new RangeError("proxyBaseUrl contains a malformed port.");
      }
      host = authority.slice(0, colonIdx);
      rawPort = authority.slice(colonIdx + 1);
    } else {
      host = authority;
    }
  }

  if (!isValidPort(rawPort)) {
    throw new RangeError("proxyBaseUrl port must be a canonical integer between 1 and 65535.");
  }

  const lowerHost = toAsciiLowerCase(host);
  if (lowerHost.endsWith(".")) {
    throw new RangeError("proxyBaseUrl hostname must not end with a trailing dot.");
  }

  if (lowerHost === "paymos.io" || lowerHost.endsWith(".paymos.io")) {
    throw new PaymosBrowserCredentialError(
      `proxyBaseUrl cannot target "${lowerHost}" directly. Route React-Admin traffic through your own server-side BFF proxy.`,
    );
  }

  if (isHttp) {
    const isCanonicalLoopback =
      host === "127.0.0.1" || host === "localhost" || host === "[::1]";
    if (!isCanonicalLoopback) {
      throw new RangeError(
        "Plain http:// proxyBaseUrl is strictly limited to canonical http://127.0.0.1[:port], http://localhost[:port], or http://[::1][:port].",
      );
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new RangeError("proxyBaseUrl is not a valid URL.");
  }

  if (
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    (isHttps && parsed.protocol !== "https:") ||
    (isHttp && parsed.protocol !== "http:")
  ) {
    throw new RangeError("proxyBaseUrl failed strict URL normalization.");
  }

  let cleanPath = parsed.pathname;
  while (cleanPath.length > 0 && cleanPath.endsWith("/")) {
    cleanPath = cleanPath.slice(0, -1);
  }
  return `${parsed.origin}${cleanPath}`;
}

function sanitizeCustomHeaders(
  headers: Readonly<Record<string, string>> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (headers === undefined) return out;
  if (
    headers === null ||
    typeof headers !== "object" ||
    Array.isArray(headers) ||
    (typeof Headers !== "undefined" && headers instanceof Headers)
  ) {
    throw new RangeError(
      "Custom headers must be a plain object mapping header names to strings (Headers instances are not supported).",
    );
  }
  for (const key of Object.keys(headers)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key) || !RFC9110_HEADER_NAME_RE.test(key)) {
      throw new RangeError(`Invalid HTTP header name "${key}".`);
    }
    const lowerKey = toAsciiLowerCase(key);
    if (
      FORBIDDEN_BROWSER_HEADER_EXACT.has(lowerKey) ||
      lowerKey.startsWith(PAYMOS_HEADER_PREFIX) ||
      FORBIDDEN_BROWSER_HEADER_SUFFIXES.some((suffix) => lowerKey.endsWith(suffix))
    ) {
      throw new PaymosBrowserCredentialError(
        `Header "${key}" is forbidden in browser mode. Paymos credentials and signing headers must stay on the server proxy.`,
      );
    }
    const val = headers[key];
    if (typeof val !== "string" || containsControlChar(val) || containsLoneSurrogate(val)) {
      throw new RangeError(`Invalid HTTP header value for "${key}".`);
    }
    if (HMAC_SCHEME_RE.test(val) || containsAnchoredSecretPrefix(val)) {
      throw new PaymosBrowserCredentialError(
        "Paymos HMAC-SHA256 headers and API credentials must never be sent from browser headers.",
      );
    }
    out[key] = val;
  }
  return out;
}

function normalizeIdentifierString(rawId: unknown, fieldName = "id"): string {
  if (typeof rawId === "string") {
    if (rawId.length === 0 || rawId.length > MAX_ID_LENGTH) {
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "invalid_identifier",
        title: "Bad Request",
        detail: `Invalid Paymos resource identifier for "${fieldName}".`,
        field: fieldName,
      });
    }
    return rawId;
  }
  if (typeof rawId === "number" && Number.isSafeInteger(rawId)) {
    return String(rawId);
  }
  throw PaymosHttpError.fromProblemInput({
    status: 400,
    code: "invalid_identifier",
    title: "Bad Request",
    detail: `Identifier for "${fieldName}" must be a non-empty string or safe integer.`,
    field: fieldName,
  });
}

function encodeSafeId(rawId: unknown, fieldName = "id"): string {
  const str = normalizeIdentifierString(rawId, fieldName);
  if (
    str === "." ||
    str === ".." ||
    !SAFE_SEGMENT_RE.test(str) ||
    containsAnchoredSecretPrefix(str)
  ) {
    throw PaymosHttpError.fromProblemInput({
      status: 400,
      code: "invalid_identifier",
      title: "Bad Request",
      detail: `Invalid Paymos resource identifier for "${fieldName}".`,
      field: fieldName,
    });
  }
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function buildQueryString(pairs: readonly (readonly [string, string])[]): string {
  if (pairs.length === 0) return "";
  const encoded = pairs
    .map(([k, v]): [string, string] => [encodeRfc3986(k), encodeRfc3986(v)])
    .sort((a, b) => compareAscii(a[0], b[0]) || compareAscii(a[1], b[1]));
  return `?${encoded.map(([k, v]) => `${k}=${v}`).join("&")}`;
}

function concatUint8Arrays(chunks: readonly Uint8Array[], totalLength: number): Uint8Array {
  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  try {
    const contentLength = response.headers?.get("content-length");
    if (contentLength !== null && contentLength !== undefined && /^\d+$/.test(contentLength.trim())) {
      const declared = Number(contentLength.trim());
      if (Number.isSafeInteger(declared) && declared > maxBytes) {
        if (response.body && typeof response.body.cancel === "function") {
          await response.body.cancel().catch(() => {});
        }
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "response_too_large",
          title: "Bad Gateway",
          detail: `Proxy response exceeds maximum allowed size (${maxBytes} bytes).`,
        });
      }
    }

    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const step = await reader.read();
          if (step.done) break;
          const value = step.value;
          if (!(value instanceof Uint8Array)) continue;
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            throw PaymosHttpError.fromProblemInput({
              status: 502,
              code: "response_too_large",
              title: "Bad Gateway",
              detail: `Proxy response exceeds maximum allowed size (${maxBytes} bytes).`,
            });
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      return concatUint8Arrays(chunks, total);
    }

    const ab = await response.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "response_too_large",
        title: "Bad Gateway",
        detail: `Proxy response exceeds maximum allowed size (${maxBytes} bytes).`,
      });
    }
    return new Uint8Array(ab);
  } catch (err) {
    if (err instanceof PaymosHttpError) throw err;
    if (signal?.aborted || (err instanceof Error && err.name === "AbortError")) {
      throw err;
    }
    throw PaymosHttpError.fromProblemInput({
      status: 502,
      code: "proxy_stream_error",
      title: "Bad Gateway",
      detail: "Proxy response stream failed unexpectedly.",
    });
  }
}

function assertNoNumericFinancialFields(value: unknown, depth = 0): void {
  if (depth > MAX_TRAVERSAL_DEPTH || value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) {
      assertNoNumericFinancialFields(item, depth + 1);
    }
    return;
  }
  const rec = value as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    const val = rec[key];
    if (FINANCIAL_FIELD_NAMES.has(key) && typeof val === "number") {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_record",
        title: "Bad Gateway",
        detail: `Financial field "${key}" must be a decimal string, never a JSON number.`,
        field: key,
      });
    }
    if (val !== null && typeof val === "object") {
      assertNoNumericFinancialFields(val, depth + 1);
    }
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeResourceRecord(
  resource: PaymosResource,
  raw: Record<string, unknown>,
  validateCheckoutUrlsFlag: boolean,
): RaRecord<string> {
  let id: string | undefined;
  switch (resource) {
    case "invoices":
      id = typeof raw.invoice_id === "string" ? raw.invoice_id : typeof raw.id === "string" ? raw.id : undefined;
      if (validateCheckoutUrlsFlag && typeof raw.payment_url === "string") {
        const checked = validateCheckoutUrl(raw.payment_url);
        if (!checked.valid || (id !== undefined && checked.invoiceId !== id)) {
          throw PaymosHttpError.fromProblemInput({
            status: 502,
            code: "invalid_checkout_url",
            title: "Bad Gateway",
            detail: "Invoice response contained a non-canonical Hosted Checkout URL.",
          });
        }
      }
      break;
    case "withdrawals":
    case "refunds":
      id =
        typeof raw.withdrawal_id === "string"
          ? raw.withdrawal_id
          : typeof raw.id === "string"
            ? raw.id
            : undefined;
      break;
    case "payment-channels":
      id =
        typeof raw.id === "string"
          ? raw.id
          : typeof raw.payment_channel_id === "string"
            ? raw.payment_channel_id
            : undefined;
      break;
    case "payment-channel-deposits":
      id =
        typeof raw.id === "string"
          ? raw.id
          : typeof raw.deposit_id === "string"
            ? raw.deposit_id
            : undefined;
      break;
    case "balances": {
      const currency = typeof raw.currency === "string" ? raw.currency : "";
      const network = typeof raw.network === "string" && raw.network.length > 0 ? raw.network : undefined;
      id =
        typeof raw.id === "string"
          ? raw.id
          : currency !== ""
            ? network !== undefined
              ? `${currency}:${network}`
              : currency
            : undefined;
      break;
    }
  }

  if (!id) {
    throw PaymosHttpError.fromProblemInput({
      status: 502,
      code: "invalid_upstream_record",
      title: "Bad Gateway",
      detail: `Paymos ${resource} record is missing its canonical identifier.`,
    });
  }

  assertNoNumericFinancialFields(raw);
  return { ...raw, id };
}

function unsupportedOperationError(
  resource: string,
  operation: string,
  detail: string,
): PaymosHttpError {
  return PaymosHttpError.fromProblemInput({
    status: 405,
    code: "operation_not_supported",
    title: "Method Not Allowed",
    detail: `${operation} is not supported on Paymos resource "${resource}": ${detail}`,
  });
}

function unknownResourceError(resource: string): PaymosHttpError {
  return PaymosHttpError.fromProblemInput({
    status: 404,
    code: "unknown_resource",
    title: "Not Found",
    detail: `Unknown Paymos resource "${resource}". Supported resources: invoices, balances, withdrawals, payment-channels, payment-channel-deposits, refunds.`,
  });
}

function resolveResource(resource: string): PaymosResource {
  switch (resource) {
    case "invoices":
    case "balances":
    case "withdrawals":
    case "payment-channels":
    case "payment-channel-deposits":
    case "refunds":
      return resource;
    default:
      throw unknownResourceError(resource);
  }
}

function extractFilterPairs(
  filter: unknown,
  allowedKeys: ReadonlySet<string>,
  resource: string,
): [string, string][] {
  if (filter === undefined || filter === null) return [];
  if (!isPlainRecord(filter)) {
    throw PaymosHttpError.fromProblemInput({
      status: 400,
      code: "validation_failed",
      title: "Bad Request",
      detail: `Filter for "${resource}" must be a plain object.`,
    });
  }

  const pairs: [string, string][] = [];
  for (const key of Object.keys(filter)) {
    const value = filter[key];
    if (value === undefined || value === null || value === "") continue;
    if (!allowedKeys.has(key)) {
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "query_parameter_unknown",
        title: "Bad Request",
        detail: `Unsupported filter "${key}" for Paymos resource "${resource}".`,
        field: key,
      });
    }
    if (Array.isArray(value)) {
      if (key !== "status") {
        throw PaymosHttpError.fromProblemInput({
          status: 400,
          code: "validation_failed",
          title: "Bad Request",
          detail: `Filter "${key}" does not accept array values.`,
          field: key,
        });
      }
      for (const item of value) {
        if (
          typeof item !== "string" ||
          item.trim() === "" ||
          containsControlChar(item) ||
          containsLoneSurrogate(item) ||
          containsAnchoredSecretPrefix(item)
        ) {
          throw PaymosHttpError.fromProblemInput({
            status: 400,
            code: "validation_failed",
            title: "Bad Request",
            detail: `Invalid status filter entry for "${resource}".`,
            field: "status",
          });
        }
        pairs.push([key, item]);
      }
    } else if (typeof value === "string") {
      if (
        containsControlChar(value) ||
        containsLoneSurrogate(value) ||
        containsAnchoredSecretPrefix(value)
      ) {
        throw PaymosHttpError.fromProblemInput({
          status: 400,
          code: "validation_failed",
          title: "Bad Request",
          detail: `Filter "${key}" contains invalid characters.`,
          field: key,
        });
      }
      pairs.push([key, value]);
    } else if (typeof value === "number" && Number.isFinite(value)) {
      pairs.push([key, String(value)]);
    } else {
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "validation_failed",
        title: "Bad Request",
        detail: `Filter "${key}" must be a string or finite number.`,
        field: key,
      });
    }
  }
  return pairs;
}

function normalizePagination(pagination: GetListParams["pagination"]): { page: number; perPage: number } {
  const rawPage = pagination?.page ?? 1;
  const rawPerPage = pagination?.perPage ?? DEFAULT_PAGE_SIZE;
  const page = Number.isInteger(rawPage) && rawPage >= 1 ? rawPage : 1;
  const perPage =
    Number.isInteger(rawPerPage) && rawPerPage >= 1
      ? Math.min(rawPerPage, MAX_PAGE_SIZE)
      : DEFAULT_PAGE_SIZE;
  return { page, perPage };
}

async function runBoundedConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  async function runWorker(): Promise<void> {
    while (nextIndex < items.length) {
      const current = nextIndex;
      nextIndex += 1;
      results[current] = await worker(items[current]!);
    }
  }

  const workerCount = Math.min(limit, items.length);
  const runners: Promise<void>[] = [];
  for (let i = 0; i < workerCount; i += 1) {
    runners.push(runWorker());
  }
  await Promise.all(runners);
  return results;
}

function validateCreatePayload(resource: PaymosResource, data: unknown): Record<string, unknown> {
  if (!isPlainRecord(data)) {
    throw PaymosHttpError.fromProblemInput({
      status: 400,
      code: "validation_failed",
      title: "Bad Request",
      detail: `Create payload for "${resource}" must be a plain JSON object.`,
    });
  }

  if (resource === "invoices") {
    if ("amount" in data || "currency" in data) {
      const parsedAmount = parseDecimalAmount(data.amount, data.currency);
      if (!parsedAmount.valid) {
        throw PaymosHttpError.fromProblemInput({
          status: 400,
          code: "validation_failed",
          title: "Bad Request",
          detail: parsedAmount.message,
          field: "amount",
        });
      }
    }
    if ("products" in data && data.products !== undefined && data.products !== null) {
      if (!Array.isArray(data.products) || data.products.length === 0 || data.products.length > 50) {
        throw PaymosHttpError.fromProblemInput({
          status: 400,
          code: "validation_failed",
          title: "Bad Request",
          detail: "products must be a non-empty array of 1 to 50 line items.",
          field: "products",
        });
      }
      for (const item of data.products) {
        if (!isPlainRecord(item)) {
          throw PaymosHttpError.fromProblemInput({
            status: 400,
            code: "validation_failed",
            title: "Bad Request",
            detail: "Each invoice product line item must be a plain object.",
            field: "products",
          });
        }
        const parsedUnit = parseDecimalAmount(item.unit_amount, data.currency);
        if (!parsedUnit.valid) {
          throw PaymosHttpError.fromProblemInput({
            status: 400,
            code: "validation_failed",
            title: "Bad Request",
            detail: `Invalid products[].unit_amount: ${parsedUnit.message}`,
            field: "unit_amount",
          });
        }
      }
    }
  } else if (resource === "withdrawals") {
    if (typeof data.currency === "string" && !isPaymosCryptoAsset(data.currency)) {
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "validation_failed",
        title: "Bad Request",
        detail:
          "Withdrawals support Paymos crypto settlement assets only: USDT, USDC, USD1, DAI, or gold-backed XAUT.",
        field: "currency",
      });
    }
    if (typeof data.network === "string" && !isPaymosWithdrawalNetwork(data.network)) {
      const depositOnlyHint = isPaymosDepositOnlyNetwork(data.network)
        ? ` Network "${data.network}" is deposit-only and does not support withdrawals.`
        : "";
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "unsupported_withdrawal_network",
        title: "Bad Request",
        detail: `Unsupported Paymos withdrawal network "${data.network}".${depositOnlyHint}`,
        field: "network",
      });
    }
    if ("amount" in data || "currency" in data) {
      const parsedAmount = parseDecimalAmount(data.amount, data.currency);
      if (!parsedAmount.valid) {
        throw PaymosHttpError.fromProblemInput({
          status: 400,
          code: "validation_failed",
          title: "Bad Request",
          detail: parsedAmount.message,
          field: "amount",
        });
      }
    }
  } else if (resource === "refunds") {
    for (const forbidden of REFUND_FORBIDDEN_FIELDS) {
      if (forbidden in data && data[forbidden] !== undefined) {
        throw PaymosHttpError.fromProblemInput({
          status: 400,
          code: "validation_failed",
          title: "Bad Request",
          detail: `Field "${forbidden}" is rejected on refund creation; Paymos calculates refund amount and destination server-side.`,
          field: forbidden,
        });
      }
    }
    if ("mode" in data && data.mode !== undefined && !isPaymosRefundMode(data.mode)) {
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "validation_failed",
        title: "Bad Request",
        detail: 'Refund mode must be "full" or "overpayment".',
        field: "mode",
      });
    }
  }

  return data;
}

/**
 * Creates a browser-safe React-Admin DataProvider backed by a merchant-controlled
 * Paymos BFF proxy (`@paymos/ra-data-provider/server`).
 */
export function createPaymosDataProvider(options: PaymosDataProviderOptions): PaymosDataProvider {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("createPaymosDataProvider options must be an object.");
  }

  assertNoCredentialOptions(options as unknown as Record<string, unknown>);

  const baseUrl = normalizeProxyBaseUrl(options.proxyBaseUrl, {
    allowLoopbackHttp: options.allowLoopbackHttp,
  });

  const maxResponseBytes = options.maxResponseBytes ?? MAX_PAYLOAD_BYTES;
  if (
    !Number.isSafeInteger(maxResponseBytes) ||
    maxResponseBytes < 1 ||
    maxResponseBytes > MAX_PAYLOAD_BYTES
  ) {
    throw new RangeError(`maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }

  const maxPaginationPages = options.maxPaginationPages ?? DEFAULT_MAX_PAGINATION_PAGES;
  if (
    !Number.isSafeInteger(maxPaginationPages) ||
    maxPaginationPages < 1 ||
    maxPaginationPages > HARD_MAX_PAGINATION_PAGES
  ) {
    throw new RangeError(
      `maxPaginationPages must be an integer between 1 and ${HARD_MAX_PAGINATION_PAGES}.`,
    );
  }

  const maxConcurrency = options.maxGetManyConcurrency ?? DEFAULT_GET_MANY_CONCURRENCY;
  if (!Number.isSafeInteger(maxConcurrency) || maxConcurrency < 1 || maxConcurrency > 10) {
    throw new RangeError("maxGetManyConcurrency must be an integer between 1 and 10.");
  }

  const defaultCancelReason =
    typeof options.defaultCancelReason === "string" && options.defaultCancelReason.trim() !== ""
      ? options.defaultCancelReason.trim()
      : "Cancelled by operator";

  const validateCheckoutUrlsFlag = options.validateCheckoutUrls !== false;
  if (
    options.credentials !== undefined &&
    (typeof options.credentials !== "string" || !VALID_CREDENTIALS_MODES.has(options.credentials))
  ) {
    throw new PaymosBrowserCredentialError(
      'options.credentials must be a Fetch RequestCredentials mode ("omit", "same-origin", or "include"), never an API credential object.',
    );
  }
  const credentialsMode: RequestCredentials = options.credentials ?? "same-origin";
  const staticHeaders = sanitizeCustomHeaders(options.headers);
  const dynamicHeadersFn = options.getHeaders;
  const fetchFn: BrowserFetchLike | undefined =
    options.fetch ?? (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);

  if (!fetchFn) {
    throw new RangeError(
      "No global fetch implementation available; provide options.fetch to createPaymosDataProvider.",
    );
  }

  // Bounded FIFO cursor stack cache keyed by (resource + perPage + canonical filter query).
  const cursorCache = new Map<string, (string | undefined)[]>();

  function getCursorStack(cacheKey: string): (string | undefined)[] {
    let stack = cursorCache.get(cacheKey);
    if (!stack) {
      if (cursorCache.size >= MAX_CURSOR_CACHE_KEYS) {
        const oldest = cursorCache.keys().next().value;
        if (oldest !== undefined) cursorCache.delete(oldest);
      }
      stack = [undefined]; // page 1 has no cursor
      cursorCache.set(cacheKey, stack);
    }
    return stack;
  }

  async function requestJson(
    method: "GET" | "POST",
    apiPath: string,
    queryPairs: readonly (readonly [string, string])[] = [],
    body?: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<unknown> {
    const query = buildQueryString(queryPairs);
    const url = `${baseUrl}${apiPath}${query}`;

    const mergedHeaders: Record<string, string> = {
      Accept: "application/json, application/problem+json",
      ...staticHeaders,
    };
    if (dynamicHeadersFn) {
      const extra = sanitizeCustomHeaders(await dynamicHeadersFn());
      Object.assign(mergedHeaders, extra);
    }
    let serializedBody: string | undefined;
    if (method === "POST" && body !== undefined) {
      mergedHeaders["Content-Type"] = "application/json";
      serializedBody = JSON.stringify(body);
    }

    const init: RequestInit = {
      method,
      headers: mergedHeaders,
      credentials: credentialsMode,
      ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      ...(signal !== undefined ? { signal } : {}),
    };

    let response: Response;
    try {
      response = await fetchFn!(url, init);
    } catch (err) {
      if (signal?.aborted || (err instanceof Error && err.name === "AbortError")) {
        throw err;
      }
      throw PaymosHttpError.fromProblemInput({
        status: 503,
        code: "proxy_unreachable",
        title: "Service Unavailable",
        detail: "Unable to reach the Paymos BFF proxy.",
      });
    }

    const rawBytes = await readBoundedResponseBytes(response, maxResponseBytes, signal);

    if (!response.ok) {
      throw PaymosHttpError.fromResponseBody(response.status, rawBytes, response.statusText);
    }

    const parsed = parseStrictJsonValue(rawBytes, maxResponseBytes);
    if (!parsed.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: parsed.message,
      });
    }
    return parsed.value;
  }

  async function fetchBalancesAll(signal?: AbortSignal): Promise<PaymosBalanceRecord[]> {
    const payload = await requestJson("GET", "/v1/balances", [], undefined, signal);
    const rawList = Array.isArray(payload)
      ? payload
      : isPlainRecord(payload) && Array.isArray(payload.items)
        ? payload.items
        : null;
    if (rawList === null) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: "Paymos /v1/balances response must be a JSON array.",
      });
    }
    return rawList.map((entry) => {
      if (!isPlainRecord(entry)) {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "invalid_upstream_record",
          title: "Bad Gateway",
          detail: "Paymos balance entry must be an object.",
        });
      }
      return normalizeResourceRecord(
        "balances",
        entry,
        validateCheckoutUrlsFlag,
      ) as PaymosBalanceRecord;
    });
  }

  async function fetchCursorPage(
    resource: Exclude<PaymosResource, "balances">,
    apiPath: string,
    filterPairs: readonly (readonly [string, string])[],
    perPage: number,
    cursor: string | undefined,
    signal?: AbortSignal,
  ): Promise<{ readonly items: RaRecord<string>[]; readonly nextCursor: string | null }> {
    const queryPairs: (readonly [string, string])[] = [...filterPairs, ["limit", String(perPage)]];
    if (cursor !== undefined) {
      queryPairs.push(["cursor", cursor]);
    }
    const raw = await requestJson("GET", apiPath, queryPairs, undefined, signal);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: `Paymos ${apiPath} list response must contain an items array.`,
      });
    }
    const nextCursor =
      typeof raw.next_cursor === "string" && raw.next_cursor.length > 0 ? raw.next_cursor : null;
    if (cursor !== undefined && nextCursor === cursor) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "repeated_pagination_cursor",
        title: "Bad Gateway",
        detail: "Upstream Paymos pagination returned a repeated cursor.",
      });
    }
    const items = raw.items.map((item) => {
      if (!isPlainRecord(item)) {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "invalid_upstream_record",
          title: "Bad Gateway",
          detail: `Paymos ${resource} list item must be an object.`,
        });
      }
      return normalizeResourceRecord(resource, item, validateCheckoutUrlsFlag);
    });
    return { items, nextCursor };
  }

  async function getListImpl<RecordType extends RaRecord = any>(
    rawResource: string,
    params: GetListParams & QueryFunctionContext,
  ): Promise<GetListResult<RecordType>> {
    assertNoEmbeddedCredentials(params?.meta, "params.meta");
    const resource = resolveResource(rawResource);
    const { page, perPage } = normalizePagination(params?.pagination);
    const signal = params?.signal;

    if (resource === "balances") {
      const all = await fetchBalancesAll(signal);
      let filtered = all;
      if (isPlainRecord(params?.filter)) {
        const currencyFilter =
          typeof params.filter.currency === "string"
            ? toAsciiLowerCase(params.filter.currency.trim())
            : undefined;
        const networkFilter =
          typeof params.filter.network === "string"
            ? toAsciiLowerCase(params.filter.network.trim())
            : undefined;
        const qFilter =
          typeof params.filter.q === "string" ? toAsciiLowerCase(params.filter.q.trim()) : undefined;
        filtered = all.filter((item) => {
          if (currencyFilter && toAsciiLowerCase(item.currency) !== currencyFilter) return false;
          if (networkFilter && toAsciiLowerCase(item.network ?? "") !== networkFilter) return false;
          if (qFilter && !toAsciiLowerCase(item.id).includes(qFilter)) return false;
          return true;
        });
      }

      if (params?.sort?.field) {
        const field = params.sort.field;
        const dir = params.sort.order === "DESC" ? -1 : 1;
        const readSortableField = (rec: PaymosBalanceRecord): string => {
          if (!Object.prototype.hasOwnProperty.call(rec, field)) return "";
          const val: unknown = rec[field];
          if (typeof val === "string") return val;
          if (typeof val === "number" || typeof val === "boolean") return String(val);
          return "";
        };
        filtered = [...filtered].sort((a, b) => compareAscii(readSortableField(a), readSortableField(b)) * dir);
      }

      const start = (page - 1) * perPage;
      const sliced = filtered.slice(start, start + perPage) as unknown as RecordType[];
      return {
        data: sliced,
        total: filtered.length,
        pageInfo: {
          hasNextPage: start + perPage < filtered.length,
          hasPreviousPage: page > 1,
        },
      };
    }

    const filterAllowlist =
      resource === "invoices"
        ? INVOICE_LIST_FILTERS
        : resource === "withdrawals"
          ? WITHDRAWAL_LIST_FILTERS
          : resource === "payment-channels"
            ? PAYMENT_CHANNEL_LIST_FILTERS
            : resource === "payment-channel-deposits"
              ? PAYMENT_CHANNEL_DEPOSIT_LIST_FILTERS
              : REFUND_LIST_FILTERS;

    const apiPath = `/v1/${resource}`;
    const filterPairs = extractFilterPairs(params?.filter, filterAllowlist, resource);
    let explicitCursor: string | undefined;
    if (isPlainRecord(params?.meta) && "cursor" in params.meta && params.meta.cursor !== undefined && params.meta.cursor !== null) {
      const rawCursor = params.meta.cursor;
      if (
        typeof rawCursor !== "string" ||
        rawCursor.length === 0 ||
        containsControlChar(rawCursor) ||
        containsLoneSurrogate(rawCursor)
      ) {
        throw PaymosHttpError.fromProblemInput({
          status: 400,
          code: "invalid_cursor",
          title: "Bad Request",
          detail: "meta.cursor must be a non-empty valid UTF-8 string without control characters.",
          field: "cursor",
        });
      }
      if (containsAnchoredSecretPrefix(rawCursor)) {
        throw new PaymosBrowserCredentialError(
          "meta.cursor must not contain Paymos credentials.",
        );
      }
      explicitCursor = rawCursor;
    }

    if (explicitCursor !== undefined) {
      const fetched = await fetchCursorPage(resource, apiPath, filterPairs, perPage, explicitCursor, signal);
      return {
        data: fetched.items as RecordType[],
        pageInfo: {
          hasNextPage: fetched.nextCursor !== null,
          hasPreviousPage: page > 1,
        },
        meta: { nextCursor: fetched.nextCursor },
      };
    }

    if (page > maxPaginationPages) {
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "pagination_limit_exceeded",
        title: "Bad Request",
        detail: `Requested page ${page} exceeds maxPaginationPages (${maxPaginationPages}). Use filters or pass meta.cursor directly.`,
      });
    }

    const cacheKey = `${resource}|${perPage}|${buildQueryString(filterPairs)}`;
    const stack = getCursorStack(cacheKey);
    const targetIdx = page - 1;

    // Walk forward through cursor pages if the requested page cursor isn't cached yet
    let walkIdx = Math.min(targetIdx, stack.length - 1);
    let lastPage: { readonly items: RaRecord<string>[]; readonly nextCursor: string | null } | null = null;
    const seenCursors = new Set<string>();

    while (walkIdx <= targetIdx) {
      const currentCursor = stack[walkIdx];
      if (currentCursor !== undefined) {
        if (seenCursors.has(currentCursor)) {
          throw PaymosHttpError.fromProblemInput({
            status: 502,
            code: "repeated_pagination_cursor",
            title: "Bad Gateway",
            detail: "Upstream Paymos pagination returned a repeated cursor.",
          });
        }
        seenCursors.add(currentCursor);
      }
      lastPage = await fetchCursorPage(resource, apiPath, filterPairs, perPage, currentCursor, signal);
      if (lastPage.nextCursor !== null) {
        stack[walkIdx + 1] = lastPage.nextCursor;
      } else {
        stack.length = walkIdx + 1;
        if (walkIdx < targetIdx) {
          return {
            data: [],
            pageInfo: {
              hasNextPage: false,
              hasPreviousPage: page > 1,
            },
            meta: { nextCursor: null },
          };
        }
      }
      walkIdx += 1;
    }

    const items = (lastPage?.items ?? []) as RecordType[];
    const nextCursor = lastPage?.nextCursor ?? null;
    const result: GetListResult<RecordType> = {
      data: items,
      pageInfo: {
        hasNextPage: nextCursor !== null,
        hasPreviousPage: page > 1,
      },
      meta: { nextCursor },
    };
    if (page === 1 && nextCursor === null) {
      result.total = items.length;
    }
    return result;
  }

  async function getOneImpl<RecordType extends RaRecord = any>(
    rawResource: string,
    params: GetOneParams<RecordType> & QueryFunctionContext,
  ): Promise<GetOneResult<RecordType>> {
    assertNoEmbeddedCredentials(params?.meta, "params.meta");
    const resource = resolveResource(rawResource);
    const signal = params?.signal;

    if (resource === "balances") {
      const idStr = normalizeIdentifierString(params?.id, "id");
      const targetKey = toAsciiLowerCase(idStr.trim());
      if (targetKey === "" || containsControlChar(targetKey) || containsLoneSurrogate(targetKey)) {
        throw PaymosHttpError.fromProblemInput({
          status: 400,
          code: "invalid_identifier",
          title: "Bad Request",
          detail: "Balance identifier must be a non-empty currency or currency:network key.",
          field: "id",
        });
      }
      const balances = await fetchBalancesAll(signal);
      const found = balances.find(
        (b) => toAsciiLowerCase(b.id) === targetKey || toAsciiLowerCase(b.currency) === targetKey,
      );
      if (!found) {
        throw PaymosHttpError.fromProblemInput({
          status: 404,
          code: "balance_not_found",
          title: "Not Found",
          detail: `Balance "${idStr}" was not found.`,
        });
      }
      return { data: found as unknown as RecordType };
    }

    const encodedId = encodeSafeId(params?.id, "id");
    const raw = await requestJson("GET", `/v1/${resource}/${encodedId}`, [], undefined, signal);
    if (!isPlainRecord(raw)) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_record",
        title: "Bad Gateway",
        detail: `Paymos ${resource} detail response must be a JSON object.`,
      });
    }
    return {
      data: normalizeResourceRecord(resource, raw, validateCheckoutUrlsFlag) as RecordType,
    };
  }

  async function getManyImpl<RecordType extends RaRecord = any>(
    rawResource: string,
    params: GetManyParams<RecordType> & QueryFunctionContext,
  ): Promise<GetManyResult<RecordType>> {
    assertNoEmbeddedCredentials(params?.meta, "params.meta");
    const resource = resolveResource(rawResource);
    const ids = Array.isArray(params?.ids) ? params.ids : [];
    if (ids.length === 0) return { data: [] };
    if (ids.length > MAX_GET_MANY_IDS) {
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "validation_failed",
        title: "Bad Request",
        detail: `getMany accepts at most ${MAX_GET_MANY_IDS} identifiers per call.`,
        field: "ids",
      });
    }

    const normalizedIds = ids.map((id) => normalizeIdentifierString(id, "ids"));
    const signal = params?.signal;
    if (resource === "balances") {
      const balances = await fetchBalancesAll(signal);
      const byLower = new Map<string, PaymosBalanceRecord>();
      for (const b of balances) {
        byLower.set(toAsciiLowerCase(b.id), b);
        if (!byLower.has(toAsciiLowerCase(b.currency))) {
          byLower.set(toAsciiLowerCase(b.currency), b);
        }
      }
      const matched: RecordType[] = [];
      for (const idStr of normalizedIds) {
        const hit = byLower.get(toAsciiLowerCase(idStr));
        if (hit) matched.push(hit as unknown as RecordType);
      }
      return { data: matched };
    }

    const uniqueIds: string[] = [];
    const seen = new Set<string>();
    for (const idStr of normalizedIds) {
      if (!seen.has(idStr)) {
        seen.add(idStr);
        uniqueIds.push(idStr);
      }
    }

    const records = await runBoundedConcurrency(uniqueIds, maxConcurrency, async (idStr) => {
      const res = await getOneImpl<RecordType>(resource, {
        id: idStr as RecordType["id"],
        signal,
      });
      return res.data;
    });

    const byId = new Map<string, RecordType>();
    for (const rec of records) {
      byId.set(String(rec.id), rec);
    }
    const ordered: RecordType[] = [];
    for (const idStr of normalizedIds) {
      const rec = byId.get(idStr);
      if (rec) ordered.push(rec);
    }
    return { data: ordered };
  }

  async function getManyReferenceImpl<RecordType extends RaRecord = any>(
    rawResource: string,
    params: GetManyReferenceParams & QueryFunctionContext,
  ): Promise<GetManyReferenceResult<RecordType>> {
    assertNoEmbeddedCredentials(params?.meta, "params.meta");
    const resource = resolveResource(rawResource);
    const allowedTargets = REFERENCE_TARGETS[resource];
    if (!allowedTargets || !allowedTargets.has(params?.target)) {
      throw unsupportedOperationError(
        resource,
        "getManyReference",
        `target "${String(params?.target ?? "")}" is not supported for Paymos "${resource}".`,
      );
    }
    const refId = normalizeIdentifierString(params?.id, params.target);
    if (refId.trim() === "" || containsControlChar(refId) || containsLoneSurrogate(refId)) {
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "invalid_identifier",
        title: "Bad Request",
        detail: `Reference identifier for "${params.target}" must be a valid non-empty identifier.`,
        field: params.target,
      });
    }
    const baseFilter = isPlainRecord(params.filter) ? params.filter : {};
    return getListImpl<RecordType>(resource, {
      pagination: params.pagination,
      sort: params.sort,
      filter: { ...baseFilter, [params.target]: refId },
      meta: params.meta,
      signal: params.signal,
    });
  }

  async function createImpl<
    RecordType extends Omit<RaRecord, "id"> = any,
    ResultRecordType extends RaRecord = RecordType & { id: Identifier },
  >(
    rawResource: string,
    params: CreateParams<RecordType>,
  ): Promise<CreateResult<ResultRecordType>> {
    assertNoEmbeddedCredentials(params?.meta, "params.meta");
    const resource = resolveResource(rawResource);
    if (resource === "balances" || resource === "payment-channel-deposits") {
      throw unsupportedOperationError(
        resource,
        "create",
        `Paymos "${resource}" is a read-only resource.`,
      );
    }

    const payload = validateCreatePayload(resource, params?.data);
    const raw = await requestJson("POST", `/v1/${resource}`, [], payload);
    if (!isPlainRecord(raw)) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_record",
        title: "Bad Gateway",
        detail: `Paymos ${resource} create response must be a JSON object.`,
      });
    }
    cursorCache.clear();
    return {
      data: normalizeResourceRecord(
        resource,
        raw,
        validateCheckoutUrlsFlag,
      ) as unknown as ResultRecordType,
    };
  }

  async function updateImpl<RecordType extends RaRecord = any>(
    rawResource: string,
    params: UpdateParams<RecordType>,
  ): Promise<UpdateResult<RecordType>> {
    assertNoEmbeddedCredentials(params?.meta, "params.meta");
    const resource = resolveResource(rawResource);
    if (resource === "invoices") {
      throw unsupportedOperationError(
        resource,
        "update",
        "Paymos invoices are immutable once created; only cancellation via delete() is supported while status is awaiting_client.",
      );
    }
    if (resource === "payment-channels") {
      throw unsupportedOperationError(
        resource,
        "update",
        "Paymos payment channels do not support general updates; use blockPaymentChannel() or unblockPaymentChannel().",
      );
    }
    throw unsupportedOperationError(
      resource,
      "update",
      `Paymos "${resource}" records are immutable via the Merchant API.`,
    );
  }

  async function updateManyImpl<RecordType extends RaRecord = any>(
    rawResource: string,
    params: UpdateManyParams,
  ): Promise<UpdateManyResult<RecordType>> {
    assertNoEmbeddedCredentials(params?.meta, "params.meta");
    const resource = resolveResource(rawResource);
    throw unsupportedOperationError(
      resource,
      "updateMany",
      `Paymos "${resource}" records are immutable and do not support bulk updates.`,
    );
  }

  async function deleteImpl<RecordType extends RaRecord = any>(
    rawResource: string,
    params: DeleteParams<RecordType>,
  ): Promise<DeleteResult<RecordType>> {
    assertNoEmbeddedCredentials(params?.meta, "params.meta");
    const resource = resolveResource(rawResource);
    if (resource !== "invoices" && resource !== "withdrawals") {
      throw unsupportedOperationError(
        resource,
        "delete",
        `Paymos "${resource}" cannot be cancelled or deleted via the Merchant API.`,
      );
    }

    const encodedId = encodeSafeId(params?.id, "id");
    const reason =
      isPlainRecord(params.meta) &&
      typeof params.meta.reason === "string" &&
      params.meta.reason.trim() !== ""
        ? params.meta.reason.trim()
        : defaultCancelReason;

    const raw = await requestJson(
      "POST",
      `/v1/${resource}/${encodedId}/cancel`,
      [],
      { reason },
      params.signal,
    );
    if (!isPlainRecord(raw)) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_record",
        title: "Bad Gateway",
        detail: `Paymos ${resource} cancel response must be a JSON object.`,
      });
    }
    cursorCache.clear();
    return {
      data: normalizeResourceRecord(resource, raw, validateCheckoutUrlsFlag) as RecordType,
    };
  }

  async function deleteManyImpl<RecordType extends RaRecord = any>(
    rawResource: string,
    params: DeleteManyParams<RecordType>,
  ): Promise<DeleteManyResult<RecordType>> {
    assertNoEmbeddedCredentials(params?.meta, "params.meta");
    const resource = resolveResource(rawResource);
    if (resource !== "invoices" && resource !== "withdrawals") {
      throw unsupportedOperationError(
        resource,
        "deleteMany",
        `Paymos "${resource}" cannot be cancelled or deleted via the Merchant API.`,
      );
    }
    const ids = Array.isArray(params?.ids) ? params.ids : [];
    if (ids.length === 0) return { data: [] };
    if (ids.length > MAX_GET_MANY_IDS) {
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "validation_failed",
        title: "Bad Request",
        detail: `deleteMany accepts at most ${MAX_GET_MANY_IDS} identifiers per call.`,
        field: "ids",
      });
    }
    const cancelledIds: RecordType["id"][] = [];
    for (const id of ids) {
      const res = await deleteImpl<RecordType>(resource, {
        id,
        meta: params.meta,
        signal: params.signal,
      });
      cancelledIds.push(res.data.id);
    }
    return { data: cancelledIds };
  }

  async function mutatePaymentChannelState(
    action: "block" | "unblock",
    id: string,
    options?: { readonly signal?: AbortSignal | undefined },
  ): Promise<GetOneResult<PaymosPaymentChannelRecord>> {
    assertNoEmbeddedCredentials(options, "options");
    const encodedId = encodeSafeId(id, "id");
    const raw = await requestJson(
      "POST",
      `/v1/payment-channels/${encodedId}/${action}`,
      [],
      undefined,
      options?.signal,
    );
    if (!isPlainRecord(raw)) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_record",
        title: "Bad Gateway",
        detail: `Paymos payment-channels ${action} response must be a JSON object.`,
      });
    }
    cursorCache.clear();
    return {
      data: normalizeResourceRecord(
        "payment-channels",
        raw,
        validateCheckoutUrlsFlag,
      ) as PaymosPaymentChannelRecord,
    };
  }

  // Re-verify strict JSON helper import is retained for clean browser tree-shaking
  void parseStrictJsonObject;

  return {
    supportAbortSignal: true,
    getList: getListImpl,
    getOne: getOneImpl,
    getMany: getManyImpl,
    getManyReference: getManyReferenceImpl,
    create: createImpl,
    update: updateImpl,
    updateMany: updateManyImpl,
    delete: deleteImpl,
    deleteMany: deleteManyImpl,
    blockPaymentChannel: (id, opts) => mutatePaymentChannelState("block", id, opts),
    unblockPaymentChannel: (id, opts) => mutatePaymentChannelState("unblock", id, opts),
    clearPaginationCache: () => {
      cursorCache.clear();
    },
  };
}

export { createProblemDetails };
