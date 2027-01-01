/**
 * Zero-dependency Node.js & Web Fetch BFF Proxy Handler for `@paymos/ra-data-provider/server`.
 *
 * Keeps Paymos API keys (`pk_*` / `rk_*`) and signing secrets (`sk_*`) strictly on the
 * server, signs every upstream call to `https://api.paymos.io` with canonical HMAC-SHA256,
 * enforces route-vs-role isolation, caps request and response payloads at 1 MiB, validates
 * JSON with RFC 8259 strict parsing, and emits RFC 9457 `ProblemDetails` error envelopes.
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  MAX_PAYLOAD_BYTES,
  PAYMOS_API_BASE_URL,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
} from "./catalog.js";
import {
  buildProblemDetailsHttpResponse,
  HARDENED_JSON_HEADERS,
  parseProblemDetails,
  parseStrictJsonObject,
  parseStrictJsonValue,
  type ProblemDetailsHttpResponse,
} from "./problem-details.js";
import type { PaymosResource } from "./ra-types.js";
import { containsControlChar, toAsciiLowerCase } from "./redactor.js";
import {
  assertSafeApiPath,
  canonicalizeQuery,
  normalizeApiBaseUrl,
  signPaymosRequest,
  validateApiKeyPair,
  type PaymosKeyEnvironment,
  type PaymosKeyScope,
} from "./signer.js";
import {
  hasMethodOverrideQueryParam,
  isIdentityContentEncoding,
  isJsonWebhookContentType,
  isValidHttpHeaderName,
  isValidTransferEncodingHeader,
  trimAsciiOws,
  type WebhookHeadersInput,
} from "./webhook.js";

export type ProxyFetchLike = (
  input: string,
  init?: RequestInit,
) => Promise<Response>;

export interface PaymosProxyCredentials {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly scope: PaymosKeyScope;
  readonly environment: PaymosKeyEnvironment;
}

export interface ProxyRequestInput {
  readonly method: string;
  readonly url: string;
  readonly headers: WebhookHeadersInput;
  readonly body?: string | Uint8Array | null | undefined;
}

export interface ProxyResponseOutput {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface PaymosProxyHandlerOptions {
  /**
   * Single Paymos API key (`pk_live_*`, `pk_test_*`, `rk_live_*`, or `rk_test_*`).
   * Automatically scoped to payment or payout routes. For a BFF serving both payment
   * and payout resources simultaneously, use `paymentKey`/`paymentSecret` together with
   * `payoutKey`/`payoutSecret`.
   */
  readonly apiKey?: string | undefined;
  /** Signing secret (`sk_live_*` or `sk_test_*`) paired with `apiKey`. */
  readonly apiSecret?: string | undefined;
  /** Optional dedicated Payment key (`pk_live_*` or `pk_test_*`) for invoices, channels, refunds. */
  readonly paymentKey?: string | undefined;
  /** Signing secret (`sk_live_*` or `sk_test_*`) paired with `paymentKey`. */
  readonly paymentSecret?: string | undefined;
  /** Optional dedicated Payout key (`rk_live_*` or `rk_test_*`) for balances and withdrawals. */
  readonly payoutKey?: string | undefined;
  /** Signing secret (`sk_live_*` or `sk_test_*`) paired with `payoutKey`. */
  readonly payoutSecret?: string | undefined;
  /** Upstream Paymos API origin (default & locked: `"https://api.paymos.io"`). */
  readonly baseUrl?: string | undefined;
  /**
   * Explicitly permits canonical loopback `http://127.0.0.1[:port]`,
   * `http://localhost[:port]`, or `http://[::1][:port]` ONLY for automated local tests.
   * Must be strict boolean `true`. Defaults to `false`.
   */
  readonly allowLoopbackHttp?: boolean | undefined;
  /**
   * Optional mount path prefix to strip from incoming proxy request URLs
   * (for example `"/api/paymos"` maps `/api/paymos/v1/invoices` -> `/v1/invoices`).
   */
  readonly basePath?: string | undefined;
  /** Optional allowlist restricting which Paymos resources the proxy exposes. */
  readonly allowedResources?: readonly PaymosResource[] | undefined;
  /** Whether `POST` mutations (create/cancel/block/unblock) are permitted (default: `false`). */
  readonly allowMutations?: boolean | undefined;
  /**
   * Explicitly permits `/v1/refunds` (and `/v1/sandbox/refunds/...`) routes.
   * Defaults to `false` (returns HTTP `403` `refunds_disabled` RFC 9457 Problem Details).
   */
  readonly allowRefunds?: boolean | undefined;
  /**
   * Explicitly permits payout routes (`/v1/balances`, `/v1/withdrawals`, and
   * `/v1/sandbox/withdrawals/...`).
   * Defaults to `false` (returns HTTP `403` `payouts_disabled` RFC 9457 Problem Details).
   */
  readonly allowPayouts?: boolean | undefined;
  /**
   * Explicitly permits `/v1/sandbox/...` simulation routes when test credentials are configured.
   * Defaults to `false`.
   */
  readonly allowSandboxSimulation?: boolean | undefined;
  /**
   * Mandatory merchant authentication/authorization hook invoked BEFORE proxying.
   * Must be a function; omitting it throws `RangeError` at construction time (fail-closed).
   * Return `false` (or resolve to `false` / throw) to fail closed with RFC 9457 `401 Unauthorized`.
   */
  readonly authenticate: (request: ProxyRequestInput) => boolean | Promise<boolean>;
  /** Maximum incoming request body bytes (default & cap: 1 MiB). */
  readonly maxRequestBytes?: number | undefined;
  /** Maximum upstream response body bytes (default & cap: 1 MiB). */
  readonly maxResponseBytes?: number | undefined;
  /** Upstream request timeout in milliseconds (default: 15000, range: 1000..60000). */
  readonly timeoutMs?: number | undefined;
  /** Optional Unix timestamp supplier in seconds (useful for deterministic testing). */
  readonly nowSeconds?: (() => number) | undefined;
  /** Optional custom Fetch implementation (defaults to global `fetch`). */
  readonly fetch?: ProxyFetchLike | undefined;
}

export interface PaymosProxyHandler {
  readonly baseUrl: string;
  readonly environment: PaymosKeyEnvironment;
  readonly hasPaymentCredentials: boolean;
  readonly hasPayoutCredentials: boolean;
  handleProxyRequest: (input: ProxyRequestInput) => Promise<ProxyResponseOutput>;
  handleWebRequest: (request: Request) => Promise<Response>;
  handleNodeRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
}

interface MatchedPaymosRoute {
  readonly resource: PaymosResource;
  readonly requiredScope: PaymosKeyScope;
  readonly allowedMethods: readonly ("GET" | "POST")[];
  readonly isSandboxSimulation: boolean;
  readonly allowEmptyPostBody: boolean;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 60_000;
const CONTENT_LENGTH_DIGITS_RE = /^(?:0|[1-9]\d{0,63})$/;
const METHOD_OVERRIDE_HEADERS: ReadonlySet<string> = new Set([
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
]);
const ALLOWED_PROXY_RESOURCES: ReadonlySet<string> = new Set([
  "invoices",
  "balances",
  "withdrawals",
  "payment-channels",
  "payment-channel-deposits",
  "refunds",
]);

const ROUTE_SPECS: readonly {
  readonly pattern: RegExp;
  readonly route: MatchedPaymosRoute;
}[] = Object.freeze([
  // Invoices (payment)
  {
    pattern: /^\/v1\/invoices$/,
    route: {
      resource: "invoices",
      requiredScope: "payment",
      allowedMethods: ["GET", "POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: /^\/v1\/invoices\/[^/]+$/,
    route: {
      resource: "invoices",
      requiredScope: "payment",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: /^\/v1\/invoices\/[^/]+\/cancel$/,
    route: {
      resource: "invoices",
      requiredScope: "payment",
      allowedMethods: ["POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: true,
    },
  },
  {
    pattern: /^\/v1\/invoices\/[^/]+\/confirm-payment$/,
    route: {
      resource: "invoices",
      requiredScope: "payment",
      allowedMethods: ["POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: /^\/v1\/sandbox\/invoices\/[^/]+\/simulate-payment$/,
    route: {
      resource: "invoices",
      requiredScope: "payment",
      allowedMethods: ["POST"],
      isSandboxSimulation: true,
      allowEmptyPostBody: false,
    },
  },
  // Payment channels (payment)
  {
    pattern: /^\/v1\/payment-channels$/,
    route: {
      resource: "payment-channels",
      requiredScope: "payment",
      allowedMethods: ["GET", "POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: /^\/v1\/payment-channels\/[^/]+$/,
    route: {
      resource: "payment-channels",
      requiredScope: "payment",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: /^\/v1\/payment-channels\/[^/]+\/(?:block|unblock)$/,
    route: {
      resource: "payment-channels",
      requiredScope: "payment",
      allowedMethods: ["POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: true,
    },
  },
  {
    pattern: /^\/v1\/sandbox\/payment-channels\/[^/]+\/simulate-deposit$/,
    route: {
      resource: "payment-channels",
      requiredScope: "payment",
      allowedMethods: ["POST"],
      isSandboxSimulation: true,
      allowEmptyPostBody: false,
    },
  },
  // Payment channel deposits (payment, read-only)
  {
    pattern: /^\/v1\/payment-channel-deposits$/,
    route: {
      resource: "payment-channel-deposits",
      requiredScope: "payment",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: /^\/v1\/payment-channel-deposits\/[^/]+$/,
    route: {
      resource: "payment-channel-deposits",
      requiredScope: "payment",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  // Refunds (payment)
  {
    pattern: /^\/v1\/refunds$/,
    route: {
      resource: "refunds",
      requiredScope: "payment",
      allowedMethods: ["GET", "POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: /^\/v1\/refunds\/[^/]+$/,
    route: {
      resource: "refunds",
      requiredScope: "payment",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: /^\/v1\/sandbox\/refunds\/[^/]+\/simulate$/,
    route: {
      resource: "refunds",
      requiredScope: "payment",
      allowedMethods: ["POST"],
      isSandboxSimulation: true,
      allowEmptyPostBody: false,
    },
  },
  // Balances (payout, read-only)
  {
    pattern: /^\/v1\/balances$/,
    route: {
      resource: "balances",
      requiredScope: "payout",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  // Withdrawals (payout)
  {
    pattern: /^\/v1\/withdrawals$/,
    route: {
      resource: "withdrawals",
      requiredScope: "payout",
      allowedMethods: ["GET", "POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: /^\/v1\/withdrawals\/[^/]+$/,
    route: {
      resource: "withdrawals",
      requiredScope: "payout",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: /^\/v1\/withdrawals\/[^/]+\/cancel$/,
    route: {
      resource: "withdrawals",
      requiredScope: "payout",
      allowedMethods: ["POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: true,
    },
  },
  {
    pattern: /^\/v1\/sandbox\/withdrawals\/[^/]+\/simulate-completion$/,
    route: {
      resource: "withdrawals",
      requiredScope: "payout",
      allowedMethods: ["POST"],
      isSandboxSimulation: true,
      allowEmptyPostBody: false,
    },
  },
]);

function toProblemOutput(problemRes: ProblemDetailsHttpResponse): ProxyResponseOutput {
  return Object.freeze({
    status: problemRes.status,
    headers: problemRes.headers,
    body: problemRes.body,
  });
}

function normalizeBasePath(rawBasePath: string | undefined): string {
  if (rawBasePath === undefined || rawBasePath === "" || rawBasePath === "/") return "";
  if (
    typeof rawBasePath !== "string" ||
    !rawBasePath.startsWith("/") ||
    rawBasePath.includes("?") ||
    rawBasePath.includes("#") ||
    rawBasePath.includes("..") ||
    rawBasePath.includes("//") ||
    containsControlChar(rawBasePath)
  ) {
    throw new RangeError('basePath must be a clean path prefix starting with "/" (e.g. "/api/paymos").');
  }
  let out = rawBasePath;
  while (out.length > 0 && out.endsWith("/")) {
    out = out.slice(0, -1);
  }
  return out;
}

function resolveConfiguredCredentials(options: PaymosProxyHandlerOptions): {
  readonly payment: PaymosProxyCredentials | null;
  readonly payout: PaymosProxyCredentials | null;
  readonly environment: PaymosKeyEnvironment;
  readonly redactionSecrets: readonly string[];
} {
  let payment: PaymosProxyCredentials | null = null;
  let payout: PaymosProxyCredentials | null = null;

  if (options.apiKey !== undefined || options.apiSecret !== undefined) {
    if (typeof options.apiKey !== "string" || typeof options.apiSecret !== "string") {
      throw new RangeError("Both apiKey and apiSecret are required when using single-key configuration.");
    }
    const pair = validateApiKeyPair(options.apiKey, options.apiSecret);
    const cred: PaymosProxyCredentials = Object.freeze({
      apiKey: options.apiKey,
      apiSecret: options.apiSecret,
      scope: pair.scope,
      environment: pair.environment,
    });
    if (pair.scope === "payment") payment = cred;
    else payout = cred;
  }

  if (options.paymentKey !== undefined || options.paymentSecret !== undefined) {
    if (typeof options.paymentKey !== "string" || typeof options.paymentSecret !== "string") {
      throw new RangeError("Both paymentKey and paymentSecret must be provided together.");
    }
    const pair = validateApiKeyPair(options.paymentKey, options.paymentSecret);
    if (pair.scope !== "payment") {
      throw new RangeError("paymentKey must use a Payment key prefix (pk_live_* or pk_test_*).");
    }
    payment = Object.freeze({
      apiKey: options.paymentKey,
      apiSecret: options.paymentSecret,
      scope: "payment",
      environment: pair.environment,
    });
  }

  if (options.payoutKey !== undefined || options.payoutSecret !== undefined) {
    if (typeof options.payoutKey !== "string" || typeof options.payoutSecret !== "string") {
      throw new RangeError("Both payoutKey and payoutSecret must be provided together.");
    }
    const pair = validateApiKeyPair(options.payoutKey, options.payoutSecret);
    if (pair.scope !== "payout") {
      throw new RangeError("payoutKey must use a Payout key prefix (rk_live_* or rk_test_*).");
    }
    payout = Object.freeze({
      apiKey: options.payoutKey,
      apiSecret: options.payoutSecret,
      scope: "payout",
      environment: pair.environment,
    });
  }

  if (payment === null && payout === null) {
    throw new RangeError(
      "createPaymosProxyHandler requires at least one Paymos API key pair (apiKey/apiSecret, paymentKey/paymentSecret, or payoutKey/payoutSecret).",
    );
  }

  if (payment !== null && payout !== null && payment.environment !== payout.environment) {
    throw new RangeError(
      "paymentKey and payoutKey must target the same Paymos environment (both live or both test).",
    );
  }

  const environment = (payment ?? payout)!.environment;
  const redactionSecrets: string[] = [];
  if (payment !== null) {
    redactionSecrets.push(payment.apiKey, payment.apiSecret);
  }
  if (payout !== null) {
    redactionSecrets.push(payout.apiKey, payout.apiSecret);
  }

  return { payment, payout, environment, redactionSecrets };
}

function extractHeaderEntries(
  headers: WebhookHeadersInput,
): { readonly ok: true; readonly entries: readonly (readonly [string, string])[] } | { readonly ok: false } {
  if (headers === null || typeof headers !== "object") {
    return { ok: false };
  }
  const entries: [string, string][] = [];
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((v, k) => {
      entries.push([k, v]);
    });
  } else if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" || typeof pair[1] !== "string") {
        return { ok: false };
      }
      entries.push([pair[0], pair[1]]);
    }
  } else {
    const rec = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
    for (const k of Object.keys(rec)) {
      const val = rec[k];
      if (val === undefined) continue;
      if (Array.isArray(val)) {
        for (const item of val) {
          if (typeof item !== "string") return { ok: false };
          entries.push([k, item]);
        }
      } else if (typeof val === "string") {
        entries.push([k, val]);
      } else {
        return { ok: false };
      }
    }
  }
  return { ok: true, entries };
}

function hasForbiddenHeaderChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (c <= 0x08 || (c >= 0x0a && c <= 0x1f) || c >= 0x7f) return true;
  }
  return false;
}

const PRINTABLE_ASCII_URL_RE = /^[\x21-\x7e]+$/;

function hasRawPathAnomaly(rawPath: string): boolean {
  if (rawPath.includes("\\") || rawPath.includes("//") || rawPath.includes(";")) {
    return true;
  }
  for (const seg of rawPath.split("/")) {
    if (seg === "." || seg === "..") return true;
  }
  return false;
}

function parseIncomingTarget(
  rawUrl: string,
  basePath: string,
): { readonly path: string; readonly rawQuery: string } | null {
  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > 4_096 ||
    !PRINTABLE_ASCII_URL_RE.test(rawUrl) ||
    rawUrl.includes("#") ||
    rawUrl.includes("\\")
  ) {
    return null;
  }

  let rawPath: string;
  let rawQuery: string;

  const lowerUrl = toAsciiLowerCase(rawUrl);
  if (lowerUrl.startsWith("http://") || lowerUrl.startsWith("https://")) {
    const schemeEnd = rawUrl.indexOf("://") + 3;
    const slashIdx = rawUrl.indexOf("/", schemeEnd);
    const qIdx = rawUrl.indexOf("?", schemeEnd);
    if (slashIdx === -1 || (qIdx !== -1 && qIdx < slashIdx)) {
      rawPath = "/";
      rawQuery = qIdx !== -1 ? rawUrl.slice(qIdx) : "";
    } else {
      rawPath = qIdx !== -1 ? rawUrl.slice(slashIdx, qIdx) : rawUrl.slice(slashIdx);
      rawQuery = qIdx !== -1 ? rawUrl.slice(qIdx) : "";
    }

    if (!rawPath.startsWith("/") || hasRawPathAnomaly(rawPath)) {
      return null;
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return null;
    }
    if (parsed.pathname !== rawPath || parsed.hash !== "") {
      return null;
    }
  } else {
    if (!rawUrl.startsWith("/") || rawUrl.startsWith("//")) {
      return null;
    }
    const qIdx = rawUrl.indexOf("?");
    rawPath = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    rawQuery = qIdx >= 0 ? rawUrl.slice(qIdx) : "";

    if (hasRawPathAnomaly(rawPath)) {
      return null;
    }
  }

  // Validate full rawPath BEFORE basePath stripping (rejects encoded traversal like /other/%2e%2e/api/paymos/...)
  try {
    assertSafeApiPath(rawPath);
  } catch {
    return null;
  }

  if (basePath.length > 0) {
    if (rawPath === basePath) {
      rawPath = "/";
    } else if (rawPath.startsWith(`${basePath}/`)) {
      rawPath = rawPath.slice(basePath.length);
    } else {
      return null;
    }
  }

  // Strip a single trailing slash for collection endpoints (e.g. /v1/invoices/ -> /v1/invoices)
  if (rawPath.length > 1 && rawPath.endsWith("/") && !rawPath.endsWith("//")) {
    rawPath = rawPath.slice(0, -1);
  }

  return { path: rawPath, rawQuery };
}

function matchPaymosRoute(safePath: string): MatchedPaymosRoute | null {
  for (const spec of ROUTE_SPECS) {
    if (spec.pattern.test(safePath)) {
      return spec.route;
    }
  }
  return null;
}

function bodyToBuffer(body: string | Uint8Array | null | undefined): Buffer {
  if (body === undefined || body === null) return Buffer.alloc(0);
  if (typeof body === "string") return Buffer.from(body, "utf8");
  if (Buffer.isBuffer(body)) return body;
  return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
}

type BoundedReadResult =
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" | "timeout" };

async function readBoundedUpstreamResponse(
  response: Response,
  maxBytes: number,
): Promise<BoundedReadResult> {
  try {
    const cl = response.headers?.get("content-length");
    if (cl !== null && cl !== undefined && CONTENT_LENGTH_DIGITS_RE.test(trimAsciiOws(cl))) {
      const declared = Number(trimAsciiOws(cl));
      if (Number.isSafeInteger(declared) && declared > maxBytes) {
        if (response.body && typeof response.body.cancel === "function") {
          await response.body.cancel().catch(() => {});
        }
        return { ok: false, reason: "payload_too_large" };
      }
    }

    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const next = await reader.read();
          if (next.done) break;
          const val = next.value;
          if (!(val instanceof Uint8Array)) continue;
          total += val.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            return { ok: false, reason: "payload_too_large" };
          }
          chunks.push(val);
        }
      } finally {
        reader.releaseLock();
      }
      return { ok: true, bytes: Buffer.concat(chunks, total) };
    }

    const ab = await response.arrayBuffer();
    if (ab.byteLength > maxBytes) return { ok: false, reason: "payload_too_large" };
    return { ok: true, bytes: Buffer.from(ab) };
  } catch {
    return { ok: false, reason: "stream_error" };
  }
}

async function readNodeRequestBody(
  req: IncomingMessage,
  maxBytes: number,
  timeoutMs: number,
): Promise<BoundedReadResult> {
  if (req.destroyed) {
    return { ok: false, reason: "stream_error" };
  }
  if (req.readableEnded) {
    return { ok: true, bytes: Buffer.alloc(0) };
  }

  const rawCl = req.headers["content-length"];
  if (typeof rawCl === "string" && CONTENT_LENGTH_DIGITS_RE.test(trimAsciiOws(rawCl))) {
    const declared = Number(trimAsciiOws(rawCl));
    if (!Number.isSafeInteger(declared) || declared > maxBytes) {
      return { ok: false, reason: "payload_too_large" };
    }
  }

  return new Promise((resolvePromise) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    let ended = false;

    const cleanup = (): void => {
      clearTimeout(timer);
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("aborted", onAborted);
      req.removeListener("close", onClose);
    };

    const finish = (res: BoundedReadResult): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(res);
    };

    const onData = (chunk: Buffer | string): void => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      total += buf.byteLength;
      if (total > maxBytes) {
        req.pause();
        finish({ ok: false, reason: "payload_too_large" });
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      ended = true;
      finish({ ok: true, bytes: Buffer.concat(chunks, total) });
    };

    const onError = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onAborted = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onClose = (): void => {
      if (!ended && !req.complete) {
        finish({ ok: false, reason: "stream_error" });
      }
    };

    const timer = setTimeout(() => {
      req.pause();
      finish({ ok: false, reason: "timeout" });
    }, timeoutMs);
    if (typeof timer.unref === "function") {
      timer.unref();
    }

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });
}

/**
 * Creates a server-side Paymos BFF proxy handler for React-Admin (`handleWebRequest`,
 * `handleNodeRequest`, and framework-agnostic `handleProxyRequest`).
 */
export function createPaymosProxyHandler(options: PaymosProxyHandlerOptions): PaymosProxyHandler {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("createPaymosProxyHandler options must be an object.");
  }

  const creds = resolveConfiguredCredentials(options);
  if (typeof options.authenticate !== "function") {
    throw new RangeError(
      "createPaymosProxyHandler requires an options.authenticate function to authorize incoming admin requests (fail-closed).",
    );
  }
  const upstreamBaseUrl = normalizeApiBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
    allowLoopbackHttp: options.allowLoopbackHttp,
  });
  const basePath = normalizeBasePath(options.basePath);
  if (options.allowMutations !== undefined && typeof options.allowMutations !== "boolean") {
    throw new RangeError("allowMutations must be a strict boolean.");
  }
  if (options.allowRefunds !== undefined && typeof options.allowRefunds !== "boolean") {
    throw new RangeError("allowRefunds must be a strict boolean.");
  }
  if (options.allowPayouts !== undefined && typeof options.allowPayouts !== "boolean") {
    throw new RangeError("allowPayouts must be a strict boolean.");
  }
  if (
    options.allowSandboxSimulation !== undefined &&
    typeof options.allowSandboxSimulation !== "boolean"
  ) {
    throw new RangeError("allowSandboxSimulation must be a strict boolean.");
  }
  const allowMutations = options.allowMutations === true;
  const allowRefunds = options.allowRefunds === true;
  const allowPayouts = options.allowPayouts === true;
  const allowSandboxSimulation = options.allowSandboxSimulation === true;

  let allowedResourcesSet: ReadonlySet<PaymosResource> | null = null;
  if (options.allowedResources !== undefined) {
    if (!Array.isArray(options.allowedResources) || options.allowedResources.length === 0) {
      throw new RangeError("allowedResources must be a non-empty array of valid Paymos resources.");
    }
    const set = new Set<PaymosResource>();
    for (const r of options.allowedResources) {
      if (typeof r !== "string" || !ALLOWED_PROXY_RESOURCES.has(r)) {
        throw new RangeError(`Unknown resource "${String(r)}" in allowedResources.`);
      }
      set.add(r as PaymosResource);
    }
    allowedResourcesSet = set;
  }

  const maxRequestBytes = options.maxRequestBytes ?? MAX_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(maxRequestBytes) || maxRequestBytes < 1 || maxRequestBytes > MAX_PAYLOAD_BYTES) {
    throw new RangeError(`maxRequestBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }

  const maxResponseBytes = options.maxResponseBytes ?? MAX_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1 || maxResponseBytes > MAX_PAYLOAD_BYTES) {
    throw new RangeError(`maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
    throw new RangeError(`timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`);
  }

  const fetchFn: ProxyFetchLike | undefined =
    options.fetch ?? (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
  if (!fetchFn) {
    throw new RangeError("No global fetch implementation available; provide options.fetch.");
  }

  const authenticate = options.authenticate;
  const nowSecondsFn = options.nowSeconds;

  async function handleProxyRequest(input: ProxyRequestInput): Promise<ProxyResponseOutput> {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_request",
          title: "Bad Request",
          detail: "Proxy request input must be a plain object.",
        }),
      );
    }

    // 1. Mandatory merchant session / RBAC authentication gate (fail-closed)
    let authorized = false;
    if (typeof authenticate === "function") {
      try {
        authorized = (await authenticate(input)) === true;
      } catch {
        authorized = false;
      }
    }
    if (!authorized) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 401,
          code: "unauthorized",
          title: "Unauthorized",
          detail: "Authentication is required to access the Paymos admin proxy.",
        }),
      );
    }

    // 2. Method whitelist (strictly case-sensitive GET / POST) & override guards
    if (input.method !== "GET" && input.method !== "POST") {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "Paymos proxy supports HTTP GET and POST requests only.",
          extraHeaders: { Allow: allowMutations ? "GET, POST" : "GET" },
        }),
      );
    }

    const headerResult = extractHeaderEntries(input.headers);
    if (!headerResult.ok) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "malformed_header",
          title: "Bad Request",
          detail: "Incoming HTTP headers are invalid.",
        }),
      );
    }

    const contentEncodings: string[] = [];
    const contentTypes: string[] = [];
    const contentLengths: string[] = [];
    const transferEncodings: string[] = [];

    for (const [name, value] of headerResult.entries) {
      if (!isValidHttpHeaderName(name)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_header_name",
            title: "Bad Request",
            detail: "HTTP header name violates RFC 9110 token syntax.",
          }),
        );
      }
      if (hasForbiddenHeaderChar(value)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "malformed_header",
            title: "Bad Request",
            detail: "HTTP header value contains disallowed characters.",
          }),
        );
      }
      const lower = toAsciiLowerCase(name);
      if (METHOD_OVERRIDE_HEADERS.has(lower)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 405,
            code: "method_not_allowed",
            title: "Method Not Allowed",
            detail: "HTTP method override headers are not permitted.",
            extraHeaders: { Allow: allowMutations ? "GET, POST" : "GET" },
          }),
        );
      }
      if (lower === "content-encoding") contentEncodings.push(value);
      else if (lower === "content-type") contentTypes.push(value);
      else if (lower === "content-length") contentLengths.push(value);
      else if (lower === "transfer-encoding") transferEncodings.push(value);
    }

    // 3. Target URL, basePath stripping, multi-pass path safety, and route matching
    const target = parseIncomingTarget(input.url, basePath);
    if (target === null) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 404,
          code: "route_not_found",
          title: "Not Found",
          detail: "Requested path is not a valid Paymos proxy route.",
        }),
      );
    }

    if (hasMethodOverrideQueryParam(input.url)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "HTTP method override query parameters are not permitted.",
          extraHeaders: { Allow: allowMutations ? "GET, POST" : "GET" },
        }),
      );
    }

    let safePath: string;
    try {
      safePath = assertSafeApiPath(target.path);
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_path",
          title: "Bad Request",
          detail: "Request path failed Paymos canonical path validation.",
        }),
      );
    }

    const matchedRoute = matchPaymosRoute(safePath);
    if (matchedRoute === null) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 404,
          code: "route_not_found",
          title: "Not Found",
          detail: "Requested Paymos Merchant API route is not exposed by this proxy.",
        }),
      );
    }

    if (matchedRoute.isSandboxSimulation) {
      if (!allowSandboxSimulation || creds.environment !== "test") {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 403,
            code: "sandbox_simulation_disabled",
            title: "Forbidden",
            detail: "Sandbox simulation routes require test credentials and allowSandboxSimulation: true.",
          }),
        );
      }
    }

    if (allowedResourcesSet !== null && !allowedResourcesSet.has(matchedRoute.resource)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 403,
          code: "resource_not_allowed",
          title: "Forbidden",
          detail: `Paymos resource "${matchedRoute.resource}" is disabled in this proxy.`,
        }),
      );
    }

    if (!matchedRoute.allowedMethods.includes(input.method)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: `HTTP ${input.method} is not allowed on this Paymos route.`,
          extraHeaders: { Allow: matchedRoute.allowedMethods.join(", ") },
        }),
      );
    }

    if (input.method === "POST" && !allowMutations) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "mutations_disabled",
          title: "Method Not Allowed",
          detail: "This Paymos proxy is configured in read-only mode.",
          extraHeaders: { Allow: "GET" },
        }),
      );
    }

    if (matchedRoute.resource === "refunds" && !allowRefunds) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 403,
          code: "refunds_disabled",
          title: "Forbidden",
          detail: "Refund routes are disabled on this Paymos proxy (set allowRefunds: true to enable).",
        }),
      );
    }

    if (
      (matchedRoute.resource === "balances" || matchedRoute.resource === "withdrawals") &&
      !allowPayouts
    ) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 403,
          code: "payouts_disabled",
          title: "Forbidden",
          detail:
            "Payout routes (balances and withdrawals) are disabled on this Paymos proxy (set allowPayouts: true to enable).",
        }),
      );
    }

    // 4. Strict route-vs-role credential isolation BEFORE body parsing or upstream calls
    const selectedCred =
      matchedRoute.requiredScope === "payout" ? creds.payout : creds.payment;
    if (selectedCred === null) {
      const code =
        matchedRoute.requiredScope === "payout" ? "payout_key_required" : "payment_key_required";
      const detail =
        matchedRoute.requiredScope === "payout"
          ? "Balances and withdrawals require a Payout (rk_*) API key on the server proxy."
          : "Invoices, payment channels, and refunds require a Payment (pk_*) API key on the server proxy.";
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 403,
          code,
          title: "Forbidden",
          detail,
        }),
      );
    }

    // 5. Payload cap (413), Content-Encoding (415), framing checks (400), Content-Type (415)
    const bodyBuf = bodyToBuffer(input.body);
    if (bodyBuf.byteLength > maxRequestBytes) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
        }),
      );
    }

    if (contentEncodings.length > 0 && !isIdentityContentEncoding(contentEncodings)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 415,
          code: "unsupported_content_encoding",
          title: "Unsupported Media Type",
          detail: "Non-identity Content-Encoding is not supported.",
        }),
      );
    }

    if (contentLengths.length > 0 && transferEncodings.length > 0) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "conflicting_framing_headers",
          title: "Bad Request",
          detail: "Content-Length and Transfer-Encoding headers must not coexist.",
        }),
      );
    }

    if (transferEncodings.length > 0) {
      if (input.method === "GET" || !isValidTransferEncodingHeader(transferEncodings)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_transfer_encoding",
            title: "Bad Request",
            detail:
              input.method === "GET"
                ? "Transfer-Encoding header is not permitted on GET requests."
                : "Unsupported or malformed Transfer-Encoding header.",
          }),
        );
      }
    }

    if (contentLengths.length > 1) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_content_length",
          title: "Bad Request",
          detail: "Duplicate Content-Length headers are forbidden.",
        }),
      );
    }

    if (contentLengths.length === 1) {
      const clStr = trimAsciiOws(contentLengths[0]!);
      if (!CONTENT_LENGTH_DIGITS_RE.test(clStr)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_content_length",
            title: "Bad Request",
            detail: "Invalid Content-Length header.",
          }),
        );
      }
      const declared = Number(clStr);
      if (!Number.isSafeInteger(declared) || declared > maxRequestBytes) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 413,
            code: "payload_too_large",
            title: "Payload Too Large",
            detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
          }),
        );
      }
      if (declared !== bodyBuf.byteLength) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "content_length_mismatch",
            title: "Bad Request",
            detail: "Request body byte length does not match Content-Length header.",
          }),
        );
      }
    }

    if (input.method === "GET" && bodyBuf.byteLength > 0) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "unexpected_request_body",
          title: "Bad Request",
          detail: "GET requests must not include a request body.",
        }),
      );
    }

    let normalizedQuery: string;
    try {
      normalizedQuery = canonicalizeQuery(target.rawQuery);
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_query_string",
          title: "Bad Request",
          detail: "Query string failed canonical Paymos validation.",
        }),
      );
    }

    let outboundBody: Buffer | undefined;
    if (input.method === "POST") {
      if (bodyBuf.byteLength === 0) {
        if (!matchedRoute.allowEmptyPostBody) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_json",
              title: "Bad Request",
              detail: "POST request requires a JSON object body.",
            }),
          );
        }
      } else {
        if (contentTypes.length !== 1 || !isJsonWebhookContentType(contentTypes[0])) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 415,
              code: "unsupported_media_type",
              title: "Unsupported Media Type",
              detail: "POST requests with a body must send Content-Type: application/json.",
            }),
          );
        }
        const parsedBody = parseStrictJsonObject(bodyBuf, maxRequestBytes);
        if (!parsedBody.ok) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: parsedBody.reason,
              title: "Bad Request",
              detail: parsedBody.message,
            }),
          );
        }
        outboundBody = bodyBuf;
      }
    }

    // 6. Sign canonical Paymos HMAC-SHA256 request
    const signed = signPaymosRequest({
      apiKey: selectedCred.apiKey,
      apiSecret: selectedCred.apiSecret,
      timestamp: nowSecondsFn ? nowSecondsFn() : undefined,
      method: input.method,
      path: safePath,
      query: normalizedQuery,
      body: outboundBody,
    });

    const upstreamUrl = `${upstreamBaseUrl}${signed.path}${signed.query}`;
    const upstreamHeaders: Record<string, string> = {
      Authorization: signed.headers.Authorization,
      [PAYMOS_REQUEST_TIMESTAMP_HEADER]: signed.headers[PAYMOS_REQUEST_TIMESTAMP_HEADER],
      Accept: "application/json, application/problem+json",
      "User-Agent": PAYMOS_USER_AGENT,
    };
    if (outboundBody !== undefined) {
      upstreamHeaders["Content-Type"] = "application/json; charset=utf-8";
    }

    // 7. Execute upstream call with manual redirects & timeout
    let upstreamRes: Response;
    try {
      const fetchInit: RequestInit = {
        method: signed.method,
        headers: upstreamHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
        ...(outboundBody !== undefined ? { body: new Uint8Array(outboundBody) } : {}),
      };
      upstreamRes = await fetchFn!(upstreamUrl, fetchInit);
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 502,
          code: "upstream_unreachable",
          title: "Bad Gateway",
          detail: "Upstream Paymos API request failed or timed out.",
        }),
      );
    }

    if (upstreamRes.status >= 300 && upstreamRes.status <= 399) {
      if (upstreamRes.body && typeof upstreamRes.body.cancel === "function") {
        await upstreamRes.body.cancel().catch(() => {});
      }
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 502,
          code: "upstream_redirect_forbidden",
          title: "Bad Gateway",
          detail: "Upstream Paymos API returned an unexpected HTTP redirect.",
        }),
      );
    }

    const bounded = await readBoundedUpstreamResponse(upstreamRes, maxResponseBytes);
    if (!bounded.ok) {
      if (bounded.reason === "payload_too_large") {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 502,
            code: "response_too_large",
            title: "Bad Gateway",
            detail: `Upstream Paymos response exceeded maximum allowed size (${maxResponseBytes} bytes).`,
          }),
        );
      }
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 502,
          code: "upstream_unreachable",
          title: "Bad Gateway",
          detail: "Upstream Paymos response stream failed unexpectedly.",
        }),
      );
    }

    if (upstreamRes.status >= 200 && upstreamRes.status <= 299) {
      const strictParsed = parseStrictJsonValue(bounded.bytes, maxResponseBytes);
      if (!strictParsed.ok) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 502,
            code: "invalid_upstream_json",
            title: "Bad Gateway",
            detail: "Upstream Paymos API returned invalid JSON.",
          }),
        );
      }
      return Object.freeze({
        status: upstreamRes.status,
        headers: HARDENED_JSON_HEADERS,
        body: strictParsed.jsonText,
      });
    }

    // 8. Map upstream error to sanitized RFC 9457 ProblemDetails preserving wire HTTP status
    const safeStatus =
      upstreamRes.status >= 400 && upstreamRes.status <= 599 ? upstreamRes.status : 502;
    const upstreamProblem = parseProblemDetails(bounded.bytes, creds.redactionSecrets, {
      maxBytes: maxResponseBytes,
    });
    if (upstreamProblem !== null) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: safeStatus,
          code: upstreamProblem.code ?? "upstream_error",
          title: upstreamProblem.title,
          detail: upstreamProblem.detail,
          type: upstreamProblem.type,
          field: upstreamProblem.field,
          errors: upstreamProblem.errors,
          instance: upstreamProblem.instance,
          traceId: upstreamProblem.trace_id,
          secrets: creds.redactionSecrets,
        }),
      );
    }

    return toProblemOutput(
      buildProblemDetailsHttpResponse({
        status: safeStatus,
        code: "upstream_error",
        title: safeStatus >= 500 ? "Bad Gateway" : "Upstream Request Failed",
        detail: `Upstream Paymos API returned HTTP ${safeStatus}.`,
        secrets: creds.redactionSecrets,
      }),
    );
  }

  function preflightFramingBeforeBody(
    method: string,
    url: string,
    headers: WebhookHeadersInput,
  ): ProxyResponseOutput | null {
    if (method !== "GET" && method !== "POST") {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "Paymos proxy supports HTTP GET and POST requests only.",
          extraHeaders: { Allow: allowMutations ? "GET, POST" : "GET" },
        }),
      );
    }
    if (method === "POST" && !allowMutations) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "mutations_disabled",
          title: "Method Not Allowed",
          detail: "This Paymos proxy is configured in read-only mode.",
          extraHeaders: { Allow: "GET" },
        }),
      );
    }
    if (hasMethodOverrideQueryParam(url)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "HTTP method override query parameters are not permitted.",
          extraHeaders: { Allow: allowMutations ? "GET, POST" : "GET" },
        }),
      );
    }

    const extracted = extractHeaderEntries(headers);
    if (!extracted.ok) return null;

    const ceValues: string[] = [];
    const clValues: string[] = [];
    const teValues: string[] = [];
    for (const [name, value] of extracted.entries) {
      const lower = toAsciiLowerCase(name);
      if (METHOD_OVERRIDE_HEADERS.has(lower)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 405,
            code: "method_not_allowed",
            title: "Method Not Allowed",
            detail: "HTTP method override headers are not permitted.",
            extraHeaders: { Allow: allowMutations ? "GET, POST" : "GET" },
          }),
        );
      }
      if (lower === "content-encoding") ceValues.push(value);
      else if (lower === "content-length") clValues.push(value);
      else if (lower === "transfer-encoding") teValues.push(value);
    }

    if (teValues.length > 0 && clValues.length > 0) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "conflicting_framing_headers",
          title: "Bad Request",
          detail: "Content-Length and Transfer-Encoding headers must not coexist.",
        }),
      );
    }
    if (teValues.length > 0) {
      if (method === "GET" || !isValidTransferEncodingHeader(teValues)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_transfer_encoding",
            title: "Bad Request",
            detail: "Invalid or unsupported Transfer-Encoding header.",
          }),
        );
      }
    }
    if (clValues.length > 1) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_content_length",
          title: "Bad Request",
          detail: "Duplicate Content-Length headers are not permitted.",
        }),
      );
    }
    if (clValues.length === 1) {
      const clStr = trimAsciiOws(clValues[0]!);
      if (!CONTENT_LENGTH_DIGITS_RE.test(clStr)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_content_length",
            title: "Bad Request",
            detail: "Invalid Content-Length header.",
          }),
        );
      }
      const declared = Number(clStr);
      if (!Number.isSafeInteger(declared) || declared > maxRequestBytes) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 413,
            code: "payload_too_large",
            title: "Payload Too Large",
            detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
          }),
        );
      }
    }

    if (ceValues.length > 0 && !isIdentityContentEncoding(ceValues)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 415,
          code: "unsupported_content_encoding",
          title: "Unsupported Media Type",
          detail: "Non-identity Content-Encoding is not supported.",
        }),
      );
    }

    return null;
  }

  async function handleWebRequest(request: Request): Promise<Response> {
    const preflight = preflightFramingBeforeBody(request.method, request.url, request.headers);
    if (preflight !== null) {
      return new Response(preflight.body, {
        status: preflight.status,
        headers: preflight.headers,
      });
    }

    let bodyBytes: Uint8Array | undefined;
    if (request.method === "POST") {
      const bounded = await readBoundedUpstreamResponse(
        request as unknown as Response,
        maxRequestBytes,
      );
      if (!bounded.ok) {
        const problem = buildProblemDetailsHttpResponse(
          bounded.reason === "payload_too_large"
            ? {
                status: 413,
                code: "payload_too_large",
                title: "Payload Too Large",
                detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
              }
            : {
                status: 400,
                code: "invalid_body",
                title: "Bad Request",
                detail: "Unable to read request body stream.",
              },
        );
        return new Response(problem.body, {
          status: problem.status,
          headers: problem.headers,
        });
      }
      if (bounded.bytes.byteLength > 0) {
        bodyBytes = bounded.bytes;
      }
    }

    const out = await handleProxyRequest({
      method: request.method,
      url: request.url,
      headers: request.headers,
      body: bodyBytes,
    });
    return new Response(out.body, {
      status: out.status,
      headers: out.headers,
    });
  }

  async function handleNodeRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = req.method ?? "GET";
    const url = req.url ?? "/";

    const preflight = preflightFramingBeforeBody(method, url, req.headers);
    if (preflight !== null) {
      if (!res.writableEnded && !res.destroyed) {
        res.writeHead(preflight.status, preflight.headers);
        res.end(preflight.body);
      }
      return;
    }

    let bodyBytes: Buffer | undefined;
    if (method === "POST") {
      const readRes = await readNodeRequestBody(req, maxRequestBytes, timeoutMs);
      if (!readRes.ok) {
        if (!res.writableEnded && !res.destroyed) {
          const problem = buildProblemDetailsHttpResponse(
            readRes.reason === "payload_too_large"
              ? {
                  status: 413,
                  code: "payload_too_large",
                  title: "Payload Too Large",
                  detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
                }
              : readRes.reason === "timeout"
                ? {
                    status: 408,
                    code: "request_timeout",
                    title: "Request Timeout",
                    detail: "Timed out while reading request body stream.",
                  }
                : {
                    status: 400,
                    code: "invalid_body",
                    title: "Bad Request",
                    detail: "Unable to read request body stream.",
                  },
          );
          res.writeHead(problem.status, problem.headers);
          res.end(problem.body);
        }
        return;
      }
      if (readRes.bytes.byteLength > 0) {
        bodyBytes = readRes.bytes;
      }
    }

    const out = await handleProxyRequest({
      method,
      url,
      headers: req.headers,
      body: bodyBytes,
    });
    if (!res.writableEnded && !res.destroyed) {
      res.writeHead(out.status, out.headers);
      res.end(out.body);
    }
  }

  return Object.freeze({
    baseUrl: upstreamBaseUrl,
    environment: creds.environment,
    hasPaymentCredentials: creds.payment !== null,
    hasPayoutCredentials: creds.payout !== null,
    handleProxyRequest,
    handleWebRequest,
    handleNodeRequest,
  });
}
