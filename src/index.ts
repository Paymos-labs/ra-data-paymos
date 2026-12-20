/**
 * Browser-safe default entrypoint for `@paymos/ra-data-provider`.
 *
 * Contains ZERO `node:*`, `Buffer`, or `process` imports so React-Admin apps
 * bundled with Vite, Webpack, esbuild, or Rollup work out of the box.
 *
 * For server-side HMAC-SHA256 signing, BFF proxy handling, and webhook
 * verification, import from `@paymos/ra-data-provider/server`.
 */

export * from "./catalog.js";
export * from "./problem-details.js";
export * from "./redactor.js";
export * from "./ra-types.js";
export {
  createPaymosDataProvider,
  isBrowserOrWorkerRuntime,
  normalizeProxyBaseUrl,
  type BrowserFetchLike,
  type PaymosDataProviderOptions,
} from "./data-provider.js";
