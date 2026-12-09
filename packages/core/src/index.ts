// ═══════════════════════════════════════════════════════════════════
// @stealthmark/core — Public API
// Agent detection, agent manifest generation and usage metering
// ═══════════════════════════════════════════════════════════════════

export { createStealthMark } from './create.js';
export { detectAgent } from './detect-agent.js';
export { generateManifest, serializeManifest } from './manifest.js';
export { createUsageReporter, resolveAgentIdentifier } from './usage-reporter.js';
export type { UsageReporter } from './usage-reporter.js';
export { discoverCapabilities } from './auto-discovery.js';
export {
  normalizeHost,
  resolveRequestHost,
  normalizeClientAddress,
  resolveClientAddress,
  buildEventMetadata,
  MAX_HOST_LENGTH,
} from './request-context.js';
export {
  SAFE_OUTBOUND_ACCEPT_ENCODING,
  BROTLI_BLOCK_STATUS,
  BROTLI_BLOCK_CODE,
  BROTLI_BLOCK_BODY,
  hasUnsupportedBrotliEncoding,
} from './encoding-guard.js';
export {
  canonicalizePathname,
  normalizeRequestPath,
  normalizeAllowedHosts,
  isNonCanonicalIpHost,
  isLoopbackHost,
  isHostOrOriginAnomalous,
} from './request-guard.js';
export type { NormalizedRequestPathResult, NormalizedAllowedHost } from './request-guard.js';

export type { RouteDiscoveryOptions } from './auto-discovery.js';

export type {
  StealthMarkConfig,
  AgentManifest,
  Capability,
  DetectionResult,
  HttpMethod,
  UsageEvent,
  UsageEventType,
  UsageReporterOptions,
  UsageStats,
  QuotaExceededInfo,
  UsageLogger,
  AgentPolicy,
} from './types.js';

export type { StealthMarkInstance, StealthMarkInstance as StealthMark } from './create.js';
