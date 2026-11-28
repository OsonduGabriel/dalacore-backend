/**
 * Feed Source Validators
 * Validates configuration and responses for threat intelligence feed providers.
 * Uses Zod for schema validation.
 */

import { z } from 'zod';

/**
 * Supported indicator types for normalization
 */
export const IndicatorTypeSchema = z.enum([
  'domain',
  'url',
  'ip',
  'hash',
  'cidr'
]);

/**
 * Controlled classification labels as per specification
 */
export const ClassificationLabelSchema = z.enum([
  'benign',
  'tracker',
  'phishing',
  'c2',
  'malware_distribution',
  'suspicious',
  'unknown'
]);

/**
 * Base schema for a normalized threat indicator
 */
export const NormalizedIndicatorSchema = z.object({
  type: IndicatorTypeSchema,
  value: z.string().min(1).max(2048),
  canonicalValue: z.string().min(1).max(2048),
  classification: ClassificationLabelSchema,
  confidence: z.number().min(0).max(100).default(50),
  sourceName: z.string().min(1).max(128),
  sourceUrl: z.string().url().optional(),
  firstSeen: z.coerce.date().optional(),
  lastSeen: z.coerce.date().optional(),
  expiresAt: z.coerce.date().optional(),
  metadata: z.record(z.unknown()).default({}),
  provenance: z.object({
    sourceId: z.string().min(1),
    sourceName: z.string().min(1),
    sourceType: z.string().min(1),
    retrievedAt: z.coerce.date(),
    originalRecord: z.unknown().optional()
  }).optional()
});

/**
 * Schema for feed ingestion job configuration
 */
export const FeedJobConfigSchema = z.object({
  name: z.string().min(1).max(128),
  provider: z.string().min(1).max(64),
  enabled: z.boolean().default(true),
  schedule: z.string().optional(),
  rateLimit: z.object({
    requestsPerMinute: z.number().int().positive().optional(),
    requestsPerHour: z.number().int().positive().optional(),
    requestsPerDay: z.number().int().positive().optional()
  }).optional(),
  timeout: z.number().int().positive().default(30000),
  retryAttempts: z.number().int().min(0).max(10).default(3),
  retryDelay: z.number().int().positive().default(5000),
  config: z.record(z.unknown()).default({})
});

/**
 * Schema for provider-specific configuration
 */
export const ProviderConfigSchema = z.object({
  otx: z.object({
    apiKey: z.string().min(1),
    baseUrl: z.string().url().default('https://otx.alienvault.com/api/v1'),
    pulsesLimit: z.number().int().positive().default(100),
    since: z.coerce.date().optional()
  }).optional(),
  abuseipdb: z.object({
    apiKey: z.string().min(1),
    baseUrl: z.string().url().default('https://api.abuseipdb.com/api/v2'),
    confidenceMinimum: z.number().int().min(0).max(100).default(25),
    limit: z.number().int().positive().default(10000)
  }).optional(),
  openphish: z.object({
    baseUrl: z.string().url().default('https://openphish.com/feed.txt'),
    usePaidFeed: z.boolean().default(false),
    paidFeedUrl: z.string().url().optional()
  }).optional(),
  phishtank: z.object({
    apiKey: z.string().optional(),
    baseUrl: z.string().url().default('https://data.phishtank.com/data'),
    format: z.enum(['json', 'csv']).default('json')
  }).optional(),
  urlhaus: z.object({
    baseUrl: z.string().url().default('https://urlhaus-api.abuse.ch/v1'),
    payloadType: z.enum(['all', 'recent', 'online']).default('recent')
  }).optional(),
  nvd: z.object({
    apiKey: z.string().optional(),
    baseUrl: z.string().url().default('https://services.nvd.nist.gov/rest/json/cves/2.0'),
    resultsPerPage: z.number().int().positive().max(2000).default(2000),
    startIndex: z.number().int().min(0).default(0),
    pubStartDate: z.coerce.date().optional(),
    pubEndDate: z.coerce.date().optional()
  }).optional(),
  mitre: z.object({
    baseUrl: z.string().url().default('https://raw.githubusercontent.com/mitre/cti/master'),
    enterpriseAttackUrl: z.string().url().default('https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json'),
    mobileAttackUrl: z.string().url().default('https://raw.githubusercontent.com/mitre/cti/master/mobile-attack/mobile-attack.json'),
    icsAttackUrl: z.string().url().default('https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json')
  }).optional()
});
/**
 * Schema for ingestion result/metrics
 */
export const IngestionResultSchema = z.object({
  jobName: z.string(),
  provider: z.string(),
  status: z.enum(['success', 'partial', 'failed']),
  startedAt: z.coerce.date(),
  completedAt: z.coerce.date(),
  durationMs: z.number().int().nonnegative(),
  recordsFetched: z.number().int().nonnegative().default(0),
  recordsParsed: z.number().int().nonnegative().default(0),
  recordsNormalized: z.number().int().nonnegative().default(0),
  recordsStored: z.number().int().nonnegative().default(0),
  errors: z.array(z.object({
    code: z.string(),
    message: z.string(),
    record: z.unknown().optional(),
    timestamp: z.coerce.date()
  })).default([]),
  warnings: z.array(z.object({
    code: z.string(),
    message: z.string(),
    timestamp: z.coerce.date()
  })).default([])
});

/**
 * Schema for feed source health/status
 */
export const FeedSourceStatusSchema = z.object({
  provider: z.string(),
  name: z.string(),
  enabled: z.boolean(),
  lastRun: z.coerce.date().nullable(),
  lastSuccess: z.coerce.date().nullable(),
  lastFailure: z.coerce.date().nullable(),
  consecutiveFailures: z.number().int().nonnegative().default(0),
  totalRuns: z.number().int().nonnegative().default(0),
  successfulRuns: z.number().int().nonnegative().default(0),
  failedRuns: z.number().int().nonnegative().default(0),
  avgDurationMs: z.number().nonnegative().default(0),
  lastError: z.string().nullable(),
  nextScheduledRun: z.coerce.date().nullable()
});

/**
 * Validate feed job configuration
 */
export function validateFeedJobConfig(config) {
  return FeedJobConfigSchema.parse(config);
}

/**
 * Validate normalized indicator
 */
export function validateNormalizedIndicator(indicator) {
  return NormalizedIndicatorSchema.parse(indicator);
}

/**
 * Validate provider configuration
 */
export function validateProviderConfig(providerName, config) {
  const schema = ProviderConfigSchema.shape[providerName];
  if (!schema) {
    throw new Error(`Unknown provider: ${providerName}`);
  }
  return schema.parse(config);
}

/**
 * Validate ingestion result
 */
export function validateIngestionResult(result) {
  return IngestionResultSchema.parse(result);
}

/**
 * Validate feed source status
 */
export function validateFeedSourceStatus(status) {
  return FeedSourceStatusSchema.parse(status);
}

/**
 * Safe parse with error handling
 */
export function safeParse(schema, data) {
  const result = schema.safeParse(data);
  if (!result.success) {
    const errors = result.error.errors.map(e => `${e.path.join('.')}: ${e.message}`).join('; ');
    throw new Error(`Validation failed: ${errors}`);
  }
  return result.data;
}

export default {
  IndicatorTypeSchema,
  ClassificationLabelSchema,
  NormalizedIndicatorSchema,
  FeedJobConfigSchema,
  ProviderConfigSchema,
  IngestionResultSchema,
  FeedSourceStatusSchema,
  validateFeedJobConfig,
  validateNormalizedIndicator,
  validateProviderConfig,
  validateIngestionResult,
  validateFeedSourceStatus,
  safeParse
};