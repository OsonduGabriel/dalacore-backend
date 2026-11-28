/**
 * Base Provider Class
 * Abstract base class for all threat intelligence feed providers.
 * Defines common interface and shared functionality.
 */

export class BaseProvider {
  constructor(config, logger) {
    this.config = config;
    this.logger = logger;
    this.name = this.constructor.name.replace('Provider', '').toLowerCase();
    this.lastFetchTime = null;
    this.consecutiveFailures = 0;
    this.totalRequests = 0;
    this.successfulRequests = 0;
    this.failedRequests = 0;
  }

  /**
   * Fetch raw data from the provider
   * @returns {Promise<Array>} Raw indicator records
   */
  async fetch() {
    throw new Error('fetch() must be implemented by subclass');
  }

  /**
   * Parse raw response into standardized indicator objects
   * @param {Array} rawData - Raw data from provider
   * @returns {Promise<Array>} Parsed indicators
   */
  async parse(rawData) {
    throw new Error('parse() must be implemented by subclass');
  }

  /**
   * Normalize parsed indicators to common schema
   * @param {Array} parsedIndicators - Parsed indicators
   * @returns {Promise<Array>} Normalized indicators
   */
  async normalize(parsedIndicators) {
    throw new Error('normalize() must be implemented by subclass');
  }

  /**
   * Full ingestion pipeline: fetch -> parse -> normalize
   * @returns {Promise<Object>} Ingestion result with metrics
   */
  async ingest() {
    const startTime = Date.now();
    const result = {
      provider: this.name,
      status: 'success',
      startedAt: new Date(startTime),
      completedAt: null,
      durationMs: 0,
      recordsFetched: 0,
      recordsParsed: 0,
      recordsNormalized: 0,
      recordsStored: 0,
      normalizedIndicators: [],
      errors: [],
      warnings: []
    };

    try {
      this.logger?.info(`Starting ingestion for ${this.name}`);

      // Fetch raw data
      const rawData = await this.fetchWithRetry();
      result.recordsFetched = rawData.length;
      this.logger?.info(`Fetched ${rawData.length} records from ${this.name}`);

      // Parse data
      const parsed = await this.parse(rawData);
      result.recordsParsed = parsed.length;
      this.logger?.info(`Parsed ${parsed.length} records from ${this.name}`);

      // Normalize indicators
      const normalized = await this.normalize(parsed);
      if (!Array.isArray(normalized)) {
        throw new Error(`Provider ${this.name} normalize() must return an array`);
      }
      result.recordsNormalized = normalized.length;
      result.normalizedIndicators = normalized;
      this.logger?.info(`Normalized ${normalized.length} indicators from ${this.name}`);

      this.lastFetchTime = new Date();
      this.consecutiveFailures = 0;
      this.successfulRequests++;
    } catch (error) {
      this.consecutiveFailures++;
      this.failedRequests++;
      result.status = 'failed';
      result.errors.push({
        code: 'INGESTION_ERROR',
        message: error.message,
        timestamp: new Date()
      });
      this.logger?.error(`Ingestion failed for ${this.name}: ${error.message}`);
      throw error;
    } finally {
      this.totalRequests++;
      result.completedAt = new Date();
      result.durationMs = Date.now() - startTime;
    }

    return result;
  }

  /**
   * Fetch with retry logic
   * @returns {Promise<Array>} Raw data
   */
  async fetchWithRetry() {
    const maxRetries = this.config.retryAttempts ?? 3;
    const retryDelay = this.config.retryDelay ?? 5000;

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      try {
        return await this.fetch();
      } catch (error) {
        if (attempt === maxRetries) {
          throw error;
        }
        this.logger?.warn(`Fetch attempt ${attempt + 1} failed for ${this.name}: ${error.message}. Retrying in ${retryDelay}ms...`);
        await this.sleep(retryDelay * (attempt + 1)); // Exponential backoff
      }
    }
  }

  /**
   * Rate limiting helper
   */
  async enforceRateLimit() {
    if (!this.config.rateLimit) return;

    const now = Date.now();
    if (!this.lastRequestTime) {
      this.lastRequestTime = now;
      return;
    }

    const minInterval = 60000 / (this.config.rateLimit.requestsPerMinute || 60);
    const elapsed = now - this.lastRequestTime;

    if (elapsed < minInterval) {
      await this.sleep(minInterval - elapsed);
    }
    this.lastRequestTime = Date.now();
  }

  /**
   * Sleep utility
   */
  sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  /**
   * Get provider health status
   * @returns {Object} Health status
   */
  getStatus() {
    return {
      provider: this.name,
      name: this.name,
      enabled: this.config.enabled !== false,
      lastRun: this.lastFetchTime,
      lastSuccess: this.successfulRequests > 0 ? this.lastFetchTime : null,
      lastFailure: this.consecutiveFailures > 0 ? new Date() : null,
      consecutiveFailures: this.consecutiveFailures,
      totalRuns: this.totalRequests,
      successfulRuns: this.successfulRequests,
      failedRuns: this.failedRequests,
      avgDurationMs: 0, // Would be calculated from stored metrics
      lastError: this.consecutiveFailures > 0 ? 'Last fetch failed' : null,
      nextScheduledRun: null // Would be set by scheduler
    };
  }

  /**
   * Validate configuration
   */
  validateConfig() {
    throw new Error('validateConfig() must be implemented by subclass');
  }
}

export default BaseProvider;