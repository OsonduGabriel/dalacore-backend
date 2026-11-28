/**
 * Feed Ingestion Service
 * Orchestrates threat intelligence feed ingestion across multiple providers.
 * Manages scheduling, execution, and monitoring of ingestion jobs.
 */

import { EventEmitter } from 'events';
import {
  validateFeedJobConfig,
  validateNormalizedIndicator,
  validateIngestionResult,
  validateProviderConfig,
  safeParse,
  NormalizedIndicatorSchema,
  FeedJobConfigSchema,
  IngestionResultSchema
} from '../validators/feed-source.validator.js';

/**
 * Feed Ingestion Service
 * Extends EventEmitter for job lifecycle events
 */
export class FeedIngestionService extends EventEmitter {
  constructor({ providers, logger, storage, config = {} }) {
    super();
    
    this.providers = providers || new Map();
    this.logger = logger;
    this.storage = storage;
    this.config = {
      maxConcurrentJobs: config.maxConcurrentJobs || 3,
      defaultTimeout: config.defaultTimeout || 300000,
      ...config
    };
    
    this.jobs = new Map();
    this.jobHistory = [];
    this.maxHistorySize = config.maxHistorySize || 100;
    this.isRunning = false;
    this.scheduler = null;
  }

  registerProvider(name, provider) {
    this.providers.set(name.toLowerCase(), provider);
    this.logger?.info(`Registered provider: ${name}`);
    this.emit('provider:registered', { name, provider });
  }

  unregisterProvider(name) {
    const provider = this.providers.get(name.toLowerCase());
    if (provider) {
      this.providers.delete(name.toLowerCase());
      this.logger?.info(`Unregistered provider: ${name}`);
      this.emit('provider:unregistered', { name, provider });
    }
  }

  getProvider(name) {
    return this.providers.get(name.toLowerCase()) || null;
  }

  getAllProviders() {
    return new Map(this.providers);
  }

  getProviderNames() {
    return Array.from(this.providers.keys());
  }

  async runIngestion(providerName, options = {}) {
    const provider = this.getProvider(providerName);
    
    if (!provider) {
      throw new Error(`Provider not found: ${providerName}`);
    }

    if (!provider.config.enabled) {
      throw new Error(`Provider is disabled: ${providerName}`);
    }

    const jobId = this.generateJobId(providerName);
    const job = {
      id: jobId,
      provider: providerName,
      status: 'running',
      startedAt: new Date(),
      options,
      result: null
    };

    this.jobs.set(jobId, job);
    this.emit('job:started', job);

    this.logger?.info(`Starting ingestion job ${jobId} for provider ${providerName}`);

    try {
      const providerResult = await provider.ingest();
      const indicators = await this.getNormalizedIndicators(provider, providerResult);
      
      const validatedResult = safeParse(IngestionResultSchema, {
        ...providerResult,
        jobName: jobId,
        provider: providerName
      });

      if (this.storage && validatedResult.recordsNormalized > 0) {
        validatedResult.recordsStored = await this.storeIndicators(indicators);
      }

      job.status = 'completed';
      job.completedAt = new Date();
      job.durationMs = job.completedAt - job.startedAt;
      job.result = validatedResult;

      this.addToHistory(job);
      this.emit('job:completed', job);

      this.logger?.info(`Ingestion job ${jobId} completed: ${validatedResult.recordsNormalized} indicators normalized`);

      return validatedResult;

    } catch (error) {
      job.status = 'failed';
      job.completedAt = new Date();
      job.durationMs = job.completedAt - job.startedAt;
      job.error = {
        code: 'INGESTION_FAILED',
        message: error.message,
        timestamp: new Date()
      };

      this.addToHistory(job);
      this.emit('job:failed', job);

      this.logger?.error(`Ingestion job ${jobId} failed: ${error.message}`);

      throw error;
    } finally {
      this.jobs.delete(jobId);
    }
  }

  async runAllIngestions(options = {}) {
    const results = [];
    const providerNames = this.getProviderNames();
    
    this.logger?.info(`Starting ingestion for ${providerNames.length} providers`);

    const concurrency = Math.min(this.config.maxConcurrentJobs, providerNames.length);
    
    for (let i = 0; i < providerNames.length; i += concurrency) {
      const batch = providerNames.slice(i, i + concurrency);
      
      const batchPromises = batch.map(async (providerName) => {
        try {
          const result = await this.runIngestion(providerName, options);
          return { provider: providerName, result, error: null };
        } catch (error) {
          return { provider: providerName, result: null, error: error.message };
        }
      });

      const batchResults = await Promise.all(batchPromises);
      results.push(...batchResults);
    }

    this.emit('all:completed', { results, timestamp: new Date() });
    
    return results;
  }

  async getNormalizedIndicators(provider, result) {
    if (!Array.isArray(result.normalizedIndicators)) {
      throw new Error(`Provider ${provider.name} did not return normalized indicators`);
    }

    return result.normalizedIndicators;
  }

  async storeIndicators(indicators) {
    if (!this.storage) {
      return 0;
    }

    const validIndicators = [];
    for (const indicator of indicators) {
      try {
        const validated = safeParse(NormalizedIndicatorSchema, indicator);
        validIndicators.push(validated);
      } catch (error) {
        this.logger?.warn(`Invalid indicator skipped: ${error.message}`);
      }
    }

    if (validIndicators.length === 0) {
      return 0;
    }

    const storedCount = await this.storage.store(validIndicators);
    return storedCount ?? validIndicators.length;
  }

  getProviderStatuses() {
    const statuses = [];
    
    for (const [name, provider] of this.providers) {
      try {
        statuses.push(provider.getStatus());
      } catch (error) {
        statuses.push({
          provider: name,
          name,
          enabled: false,
          error: error.message
        });
      }
    }
    
    return statuses;
  }

  getProviderStatus(name) {
    const provider = this.getProvider(name);
    if (!provider) {
      return null;
    }
    return provider.getStatus();
  }

  getActiveJobs() {
    return Array.from(this.jobs.values());
  }

  getJobHistory(limit = 50) {
    return this.jobHistory.slice(-limit);
  }

  getHealthStatus() {
    const providerStatuses = this.getProviderStatuses();
    const activeJobs = this.getActiveJobs();
    
    const healthyProviders = providerStatuses.filter(s => s.enabled && s.consecutiveFailures === 0).length;
    const totalProviders = providerStatuses.filter(s => s.enabled).length;
    
    return {
      status: healthyProviders === totalProviders && totalProviders > 0 ? 'healthy' : 'degraded',
      timestamp: new Date(),
      providers: {
        total: totalProviders,
        healthy: healthyProviders,
        degraded: totalProviders - healthyProviders
      },
      jobs: {
        active: activeJobs.length,
        queued: 0
      },
      uptime: process.uptime()
    };
  }

  validateProviderConfig(providerName, config) {
    return validateProviderConfig(providerName, config);
  }

  validateJobConfig(config) {
    return validateFeedJobConfig(config);
  }

  generateJobId(providerName) {
    return `${providerName}-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
  }

  addToHistory(job) {
    this.jobHistory.push({
      id: job.id,
      provider: job.provider,
      status: job.status,
      startedAt: job.startedAt,
      completedAt: job.completedAt,
      durationMs: job.durationMs,
      recordsFetched: job.result?.recordsFetched || 0,
      recordsNormalized: job.result?.recordsNormalized || 0,
      recordsStored: job.result?.recordsStored || 0,
      error: job.error || null
    });

    if (this.jobHistory.length > this.maxHistorySize) {
      this.jobHistory = this.jobHistory.slice(-this.maxHistorySize);
    }
  }

  startScheduler(scheduleConfig) {
    if (this.scheduler) {
      this.logger?.warn('Scheduler already running');
      return;
    }

    this.isRunning = true;
    this.logger?.info('Starting ingestion scheduler');

    const interval = scheduleConfig.intervalMs || 3600000;
    
    this.scheduler = setInterval(async () => {
      if (!this.isRunning) return;
      
      try {
        this.logger?.info('Running scheduled ingestion');
        await this.runAllIngestions({ scheduled: true });
      } catch (error) {
        this.logger?.error(`Scheduled ingestion failed: ${error.message}`);
      }
    }, interval);

    if (scheduleConfig.runOnStart !== false) {
      this.runAllIngestions({ scheduled: true }).catch(error => {
        this.logger?.error(`Initial ingestion failed: ${error.message}`);
      });
    }
  }

  stopScheduler() {
    if (this.scheduler) {
      clearInterval(this.scheduler);
      this.scheduler = null;
    }
    this.isRunning = false;
    this.logger?.info('Ingestion scheduler stopped');
  }

  async shutdown() {
    this.logger?.info('Shutting down Feed Ingestion Service');
    
    this.stopScheduler();
    
    const maxWait = 30000;
    const startWait = Date.now();
    
    while (this.jobs.size > 0 && (Date.now() - startWait) < maxWait) {
      this.logger?.info(`Waiting for ${this.jobs.size} active jobs to complete...`);
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
    
    if (this.jobs.size > 0) {
      this.logger?.warn(`${this.jobs.size} jobs did not complete in time`);
    }
    
    this.emit('shutdown');
    this.logger?.info('Feed Ingestion Service shutdown complete');
  }
}

export default FeedIngestionService;
