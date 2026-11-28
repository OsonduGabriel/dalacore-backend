/**
 * Ingestion Worker
 * Background worker for processing feed ingestion jobs.
 * Can be run as a standalone process or integrated into the main application.
 */

import { EventEmitter } from 'events';

/**
 * Ingestion Worker
 * Processes ingestion jobs from a queue with concurrency control
 */
export class IngestionWorker extends EventEmitter {
  /**
   * @param {Object} options
   * @param {FeedIngestionService} options.service - Feed ingestion service instance
   * @param {Object} options.logger - Logger instance
   * @param {Object} options.config - Worker configuration
   */
  constructor({ service, logger, config = {} }) {
    super();
    
    this.service = service;
    this.logger = logger;
    this.config = {
      concurrency: config.concurrency || 2,
      pollInterval: config.pollInterval || 5000,
      maxRetries: config.maxRetries || 3,
      retryDelay: config.retryDelay || 10000,
      ...config
    };
    
    this.isRunning = false;
    this.processing = new Map();
    this.jobQueue = [];
    this.retryTimers = new Map();
    this.pollTimer = null;
    this.stats = {
      processed: 0,
      succeeded: 0,
      failed: 0,
      retried: 0
    };
  }

  /**
   * Add a job to the queue
   * @param {Object} job - Job configuration
   * @returns {string} Job ID
   */
  addJob(job) {
    const jobId = job.id || `job-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
    const queuedJob = {
      id: jobId,
      provider: job.provider,
      options: job.options || {},
      priority: job.priority || 0,
      attempts: 0,
      maxAttempts: job.maxAttempts ?? this.config.maxRetries,
      createdAt: new Date(),
      status: 'queued'
    };
    
    this.jobQueue.push(queuedJob);
    this.jobQueue.sort((a, b) => b.priority - a.priority);
    
    this.logger?.debug(`Job ${jobId} queued for provider ${job.provider}`);
    this.emit('job:queued', queuedJob);
    this.processQueue();
    
    return jobId;
  }

  /**
   * Add multiple jobs to the queue
   * @param {Array} jobs - Array of job configurations
   * @returns {Array} Job IDs
   */
  addJobs(jobs) {
    return jobs.map(job => this.addJob(job));
  }

  /**
   * Start the worker
   */
  start() {
    if (this.isRunning) {
      this.logger?.warn('Worker already running');
      return;
    }
    
    this.isRunning = true;
    this.logger?.info('Starting ingestion worker');
    
    // Process queue immediately
    this.processQueue();
    
    // Set up polling interval
    this.pollTimer = setInterval(() => {
      this.processQueue();
    }, this.config.pollInterval);
    
    this.emit('started');
  }

  /**
   * Stop the worker
   */
  async stop() {
    if (!this.isRunning) {
      return;
    }
    
    this.logger?.info('Stopping ingestion worker');
    this.isRunning = false;
    
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    
    for (const [jobId, retry] of this.retryTimers) {
      clearTimeout(retry.timer);
      retry.job.status = 'queued';
      this.jobQueue.push(retry.job);
      this.processing.delete(jobId);
    }
    this.retryTimers.clear();
    this.jobQueue.sort((a, b) => b.priority - a.priority);

    // Wait for active jobs to complete
    const maxWait = 30000;
    const startWait = Date.now();
    
    while (this.processing.size > 0 && (Date.now() - startWait) < maxWait) {
      this.logger?.info(`Waiting for ${this.processing.size} active jobs...`);
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
    
    this.emit('stopped');
    this.logger?.info('Ingestion worker stopped');
  }

  /**
   * Process the job queue
   */
  processQueue() {
    if (!this.isRunning) return;

    while (this.isRunning && this.processing.size < this.config.concurrency && this.jobQueue.length > 0) {
      const job = this.jobQueue.shift();
      this.processing.set(job.id, job);
      job.status = 'processing';
      job.startedAt = new Date();

      this.logger?.info(`Processing job ${job.id} for provider ${job.provider}`);
      this.emit('job:started', job);
      this.processJob(job);
    }
  }

  async processJob(job) {
    try {
      const result = await this.service.runIngestion(job.provider, job.options);
      
      job.status = 'completed';
      job.completedAt = new Date();
      job.durationMs = job.completedAt - job.startedAt;
      job.result = result;
      
      this.stats.processed++;
      this.stats.succeeded++;
      
      this.logger?.info(`Job ${job.id} completed successfully`);
      this.emit('job:completed', job);
      
    } catch (error) {
      job.attempts++;
      job.lastError = error.message;
      
      if (job.attempts < job.maxAttempts) {
        job.status = 'retrying';
        this.stats.retried++;
        
        this.logger?.warn(`Job ${job.id} failed (attempt ${job.attempts}/${job.maxAttempts}): ${error.message}. Retrying in ${this.config.retryDelay}ms...`);
        this.emit('job:retrying', job);
        
        this.processing.delete(job.id);
        if (this.isRunning) {
          const timer = setTimeout(() => {
            this.retryTimers.delete(job.id);
            job.status = 'queued';
            this.jobQueue.push(job);
            this.jobQueue.sort((a, b) => b.priority - a.priority);
            this.processQueue();
          }, this.config.retryDelay);
          this.retryTimers.set(job.id, { timer, job });
        } else {
          job.status = 'queued';
          this.jobQueue.push(job);
        }
      } else {
        job.status = 'failed';
        job.completedAt = new Date();
        job.durationMs = job.completedAt - job.startedAt;
        
        this.stats.processed++;
        this.stats.failed++;
        
        this.logger?.error(`Job ${job.id} failed after ${job.attempts} attempts: ${error.message}`);
        this.emit('job:failed', job);
        
      }
    } finally {
      this.processing.delete(job.id);
      this.processQueue();
    }
  }

  /**
   * Get worker statistics
   * @returns {Object} Worker stats
   */
  getStats() {
    return {
      ...this.stats,
      queueLength: this.jobQueue.length,
      processing: this.processing.size,
      isRunning: this.isRunning
    };
  }

  /**
   * Get queued jobs
   * @returns {Array} Queued jobs
   */
  getQueuedJobs() {
    return [...this.jobQueue];
  }

  /**
   * Get processing jobs
   * @returns {Array} Processing jobs
   */
  getProcessingJobs() {
    return Array.from(this.processing.values());
  }

  /**
   * Clear the job queue
   */
  clearQueue() {
    this.jobQueue = [];
    this.logger?.info('Job queue cleared');
  }

  /**
   * Schedule a recurring job
   * @param {Object} job - Job configuration
   * @param {string} cronExpression - Cron expression (simplified: interval in ms)
   * @returns {Object} Timer reference
   */
  scheduleRecurringJob(job, intervalMs) {
    const timer = setInterval(() => {
      this.addJob(job);
    }, intervalMs);
    
    this.logger?.info(`Scheduled recurring job for provider ${job.provider} every ${intervalMs}ms`);
    
    return {
      timer,
      stop: () => clearInterval(timer)
    };
  }
}

export default IngestionWorker;
