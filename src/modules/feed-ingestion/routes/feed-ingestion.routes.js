/**
 * Feed Ingestion Routes
 * REST API endpoints for managing threat intelligence feed ingestion.
 */

import { Router } from 'express';
import { FeedIngestionService } from '../services/feed-ingestion.service.js';
import { IngestionWorker } from '../workers/feed-ingestion.worker.js';
import {
  validateFeedJobConfig,
  validateProviderConfig,
  safeParse,
  FeedJobConfigSchema,
  IngestionResultSchema
} from '../validators/feed-source.validator.js';

/**
 * Create feed ingestion routes
 * @param {Object} options
 * @param {FeedIngestionService} options.service - Feed ingestion service
 * @param {IngestionWorker} options.worker - Ingestion worker (optional)
 * @param {Object} options.logger - Logger instance
 * @returns {Router} Express router
 */
export function createFeedIngestionRoutes({ service, worker, logger }) {
  const router = Router();

  router.use((req, res, next) => {
    req.feedService = service;
    req.feedWorker = worker;
    req.logger = logger;
    next();
  });

  router.get('/health', async (req, res) => {
    try {
      const health = req.feedService.getHealthStatus();
      res.json(health);
    } catch (error) {
      req.logger?.error(`Health check failed: ${error.message}`);
      res.status(500).json({ error: 'Health check failed', message: error.message });
    }
  });

  router.get('/providers', (req, res) => {
    try {
      const providers = req.feedService.getProviderNames();
      const statuses = req.feedService.getProviderStatuses();
      res.json({ providers, statuses });
    } catch (error) {
      req.logger?.error(`Failed to list providers: ${error.message}`);
      res.status(500).json({ error: 'Failed to list providers', message: error.message });
    }
  });

  router.get('/providers/:name', (req, res) => {
    try {
      const provider = req.feedService.getProvider(req.params.name);
      if (!provider) {
        return res.status(404).json({ error: 'Provider not found' });
      }
      const status = provider.getStatus();
      res.json({ provider: req.params.name, status });
    } catch (error) {
      req.logger?.error(`Failed to get provider: ${error.message}`);
      res.status(500).json({ error: 'Failed to get provider', message: error.message });
    }
  });

  router.post('/providers/:name/ingest', async (req, res) => {
    try {
      const { name } = req.params;
      const options = req.body || {};
      const provider = req.feedService.getProvider(name);
      if (!provider) {
        return res.status(404).json({ error: 'Provider not found' });
      }
      if (!provider.config.enabled) {
        return res.status(400).json({ error: 'Provider is disabled' });
      }
      const result = await req.feedService.runIngestion(name, options);
      res.json({ success: true, result });
    } catch (error) {
      req.logger?.error(`Ingestion failed for ${req.params.name}: ${error.message}`);
      res.status(500).json({ error: 'Ingestion failed', message: error.message });
    }
  });

  router.post('/ingest/all', async (req, res) => {
    try {
      const options = req.body || {};
      const results = await req.feedService.runAllIngestions(options);
      res.json({ success: true, results });
    } catch (error) {
      req.logger?.error(`Bulk ingestion failed: ${error.message}`);
      res.status(500).json({ error: 'Bulk ingestion failed', message: error.message });
    }
  });

  router.get('/jobs', (req, res) => {
    try {
      const activeJobs = req.feedService.getActiveJobs();
      const history = req.feedService.getJobHistory(req.query.limit ? parseInt(req.query.limit) : 50);
      res.json({ active: activeJobs, history });
    } catch (error) {
      req.logger?.error(`Failed to get jobs: ${error.message}`);
      res.status(500).json({ error: 'Failed to get jobs', message: error.message });
    }
  });

  router.get('/jobs/:id', (req, res) => {
    try {
      const activeJobs = req.feedService.getActiveJobs();
      const history = req.feedService.getJobHistory(1000);
      const job = activeJobs.find(j => j.id === req.params.id) ||
                  history.find(j => j.id === req.params.id);
      if (!job) {
        return res.status(404).json({ error: 'Job not found' });
      }
      res.json(job);
    } catch (error) {
      req.logger?.error(`Failed to get job: ${error.message}`);
      res.status(500).json({ error: 'Failed to get job', message: error.message });
    }
  });

  router.post('/jobs', (req, res) => {
    try {
      if (!req.feedWorker) {
        return res.status(503).json({ error: 'Worker not available' });
      }
      const jobConfig = safeParse(FeedJobConfigSchema, req.body);
      const jobId = req.feedWorker.addJob({
        provider: jobConfig.provider,
        options: jobConfig.config || {},
        priority: jobConfig.priority || 0
      });
      res.status(202).json({ success: true, jobId, message: 'Job queued' });
    } catch (error) {
      req.logger?.error(`Failed to queue job: ${error.message}`);
      res.status(400).json({ error: 'Failed to queue job', message: error.message });
    }
  });

  router.get('/worker/stats', (req, res) => {
    try {
      if (!req.feedWorker) {
        return res.status(503).json({ error: 'Worker not available' });
      }
      const stats = req.feedWorker.getStats();
      res.json(stats);
    } catch (error) {
      req.logger?.error(`Failed to get worker stats: ${error.message}`);
      res.status(500).json({ error: 'Failed to get worker stats', message: error.message });
    }
  });

  router.post('/worker/start', (req, res) => {
    try {
      if (!req.feedWorker) {
        return res.status(503).json({ error: 'Worker not available' });
      }
      req.feedWorker.start();
      res.json({ success: true, message: 'Worker started' });
    } catch (error) {
      req.logger?.error(`Failed to start worker: ${error.message}`);
      res.status(500).json({ error: 'Failed to start worker', message: error.message });
    }
  });

  router.post('/worker/stop', async (req, res) => {
    try {
      if (!req.feedWorker) {
        return res.status(503).json({ error: 'Worker not available' });
      }
      await req.feedWorker.stop();
      res.json({ success: true, message: 'Worker stopped' });
    } catch (error) {
      req.logger?.error(`Failed to stop worker: ${error.message}`);
      res.status(500).json({ error: 'Failed to stop worker', message: error.message });
    }
  });

  router.post('/scheduler/start', (req, res) => {
    try {
      const scheduleConfig = req.body || {};
      req.feedService.startScheduler(scheduleConfig);
      res.json({ success: true, message: 'Scheduler started' });
    } catch (error) {
      req.logger?.error(`Failed to start scheduler: ${error.message}`);
      res.status(500).json({ error: 'Failed to start scheduler', message: error.message });
    }
  });

  router.post('/scheduler/stop', (req, res) => {
    try {
      req.feedService.stopScheduler();
      res.json({ success: true, message: 'Scheduler stopped' });
    } catch (error) {
      req.logger?.error(`Failed to stop scheduler: ${error.message}`);
      res.status(500).json({ error: 'Failed to stop scheduler', message: error.message });
    }
  });

  router.post('/providers/:name/validate', (req, res) => {
    try {
      const { name } = req.params;
      const config = req.body || {};
      const validated = req.feedService.validateProviderConfig(name, config);
      res.json({ valid: true, config: validated });
    } catch (error) {
      res.status(400).json({ valid: false, error: error.message });
    }
  });

  router.post('/jobs/validate', (req, res) => {
    try {
      const validated = req.feedService.validateJobConfig(req.body);
      res.json({ valid: true, config: validated });
    } catch (error) {
      res.status(400).json({ valid: false, error: error.message });
    }
  });

  return router;
}

export const feedIngestionRoutes = createFeedIngestionRoutes;
export default createFeedIngestionRoutes;
