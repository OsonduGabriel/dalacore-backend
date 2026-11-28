/**
 * DalaCore Backend Application
 * Main Express application setup
 */

import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { createLogger } from './src/utils/logger.js';
import { createFeedIngestionRoutes } from './src/modules/feed-ingestion/routes/feed-ingestion.routes.js';
import { FeedIngestionService } from './src/modules/feed-ingestion/services/feed-ingestion.service.js';
import { IngestionWorker } from './src/modules/feed-ingestion/workers/feed-ingestion.worker.js';
import { createProviders } from './src/modules/feed-ingestion/index.js';

const logger = createLogger({ prefix: 'app' });

/**
 * Create and configure Express application
 * @param {Object} config - Application configuration
 * @returns {Promise<express.Application>} Configured Express app
 */
export async function createApp(config = {}) {
  const app = express();
  
  // Middleware
  app.use(helmet());
  app.use(cors({
    origin: config.corsOrigin || '*',
    credentials: true
  }));
  app.use(express.json({ limit: '10mb' }));
  app.use(express.urlencoded({ extended: true }));
  
  // Request logging
  app.use((req, res, next) => {
    const start = Date.now();
    res.on('finish', () => {
      logger.debug(`${req.method} ${req.path} ${res.statusCode} ${Date.now() - start}ms`);
    });
    next();
  });
  
  // Health check endpoint
  app.get('/health', (req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
  });
  
  // Initialize feed ingestion service
  const providers = createProviders(config.feedIngestion || {}, logger);
  
  const feedService = new FeedIngestionService({
    providers,
    logger,
    storage: config.storage,
    config: config.feedIngestion?.service || {}
  });
  
  // Initialize worker
  const feedWorker = new IngestionWorker({
    service: feedService,
    logger,
    config: config.feedIngestion?.worker || {}
  });
  
  // Mount feed ingestion routes
  const feedRoutes = createFeedIngestionRoutes({
    service: feedService,
    worker: feedWorker,
    logger
  });
  
  app.use('/api/feed-ingestion', feedRoutes);
  
  // Store service references for graceful shutdown
  app.set('feedService', feedService);
  app.set('feedWorker', feedWorker);
  
  // Error handling middleware
  app.use((err, req, res, next) => {
    logger.error(`Unhandled error: ${err.message}`, { stack: err.stack });
    res.status(500).json({ error: 'Internal server error' });
  });
  
  // 404 handler
  app.use((req, res) => {
    res.status(404).json({ error: 'Not found' });
  });
  
  logger.info('Application initialized');
  
  return app;
}

export default createApp;
