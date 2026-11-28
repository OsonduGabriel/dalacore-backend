/**
 * DalaCore Backend Server
 * HTTP server entry point
 */

import { createApp } from './app.js';
import { createLogger } from './src/utils/logger.js';

const logger = createLogger({ prefix: 'server' });

const PORT = process.env.PORT || 5000;
const NODE_ENV = process.env.NODE_ENV || 'development';

async function start() {
  try {
    const config = {
      corsOrigin: process.env.ALLOWED_ORIGINS || '*',
      feedIngestion: {
        feeds: {
          abuseipdb: {
            enabled: !!process.env.ABUSEIPDB_API_KEY,
            apiKey: process.env.ABUSEIPDB_API_KEY,
            confidenceMinimum: parseInt(process.env.ABUSEIPDB_CONFIDENCE_MIN) || 25,
            limit: parseInt(process.env.ABUSEIPDB_LIMIT) || 10000
          },
          otx: {
            enabled: !!process.env.OTX_API_KEY,
            apiKey: process.env.OTX_API_KEY,
            pulsesLimit: parseInt(process.env.OTX_PULSES_LIMIT) || 100
          },
          nvd: {
            enabled: true,
            apiKey: process.env.NVD_API_KEY,
            resultsPerPage: parseInt(process.env.NVD_RESULTS_PER_PAGE) || 2000
          },
          openphish: {
            enabled: true,
            usePaidFeed: false
          },
          phishtank: {
            enabled: true,
            apiKey: process.env.PHISHTANK_API_KEY
          },
          urlhaus: {
            enabled: true,
            payloadType: process.env.URLHAUS_PAYLOAD_TYPE || 'recent'
          },
          mitre: {
            enabled: true
          }
        },
        service: {
          maxConcurrentJobs: parseInt(process.env.FEED_MAX_CONCURRENT) || 3
        },
        worker: {
          concurrency: parseInt(process.env.WORKER_CONCURRENCY) || 2,
          pollInterval: parseInt(process.env.WORKER_POLL_INTERVAL) || 5000
        }
      }
    };

    const app = await createApp(config);
    
    const server = app.listen(PORT, () => {
      logger.info(`Server started on port ${PORT} (${NODE_ENV})`);
      logger.info(`Feed ingestion API available at http://localhost:${PORT}/api/feed-ingestion`);
    });

    // Graceful shutdown
    const shutdown = async (signal) => {
      logger.info(`${signal} received, starting graceful shutdown...`);
      
      server.close(async () => {
        logger.info('HTTP server closed');
        
        const feedService = app.get('feedService');
        const feedWorker = app.get('feedWorker');
        
        if (feedWorker) {
          await feedWorker.stop();
        }
        
        if (feedService) {
          await feedService.shutdown();
        }
        
        logger.info('Graceful shutdown complete');
        process.exit(0);
      });
      
      // Force shutdown after 30 seconds
      setTimeout(() => {
        logger.error('Forced shutdown after timeout');
        process.exit(1);
      }, 30000);
    };

    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));
    
    process.on('unhandledRejection', (reason) => {
      logger.error('Unhandled rejection', { reason });
    });
    
    process.on('uncaughtException', (error) => {
      logger.error('Uncaught exception', { error: error.message, stack: error.stack });
      process.exit(1);
    });
  } catch (error) {
    logger.error(`Failed to start server: ${error.message}`, { stack: error.stack });
    process.exit(1);
  }
}

start();
