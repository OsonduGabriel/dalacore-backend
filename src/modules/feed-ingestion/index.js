/**
 * Feed Ingestion Module
 * Main entry point for the threat intelligence feed ingestion system.
 * Exports providers, service, workers, and routes.
 */

// Providers - import for internal use and re-export
import { BaseProvider } from './services/providers/base.provider.js';
import { AbuseIPDBProvider } from './services/providers/abuseipdb.provider.js';
import { OTXProvider } from './services/providers/otx.provider.js';
import { NVDProvider } from './services/providers/nvd.provider.js';
import { OpenPhishProvider } from './services/providers/openphish.provider.js';
import { PhishTankProvider } from './services/providers/phishtank.provider.js';
import { URLhausProvider } from './services/providers/urlhaus.provider.js';
import { MITREProvider } from './services/providers/mitre.provider.js';

// Re-export providers
export { BaseProvider } from './services/providers/base.provider.js';
export { AbuseIPDBProvider } from './services/providers/abuseipdb.provider.js';
export { OTXProvider } from './services/providers/otx.provider.js';
export { NVDProvider } from './services/providers/nvd.provider.js';
export { OpenPhishProvider } from './services/providers/openphish.provider.js';
export { PhishTankProvider } from './services/providers/phishtank.provider.js';
export { URLhausProvider } from './services/providers/urlhaus.provider.js';
export { MITREProvider } from './services/providers/mitre.provider.js';

// Validators
export * from './validators/feed-source.validator.js';

// Service
import { FeedIngestionService } from './services/feed-ingestion.service.js';
export { FeedIngestionService } from './services/feed-ingestion.service.js';

// Worker
import { IngestionWorker } from './workers/feed-ingestion.worker.js';
export { IngestionWorker } from './workers/feed-ingestion.worker.js';

// Routes
import { feedIngestionRoutes, createFeedIngestionRoutes } from './routes/feed-ingestion.routes.js';
export { feedIngestionRoutes, createFeedIngestionRoutes } from './routes/feed-ingestion.routes.js';

/**
 * Default provider registry
 * Maps provider names to their classes
 */
export const PROVIDER_REGISTRY = {
  abuseipdb: 'AbuseIPDBProvider',
  otx: 'OTXProvider',
  nvd: 'NVDProvider',
  openphish: 'OpenPhishProvider',
  phishtank: 'PhishTankProvider',
  urlhaus: 'URLhausProvider',
  mitre: 'MITREProvider'
};

/**
 * Create all provider instances from configuration
 * @param {Object} config - Full configuration object
 * @param {Object} logger - Logger instance
 * @returns {Map<string, BaseProvider>} Map of provider name to instance
 */
export function createProviders(config, logger) {
  const providers = new Map();
  
  const providerConfigs = config.feeds || {};
  
  for (const [providerName, providerConfig] of Object.entries(providerConfigs)) {
    if (!providerConfig.enabled) {
      logger?.info(`Provider ${providerName} is disabled, skipping`);
      continue;
    }
    
    try {
      const ProviderClass = getProviderClass(providerName);
      const instance = new ProviderClass(providerConfig, logger);
      providers.set(providerName, instance);
      logger?.info(`Initialized provider: ${providerName}`);
    } catch (error) {
      logger?.error(`Failed to initialize provider ${providerName}: ${error.message}`);
    }
  }
  
  return providers;
}

/**
 * Get provider class by name
 * @param {string} name - Provider name
 * @returns {Class} Provider class
 */
function getProviderClass(name) {
  const className = PROVIDER_REGISTRY[name.toLowerCase()];
  if (!className) {
    throw new Error(`Unknown provider: ${name}`);
  }
  
  // Dynamic import would be better but requires async
  // For now, we'll use a simple mapping
  const providers = {
    'AbuseIPDBProvider': AbuseIPDBProvider,
    'OTXProvider': OTXProvider,
    'NVDProvider': NVDProvider,
    'OpenPhishProvider': OpenPhishProvider,
    'PhishTankProvider': PhishTankProvider,
    'URLhausProvider': URLhausProvider,
    'MITREProvider': MITREProvider
  };
  
  return providers[className];
}

export default {
  PROVIDER_REGISTRY,
  createProviders,
  BaseProvider,
  AbuseIPDBProvider,
  OTXProvider,
  NVDProvider,
  OpenPhishProvider,
  PhishTankProvider,
  URLhausProvider,
  MITREProvider,
  FeedIngestionService,
  IngestionWorker,
  feedIngestionRoutes: createFeedIngestionRoutes
};