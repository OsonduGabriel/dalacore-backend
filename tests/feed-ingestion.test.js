import assert from 'node:assert/strict';
import test from 'node:test';
import { BaseProvider } from '../src/modules/feed-ingestion/services/providers/base.provider.js';
import { FeedIngestionService } from '../src/modules/feed-ingestion/services/feed-ingestion.service.js';
import { IngestionWorker } from '../src/modules/feed-ingestion/workers/feed-ingestion.worker.js';

const indicator = {
  type: 'domain',
  value: 'bad.example',
  canonicalValue: 'bad.example',
  classification: 'phishing',
  confidence: 90,
  sourceName: 'test-feed',
  metadata: {}
};

function providerResult(normalizedIndicators = [indicator]) {
  const now = new Date();
  return {
    status: 'success',
    startedAt: now,
    completedAt: now,
    durationMs: 0,
    recordsFetched: 1,
    recordsParsed: 1,
    recordsNormalized: normalizedIndicators.length,
    recordsStored: 0,
    errors: [],
    warnings: [],
    normalizedIndicators
  };
}

class FixtureProvider extends BaseProvider {
  constructor() {
    super({ enabled: true });
  }

  async fetch() {
    return ['raw'];
  }

  async parse(records) {
    return records;
  }

  async normalize() {
    return [indicator];
  }
}

test('feed service stores validated indicators returned by a provider', async () => {
  const stored = [];
  const service = new FeedIngestionService({
    providers: new Map([['fixture', new FixtureProvider()]]),
    storage: {
      store: async (indicators) => {
        stored.push(...indicators);
        return indicators.length;
      }
    }
  });

  const result = await service.runIngestion('fixture');

  assert.deepEqual(stored, [indicator]);
  assert.equal(result.recordsStored, 1);
});

test('feed service marks ingestion failed when configured storage fails', async () => {
  const service = new FeedIngestionService({
    providers: new Map([['test', {
      name: 'test',
      config: { enabled: true },
      ingest: async () => providerResult()
    }]]),
    storage: {
      store: async () => {
        throw new Error('database unavailable');
      }
    }
  });

  await assert.rejects(service.runIngestion('test'), /database unavailable/);
  assert.equal(service.getJobHistory()[0].status, 'failed');
});

test('worker releases completed jobs and uses available concurrency', async () => {
  let activeJobs = 0;
  let maximumActiveJobs = 0;
  const worker = new IngestionWorker({
    service: {
      runIngestion: async () => {
        activeJobs += 1;
        maximumActiveJobs = Math.max(maximumActiveJobs, activeJobs);
        await new Promise(resolve => setTimeout(resolve, 10));
        activeJobs -= 1;
        return {};
      }
    },
    config: { concurrency: 2, pollInterval: 1000 }
  });

  worker.addJobs([
    { provider: 'one' },
    { provider: 'two' },
    { provider: 'three' }
  ]);
  worker.start();

  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('worker did not finish queued jobs')), 1000);
    worker.on('job:completed', () => {
      if (worker.stats.succeeded === 3) {
        clearTimeout(timeout);
        resolve();
      }
    });
  });
  await worker.stop();

  assert.equal(maximumActiveJobs, 2);
  assert.equal(worker.getStats().processing, 0);
});
