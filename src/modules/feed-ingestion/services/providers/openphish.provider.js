/**
 * OpenPhish Provider
 * Fetches phishing URLs from OpenPhish feed.
 * Documentation: https://openphish.com/
 */

import { BaseProvider } from './base.provider.js';

export class OpenPhishProvider extends BaseProvider {
  constructor(config, logger) {
    super(config, logger);
    this.name = 'openphish';
    this.baseUrl = config.baseUrl || 'https://openphish.com/feed.txt';
    this.usePaidFeed = config.usePaidFeed || false;
    this.paidFeedUrl = config.paidFeedUrl;
  }

  validateConfig() {
    if (this.usePaidFeed && !this.paidFeedUrl) {
      throw new Error('Paid feed URL is required when usePaidFeed is true');
    }
  }

  async fetch() {
    await this.enforceRateLimit();
    this.validateConfig();

    const url = this.usePaidFeed ? this.paidFeedUrl : this.baseUrl;

    this.logger?.debug(`Fetching OpenPhish feed from ${url}`);

    const response = await fetch(url, {
      method: 'GET',
      headers: {
        'Accept': 'text/plain',
        'User-Agent': 'DalaCore-FeedIngestion/1.0'
      },
      signal: AbortSignal.timeout(this.config.timeout || 30000)
    });

    if (!response.ok) {
      if (response.status === 429) {
        throw new Error('OpenPhish rate limit exceeded');
      }
      throw new Error(`OpenPhish feed error: ${response.status} ${response.statusText}`);
    }

    const text = await response.text();
    // Parse line-separated URLs
    return text.split('\n')
      .map(line => line.trim())
      .filter(line => line && !line.startsWith('#'));
  }

  async parse(rawUrls) {
    return rawUrls.map(url => ({
      type: 'url',
      value: url,
      rawType: 'url',
      sourceUrl: 'https://openphish.com/',
      metadata: {
        feedType: this.usePaidFeed ? 'paid' : 'community'
      }
    }));
  }

  async normalize(parsedIndicators) {
    const normalized = [];

    for (const parsed of parsedIndicators) {
      try {
        const canonicalValue = this.canonicalizeValue(parsed.type, parsed.value);

        normalized.push({
          type: parsed.type,
          value: parsed.value,
          canonicalValue,
          classification: 'phishing',
          confidence: this.usePaidFeed ? 95 : 85,
          sourceName: 'OpenPhish',
          sourceUrl: parsed.sourceUrl,
          metadata: {
            feedType: parsed.metadata?.feedType
          },
          provenance: {
            sourceId: 'openphish',
            sourceName: 'OpenPhish',
            sourceType: 'threat_intelligence_feed',
            retrievedAt: new Date(),
            originalRecord: parsed
          }
        });
      } catch (error) {
        this.logger?.warn(`Failed to normalize OpenPhish indicator: ${error.message}`);
      }
    }

    return normalized;
  }

  canonicalizeValue(type, value) {
    if (type === 'url') {
      try {
        const url = new URL(value);
        url.host = url.host.toLowerCase();
        if ((url.protocol === 'http:' && url.port === '80') ||
            (url.protocol === 'https:' && url.port === '443')) {
          url.port = '';
        }
        url.hash = '';
        return url.toString();
      } catch {
        return value.toLowerCase();
      }
    }
    return value;
  }
}

export default OpenPhishProvider;