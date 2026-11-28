/**
 * URLhaus Provider
 * Fetches malware URLs from URLhaus API.
 * Documentation: https://urlhaus-api.abuse.ch/
 */

import { BaseProvider } from './base.provider.js';

export class URLhausProvider extends BaseProvider {
  constructor(config, logger) {
    super(config, logger);
    this.name = 'urlhaus';
    this.baseUrl = config.baseUrl || 'https://urlhaus-api.abuse.ch/v1';
    this.payloadType = config.payloadType || 'recent';
  }

  validateConfig() {
    // No API key required for public API
  }

  async fetch() {
    await this.enforceRateLimit();
    this.validateConfig();

    let url;
    switch (this.payloadType) {
      case 'recent':
        url = `${this.baseUrl}/urls/recent/limit/1000/`;
        break;
      case 'online':
        url = `${this.baseUrl}/urls/online/`;
        break;
      case 'all':
      default:
        url = `${this.baseUrl}/payloads/recent/limit/1000/`;
        break;
    }

    this.logger?.debug(`Fetching URLhaus data from ${url}`);

    const response = await fetch(url, {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'User-Agent': 'DalaCore-FeedIngestion/1.0'
      },
      signal: AbortSignal.timeout(this.config.timeout || 30000)
    });

    if (!response.ok) {
      if (response.status === 429) {
        throw new Error('URLhaus rate limit exceeded');
      }
      throw new Error(`URLhaus API error: ${response.status} ${response.statusText}`);
    }

    const data = await response.json();

    if (this.payloadType === 'all' || this.payloadType === 'recent') {
      return data.payloads || [];
    }
    return data.urls || [];
  }

  async parse(rawData) {
    return rawData.map(record => {
      const url = record.url || record.urlhaus_url;
      const payload = record.payload || record;

      return {
        type: 'url',
        value: url,
        rawType: 'url',
        urlStatus: record.url_status || payload.url_status,
        threat: record.threat || payload.threat,
        tags: record.tags || payload.tags || [],
        dateAdded: record.date_added || payload.date_added,
        reporter: record.reporter || payload.reporter,
        urlhausReference: record.urlhaus_reference || payload.urlhaus_reference,
        sourceUrl: `https://urlhaus.abuse.ch/url/${record.id || payload.id}/`,
        metadata: {
          id: record.id || payload.id,
          urlStatus: record.url_status || payload.url_status,
          threat: record.threat || payload.threat,
          tags: record.tags || payload.tags,
          dateAdded: record.date_added || payload.date_added,
          reporter: record.reporter || payload.reporter,
          fileType: record.file_type || payload.file_type,
          signature: record.signature || payload.signature,
          sha256: record.sha256_hash || payload.sha256_hash,
          md5: record.md5_hash || payload.md5_hash,
          sha1: record.sha1_hash || payload.sha1_hash
        }
      };
    }).filter(item => item.value);
  }
async normalize(parsedIndicators) {
    const normalized = [];

    for (const parsed of parsedIndicators) {
      try {
        const canonicalValue = this.canonicalizeValue(parsed.type, parsed.value);

        const classification = this.determineClassification(parsed);
        const confidence = this.calculateConfidence(parsed);

        normalized.push({
          type: parsed.type,
          value: parsed.value,
          canonicalValue,
          classification,
          confidence,
          sourceName: 'URLhaus',
          sourceUrl: parsed.sourceUrl,
          firstSeen: parsed.dateAdded ? new Date(parsed.dateAdded) : undefined,
          lastSeen: parsed.dateAdded ? new Date(parsed.dateAdded) : undefined,
          metadata: {
            threat: parsed.threat,
            tags: parsed.tags,
            urlStatus: parsed.urlStatus,
            reporter: parsed.reporter,
            fileType: parsed.metadata?.fileType,
            signature: parsed.metadata?.signature,
            sha256: parsed.metadata?.sha256,
            md5: parsed.metadata?.md5,
            sha1: parsed.metadata?.sha1
          },
          provenance: {
            sourceId: 'urlhaus',
            sourceName: 'URLhaus',
            sourceType: 'threat_intelligence_feed',
            retrievedAt: new Date(),
            originalRecord: parsed
          }
        });
      } catch (error) {
        this.logger?.warn(`Failed to normalize URLhaus indicator: ${error.message}`);
      }
    }

    return normalized;
  }

  determineClassification(parsed) {
    const threat = (parsed.threat || '').toLowerCase();
    const tags = (parsed.tags || []).map(t => t.toLowerCase());
    const combined = [threat, ...tags].join(' ');

    if (combined.includes('phishing') || combined.includes('credential')) {
      return 'phishing';
    }
    if (combined.includes('c2') || combined.includes('command') || combined.includes('botnet')) {
      return 'c2';
    }
    if (combined.includes('malware') || combined.includes('trojan') || combined.includes('ransomware') || combined.includes('dropper') || combined.includes('loader')) {
      return 'malware_distribution';
    }
    if (combined.includes('tracker') || combined.includes('adware')) {
      return 'tracker';
    }

    return 'malware_distribution';
  }

  calculateConfidence(parsed) {
    let confidence = 80;

    if (parsed.urlStatus === 'online') confidence += 10;
    if (parsed.tags && parsed.tags.length > 0) confidence += 5;
    if (parsed.metadata?.sha256) confidence += 5;

    return Math.min(100, Math.max(0, confidence));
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

export default URLhausProvider;