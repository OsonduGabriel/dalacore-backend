/**
 * PhishTank Provider
 * Fetches phishing data from PhishTank API.
 * Documentation: https://www.phishtank.com/developer_info.php
 */

import { BaseProvider } from './base.provider.js';

export class PhishTankProvider extends BaseProvider {
  constructor(config, logger) {
    super(config, logger);
    this.name = 'phishtank';
    this.baseUrl = config.baseUrl || 'https://data.phishtank.com/data';
    this.apiKey = config.apiKey;
    this.format = config.format || 'json';
  }

  validateConfig() {
    // API key is optional but recommended for higher rate limits
  }

  async fetch() {
    await this.enforceRateLimit();
    this.validateConfig();

    // PhishTank provides data dumps; we'll use the online API for verified phish
    const params = new URLSearchParams({
      format: this.format
    });

    if (this.apiKey) {
      params.append('app_key', this.apiKey);
    }

    // Get verified phishing URLs
    const url = `${this.baseUrl}/online-valid.json`;

    this.logger?.debug(`Fetching PhishTank data from ${url}`);

    const response = await fetch(url, {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'User-Agent': 'DalaCore-FeedIngestion/1.0'
      },
      signal: AbortSignal.timeout(this.config.timeout || 60000)
    });

    if (!response.ok) {
      if (response.status === 429) {
        throw new Error('PhishTank rate limit exceeded');
      }
      throw new Error(`PhishTank API error: ${response.status} ${response.statusText}`);
    }

    const data = await response.json();
    return Array.isArray(data) ? data : [];
  }

  async parse(rawData) {
    return rawData
      .filter(record => record.verified === 'yes' || record.verified === true)
      .map(record => ({
        type: 'url',
        value: record.url,
        rawType: 'url',
        phishId: record.phish_id,
        verified: record.verified,
        verifiedAt: record.verified_at,
        target: record.target,
        online: record.online,
        detailsUrl: `https://www.phishtank.com/phish_detail.php?phish_id=${record.phish_id}`,
        sourceUrl: 'https://www.phishtank.com/',
        metadata: {
          phishId: record.phish_id,
          verified: record.verified,
          verifiedAt: record.verified_at,
          target: record.target,
          online: record.online,
          submittedBy: record.submitted_by,
          ipAddress: record.ip_address,
          cidrBlock: record.cidr_block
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
          confidence: 90,
          sourceName: 'PhishTank',
          sourceUrl: parsed.sourceUrl,
          firstSeen: parsed.verifiedAt ? new Date(parsed.verifiedAt) : undefined,
          lastSeen: parsed.verifiedAt ? new Date(parsed.verifiedAt) : undefined,
          metadata: {
            phishId: parsed.phishId,
            target: parsed.target,
            online: parsed.online,
            submittedBy: parsed.metadata?.submittedBy,
            ipAddress: parsed.metadata?.ipAddress,
            cidrBlock: parsed.metadata?.cidrBlock
          },
          provenance: {
            sourceId: 'phishtank',
            sourceName: 'PhishTank',
            sourceType: 'threat_intelligence_feed',
            retrievedAt: new Date(),
            originalRecord: parsed
          }
        });
      } catch (error) {
        this.logger?.warn(`Failed to normalize PhishTank indicator: ${error.message}`);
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

export default PhishTankProvider;