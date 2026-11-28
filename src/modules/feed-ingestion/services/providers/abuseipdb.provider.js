/**
 * AbuseIPDB Provider
 * Fetches abusive IP addresses from AbuseIPDB API.
 * Documentation: https://docs.abuseipdb.com/
 */

import { BaseProvider } from './base.provider.js';

export class AbuseIPDBProvider extends BaseProvider {
  constructor(config, logger) {
    super(config, logger);
    this.name = 'abuseipdb';
    this.baseUrl = config.baseUrl || 'https://api.abuseipdb.com/api/v2';
    this.apiKey = config.apiKey;
    this.confidenceMinimum = config.confidenceMinimum || 25;
    this.limit = config.limit || 10000;
  }

  validateConfig() {
    if (!this.apiKey) {
      throw new Error('AbuseIPDB API key is required');
    }
  }

  async fetch() {
    await this.enforceRateLimit();
    this.validateConfig();

    const headers = {
      'Key': this.apiKey,
      'Accept': 'application/json',
      'User-Agent': 'DalaCore-FeedIngestion/1.0'
    };

    const params = new URLSearchParams({
      confidenceMinimum: this.confidenceMinimum.toString(),
      limit: this.limit.toString()
    });

    const url = `${this.baseUrl}/blacklist?${params.toString()}`;

    this.logger?.debug(`Fetching AbuseIPDB blacklist from ${url}`);

    const response = await fetch(url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(this.config.timeout || 30000)
    });

    if (!response.ok) {
      if (response.status === 401) {
        throw new Error('AbuseIPDB API authentication failed: Invalid API key');
      }
      if (response.status === 429) {
        throw new Error('AbuseIPDB API rate limit exceeded');
      }
      throw new Error(`AbuseIPDB API error: ${response.status} ${response.statusText}`);
    }

    const data = await response.json();
    return data.data || [];
  }

  async parse(rawData) {
    return rawData.map(record => ({
      type: 'ip',
      value: record.ipAddress,
      rawType: 'ipv4',
      confidence: record.abuseConfidenceScore,
      countryCode: record.countryCode,
      countryName: record.countryName,
      usageType: record.usageType,
      isp: record.isp,
      domain: record.domain,
      hostnames: record.hostnames || [],
      totalReports: record.totalReports,
      lastReportedAt: record.lastReportedAt,
      sourceUrl: `https://www.abuseipdb.com/check/${record.ipAddress}`,
      metadata: {
        abuseConfidenceScore: record.abuseConfidenceScore,
        countryCode: record.countryCode,
        usageType: record.usageType,
        isp: record.isp,
        domain: record.domain,
        hostnames: record.hostnames,
        totalReports: record.totalReports,
        numDistinctUsers: record.numDistinctUsers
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
          classification: this.determineClassification(parsed),
          confidence: parsed.confidence,
          sourceName: 'AbuseIPDB',
          sourceUrl: parsed.sourceUrl,
          firstSeen: parsed.lastReportedAt ? new Date(parsed.lastReportedAt) : undefined,
          lastSeen: parsed.lastReportedAt ? new Date(parsed.lastReportedAt) : undefined,
          metadata: {
            countryCode: parsed.countryCode,
            countryName: parsed.countryName,
            usageType: parsed.usageType,
            isp: parsed.isp,
            domain: parsed.domain,
            hostnames: parsed.hostnames,
            totalReports: parsed.totalReports,
            abuseConfidenceScore: parsed.metadata?.abuseConfidenceScore
          },
          provenance: {
            sourceId: 'abuseipdb',
            sourceName: 'AbuseIPDB',
            sourceType: 'threat_intelligence_feed',
            retrievedAt: new Date(),
            originalRecord: parsed
          }
        });
      } catch (error) {
        this.logger?.warn(`Failed to normalize AbuseIPDB indicator: ${error.message}`);
      }
    }

    return normalized;
  }

  determineClassification(parsed) {
    const confidence = parsed.confidence || 0;
    const usageType = (parsed.usageType || '').toLowerCase();

    if (usageType.includes('spam') || usageType.includes('phishing')) {
      return 'phishing';
    }
    if (usageType.includes('botnet') || usageType.includes('c2') || usageType.includes('command')) {
      return 'c2';
    }
    if (usageType.includes('malware') || usageType.includes('trojan') || usageType.includes('ransomware')) {
      return 'malware_distribution';
    }
    if (usageType.includes('tracker') || usageType.includes('adware') || usageType.includes('analytics')) {
      return 'tracker';
    }
    if (confidence >= 75) {
      return 'suspicious';
    }
    if (confidence >= 50) {
      return 'suspicious';
    }

    return 'unknown';
  }

  canonicalizeValue(type, value) {
    if (type === 'ip') {
      return value.toLowerCase();
    }
    return value;
  }
}

export default AbuseIPDBProvider;