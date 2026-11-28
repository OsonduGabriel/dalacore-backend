/**
 * AlienVault OTX Provider
 * Fetches threat intelligence pulses from AlienVault OTX API.
 * Documentation: https://otx.alienvault.com/api
 */

import { BaseProvider } from './base.provider.js';

export class OTXProvider extends BaseProvider {
  constructor(config, logger) {
    super(config, logger);
    this.name = 'otx';
    this.baseUrl = config.baseUrl || 'https://otx.alienvault.com/api/v1';
    this.apiKey = config.apiKey;
    this.pulsesLimit = config.pulsesLimit || 100;
    this.since = config.since;
  }

  validateConfig() {
    if (!this.apiKey) {
      throw new Error('OTX API key is required');
    }
  }

  async fetch() {
    await this.enforceRateLimit();
    this.validateConfig();

    const headers = {
      'X-OTX-API-KEY': this.apiKey,
      'Accept': 'application/json',
      'User-Agent': 'DalaCore-FeedIngestion/1.0'
    };

    const params = new URLSearchParams({
      limit: this.pulsesLimit.toString()
    });

    if (this.since) {
      params.append('since', this.since.toISOString());
    }

    const url = `${this.baseUrl}/pulses/subscribed?${params.toString()}`;

    this.logger?.debug(`Fetching OTX pulses from ${url}`);

    const response = await fetch(url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(this.config.timeout || 30000)
    });

    if (!response.ok) {
      if (response.status === 401) {
        throw new Error('OTX API authentication failed: Invalid API key');
      }
      if (response.status === 429) {
        throw new Error('OTX API rate limit exceeded');
      }
      throw new Error(`OTX API error: ${response.status} ${response.statusText}`);
    }

    const data = await response.json();
    return data.results || [];
  }
async parse(rawPulses) {
    const indicators = [];

    for (const pulse of rawPulses) {
      if (!pulse.indicators || !Array.isArray(pulse.indicators)) {
        continue;
      }

      for (const indicator of pulse.indicators) {
        try {
          const parsed = this.parseIndicator(indicator, pulse);
          if (parsed) {
            indicators.push(parsed);
          }
        } catch (error) {
          this.logger?.warn(`Failed to parse OTX indicator: ${error.message}`);
        }
      }
    }

    return indicators;
  }

  parseIndicator(indicator, pulse) {
    const type = this.mapIndicatorType(indicator.type);
    if (!type) {
      return null;
    }

    let value = indicator.indicator;
    if (!value || typeof value !== 'string') {
      return null;
    }

    value = value.trim();
    if (!this.isValidIndicatorValue(type, value)) {
      return null;
    }

    return {
      type,
      value,
      rawType: indicator.type,
      pulseId: pulse.id,
      pulseName: pulse.name,
      pulseDescription: pulse.description,
      pulseTags: pulse.tags || [],
      pulseCreated: pulse.created,
      pulseModified: pulse.modified,
      pulseAuthor: pulse.author_name,
      confidence: this.calculateConfidence(indicator, pulse),
      classification: this.determineClassification(indicator, pulse),
      sourceUrl: `https://otx.alienvault.com/pulse/${pulse.id}`,
      metadata: {
        pulseId: pulse.id,
        pulseRevision: pulse.revision,
        isActive: pulse.is_active,
        indicatorId: indicator.id,
        indicatorCreated: indicator.created,
        indicatorDescription: indicator.description,
        indicatorAccessType: indicator.access_type,
        indicatorAccessReason: indicator.access_reason,
        malwareFamilies: indicator.malware_families || [],
        industries: indicator.industries || [],
        attackIds: indicator.attack_ids || []
      }
    };
  }

  mapIndicatorType(otxType) {
    const typeMap = {
      'domain': 'domain',
      'hostname': 'domain',
      'IPv4': 'ip',
      'IPv6': 'ip',
      'CIDR': 'cidr',
      'URL': 'url',
      'FileHash-MD5': 'hash',
      'FileHash-SHA1': 'hash',
      'FileHash-SHA256': 'hash',
      'FileHash-IMPHASH': 'hash',
      'FileHash-PEHASH': 'hash',
      'CVE': 'cve',
      'email': 'email',
      'mutex': 'mutex',
      'registry': 'registry',
      'URI': 'url',
      'YARA': 'yara'
    };

    return typeMap[otxType] || null;
  }

  isValidIndicatorValue(type, value) {
    switch (type) {
      case 'domain':
        return /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/.test(value);
      case 'ip':
        return /^(\d{1,3}\.){3}\d{1,3}$/.test(value) || /^[0-9a-fA-F:]+$/.test(value);
      case 'cidr':
        return /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(value) || /^[0-9a-fA-F:]+\/\d{1,3}$/.test(value);
      case 'url':
        try { new URL(value); return true; } catch { return false; }
      case 'hash':
        return /^[a-fA-F0-9]{32,64}$/.test(value);
      default:
        return true;
    }
  }

  calculateConfidence(indicator, pulse) {
    let confidence = 50;

    if (pulse.is_active) confidence += 10;
    if (pulse.tags && pulse.tags.length > 0) confidence += 5;
    if (indicator.malware_families && indicator.malware_families.length > 0) confidence += 15;
    if (indicator.attack_ids && indicator.attack_ids.length > 0) confidence += 10;
    if (indicator.description && indicator.description.length > 50) confidence += 5;

    if (pulse.modified) {
      const ageDays = (Date.now() - new Date(pulse.modified).getTime()) / (1000 * 60 * 60 * 24);
      if (ageDays > 365) confidence -= 20;
      else if (ageDays > 180) confidence -= 10;
      else if (ageDays > 30) confidence -= 5;
    }

    return Math.min(100, Math.max(0, confidence));
  }

  determineClassification(indicator, pulse) {
    const tags = (pulse.tags || []).map(t => t.toLowerCase());
    const description = (pulse.description || '').toLowerCase();
    const indicatorDesc = (indicator.description || '').toLowerCase();
    const combined = [...tags, description, indicatorDesc].join(' ');

    if (combined.includes('phishing') || combined.includes('credential')) {
      return 'phishing';
    }
    if (combined.includes('c2') || combined.includes('command and control') || combined.includes('c&c')) {
      return 'c2';
    }
    if (combined.includes('malware') || combined.includes('trojan') || combined.includes('ransomware') || combined.includes('botnet')) {
      return 'malware_distribution';
    }
    if (combined.includes('tracker') || combined.includes('adware') || combined.includes('analytics') || combined.includes('advertising')) {
      return 'tracker';
    }
    if (combined.includes('benign') || combined.includes('whitelist') || combined.includes('safe')) {
      return 'benign';
    }
    if (combined.includes('suspicious') || combined.includes('anomalous')) {
      return 'suspicious';
    }

    return 'unknown';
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
          classification: parsed.classification,
          confidence: parsed.confidence,
          sourceName: 'AlienVault OTX',
          sourceUrl: parsed.sourceUrl,
          firstSeen: parsed.pulseCreated ? new Date(parsed.pulseCreated) : undefined,
          lastSeen: parsed.pulseModified ? new Date(parsed.pulseModified) : undefined,
          metadata: {
            pulseId: parsed.pulseId,
            pulseName: parsed.pulseName,
            pulseTags: parsed.pulseTags,
            rawType: parsed.rawType,
            malwareFamilies: parsed.metadata?.malwareFamilies,
            attackIds: parsed.metadata?.attackIds,
            industries: parsed.metadata?.industries
          },
          provenance: {
            sourceId: 'otx',
            sourceName: 'AlienVault OTX',
            sourceType: 'threat_intelligence_feed',
            retrievedAt: new Date(),
            originalRecord: parsed
          }
        });
      } catch (error) {
        this.logger?.warn(`Failed to normalize OTX indicator: ${error.message}`);
      }
    }

    return normalized;
  }

  canonicalizeValue(type, value) {
    switch (type) {
      case 'domain':
        return value.toLowerCase().replace(/^\*/, '').replace(/^\./, '');
      case 'url':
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
      case 'ip':
        return value.toLowerCase();
      case 'cidr':
        return value.toLowerCase();
      case 'hash':
        return value.toLowerCase();
      default:
        return value;
    }
  }
}

export default OTXProvider;