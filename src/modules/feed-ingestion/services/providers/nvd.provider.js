/**
 * NIST NVD Provider
 * Fetches CVE data from NIST National Vulnerability Database.
 * Documentation: https://nvd.nist.gov/developers
 */

import { BaseProvider } from './base.provider.js';

export class NVDProvider extends BaseProvider {
  constructor(config, logger) {
    super(config, logger);
    this.name = 'nvd';
    this.baseUrl = config.baseUrl || 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    this.apiKey = config.apiKey;
    this.resultsPerPage = config.resultsPerPage || 2000;
    this.startIndex = config.startIndex || 0;
    this.pubStartDate = config.pubStartDate;
    this.pubEndDate = config.pubEndDate;
  }

  validateConfig() {
    // API key is optional but increases rate limits
  }

  async fetch() {
    await this.enforceRateLimit();
    this.validateConfig();

    const headers = {
      'Accept': 'application/json',
      'User-Agent': 'DalaCore-FeedIngestion/1.0'
    };

    if (this.apiKey) {
      headers['apiKey'] = this.apiKey;
    }

    const params = new URLSearchParams({
      resultsPerPage: this.resultsPerPage.toString(),
      startIndex: this.startIndex.toString()
    });

    if (this.pubStartDate) {
      params.append('pubStartDate', this.pubStartDate.toISOString());
    }
    if (this.pubEndDate) {
      params.append('pubEndDate', this.pubEndDate.toISOString());
    }

    const url = `${this.baseUrl}?${params.toString()}`;

    this.logger?.debug(`Fetching NVD CVEs from ${url}`);

    const response = await fetch(url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(this.config.timeout || 60000)
    });

    if (!response.ok) {
      if (response.status === 403) {
        throw new Error('NVD API access forbidden: Check API key');
      }
      if (response.status === 429) {
        throw new Error('NVD API rate limit exceeded');
      }
      throw new Error(`NVD API error: ${response.status} ${response.statusText}`);
    }

    const data = await response.json();
    return data.vulnerabilities || [];
  }

  async parse(rawCVEs) {
    return rawCVEs.map(cveRecord => {
      const cve = cveRecord.cve;
      const metrics = cve.metrics || {};
      const descriptions = cve.descriptions || [];
      const references = cve.references || [];
      const weaknesses = cve.weaknesses || [];

      const description = descriptions.find(d => d.lang === 'en')?.value ||
                         descriptions[0]?.value ||
                         'No description available';

      let cvssScore = 0;
      let cvssVector = '';
      let severity = 'UNKNOWN';

      if (metrics.cvssMetricV31 && metrics.cvssMetricV31.length > 0) {
        const cvss = metrics.cvssMetricV31[0].cvssData;
        cvssScore = cvss.baseScore;
        cvssVector = cvss.vectorString;
        severity = cvss.baseSeverity;
      } else if (metrics.cvssMetricV30 && metrics.cvssMetricV30.length > 0) {
        const cvss = metrics.cvssMetricV30[0].cvssData;
        cvssScore = cvss.baseScore;
        cvssVector = cvss.vectorString;
        severity = cvss.baseSeverity;
      } else if (metrics.cvssMetricV2 && metrics.cvssMetricV2.length > 0) {
        const cvss = metrics.cvssMetricV2[0].cvssData;
        cvssScore = cvss.baseScore;
        cvssVector = cvss.vectorString;
        severity = cvss.baseSeverity;
      }

      const cweIds = weaknesses
        .flatMap(w => w.description || [])
        .filter(d => d.lang === 'en')
        .map(d => d.value)
        .filter(v => v.startsWith('CWE-'));

      return {
        type: 'cve',
        value: cve.id,
        rawType: 'cve',
        cveId: cve.id,
        description,
        cvssScore,
        cvssVector,
        severity,
        cweIds,
        published: cve.published,
        lastModified: cve.lastModified,
        references: references.map(r => r.url).filter(Boolean),
        sourceUrl: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
        metadata: {
          cveId: cve.id,
          description,
          cvssScore,
          cvssVector,
          severity,
          cweIds,
          published: cve.published,
          lastModified: cve.lastModified,
          references: references.map(r => r.url).filter(Boolean),
          vendorComments: cve.vendorComments,
          configurations: cve.configurations
        }
      };
    });
  }
async normalize(parsedIndicators) {
    const normalized = [];

    for (const parsed of parsedIndicators) {
      try {
        const canonicalValue = parsed.value.toUpperCase();

        normalized.push({
          type: 'cve',
          value: parsed.value,
          canonicalValue,
          classification: 'unknown',
          confidence: this.calculateConfidence(parsed),
          sourceName: 'NIST NVD',
          sourceUrl: parsed.sourceUrl,
          firstSeen: parsed.published ? new Date(parsed.published) : undefined,
          lastSeen: parsed.lastModified ? new Date(parsed.lastModified) : undefined,
          metadata: {
            cveId: parsed.cveId,
            description: parsed.description,
            cvssScore: parsed.cvssScore,
            cvssVector: parsed.cvssVector,
            severity: parsed.severity,
            cweIds: parsed.cweIds,
            references: parsed.references
          },
          provenance: {
            sourceId: 'nvd',
            sourceName: 'NIST NVD',
            sourceType: 'vulnerability_database',
            retrievedAt: new Date(),
            originalRecord: parsed
          }
        });
      } catch (error) {
        this.logger?.warn(`Failed to normalize NVD CVE: ${error.message}`);
      }
    }

    return normalized;
  }

  calculateConfidence(parsed) {
    if (parsed.cvssScore >= 9.0) return 95;
    if (parsed.cvssScore >= 7.0) return 90;
    if (parsed.cvssScore >= 4.0) return 80;
    if (parsed.cvssScore > 0) return 70;
    return 60;
  }

  canonicalizeValue(type, value) {
    if (type === 'cve') {
      return value.toUpperCase();
    }
    return value;
  }
}

export default NVDProvider;