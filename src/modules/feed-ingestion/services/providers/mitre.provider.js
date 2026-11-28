/**
 * MITRE ATT&CK Provider
 * Fetches MITRE ATT&CK framework data (Enterprise, Mobile, ICS).
 * Documentation: https://attack.mitre.org/
 */

import { BaseProvider } from './base.provider.js';

export class MITREProvider extends BaseProvider {
  constructor(config, logger) {
    super(config, logger);
    this.name = 'mitre';
    this.baseUrl = config.baseUrl || 'https://raw.githubusercontent.com/mitre/cti/master';
    this.enterpriseAttackUrl = config.enterpriseAttackUrl || 
      'https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json';
    this.mobileAttackUrl = config.mobileAttackUrl || 
      'https://raw.githubusercontent.com/mitre/cti/master/mobile-attack/mobile-attack.json';
    this.icsAttackUrl = config.icsAttackUrl || 
      'https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json';
  }

  validateConfig() {
    // No API key required for public GitHub raw files
  }

  async fetch() {
    await this.enforceRateLimit();
    this.validateConfig();

    const urls = [
      { name: 'enterprise', url: this.enterpriseAttackUrl },
      { name: 'mobile', url: this.mobileAttackUrl },
      { name: 'ics', url: this.icsAttackUrl }
    ];

    const allObjects = [];

    for (const { name, url } of urls) {
      try {
        this.logger?.debug(`Fetching MITRE ${name} ATT&CK from ${url}`);

        const response = await fetch(url, {
          method: 'GET',
          headers: {
            'Accept': 'application/json',
            'User-Agent': 'DalaCore-FeedIngestion/1.0'
          },
          signal: AbortSignal.timeout(this.config.timeout || 60000)
        });

        if (!response.ok) {
          this.logger?.warn(`Failed to fetch MITRE ${name} ATT&CK: ${response.status}`);
          continue;
        }

        const data = await response.json();
        if (data.objects && Array.isArray(data.objects)) {
          data.objects.forEach(obj => {
            obj.matrix = name;
          });
          allObjects.push(...data.objects);
        }
      } catch (error) {
        this.logger?.error(`Error fetching MITRE ${name} ATT&CK: ${error.message}`);
      }
    }

    return allObjects;
  }

  async parse(rawObjects) {
    const relevantTypes = ['attack-pattern', 'malware', 'tool', 'intrusion-set', 'course-of-action'];
    
    return rawObjects
      .filter(obj => relevantTypes.includes(obj.type))
      .map(obj => ({
        type: this.mapStixType(obj.type),
        value: this.extractPrimaryValue(obj),
        rawType: obj.type,
        stixId: obj.id,
        name: obj.name,
        description: obj.description,
        matrix: obj.matrix,
        platform: obj.x_mitre_platforms || [],
        tactics: obj.kill_chain_phases?.map(p => p.phase_name) || [],
        aliases: obj.aliases || obj.x_mitre_aliases || [],
        externalReferences: obj.external_references || [],
        deprecated: obj.x_mitre_deprecated || false,
        version: obj.x_mitre_version,
        created: obj.created,
        modified: obj.modified,
        sourceUrl: this.getReferenceUrl(obj),
        metadata: {
          stixId: obj.id,
          stixType: obj.type,
          name: obj.name,
          description: obj.description,
          matrix: obj.matrix,
          platforms: obj.x_mitre_platforms || [],
          tactics: obj.kill_chain_phases?.map(p => p.phase_name) || [],
          aliases: obj.aliases || obj.x_mitre_aliases || [],
          externalReferences: obj.external_references || [],
          deprecated: obj.x_mitre_deprecated || false,
          version: obj.x_mitre_version,
          dataSources: obj.x_mitre_data_sources || [],
          detection: obj.x_mitre_detection,
          permissionsRequired: obj.x_mitre_permissions_required || []
        }
      }));
  }

  mapStixType(stixType) {
    const typeMap = {
      'attack-pattern': 'technique',
      'malware': 'malware',
      'tool': 'tool',
      'intrusion-set': 'group',
      'course-of-action': 'mitigation'
    };
    return typeMap[stixType] || 'unknown';
  }

  extractPrimaryValue(obj) {
    if (obj.type === 'attack-pattern') {
      const extRef = obj.external_references?.find(r => r.source_name === 'mitre-attack');
      if (extRef?.external_id) {
        return extRef.external_id;
      }
    }
    if (obj.external_references && obj.external_references.length > 0) {
      const mitreRef = obj.external_references.find(r => 
        r.source_name === 'mitre-attack' || 
        r.source_name === 'mitre-mobile-attack' || 
        r.source_name === 'mitre-ics-attack'
      );
      if (mitreRef?.external_id) {
        return mitreRef.external_id;
      }
    }
    return obj.name || obj.id;
  }

  getReferenceUrl(obj) {
    const extRef = obj.external_references?.find(r => r.source_name?.includes('mitre'));
    if (extRef?.url) {
      return extRef.url;
    }
    const matrix = obj.matrix || 'enterprise';
    return `https://attack.mitre.org/${matrix === 'enterprise' ? '' : matrix + '/'}`;
  }
}

export default MITREProvider;