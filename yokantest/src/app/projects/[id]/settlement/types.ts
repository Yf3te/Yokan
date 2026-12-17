export type SettlementViewKey =
  | 'overview'
  | 'asset_lineage'
  | 'fingerprint_result'
  | 'vulnerability_result'
  | 'file_leak_result'
  | 'brute_force_result'
  | 'url_derived';

export type SettlementLegacyViewKey =
  | 'alive_url_result'
  | 'dns_mapping'
  | 'asset_inventory';

export type SettlementDataPool = Record<string, any[]>;

export interface SettlementBackendSummary {
  counts: Record<string, number>;
  vulnerabilitySeverity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  verifiedVulnerabilities: number;
  fileLeakHighRiskCount: number;
}

export interface SettlementSummaryState {
  counts: Record<string, number>;
  vulnerabilitySeverity: Record<string, number>;
  verifiedVulnerabilities: number;
  fileLeakHighRiskCount: number;
}

export interface SettlementSummaryStats {
  assetInventoryCount: number;
  assetCollectionCount: number;
  vulnerabilityCount: number;
  fingerprintCount: number;
  fileLeakCount: number;
  bruteForceCount: number;
  aliveUrlCount: number;
  aliveRate: number;
  verifiedVulnerabilities: number;
  fileLeakHighRiskCount: number;
  dnsMappingCount: number;
  dnsCdnCount: number;
  loadedModuleCount: number;
  assetCounts: {
    initialInput: number;
    domains: number;
    ips: number;
    subdomains: number;
    ports: number;
    urls: number;
    aliveUrls: number;
  };
  vulnerabilitySeverity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  topVulnerabilities: Array<{
    name: string;
    severity: string;
    count: number;
    sample: string;
  }>;
  topFingerprints: Array<{
    name: string;
    count: number;
    sample: string;
  }>;
  topLeakSources: Array<{
    name: string;
    count: number;
  }>;
  recommendations: string[];
  assetFlow: Array<{
    key: string;
    label: string;
    count: number;
  }>;
}

export interface AssetLineageStageCard {
  key: string;
  label: string;
  count: number;
  samples: string[];
  accent: string;
  importKey: string;
}

export interface AssetLineageCluster {
  key: string;
  title: string;
  clusterType: 'domain' | 'host' | 'ip';
  domainCount: number;
  subdomainCount: number;
  ipCount: number;
  portCount: number;
  urlCount: number;
  aliveCount: number;
  domains: string[];
  subdomains: string[];
  ips: string[];
  ports: string[];
  urls: string[];
  evidence: string[];
}

export interface AssetLineageRow {
  key: string;
  root_domain: string;
  asset_node: string;
  ip: string;
  port: string;
  url: string;
  alive_status: string;
  source: string;
}

export interface AssetLineageViewData {
  stageCards: AssetLineageStageCard[];
  rows: AssetLineageRow[];
  clusters: AssetLineageCluster[];
}
