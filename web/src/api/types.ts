/** Shapes of the read-only /v1 API (api/v1.py, core/stats.py). */

export interface ViewInfo {
  default: boolean;
  included: string[];
  excluded: string[];
}

export interface Count {
  value: string;
  count: number;
}

export interface CollectionRun {
  finished_at: string | null;
  started_at: string;
  status: string;
}

export interface Overview {
  view: ViewInfo;
  tiles: {
    total: number;
    vulnerabilities: number;
    vulnerabilities_classic: number;
    vulnerabilities_ai_specific: number;
    vulnerabilities_ai_unclassified: number;
    vulnerabilities_kev: number;
    distinct_products: number;
    last_collection: { last_success: CollectionRun | null; last_run: CollectionRun | null };
  };
  agents: {
    linked: number;
    agent_specific: number;
    classic: number;
    undetermined: number;
    by_item_type: Record<string, number>;
  };
  by_source: Count[];
  by_item_type: Count[];
}

export interface Axis {
  total: number;
  categories: Count[];
  out_of_category: Count[];
  low_confidence_share: number;
}

export interface Axes {
  view: ViewInfo;
  item_type: string | null;
  weakness: Axis;
  ai: Axis;
  asi: Axis;
}

export interface Products {
  vulnerabilities: number;
  distinct_products: number;
  top: { product: string; count: number; product_sources: string[] }[];
}

/** One row of GET /v1/threats (core.stats.LIST_COLUMNS). */
export interface ThreatListItem {
  threat_id: string;
  title: string | null;
  source: string;
  item_type: string | null;
  published_at: string | null;
  published_precision: string | null;
  severity: string | null;
  severity_source: string | null;
  cvss_score: number | null;
  weakness_class: string | null;
  weakness_confidence: string | null;
  ai_category: string | null;
  ai_confidence: string | null;
  asi_category: string | null;
  asi_confidence: string | null;
  product: string | null;
  vendor: string | null;
  product_source: string | null;
  kev_date_added: string | null;
  kev_ransomware_use: string | null;
  record_flags: string[] | null;
  url: string | null;
}

export interface ThreatList {
  view: ViewInfo;
  total: number;
  page: number;
  page_size: number;
  pages: number;
  returned: number;
  has_previous: boolean;
  has_next: boolean;
  truncated: boolean;
  items: ThreatListItem[];
}

/** GET /v1/threats/{id}: the whole record, its exclusions and its linked duplicates. */
export interface ThreatDetail extends ThreatListItem {
  description: string | null;
  collected_at: string | null;
  created_at: string | null;
  cve_aliases: string[] | null;
  cwe_ids: string[] | null;
  cvss_vector: string | null;
  severity_label: string | null;
  canonical_id: string | null;
  relevance_reason: string | null;
  weakness_method: string | null;
  ai_method: string | null;
  asi_method: string | null;
  classification_reason: string | null;
  asi_reason: string | null;
  source_language: string | null;
  title_translated: string | null;
  description_translated: string | null;
  excluded_by: string[];
  duplicate_of_threat_id: string | null;
  duplicates: string[];
  /** French versions of the config/ notes its reasons quote (ATLAS map, agent products), English -> French. */
  notes_fr: Record<string, string>;
}
