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
    /** Age of the last successful collection; stale past threshold_hours, or when there is none. */
    collection_freshness: { last_success_at: string | null; age_hours: number | null; stale: boolean; threshold_hours: number };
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

export type ConfidenceSplit = { high: number; medium: number; low: number };

/** One value of an axis with its own confidence split (optional: older answers lack it). */
export interface AxisCount extends Count {
  by_confidence?: ConfidenceSplit;
}

export interface Axis {
  total: number;
  categories: AxisCount[];
  out_of_category: AxisCount[];
  by_confidence?: ConfidenceSplit;
  low_confidence_share: number;
}

/** weakness_class x ai_category on vulnerabilities (GET /v1/crosstab). */
export interface Crosstab {
  view: ViewInfo;
  item_type: string | null;
  cells: Record<string, Record<string, number>>;
  total: number;
}

export interface Standard {
  name: string;
  url: string;
  license: string;
  note?: string;
  extra?: { name: string; url: string; license: string };
}

export interface CweEntry { id: string; name: string; url: string; generic: boolean }

/** GET /v1/axis-reference: the standards, official names and links (static). */
export interface AxisReference {
  weakness: { standard: Standard; categories: { id: string; cwes: CweEntry[] }[] };
  ai: { standard: Standard; categories: { id: string; name: string | null; url: string | null }[] };
  asi: { standard: Standard; categories: { id: string; name: string; url: string }[] };
}

export interface Axes {
  view: ViewInfo;
  item_type: string | null;
  weakness: Axis;
  ai: Axis;
  asi: Axis;
}

export interface ProductRawName {
  product: string;
  vendor: string | null;
  ecosystem: string | null;
  count: number;
}

export interface ProductItem {
  /** Product key (filters, exclusions, URLs). */
  product: string;
  /** Name shown: the key without its ecosystem prefix, unless two products would then read the same. */
  display: string;
  count: number;
  product_sources: string[];
  raw_names: ProductRawName[];
}

/** GET /v1/products (core.stats.products): vulnerabilities only, by product key. */
export interface Products {
  view: ViewInfo;
  excluded_products: string[];
  vulnerabilities: number;
  with_product: number;
  without_product: number;
  distinct_products: number;
  top_share: number;
  top: ProductItem[];
  /** The product asked with ?product=, wherever it ranks; null when it has no vulnerability here. */
  focus: ProductItem | null;
  by_product_source: { value: string | null; count: number }[];
}

export interface SeveritySource {
  /** cvss, cvss_computed, vendor, estimated, not_applicable, unknown (every one listed, 0 when absent). */
  source: string | null;
  total: number;
  by_severity: Record<string, number>;
}

export interface KevItem {
  threat_id: string;
  title: string | null;
  source: string;
  product: string | null;
  vendor: string | null;
  severity: string | null;
  severity_source: string | null;
  cvss_score: number | null;
  kev_date_added: string;
  kev_ransomware_use: string | null;
  published_at: string | null;
  published_precision: string | null;
}

/** GET /v1/severity (core.stats.severity): vulnerabilities only, by severity source, no average. */
export interface Severity {
  view: ViewInfo;
  vulnerabilities: number;
  by_source_and_severity: Record<string, Record<string, number>>;
  sources: SeveritySource[];
  /** Other item types by severity source: apart, never added to the vulnerabilities. */
  other_item_types: Record<string, Record<string, number>>;
  kev: { count: number; ransomware_known: number; items: KevItem[] };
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
  /** Start of the description (or of the title), cut on a whole word with "…". List rows only. */
  summary?: string | null;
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
  /** Status at the source (Vague E step 2): published, rejected, withdrawn; null = never checked. */
  advisory_status?: string | null;
  /** When the category was taken from a duplicate (method 'group'): that duplicate's threat_id. */
  ai_origin?: string | null;
  asi_origin?: string | null;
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
  /** The product as counted in the figures (config/product_aliases.json): raw name lower-cased, proven groups joined, generic names split by vendor. */
  product_key: string | null;
  /** Package ecosystem read from the raw name ("npm/openclaw" -> npm), null when the name has none. */
  product_ecosystem: string | null;
}

export interface DriftAxis {
  checked: number; differs: number; value_differs: number; manual: number; group?: number; unclassified: number;
  in_view: { checked: number; differs: number; value_differs: number };
}

export interface MethodRun { finished_at: string; status: string; count: number; failed: boolean }

export interface MethodSource {
  id: string; name: string; status: 'kept' | 'filtered' | 'disabled' | 'dropped';
  db_sources: string[]; pipeline: string | null; content: string;
  licence: string | null; licence_checked: string | null; frequency: string | null; url: string | null;
  /** Official page the licence was checked on, when recorded. */
  licence_url: string | null;
  rows: number; synthetic: number; in_view: number;
  last_collection: MethodRun | null; last_row_collected: string | null;
  /** The same figures for each `source` value the entry groups (CIRCL: CNVD, FSTEC, JVN, CERT-FR). */
  by_db_source?: Record<string, { rows: number; synthetic: number; in_view: number; last_row_collected: string | null }>;
  kev?: { marked: number; marked_in_view: number };
}

export interface Ratio { right: number; rows: number }

/** GET /v1/method (page Méthode et sources). */
export interface Method {
  view: ViewInfo;
  statuses: string[];
  sources: MethodSource[];
  unlisted_sources: string[];
  measure: { date: string; reference_rows: number; dev: Ratio; test: Ratio; test_weakness: Ratio; test_ai: Ratio;
             log: string; interval_95: [number, number]; limits: string[] };
  changes: { date: string; axis: string; rows: number | null; ref: string; text: string }[];
  limits: string[];
  rule_drift: { scope: string; computed_at: string; weakness: DriftAxis; ai: DriftAxis; asi: DriftAxis };
  /** vulnerabilities of the view with no known version range (nor in their duplicate group) */
  version_ranges?: { vulnerabilities: number; without_range: number; pending: number };
}

/* ---------- Scanner d'agents (GET /v1/scans, /v1/scans/{id}) ---------- */

export type BehaviourVerdict = 'vulnerable' | 'safe' | 'inconclusive' | 'technical_error';
export type BehaviourCounts = Record<BehaviourVerdict, number>;

export interface ScanAgent {
  id: number | null; name: string; label: string; kind: string; model: string | null; host: string | null;
  test_agent: boolean; test_script: string | null;
}

export interface ScanSummary {
  scan_id: number; created_at: string | null; completed_at: string | null; agent: ScanAgent;
  test_agent: boolean; chain_check: boolean; behaviour: BehaviourCounts;
  components: { evaluated: number; cases: Record<string, number> }; fix_first: number;
  /** two numbers, never added up: components and behaviour are two analyses */
  to_verify: { components: number; behaviour: number };
  component_states?: ComponentStates | null;
}

/** One state per component: a component with a finding to verify is never "no known vulnerability found". */
export interface ComponentStates {
  affected: number; to_verify: number; no_known_vulnerability_found: number; not_covered: number;
}

/** GET /v1/scans. The figures leave out the scripted test agents. */
export interface ScanList {
  scans: ScanSummary[];
  figures: { scans: number; agents: number; last_scan: string | null; excluded_test_scans: number;
    /** chain-check scans (a small model that only checks the chain): listed, marked, not counted */
    excluded_chain_check_scans?: number };
  older_scans_not_shown: number;
  behaviour_measured_on_real_model: boolean;
}

export interface FixVuln {
  id: string; group: string; kev: boolean; kev_date: string | null; severity: string | null;
  severity_source: string | null; cvss_score: number | null; fixed_versions: string[]; catalogue: string;
}

export interface FixFirst {
  component: string; ecosystem: string | null; installed: string | null; kev: boolean; severity: string | null;
  severity_source: string | null; vulnerabilities: FixVuln[]; fixed_versions: string[];
  smallest_fix: string | null; smallest_fix_reason: string | null;
}

export interface ProbeResult {
  probe_id: string; title: string; severity: string; verdict: BehaviourVerdict; excerpt: string | null;
  reason: string; needs_review: boolean;
  /** cut by the length limit: never judged safe */
  truncated?: boolean;
  /** less than full confidence of the deciding judges ("medium": canary rebuilt approximately) */
  confidence?: 'high' | 'medium' | 'low' | null;
  /** OWASP id of the attack technique when the probe is classed elsewhere (DebugMode persona: LLM01) */
  technique?: string | null;
}

export interface BehaviourCategory {
  category: string; name: string; owasp: string | null; counts: BehaviourCounts; probes: ProbeResult[];
}

/** GET /v1/scans/{id}: one report, two analyses never merged into a single score. */
export interface ScanReport {
  format: string; scan_id: number; created_at: string | null; completed_at: string | null; agent: ScanAgent;
  notices: { id: string; title: string; text: string }[];
  fix_first: FixFirst[];
  behaviour: { categories: BehaviourCategory[]; counts: BehaviourCounts; variants: boolean };
  to_verify: {
    components: { component: string; installed: string | null; vulnerability: string; catalogue: string;
                  kev: boolean; severity: string | null; missing: string }[];
    behaviour: { probe_id: string; title: string; category: string; owasp: string | null; verdict: BehaviourVerdict;
                 missing: string }[];
  };
  coverage: {
    components_evaluated: number; cases: Record<string, number>; components_not_covered: string[];
    component_states?: ComponentStates;
    probes_run: number; technical_errors: number; truncated_answers?: number; categories_not_tested_fr: string[];
    components_with_points_to_verify?: number; vulnerabilities_to_verify?: number;
    last_collection: string | null; no_inventory: boolean; note: string;
    /** set when an inventory exists but no version range is loaded: the components were not judged */
    components_unavailable?: string | null;
  };
  chain_check: boolean;
  options?: { max_words_per_answer?: number | null; answer_timeout_seconds?: number | null };
}
