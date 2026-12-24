import type { AxisReference, Axes, Crosstab, Method, MethodSource, Overview, Products, Severity, ThreatDetail, ThreatList, ThreatListItem } from '../api/types';

const view = { default: true, included: [], excluded: ['synthetic placeholder rows'] };

export const overview: Overview = {
  view,
  tiles: {
    total: 4025, vulnerabilities: 3595, vulnerabilities_classic: 3028, vulnerabilities_ai_specific: 567,
    vulnerabilities_ai_unclassified: 0, vulnerabilities_kev: 11, distinct_products: 828,
    last_collection: { last_success: null, last_run: null },
    collection_freshness: { last_success_at: '2026-12-23T02:31:00+00:00', age_hours: 7.5, stale: false, threshold_hours: 48 },
  },
  // vulnerabilities only, like the agent axis: 185 = ASI02 130 + ASI05 55 in `axes`
  agents: { linked: 1839, agent_specific: 185, classic: 1627, undetermined: 27,
            by_item_type: { vulnerability: 1839, tool: 25 } },
  by_source: [
    { value: 'NVD', count: 2170 }, { value: 'GHSA', count: 1365 }, { value: 'MITRE ATLAS', count: 208 },
    { value: 'GitHub', count: 137 }, { value: 'ArXiv', count: 82 }, { value: 'OSV', count: 37 },
  ],
  by_item_type: [
    { value: 'vulnerability', count: 3595 }, { value: 'technique', count: 151 }, { value: 'tool', count: 137 },
    { value: 'research', count: 82 }, { value: 'incident', count: 60 },
  ],
};

const axis = (categories: { value: string; count: number }[]) =>
  ({ total: 3595, categories, out_of_category: [], low_confidence_share: 0.1 });

export const axes: Axes = {
  view, item_type: 'vulnerability',
  weakness: axis([{ value: 'authz', count: 600 }, { value: 'ssrf', count: 300 }]),
  ai: axis([{ value: 'not_ai_specific', count: 3028 }, { value: 'LLM01', count: 300 }, { value: 'LLM03', count: 120 }]),
  asi: axis([{ value: 'ASI02', count: 130 }, { value: 'ASI05', count: 55 }]),
};

export const products: Products = {
  view, excluded_products: [], vulnerabilities: 3595, with_product: 3500, without_product: 95, distinct_products: 777,
  top_share: 0.1694,
  top: [
    { product: 'openclaw', display: 'openclaw', count: 593, product_sources: ['cna', 'package'],
      raw_names: [{ product: 'openclaw', vendor: 'openclaw', ecosystem: null, count: 400 },
                  { product: 'npm/openclaw', vendor: null, ecosystem: 'npm', count: 193 }] },
    { product: 'open-webui', display: 'open-webui', count: 169, product_sources: ['cpe'],
      raw_names: [{ product: 'open-webui', vendor: 'openwebui', ecosystem: null, count: 169 }] },
  ],
  focus: null,
  by_product_source: [{ value: 'cpe', count: 2000 }, { value: 'package', count: 1500 }, { value: null, count: 95 }],
};

const item = (threat_id: string, patch: Partial<ThreatListItem> = {}): ThreatListItem => ({
  threat_id, title: `${threat_id.replace(/^NVD-/, '')}: Command approval bypass`, source: 'NVD', item_type: 'vulnerability',
  published_at: '2026-10-13', published_precision: 'day', severity: 'high', severity_source: 'cvss', cvss_score: 7.7,
  weakness_class: 'other', weakness_confidence: 'low', ai_category: 'LLM01', ai_confidence: 'medium',
  asi_category: 'ASI02', asi_confidence: 'low', product: 'roo_code', vendor: 'roocode', product_source: 'cpe',
  kev_date_added: null, kev_ransomware_use: null, record_flags: null, url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-110206',
  ...patch,
});

export const threatList: ThreatList = {
  view, total: 60, page: 1, page_size: 25, pages: 3, returned: 2, has_previous: false, has_next: true, truncated: true,
  items: [
    item('NVD-CVE-2026-110206'),
    item('GHSA-3x84-qq85-fj65', { source: 'GHSA', product: 'npm/openclaw', ai_category: 'not_ai_specific',
                                  asi_category: 'not_agent_specific', kev_date_added: '2026-11-02' }),
  ],
};

export const threatDetail: ThreatDetail = {
  ...item('NVD-CVE-2026-110206'),
  description: 'Roo Code through 3.54.0 contains a command approval bypass.',
  collected_at: '2026-12-11T06:57:42', created_at: '2026-12-11 05:59:10', cve_aliases: ['CVE-2026-110206'],
  cwe_ids: ['CWE-436'], cvss_vector: null, severity_label: null, canonical_id: 'CVE-2026-110206',
  relevance_reason: "explicit AI term: 'indirect prompt'", weakness_method: 'cwe_map', ai_method: 'keywords',
  asi_method: 'ai_map',
  classification_reason: 'weakness: only generic CWE (CWE-436) -> other | ai: LLM01: prompt injection; detected: LLM01, LLM06',
  asi_reason: "ASI02: LLM06 (detected): guardrail on the agent's tools/actions; detected: ASI01, ASI02; "
    + 'agent: tool calling in text (tool calls)',
  source_language: null, title_translated: null, description_translated: null,
  excluded_by: [], duplicate_of_threat_id: null, duplicates: ['EUVD-2026-9'], notes_fr: {},
  product_key: 'openclaw', product_ecosystem: null,
};

const zero = { critical: 0, high: 0, medium: 0, low: 0, none: 0, unknown: 0, not_applicable: 0 };

export const severity: Severity = {
  view, vulnerabilities: 3596,
  by_source_and_severity: { cvss: { critical: 351, high: 964, medium: 755, low: 112, none: 5 },
                            cvss_computed: { critical: 164, high: 579, medium: 516, low: 99 },
                            vendor: { critical: 3, high: 10, medium: 30 }, unknown: { unknown: 8 } },
  sources: [
    { source: 'cvss', total: 2187, by_severity: { ...zero, critical: 351, high: 964, medium: 755, low: 112, none: 5 } },
    { source: 'cvss_computed', total: 1358, by_severity: { ...zero, critical: 164, high: 579, medium: 516, low: 99 } },
    { source: 'vendor', total: 43, by_severity: { ...zero, critical: 3, high: 10, medium: 30 } },
    { source: 'estimated', total: 0, by_severity: zero },
    { source: 'not_applicable', total: 0, by_severity: zero },
    { source: 'unknown', total: 8, by_severity: { ...zero, unknown: 8 } },
  ],
  other_item_types: { technique: { not_applicable: 151 }, tool: { not_applicable: 137 } },
  kev: {
    count: 2, ransomware_known: 1,
    items: [
      { threat_id: 'NVD-CVE-2026-110206', title: 'CVE-2026-110206: x', source: 'NVD', product: 'PyPI/litellm', vendor: null,
        severity: 'high', severity_source: 'cvss_computed', cvss_score: 7.5, kev_date_added: '2026-11-18',
        kev_ransomware_use: 'Unknown', published_at: '2026-05-11', published_precision: 'day' },
      { threat_id: 'GHSA-rvqx-wpfh-mfx7', title: 'y', source: 'GHSA', product: 'PyPI/langflow', vendor: null,
        severity: 'critical', severity_source: 'cvss', cvss_score: 9.8, kev_date_added: '2025-05-05',
        kev_ransomware_use: 'Known', published_at: '2025-04-01', published_precision: 'day' },
    ],
  },
};

const split = (high: number, medium: number, low: number) => ({ high, medium, low });

/** /v1/axes?item_type=vulnerability with each value's confidence split (page Trois axes). */
export const axesDetailed: Axes = {
  view, item_type: 'vulnerability',
  weakness: { total: 1000, low_confidence_share: 0.25, by_confidence: split(600, 150, 250),
    categories: [{ value: 'authz', count: 500, by_confidence: split(450, 50, 0) },
                 { value: 'ssrf', count: 200, by_confidence: split(100, 100, 0) }],
    out_of_category: [{ value: 'other', count: 250, by_confidence: split(0, 0, 250) },
                      { value: 'unknown', count: 50, by_confidence: split(50, 0, 0) }] },
  ai: { total: 1000, low_confidence_share: 0.8, by_confidence: split(100, 100, 800),
    // as the API gives it: "not_ai_specific" among the categories (core.stats.AXES)
    categories: [{ value: 'not_ai_specific', count: 800, by_confidence: split(0, 0, 800) },
                 { value: 'LLM01', count: 150, by_confidence: split(100, 50, 0) },
                 { value: 'adversarial_ml', count: 50, by_confidence: split(0, 50, 0) }],
    out_of_category: [] },
  asi: { total: 1000, low_confidence_share: 0.3, by_confidence: split(600, 100, 300),
    categories: [{ value: 'ASI02', count: 80, by_confidence: split(0, 20, 60) }],
    out_of_category: [{ value: 'not_applicable', count: 600, by_confidence: split(600, 0, 0) },
                      { value: 'not_agent_specific', count: 320, by_confidence: split(0, 80, 240) }] },
};

export const crosstab: Crosstab = {
  view, item_type: 'vulnerability', total: 1000,
  cells: { authz: { not_ai_specific: 450, LLM01: 50 }, ssrf: { not_ai_specific: 200 },
           other: { not_ai_specific: 150, LLM01: 100 }, unknown: { adversarial_ml: 50 } },
};

const LLM = ['Prompt Injection', 'Sensitive Information Disclosure', 'Supply Chain', 'Data and Model Poisoning',
  'Improper Output Handling', 'Excessive Agency', 'System Prompt Leakage', 'Vector and Embedding Weaknesses',
  'Misinformation', 'Unbounded Consumption'];
const owaspLlm = 'https://genai.owasp.org/llm-top-10/';
const owaspAsi = 'https://genai.owasp.org/top-10-for-agentic-applications-2026/';

export const axisReference: AxisReference = {
  weakness: {
    standard: { name: 'MITRE CWE (Common Weakness Enumeration)', url: 'https://cwe.mitre.org/', license: 'CWE terms of use' },
    categories: ['authz', 'ssrf', 'xss', 'other', 'not_applicable', 'unknown'].map((id) => ({
      id, cwes: id === 'authz'
        ? [{ id: 'CWE-639', name: 'Authorization Bypass Through User-Controlled Key', url: 'https://cwe.mitre.org/data/definitions/639.html', generic: false },
           { id: 'CWE-285', name: 'Improper Authorization', url: 'https://cwe.mitre.org/data/definitions/285.html', generic: true }]
        : [] })),
  },
  ai: {
    standard: { name: 'OWASP Top 10 for LLM Applications 2025', url: owaspLlm, license: 'CC BY-SA 4.0',
                extra: { name: 'MITRE ATLAS', url: 'https://atlas.mitre.org/', license: 'Apache 2.0' } },
    categories: [
      ...LLM.map((name, i) => ({ id: `LLM${String(i + 1).padStart(2, '0')}`, name, url: owaspLlm })),
      { id: 'adversarial_ml', name: 'Adversarial machine learning', url: 'https://atlas.mitre.org/' },
      { id: 'not_ai_specific', name: null, url: null }, { id: 'unknown', name: null, url: null },
    ],
  },
  asi: {
    standard: { name: 'OWASP Top 10 for Agentic Applications 2026', url: owaspAsi, license: 'CC BY-SA 4.0' },
    categories: [['ASI01', 'Agent Goal Hijack'], ['ASI02', 'Tool Misuse and Exploitation'], ['ASI08', 'Cascading Failures'],
                 ['ASI10', 'Rogue Agents']].map(([id, name]) => ({ id: id!, name: name!, url: owaspAsi })),
  },
};

const src = (p: Partial<MethodSource> & Pick<MethodSource, 'id' | 'name' | 'status'>): MethodSource => ({
  db_sources: [], pipeline: null, content: 'contenu', licence: null, licence_checked: null, licence_url: null, frequency: null, url: null,
  rows: 0, synthetic: 0, in_view: 0, last_collection: null, last_row_collected: null, ...p,
});
const drift = (differs: number) => ({ checked: 5451, differs, value_differs: differs, manual: 0, unclassified: 0,
  in_view: { checked: 4028, differs: 0, value_differs: 0 } });

/** GET /v1/method (page Méthode et sources). */
export const method: Method = {
  view, statuses: ['kept', 'filtered', 'disabled', 'dropped'], unlisted_sources: [],
  sources: [
    src({ id: 'osv', name: 'GHSA / OSV', status: 'kept', db_sources: ['GHSA', 'OSV'], pipeline: 'OSV',
          licence: 'CC BY 4.0', licence_checked: '2026-12-11', frequency: 'prévue chaque jour', url: 'https://osv.dev/',
          rows: 1964, in_view: 1402, last_collection: { finished_at: '2026-12-14T10:28:57+00:00', status: 'success', count: 1964, failed: false } }),
    src({ id: 'kev', name: 'CISA KEV (enrichissement)', status: 'kept', pipeline: 'KEV', licence: 'CC0 1.0',
          licence_checked: '2026-12-11', licence_url: 'https://www.cisa.gov/sites/default/files/licenses/kev/license.txt', frequency: 'quotidien', kev: { marked: 16, marked_in_view: 11 } }),
    src({ id: 'euvd', name: 'EUVD (ENISA)', status: 'filtered', db_sources: ['EUVD'], pipeline: 'EUVD', licence: 'ENISA',
          frequency: 'prévue chaque jour', rows: 185, in_view: 12,
          last_collection: { finished_at: '2026-12-14T10:28:57+00:00', status: 'partial', count: 0, failed: true } }),
    src({ id: 'attack', name: 'MITRE ATT&CK', status: 'disabled', db_sources: ['MITRE ATT&CK'], licence: 'conditions MITRE',
          rows: 51, last_row_collected: '2026-06-02T15:07:21' }),
    src({ id: 'censys', name: 'Censys', status: 'disabled', db_sources: ['Censys'], rows: 25, synthetic: 25 }),
    src({ id: 'aiid', name: 'AI Incident Database', status: 'dropped', licence: 'aucune licence de données ouverte',
          licence_checked: '2026-12-11' }),
  ],
  measure: { date: '2026-12-12', reference_rows: 80, dev: { right: 35, rows: 40 }, test: { right: 32, rows: 40 },
             test_weakness: { right: 35, rows: 40 }, test_ai: { right: 37, rows: 40 },
             log: 'logs/golden_test_measure_20261212.json', interval_95: [0.652, 0.895], limits: ['L’axe agent n’est pas mesuré.'] },
  changes: [
    { date: '2026-12-13', axis: 'weakness', rows: 11, ref: 'CWE-1321', text: 'Table CWE : CWE-1321 et CWE-1236 → injection de code.' },
    { date: '2026-12-23', axis: 'ai', rows: null, ref: 'x', text: 'Une règle.' },
  ],
  limits: ['« Faille classique » est une valeur par défaut.'],
  rule_drift: { scope: 'non-synthetic rows classified by the rules', computed_at: '2026-12-23T21:38:23+00:00',
                weakness: drift(0), ai: drift(0), asi: drift(3) },
};
