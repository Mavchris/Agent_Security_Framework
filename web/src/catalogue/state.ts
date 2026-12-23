/**
 * Catalogue filters: one state, read from and written to the URL (a shareable
 * link), turned into the query of GET /v1/threats. Pure functions, tested
 * without the page.
 */

export type Quick = 'all' | 'ai' | 'agent' | 'classic' | 'kev';

export const QUICK_FILTERS: readonly { id: Quick; label: string }[] = [
  { id: 'all', label: 'Toutes' },
  { id: 'ai', label: 'Propres à l’IA' },
  { id: 'agent', label: 'Agents' },
  { id: 'classic', label: 'Failles classiques' },
  { id: 'kev', label: 'Exploitées (KEV)' },
];

export interface CatalogueState {
  q: string;
  quick: Quick;
  ai: string;
  asi: string;
  weakness: string;
  severity: string;
  severitySource: string;
  product: string;
  source: string;
  itemType: string;
  page: number;
  /** Threat shown in the card, if any. */
  fiche: string;
}

/** The drop-down lists, in the order of the panel. */
export const LIST_FILTERS = ['ai', 'asi', 'weakness', 'severity', 'severitySource', 'product', 'source', 'itemType'] as const;
export type ListFilter = (typeof LIST_FILTERS)[number];

export const EMPTY: CatalogueState = {
  q: '', quick: 'all', ai: '', asi: '', weakness: '', severity: '', severitySource: '', product: '', source: '',
  itemType: '', page: 1, fiche: '',
};

/** Name of each state field in the URL. */
const URL_KEYS: Record<Exclude<keyof CatalogueState, 'page'>, string> = {
  q: 'q', quick: 'filtre', ai: 'ia', asi: 'agent', weakness: 'faille', severity: 'gravite',
  severitySource: 'source_gravite', product: 'produit', source: 'source', itemType: 'type', fiche: 'fiche',
};

/** AI axis values that are an AI mechanism; agent axis values of a row linked to an agent (core.stats.agents). */
export const AI_SPECIFIC = ['LLM01', 'LLM02', 'LLM03', 'LLM04', 'LLM05', 'LLM06', 'LLM07', 'LLM08', 'LLM09', 'LLM10',
  'adversarial_ml'];
export const AGENT_LINKED = ['ASI01', 'ASI02', 'ASI03', 'ASI04', 'ASI05', 'ASI06', 'ASI07', 'ASI08', 'ASI09', 'ASI10',
  'not_agent_specific', 'unknown'];

export const PAGE_SIZE = 25;
const MAX_TEXT = 200; // as the API (q max_length)

const clean = (v: string | null): string => (v ?? '').trim().slice(0, MAX_TEXT);

export function parseState(search: string): CatalogueState {
  const p = new URLSearchParams(search);
  const quick = p.get(URL_KEYS.quick);
  const page = Number(p.get('page'));
  return {
    q: clean(p.get(URL_KEYS.q)),
    quick: QUICK_FILTERS.some((f) => f.id === quick) ? (quick as Quick) : 'all',
    ai: clean(p.get(URL_KEYS.ai)),
    asi: clean(p.get(URL_KEYS.asi)),
    weakness: clean(p.get(URL_KEYS.weakness)),
    severity: clean(p.get(URL_KEYS.severity)),
    severitySource: clean(p.get(URL_KEYS.severitySource)),
    product: clean(p.get(URL_KEYS.product)),
    source: clean(p.get(URL_KEYS.source)),
    itemType: clean(p.get(URL_KEYS.itemType)),
    page: Number.isInteger(page) && page > 1 && page <= 100000 ? page : 1,
    fiche: clean(p.get(URL_KEYS.fiche)),
  };
}

/** Query string of the page URL: only what differs from the empty state. */
export function toSearch(s: CatalogueState): string {
  const p = new URLSearchParams();
  for (const k of Object.keys(URL_KEYS) as (keyof typeof URL_KEYS)[]) {
    const v = s[k];
    if (v && !(k === 'quick' && v === 'all')) p.set(URL_KEYS[k], v);
  }
  if (s.page > 1) p.set('page', String(s.page));
  const out = p.toString();
  return out ? `?${out}` : '';
}

export function activeCount(s: CatalogueState): number {
  return LIST_FILTERS.filter((k) => s[k]).length + (s.q ? 1 : 0) + (s.quick !== 'all' ? 1 : 0);
}

/** A filter changes: back to the first page, the open card stays. */
export const withFilter = (s: CatalogueState, patch: Partial<CatalogueState>): CatalogueState =>
  ({ ...s, ...patch, page: 1 });

export const reset = (s: CatalogueState): CatalogueState => ({ ...EMPTY, fiche: s.fiche });

/** Values of one axis: the quick filter and the list combine (intersection). */
function axisValues(fromQuick: string[] | null, fromList: string): string[] | null {
  if (!fromList) return fromQuick;
  if (fromQuick && !fromQuick.includes(fromList)) return [];
  return [fromList];
}

/**
 * Parameters of GET /v1/threats for this state, or null when the filters
 * exclude each other (e.g. "Failles classiques" with the category LLM01):
 * then nothing matches, and no request is needed.
 */
export function apiParams(s: CatalogueState, withPage = true): URLSearchParams | null {
  const ai = axisValues(s.quick === 'ai' ? AI_SPECIFIC : s.quick === 'classic' ? ['not_ai_specific'] : null, s.ai);
  const asi = axisValues(s.quick === 'agent' ? AGENT_LINKED : null, s.asi);
  if ((ai && ai.length === 0) || (asi && asi.length === 0)) return null;
  const p = new URLSearchParams();
  const add = (k: string, v: string) => { if (v) p.append(k, v); };
  for (const v of ai ?? []) add('ai_category', v);
  for (const v of asi ?? []) add('asi_category', v);
  if (s.quick === 'kev') add('kev', 'true');
  add('weakness_class', s.weakness);
  add('severity', s.severity);
  add('severity_source', s.severitySource);
  add('product', s.product);
  add('source', s.source);
  add('item_type', s.itemType);
  add('q', s.q);
  if (withPage) {
    p.set('page', String(s.page));
    p.set('page_size', String(PAGE_SIZE));
  }
  return p;
}

/**
 * Command that writes the current selection to a CSV file in local_exports/
 * (scripts/export_catalogue.py, same query as the list, every page). The
 * browser writes nothing: the file is made by the local script.
 * URLSearchParams encodes quotes, spaces, $ and backquotes: the command is
 * safe to paste in bash or PowerShell.
 */
export function exportCommand(s: CatalogueState): string | null {
  const p = apiParams(s, false);
  if (p === null) return null;
  const q = p.toString();
  return q ? `python scripts/export_catalogue.py --query "${q}"` : 'python scripts/export_catalogue.py';
}
