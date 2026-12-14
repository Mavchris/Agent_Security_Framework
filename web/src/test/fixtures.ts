import type { Axes, Overview, Products } from '../api/types';

const view = { default: true, included: [], excluded: ['synthetic placeholder rows'] };

export const overview: Overview = {
  view,
  tiles: {
    total: 4025, vulnerabilities: 3595, vulnerabilities_classic: 3028, vulnerabilities_ai_specific: 567,
    vulnerabilities_ai_unclassified: 0, vulnerabilities_kev: 11, distinct_products: 828,
    last_collection: { last_success: null, last_run: null },
  },
  agents: { linked: 1896, agent_specific: 312, classic: 1557, undetermined: 27,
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
  vulnerabilities: 3595, distinct_products: 828,
  top: [{ product: 'npm/openclaw', count: 581, product_sources: ['package'] }],
};
