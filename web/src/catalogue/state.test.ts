import { describe, expect, it } from 'vitest';
import {
  AGENT_LINKED, AI_SPECIFIC, EMPTY, PAGE_SIZE, activeCount, apiParams, exportCommand, parseState, reset, toSearch,
  withFilter, type CatalogueState,
} from './state';

const s = (patch: Partial<CatalogueState>): CatalogueState => ({ ...EMPTY, ...patch });
const query = (st: CatalogueState) => apiParams(st)?.toString() ?? null;

describe('catalogue state and URL', () => {
  it('round-trips through the URL, empty fields left out', () => {
    const st = s({ q: 'roo code', quick: 'agent', ai: 'LLM01', product: 'npm/openclaw', page: 3, fiche: 'NVD-CVE-2026-1' });
    const search = toSearch(st);
    expect(search).toBe('?q=roo+code&filtre=agent&ia=LLM01&produit=npm%2Fopenclaw&fiche=NVD-CVE-2026-1&page=3');
    expect(parseState(search)).toEqual(st);
    expect(toSearch(EMPTY)).toBe('');
  });

  it('ignores what it does not know in the URL', () => {
    expect(parseState('?filtre=drop&page=-4&page=abc&x=1')).toEqual(EMPTY);
    expect(parseState('?page=2.5').page).toBe(1);
    expect(parseState(`?q=${'a'.repeat(500)}`).q).toHaveLength(200);
  });

  it('counts the active filters, resets them, and goes back to page 1 on a change', () => {
    const st = s({ q: 'x', quick: 'kev', source: 'NVD', severity: 'high', page: 4, fiche: 'A' });
    expect(activeCount(st)).toBe(4);
    expect(activeCount(EMPTY)).toBe(0);
    expect(reset(st)).toEqual({ ...EMPTY, fiche: 'A' });
    expect(withFilter(st, { source: 'GHSA' })).toMatchObject({ source: 'GHSA', page: 1, fiche: 'A' });
  });
});

describe('query of GET /v1/threats', () => {
  it('pages through the list', () => {
    expect(query(EMPTY)).toBe(`page=1&page_size=${PAGE_SIZE}`);
    expect(query(s({ page: 7 }))).toContain('page=7');
  });

  it('turns each quick filter into the axis values of core.stats', () => {
    const ai = apiParams(s({ quick: 'ai' }))!;
    expect(ai.getAll('ai_category')).toEqual(AI_SPECIFIC);
    expect(ai.getAll('ai_category')).not.toContain('not_ai_specific');
    expect(apiParams(s({ quick: 'agent' }))!.getAll('asi_category')).toEqual(AGENT_LINKED);
    expect(AGENT_LINKED).not.toContain('not_applicable');
    expect(apiParams(s({ quick: 'classic' }))!.getAll('ai_category')).toEqual(['not_ai_specific']);
    expect(apiParams(s({ quick: 'kev' }))!.get('kev')).toBe('true');
  });

  it('combines a quick filter and a list on the same axis (intersection)', () => {
    expect(apiParams(s({ quick: 'ai', ai: 'LLM01' }))!.getAll('ai_category')).toEqual(['LLM01']);
    expect(apiParams(s({ quick: 'agent', asi: 'ASI02' }))!.getAll('asi_category')).toEqual(['ASI02']);
    expect(apiParams(s({ quick: 'classic', ai: 'LLM01' }))).toBeNull();
    expect(apiParams(s({ quick: 'agent', asi: 'not_applicable' }))).toBeNull();
  });

  it('maps every list to its API parameter', () => {
    const p = apiParams(s({ weakness: 'ssrf', severity: 'high', severitySource: 'cvss_computed', product: 'vllm',
                            source: 'GHSA', itemType: 'vulnerability', q: 'pickle' }))!;
    expect(Object.fromEntries([...p].filter(([k]) => !k.startsWith('page')))).toEqual({
      weakness_class: 'ssrf', severity: 'high', severity_source: 'cvss_computed', product: 'vllm', source: 'GHSA',
      item_type: 'vulnerability', q: 'pickle',
    });
  });
});

describe('CSV export command', () => {
  it('carries the same query as the list, without the page', () => {
    expect(exportCommand(EMPTY)).toBe('python scripts/export_catalogue.py');
    expect(exportCommand(s({ quick: 'kev', source: 'NVD', page: 3 })))
      .toBe('python scripts/export_catalogue.py --query "kev=true&source=NVD"');
    expect(exportCommand(s({ quick: 'classic', ai: 'LLM01' }))).toBeNull();
  });

  it('is safe to paste in a shell: no quote, space, $ or backquote from the search text', () => {
    const cmd = exportCommand(s({ q: 'a" $(rm -rf ~) `x` & b' }))!;
    const inner = cmd.slice(cmd.indexOf('"') + 1, -1);
    expect(inner).not.toMatch(/["\s$`]/);
  });
});
