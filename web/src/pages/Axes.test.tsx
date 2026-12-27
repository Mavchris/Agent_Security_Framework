import { fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { parseState } from '../catalogue/state';
import { axesDetailed, axisReference, crosstab } from '../test/fixtures';
import { AxesPage, CELL_RAMP, CONFIDENCE_SHADES, cellShade } from './Axes';

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));
const text = (s: string | null | undefined) => (s ?? '').replace(/\s+/g, ' ');

let fetchMock: ReturnType<typeof vi.fn>;
const urls = () => fetchMock.mock.calls.map((c) => decodeURIComponent(String(c[0])));

function mockApi() {
  fetchMock = vi.fn((...args: unknown[]) => {
    const url = String(args[0]);
    if (url === '/v1/axes?item_type=vulnerability') return json(axesDetailed);
    if (url === '/v1/axis-reference') return json(axisReference);
    if (url === '/v1/crosstab?item_type=vulnerability') return json(crosstab);
    return json({ detail: 'Not Found' }, 404);
  });
  vi.stubGlobal('fetch', fetchMock);
}

/** The Catalogue state a link opens. */
const target = (a: HTMLElement) => {
  const href = a.getAttribute('href') ?? '';
  expect(href.startsWith('/catalogue?')).toBe(true);
  return parseState(href.slice('/catalogue'.length));
};

const table = (name: string) => screen.findByRole('table', { name });

describe('Trois axes', () => {
  beforeEach(() => { mockApi(); window.history.replaceState(null, '', '/axes'); });
  afterEach(() => vi.unstubAllGlobals());

  it('reads the three routes, vulnerabilities only, GET without credentials', async () => {
    render(<AxesPage />);
    await table('Catégories');
    expect(urls().sort()).toEqual(['/v1/axes?item_type=vulnerability', '/v1/axis-reference',
      '/v1/crosstab?item_type=vulnerability']);
    for (const call of fetchMock.mock.calls as unknown as [unknown, RequestInit][]) {
      expect(call[1].method).toBe('GET');
      expect(call[1].credentials).toBe('omit');
    }
  });

  it('one tab per axis, CWE open by default; the open tab is kept in the URL; arrows move between tabs', async () => {
    render(<AxesPage />);
    const tabs = await screen.findAllByRole('tab');
    expect(tabs.map((t) => text(t.textContent))).toEqual(
      ['Type de failleCWE', 'Catégorie IAOWASP LLM 2025', 'Risque agentOWASP Agentic 2026']);
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true');
    fireEvent.click(tabs[1]!);
    expect(window.location.search).toBe('?axe=llm');
    expect(screen.getByRole('tabpanel')).toHaveAttribute('aria-labelledby', 'tab-ai');
    fireEvent.keyDown(tabs[1]!, { key: 'ArrowRight' });
    expect(window.location.search).toBe('?axe=agentic');
    expect(screen.getAllByRole('tab')[2]).toHaveFocus();
  });

  it('a link with ?axe=llm opens the OWASP LLM tab: short labels, official names, definitions, every id listed', async () => {
    window.history.replaceState(null, '', '/axes?axe=llm');
    render(<AxesPage />);
    const t = await table('Catégories');
    const rows = within(t).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(11); // LLM01..LLM10 and adversarial ML, those without a vulnerability too
    const first = rows[0]!;
    expect(text(first.textContent)).toContain('LLM01Injection de prompt');
    expect(text(first.textContent)).toContain('Nom officiel : Prompt Injection');
    expect(text(first.textContent)).toContain('détourne ses instructions');
    expect(within(first).getByText('Prompt Injection')).toHaveAttribute('lang', 'en');
    const zero = rows.find((r) => text(r.textContent).includes('LLM10'))!;
    expect(within(zero).getByText('aucune')).toBeInTheDocument();
    expect(within(zero).queryByRole('link')).toBeNull();
    const std = screen.getByRole('link', { name: 'OWASP Top 10 for LLM Applications 2025' });
    expect(std).toHaveAttribute('href', 'https://genai.owasp.org/llm-top-10/');
    expect(std).toHaveAttribute('rel', 'noopener noreferrer');
    // the page's own link, not the one of the attribution footer
    const atlas = screen.getAllByRole('link', { name: 'MITRE ATLAS' }).filter((a) => !a.closest('footer'));
    expect(atlas).toHaveLength(1);
    expect(atlas[0]).toHaveAttribute('href', 'https://atlas.mitre.org/');
    const ml = rows.find((r) => text(r.textContent).includes('Attaques adversariales'))!;
    expect(text(ml.textContent)).toContain('Terme MITRE ATLAS : Adversarial machine learning (pas un identifiant OWASP LLM)');
    expect(text(screen.getByRole('tabpanel').textContent)).not.toMatch(/not an OWASP/);
  });

  it('out-of-category values stand apart, never among the categories', async () => {
    render(<AxesPage />);
    const cats = await table('Catégories');
    const out = await table('Hors catégorie');
    expect(within(cats).queryByText('Autre (CWE générique)')).toBeNull();
    expect(within(out).getAllByRole('row').slice(1).map((r) => within(r).getByRole('rowheader').querySelector('.strong')?.textContent))
      .toEqual(['Autre (CWE générique)', 'Inconnu']);
    expect(text(within(out).getAllByRole('row')[1]!.textContent)).toContain('ne dit pas le type de faille');

    fireEvent.click(screen.getAllByRole('tab')[1]!);
    const aiOut = await table('Hors catégorie');
    expect(text(aiOut.textContent)).toContain('Faille classique (aucun mécanisme propre à l’IA)');
    expect(text((await table('Catégories')).textContent)).not.toContain('Faille classique');
    expect(text(screen.getByText(/dans une catégorie/).textContent)).toContain('200 dans une catégorie (20 %), 800 hors catégorie');
  });

  it('the low-confidence share is shown for the axis and per value, each linking to the filtered Catalogue', async () => {
    render(<AxesPage />);
    const axisLow = await screen.findByRole('link', { name: '250 (25\u00a0%)' });
    expect(target(axisLow)).toMatchObject({ itemType: 'vulnerability', confWeakness: 'low', weakness: '' });
    const out = await table('Hors catégorie');
    const other = within(out).getAllByRole('row')[1]!;
    const low = within(other).getByRole('link', { name: /250 en confiance basse/ });
    expect(text(low.textContent)).toBe('250 (100 %)');
    expect(target(low)).toMatchObject({ weakness: 'other', confWeakness: 'low', itemType: 'vulnerability' });
    // the bar shows the split: high, medium, low (hatched)
    const authz = within(await table('Catégories')).getAllByRole('row')[1]!;
    const segs = authz.querySelectorAll('.hbar span');
    expect(segs).toHaveLength(2); // 450 high, 50 medium, no low
    expect((segs[0] as HTMLElement).style.flexGrow).toBe('450');
  });

  it('every bar opens the Catalogue filtered on its value', async () => {
    render(<AxesPage />);
    const bar = await screen.findByRole('link', { name: /500 vulnérabilités « Contrôle d’accès »/ });
    expect(target(bar)).toMatchObject({ weakness: 'authz', itemType: 'vulnerability', ai: '', asi: '' });
    fireEvent.click(screen.getAllByRole('tab')[2]!);
    const asi = await screen.findByRole('link', { name: /80 vulnérabilités « Mauvais usage des outils »/ });
    expect(target(asi)).toMatchObject({ asi: 'ASI02' });
    expect(screen.getByText(/ASI08 et ASI10 ne sont jamais attribués/)).toBeInTheDocument();
  });

  it('each weakness family lists its CWE entries, linked to the MITRE catalogue', async () => {
    render(<AxesPage />);
    const link = await screen.findByRole('link', { name: 'CWE-639' });
    expect(link).toHaveAttribute('href', 'https://cwe.mitre.org/data/definitions/639.html');
    expect(screen.getByText('(générique)')).toBeInTheDocument();
  });

  it('crosstab: weakness type x AI category, every cell and header opening the Catalogue on its values', async () => {
    render(<AxesPage />);
    const t = await table('Vulnérabilités par type de faille et par catégorie IA');
    const head = within(t).getAllByRole('columnheader').map((h) => text(h.textContent));
    // code on its own line, then the short label; the full name is the link's tooltip
    expect(head).toEqual(['Type de faille', 'LLM01Injection de prompt', 'MLAttaques adversariales', 'Faille classique', 'Total']);
    expect(within(t).getByRole('link', { name: 'Faille classique (aucun mécanisme propre à l’IA)' }))
      .toHaveAttribute('title', 'Faille classique (aucun mécanisme propre à l’IA)');
    const rows = within(t).getAllByRole('rowheader').map((h) => h.textContent);
    expect(rows).toEqual(['Contrôle d’accès', 'Autre (CWE générique)', 'SSRF', 'Inconnu', 'Total']);
    const cell = within(t).getByRole('link', { name: /100 vulnérabilités Autre \(CWE générique\), LLM01/ });
    expect(target(cell)).toMatchObject({ weakness: 'other', ai: 'LLM01', itemType: 'vulnerability' });
    expect(target(within(t).getByRole('link', { name: 'SSRF' }))).toMatchObject({ weakness: 'ssrf', ai: '' });
    expect(target(within(t).getByRole('link', { name: 'LLM01 Injection de prompt' }))).toMatchObject({ ai: 'LLM01', weakness: '' });
    expect(text(within(t).getAllByRole('row').at(-1)!.textContent)).toContain('1 000');
  });

  it('shades: one blue, darker with more; the text stays readable on every step', () => {
    const lum = (hex: string) => {
      const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
        .map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
      return 0.2126 * c[0]! + 0.7152 * c[1]! + 0.0722 * c[2]!;
    };
    const ratio = (a: number, b: number) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    for (let i = 1; i < CELL_RAMP.length; i++) expect(lum(CELL_RAMP[i]!)).toBeLessThan(lum(CELL_RAMP[i - 1]!));
    const ink = lum('#0f172a');
    for (const n of [1, 5, 20, 100, 400, 1000]) {
      const s = cellShade(n, 1000);
      const fg = s.color === '#ffffff' ? 1 : ink;
      expect(ratio(lum(s.background), fg)).toBeGreaterThanOrEqual(4.5);
    }
    expect(cellShade(1000, 1000).background).toBe(CELL_RAMP.at(-1));
    expect(CONFIDENCE_SHADES.low).toContain('repeating-linear-gradient');
  });
});
