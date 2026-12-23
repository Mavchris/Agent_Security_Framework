import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ThreatDetail } from '../api/types';
import { overview, products, threatDetail, threatList } from '../test/fixtures';
import { Catalogue } from './Catalogue';

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));

const details: Record<string, ThreatDetail> = {
  'NVD-CVE-2026-110206': threatDetail,
  'EUVD-2026-9': { ...threatDetail, threat_id: 'EUVD-2026-9', source: 'EUVD', duplicates: [],
                   duplicate_of_threat_id: 'NVD-CVE-2026-110206', excluded_by: ['duplicates linked to another row'],
                   url: 'javascript:alert(1)' },
};

let fetchMock: ReturnType<typeof vi.fn>;
const urls = () => fetchMock.mock.calls.map((c) => decodeURIComponent(String(c[0])));
const threatQueries = () => urls().filter((u) => u.startsWith('/v1/threats?'));

function mockApi() {
  fetchMock = vi.fn((...args: unknown[]) => {
    const url = String(args[0]);
    if (url.startsWith('/v1/overview')) return json(overview);
    if (url.startsWith('/v1/products')) return json(products);
    if (url.startsWith('/v1/threats?')) return json(threatList);
    const m = /^\/v1\/threats\/(.+)$/.exec(url);
    if (m) {
      const d = details[decodeURIComponent(m[1]!)];
      return d ? json(d) : json({ detail: 'Threat not found' }, 404);
    }
    return json({ detail: 'Not Found' }, 404);
  });
  vi.stubGlobal('fetch', fetchMock);
}

function at(search: string) {
  window.history.replaceState(null, '', `/catalogue${search}`);
}

describe('Catalogue', () => {
  beforeEach(() => { mockApi(); at(''); });
  afterEach(() => vi.unstubAllGlobals());

  it('reads only the /v1 API, with GET and no credentials, one page at a time', async () => {
    render(<Catalogue />);
    await screen.findByText('NVD-CVE-2026-110206');
    expect(urls()).toEqual(expect.arrayContaining(['/v1/overview', '/v1/products?top=200', '/v1/threats?page=1&page_size=25']));
    for (const call of fetchMock.mock.calls as unknown as [unknown, RequestInit][]) {
      expect(call[1].method).toBe('GET');
      expect(call[1].credentials).toBe('omit');
    }
    expect(await screen.findByText(/60 menaces correspondent, sur 4.025 dans la vue par défaut · page 1 sur 3/)).toBeInTheDocument();
  });

  it('shows the classification chips of each row', async () => {
    render(<Catalogue />);
    const row = (await screen.findByText('GHSA-3x84-qq85-fj65')).closest('tr')!;
    expect(within(row).getByText('Faille classique')).toBeInTheDocument();
    expect(within(row).getByText('Classique (agent)')).toBeInTheDocument();
    expect(within(row).getByText('KEV')).toBeInTheDocument();
    const first = screen.getByText('NVD-CVE-2026-110206').closest('tr')!;
    expect(within(first).getByText('LLM01')).toHaveAttribute('title', 'LLM01 Injection de prompt');
    expect(within(first).getByText('Command approval bypass')).toBeInTheDocument();   // id prefix of the title removed
  });

  it('a quick filter goes into the URL and into the API query', async () => {
    render(<Catalogue />);
    await screen.findByText('NVD-CVE-2026-110206');
    fireEvent.click(screen.getByRole('button', { name: 'Agents' }));
    expect(screen.getByRole('button', { name: 'Agents' })).toHaveAttribute('aria-pressed', 'true');
    expect(window.location.search).toBe('?filtre=agent');
    await waitFor(() => expect(threatQueries().at(-1)).toContain('asi_category=ASI01'));
    expect(threatQueries().at(-1)).not.toContain('not_applicable');
    expect(screen.getByText('1 filtre actif')).toBeInTheDocument();
  });

  it('filters that exclude each other give no result and no request', async () => {
    at('?filtre=classic&ia=LLM01');
    render(<Catalogue />);
    expect(await screen.findByText(/ces filtres s’excluent/)).toBeInTheDocument();
    expect(threatQueries()).toEqual([]);
  });

  it('a shared link restores the filters, the page and the open card', async () => {
    at('?ia=LLM01&source=NVD&page=2&fiche=NVD-CVE-2026-110206');
    render(<Catalogue />);
    expect(await screen.findByRole('heading', { name: 'roo_code' })).toBeInTheDocument();
    expect(threatQueries()[0]).toBe('/v1/threats?ai_category=LLM01&source=NVD&page=2&page_size=25');
    expect((screen.getByLabelText('Catégorie IA (OWASP LLM)') as HTMLSelectElement).value).toBe('LLM01');
    expect(screen.getByText('2 filtres actifs')).toBeInTheDocument();
  });

  it('the card explains the three axes: value, method, confidence and reason', async () => {
    render(<Catalogue />);
    fireEvent.click(await screen.findByRole('button', { name: 'NVD-CVE-2026-110206' }));
    const card = await screen.findByRole('complementary', { name: 'roo_code' });
    expect(window.location.search).toBe('?fiche=NVD-CVE-2026-110206');
    const why = within(card).getByRole('region', { name: 'Pourquoi ce classement' });
    expect(within(why).getByText('Autre (CWE générique)')).toBeInTheDocument();
    expect(within(why).getByText('LLM01 Injection de prompt')).toBeInTheDocument();
    expect(within(why).getByText('ASI02 Mauvais usage des outils')).toBeInTheDocument();
    expect(within(why).getByText(/Méthode : table CWE · confiance : basse/)).toBeInTheDocument();
    expect(within(why).getByText(/Méthode : mots-clés · confiance : moyenne/)).toBeInTheDocument();
    expect(within(why).getByText(/Méthode : déduite de la catégorie IA · confiance : basse/)).toBeInTheDocument();
    expect(within(why).getByText(/LLM01: prompt injection; detected: LLM01, LLM06/)).toBeInTheDocument();
    expect(within(why).getByText(/only generic CWE/)).toBeInTheDocument();
    expect(within(card).getByText(/CVSS publié/)).toBeInTheDocument();
    expect(within(card).getByText('CWE-436')).toBeInTheDocument();
    expect(within(card).getByText(/absente du catalogue CISA KEV/)).toBeInTheDocument();
    const link = within(card).getByRole('link', { name: /Ouvrir la fiche à la source/ });
    expect(link).toHaveAttribute('href', 'https://nvd.nist.gov/vuln/detail/CVE-2026-110206');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    await waitFor(() => expect(within(card).getByRole('heading', { name: 'roo_code' })).toHaveFocus());
  });

  it('a linked duplicate opens in the card; a link that is not http(s) is never followed', async () => {
    at('?fiche=NVD-CVE-2026-110206');
    render(<Catalogue />);
    fireEvent.click(await screen.findByRole('button', { name: 'EUVD-2026-9' }));
    expect(await screen.findByText(/Hors de la vue par défaut/)).toBeInTheDocument();
    expect(screen.getByText('EUVD-2026-9', { selector: '.mono' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Ouvrir la fiche à la source/ })).toBeNull();
    expect(screen.getByText('Pas de lien vers la source.')).toBeInTheDocument();
  });

  it('Réinitialiser clears every filter', async () => {
    at('?q=openclaw&filtre=kev&gravite=high');
    render(<Catalogue />);
    expect(await screen.findByText('3 filtres actifs')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Réinitialiser les filtres' }));
    expect(window.location.search).toBe('');
    expect(screen.getByText('Aucun filtre actif')).toBeInTheDocument();
    expect((screen.getByLabelText('Rechercher') as HTMLInputElement).value).toBe('');
  });

  it('the search is sent once the typing stops', async () => {
    vi.useFakeTimers();
    try {
      render(<Catalogue />);
      await act(async () => { await vi.runOnlyPendingTimersAsync(); });
      fireEvent.change(screen.getByLabelText('Rechercher'), { target: { value: 'pickle' } });
      expect(window.location.search).toBe('');
      await act(async () => { vi.advanceTimersByTime(350); });
      expect(window.location.search).toBe('?q=pickle');
    } finally {
      vi.useRealTimers();
    }
  });

  it('the CSV export shows the command for the current selection, writing to local_exports/', async () => {
    at('?filtre=kev&source=NVD');
    render(<Catalogue />);
    fireEvent.click(await screen.findByRole('button', { name: 'Exporter la sélection (CSV)' }));
    expect(screen.getByText('python scripts/export_catalogue.py --query "kev=true&source=NVD"')).toBeInTheDocument();
    expect(screen.getByText('local_exports/')).toBeInTheDocument();
  });

  it('pages through the list', async () => {
    render(<Catalogue />);
    fireEvent.click(await screen.findByRole('button', { name: 'Suivante' }));
    expect(window.location.search).toBe('?page=2');
    await waitFor(() => expect(threatQueries().at(-1)).toBe('/v1/threats?page=2&page_size=25'));
  });
});
