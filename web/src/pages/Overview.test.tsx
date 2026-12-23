import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { axes, overview, products } from '../test/fixtures';
import { KEV_FULL_NAME, Overview, topSources } from './Overview';

// ECharts needs a real layout engine: the charts themselves are tested in charts/options.test.ts.
vi.mock('../charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}));

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));

function mockApi(overrideOverview = overview) {
  const fetchMock = vi.fn((...args: unknown[]) => {
    const url = String(args[0]);
    if (url.startsWith('/v1/overview')) return json(overrideOverview);
    if (url.startsWith('/v1/axes')) return json(axes);
    if (url.startsWith('/v1/products')) return json(products);
    return json({ detail: 'Not Found' }, 404);
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

const text = (s: string) => s.replace(/\s+/g, ' '); // \s covers the narrow no-break space of fr-FR

describe('Vue d’ensemble', () => {
  beforeEach(() => mockApi());
  afterEach(() => vi.unstubAllGlobals());

  it('reads only the /v1 API, with GET and no credentials, axes on vulnerabilities', async () => {
    const fetchMock = mockApi();
    render(<Overview />);
    await screen.findByText('MENACES SUIVIES');
    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls.sort()).toEqual(['/v1/axes?item_type=vulnerability', '/v1/overview', '/v1/products?top=1']);
    for (const call of fetchMock.mock.calls as unknown as [unknown, RequestInit][]) {
      expect(call[1].method).toBe('GET');
      expect(call[1].credentials).toBe('omit');
    }
  });

  it('shows the date of the last successful collection from the journal', async () => {
    const run = { id: 1, started_at: '2026-12-14T10:25:37+00:00', finished_at: '2026-12-14T10:41:02+00:00',
                  status: 'success', trigger: 'manual', source_counts: {}, failed_sources: [], inserted: 3, updated: 9 };
    mockApi({ ...overview, tiles: { ...overview.tiles, last_collection: { last_success: run, last_run: run } } });
    render(<Overview />);
    expect(await screen.findByText(/^Dernière collecte : /)).toHaveTextContent('Dernière collecte : 14 déc. 2026');
  });

  it('says nothing about freshness when the last successful collection is recent', async () => {
    render(<Overview />);
    await screen.findByText('MENACES SUIVIES');
    expect(screen.queryByText('Données à rafraîchir.')).toBeNull();
  });

  it('alerts when the last successful collection is more than 48 hours old', async () => {
    const stale = { last_success_at: '2026-12-14T10:28:57+00:00', age_hours: 227.5, stale: true, threshold_hours: 48 };
    mockApi({ ...overview, tiles: { ...overview.tiles, collection_freshness: stale } });
    render(<Overview />);
    const banner = (await screen.findByText('Données à rafraîchir.')).closest('[role="status"]')!;
    expect(text(banner.textContent!)).toContain('La dernière collecte réussie date du 14 déc. 2026, il y a 9 jours (seuil : 48 heures).');
  });

  it('alerts when no successful collection is recorded', async () => {
    const none = { last_success_at: null, age_hours: null, stale: true, threshold_hours: 48 };
    mockApi({ ...overview, tiles: { ...overview.tiles, collection_freshness: none } });
    render(<Overview />);
    const banner = (await screen.findByText('Données à rafraîchir.')).closest('[role="status"]')!;
    expect(banner).toHaveTextContent('Aucune collecte réussie n’est enregistrée');
  });

  it('the KEV tile and the products tile lead to their pages', async () => {
    render(<Overview />);
    const kev = (await screen.findByText('KEV')).closest('.kpi')!;
    expect(kev.tagName).toBe('A');
    expect(kev).toHaveAttribute('href', '/gravite');
    expect(within(kev as HTMLElement).getByText('Voir la page Gravité et exploitation')).toHaveClass('sr-only');
    expect(screen.getByText('PRODUITS DISTINCTS').closest('.kpi')).toHaveAttribute('href', '/produits');
  });

  it('the KEV tile reads "EXPLOITÉES (KEV)", with the full name of the catalogue in its tooltip', async () => {
    render(<Overview />);
    const abbr = await screen.findByText('KEV');
    expect(abbr.tagName).toBe('ABBR');
    expect(abbr).toHaveAttribute('title', KEV_FULL_NAME);
    expect(abbr.closest('.kpi-label')).toHaveTextContent(/^EXPLOITÉES \(KEV\)$/);
  });

  it('shows the tiles the API returns', async () => {
    render(<Overview />);
    const tiles = await screen.findByRole('region', { name: 'Indicateurs clés' });
    const t = text(tiles.textContent ?? '');
    for (const s of ['4 025', '3 595', '1 839', 'vulnérabilités, dont 185 avec un risque propre aux agents', '11', '828',
                     'premier produit : openclaw']) {
      expect(t).toContain(s);
    }
  });

  it('shows the ring share and its sentence, and says which view it counts', async () => {
    render(<Overview />);
    // The sign is set apart by CSS, not by a (wide, in a mono font) narrow no-break space.
    const centre = await screen.findByText('%');
    expect(centre).toHaveClass('donut-unit');
    expect(centre.parentElement?.textContent).toBe('84%');
    expect(screen.getByText(/Plus de huit vulnérabilités sur dix/)).toBeInTheDocument();
    expect(screen.getByText('Vue par défaut : réelles, pertinentes, sans doublon')).toBeInTheDocument();
    expect(screen.getByText('Dernière collecte : aucune enregistrée')).toBeInTheDocument();
  });

  it('every chart has a table view with the same figures', async () => {
    render(<Overview />);
    const card = (await screen.findByRole('heading', { name: 'Mécanismes propres à l’IA' })).closest('section')!;
    fireEvent.click(within(card).getByRole('button', { name: 'Voir le tableau' }));
    const rows = within(card).getAllByRole('row').map((r) => text(r.textContent ?? ''));
    expect(rows).toEqual(['CatégorieNombrePart', 'LLM01 Injection de prompt30053 %', 'LLM03 Chaîne d’approvisionnement12021 %']);
    expect(screen.getAllByRole('button', { name: 'Voir le tableau' })).toHaveLength(4);
  });

  it('never presents "not AI-specific" as an AI mechanism', async () => {
    render(<Overview />);
    const card = (await screen.findByRole('heading', { name: 'Mécanismes propres à l’IA' })).closest('section')!;
    fireEvent.click(within(card).getByRole('button', { name: 'Voir le tableau' }));
    expect(card.textContent).not.toContain('not_ai_specific');
  });

  it('warns when the view is not the default one', async () => {
    mockApi({ ...overview, view: { default: false, included: ['duplicates linked to another row'], excluded: [] } });
    render(<Overview />);
    expect(await screen.findByText('Vue élargie : inclut aussi duplicates linked to another row')).toHaveAttribute('role', 'status');
  });

  it('says so when the API cannot be read', async () => {
    vi.stubGlobal('fetch', vi.fn(() => json({ detail: 'boom' }, 500)));
    render(<Overview />);
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Les chiffres n’ont pas pu être chargés'));
  });
});

describe('topSources', () => {
  it('keeps the first n and groups the rest', () => {
    expect(topSources(overview.by_source, 4).map((r) => [r.value, r.count])).toEqual([
      ['NVD', 2170], ['GHSA', 1365], ['MITRE ATLAS', 208], ['GitHub', 137], ['Autres', 119]]);
  });
});
