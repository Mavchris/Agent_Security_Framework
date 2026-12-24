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
    // reasons in French, from the rules' templates
    expect(within(why).getByText('Seulement des CWE génériques (CWE-436), rattachés par la table à la classe « Autre ».'))
      .toBeVisible();
    expect(within(why).getByText(/^LLM01 \(Injection de prompt\) : terme « prompt injection » trouvé dans le texte\. Autres catégories détectées : LLM06/))
      .toBeVisible();
    expect(within(why).getByText(/^ASI02 \(Mauvais usage des outils\) : LLM06 \(détectée\) : garde-fou sur les outils ou les actions de l’agent\./))
      .toBeVisible();
    expect(within(card).getByText('Terme d’IA explicite dans le texte : « indirect prompt ».')).toBeInTheDocument();
    // the raw text stays in the technical detail, folded
    const tech = within(why).getByText('Détail technique').closest('details')!;
    expect(tech).not.toHaveAttribute('open');
    expect(within(tech).getByText(/^weakness: only generic CWE \(CWE-436\) -> other \| ai: LLM01/)).toHaveAttribute('lang', 'en');
    expect(within(card).getByText(/CVSS publié/)).toBeInTheDocument();
    expect(within(card).getByText('CWE-436')).toBeInTheDocument();
    expect(within(card).getByText(/absente du catalogue CISA KEV/)).toBeInTheDocument();
    const link = within(card).getByRole('link', { name: /Ouvrir la fiche à la source/ });
    expect(link).toHaveAttribute('href', 'https://nvd.nist.gov/vuln/detail/CVE-2026-110206');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    await waitFor(() => expect(within(card).getByRole('heading', { name: 'roo_code' })).toHaveFocus());
  });

  it('a reason no sentence pattern reads is shown as written; exclusions are in French', async () => {
    details['NVD-OLD-1'] = {
      ...threatDetail, threat_id: 'NVD-OLD-1', classification_reason: 'weakness: set by hand in 2025 | ai: LLM01: prompt injection',
      excluded_by: ['duplicates linked to another row'],
    };
    at('?fiche=NVD-OLD-1');
    render(<Catalogue />);
    const card = await screen.findByRole('complementary', { name: 'roo_code' });
    expect(within(card).getByText('Raison non traduite (texte d’origine) :')).toBeInTheDocument();
    expect(within(card).getByText('set by hand in 2025')).toHaveAttribute('lang', 'en');
    expect(within(card).getByText('Hors de la vue par défaut : doublon relié à une autre fiche.')).toBeInTheDocument();
  });

  it('a rejected CVE alias is shown on the card; a withdrawn advisory says why it is out of the view', async () => {
    details['GHSA-wcwp-9rcp-jvfg'] = {
      ...threatDetail, threat_id: 'GHSA-wcwp-9rcp-jvfg', source: 'GHSA', cve_aliases: ['GHSA-wcwp-9rcp-jvfg', 'CVE-2024-7036'],
      record_flags: ['cve_alias_rejected'], excluded_by: [],
    };
    details['GHSA-old'] = {
      ...threatDetail, threat_id: 'GHSA-old', source: 'GHSA', advisory_status: 'withdrawn',
      excluded_by: ['advisories rejected or withdrawn at their source'],
    };
    at('?fiche=GHSA-wcwp-9rcp-jvfg');
    const { unmount } = render(<Catalogue />);
    const card = await screen.findByRole('complementary', { name: 'roo_code' });
    expect(within(card).getByText('CVE associée rejetée')).toHaveClass('badge');
    expect(within(card).getByText(/La CVE associée à cet avis \(CVE-2024-7036\)/)).toBeInTheDocument();
    expect(within(card).queryByText(/Hors de la vue par défaut/)).toBeNull();
    unmount();
    at('?fiche=GHSA-old');
    render(<Catalogue />);
    expect(await screen.findByText('Hors de la vue par défaut : avis rejeté ou retiré par sa source.')).toBeInTheDocument();
  });

  it('a category taken from a duplicate names the row it comes from, which opens in the card', async () => {
    details['NVD-CVE-2023-36189'] = {
      ...threatDetail, threat_id: 'NVD-CVE-2023-36189', source: 'NVD', ai_category: 'LLM01', ai_method: 'group',
      ai_confidence: 'medium', ai_origin: 'GHSA-8h5w-f6q9-wg35', excluded_by: [],
    };
    details['GHSA-8h5w-f6q9-wg35'] = { ...threatDetail, threat_id: 'GHSA-8h5w-f6q9-wg35', source: 'GHSA', excluded_by: [] };
    at('?fiche=NVD-CVE-2023-36189');
    render(<Catalogue />);
    expect(await screen.findByText(/reprise d’un doublon/)).toBeInTheDocument();
    expect(screen.getByText(/Classement le plus précis du groupe de doublons, repris de la fiche/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'GHSA-8h5w-f6q9-wg35' }));
    expect(await screen.findByText('GHSA-8h5w-f6q9-wg35', { selector: '.mono' })).toBeInTheDocument();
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

  it('the CSV download asks the read-only export route with the same query; over the limit, only the script', async () => {
    at('?filtre=kev&source=NVD');
    render(<Catalogue />);
    fireEvent.click(await screen.findByRole('button', { name: 'Exporter la sélection (CSV)' }));
    const link = await screen.findByRole('link', { name: 'Télécharger le CSV (60 lignes)' });
    expect(link).toHaveAttribute('href', '/v1/threats/export.csv?kev=true&source=NVD');
    expect(link).toHaveAttribute('download');
    // nothing is fetched by the page itself: the browser downloads the file
    expect(urls().some((u) => u.includes('export.csv'))).toBe(false);

    fetchMock.mockImplementation((...args: unknown[]) => {
      const url = String(args[0]);
      if (url.startsWith('/v1/threats?')) return json({ ...threatList, total: 2001, pages: 81 });
      if (url.startsWith('/v1/overview')) return json(overview);
      return json(products);
    });
    fireEvent.click(screen.getByRole('button', { name: 'Toutes' }));          // new query, new total
    expect(await screen.findByText(/La sélection compte 2 001 lignes : le téléchargement s’arrête à 2 000 lignes/))
      .toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Télécharger le CSV/ })).toBeNull();
    expect(screen.getByText('python scripts/export_catalogue.py --query "source=NVD"')).toBeInTheDocument();
  });

  it('advanced filters: folded by default, in the URL and the query, opened by a link that carries one', async () => {
    render(<Catalogue />);
    const summary = await screen.findByText('Filtres avancés');
    const section = summary.closest('details')!;
    expect(section).not.toHaveAttribute('open');
    fireEvent.change(within(section).getByLabelText('Publiée à partir du'), { target: { value: '2026-01-01' } });
    fireEvent.change(within(section).getByLabelText('Confiance : catégorie IA'), { target: { value: 'low' } });
    fireEvent.change(within(section).getByLabelText('Marqueur'), { target: { value: 'role_review' } });
    expect(window.location.search).toBe('?du=2026-01-01&conf_ia=low&marqueur=role_review');
    await waitFor(() => expect(threatQueries().at(-1)).toContain(
      'published_from=2026-01-01&ai_confidence=low&flag=role_review'));
    expect(screen.getByText('Filtres avancés (3 actifs)')).toBeInTheDocument();
    expect(screen.getByText('3 filtres actifs')).toBeInTheDocument();
  });

  it('a shared link with an advanced filter opens the section', async () => {
    at('?au=2025-12-31');
    render(<Catalogue />);
    const summary = await screen.findByText('Filtres avancés (1 actif)');
    expect(summary.closest('details')).toHaveAttribute('open');
    expect(screen.getByLabelText('Publiée jusqu’au')).toHaveValue('2025-12-31');
  });

  it('pages through the list', async () => {
    render(<Catalogue />);
    fireEvent.click(await screen.findByRole('button', { name: 'Suivante' }));
    expect(window.location.search).toBe('?page=2');
    await waitFor(() => expect(threatQueries().at(-1)).toBe('/v1/threats?page=2&page_size=25'));
  });

  it('the list shows the weakness type and a summary of the description, cut on a word', async () => {
    const summary = 'Roo Code through 3.54.0 contains a command approval bypass that lets…';
    fetchMock.mockImplementation((...args: unknown[]) => {
      const url = String(args[0]);
      if (url.startsWith('/v1/threats?')) {
        return json({ ...threatList, items: [{ ...threatList.items[0]!, summary }, threatList.items[1]!] });
      }
      if (url.startsWith('/v1/overview')) return json(overview);
      return json(products);
    });
    render(<Catalogue />);
    expect(await screen.findByRole('columnheader', { name: 'Type de faille' })).toBeInTheDocument();
    const row = (await screen.findByText('NVD-CVE-2026-110206')).closest('tr')!;
    expect(within(row).getByText(summary)).toBeInTheDocument();
    expect(within(row).getByText('Autre (CWE générique)')).toBeInTheDocument();
    // without a summary, the title (identifier prefix removed)
    const other = screen.getByText('GHSA-3x84-qq85-fj65').closest('tr')!;
    expect(within(other).getByText('openclaw')).toBeInTheDocument();                  // npm/openclaw shown without its prefix
    expect(within(other).getByText('Command approval bypass')).toBeInTheDocument();
  });

  it('lists start on a short "Toutes" / "Tous"', async () => {
    render(<Catalogue />);
    await screen.findByText('NVD-CVE-2026-110206');
    const select = screen.getByLabelText('Gravité') as HTMLSelectElement;
    expect(select.options[0]!.text).toBe('Toutes');
    expect((screen.getByLabelText('Type de faille (CWE)') as HTMLSelectElement).options[0]!.text).toBe('Tous');
  });

  it('the filters fold behind one button that shows their count', async () => {
    at('?gravite=high');
    render(<Catalogue />);
    const toggle = await screen.findByRole('button', { name: 'Filtres (1 actif)' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    const body = document.getElementById(toggle.getAttribute('aria-controls')!)!;
    expect(body).not.toHaveClass('is-open');
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(body).toHaveClass('is-open');
  });

  it('the card: item type in the singular, raw name and ecosystem, a long description folded', async () => {
    const long = 'word '.repeat(200).trim();
    details['NVD-CVE-2026-110206'] = { ...threatDetail, description: long, product: 'npm/openclaw', product_ecosystem: 'npm',
                                       product_key: 'openclaw', vendor: null };
    try {
      at('?fiche=NVD-CVE-2026-110206');
      render(<Catalogue />);
      const card = (await screen.findByRole('heading', { level: 2, name: 'openclaw' })).closest('aside')!;
      expect(within(card).getByText('npm/openclaw')).toHaveClass('mono');                // raw name kept in the card
      expect(within(card).getByText('Vulnérabilité')).toBeInTheDocument();
      expect(within(card).getByText(/écosystème : npm/)).toBeInTheDocument();
      expect(within(card).getByText('compté dans les chiffres sous « openclaw »')).toBeInTheDocument();
      expect(within(card).getByRole('link', { name: 'Voir ce produit dans la page Produits' }))
        .toHaveAttribute('href', '/produits?produit=openclaw');
      const more = within(card).getByRole('button', { name: 'Lire la suite' });
      expect(card.querySelector('.description')).toHaveClass('folded');
      fireEvent.click(more);
      expect(card.querySelector('.description')).not.toHaveClass('folded');
      expect(within(card).getByRole('button', { name: 'Réduire' })).toHaveAttribute('aria-expanded', 'true');
    } finally {
      details['NVD-CVE-2026-110206'] = threatDetail;
    }
  });

  it('Escape closes the card', async () => {
    at('?fiche=NVD-CVE-2026-110206');
    render(<Catalogue />);
    const heading = await screen.findByRole('heading', { level: 2, name: 'roo_code' });
    fireEvent.keyDown(heading, { key: 'Escape' });
    await waitFor(() => expect(window.location.search).not.toContain('fiche='));
  });

  it('the card does not repeat a title that is only the start of the description (NVD)', async () => {
    details['NVD-CVE-2026-110206'] = { ...threatDetail, title: 'CVE-2026-110206: Roo Code through 3.54.0 contains a',
                                       description: 'Roo Code through 3.54.0 contains a command approval bypass.' };
    try {
      at('?fiche=NVD-CVE-2026-110206');
      render(<Catalogue />);
      const card = (await screen.findByRole('heading', { level: 2, name: 'roo_code' })).closest('aside')!;
      expect(within(card).queryByText('Roo Code through 3.54.0 contains a')).not.toBeInTheDocument();
      expect(within(card).getByText('Roo Code through 3.54.0 contains a command approval bypass.')).toBeInTheDocument();
    } finally {
      details['NVD-CVE-2026-110206'] = threatDetail;
    }
  });

  it('Markdown links of a description are links (http, https) or plain text, never raw', async () => {
    details['NVD-CVE-2026-110206'] = { ...threatDetail,
      description: 'Fixed in [ `v1.83.10` ](https://github.com/BerriAI/litellm/releases/tag/v1.83.10) and <https://example.org/a>; '
        + 'see [the note](javascript:alert) and [local](ftp://host/x).' };
    try {
      at('?fiche=NVD-CVE-2026-110206');
      render(<Catalogue />);
      const card = (await screen.findByRole('heading', { level: 2, name: 'roo_code' })).closest('aside')!;
      const desc = card.querySelector('#fiche-desc')!;
      const rel = within(desc as HTMLElement).getByRole('link', { name: 'v1.83.10' });
      expect(rel).toHaveAttribute('href', 'https://github.com/BerriAI/litellm/releases/tag/v1.83.10');
      expect(rel).toHaveAttribute('rel', 'noopener noreferrer nofollow');
      expect(within(desc as HTMLElement).getByRole('link', { name: 'https://example.org/a' })).toBeInTheDocument();
      expect(within(desc as HTMLElement).getAllByRole('link')).toHaveLength(2);
      expect(desc.textContent).toContain('see the note and local.');
      expect(desc.innerHTML).not.toContain('javascript:');
      expect(desc.textContent).not.toMatch(/\]\(|<https?:|`/);
    } finally {
      details['NVD-CVE-2026-110206'] = threatDetail;
    }
  });

  it('Markdown headings of a description become sub-headings, bold and code are rendered, never raw "###", "**" or "`"', async () => {
    details['NVD-CVE-2026-110206'] = { ...threatDetail,
      description: '### Summary\nRay runs code.\n\n### Impact\nRemote code execution in **the ray head**, see `ray start`.' };
    try {
      at('?fiche=NVD-CVE-2026-110206');
      render(<Catalogue />);
      const card = (await screen.findByRole('heading', { level: 2, name: 'roo_code' })).closest('aside')!;
      expect(within(card).getByRole('heading', { level: 4, name: 'Summary' })).toBeInTheDocument();
      expect(within(card).getByRole('heading', { level: 4, name: 'Impact' })).toBeInTheDocument();
      expect(within(card).getByText('the ray head', { selector: 'strong' })).toBeInTheDocument();
      expect(within(card).getByText('ray start', { selector: 'code' })).toBeInTheDocument();
      expect(card.textContent).not.toMatch(/###|\*\*|`/);
    } finally {
      details['NVD-CVE-2026-110206'] = threatDetail;
    }
  });
});
