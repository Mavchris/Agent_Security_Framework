import { render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { method } from '../test/fixtures';
import { MethodPage, certFrAttribution, licenceNote } from './Method';

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));
const text = (s: string | null | undefined) => (s ?? '').replace(/\s+/g, ' ');

let fetchMock: ReturnType<typeof vi.fn>;

describe('Méthode et sources', () => {
  beforeEach(() => {
    fetchMock = vi.fn((...args: unknown[]) => (String(args[0]) === '/v1/method' ? json(method) : json({}, 404)));
    vi.stubGlobal('fetch', fetchMock);
    window.history.replaceState(null, '', '/methode');
  });
  afterEach(() => vi.unstubAllGlobals());

  it('CERT-FR attribution gives the date of the last collection of its rows (Licence Ouverte)', () => {
    const circl = { ...method.sources[0]!, id: 'circl', db_sources: ['CNVD', 'CERT-FR'],
      by_db_source: { 'CERT-FR': { rows: 50, synthetic: 0, in_view: 0, last_row_collected: '2026-12-10T18:49:07' } } };
    const withCertFr = { ...method, sources: [...method.sources, circl] };
    expect(certFrAttribution(withCertFr)).toBe('Via CIRCL Vulnerability-Lookup, Licence Ouverte Etalab 2.0 ; '
      + 'dernière mise à jour des données reprises : 10 déc. 2026. Aucune caution de l’ANSSI n’est sous-entendue.');
    expect(certFrAttribution(method)).toContain('aucune donnée reprise pour l’instant.');
  });

  it('reads only /v1/method, GET without credentials', async () => {
    render(<MethodPage />);
    await screen.findByRole('heading', { name: 'Sources' });
    expect(fetchMock.mock.calls.map((c) => String(c[0]))).toEqual(['/v1/method']);
    const init = fetchMock.mock.calls[0]![1] as RequestInit;
    expect(init.method).toBe('GET');
    expect(init.credentials).toBe('omit');
  });

  it('sources by status, in order, with licence, frequency, last collection and rows', async () => {
    render(<MethodPage />);
    await screen.findByRole('heading', { name: 'Sources' });
    expect(screen.getAllByRole('heading', { level: 3 }).map((h) => text(h.textContent)).slice(0, 4))
      .toEqual(['Gardées (2)', 'Filtrées (1)', 'Désactivées (2)', 'Abandonnées (1)']);
    const osv = screen.getByRole('table', { name: 'Sources gardées' });
    const row = within(osv).getAllByRole('row')[1]!;
    expect(text(row.textContent)).toContain('CC BY 4.0 (vérifiée le 11 déc. 2026)');
    expect(text(row.textContent)).toContain('prévue chaque jour');
    expect(text(row.textContent)).toContain('14 déc. 2026');
    expect(text(row.textContent)).toMatch(/1 402\s*dans la vue, sur 1 964/);
    const kev = within(osv).getAllByRole('row')[2]!;
    expect(text(kev.textContent)).toMatch(/11\s*vulnérabilités marquées \(16 en tout\)/);
    const euvd = within(screen.getByRole('table', { name: 'Sources filtrées' })).getAllByRole('row')[1]!;
    expect(within(euvd).getByText('à vérifier')).toHaveClass('badge-warn');
    expect(text(euvd.textContent)).toContain('en échec');
    const off = within(screen.getByRole('table', { name: 'Sources désactivées' })).getAllByRole('row');
    expect(text(off[1]!.textContent)).toContain('dernière ligne reçue (avant le journal)');
    expect(text(off[2]!.textContent)).toContain('dont 25 factices');
  });

  it('the published measure with its margin and limits', async () => {
    render(<MethodPage />);
    const sec = (await screen.findByRole('heading', { name: 'Mesure publiée du classement' })).closest('section')!;
    const t = text(sec.textContent);
    expect(t).toContain('32/40');
    expect(t).toContain('intervalle de confiance à 95 % : 65 % à 90 %');
    expect(t).toContain('type de faille 35/40, catégorie IA 37/40');
    expect(t).toContain('L’axe agent n’est pas mesuré.');
  });

  it('changes after the measure, the rule-drift counter, limits and attributions', async () => {
    render(<MethodPage />);
    const changes = await screen.findByRole('table', { name: 'Changements faits après la mesure' });
    expect(within(changes).getAllByRole('row')).toHaveLength(3);
    expect(text(changes.textContent)).toContain('Type de faille');
    expect(text(changes.textContent)).toContain('règle');
    const drift = screen.getByRole('table', { name: 'Écarts aux règles par axe' });
    const rows = within(drift).getAllByRole('row').slice(1).map((r) => text(r.textContent));
    expect(rows[2]).toContain('3 / 5 451');
    expect(text(drift.closest('section')!.textContent)).toContain('recalculé à chaque écriture');
    expect(screen.getByText('« Faille classique » est une valeur par défaut.')).toBeInTheDocument();
    // the page's own link, not the one of the attribution footer
    const kev = screen.getAllByRole('link', { name: 'CISA KEV' }).filter((a) => !a.closest('footer'));
    expect(kev).toHaveLength(1);
    expect(kev[0]).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('a checked licence links to the official page it was checked on', async () => {
    render(<MethodPage />);
    const link = await screen.findByRole('link', { name: 'CC0 1.0 (vérifiée le 11 déc. 2026)' });
    expect(link).toHaveAttribute('href', 'https://www.cisa.gov/sites/default/files/licenses/kev/license.txt');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('a licence: checked with its date, or plain (the badge marks it to check)', () => {
    expect(licenceNote(method.sources[0]!)).toBe('CC BY 4.0 (vérifiée le 11 déc. 2026)');
    expect(licenceNote(method.sources[2]!)).toBe('ENISA');
    expect(licenceNote(method.sources[4]!)).toBe('sans objet (aucune donnée réelle)');
  });

  it('the vulnerabilities of the view with no version range, and those waiting for a new lookup', async () => {
    const withRanges = { ...method, version_ranges: { vulnerabilities: 3200, without_range: 594, pending: 590 } };
    fetchMock = vi.fn(() => json(withRanges));
    vi.stubGlobal('fetch', fetchMock);
    render(<MethodPage />);
    const line = await screen.findByText(/Plages de versions/);
    expect(text(line.textContent)).toContain('594 vulnérabilités de la vue sur 3 200 n’ont aucune plage de versions connue');
    expect(text(line.textContent)).toContain('590 sont en attente d’une nouvelle recherche à la prochaine collecte.');
  });
});
