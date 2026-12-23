import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { severity, threatDetail } from '../test/fixtures';
import { SEVERITY_SHADES, SeverityPage } from './Severity';

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));
const text = (s: string) => s.replace(/\s+/g, ' ');

let fetchMock: ReturnType<typeof vi.fn>;
const urls = () => fetchMock.mock.calls.map((c) => decodeURIComponent(String(c[0])));

function mockApi() {
  fetchMock = vi.fn((...args: unknown[]) => {
    const url = String(args[0]);
    if (url === '/v1/severity') return json(severity);
    if (url.startsWith('/v1/threats/')) return json(threatDetail);
    return json({ detail: 'Not Found' }, 404);
  });
  vi.stubGlobal('fetch', fetchMock);
}

describe('Gravité et exploitation', () => {
  beforeEach(() => { mockApi(); window.history.replaceState(null, '', '/gravite'); });
  afterEach(() => vi.unstubAllGlobals());

  it('reads only /v1/severity, with GET and no credentials', async () => {
    render(<SeverityPage />);
    await screen.findByText('Gravité selon sa source');
    expect(urls()).toEqual(['/v1/severity']);
    for (const call of fetchMock.mock.calls as unknown as [unknown, RequestInit][]) {
      expect(call[1].method).toBe('GET');
      expect(call[1].credentials).toBe('omit');
    }
  });

  it('one row per severity source, the empty ones too, and no average anywhere', async () => {
    render(<SeverityPage />);
    const table = await screen.findByRole('table', { name: /par source de gravité/ });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map((r) => within(r).getByRole('rowheader').firstChild?.textContent)).toEqual(
      ['CVSS publié', 'CVSS calculé à partir du vecteur', 'Éditeur (sans score)', 'Estimée', 'Non applicable', 'Inconnue']);
    expect(text(rows[0]!.textContent ?? '')).toContain('2 187');
    expect(within(rows[3]!).getByText('aucune')).toBeInTheDocument();
    // "Moyenne" is a severity level; no figure is an average of scores
    expect(document.body.textContent).not.toMatch(/moyenne (des|du|de la) |score moyen|average/i);
    expect(screen.getByText(/Aucune moyenne/)).toBeInTheDocument();
    expect(text(screen.getByText(/Aucune moyenne/).textContent ?? '')).toContain('288 autres éléments');
  });

  it('lists the KEV vulnerabilities with product, date added and ransomware use; each opens its card', async () => {
    render(<SeverityPage />);
    const kev = await screen.findByRole('table', { name: 'Vulnérabilités au catalogue CISA KEV' });
    const rows = within(kev).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
    expect(within(rows[0]!).getByText('litellm')).toBeInTheDocument();          // no ecosystem prefix
    expect(text(rows[0]!.textContent ?? '')).toContain('18 nov. 2026');
    expect(within(rows[0]!).getByText('non signalé')).toBeInTheDocument();
    expect(within(rows[1]!).getByText('usage connu')).toBeInTheDocument();
    const kpis = screen.getByRole('region', { name: 'Indicateurs clés' });
    expect(text(kpis.textContent ?? '')).toContain('RANÇONGICIEL1');
    fireEvent.click(within(rows[0]!).getByRole('button', { name: 'NVD-CVE-2026-110206' }));
    expect(window.location.search).toBe('?fiche=NVD-CVE-2026-110206');
    await waitFor(() => expect(urls()).toContain('/v1/threats/NVD-CVE-2026-110206'));
    expect(await screen.findByRole('heading', { level: 2, name: 'roo_code' })).toBeInTheDocument();
  });

  it('severity colours: one blue, darker as severity rises, the lightest at 2:1 or more on white, never the KEV red', () => {
    const lum = (hex: string) => {
      const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
        .map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
      return 0.2126 * c[0]! + 0.7152 * c[1]! + 0.0722 * c[2]!;
    };
    const contrast = (hex: string) => 1.05 / (lum(hex) + 0.05);
    const ramp = ['low', 'medium', 'high', 'critical'].map((k) => SEVERITY_SHADES[k]!);
    for (let i = 1; i < ramp.length; i++) expect(lum(ramp[i]!)).toBeLessThan(lum(ramp[i - 1]!));
    for (const k of ['low', 'medium', 'high', 'critical', 'none']) expect(contrast(SEVERITY_SHADES[k]!)).toBeGreaterThanOrEqual(2);
    expect(Object.values(SEVERITY_SHADES).join(' ').toLowerCase()).not.toContain('#9b2c1f');
  });
});
