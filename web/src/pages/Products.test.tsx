import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Products } from '../api/types';
import { products } from '../test/fixtures';
import { ProductsPage, parseProductsState, productsPath, productsSearch, share } from './Products';

vi.mock('../charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}));

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));

const text = (s: string) => s.replace(/\s+/g, ' ');

/** Without the excluded product, as core.stats.products would answer. */
const withoutOpenclaw: Products = {
  ...products, excluded_products: ['openclaw'], vulnerabilities: 3002, with_product: 2907, distinct_products: 776,
  top_share: 0.0581, top: products.top.slice(1),
};

let fetchMock: ReturnType<typeof vi.fn>;
const urls = () => fetchMock.mock.calls.map((c) => decodeURIComponent(String(c[0])));

function mockApi() {
  fetchMock = vi.fn((...args: unknown[]) => {
    const url = decodeURIComponent(String(args[0]));
    if (!url.startsWith('/v1/products')) return json({ detail: 'Not Found' }, 404);
    const body = url.includes('exclude=openclaw') ? withoutOpenclaw : products;
    return json(url.includes('product=openclaw') ? { ...body, focus: products.top[0] } : body);
  });
  vi.stubGlobal('fetch', fetchMock);
}

function at(search: string) {
  window.history.replaceState(null, '', `/produits${search}`);
}

describe('Produits', () => {
  beforeEach(() => { mockApi(); at(''); });
  afterEach(() => vi.unstubAllGlobals());

  it('reads only /v1/products, with GET and no credentials', async () => {
    render(<ProductsPage />);
    await screen.findByText('PRODUITS DISTINCTS');
    expect(urls()).toEqual(['/v1/products?top=50']);
    for (const call of fetchMock.mock.calls as unknown as [unknown, RequestInit][]) {
      expect(call[1].method).toBe('GET');
      expect(call[1].credentials).toBe('omit');
    }
  });

  it('shows the distinct products, the share of the first one and the ranking', async () => {
    render(<ProductsPage />);
    const kpis = await screen.findByRole('region', { name: 'Indicateurs clés' });
    const t = text(kpis.textContent ?? '');
    expect(t).toContain('PRODUITS DISTINCTS777');
    expect(t).toContain('PART DU PREMIER PRODUIT17 %');
    expect(t).toContain('openclaw : 593 vulnérabilités');
    const table = screen.getByRole('table', { name: 'Produits par nombre de vulnérabilités' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map((r) => within(r).getAllByRole('button')[0]!.textContent)).toEqual(['openclaw', 'open-webui']);
    expect(within(rows[0]!).getByRole('link', { name: 'Catalogue' }))
      .toHaveAttribute('href', '/catalogue?produit=openclaw&type=vulnerability');
  });

  it('excluding a product: in the URL and the query, a visible banner, then restored', async () => {
    render(<ProductsPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Exclure « openclaw » des indicateurs' }));
    const banner = await screen.findByRole('status', { name: 'Produits exclus des indicateurs' });
    expect(window.location.search).toBe('?exclure=openclaw');
    expect(urls()).toContain('/v1/products?top=50&exclude=openclaw');
    await waitFor(() => expect(text(banner.textContent ?? '')).toContain('593 vulnérabilités laissées de côté sur 3 595'));
    expect(text(banner.textContent ?? '')).toContain('Indicateurs calculés sans le produit « openclaw »');
    await waitFor(() => expect(text(screen.getByRole('region', { name: 'Indicateurs clés' }).textContent ?? ''))
      .toContain('PRODUITS DISTINCTS776'));
    fireEvent.click(within(banner).getByRole('button', { name: 'Réintégrer « openclaw »' }));
    expect(window.location.search).toBe('');
    expect(screen.queryByRole('status', { name: 'Produits exclus des indicateurs' })).not.toBeInTheDocument();
  });

  it('the product card lists the raw names with their ecosystem and vendor, and links to the Catalogue', async () => {
    render(<ProductsPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'openclaw' }));
    expect(window.location.search).toBe('?produit=openclaw');
    const card = (await screen.findByRole('heading', { level: 2, name: 'openclaw' })).closest('aside')!;
    await waitFor(() => expect(within(card).getByText('npm/openclaw')).toBeInTheDocument());
    const raw = within(card).getByText('npm/openclaw').closest('tr')!;
    expect(within(raw).getByText('npm')).toBeInTheDocument();
    expect(within(raw).getByText('non renseigné')).toBeInTheDocument();
    expect(within(card).getByRole('link', { name: 'Voir ses vulnérabilités dans le Catalogue' }))
      .toHaveAttribute('href', '/catalogue?produit=openclaw&type=vulnerability');
    fireEvent.keyDown(within(card).getByRole('heading', { level: 2 }), { key: 'Escape' });
    expect(window.location.search).toBe('');
  });

  it('a shared link restores the exclusion and the open product', async () => {
    at('?exclure=openclaw&produit=openclaw');
    render(<ProductsPage />);
    expect(await screen.findByText('Ce produit est exclu des indicateurs de cette page.')).toBeInTheDocument();
    expect(urls()).toContain('/v1/products?top=50&exclude=openclaw&product=openclaw');
  });

  it('shows the display name, not the key with its ecosystem prefix', async () => {
    const withPrefix: Products = { ...products, top: [...products.top,
      { product: 'pypi/torch', display: 'torch', count: 30, product_sources: ['package'],
        raw_names: [{ product: 'PyPI/torch', vendor: null, ecosystem: 'pypi', count: 30 }] }] };
    fetchMock.mockImplementation(() => json(withPrefix));
    render(<ProductsPage />);
    const button = await screen.findByRole('button', { name: 'torch' });
    fireEvent.click(button);
    expect(window.location.search).toBe('?produit=pypi%2Ftorch');                 // the key stays in the URL
    expect(screen.queryByRole('button', { name: 'pypi/torch' })).not.toBeInTheDocument();
  });

  it('a small share is not shown as 0 %', () => {
    expect(text(share(10, 3551))).toBe('< 1 %');
    expect(text(share(0, 3551))).toBe('0 %');
    expect(text(share(593, 3551))).toBe('17 %');
  });

  it('state <-> URL', () => {
    const s = parseProductsState('?exclure=OpenClaw,,openclaw, vllm &produit=Flowise');
    expect(s).toEqual({ exclude: ['openclaw', 'vllm'], product: 'flowise' });
    expect(productsSearch(s)).toBe('?exclure=openclaw%2Cvllm&produit=flowise');
    expect(productsPath(s)).toBe('/products?top=50&exclude=openclaw&exclude=vllm&product=flowise');
    expect(parseProductsState('?exclure=' + Array.from({ length: 80 }, (_, i) => `p${i}`).join(',')).exclude).toHaveLength(50);
  });
});
