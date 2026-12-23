import { useEffect, useMemo, useRef, useState } from 'react';
import { useJson } from '../api/client';
import type { ProductItem, Products } from '../api/types';
import { EChart } from '../charts/EChart';
import { hbarOption, type Datum } from '../charts/options';
import { COLORS } from '../charts/theme';
import { Attribution } from '../components/Attribution';
import { ChartCard } from '../components/ChartCard';
import { Kpi } from '../components/Kpi';
import { ViewBadge } from '../components/ViewBadge';
import { fmt, pct, productName } from '../lib/format';
import { PRODUCT_SOURCE_LABELS, label } from '../lib/labels';
import { pageHref } from '../nav';

/** Rows of the table; the chart shows the first CHART_ROWS of them. */
export const TABLE_ROWS = 50;
export const CHART_ROWS = 15;
/** Above this share, the page suggests leaving the first product out of the figures. */
export const DOMINANT_SHARE = 0.1;
const MAX_EXCLUDED = 50;

export interface ProductsState {
  /** Product keys left out of every figure (URL: exclure=a,b). */
  exclude: string[];
  /** Product whose raw names are shown (URL: produit=). */
  product: string;
}

const splitList = (v: string | null) =>
  [...new Set((v ?? '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean))].slice(0, MAX_EXCLUDED);

export function parseProductsState(search: string): ProductsState {
  const p = new URLSearchParams(search);
  return { exclude: splitList(p.get('exclure')), product: (p.get('produit') ?? '').trim().toLowerCase().slice(0, 200) };
}

export function productsSearch(s: ProductsState): string {
  const p = new URLSearchParams();
  if (s.exclude.length) p.set('exclure', s.exclude.join(','));
  if (s.product) p.set('produit', s.product);
  const q = p.toString();
  return q ? `?${q}` : '';
}

/** API path of the figures for this state. */
export function productsPath(s: ProductsState, top = TABLE_ROWS): string {
  const p = new URLSearchParams({ top: String(top) });
  for (const e of s.exclude) p.append('exclude', e);
  if (s.product) p.set('product', s.product);
  return `/products?${p.toString()}`;
}

/** Catalogue filtered on one product's vulnerabilities. */
export function catalogueHref(product: string): string | undefined {
  const base = pageHref('catalogue');
  return base ? `${base}?produit=${encodeURIComponent(product)}&type=vulnerability` : undefined;
}

function useProductsUrl(): [ProductsState, (s: ProductsState) => void] {
  const [state, setState] = useState(() => parseProductsState(window.location.search));
  useEffect(() => {
    const onPop = () => setState(parseProductsState(window.location.search));
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);
  const update = (s: ProductsState) => {
    setState(s);
    window.history.replaceState(null, '', `${window.location.pathname}${productsSearch(s)}`);
  };
  return [state, update];
}

/** A share that rounds to 0 % but is not zero reads "< 1 %". */
export const share = (part: number, whole: number): string =>
  part > 0 && whole > 0 && part / whole < 0.005 ? '< 1 %' : pct(part, whole);

const sources = (p: ProductItem) => p.product_sources.map((x) => label(PRODUCT_SOURCE_LABELS, x)).join(', ') || '—';

export function ProductsPage() {
  const [s, setS] = useProductsUrl();
  const [focusPanel, setFocusPanel] = useState(0);
  const res = useJson<Products>(productsPath(s));
  // Figures without any exclusion: what the banner says was left out.
  const base = useJson<Products>(s.exclude.length ? '/products?top=1' : null);
  const data = res.data;

  const exclude = (p: string) => setS({ ...s, exclude: [...s.exclude, p].slice(0, MAX_EXCLUDED), product: s.product === p ? '' : s.product });
  const restore = (p?: string) => setS({ ...s, exclude: p ? s.exclude.filter((x) => x !== p) : [] });
  const show = (p: string) => { setS({ ...s, product: p }); setFocusPanel((n) => n + 1); };

  return (
    <main className="main" id="contenu">
      <header className="page-head">
        <div className="page-title">
          <h1>Produits</h1>
          <p className="muted">Les produits touchés par les vulnérabilités : un produit regroupe les noms bruts d’un même projet.</p>
        </div>
        {data && <div className="page-meta"><ViewBadge view={data.view} /></div>}
      </header>

      {s.exclude.length > 0 && (
        <section className="card banner" role="status" aria-label="Produits exclus des indicateurs">
          <p>
            <strong>Indicateurs calculés sans {s.exclude.length > 1 ? 'les produits' : 'le produit'} {s.exclude.map((e) => `« ${productName(e)} »`).join(', ')}.</strong>{' '}
            {base.data && data && (
              <>{fmt(base.data.vulnerabilities - data.vulnerabilities)} vulnérabilité{base.data.vulnerabilities - data.vulnerabilities > 1 ? 's' : ''} laissée{base.data.vulnerabilities - data.vulnerabilities > 1 ? 's' : ''} de côté
                sur {fmt(base.data.vulnerabilities)}. Les autres pages ne sont pas concernées.</>
            )}
          </p>
          <div className="banner-actions">
            {s.exclude.map((e) => (
              <button key={e} type="button" className="button" onClick={() => restore(e)}>Réintégrer « {productName(e)} »</button>
            ))}
            {s.exclude.length > 1 && <button type="button" className="button" onClick={() => restore()}>Tout réintégrer</button>}
          </div>
        </section>
      )}

      {res.error && (
        <div className="card error" role="alert">
          <strong>Les chiffres n’ont pas pu être chargés.</strong>
          <span className="small">{res.error}. L’API en lecture seule doit tourner en local (python -m api.app).</span>
        </div>
      )}
      {!data && !res.error && <p className="muted" role="status">Chargement des chiffres…</p>}
      {data && <ProductsBody data={data} s={s} onExclude={exclude} onShow={show} onClose={() => setS({ ...s, product: '' })} focus={focusPanel} />}
      <Attribution />
    </main>
  );
}

function ProductsBody({ data, s, onExclude, onShow, onClose, focus }:
  { data: Products; s: ProductsState; onExclude: (p: string) => void; onShow: (p: string) => void;
    onClose: () => void; focus: number }) {
  const first = data.top[0];
  const rows: Datum[] = useMemo(() => data.top.slice(0, CHART_ROWS)
    .map((p) => ({ key: p.product, label: p.display, value: p.count })), [data]);

  return (
    <>
      <section className="kpis" aria-label="Indicateurs clés">
        <Kpi label="PRODUITS DISTINCTS" value={data.distinct_products} note="noms bruts d’un même projet regroupés" />
        <Kpi label="VULNÉRABILITÉS AVEC PRODUIT" value={data.with_product}
             note={`${fmt(data.without_product)} sans produit renseigné, sur ${fmt(data.vulnerabilities)}`} />
        <div className="card kpi">
          <span className="kpi-label">PART DU PREMIER PRODUIT</span>
          <span className="kpi-value">{first ? pct(first.count, data.with_product) : '—'}</span>
          <span className="kpi-note">{first ? `${first.display} : ${fmt(first.count)} vulnérabilités` : 'aucun produit renseigné'}</span>
        </div>
      </section>

      {first && !s.exclude.length && data.top_share >= DOMINANT_SHARE && (
        <p className="card note small">
          Le premier produit, « {first.display} », compte pour {pct(first.count, data.with_product)} des vulnérabilités avec produit :
          il peut masquer les autres.{' '}
          <button type="button" className="link-button" onClick={() => onExclude(first.product)}>Exclure « {first.display} » des indicateurs</button>
        </p>
      )}

      <div className="products-layout">
        <div className="products-main">
          <ChartCard title="Produits les plus touchés" subtitle={`${Math.min(CHART_ROWS, data.top.length)} premiers, vulnérabilités`}
                     rows={rows} total={data.with_product}
                     explanation={first
                       ? `« ${first.display} » arrive en tête avec ${fmt(first.count)} vulnérabilités, soit ${pct(first.count, data.with_product)} de celles qui ont un produit.`
                       : 'Aucune vulnérabilité n’a de produit renseigné.'}>
            <EChart option={hbarOption(rows, COLORS.slate, data.with_product)} height={Math.max(120, rows.length * 26)}
                    ariaLabel="Vulnérabilités des produits les plus touchés" />
          </ChartCard>

          <section className="card products-list" aria-labelledby="products-t">
            <div className="card-head products-head">
              <h2 id="products-t">Classement</h2>
              <span className="muted small">{Math.min(TABLE_ROWS, data.top.length)} premiers sur {fmt(data.distinct_products)}</span>
            </div>
            <table className="t products-table">
              <caption className="sr-only">Produits par nombre de vulnérabilités</caption>
              <thead>
                <tr>
                  <th scope="col" className="num">Rang</th>
                  <th scope="col">Produit</th>
                  <th scope="col" className="num">Vulnérabilités</th>
                  <th scope="col" className="num">Part</th>
                  <th scope="col">Origine du nom</th>
                  <th scope="col"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {data.top.map((p, i) => (
                  <tr key={p.product} className={p.product === s.product ? 'selected' : undefined}>
                    <td data-label="Rang" className="num">{i + 1}</td>
                    <th scope="row" data-label="Produit">
                      <button type="button" className="row-button" onClick={() => onShow(p.product)}
                              aria-current={p.product === s.product ? 'true' : undefined}>{p.display}</button>
                      {p.raw_names.length > 1 && <span className="muted xsmall block">{p.raw_names.length} noms bruts</span>}
                    </th>
                    <td data-label="Vulnérabilités" className="num">{fmt(p.count)}</td>
                    <td data-label="Part" className="num">{share(p.count, data.with_product)}</td>
                    <td data-label="Origine du nom" className="small">{sources(p)}</td>
                    <td data-label="Actions" className="row-actions">
                      {catalogueHref(p.product) && <a className="small" href={catalogueHref(p.product)}>Catalogue</a>}
                      <button type="button" className="link-button" onClick={() => onExclude(p.product)}
                              aria-label={`Exclure ${p.display} des indicateurs`}>Exclure</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section className="card" aria-labelledby="origin-t">
            <div className="card-head"><h2 id="origin-t">D’où vient le nom du produit</h2><span className="muted small">vulnérabilités</span></div>
            <table className="t">
              <thead><tr><th scope="col">Origine</th><th scope="col" className="num">Vulnérabilités</th><th scope="col" className="num">Part</th></tr></thead>
              <tbody>
                {data.by_product_source.map((r) => (
                  <tr key={r.value ?? 'none'}>
                    <th scope="row">{r.value === null ? 'aucun produit' : label(PRODUCT_SOURCE_LABELS, r.value)}</th>
                    <td className="num">{fmt(r.count)}</td>
                    <td className="num">{share(r.count, data.vulnerabilities)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>

        {s.product
          ? <ProductPanel item={data.focus} keyName={s.product} excluded={s.exclude.includes(s.product)} total={data.with_product}
                          onExclude={onExclude} onClose={onClose} focus={focus} />
          : (
            <aside className="card fiche fiche-empty" aria-label="Fiche du produit">
              <p className="muted">Sélectionnez un produit pour voir les noms bruts qu’il regroupe, avec leur écosystème et leur éditeur.</p>
            </aside>
          )}
      </div>
    </>
  );
}

function ProductPanel({ item, keyName, excluded, total, onExclude, onClose, focus }:
  { item: ProductItem | null | undefined; keyName: string; excluded: boolean; total: number;
    onExclude: (p: string) => void; onClose: () => void; focus: number }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { if (focus) heading.current?.focus(); }, [focus, item]);
  const href = catalogueHref(keyName);
  return (
    <aside className="card fiche" aria-labelledby="product-title" onKeyDown={(e) => { if (e.key === 'Escape') onClose(); }}>
      <div className="fiche-bar">
        <button type="button" className="button" onClick={onClose}>← Retour au classement</button>
      </div>
      <div className="fiche-head">
        <span className="small muted">Produit</span>
        <h2 id="product-title" ref={heading} tabIndex={-1}>{item?.display ?? productName(keyName)}</h2>
      </div>
      {excluded && <p className="pill-warn fiche-note small">Ce produit est exclu des indicateurs de cette page.</p>}
      {!excluded && !item && <p className="small">Aucune vulnérabilité de la vue par défaut n’est rattachée à ce produit.</p>}
      {item && (
        <>
          <p>{fmt(item.count)} vulnérabilité{item.count > 1 ? 's' : ''} · {pct(item.count, total)} de celles qui ont un produit</p>
          <section aria-labelledby="raw-t">
            <h3 id="raw-t">Noms bruts regroupés</h3>
            <table className="t raw-table">
              <thead>
                <tr><th scope="col">Nom brut</th><th scope="col">Écosystème</th><th scope="col">Éditeur</th><th scope="col" className="num">Vuln.</th></tr>
              </thead>
              <tbody>
                {item.raw_names.map((r) => (
                  <tr key={`${r.product}|${r.vendor ?? ''}`}>
                    <td className="mono">{r.product}</td>
                    <td>{r.ecosystem ?? <span className="muted">aucun</span>}</td>
                    <td>{r.vendor ?? <span className="muted">non renseigné</span>}</td>
                    <td className="num">{fmt(r.count)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="muted small">
              {item.raw_names.length > 1
                ? 'Ces noms désignent le même projet (preuve dans config/product_aliases.json) : ils comptent pour un seul produit. La base garde le nom brut.'
                : 'Un seul nom brut : rien n’est regroupé.'}
              {' '}Origine du nom : {sources(item)}.
            </p>
          </section>
        </>
      )}
      <div className="fiche-actions">
        {href && <a className="button-link" href={href}>Voir ses vulnérabilités dans le Catalogue</a>}
        {!excluded && item && <button type="button" className="link-button" onClick={() => onExclude(keyName)}>Exclure des indicateurs</button>}
        <button type="button" className="link-button" onClick={onClose}>Fermer la fiche</button>
      </div>
    </aside>
  );
}
