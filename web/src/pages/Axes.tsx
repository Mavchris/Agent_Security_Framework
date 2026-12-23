import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import { useJson } from '../api/client';
import type { Axes, AxisCount, AxisReference, ConfidenceSplit, CweEntry, Crosstab } from '../api/types';
import { Attribution } from '../components/Attribution';
import { ViewBadge } from '../components/ViewBadge';
import { EMPTY, toSearch, type CatalogueState } from '../catalogue/state';
import { fmt, pct } from '../lib/format';
import { share } from './Products';
import {
  AI_OUT_DEFINITIONS, ASI_DEFINITIONS, ASI_NEVER_ASSIGNED, ASI_OUT_DEFINITIONS, LLM_DEFINITIONS,
  WEAKNESS_DEFINITIONS, WEAKNESS_OUT_DEFINITIONS,
} from '../lib/definitions';
import {
  AI_OTHER_LABELS, ASI_LABELS, ASI_OTHER_LABELS, ASI_SHORT, CONFIDENCE_LABELS, LLM_LABELS, LLM_SHORT,
  WEAKNESS_LABELS, WEAKNESS_OTHER_LABELS, label, llmCode,
} from '../lib/labels';
import { pageHref } from '../nav';

export type AxisId = 'weakness' | 'ai' | 'asi';

/** The tabs, in the order of the brief; the URL keeps the open one (?axe=cwe|llm|agentic). */
export const TABS: readonly { id: AxisId; slug: string; name: string; standard: string }[] = [
  { id: 'weakness', slug: 'cwe', name: 'Type de faille', standard: 'CWE' },
  { id: 'ai', slug: 'llm', name: 'Catégorie IA', standard: 'OWASP LLM 2025' },
  { id: 'asi', slug: 'agentic', name: 'Risque agent', standard: 'OWASP Agentic 2026' },
];

const CAT_KEY: Record<AxisId, 'weakness' | 'ai' | 'asi'> = { weakness: 'weakness', ai: 'ai', asi: 'asi' };
const CONF_KEY: Record<AxisId, 'confWeakness' | 'confAi' | 'confAsi'> = {
  weakness: 'confWeakness', ai: 'confAi', asi: 'confAsi',
};

/** Catalogue filtered on vulnerabilities and the given values (undefined while the Catalogue does not exist). */
export function catalogueLink(patch: Partial<CatalogueState>): string | undefined {
  const base = pageHref('catalogue');
  return base ? `${base}${toSearch({ ...EMPTY, itemType: 'vulnerability', ...patch })}` : undefined;
}

/** Short label of a value, as on the overview. */
export function shortLabel(axis: AxisId, v: string): string {
  if (axis === 'weakness') return label({ ...WEAKNESS_LABELS, ...WEAKNESS_OTHER_LABELS }, v);
  if (axis === 'ai') return label({ ...LLM_SHORT, ...AI_OTHER_LABELS }, v);
  return label({ ...ASI_SHORT, ...ASI_OTHER_LABELS }, v);
}

const frenchName = (axis: AxisId, v: string): string | undefined =>
  axis === 'ai' ? LLM_LABELS[v] : axis === 'asi' ? ASI_LABELS[v] : undefined;

const definition = (axis: AxisId, v: string): string | undefined =>
  ({ weakness: { ...WEAKNESS_DEFINITIONS, ...WEAKNESS_OUT_DEFINITIONS }, ai: { ...LLM_DEFINITIONS, ...AI_OUT_DEFINITIONS },
     asi: { ...ASI_DEFINITIONS, ...ASI_OUT_DEFINITIONS } })[axis][v];

const code = (axis: AxisId, v: string): string | null =>
  axis === 'ai' && v in LLM_SHORT ? llmCode(v) : axis === 'asi' && v in ASI_SHORT ? v : null;

/** Confidence shades: one blue, high darkest; low is a hatching (the uncertain part stands out). */
export const CONFIDENCE_SHADES: Record<keyof ConfidenceSplit, string> = {
  high: '#1757ac', medium: '#6aabf1', low: 'repeating-linear-gradient(135deg, #1757ac 0 2px, #ffffff 2px 5px)',
};
const CONFS: (keyof ConfidenceSplit)[] = ['high', 'medium', 'low'];

const slugFromUrl = (): AxisId => {
  const s = new URLSearchParams(window.location.search).get('axe');
  return TABS.find((t) => t.slug === s)?.id ?? 'weakness';
};

function useTabUrl(): [AxisId, (a: AxisId) => void] {
  const [tab, setTab] = useState<AxisId>(slugFromUrl);
  useEffect(() => {
    const onPop = () => setTab(slugFromUrl());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);
  const update = (a: AxisId) => {
    setTab(a);
    const slug = TABS.find((t) => t.id === a)!.slug;
    window.history.replaceState(null, '', `${window.location.pathname}${a === 'weakness' ? '' : `?axe=${slug}`}`);
  };
  return [tab, update];
}

export function AxesPage() {
  const axes = useJson<Axes>('/axes?item_type=vulnerability');
  const ref = useJson<AxisReference>('/axis-reference');
  const cross = useJson<Crosstab>('/crosstab?item_type=vulnerability');
  const [tab, setTab] = useTabUrl();
  const error = axes.error ?? ref.error ?? cross.error;
  const ready = axes.data && ref.data && cross.data;

  return (
    <main className="main" id="contenu">
      <header className="page-head">
        <div className="page-title">
          <h1>Trois axes</h1>
          <p className="muted">Chaque vulnérabilité est classée trois fois : son type de faille, son mécanisme d’IA, son risque d’agent. Chaque chiffre ouvre le Catalogue filtré.</p>
        </div>
        {axes.data && <div className="page-meta"><ViewBadge view={axes.data.view} /></div>}
      </header>
      {error && (
        <div className="card error" role="alert">
          <strong>Les chiffres n’ont pas pu être chargés.</strong>
          <span className="small">{error}. L’API en lecture seule doit tourner en local (python -m api.app).</span>
        </div>
      )}
      {!ready && !error && <p className="muted" role="status">Chargement des chiffres…</p>}
      {ready && (
        <>
          <AxisTabs tab={tab} onTab={setTab} axes={axes.data!} reference={ref.data!} />
          <CrosstabCard data={cross.data!} />
        </>
      )}
      <Attribution />
    </main>
  );
}

function AxisTabs({ tab, onTab, axes, reference }:
  { tab: AxisId; onTab: (a: AxisId) => void; axes: Axes; reference: AxisReference }) {
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = TABS.findIndex((t) => t.id === tab);
    const next = e.key === 'ArrowRight' ? (i + 1) % TABS.length : e.key === 'ArrowLeft' ? (i + TABS.length - 1) % TABS.length
      : e.key === 'Home' ? 0 : e.key === 'End' ? TABS.length - 1 : -1;
    if (next < 0) return;
    e.preventDefault();
    onTab(TABS[next]!.id);
    refs.current[TABS[next]!.id]?.focus();
  };
  return (
    <section className="card axes-card" aria-label="Les trois axes de classement">
      <div className="tabs" role="tablist" aria-label="Axe" onKeyDown={onKey}>
        {TABS.map((t) => (
          <button key={t.id} type="button" role="tab" id={`tab-${t.id}`} aria-controls={`panel-${t.id}`}
                  aria-selected={t.id === tab} tabIndex={t.id === tab ? 0 : -1} className="tab"
                  ref={(el) => { refs.current[t.id] = el; }} onClick={() => onTab(t.id)}>
            <span className="tab-name">{t.name}</span>
            <span className="tab-std">{t.standard}</span>
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`} className="tab-panel">
        <AxisPanel axis={tab} data={axes} reference={reference} />
      </div>
    </section>
  );
}

interface Row { value: string; count: number; split: ConfidenceSplit | null }

const toRow = (c: AxisCount): Row => ({ value: c.value ?? 'unknown', count: c.count, split: c.by_confidence ?? null });

/** Every value of the standard, those with no vulnerability last (code order), never hidden. */
function categoryRows(axis: AxisId, counted: AxisCount[], reference: AxisReference): Row[] {
  const rows = counted.map(toRow).sort((a, b) => b.count - a.count);
  const ids = reference[axis].categories.map((c) => c.id);
  const out = axis === 'weakness' ? ['other', 'unknown', 'not_applicable'] : axis === 'ai' ? ['not_ai_specific', 'unknown']
    : ['not_agent_specific', 'unknown', 'not_applicable'];
  for (const id of ids) {
    if (!out.includes(id) && !rows.some((r) => r.value === id)) rows.push({ value: id, count: 0, split: null });
  }
  return rows;
}

const OUT_ORDER: Record<AxisId, string[]> = {
  weakness: ['other', 'unknown', 'not_applicable'],
  ai: ['not_ai_specific', 'unknown'],
  asi: ['not_agent_specific', 'unknown', 'not_applicable'],
};

const LOW_NOTE: Record<AxisId, string> = {
  weakness: 'Confiance basse : seule une CWE générique, ou des mots-clés faibles, ont servi.',
  ai: 'Confiance basse : surtout la valeur par défaut « faille classique », qui veut dire « aucun mécanisme d’IA trouvé dans le texte ».',
  asi: 'Confiance basse : catégorie déduite de la catégorie IA ou valeur par défaut, à relire avant de s’en servir.',
};

function AxisPanel({ axis, data, reference }: { axis: AxisId; data: Axes; reference: AxisReference }) {
  const a = data[axis];
  const std = reference[axis].standard;
  // Out of category as the page reads it: on the AI axis "faille classique" is not an AI mechanism either.
  const all = [...a.categories, ...a.out_of_category];
  const cats = all.filter((c) => !OUT_ORDER[axis].includes(c.value ?? 'unknown'));
  const inCat = cats.reduce((n, c) => n + c.count, 0);
  const outRows = OUT_ORDER[axis].map((v) => all.find((c) => (c.value ?? 'unknown') === v))
    .filter((c): c is AxisCount => !!c).map(toRow);
  const low = a.by_confidence?.low ?? Math.round(a.low_confidence_share * a.total);
  const cwes = Object.fromEntries(reference.weakness.categories.map((c) => [c.id, c.cwes]));
  const names = Object.fromEntries((reference[axis].categories as { id: string; name?: string | null }[])
    .map((c) => [c.id, c.name ?? null]));
  const lowHref = catalogueLink({ [CONF_KEY[axis]]: 'low' });

  return (
    <>
      <div className="axis-summary">
        <p>
          <strong>{fmt(a.total)}</strong> vulnérabilités : <strong>{fmt(inCat)}</strong> dans une catégorie ({pct(inCat, a.total)}),
          {' '}<strong>{fmt(a.total - inCat)}</strong> hors catégorie.
          {' '}En confiance basse :{' '}
          {lowHref ? <a className="theme-link strong" href={lowHref}>{fmt(low)} ({pct(low, a.total)})</a>
            : <strong>{fmt(low)} ({pct(low, a.total)})</strong>}.
        </p>
        <p className="muted small">
          Référentiel : <a className="theme-link" href={std.url} target="_blank" rel="noopener noreferrer">{std.name}</a> ({std.license})
          {std.extra && <>, et <a className="theme-link" href={std.extra.url} target="_blank" rel="noopener noreferrer">{std.extra.name}</a> ({std.extra.license}) pour les attaques du modèle</>}
          {axis === 'weakness' && <>. Les familles sont les nôtres ; chacune regroupe des entrées CWE, listées sous sa définition</>}.
        </p>
      </div>
      <ConfidenceLegend />
      <AxisTable axis={axis} caption="Catégories" rows={categoryRows(axis, cats, reference)} total={a.total}
                 names={names} cwes={cwes} />
      <h3 className="axis-sub">Hors catégorie</h3>
      <p className="muted small">Ces valeurs ne sont pas une catégorie du référentiel : elles disent pourquoi aucune ne s’applique. Les barres de chaque tableau ont leur propre échelle ; les parts, elles, se lisent sur toutes les vulnérabilités.</p>
      <AxisTable axis={axis} caption="Hors catégorie" rows={outRows} total={a.total} names={{}} cwes={cwes} out />
      <p className="muted small axis-note">
        {LOW_NOTE[axis]}
        {axis === 'asi' && <> {ASI_NEVER_ASSIGNED.join(' et ')} ne sont jamais attribués : ce sont des comportements à l’exécution, qu’un avis de sécurité montre rarement.</>}
        {' '}Seules les vulnérabilités sont comptées : les autres types d’éléments ne s’additionnent pas avec elles.
      </p>
    </>
  );
}

function ConfidenceLegend() {
  return (
    <ul className="legend legend-inline" aria-label="Légende de la confiance">
      {CONFS.map((c) => (
        <li key={c}><span className="swatch conf-swatch" style={{ background: CONFIDENCE_SHADES[c] }} />confiance {CONFIDENCE_LABELS[c]}</li>
      ))}
    </ul>
  );
}

function AxisTable({ axis, caption, rows, total, names, cwes, out = false }:
  { axis: AxisId; caption: string; rows: Row[]; total: number; names: Record<string, string | null>;
    cwes: Record<string, CweEntry[]>; out?: boolean }) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <table className="t axis-table">
      <caption className="sr-only">{caption}</caption>
      <thead>
        <tr>
          <th scope="col">{out ? 'Valeur' : 'Catégorie'}</th>
          <th scope="col">Vulnérabilités</th>
          <th scope="col" className="num">Part</th>
          <th scope="col" className="num">Confiance basse</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => {
          const short = shortLabel(axis, r.value);
          const href = r.count ? catalogueLink({ [CAT_KEY[axis]]: r.value }) : undefined;
          const low = r.split?.low ?? 0;
          const lowHref = low ? catalogueLink({ [CAT_KEY[axis]]: r.value, [CONF_KEY[axis]]: 'low' }) : undefined;
          const c = code(axis, r.value);
          const official = names[r.value];
          const fr = frenchName(axis, r.value);
          const list = axis === 'weakness' ? cwes[r.value] ?? [] : [];
          return (
            <tr key={r.value} className={r.count ? undefined : 'is-zero'}>
              <th scope="row">
                <span className="axis-name">{c && <span className="code">{c}</span>}<span className="strong">{short}</span></span>
                {official && (
                  <span className="xsmall block muted">
                    {r.value === 'adversarial_ml'
                      ? <>Terme MITRE ATLAS : <span lang="en">{official}</span> (pas un identifiant OWASP LLM)</>
                      : <>Nom officiel : <span lang="en">{official}</span>{fr && fr !== short ? ` (${fr})` : ''}</>}
                  </span>
                )}
                {definition(axis, r.value) && <span className="xsmall block">{definition(axis, r.value)}</span>}
                {list.length > 0 && <CweList entries={list} />}
              </th>
              <td data-label="Vulnérabilités">
                {href ? (
                  <a className="bar-link" href={href} aria-label={`${fmt(r.count)} vulnérabilités « ${short} » : ouvrir dans le Catalogue`}>
                    <span className="hbar" aria-hidden="true" style={{ width: `${Math.max(2, (r.count / max) * 100)}%` }}>
                      {r.split ? CONFS.filter((k) => r.split![k] > 0).map((k) => (
                        <span key={k} style={{ flexGrow: r.split![k], background: CONFIDENCE_SHADES[k] }} />
                      )) : <span style={{ flexGrow: 1, background: CONFIDENCE_SHADES.high }} />}
                    </span>
                    <span className="num">{fmt(r.count)}</span>
                  </a>
                ) : <span className="muted">aucune</span>}
              </td>
              <td className="num" data-label="Part">{r.count ? share(r.count, total) : <span className="muted">–</span>}</td>
              <td className="num" data-label="Confiance basse">
                {lowHref
                  ? <a href={lowHref} className="theme-link" aria-label={`${fmt(low)} en confiance basse : ouvrir dans le Catalogue`}>{fmt(low)} ({share(low, r.count)})</a>
                  : <span className="muted">{r.count && r.split ? '0' : '–'}</span>}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

const CWE_SHOWN = 8;

function CweList({ entries }: { entries: CweEntry[] }) {
  return (
    <details className="cwe-list xsmall">
      <summary>{entries.length} entrée{entries.length > 1 ? 's' : ''} CWE</summary>
      <ul>
        {entries.slice(0, CWE_SHOWN).map((e) => (
          <li key={e.id}>
            <a className="theme-link" href={e.url} target="_blank" rel="noopener noreferrer">{e.id}</a>{' '}
            <span lang="en">{e.name}</span>{e.generic && <span className="muted"> (générique)</span>}
          </li>
        ))}
        {entries.length > CWE_SHOWN && <li className="muted">et {entries.length - CWE_SHOWN} autres (config/cwe_weakness_map.json)</li>}
      </ul>
    </details>
  );
}

/** AI columns in code order, out-of-category last; only those with a vulnerability. */
export const AI_COLUMN_ORDER = ['LLM01', 'LLM02', 'LLM03', 'LLM04', 'LLM05', 'LLM06', 'LLM07', 'LLM08', 'LLM09', 'LLM10',
  'adversarial_ml', 'not_ai_specific', 'unknown'];
/** Sequential blue (light to dark) for the cells, on a log scale: "faille classique" dwarfs the rest. */
export const CELL_RAMP = ['#cce3fd', '#9dc8f7', '#6aabf1', '#338ced', '#1b64be', '#0e3d7e'];

export function cellShade(count: number, max: number): { background: string; color: string } {
  const t = max > 0 ? Math.log1p(count) / Math.log1p(max) : 0;
  const i = Math.min(CELL_RAMP.length - 1, Math.floor(t * CELL_RAMP.length));
  return { background: CELL_RAMP[i]!, color: i >= 4 ? '#ffffff' : 'var(--ink)' };
}

function CrosstabCard({ data }: { data: Crosstab }) {
  const rowTotals = Object.entries(data.cells).map(([w, r]) => ({ w, n: Object.values(r).reduce((a, b) => a + b, 0) }))
    .sort((a, b) => b.n - a.n);
  const colTotals: Record<string, number> = {};
  for (const r of Object.values(data.cells)) for (const [k, n] of Object.entries(r)) colTotals[k] = (colTotals[k] ?? 0) + n;
  const cols = AI_COLUMN_ORDER.filter((c) => colTotals[c]);
  for (const c of Object.keys(colTotals)) if (!cols.includes(c)) cols.push(c);
  const max = Math.max(0, ...Object.values(data.cells).flatMap((r) => Object.values(r)));
  const colLabel = (c: string) => (c in LLM_SHORT ? `${llmCode(c)} ${LLM_SHORT[c]}` : label(AI_OTHER_LABELS, c));
  /** Column header: the code on its own line, then the short label (the full one in the tooltip). */
  const colHead = (c: string) => (c in LLM_SHORT
    ? <><span className="block">{llmCode(c)}</span>{LLM_SHORT[c]}</>
    : c === 'not_ai_specific' ? 'Faille classique' : label(AI_OTHER_LABELS, c));

  return (
    <section className="card" aria-labelledby="cross-t">
      <div className="card-head">
        <h2 id="cross-t">Type de faille × catégorie IA</h2>
        <span className="muted small">{fmt(data.total)} vulnérabilités, chacune dans une seule case</span>
      </div>
      <p className="muted small">Ligne : le type de faille (CWE). Colonne : le mécanisme d’IA (OWASP LLM). Chaque case ouvre le Catalogue sur ces deux valeurs. Teinte sur une échelle logarithmique.<span className="scroll-hint"> Faites défiler le tableau de côté.</span></p>
      <div className="table-wrap cross-wrap" tabIndex={0} role="region" aria-label="Tableau croisé, défilement horizontal">
        <table className="t cross-table">
          <caption className="sr-only">Vulnérabilités par type de faille et par catégorie IA</caption>
          <thead>
            <tr>
              <th scope="col" className="cross-corner">Type de faille</th>
              {cols.map((c) => {
                const href = catalogueLink({ ai: c });
                return (
                  <th key={c} scope="col" className={`num cross-col${c === 'not_ai_specific' ? ' cross-sep' : ''}`}>
                    {href
                      ? <a className="theme-link" href={href} title={LLM_LABELS[c] ?? label(AI_OTHER_LABELS, c)} aria-label={colLabel(c)}>{colHead(c)}</a>
                      : colHead(c)}
                  </th>
                );
              })}
              <th scope="col" className="num">Total</th>
            </tr>
          </thead>
          <tbody>
            {rowTotals.map(({ w, n }) => {
              const rowHref = catalogueLink({ weakness: w });
              const wl = shortLabel('weakness', w);
              return (
                <tr key={w}>
                  <th scope="row" className="cross-row">
                    {rowHref ? <a className="theme-link" href={rowHref}>{wl}</a> : wl}
                  </th>
                  {cols.map((c) => {
                    const v = data.cells[w]?.[c] ?? 0;
                    const href = v ? catalogueLink({ weakness: w, ai: c }) : undefined;
                    return (
                      <td key={c} className={`num cross-cell${c === 'not_ai_specific' ? ' cross-sep' : ''}`}
                          style={v ? cellShade(v, max) : undefined}>
                        {href
                          ? <a href={href} aria-label={`${fmt(v)} vulnérabilités ${wl}, ${colLabel(c)} : ouvrir dans le Catalogue`}>{fmt(v)}</a>
                          : <span className="muted" aria-label="aucune">·</span>}
                      </td>
                    );
                  })}
                  <td className="num strong">{fmt(n)}</td>
                </tr>
              );
            })}
          </tbody>
          <tfoot>
            <tr>
              <th scope="row">Total</th>
              {cols.map((c) => <td key={c} className={`num strong${c === 'not_ai_specific' ? ' cross-sep' : ''}`}>{fmt(colTotals[c] ?? 0)}</td>)}
              <td className="num strong">{fmt(data.total)}</td>
            </tr>
          </tfoot>
        </table>
      </div>
    </section>
  );
}
