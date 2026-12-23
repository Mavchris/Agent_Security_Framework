import { useEffect, useId, useRef, useState } from 'react';
import { useJson } from '../api/client';
import type { Overview as OverviewData, Products, ThreatList, ThreatListItem } from '../api/types';
import {
  AI_SPECIFIC, PAGE_SIZE, QUICK_FILTERS, activeCount, apiParams, exportCommand, parseState, reset,
  toSearch, withFilter, type CatalogueState, type ListFilter,
} from '../catalogue/state';
import { Attribution } from '../components/Attribution';
import { aiLabel, asiLabel, ThreatCard, weaknessLabel } from '../components/ThreatCard';
import { ViewBadge } from '../components/ViewBadge';
import { cleanTitle, fmt, published } from '../lib/format';
import {
  ASI_LABELS, ASI_OTHER_LABELS, AI_OTHER_LABELS, ITEM_TYPE_LABELS, SEVERITY_LABELS, SEVERITY_SOURCE_LABELS,
  WEAKNESS_LABELS, WEAKNESS_OTHER_LABELS, label,
} from '../lib/labels';

type Option = { value: string; label: string };

const byLabel = (a: Option, b: Option) => a.label.localeCompare(b.label, 'fr');

/** Options of the lists that do not depend on the data. */
export const STATIC_OPTIONS: Record<Exclude<ListFilter, 'product' | 'source' | 'itemType'>, Option[]> = {
  ai: [...AI_SPECIFIC.map((v) => ({ value: v, label: aiLabel(v) })),
       ...Object.keys(AI_OTHER_LABELS).map((v) => ({ value: v, label: aiLabel(v) }))],
  asi: [...Object.keys(ASI_LABELS).map((v) => ({ value: v, label: asiLabel(v) })),
        ...Object.keys(ASI_OTHER_LABELS).map((v) => ({ value: v, label: asiLabel(v) }))],
  weakness: [...Object.keys(WEAKNESS_LABELS).map((v) => ({ value: v, label: weaknessLabel(v) })).sort(byLabel),
             ...Object.keys(WEAKNESS_OTHER_LABELS).map((v) => ({ value: v, label: weaknessLabel(v) }))],
  severity: Object.entries(SEVERITY_LABELS).map(([value, l]) => ({ value, label: l })),
  severitySource: Object.entries(SEVERITY_SOURCE_LABELS).map(([value, l]) => ({ value, label: l })),
};

const LIST_LABELS: Record<ListFilter, { label: string; all: string }> = {
  ai: { label: 'Catégorie IA (OWASP LLM)', all: 'Toutes les catégories' },
  asi: { label: 'Risque agent (OWASP Agentic)', all: 'Tous les risques' },
  weakness: { label: 'Type de faille (CWE)', all: 'Tous les types' },
  severity: { label: 'Gravité', all: 'Toutes les gravités' },
  severitySource: { label: 'Source de la gravité', all: 'Toutes les sources de gravité' },
  product: { label: 'Technologie touchée', all: 'Toutes les technologies' },
  source: { label: 'Source', all: 'Toutes les sources' },
  itemType: { label: 'Type d’élément', all: 'Tous les types d’élément' },
};

function useUrlState(): [CatalogueState, (s: CatalogueState) => void] {
  const [state, setState] = useState(() => parseState(window.location.search));
  useEffect(() => {
    const onPop = () => setState(parseState(window.location.search));
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);
  const update = (s: CatalogueState) => {
    setState(s);
    window.history.replaceState(null, '', `${window.location.pathname}${toSearch(s)}`);
  };
  return [state, update];
}

function AiChip({ v }: { v: string | null }) {
  if (v && AI_SPECIFIC.includes(v)) return <span className="chip chip-ai" title={aiLabel(v)}>{v === 'adversarial_ml' ? 'ML' : v}</span>;
  if (v === 'not_ai_specific') return <span className="chip" title={aiLabel(v)}>Faille classique</span>;
  return <span className="chip" title="Catégorie IA non déterminée">{v === null ? '—' : 'Non déterminée'}</span>;
}

function AsiChip({ v }: { v: string | null }) {
  if (v && v.startsWith('ASI')) return <span className="chip chip-agent" title={asiLabel(v)}>{v}</span>;
  if (v === 'not_agent_specific') return <span className="chip" title={asiLabel(v)}>Classique (agent)</span>;
  if (v === 'unknown') return <span className="chip" title={asiLabel(v)}>Indéterminé</span>;
  return <span className="muted" title="Sans lien avec un agent">—<span className="sr-only">sans lien avec un agent</span></span>;
}

function SelectFilter({ id, k, value, options, onChange }:
  { id: string; k: ListFilter; value: string; options: Option[]; onChange: (v: string) => void }) {
  const known = !value || options.some((o) => o.value === value);
  return (
    <div className="field">
      <label htmlFor={id}>{LIST_LABELS[k].label}</label>
      <select id={id} value={value} className={value ? 'is-set' : undefined} onChange={(e) => onChange(e.target.value)}>
        <option value="">{LIST_LABELS[k].all}</option>
        {!known && <option value={value}>{value}</option>}
        {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
      </select>
    </div>
  );
}

/** Product: free text with suggestions (the 200 products with the most vulnerabilities); applied on Enter, on leaving the field or on a suggestion. */
function ProductFilter({ id, value, suggestions, onChange }:
  { id: string; value: string; suggestions: string[]; onChange: (v: string) => void }) {
  const [text, setText] = useState(value);
  const [synced, setSynced] = useState(value);
  if (synced !== value) { setSynced(value); setText(value); }
  const commit = (v: string) => { const t = v.trim(); if (t !== value) onChange(t); };
  return (
    <div className="field">
      <label htmlFor={id}>{LIST_LABELS.product.label}</label>
      <input id={id} type="search" list={`${id}-list`} value={text} className={value ? 'is-set' : undefined}
             placeholder={LIST_LABELS.product.all} autoComplete="off"
             onChange={(e) => { setText(e.target.value); if (suggestions.includes(e.target.value)) commit(e.target.value); }}
             onBlur={(e) => commit(e.target.value)}
             onKeyDown={(e) => { if (e.key === 'Enter') commit((e.target as HTMLInputElement).value); }} />
      <datalist id={`${id}-list`}>{suggestions.map((p) => <option key={p} value={p} />)}</datalist>
    </div>
  );
}

/** Search text, sent 300 ms after the last key (one request, not one per letter). */
function SearchBox({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const [text, setText] = useState(value);
  const [synced, setSynced] = useState(value);
  if (synced !== value) { setSynced(value); setText(value); }
  const latest = useRef(onChange);
  useEffect(() => { latest.current = onChange; });
  useEffect(() => {
    if (text.trim() === value) return;
    const t = window.setTimeout(() => latest.current(text.trim()), 300);
    return () => window.clearTimeout(t);
  }, [text, value]);
  return (
    <div className="search">
      <label htmlFor="cat-q">Rechercher</label>
      <input id="cat-q" type="search" value={text} maxLength={200} onChange={(e) => setText(e.target.value)}
             placeholder="Un identifiant, un produit, un mot du titre…" />
    </div>
  );
}

function ExportPanel({ command }: { command: string | null }) {
  const [copied, setCopied] = useState(false);
  if (command === null) return <p className="small muted">Aucune ligne à exporter avec ces filtres.</p>;
  const copy = () => {
    void navigator.clipboard?.writeText(command).then(() => setCopied(true), () => setCopied(false));
  };
  return (
    <div className="export">
      <p className="small">
        L’export écrit un fichier CSV dans <code>local_exports/</code>, sur ce poste, avec toutes les lignes de la sélection
        (toutes les pages). Rien n’est écrit en base ni par le navigateur : lancez cette commande à la racine du projet.
      </p>
      <div className="command">
        <code className="mono small">{command}</code>
        <button type="button" className="button" onClick={copy}>{copied ? 'Copiée' : 'Copier la commande'}</button>
      </div>
      <span className="sr-only" role="status">{copied ? 'Commande copiée' : ''}</span>
    </div>
  );
}

export function Catalogue() {
  const [s, setS] = useUrlState();
  const [focusCard, setFocusCard] = useState(0);
  const [showExport, setShowExport] = useState(false);
  const listRef = useRef<HTMLDivElement>(null);
  const uid = useId();

  const params = apiParams(s);
  const list = useJson<ThreatList>(params ? `/threats?${params.toString()}` : null);
  const overview = useJson<OverviewData>('/overview');
  const products = useJson<Products>('/products?top=200');

  const set = (patch: Partial<CatalogueState>) => setS(withFilter(s, patch));
  const open = (id: string) => { setS({ ...s, fiche: id }); setFocusCard((n) => n + 1); };
  const close = () => {
    const id = s.fiche;
    setS({ ...s, fiche: '' });
    window.requestAnimationFrame(() => document.getElementById(`row-${id}`)?.focus());
  };
  const goPage = (page: number) => {
    setS({ ...s, page });
    listRef.current?.focus();
  };

  const total = overview.data?.tiles.total;
  const n = activeCount(s);
  const data = params ? list.data : null;

  const sourceOptions: Option[] = (overview.data?.by_source ?? []).map((c) => ({ value: c.value, label: `${c.value} (${fmt(c.count)})` }));
  const typeOptions: Option[] = (overview.data?.by_item_type ?? [])
    .map((c) => ({ value: c.value, label: `${label(ITEM_TYPE_LABELS, c.value)} (${fmt(c.count)})` }));

  let count: string;
  if (!params) count = 'Aucune menace : ces filtres s’excluent (par exemple un filtre rapide et une catégorie incompatible).';
  else if (list.error) count = 'La liste n’a pas pu être chargée.';
  else if (!data) count = 'Chargement de la liste…';
  else count = `${fmt(data.total)} menace${data.total > 1 ? 's' : ''} correspond${data.total > 1 ? 'ent' : ''}`
    + (total !== undefined ? `, sur ${fmt(total)} dans la vue par défaut` : '')
    + (data.pages > 1 ? ` · page ${fmt(data.page)} sur ${fmt(data.pages)}` : '');

  return (
    <main className="main" id="contenu">
      <header className="page-head">
        <div className="page-title">
          <h1>Catalogue des menaces</h1>
          <p className="muted">Chaque ligne explique son classement. Sélectionnez une menace pour voir sa fiche.</p>
        </div>
        {overview.data && <div className="page-meta"><ViewBadge view={overview.data.view} /></div>}
      </header>

      <section className="card filters" aria-label="Filtres">
        <div className="filters-top">
          <SearchBox value={s.q} onChange={(q) => set({ q })} />
          <div className="quick" role="group" aria-label="Filtres rapides">
            {QUICK_FILTERS.map((f) => (
              <button key={f.id} type="button" className="pill-button" aria-pressed={s.quick === f.id}
                      onClick={() => set({ quick: f.id })}>{f.label}</button>
            ))}
          </div>
        </div>
        <div className="filters-grid">
          {(['ai', 'asi', 'weakness', 'severity', 'severitySource'] as const).map((k) => (
            <SelectFilter key={k} id={`${uid}-${k}`} k={k} value={s[k]} options={STATIC_OPTIONS[k]} onChange={(v) => set({ [k]: v })} />
          ))}
          <ProductFilter id={`${uid}-product`} value={s.product} suggestions={(products.data?.top ?? []).map((p) => p.product)}
                         onChange={(product) => set({ product })} />
          <SelectFilter id={`${uid}-source`} k="source" value={s.source} options={sourceOptions} onChange={(source) => set({ source })} />
          <SelectFilter id={`${uid}-type`} k="itemType" value={s.itemType} options={typeOptions} onChange={(itemType) => set({ itemType })} />
        </div>
        <div className="filters-foot">
          <span>{n ? `${n} filtre${n > 1 ? 's' : ''} actif${n > 1 ? 's' : ''}` : 'Aucun filtre actif'}</span>
          <div className="filters-actions">
            <button type="button" className="button" onClick={() => setShowExport((v) => !v)} aria-expanded={showExport}
                    aria-controls={`${uid}-export`}>Exporter la sélection (CSV)</button>
            <button type="button" className="button" onClick={() => setS(reset(s))} disabled={n === 0}>Réinitialiser les filtres</button>
          </div>
        </div>
        <div id={`${uid}-export`} hidden={!showExport}>{showExport && <ExportPanel command={exportCommand(s)} />}</div>
      </section>

      <div className="cat-layout">
        <section className="card cat-list" aria-label="Liste des menaces" aria-busy={list.loading}>
          <div className="cat-count" ref={listRef} tabIndex={-1} role="status">{count}</div>
          {list.error && <p role="alert" className="small">{list.error}. L’API en lecture seule doit tourner en local (python -m api.app).</p>}
          {data && data.items.length > 0 && (
            <table className="t cat-table">
              <caption className="sr-only">Menaces de la sélection, de la plus récente à la plus ancienne</caption>
              <thead>
                <tr>
                  <th scope="col">Identifiant</th>
                  <th scope="col">Menace</th>
                  <th scope="col">OWASP LLM</th>
                  <th scope="col">Agent</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((r: ThreatListItem) => (
                  <tr key={r.threat_id} className={r.threat_id === s.fiche ? 'selected' : undefined}>
                    <td data-label="Identifiant">
                      <button type="button" id={`row-${r.threat_id}`} className="row-button mono" onClick={() => open(r.threat_id)}
                              aria-current={r.threat_id === s.fiche ? 'true' : undefined}>{r.threat_id}</button>
                      <div className="muted xsmall">{r.source} · {published(r.published_at, r.published_precision)}</div>
                    </td>
                    <td data-label="Menace">
                      <div className="strong">{r.product ?? 'Produit non renseigné'}
                        {r.kev_date_added && <span className="badge badge-kev">KEV</span>}</div>
                      <div className="muted clamp">{cleanTitle(r.title)}</div>
                    </td>
                    <td data-label="OWASP LLM"><AiChip v={r.ai_category} /></td>
                    <td data-label="Agent"><AsiChip v={r.asi_category} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {data && data.total === 0 && <p className="empty muted">Aucune menace ne correspond à ces filtres.</p>}
          {data && data.pages > 1 && (
            <nav className="pager" aria-label="Pages de la liste">
              <button type="button" className="button" disabled={!data.has_previous} onClick={() => goPage(s.page - 1)}>Précédente</button>
              <span className="small">Page {fmt(data.page)} sur {fmt(data.pages)} · {PAGE_SIZE} par page</span>
              <button type="button" className="button" disabled={!data.has_next} onClick={() => goPage(s.page + 1)}>Suivante</button>
            </nav>
          )}
        </section>

        {s.fiche
          ? <ThreatCard id={s.fiche} onSelect={open} onClose={close} focus={focusCard} />
          : (
            <aside className="card fiche fiche-empty" aria-label="Fiche de la menace">
              <p className="muted">Sélectionnez une menace pour voir sa fiche : les trois axes avec la méthode, la confiance et la raison du classement, la gravité et sa source, le produit, les doublons reliés.</p>
            </aside>
          )}
      </div>
      <Attribution />
    </main>
  );
}
