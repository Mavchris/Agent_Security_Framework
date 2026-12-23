import { useEffect, useState } from 'react';
import { useJson } from '../api/client';
import type { Severity as SeverityData, SeveritySource } from '../api/types';
import { Attribution } from '../components/Attribution';
import { Kpi } from '../components/Kpi';
import { ThreatCard } from '../components/ThreatCard';
import { ViewBadge } from '../components/ViewBadge';
import { fmt, frDate, pct, productName } from '../lib/format';
import { ITEM_TYPE_LABELS, SEVERITY_LABELS, SEVERITY_SOURCE_LABELS, label } from '../lib/labels';
import { KEV_FULL_NAME } from './Overview';

/** Severity columns, most severe first. */
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'none', 'unknown'] as const;
/**
 * One blue, light to dark, critical darkest - apart from the KEV red. Checked with the
 * data-viz palette validator (--ordinal: one hue, monotone lightness, visible steps, the
 * lightest step at 2.06:1 against white). "Aucune" is a neutral grey (3.07:1), "Inconnue"
 * a grey hatching: readable, and not taken for a level of the scale.
 */
export const SEVERITY_SHADES: Record<string, string> = {
  critical: '#0e3d7e', high: '#2370cd', medium: '#519ced', low: '#84b9f3', none: '#8a94a3',
  unknown: 'repeating-linear-gradient(135deg, #8a94a3 0 2px, #ffffff 2px 5px)',
};
const SHADES = SEVERITY_SHADES;

/** What each severity source means, in one line. */
export const SOURCE_NOTES: Record<string, string> = {
  cvss: 'score CVSS publié par la source (NVD, GHSA…)',
  cvss_computed: 'score recalculé ici à partir du vecteur CVSS publié',
  vendor: 'niveau donné par l’éditeur, sans score',
  estimated: 'gravité estimée faute de mieux',
  not_applicable: 'pas une vulnérabilité : pas de gravité',
  unknown: 'aucune gravité publiée',
};

const ficheFromUrl = () => new URLSearchParams(window.location.search).get('fiche')?.trim().slice(0, 120) ?? '';

function useFicheUrl(): [string, (id: string) => void] {
  const [id, setId] = useState(ficheFromUrl);
  useEffect(() => {
    const onPop = () => setId(ficheFromUrl());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);
  const update = (v: string) => {
    setId(v);
    window.history.replaceState(null, '', `${window.location.pathname}${v ? `?fiche=${encodeURIComponent(v)}` : ''}`);
  };
  return [id, update];
}

export function SeverityPage() {
  const res = useJson<SeverityData>('/severity');
  const [fiche, setFiche] = useFicheUrl();
  const [focusCard, setFocusCard] = useState(0);
  const open = (id: string) => { setFiche(id); setFocusCard((n) => n + 1); };
  const close = () => {
    const id = fiche;
    setFiche('');
    window.requestAnimationFrame(() => document.getElementById(`kev-${id}`)?.focus());
  };
  const data = res.data;

  return (
    <main className="main" id="contenu">
      <header className="page-head">
        <div className="page-title">
          <h1>Gravité et exploitation</h1>
          <p className="muted">La gravité des vulnérabilités, toujours avec sa source, et celles qui sont exploitées dans la réalité.</p>
        </div>
        {data && <div className="page-meta"><ViewBadge view={data.view} /></div>}
      </header>
      {res.error && (
        <div className="card error" role="alert">
          <strong>Les chiffres n’ont pas pu être chargés.</strong>
          <span className="small">{res.error}. L’API en lecture seule doit tourner en local (python -m api.app).</span>
        </div>
      )}
      {!data && !res.error && <p className="muted" role="status">Chargement des chiffres…</p>}
      {data && <SeverityBody data={data} fiche={fiche} onOpen={open} onClose={close} focus={focusCard} />}
      <Attribution />
    </main>
  );
}

function SeverityBody({ data, fiche, onOpen, onClose, focus }:
  { data: SeverityData; fiche: string; onOpen: (id: string) => void; onClose: () => void; focus: number }) {
  const bySource = (s: string) => data.sources.find((x) => x.source === s)?.total ?? 0;
  const vuln = data.vulnerabilities;
  const others = Object.entries(data.other_item_types);
  const otherTotal = others.reduce((n, [, v]) => n + Object.values(v).reduce((a, b) => a + b, 0), 0);
  const kev = data.kev;

  return (
    <>
      <section className="kpis" aria-label="Indicateurs clés">
        <Kpi label="VULNÉRABILITÉS" value={vuln} note="chacune comptée une fois, avec sa source de gravité" />
        <Kpi label="CVSS PUBLIÉ" value={bySource('cvss')} note={`${pct(bySource('cvss'), vuln)} des vulnérabilités ; ${fmt(bySource('cvss_computed'))} autres avec un CVSS calculé`} />
        <Kpi label={<>EXPLOITÉES (<abbr title={KEV_FULL_NAME}>KEV</abbr>)</>} value={kev.count} note="vulnérabilités au catalogue CISA KEV" alert />
        <Kpi label="RANÇONGICIEL" value={kev.ransomware_known} note="usage par un rançongiciel connu (CISA KEV)" />
      </section>

      <section className="card" aria-labelledby="sev-t">
        <div className="card-head">
          <h2 id="sev-t">Gravité selon sa source</h2>
          <span className="muted small">{fmt(vuln)} vulnérabilités</span>
        </div>
        <SeverityTable sources={data.sources} />
        <ul className="legend legend-grid" aria-label="Légende des niveaux de gravité">
          {SEVERITY_ORDER.map((s) => (
            <li key={s}><span className="swatch sev-swatch" style={{ background: SHADES[s] }} />{label(SEVERITY_LABELS, s)}</li>
          ))}
        </ul>
        <p className="muted small">
          Aucune moyenne : un score publié, un score recalculé et un niveau d’éditeur ne se mélangent pas, chaque source a sa ligne.
          {others.length > 0 && <> Les {fmt(otherTotal)} autres éléments ({others.map(([t, v]) => `${label(ITEM_TYPE_LABELS, t).toLowerCase()} ${fmt(Object.values(v).reduce((a, b) => a + b, 0))}`).join(', ')}) n’ont pas de gravité de vulnérabilité et ne sont pas comptés ici.</>}
        </p>
      </section>

      <div className="cat-layout">
        <section className="card cat-list" aria-labelledby="kev-t">
          <div className="card-head kev-head">
            <h2 id="kev-t">Vulnérabilités exploitées (<abbr title={KEV_FULL_NAME}>KEV</abbr>)</h2>
            <span className="muted small">{fmt(kev.count)}, la plus récemment ajoutée d’abord</span>
          </div>
          {kev.items.length === 0
            ? <p className="empty muted">Aucune vulnérabilité de la vue n’est au catalogue CISA KEV.</p>
            : (
              <table className="t kev-table">
                <caption className="sr-only">Vulnérabilités au catalogue CISA KEV</caption>
                <thead>
                  <tr>
                    <th scope="col">Identifiant</th>
                    <th scope="col">Produit</th>
                    <th scope="col">Ajoutée au KEV</th>
                    <th scope="col">Rançongiciel</th>
                    <th scope="col">Gravité</th>
                  </tr>
                </thead>
                <tbody>
                  {kev.items.map((k) => (
                    <tr key={k.threat_id} className={k.threat_id === fiche ? 'selected' : undefined}>
                      <td data-label="Identifiant">
                        <button type="button" id={`kev-${k.threat_id}`} className="row-button" onClick={() => onOpen(k.threat_id)}
                                aria-current={k.threat_id === fiche ? 'true' : undefined}>{k.threat_id}</button>
                      </td>
                      <td data-label="Produit" className="strong">{k.product ? productName(k.product) : 'non renseigné'}</td>
                      <td data-label="Ajoutée au KEV">{frDate(k.kev_date_added)}</td>
                      <td data-label="Rançongiciel">
                        {k.kev_ransomware_use === 'Known'
                          ? <span className="badge badge-kev">usage connu</span>
                          : <span className="muted">non signalé</span>}
                      </td>
                      <td data-label="Gravité">
                        {label(SEVERITY_LABELS, k.severity ?? 'unknown')}
                        {k.cvss_score !== null && ` · ${String(k.cvss_score).replace('.', ',')}`}
                        <span className="muted xsmall block">{label(SEVERITY_SOURCE_LABELS, k.severity_source ?? 'unknown')}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          <p className="muted small kev-note">
            « Non signalé » : la CISA n’indique pas d’usage par un rançongiciel (valeur « Unknown » du catalogue), ce qui ne prouve pas qu’il n’y en a pas.
          </p>
        </section>

        {fiche
          ? <ThreatCard id={fiche} onSelect={onOpen} onClose={onClose} focus={focus} />
          : (
            <aside className="card fiche fiche-empty" aria-label="Fiche de la menace">
              <p className="muted">Sélectionnez une vulnérabilité exploitée pour voir sa fiche : produit, gravité et sa source, date d’ajout au catalogue KEV, classement.</p>
            </aside>
          )}
      </div>
    </>
  );
}

/** One row per severity source, one column per severity; a bar of the row's split, the counts beside it. */
function SeverityTable({ sources }: { sources: SeveritySource[] }) {
  return (
    <div className="table-wrap">
      <table className="t sev-table">
        <caption className="sr-only">Vulnérabilités par source de gravité et par niveau de gravité</caption>
        <thead>
          <tr>
            <th scope="col">Source de la gravité</th>
            {SEVERITY_ORDER.map((s) => <th key={s} scope="col" className="num">{label(SEVERITY_LABELS, s)}</th>)}
            <th scope="col" className="num">Total</th>
          </tr>
        </thead>
        <tbody>
          {sources.map((src) => (
            <tr key={src.source ?? 'none'}>
              <th scope="row">
                {label(SEVERITY_SOURCE_LABELS, src.source ?? 'unknown')}
                <span className="muted xsmall block">{SOURCE_NOTES[src.source ?? 'unknown'] ?? ''}</span>
                {src.total > 0 && (
                  <span className="split" aria-hidden="true">
                    {SEVERITY_ORDER.filter((s) => (src.by_severity[s] ?? 0) > 0).map((s) => (
                      <span key={s} style={{ width: `${((src.by_severity[s] ?? 0) / src.total) * 100}%`, background: SHADES[s] }}
                            title={`${label(SEVERITY_LABELS, s)} : ${fmt(src.by_severity[s] ?? 0)}`} />
                    ))}
                  </span>
                )}
              </th>
              {SEVERITY_ORDER.map((s) => (
                <td key={s} className="num" data-label={label(SEVERITY_LABELS, s)}>{src.by_severity[s] ? fmt(src.by_severity[s]!) : <span className="muted">–</span>}</td>
              ))}
              <td className="num strong" data-label="Total">{src.total ? fmt(src.total) : <span className="muted">aucune</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
