import { useJson } from '../api/client';
import type { DriftAxis, Method, MethodSource } from '../api/types';
import { Attribution } from '../components/Attribution';
import { ViewBadge } from '../components/ViewBadge';
import { fmt, frDate, pct, safeUrl } from '../lib/format';

/** The four statuses of a source, in this order, with what each one means. */
export const STATUS_LABELS: Record<MethodSource['status'], { title: string; note: string }> = {
  kept: { title: 'Gardées', note: 'collectées en entier, sur un périmètre choisi d’avance (liste de paquets d’IA, matrice sur l’IA)' },
  filtered: { title: 'Filtrées', note: 'collectées par des termes d’IA, puis les règles de pertinence décident ligne par ligne' },
  disabled: { title: 'Désactivées', note: 'plus collectées ; leurs lignes restent dans la base, hors de la vue par défaut' },
  dropped: { title: 'Abandonnées', note: 'examinées puis écartées : aucune ligne dans la base' },
};

const AXIS_LABELS: Record<string, string> = {
  label: 'Étiquette de test', weakness: 'Type de faille', ai: 'Catégorie IA', asi: 'Risque agent',
  'weakness+ai': 'Type de faille et catégorie IA',
};

const DRIFT_AXES: { id: 'weakness' | 'ai' | 'asi'; name: string }[] = [
  { id: 'weakness', name: 'Type de faille (CWE)' },
  { id: 'ai', name: 'Catégorie IA (OWASP LLM)' },
  { id: 'asi', name: 'Risque agent (OWASP Agentic)' },
];

/** Licence and whether DATA_SOURCES.md records a check of it. */
export function licenceNote(s: MethodSource): string {
  if (!s.licence) return 'sans objet (aucune donnée réelle)';
  if (!s.licence_checked) return s.licence; // the "à vérifier" badge beside it says so
  if (s.licence_checked === 'recorded') return `${s.licence} (relevée dans DATA_SOURCES)`;
  return `${s.licence} (vérifiée le ${frDate(s.licence_checked)})`;
}

const pct1 = (x: number) => `${Math.round(x * 100)}\u00a0%`;

export function MethodPage() {
  const res = useJson<Method>('/method');
  const data = res.data;
  return (
    <main className="main" id="contenu">
      <header className="page-head">
        <div className="page-title">
          <h1>Méthode et sources</h1>
          <p className="muted">D’où viennent les données, ce que vaut le classement, ce qui a changé depuis sa mesure et ce qu’il ne sait pas faire.</p>
        </div>
        {data && <div className="page-meta"><ViewBadge view={data.view} /></div>}
      </header>
      {res.error && (
        <div className="card error" role="alert">
          <strong>Les chiffres n’ont pas pu être chargés.</strong>
          <span className="small">{res.error}. L’API en lecture seule doit tourner en local (python -m api.app).</span>
        </div>
      )}
      {!data && !res.error && <p className="muted" role="status">Chargement…</p>}
      {data && <MethodBody data={data} />}
      <Attribution />
    </main>
  );
}

function MethodBody({ data }: { data: Method }) {
  return (
    <>
      <nav className="card method-toc" aria-label="Sommaire de la page">
        <a className="theme-link" href="#sources-t">Sources</a>
        <a className="theme-link" href="#mesure-t">Mesure publiée</a>
        <a className="theme-link" href="#changes-t">Changements depuis la mesure</a>
        <a className="theme-link" href="#drift-t">Écarts aux règles</a>
        <a className="theme-link" href="#limits-t">Limites connues</a>
        <a className="theme-link" href="#attr-t">Attributions</a>
      </nav>
      <Sources data={data} />
      <Measure data={data} />
      <Changes data={data} />
      <Drift data={data} />
      <section className="card" aria-labelledby="limits-t">
        <div className="card-head"><h2 id="limits-t">Limites connues</h2></div>
        {data.version_ranges && <RangesLine r={data.version_ranges} />}
        <ul className="method-list">{data.limits.map((l) => <li key={l}>{l}</li>)}</ul>
      </section>
      <Attributions data={data} />
    </>
  );
}

/** Vulnerabilities the component analysis cannot tie to an installed version. */
export function RangesLine({ r }: { r: NonNullable<Method['version_ranges']> }) {
  return (
    <p className="small">
      Plages de versions : {fmt(r.without_range)} vulnérabilité{r.without_range > 1 ? 's' : ''} de la vue
      sur {fmt(r.vulnerabilities)} {r.without_range > 1 ? 'n’ont' : 'n’a'} aucune plage de versions connue ;
      l’analyse des composants ne peut pas les relier à une version installée.
      {r.pending > 0 && <> {fmt(r.pending)} {r.pending > 1 ? 'sont' : 'est'} en attente d’une nouvelle recherche
        à la prochaine collecte.</>}
    </p>
  );
}

function Sources({ data }: { data: Method }) {
  const total = data.sources.reduce((n, s) => n + s.rows, 0);
  const inView = data.sources.reduce((n, s) => n + s.in_view, 0);
  return (
    <section className="card" aria-labelledby="sources-t">
      <div className="card-head">
        <h2 id="sources-t">Sources</h2>
        <span className="muted small">{fmt(total)} lignes dans la base, dont {fmt(inView)} dans la vue</span>
      </div>
      {data.unlisted_sources.length > 0 && (
        <p className="small" role="note">Sources présentes dans la base mais absentes de ce tableau : {data.unlisted_sources.join(', ')}.</p>
      )}
      {(['kept', 'filtered', 'disabled', 'dropped'] as const).map((st) => {
        const rows = data.sources.filter((s) => s.status === st);
        if (!rows.length) return null;
        return (
          <div key={st} className="source-group">
            <h3 className="axis-sub">{STATUS_LABELS[st].title} <span className="muted small">({rows.length})</span></h3>
            <p className="muted small">{STATUS_LABELS[st].note}.</p>
            <table className="t source-table">
              <caption className="sr-only">Sources {STATUS_LABELS[st].title.toLowerCase()}</caption>
              <thead>
                <tr>
                  <th scope="col">Source</th>
                  <th scope="col">Licence</th>
                  <th scope="col">Fréquence</th>
                  <th scope="col">Dernière collecte</th>
                  <th scope="col" className="num">Lignes</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((s) => <SourceRow key={s.id} s={s} />)}
              </tbody>
            </table>
          </div>
        );
      })}
    </section>
  );
}

/** The licence, linked to the official page it was checked on (http/https only). */
function LicenceText({ s }: { s: MethodSource }) {
  const href = safeUrl(s.licence_url);
  const text = licenceNote(s);
  if (!href || !text) return <>{text}</>;
  return <a className="theme-link" href={href} target="_blank" rel="noopener noreferrer">{text}</a>;
}

function SourceRow({ s }: { s: MethodSource }) {
  const run = s.last_collection;
  return (
    <tr>
      <th scope="row">
        {s.url ? <a className="theme-link strong" href={s.url} target="_blank" rel="noopener noreferrer">{s.name}</a>
          : <span className="strong">{s.name}</span>}
        <span className="xsmall block">{s.content}</span>
        {s.db_sources.length > 1 && <span className="xsmall block muted">lignes : {s.db_sources.join(', ')}</span>}
      </th>
      <td data-label="Licence" className="small">
        <LicenceText s={s} />
        {s.licence && !s.licence_checked && <span className="badge badge-warn">à vérifier</span>}
      </td>
      <td data-label="Fréquence" className="small">{s.frequency ?? <span className="muted">–</span>}</td>
      <td data-label="Dernière collecte" className="small">
        {run ? (
          <>
            {frDate(run.finished_at)}
            <span className="xsmall block muted">
              {run.failed ? 'en échec' : `${fmt(run.count)} élément${run.count > 1 ? 's' : ''} reçu${run.count > 1 ? 's' : ''}`}
              {run.status !== 'success' && !run.failed ? ` (collecte ${run.status === 'partial' ? 'partielle' : run.status})` : ''}
            </span>
          </>
        ) : s.last_row_collected
          ? <>{frDate(s.last_row_collected)}<span className="xsmall block muted">dernière ligne reçue (avant le journal)</span></>
          : <span className="muted">–</span>}
      </td>
      <td data-label="Lignes" className="num">
        {s.kev ? (
          <>{fmt(s.kev.marked_in_view)}<span className="xsmall block muted">vulnérabilités marquées ({fmt(s.kev.marked)} en tout)</span></>
        ) : s.rows ? (
          <>
            {fmt(s.in_view)}
            <span className="xsmall block muted">
              dans la vue, sur {fmt(s.rows)}{s.synthetic ? ` (dont ${fmt(s.synthetic)} factices)` : ''}
            </span>
          </>
        ) : <span className="muted">aucune</span>}
      </td>
    </tr>
  );
}

function Measure({ data }: { data: Method }) {
  const m = data.measure;
  const [lo, hi] = m.interval_95;
  return (
    <section className="card" aria-labelledby="mesure-t">
      <div className="card-head"><h2 id="mesure-t">Mesure publiée du classement</h2></div>
      <div className="measure">
        <p className="measure-figure"><span className="kpi-value">{m.test.right}/{m.test.rows}</span>
          <span className="muted small block">lignes de test justes sur les deux axes ({pct(m.test.right, m.test.rows)})</span></p>
        <dl className="facts measure-facts">
          <dt>Marge</dt><dd>intervalle de confiance à 95 % : {pct1(lo)} à {pct1(hi)}</dd>
          <dt>Par axe</dt><dd>type de faille {m.test_weakness.right}/{m.test_weakness.rows}, catégorie IA {m.test_ai.right}/{m.test_ai.rows}</dd>
          <dt>Jeu de réglage</dt><dd>{m.dev.right}/{m.dev.rows} sur la moitié « dev »</dd>
          <dt>Référence</dt><dd>{m.reference_rows} lignes, mesurées le {frDate(m.date)} (journal {m.log})</dd>
        </dl>
      </div>
      <h3 className="axis-sub">Limites de cette mesure</h3>
      <ul className="method-list">{m.limits.map((l) => <li key={l}>{l}</li>)}</ul>
    </section>
  );
}

function Changes({ data }: { data: Method }) {
  return (
    <section className="card" aria-labelledby="changes-t">
      <div className="card-head">
        <h2 id="changes-t">Changements postérieurs à la mesure</h2>
        <span className="muted small">{data.changes.length} changements, non recomptés dans le {data.measure.test.right}/{data.measure.test.rows}</span>
      </div>
      <table className="t change-table">
        <caption className="sr-only">Changements faits après la mesure</caption>
        <thead>
          <tr><th scope="col">Date</th><th scope="col">Axe</th><th scope="col">Changement</th><th scope="col" className="num">Lignes</th></tr>
        </thead>
        <tbody>
          {data.changes.map((c) => (
            <tr key={c.ref}>
              <td data-label="Date" className="nowrap">{frDate(c.date)}</td>
              <td data-label="Axe">{AXIS_LABELS[c.axis] ?? c.axis}</td>
              <th scope="row" className="change-text">{c.text}</th>
              <td data-label="Lignes" className="num">{c.rows === null ? <span className="muted">règle</span> : fmt(c.rows)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="muted small">Le détail (sauvegarde, journal, seconde passe) de chacun est dans DATA_SOURCES.md, section « Changed after the test measurement ».</p>
    </section>
  );
}

function Drift({ data }: { data: Method }) {
  const d = data.rule_drift;
  const all = DRIFT_AXES.every((a) => d[a.id].differs === 0);
  return (
    <section className="card" aria-labelledby="drift-t">
      <div className="card-head">
        <h2 id="drift-t">Écarts aux règles actuelles</h2>
        <span className="muted small">calculé le {frDate(d.computed_at)}, recalculé à chaque écriture dans la base</span>
      </div>
      <p className="small">
        Lignes dont le classement enregistré (valeur, méthode, confiance) diffère de ce que donnent les règles d’aujourd’hui.
        {all ? ' Aucun écart : chaque ligne suit les règles actuelles.' : ' Un écart se corrige par un recalcul (--refresh), jamais à la main.'}
      </p>
      <table className="t drift-table">
        <caption className="sr-only">Écarts aux règles par axe</caption>
        <thead>
          <tr>
            <th scope="col">Axe</th>
            <th scope="col" className="num">Écarts</th>
            <th scope="col" className="num">Dans la vue</th>
            <th scope="col" className="num">Relues à la main</th>
          </tr>
        </thead>
        <tbody>
          {DRIFT_AXES.map((a) => {
            const x: DriftAxis = d[a.id];
            return (
              <tr key={a.id}>
                <th scope="row">{a.name}</th>
                <td data-label="Écarts" className="num">{fmt(x.differs)} <span className="muted">/ {fmt(x.checked)}</span></td>
                <td data-label="Dans la vue" className="num">{fmt(x.in_view.differs)} <span className="muted">/ {fmt(x.in_view.checked)}</span></td>
                <td data-label="Relues à la main" className="num">{fmt(x.manual)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <p className="muted small">Périmètre : toutes les lignes réelles classées par les règles, y compris hors de la vue par défaut (doublons, lignes non pertinentes). Les lignes relues à la main ne sont jamais réécrites.</p>
    </section>
  );
}

const ATTRIBUTIONS: { name: string; url: string; text: string }[] = [
  { name: 'NVD (NIST)', url: 'https://nvd.nist.gov/', text: 'This product uses data from the NVD API but is not endorsed or certified by the NVD.' },
  { name: 'GitHub Advisory Database, PyPA, Go (via OSV.dev)', url: 'https://osv.dev/', text: 'CC BY 4.0 ; données modifiées (classement, produit, gravité calculée à partir du vecteur).' },
  { name: 'OpenSSF Malicious Packages, OSV.dev', url: 'https://osv.dev/', text: 'Apache-2.0.' },
  { name: 'OWASP GenAI Security Project', url: 'https://genai.owasp.org/', text: 'Top 10 LLM 2025 et Agentic 2026 : identifiants et noms officiels, CC BY-SA 4.0. Les définitions sont les nôtres. « OWASP » est une marque de l’OWASP Foundation.' },
  { name: 'MITRE ATLAS', url: 'https://atlas.mitre.org/', text: 'Apache-2.0.' },
  { name: 'MITRE CWE', url: 'https://cwe.mitre.org/', text: 'Noms des entrées CWE, selon les conditions d’utilisation de CWE.' },
  { name: 'CISA KEV', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', text: 'CC0 1.0 ; aucune approbation de la CISA n’est sous-entendue.' },
  { name: 'EUVD (ENISA)', url: 'https://euvd.enisa.europa.eu/', text: 'Base européenne des vulnérabilités, opérée par l’ENISA.' },
  { name: 'arXiv', url: 'https://arxiv.org/', text: 'Thank you to arXiv for use of its open access interoperability.' },
  { name: 'Programme CVE (MITRE)', url: 'https://www.cve.org/', text: 'Enregistrements CVE, selon les CVE Program Terms of Use.' },
];

/** Licence Ouverte: name the source and the date of its last update - here, our last collection of it. */
export function certFrAttribution(data: Method): string {
  const last = data.sources.find((s) => s.by_db_source?.['CERT-FR'])?.by_db_source?.['CERT-FR']?.last_row_collected;
  return 'Via CIRCL Vulnerability-Lookup, Licence Ouverte Etalab 2.0 ; '
    + (last ? `dernière mise à jour des données reprises : ${frDate(last)}.` : 'aucune donnée reprise pour l’instant.')
    + ' Aucune caution de l’ANSSI n’est sous-entendue.';
}

function Attributions({ data }: { data: Method }) {
  const items = [...ATTRIBUTIONS, { name: 'CERT-FR', url: 'https://cert.cyber.gouv.fr/', text: certFrAttribution(data) }];
  return (
    <section className="card" aria-labelledby="attr-t">
      <div className="card-head"><h2 id="attr-t">Attributions</h2></div>
      <ul className="method-list">
        {items.map((a) => (
          <li key={a.name}>
            <a className="theme-link strong" href={a.url} target="_blank" rel="noopener noreferrer">{a.name}</a> : {a.text}
          </li>
        ))}
      </ul>
    </section>
  );
}
