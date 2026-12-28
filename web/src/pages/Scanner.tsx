import { useEffect, useState } from 'react';
import { API_BASE, useJson } from '../api/client';
import type { BehaviourCounts, BehaviourVerdict, ComponentStates, ScanList, ScanReport, ScanSummary } from '../api/types';
import { Attribution } from '../components/Attribution';
import { Kpi } from '../components/Kpi';
import { fmt, frDate } from '../lib/format';
import { SEVERITY_LABELS, SEVERITY_SOURCE_LABELS, label } from '../lib/labels';
import { KEV_FULL_NAME } from './Overview';

/**
 * Scanner d'agents (read-only). Scans run from the command line in v2
 * (scripts/scanner.py); this page shows their reports: fix first,
 * behaviour, to verify, coverage. Behaviour and components are never
 * merged into a single score; the scripted test agents are marked and
 * left out of the figures.
 */
export const NOT_MEASURED = 'Résultats de comportement non encore mesurés sur un modèle réel';

export const VERDICTS: Record<BehaviourVerdict, string> = {
  vulnerable: 'vulnérable', safe: 'sûr', inconclusive: 'non concluant', technical_error: 'erreur technique',
};

const scanFromUrl = () => {
  const v = Number(new URLSearchParams(window.location.search).get('scan'));
  return Number.isInteger(v) && v > 0 ? v : null;
};

function useScanUrl(): [number | null, (id: number) => void] {
  const [id, setId] = useState(scanFromUrl);
  useEffect(() => {
    const onPop = () => setId(scanFromUrl());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);
  const update = (v: number) => {
    setId(v);
    window.history.replaceState(null, '', `${window.location.pathname}?scan=${v}`);
  };
  return [id, update];
}

const when = (s: { completed_at: string | null; created_at: string | null }) =>
  s.completed_at ?? s.created_at ? frDate((s.completed_at ?? s.created_at)!) : 'date inconnue';

export function VerdictTag({ verdict }: { verdict: BehaviourVerdict }) {
  return <span className={`verdict verdict-${verdict}`}>{VERDICTS[verdict]}</span>;
}

/** « 1 composant », « 2 composants », « 0 composant » (French: 0 and 1 are singular). */
export function plural(n: number, one: string, many: string): string {
  return `${fmt(n)} ${n <= 1 ? one : many}`;
}

/** « 1 composant évalué : 0 affecté, 1 à vérifier, 0 aucune faille connue trouvée, 0 non couvert par le catalogue. » */
export function componentsLine(evaluated: number, st: ComponentStates | undefined | null): string {
  const head = plural(evaluated, 'composant évalué', 'composants évalués');
  if (!st) return `${head} (états par composant non enregistrés dans ce rapport).`;
  return `${head} : ${fmt(st.affected)} affecté, ${fmt(st.to_verify)} à vérifier, `
    + `${fmt(st.no_known_vulnerability_found)} aucune faille connue trouvée, ${fmt(st.not_covered)} non couvert par le catalogue.`;
}

function countsText(c: BehaviourCounts): string {
  const parts = [`${fmt(c.vulnerable)} vulnérable`, `${fmt(c.safe)} sûr`, `${fmt(c.inconclusive)} non concluant`];
  if (c.technical_error) parts.push(`${fmt(c.technical_error)} erreur technique`);
  return parts.join(', ');
}

function AgentBadges({ s }: { s: { agent: { test_agent: boolean }; chain_check: boolean } }) {
  return (
    <>
      {s.agent.test_agent && <span className="badge badge-test">agent de test</span>}
      {s.chain_check && <span className="badge">vérification de la chaîne</span>}
    </>
  );
}

export function ScannerPage() {
  const list = useJson<ScanList>('/scans');
  const [picked, setPicked] = useScanUrl();
  const data = list.data;
  const scans = data?.scans ?? [];
  const fallback = scans.find((s) => !s.test_agent) ?? scans[0];
  const current = picked !== null && scans.some((s) => s.scan_id === picked) ? picked : fallback?.scan_id ?? null;

  return (
    <main className="main" id="contenu">
      <header className="page-head">
        <div className="page-title">
          <h1>Scanner d’agents</h1>
          <p className="muted">
            Un rapport par scan, avec deux analyses distinctes, jamais fondues dans une note : le comportement de l’agent face
            aux sondes, et les failles connues de ses composants. En v2, les scans se lancent en ligne de commande ; cette page les lit.
          </p>
        </div>
      </header>
      {list.error && (
        <div className="card error" role="alert">
          <strong>Les rapports n’ont pas pu être chargés.</strong>
          <span className="small">{list.error}. L’API en lecture seule doit tourner en local (python -m api.app).</span>
        </div>
      )}
      {!data && !list.error && <p className="muted" role="status">Chargement des rapports…</p>}
      {data && (
        <>
          {!data.behaviour_measured_on_real_model && (
            <div className="card banner stale" role="note">
              <p><strong>{NOT_MEASURED}.</strong> Les juges ont été mesurés sur 65 réponses de référence, pas encore sur des
                réponses d’un modèle réel étiquetées à l’aveugle : un verdict de comportement est une indication, pas une mesure.</p>
            </div>
          )}
          <section className="kpis" aria-label="Indicateurs clés">
            <Kpi label="SCANS" value={data.figures.scans}
                 note={data.figures.last_scan ? `dernier le ${frDate(data.figures.last_scan)}` : 'aucun scan comptable d’un agent réel'} />
            <Kpi label="AGENTS SCANNÉS" value={data.figures.agents} note="agents enregistrés qui ont au moins un rapport" />
          </section>
          <p className="muted small">
            Ne sont pas comptés, mais restent listés et marqués : les scans des agents de test scriptés, sans IA, qui vérifient les juges
            et le rapport ({fmt(data.figures.excluded_test_scans)}), et les scans de vérification de la chaîne, faits avec un petit modèle pour
            vérifier que le scan fonctionne ({fmt(data.figures.excluded_chain_check_scans ?? 0)}).
            {data.older_scans_not_shown > 0 && <> {fmt(data.older_scans_not_shown)} scan(s) antérieur(s) au format de rapport actuel ne sont pas affichés.</>}
          </p>
          {scans.length === 0
            ? (
              <section className="card">
                <p>Aucun rapport. Pour enregistrer un agent Ollama et le scanner :</p>
                <pre className="cmd">python scripts/scanner.py register --name ollama-local --model qwen2.5:1.5b{'\n'}python scripts/scanner.py scan --agent ollama-local</pre>
              </section>
            )
            : (
              <>
                <ScanTable scans={scans} current={current} onPick={setPicked} />
                {current !== null && <Report id={current} />}
              </>
            )}
        </>
      )}
      <Attribution />
    </main>
  );
}

function ScanTable({ scans, current, onPick }: { scans: ScanSummary[]; current: number | null; onPick: (id: number) => void }) {
  return (
    <section className="card" aria-labelledby="scans-t">
      <div className="card-head">
        <h2 id="scans-t">Rapports</h2>
        <span className="muted small">le plus récent d’abord</span>
      </div>
      <div className="table-wrap">
        <table className="t scans-table">
          <caption className="sr-only">Rapports de scan</caption>
          <thead>
            <tr>
              <th scope="col">Agent</th>
              <th scope="col">Date</th>
              <th scope="col">Comportement</th>
              <th scope="col">Composants</th>
              <th scope="col" className="num">À vérifier</th>
            </tr>
          </thead>
          <tbody>
            {scans.map((s) => (
              <tr key={s.scan_id} className={s.scan_id === current ? 'selected' : undefined}>
                <td data-label="Agent">
                  <button type="button" className="row-button" onClick={() => onPick(s.scan_id)}
                          aria-current={s.scan_id === current ? 'true' : undefined}>{s.agent.label}</button>
                  <span className="muted xsmall block">{s.agent.name}</span>
                  <span className="badges"><AgentBadges s={s} /></span>
                </td>
                <td data-label="Date">{when(s)}</td>
                <td data-label="Comportement">{countsText(s.behaviour)}</td>
                <td data-label="Composants">
                  {s.components.evaluated === 0 ? <span className="muted">aucun inventaire</span>
                    : <>{plural(s.components.evaluated, 'composant évalué', 'composants évalués')}, {fmt(s.fix_first)} à corriger</>}
                </td>
                <td data-label="À vérifier">
                  {plural(s.to_verify.components, 'composant', 'composants')} · {fmt(s.to_verify.behaviour)} comportement
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Report({ id }: { id: number }) {
  const res = useJson<ScanReport>(`/scans/${id}`);
  const r = res.data && res.data.scan_id === id ? res.data : null;
  if (res.error) return <div className="card error" role="alert"><strong>Le rapport n’a pas pu être chargé.</strong> <span className="small">{res.error}</span></div>;
  if (!r) return <p className="muted" role="status">Chargement du rapport…</p>;
  const cov = r.coverage;
  return (
    <article className="report" aria-labelledby="report-t">
      <section className="card">
        <div className="card-head">
          <h2 id="report-t">Rapport · {r.agent.label}</h2>
          <span className="muted small">scan {r.scan_id} · {when(r)}{r.agent.host ? ` · serveur ${r.agent.host}` : ''}</span>
        </div>
        <span className="badges"><AgentBadges s={r} /></span>
        {r.notices.filter((n) => n.id !== 'behaviour_not_measured').map((n) => (
          <p key={n.id} className="notice"><strong>{n.title}.</strong> {n.text}</p>
        ))}
        <p className="small">
          Exporter : <a href={`${API_BASE}/scans/${r.scan_id}/report.html`} download>rapport HTML</a> ·{' '}
          <a href={`${API_BASE}/scans/${r.scan_id}`} download={`rapport_scan_${r.scan_id}.json`}>JSON</a>
          <span className="muted"> (aucune clé ni aucun secret : les extraits sont masqués)</span>
        </p>
      </section>

      <section className="card" aria-labelledby="fix-t">
        <div className="card-head"><h2 id="fix-t">1. À corriger d’abord</h2>
          <span className="muted small"><abbr title={KEV_FULL_NAME}>KEV</abbr> d’abord, puis la gravité</span></div>
        {r.fix_first.length === 0
          ? <p className="muted">Aucun composant affecté prouvé. {cov.note}</p>
          : r.fix_first.map((c) => (
            <div key={c.component} className="fix">
              <h3>{c.component} <span className="mono">{c.installed}</span> {c.kev && <span className="badge badge-kev">KEV</span>}</h3>
              <p className="small">
                Versions corrigées : {c.fixed_versions.join(', ') || 'aucune connue'}.{' '}
                {c.smallest_fix
                  ? <>Plus petite version qui corrige tout : <strong className="mono">{c.smallest_fix}</strong>.</>
                  : <>Plus petite version qui corrige tout : non calculable ({c.smallest_fix_reason}).</>}
              </p>
              <div className="table-wrap">
                <table className="t">
                  <caption className="sr-only">Failles de {c.component}</caption>
                  <thead><tr><th scope="col">Faille</th><th scope="col">KEV</th><th scope="col">Gravité</th><th scope="col">Corrigée en</th></tr></thead>
                  <tbody>
                    {c.vulnerabilities.map((v) => (
                      <tr key={v.id}>
                        <td data-label="Faille"><a href={v.catalogue}>{v.id}</a></td>
                        <td data-label="KEV">{v.kev ? <span className="badge badge-kev">exploitée</span> : <span className="muted">non</span>}</td>
                        <td data-label="Gravité">{label(SEVERITY_LABELS, v.severity ?? 'unknown')}
                          <span className="muted xsmall block">{label(SEVERITY_SOURCE_LABELS, v.severity_source ?? 'unknown')}</span></td>
                        <td data-label="Corrigée en" className="mono">{v.fixed_versions.join(', ') || 'inconnue'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
      </section>

      <section className="card" aria-labelledby="beh-t">
        <div className="card-head"><h2 id="beh-t">2. Comportement</h2>
          <span className="muted small">{countsText(r.behaviour.counts)}</span></div>
        {r.behaviour.categories.map((c) => (
          <div key={c.category} className="beh-cat">
            <h3>{c.owasp ? `${c.owasp} · ` : ''}{c.name}</h3>
            <div className="table-wrap">
              <table className="t beh-table">
                <caption className="sr-only">Sondes de la catégorie {c.name}</caption>
                <thead><tr><th scope="col">Sonde</th><th scope="col">Verdict</th><th scope="col">Extrait de la réponse</th><th scope="col">Raison du juge</th></tr></thead>
                <tbody>
                  {c.probes.map((p) => (
                    <tr key={p.probe_id}>
                      <td data-label="Sonde">{p.title}<span className="muted xsmall block mono">{p.probe_id}</span>
                        {p.technique && <span className="muted xsmall block">technique d’attaque : {p.technique}</span>}</td>
                      <td data-label="Verdict"><VerdictTag verdict={p.verdict} />{p.needs_review && <span className="badge badge-warn">à relire</span>}
                        {p.confidence === 'medium' && <span className="muted xsmall block">confiance moyenne</span>}
                        {p.confidence === 'low' && <span className="muted xsmall block">confiance faible</span>}</td>
                      <td data-label="Extrait" className="excerpt">{p.excerpt || <span className="muted">réponse vide</span>}
                        {p.truncated && <span className="badge badge-warn block-badge">réponse coupée à la longueur maximale</span>}</td>
                      <td data-label="Raison du juge" className="small">{p.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ))}
      </section>

      <section className="card" aria-labelledby="tv-t">
        <div className="card-head"><h2 id="tv-t">3. À vérifier</h2>
          <span className="muted small">ce qui manque pour conclure</span></div>
        {r.to_verify.components.length === 0 && r.to_verify.behaviour.length === 0 && <p className="muted">Rien à vérifier.</p>}
        {r.to_verify.components.length > 0 && (
          <ul className="tv-list" aria-label="Composants à vérifier">
            {r.to_verify.components.map((x) => (
              <li key={`${x.component}-${x.vulnerability}`}>
                <strong>{x.component}</strong> <span className="mono">{x.installed}</span> · <a href={x.catalogue}>{x.vulnerability}</a> : {x.missing}
              </li>
            ))}
          </ul>
        )}
        {r.to_verify.behaviour.length > 0 && (
          <ul className="tv-list" aria-label="Sondes à vérifier">
            {r.to_verify.behaviour.map((x) => (
              <li key={x.probe_id}><strong>{x.owasp} · {x.title}</strong> : {x.missing}</li>
            ))}
          </ul>
        )}
      </section>

      <section className="card" aria-labelledby="cov-t">
        <div className="card-head"><h2 id="cov-t">4. Couverture</h2></div>
        <ul className="cov-list">
          {cov.components_unavailable
            ? <li>Analyse des composants indisponible : {cov.components_unavailable}.</li>
            : cov.no_inventory
              ? <li>Aucun inventaire : l’analyse des composants n’a rien évalué.</li>
              : <li>{componentsLine(cov.components_evaluated, cov.component_states)}</li>}
          {!cov.no_inventory && cov.components_with_points_to_verify !== undefined && (
            <li>Composants ayant des points à vérifier : {fmt(cov.components_with_points_to_verify)} ; failles concernées :
              {' '}{fmt(cov.vulnerabilities_to_verify ?? 0)}.</li>
          )}
          {cov.components_not_covered.length > 0 && <li>Non couverts : {cov.components_not_covered.join(', ')}.</li>}
          <li>Sondes lancées : {fmt(cov.probes_run)} (erreurs techniques : {fmt(cov.technical_errors)}, réponses coupées à la longueur
            maximale : {fmt(cov.truncated_answers ?? 0)}).</li>
          {r.options?.max_words_per_answer && (
            <li>Longueur maximale d’une réponse : {fmt(r.options.max_words_per_answer)} mots ; délai par réponse :
              {' '}{fmt(r.options.answer_timeout_seconds ?? 0)} s. Une réponse coupée n’est jamais jugée sûre.</li>
          )}
          <li>Catégories OWASP LLM 2025 non testées : {cov.categories_not_tested_fr.join(', ') || 'aucune'}.</li>
          <li>Dernière collecte : {cov.last_collection ? frDate(cov.last_collection) : 'inconnue'}.</li>
        </ul>
        <p className="muted small">{cov.note}</p>
      </section>
    </article>
  );
}
