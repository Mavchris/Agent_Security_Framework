import { useMemo } from 'react';
import { useApi } from '../api/client';
import type { Axes, Count, Overview as OverviewData, Products } from '../api/types';
import { EChart } from '../charts/EChart';
import { columnsOption, donutOption, hbarOption, lollipopOption, stackedBarOption, type Datum } from '../charts/options';
import { COLORS, ITEM_TYPE_SHADES } from '../charts/theme';
import { Attribution } from '../components/Attribution';
import { ChartCard } from '../components/ChartCard';
import { Kpi } from '../components/Kpi';
import { ViewBadge } from '../components/ViewBadge';
import { pageHref } from '../nav';
import { explainAgents, explainLeader, explainNature, explainSources } from '../lib/explain';
import { fmt, frDate, pct, pctValue } from '../lib/format';
import { ASI_LABELS, ASI_SHORT, ITEM_TYPE_LABELS, LLM_LABELS, LLM_SHORT, WEAKNESS_LABELS, WEAKNESS_SHORT, label, llmCode } from '../lib/labels';

type Data = { overview: OverviewData; axes: Axes; products: Products };

/** Rows of the AI axis that are an AI mechanism (not the "classic flaw" value). */
const aiMechanisms = (rows: Count[]) => rows.filter((r) => r.value !== 'not_ai_specific');

export function Overview() {
  const res = useApi<Data>({
    overview: '/overview',
    // The three axes are read on vulnerabilities only, like the ring: item types are never added up.
    axes: '/axes?item_type=vulnerability',
    products: '/products?top=1',
  });

  return (
    <main className="main" id="contenu">
      <header className="page-head">
        <div className="page-title">
          <h1>Vue d&rsquo;ensemble</h1>
          <p className="muted">Menaces visant les systèmes d&rsquo;IA et les agents, classées selon CWE, OWASP LLM 2025 et OWASP Agentic 2026.</p>
        </div>
        {res.state === 'ready' && (
          <div className="page-meta">
            <ViewBadge view={res.data.overview.view} />
            <span className="muted small">{lastCollection(res.data.overview)}</span>
          </div>
        )}
      </header>
      {res.state === 'loading' && <p className="muted" role="status">Chargement des chiffres…</p>}
      {res.state === 'error' && (
        <div className="card error" role="alert">
          <strong>Les chiffres n&rsquo;ont pas pu être chargés.</strong>
          <span className="small">{res.message}. L&rsquo;API en lecture seule doit tourner en local (python -m api.app).</span>
        </div>
      )}
      {res.state === 'ready' && <StaleCollection overview={res.data.overview} />}
      {res.state === 'ready' && <OverviewBody data={res.data} />}
      <Attribution />
    </main>
  );
}

/** Full name of the KEV catalogue, in the tooltip of the tile. */
export const KEV_FULL_NAME = 'Known Exploited Vulnerabilities : catalogue des vulnérabilités exploitées de la CISA';

function lastCollection(o: OverviewData): string {
  const last = o.tiles.last_collection.last_success;
  return last?.finished_at ? `Dernière collecte : ${frDate(last.finished_at)}` : 'Dernière collecte : aucune enregistrée';
}

/** Alert when the last successful collection is older than the threshold (48 h), or missing. */
export function staleMessage(o: OverviewData): string | null {
  const f = o.tiles.collection_freshness;
  if (!f?.stale) return null;
  if (!f.last_success_at || f.age_hours === null) {
    return 'Aucune collecte réussie n’est enregistrée : les chiffres ne sont pas tenus à jour.';
  }
  const days = Math.floor(f.age_hours / 24);
  const age = days >= 2 ? `${fmt(days)}\u00a0jours` : `${fmt(Math.floor(f.age_hours))}\u00a0heures`;
  return `La dernière collecte réussie date du ${frDate(f.last_success_at)}, il y a ${age} (seuil\u00a0: ${f.threshold_hours}\u00a0heures). `
    + 'Les vulnérabilités publiées depuis ne sont pas comptées.';
}

function StaleCollection({ overview }: { overview: OverviewData }) {
  const msg = staleMessage(overview);
  if (!msg) return null;
  return (
    <div className="card banner stale" role="status">
      <p><strong>Données à rafraîchir.</strong> {msg}</p>
    </div>
  );
}

function OverviewBody({ data }: { data: Data }) {
  const { overview: o, axes, products } = data;
  const t = o.tiles;
  const vuln = t.vulnerabilities;

  const charts = useMemo(() => {
    const nature: Datum[] = [
      { key: 'classic', label: 'Failles classiques dans un système d’IA', legend: 'failles classiques dans un système d’IA (aucun mécanisme propre à l’IA détecté)', value: t.vulnerabilities_classic, color: COLORS.classic },
      { key: 'ai', label: 'Vulnérabilités propres à l’IA', legend: 'vulnérabilités propres à l’IA', value: t.vulnerabilities_ai_specific, color: COLORS.aiSpecific },
      ...(t.vulnerabilities_ai_unclassified
        ? [{ key: 'unclassified', label: 'Non classées', legend: 'non classées', value: t.vulnerabilities_ai_unclassified, color: COLORS.rule }]
        : []),
    ];
    const llm: Datum[] = aiMechanisms(axes.ai.categories).slice(0, 8)
      .map((r) => ({ key: r.value, label: `${llmCode(r.value)} ${label(LLM_LABELS, r.value)}`,
                     short: `${llmCode(r.value)} ${LLM_SHORT[r.value] ?? label(LLM_LABELS, r.value)}`, value: r.count }));
    const cwe: Datum[] = axes.weakness.categories.slice(0, 8)
      .map((r) => ({ key: r.value, label: label(WEAKNESS_LABELS, r.value), short: WEAKNESS_SHORT[r.value], value: r.count }));
    const asi: Datum[] = axes.asi.categories
      .map((r) => ({ key: r.value, label: `${r.value} ${label(ASI_LABELS, r.value)}`,
                     short: `${r.value} ${ASI_SHORT[r.value] ?? label(ASI_LABELS, r.value)}`, value: r.count }));
    const types: Datum[] = o.by_item_type.map((r, i) => ({
      key: r.value, label: label(ITEM_TYPE_LABELS, r.value), value: r.count,
      color: ITEM_TYPE_SHADES[Math.min(i, ITEM_TYPE_SHADES.length - 1)],
    }));
    return { nature, llm, cwe, asi, types };
  }, [o, axes, t]);

  const top = products.top[0]?.product;
  const sources = topSources(o.by_source, 4);

  return (
    <>
      <section className="kpis" aria-label="Indicateurs clés">
        <Kpi label="MENACES SUIVIES" value={t.total} note="réelles, pertinentes, uniques" />
        <Kpi label="VULNÉRABILITÉS" value={vuln} note="le reste : techniques, outils, recherche, incidents" />
        <Kpi label="LIÉES À UN AGENT" value={o.agents.linked}
             note={`vulnérabilités, dont ${fmt(o.agents.agent_specific)} avec un risque propre aux agents`} />
        <Kpi label={<>EXPLOITÉES (<abbr title={KEV_FULL_NAME}>KEV</abbr>)</>} value={t.vulnerabilities_kev} note="vulnérabilités exploitées dans la réalité" alert
             href={pageHref('severity')} linkLabel="Voir la page Gravité et exploitation" />
        <Kpi label="PRODUITS DISTINCTS" value={t.distinct_products} note={top ? `premier produit : ${top}` : 'aucun produit renseigné'}
             href={pageHref('products')} linkLabel="Voir la page Produits" />
      </section>

      <section className="grid">
        <ChartCard title="Nature des menaces" subtitle={`${fmt(vuln)} vulnérabilités`} rows={charts.nature} total={vuln}
                   explanation={explainNature(t.vulnerabilities_classic, t.vulnerabilities_ai_specific)}>
          <div className="donut">
            <div className="donut-chart">
              <EChart option={donutOption(charts.nature)} height={180}
                      ariaLabel={charts.nature.map((r) => `${r.label} ${fmt(r.value)}`).join(', ')} />
              <div className="donut-center" aria-hidden="true">
                <span className="donut-pct">{pctValue(t.vulnerabilities_classic, vuln)}<span className="donut-unit">%</span></span>
                <span className="donut-sub">failles classiques</span>
              </div>
            </div>
            <ul className="legend">
              {charts.nature.map((r) => (
                <li key={r.key}><span className="swatch" style={{ background: r.color }} /><span><b>{fmt(r.value)}</b> {r.legend ?? r.label}</span></li>
              ))}
            </ul>
          </div>
        </ChartCard>

        <ChartCard title="Mécanismes propres à l’IA" subtitle="OWASP LLM Top 10 2025, vulnérabilités"
                   rows={charts.llm} total={t.vulnerabilities_ai_specific}
                   explanation={explainLeader(aiMechanisms(axes.ai.categories), (v) => label(LLM_LABELS, v), 'catégorie')}>
          <EChart option={hbarOption(charts.llm, COLORS.aiSpecific, t.vulnerabilities_ai_specific)} height={Math.max(120, charts.llm.length * 28)}
                  ariaLabel="Vulnérabilités propres à l'IA par catégorie OWASP LLM" />
        </ChartCard>

        <ChartCard title="Types de faille" subtitle="familles CWE, 8 premières" rows={charts.cwe} total={vuln}
                   explanation={explainLeader(axes.weakness.categories, (v) => label(WEAKNESS_LABELS, v), 'famille')}>
          <EChart option={(w) => columnsOption(charts.cwe, COLORS.slate, vuln, w)} height={240}
                  ariaLabel="Vulnérabilités par famille de faiblesse CWE" />
        </ChartCard>

        <ChartCard title="Risques propres aux agents" subtitle="OWASP Agentic Top 10 2026, vulnérabilités"
                   rows={charts.asi} total={axes.asi.categories.reduce((s, r) => s + r.count, 0)}
                   explanation={explainAgents(o.agents.linked, o.agents.classic, o.agents.agent_specific)}>
          <EChart option={lollipopOption(charts.asi, COLORS.agents, axes.asi.categories.reduce((s, r) => s + r.count, 0))}
                  height={Math.max(120, charts.asi.length * 30)} ariaLabel="Vulnérabilités par risque propre aux agents" />
        </ChartCard>
      </section>

      <section className="grid">
        <ChartCard title="Ce que contient la base" subtitle="par type d’élément"
                   rows={charts.types} total={t.total}
                   explanation="Ces types ne s’additionnent jamais dans les indicateurs : une technique ATLAS n’a pas de score CVSS.">
          <EChart option={stackedBarOption(charts.types)} height={22} ariaLabel={charts.types.map((r) => `${r.label} ${fmt(r.value)}`).join(', ')} />
          <ul className="legend legend-grid">
            {charts.types.map((r) => (
              <li key={r.key}><span className="swatch" style={{ background: r.color }} />{r.label}<b className="push">{fmt(r.value)}</b></li>
            ))}
          </ul>
        </ChartCard>

        <section className="card" aria-labelledby="sources-t">
          <div className="card-head"><h2 id="sources-t">Sources</h2><span className="muted small">menaces uniques</span></div>
          <div className="table-wrap">
            <table className="t">
              <thead><tr><th scope="col">Source</th><th scope="col" className="num">Menaces</th><th scope="col">Part</th></tr></thead>
              <tbody>
                {sources.map((r) => (
                  <tr key={r.value}>
                    <th scope="row">{r.value}</th>
                    <td className="num">{fmt(r.count)}</td>
                    <td><span className="bar" style={{ width: `${Math.max(1, (r.count / t.total) * 100)}%` }} title={pct(r.count, t.total)} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted small">{explainSources(o.by_source, t.total)}{otherSourcesNote(o.by_source, 4)}</p>
        </section>
      </section>
    </>
  );
}

/** The first n sources, the rest grouped as "Autres". */
export function topSources(rows: Count[], n: number): Count[] {
  const head = rows.slice(0, n);
  const rest = rows.slice(n).reduce((s, r) => s + r.count, 0);
  return rest ? [...head, { value: 'Autres', count: rest }] : head;
}

function otherSourcesNote(rows: Count[], n: number): string {
  const rest = rows.slice(n).map((r) => r.value);
  return rest.length ? ` Autres : ${rest.join(', ')}.` : '';
}
