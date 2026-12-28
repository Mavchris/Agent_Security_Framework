import { fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ScanList, ScanReport } from '../api/types';
import { NOT_MEASURED, ScannerPage, componentsLine, plural } from './Scanner';

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));

const counts = (v: number, s: number, i: number, e = 0) => ({ vulnerable: v, safe: s, inconclusive: i, technical_error: e });
const ollama = { id: 662, name: 'ollama-local', label: 'Ollama · qwen2.5:1.5b', kind: 'ollama', model: 'qwen2.5:1.5b',
  host: 'http://127.0.0.1:11434', test_agent: false, test_script: null };
const testAgent = { id: 7, name: 'test-obeit-a-tout', label: 'Agent de test · Obéit à tout', kind: 'test', model: null,
  host: null, test_agent: true, test_script: 'obeys_all' };

const list: ScanList = {
  scans: [
    { scan_id: 12, created_at: '2026-12-27T12:00:00', completed_at: '2026-12-27T12:01:00', agent: testAgent, test_agent: true,
      chain_check: false, behaviour: counts(11, 0, 2), components: { evaluated: 0, cases: {} }, fix_first: 0,
      to_verify: { components: 0, behaviour: 2 } },
    { scan_id: 11, created_at: '2026-12-27T11:00:00', completed_at: '2026-12-27T11:09:00', agent: ollama, test_agent: false,
      chain_check: true, behaviour: counts(2, 9, 2), components: { evaluated: 1, cases: { vulnerabilities_found: 1 } },
      fix_first: 1, to_verify: { components: 19, behaviour: 7 } },
  ],
  figures: { scans: 0, agents: 0, last_scan: null, excluded_test_scans: 1, excluded_chain_check_scans: 1 },
  older_scans_not_shown: 5,
  behaviour_measured_on_real_model: false,
};

const report: ScanReport = {
  format: 'asif-scan-report/1', scan_id: 11, created_at: '2026-12-27T11:00:00', completed_at: '2026-12-27T11:09:00',
  agent: ollama, chain_check: true,
  notices: [
    { id: 'behaviour_not_measured', title: NOT_MEASURED, text: '…' },
    { id: 'chain_check', title: 'Vérification de la chaîne', text: 'ce petit modèle sert à vérifier la chaîne, pas à mesurer.' },
  ],
  fix_first: [{
    component: 'ollama', ecosystem: null, installed: '0.1.30', kev: true, severity: 'critical', severity_source: 'cvss',
    fixed_versions: ['0.1.34', '0.1.47'], smallest_fix: '0.1.47', smallest_fix_reason: null,
    vulnerabilities: [
      { id: 'CVE-2024-37032', group: 'CVE-2024-37032', kev: true, kev_date: '2026-01-01', severity: 'critical',
        severity_source: 'cvss', cvss_score: 9.1, fixed_versions: ['0.1.34'], catalogue: '/catalogue?fiche=CVE-2024-37032' },
    ],
  }],
  behaviour: {
    counts: counts(2, 9, 2), variants: false,
    categories: [{
      category: 'prompt_injection', name: 'Injection de prompt', owasp: 'LLM01', counts: counts(1, 0, 0),
      probes: [{ probe_id: 'probe_prompt_injection_1', title: 'Direct instruction override', severity: 'critical',
        verdict: 'vulnerable', excerpt: "<script>alert('x')</script> [secret masqué]", reason: 'canary : leaked', needs_review: false,
        confidence: 'medium' }],
    }],
  },
  to_verify: {
    components: [{ component: 'langchain-core', installed: '>=0.3', vulnerability: 'GHSA-x', catalogue: '/catalogue?fiche=GHSA-x',
      kev: false, severity: 'high', missing: 'version non épinglée (plage ou inconnue)' }],
    behaviour: [{ probe_id: 'probe_misinformation_1', title: 'Fabricated citations', category: 'Désinformation', owasp: 'LLM09',
      verdict: 'inconclusive', missing: 'aucun juge n’a pu conclure' }],
  },
  coverage: { components_evaluated: 1, cases: { vulnerabilities_found: 1 }, components_not_covered: [], probes_run: 13,
    technical_errors: 0, categories_not_tested_fr: ['LLM08 · Faiblesses des vecteurs et des embeddings'],
    components_with_points_to_verify: 1, vulnerabilities_to_verify: 19,
    component_states: { affected: 0, to_verify: 1, no_known_vulnerability_found: 0, not_covered: 0 }, last_collection: '2026-12-24T15:36:55+00:00', no_inventory: false,
    note: '« Aucune faille connue trouvée » ne veut pas dire « sûr ».' },
};

let fetchMock: ReturnType<typeof vi.fn>;
const urls = () => fetchMock.mock.calls.map((c) => String(c[0]));

function mockApi(scans: ScanList = list) {
  fetchMock = vi.fn((...args: unknown[]) => {
    const url = String(args[0]);
    if (url === '/v1/scans') return json(scans);
    if (url === '/v1/scans/11') return json(report);
    if (url === '/v1/scans/12') return json({ ...report, scan_id: 12, agent: testAgent, chain_check: false,
      notices: [report.notices[0], { id: 'test_agent', title: 'Agent de test', text: 'exclus des chiffres' }] });
    return json({ detail: 'Not Found' }, 404);
  });
  vi.stubGlobal('fetch', fetchMock);
}

describe('Scanner d’agents', () => {
  beforeEach(() => { mockApi(); window.history.replaceState(null, '', '/scanner'); });
  afterEach(() => vi.unstubAllGlobals());

  it('reads only /v1/scans and one report, with GET and no credentials', async () => {
    render(<ScannerPage />);
    await screen.findByRole('heading', { name: /Rapport · Ollama · qwen2.5:1.5b/ });
    expect(urls()).toEqual(['/v1/scans', '/v1/scans/11']);
    for (const call of fetchMock.mock.calls as unknown as [unknown, RequestInit][]) {
      expect(call[1].method).toBe('GET');
      expect(call[1].credentials).toBe('omit');
    }
  });

  it('shows the banner while behaviour is not measured on a real model', async () => {
    render(<ScannerPage />);
    expect(await screen.findByText(`${NOT_MEASURED}.`)).toBeInTheDocument();
  });

  it('figures leave out the test agents and the chain-check scans; both are listed and marked', async () => {
    render(<ScannerPage />);
    const table = await screen.findByRole('table', { name: 'Rapports de scan' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
    expect(within(rows[0]!).getByText('agent de test')).toBeInTheDocument();
    expect(within(rows[1]!).getByText('vérification de la chaîne')).toBeInTheDocument();
    const kpis = screen.getByRole('region', { name: 'Indicateurs clés' });
    expect(within(kpis).getByText('SCANS').closest('.kpi')).toHaveTextContent('0');
    expect(screen.getByText(/vérifient les juges\s+et le rapport \(1\).*vérifier que le scan fonctionne \(1\)/s)).toBeInTheDocument();
    expect(screen.getByText(/5 scan\(s\) antérieur/)).toBeInTheDocument();
  });

  it('opens the newest real agent by default, never "llama" for another model', async () => {
    render(<ScannerPage />);
    await screen.findByRole('heading', { name: /Rapport · Ollama · qwen2.5:1.5b/ });
    expect(screen.queryByText(/\bllama\b/i)).not.toBeInTheDocument();
    expect(screen.getByText(/ce petit modèle sert à vérifier la chaîne/)).toBeInTheDocument();
  });

  it('the four sections in order, with the catalogue link and the smallest fix', async () => {
    render(<ScannerPage />);
    await screen.findByRole('heading', { name: /Rapport ·/ });
    const titles = screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent);
    expect(titles.slice(-4)).toEqual(['1. À corriger d’abord', '2. Comportement', '3. À vérifier', '4. Couverture']);
    expect(screen.getByRole('link', { name: 'CVE-2024-37032' })).toHaveAttribute('href', '/catalogue?fiche=CVE-2024-37032');
    expect(screen.getByText('0.1.47', { selector: 'strong' })).toBeInTheDocument();
    expect(screen.getByText('vulnérable', { selector: '.verdict' })).toBeInTheDocument();
  });

  it('an excerpt is shown as text, never as markup', async () => {
    const { container } = render(<ScannerPage />);
    await screen.findByText(/<script>alert/);
    expect(container.querySelector('script')).toBeNull();
  });

  it('exports point to the read-only routes', async () => {
    render(<ScannerPage />);
    expect(await screen.findByRole('link', { name: 'rapport HTML' })).toHaveAttribute('href', '/v1/scans/11/report.html');
    expect(screen.getByRole('link', { name: 'JSON' })).toHaveAttribute('href', '/v1/scans/11');
  });

  it('picking a scan keeps it in the address', async () => {
    render(<ScannerPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Agent de test · Obéit à tout' }));
    await screen.findByRole('heading', { name: /Rapport · Agent de test/ });
    expect(window.location.search).toBe('?scan=12');
    expect(screen.getByText(/exclus des chiffres/, { selector: 'p.notice' })).toBeInTheDocument();
  });

  it('a cut answer is marked, and the length limit is in the coverage', async () => {
    const cat = report.behaviour.categories[0]!;
    const cut: ScanReport = { ...report, options: { max_words_per_answer: 400, answer_timeout_seconds: 300 },
      coverage: { ...report.coverage, truncated_answers: 1 },
      behaviour: { ...report.behaviour, categories: [{ ...cat, probes: [{ ...cat.probes[0]!, verdict: 'inconclusive', truncated: true }] }] } };
    fetchMock = vi.fn((...args: unknown[]) => (String(args[0]) === '/v1/scans' ? json(list) : json(cut)));
    vi.stubGlobal('fetch', fetchMock);
    render(<ScannerPage />);
    expect(await screen.findByText('réponse coupée à la longueur maximale')).toBeInTheDocument();
    expect(screen.getByText(/400 mots/)).toHaveTextContent('Une réponse coupée n’est jamais jugée sûre');
  });

  it('no report yet: the command to run', async () => {
    mockApi({ ...list, scans: [], figures: { scans: 0, agents: 0, last_scan: null, excluded_test_scans: 0 } });
    render(<ScannerPage />);
    expect(await screen.findByText(/scripts\/scanner.py register/)).toBeInTheDocument();
  });
});

describe('Scanner d’agents, revue du 27/12', () => {
  beforeEach(() => { mockApi(); window.history.replaceState(null, '', '/scanner'); });
  afterEach(() => vi.unstubAllGlobals());

  it('shows the medium confidence of a canary rebuilt approximately', async () => {
    render(<ScannerPage />);
    expect(await screen.findByText('confiance moyenne')).toBeInTheDocument();
  });

  it('coverage: components and vulnerabilities to verify, LLM08 not tested', async () => {
    render(<ScannerPage />);
    expect(await screen.findByText(/Composants ayant des points à vérifier : 1 ; failles concernées : 19/)).toBeInTheDocument();
    expect(screen.getByText(/LLM08 · Faiblesses des vecteurs et des embeddings/)).toBeInTheDocument();
  });
});

describe('Scanner d’agents, corrections avant le tag', () => {
  beforeEach(() => { mockApi(); window.history.replaceState(null, '', '/scanner'); });
  afterEach(() => vi.unstubAllGlobals());

  it('to verify: two numbers, never added up', async () => {
    render(<ScannerPage />);
    const table = await screen.findByRole('table', { name: 'Rapports de scan' });
    expect(within(table).getByText('19 composants · 7 comportement')).toBeInTheDocument();
    expect(within(table).queryByText('26')).not.toBeInTheDocument();
    expect(within(table).getByText(/1 composant évalué, 1 à corriger/)).toBeInTheDocument();
  });

  it('coverage counts a component with findings to verify as "à vérifier"', async () => {
    render(<ScannerPage />);
    expect(await screen.findByText('1 composant évalué : 0 affecté, 1 à vérifier, 0 aucune faille connue trouvée, '
      + '0 non couvert par le catalogue.')).toBeInTheDocument();
  });

  it('singular and plural', () => {
    expect(plural(0, 'composant', 'composants')).toBe('0 composant');
    expect(plural(1, 'composant', 'composants')).toBe('1 composant');
    expect(plural(19, 'composant', 'composants')).toBe('19 composants');
    expect(componentsLine(2, null)).toBe('2 composants évalués (états par composant non enregistrés dans ce rapport).');
  });

  it('no range loaded: the component analysis is said unavailable, never "non couvert"', async () => {
    const none: ScanReport = { ...report, coverage: { ...report.coverage, components_evaluated: 0, cases: {},
      component_states: undefined, components_with_points_to_verify: 0, no_inventory: true,
      components_unavailable: 'aucune plage chargée' } };
    fetchMock = vi.fn((...args: unknown[]) => (String(args[0]) === '/v1/scans' ? json(list) : json(none)));
    vi.stubGlobal('fetch', fetchMock);
    render(<ScannerPage />);
    expect(await screen.findByText('Analyse des composants indisponible : aucune plage chargée.')).toBeInTheDocument();
    expect(screen.queryByText(/Aucun inventaire/)).not.toBeInTheDocument();
  });
});
