/**
 * Classification reasons in French.
 *
 * The rules write their reasons in English, from a fixed set of templates
 * (core/classification_rules.py, core/agent_rules.py, core/relevance.py); the
 * default view names its exclusions with fixed labels (core/views.py). Each
 * template gets one French sentence pattern here; `sources` lists the
 * templates, as web/src/lib/reason_templates.json gives them (generated from
 * the rules' code by `python -m core.reason_templates --write`).
 * reasons.test.ts fails when a template has no pattern.
 *
 * What a template inserts: codes are given their French label, words found
 * in the source text are quoted as they are, and the notes kept in config/
 * (ATLAS map, agent products) are shown in French when the API gives their
 * French version (notes_fr), else quoted in English. A reason no pattern reads
 * (written by an older version of a rule) gives null: the card then shows
 * the original text.
 */
import {
  ASI_LABELS, ASI_OTHER_LABELS, AI_OTHER_LABELS, LLM_LABELS, WEAKNESS_LABELS, WEAKNESS_OTHER_LABELS, label, llmCode,
} from './labels';

/** French versions of the config/ notes a record's reasons quote (API: notes_fr, English -> French). */
export type Notes = Record<string, string>;

export interface Pattern {
  /** Templates of the rules this pattern reads (keys of reason_templates.json). */
  sources: string[];
  re: RegExp;
  fr: (m: RegExpExecArray, notes: Notes) => string;
}

/** A config/ note: its French version when the API gives one, else the English, quoted. */
const note = (en: string, notes: Notes): string => q(notes[en.trim()] ?? en);

const q = (s: string): string => `« ${s.trim()} »`;
const cls = (code: string): string =>
  q(code === 'other' ? 'Autre' : label({ ...WEAKNESS_LABELS, ...WEAKNESS_OTHER_LABELS }, code));
const ai = (code: string): string =>
  code in LLM_LABELS ? `${llmCode(code)} (${LLM_LABELS[code]})` : label(AI_OTHER_LABELS, code);
const asi = (code: string): string =>
  code in ASI_LABELS ? `${code} (${ASI_LABELS[code]})` : label(ASI_OTHER_LABELS, code);
/** Python list repr "['authn', 'xss']" -> « Authentification », « XSS » */
const pyList = (repr: string, each: (v: string) => string): string =>
  [...repr.matchAll(/'([^']*)'/g)].map((m) => each(m[1]!)).join(', ');
const cweList = (s: string): string => s.split(',').map((x) => x.trim()).filter(Boolean).join(', ');
const plural = (s: string): boolean => s.includes(',');
const quotedTerms = (s: string): string => s.split(',').map((x) => q(x)).join(', ');

/** Fixed values the templates insert (reason_templates.json "values"). */
export const AGENT_SIGNAL_FR: Record<string, string> = {
  mcp: 'MCP (Model Context Protocol)',
  'tool calling': 'appel d’outils',
  'agent framework': 'framework d’agents',
  'agent action': 'action d’un agent',
  'automatic execution decided by the model': 'exécution automatique décidée par le modèle',
};

export const TRUSTED_SOURCE_FR: Record<string, string> = {
  'CVE source is queried by AI vendor/product (scrapers/cve_scraper.py)':
    'la source CVE est interrogée par éditeur ou produit d’IA',
  'MITRE ATLAS only documents attacks on AI systems (scrapers/atlas_scraper.py)':
    'MITRE ATLAS ne documente que des attaques contre des systèmes d’IA',
};

export const EXCLUSION_FR: Record<string, string> = {
  'synthetic placeholder rows': 'donnée factice',
  'duplicates linked to another row': 'doublon relié à une autre fiche',
  'rows not relevant to AI security': 'jugée hors du champ de la sécurité de l’IA',
  'rows of disabled sources': 'source désactivée',
  'advisories rejected or withdrawn at their source': 'avis rejeté ou retiré par sa source',
};

const ITEM_FR: Record<string, string> = {
  research: 'Publication de recherche',
  technique: 'Technique d’attaque',
  incident: 'Incident',
};

const CWES = String.raw`((?:[\w-]+)(?:, [\w-]+)*)?`;

// --- weakness axis --------------------------------------------------------------
export const WEAKNESS_PATTERNS: Pattern[] = [
  { sources: ["f'{item_type}: not a flaw'"], re: /^(research|technique|incident): not a flaw$/,
    fr: (m) => `${ITEM_FR[m[1]!]} : ce n’est pas une faille, l’axe ne s’applique pas.` },
  { sources: ["'OpenSSF malicious-package record'"], re: /^OpenSSF malicious-package record$/,
    fr: () => 'Fiche OpenSSF de paquet malveillant.' },
  { sources: ["'repository: no flaw named'"], re: /^repository: no flaw named$/,
    fr: () => 'Dépôt de code : aucune faille n’est nommée.' },
  { sources: ["'flaw with no CWE and no family named in the text'"],
    re: /^flaw with no CWE and no family named in the text$/,
    fr: () => 'Faille sans CWE, et le texte ne nomme aucune famille de faille.' },
  { sources: ["f\"CWE not in the table ({', '.join(unknown_cwes)})\""],
    re: new RegExp(String.raw`^CWE not in the table \(${CWES}\)$`),
    fr: (m) => `CWE absent de la table de correspondance${m[1] ? ` (${cweList(m[1])})` : ''}.` },
  { sources: ["f\"only generic CWE ({', '.join((c for c, _ in known))}) -> {cls}\""],
    re: new RegExp(String.raw`^only generic CWE \(${CWES}\) -> (\w+)$`),
    fr: (m) => `Seulement des CWE génériques (${cweList(m[1] ?? '')}), rattachés par la table à la classe ${cls(m[2]!)}.` },
  { sources: ["f\"only generic CWE ({', '.join(cwes)}); text names {cls}\""],
    re: new RegExp(String.raw`^only generic CWE \(${CWES}\); text names (\w+)$`),
    fr: (m) => `Seulement des CWE génériques (${cweList(m[1] ?? '')}) ; le texte nomme la classe ${cls(m[2]!)}.` },
  { sources: ["f\"only generic CWE ({', '.join(cwes)}); text gives a consequence ({cls})\""],
    re: new RegExp(String.raw`^only generic CWE \(${CWES}\); text gives a consequence \((\w+)\)$`),
    fr: (m) => `Seulement des CWE génériques (${cweList(m[1] ?? '')}) ; le texte ne donne qu’une conséquence, rattachée à la classe ${cls(m[2]!)}.` },
  { sources: ["f'no CWE; text names {cls}'", "f' (also {strong})'"],
    re: /^no CWE; text names (\w+)(?: \(also (\[.*\])\))?$/,
    fr: (m) => `Pas de CWE ; le texte nomme la classe ${cls(m[1]!)}`
      + (m[2] ? `, retenue parmi celles qu’il nomme : ${pyList(m[2], cls)}.` : '.') },
  { sources: ["f'no CWE; text gives only a consequence ({cls})'"],
    re: /^no CWE; text gives only a consequence \((\w+)\)$/,
    fr: (m) => `Pas de CWE ; le texte ne donne qu’une conséquence, rattachée à la classe ${cls(m[1]!)}.` },
  // last: the CWE list may hold any identifier
  { sources: ["f'{why} -> {cls}{extra}'", "f'; also {sorted(classes - {cls})}'"],
    re: new RegExp(String.raw`^${CWES} -> (\w+)(?:; also (\[.*\]))?$`),
    fr: (m) => `${cweList(m[1] ?? '')} ${plural(m[1] ?? '') ? 'correspondent' : 'correspond'} à la classe ${cls(m[2]!)} dans la table de correspondance`
      + (m[3] ? ` ; d’autres CWE renvoient à ${pyList(m[3], cls)}, l’ordre de priorité des classes retient ${cls(m[2]!)}.` : '.') },
];

// --- AI axis ---------------------------------------------------------------------
/** What made the rule keep an AI category (the text after "LLMxx: "). */
const AI_EVIDENCE: Pattern[] = [
  { sources: ["'malicious package of an AI component'"], re: /^malicious package of an AI component$/,
    fr: () => 'paquet malveillant d’un composant d’IA' },
  { sources: ["f'deserialization of a model artifact ({_MODEL_ARTIFACT.search(text).group(0)})'"],
    re: /^deserialization of a model artifact \((.*)\)$/s,
    fr: (m) => `désérialisation d’un artefact de modèle (${q(m[1]!)} dans le texte)` },
  { sources: ["'model loaded from an untrusted source'"], re: /^model loaded from an untrusted source$/,
    fr: () => 'modèle chargé depuis une source non fiable' },
  { sources: ["f'sandbox of a code-execution tool ({_GENERATED_CODE_TOOL.search(text).group(0)}) bypassed: bounds model-written code'"],
    re: /^sandbox of a code-execution tool \((.*)\) bypassed: bounds model-written code$/s,
    fr: (m) => `contournement du bac à sable d’un outil d’exécution de code (${q(m[1]!)}), qui encadre le code écrit par le modèle` },
  { sources: ["f'resource exhaustion on model serving ({_LLM10_TERMS.search(text).group(0)})'"],
    re: /^resource exhaustion on model serving \((.*)\)$/s,
    fr: (m) => `épuisement des ressources du service qui exécute le modèle (${q(m[1]!)} dans le texte)` },
  { sources: ["f\"injected content ({', '.join((allc.pop(c) for c in injected))}) displayed without escaping\""],
    re: /^injected content \((.*)\) displayed without escaping$/s,
    fr: (m) => `contenu injecté (${quotedTerms(m[1]!)}) seulement affiché sans échappement : sortie mal gérée` },
  { sources: ["f\"{hits['LLM06']}: guardrail on agent actions\""], re: /^(.*): guardrail on agent actions$/s,
    fr: (m) => `${q(m[1]!)} dans le texte : garde-fou sur les actions de l’agent` },
  { sources: ["f\"{_agent_guardrail_bypass(text)}: guardrail of an agent product ({_agent_product(row.get('product'))})\""],
    re: /^(.*): guardrail of an agent product \((.*)\)$/s,
    fr: (m) => `${q(m[1]!)} dans le texte : garde-fou d’un produit agent (${m[2]})` },
  // last: a term found in the text (not a template of its own)
  { sources: [], re: /^(.+)$/s, fr: (m) => `terme ${q(m[1]!)} trouvé dans le texte` },
];

const detectedSentence = (list: string | undefined, kept: string, name: (c: string) => string): string => {
  const all = (list ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  const others = all.filter((c) => c !== kept);
  if (!others.length) return '';
  return ` Autres catégories détectées : ${others.map(name).join(', ')} ; l’ordre de priorité retient ${kept}.`;
};

export const AI_PATTERNS: Pattern[] = [
  { sources: ["f\"ATLAS case study, from its procedure steps ({e.get('why', '')})\""],
    re: /^ATLAS case study, from its procedure steps \((.*)\)$/s,
    fr: (m, notes) => `Étude de cas ATLAS, classée d’après les étapes de sa procédure ; note de la table : ${note(m[1]!, notes)}.` },
  { sources: ["'ATLAS id missing from the map'"], re: /^ATLAS id missing from the map$/,
    fr: () => 'Identifiant ATLAS absent de la table de correspondance.' },
  { sources: ["f\"ATLAS {k}: {tech[k].get('why', '')}\""], re: /^ATLAS ((?:AML\.)?[\w.]+): (.*)$/s,
    fr: (m, notes) => {
      const parent = / \(from parent technique\)$/.exec(m[2]!);
      const text = parent ? m[2]!.slice(0, parent.index) : m[2]!;
      return `Technique ATLAS ${m[1]}, classée par la table de correspondance${parent ? ' (règle de la technique parente)' : ''} ; note de la table : ${note(text, notes)}.`;
    } },
  { sources: ["'no AI mechanism named'"], re: /^no AI mechanism named$/,
    fr: () => 'Aucun mécanisme d’IA n’est nommé.' },
  { sources: ["\"technique with no AI mechanism named (AI as the attacker's tool?)\""],
    re: /^technique with no AI mechanism named \(AI as the attacker's tool\?\)$/,
    fr: () => 'Technique sans mécanisme d’IA nommé (l’IA y est peut-être l’outil de l’attaquant).' },
  { sources: ["'flaw with no AI mechanism named in the text'"], re: /^flaw with no AI mechanism named in the text$/,
    fr: () => 'Faille classique : le texte ne nomme aucun mécanisme propre à l’IA.' },
  { sources: ["f\"{cat}: {allc[cat]}; detected: {', '.join(sorted(set(allc) | set(hits)))}\""],
    re: /^(LLM\d\d|adversarial_ml): (.*?)(?:; detected: ([\w, ]+))?$/s,
    fr: (m) => {
      const ev = readWith(AI_EVIDENCE, m[2]!, {})!;
      return `${ai(m[1]!)} : ${ev}.${detectedSentence(m[3], m[1]!, (c) => llmCode(c))}`;
    } },
];

// --- agent axis ------------------------------------------------------------------
/** Why the row is linked to an agent (after "; agent: "). */
export const AGENT_PATTERNS: Pattern[] = [
  { sources: ["'no agent product, no strong agent signal'"], re: /^no agent product, no strong agent signal$/,
    fr: () => 'Aucun produit agent connu et aucun signal fort d’agent dans le texte.' },
  { sources: ["f'agent product {p} ({agent_products()[p]})'"], re: /^agent product (\S+) \((.*)\)$/s,
    fr: (m, notes) => `Produit agent répertorié : ${m[1]} (description de la liste : ${note(m[2]!, notes)}).` },
  { sources: ["f'{name} in text ({m.group(0)})'"], re: /^(.+?) in text \((.*)\)$/s,
    fr: (m) => `Signal d’agent dans le texte : ${AGENT_SIGNAL_FR[m[1]!] ?? m[1]} (${q(m[2]!)}).` },
];

/** What made the rule keep an ASI risk (the text after "ASIxx: "). */
const ASI_EVIDENCE: Pattern[] = [
  { sources: ["'LLM05: sandbox of a code tool bypassed'"], re: /^LLM05: sandbox of a code tool bypassed$/,
    fr: () => 'LLM05 : contournement du bac à sable d’un outil de code' },
  { sources: ["'LLM01: injected content steers the agent'"], re: /^LLM01: injected content steers the agent$/,
    fr: () => 'LLM01 : le contenu injecté oriente l’agent' },
  { sources: ["f\"LLM06{(' (detected)' if ai != 'LLM06' else '')}: guardrail on the agent's tools/actions\"", "' (detected)'"],
    re: /^LLM06( \(detected\))?: guardrail on the agent's tools\/actions$/,
    fr: (m) => `LLM06${m[1] ? ' (détectée)' : ''} : garde-fou sur les outils ou les actions de l’agent` },
  { sources: ["f'LLM01 into memory/context ({_MEMORY.search(text).group(0)})'"],
    re: /^LLM01 into memory\/context \((.*)\)$/s,
    fr: (m) => `LLM01 qui atteint la mémoire ou le contexte de l’agent (${q(m[1]!)})` },
  { sources: ["f'LLM01 that makes the agent use its tools ({_STEERS_TOOLS.search(text).group(0)})'"],
    re: /^LLM01 that makes the agent use its tools \((.*)\)$/s,
    fr: (m) => `LLM01 qui fait utiliser ses outils à l’agent (${q(m[1]!)})` },
  { sources: ["f\"{wc} on the agent's identity/tokens/permissions ({m.group(0)[:60]})\""],
    re: /^(\w+) on the agent's identity\/tokens\/permissions \((.*)\)$/s,
    fr: (m) => `faille de type ${cls(m[1]!)} sur l’identité, les jetons ou les droits de l’agent (${q(m[2]!)})` },
  { sources: ["f'malicious component ({m.group(0)})'"], re: /^malicious component \((.*)\)$/s,
    fr: (m) => `composant malveillant (${q(m[1]!)})` },
  { sources: ["'malicious package'"], re: /^malicious package$/, fr: () => 'paquet malveillant' },
  { sources: ["f'inter-agent communication ({m.group(0)})'"], re: /^inter-agent communication \((.*)\)$/s,
    fr: (m) => `communication entre agents (${q(m[1]!)})` },
  { sources: ["f'deceptive approval ({m.group(0)[:60]})'"], re: /^deceptive approval \((.*)\)$/s,
    fr: (m) => `demande d’approbation trompeuse (${q(m[1]!)})` },
  { sources: ["f'{ai} with {wc}'"], re: /^(LLM\d\d) with (\w+)$/,
    fr: (m) => `${ai(m[1]!)} avec une faille de type ${cls(m[2]!)}` },
  // an AI category alone ("ASI04: LLM03", "ASI09: LLM09"): not a template of its own
  { sources: [], re: /^(LLM\d\d)$/, fr: (m) => `déduite de la catégorie IA ${ai(m[1]!)}` },
];

const ASI_HEAD: Pattern[] = [
  { sources: ["f\"{cat}: {cand[cat]}; detected: {', '.join(sorted(cand))}; agent: {why_agent}\""],
    re: /^(ASI\d\d): (.*?)(?:; detected: ([\w, ]+))?$/s,
    fr: (m) => {
      const ev = readWith(ASI_EVIDENCE, m[2]!, {});
      if (ev === null) return '';
      return `${asi(m[1]!)} : ${ev}.${detectedSentence(m[3], m[1]!, (c) => c)}`;
    } },
  { sources: ["f'classic flaw in an agent product or component; agent: {why_agent}'"],
    re: /^classic flaw in an agent product or component$/,
    fr: () => 'Faille classique dans un produit ou un composant d’agent : aucun risque propre aux agents.' },
  { sources: ["f'agent row, AI axis {ai}: no ASI signal; agent: {why_agent}'"],
    re: /^agent row, AI axis (\w+): no ASI signal$/,
    fr: (m) => `Élément lié à un agent, catégorie IA ${ai(m[1]!)}, mais aucun signal de risque agent.` },
];

// --- relevance ------------------------------------------------------------------
export const RELEVANCE_PATTERNS: Pattern[] = [
  { sources: ["f'explicit AI term: {term!r}'"], re: /^explicit AI term: (['"])(.*)\1$/s,
    fr: (m) => `Terme d’IA explicite dans le texte : ${q(m[2]!)}.` },
  { sources: ["f\"two weak AI terms: {', '.join(weak)}\""], re: /^two weak AI terms: (.*)$/s,
    fr: (m) => `Deux termes d’IA faibles dans le texte : ${quotedTerms(m[1]!)}.` },
  { sources: ["f\"weak AI term + 'AI': {', '.join(weak)}\""], re: /^weak AI term \+ 'AI': (.*)$/s,
    fr: (m) => `Terme d’IA faible (${quotedTerms(m[1]!)}) accompagné du mot « AI ».` },
  { sources: ["f\"trusted source: listed AI package {', '.join(listed[:3])}\""],
    re: /^trusted source: listed AI package (.*)$/s,
    fr: (m) => `Source de confiance : paquet d’IA répertorié (${m[1]}).` },
  { sources: ["f'trusted source: {TRUSTED_AI_SOURCES[source]}'"], re: /^trusted source: (.*)$/s,
    fr: (m) => `Source de confiance : ${TRUSTED_SOURCE_FR[m[1]!] ?? q(m[1]!)}.` },
  { sources: ["'AI mentioned only as a development tool or in a credit line'"],
    re: /^AI mentioned only as a development tool or in a credit line$/,
    fr: () => 'L’IA n’est citée que comme outil de développement ou dans une mention de crédit.' },
  { sources: ["'ATLAS technique inherited from ATT&CK, no explicit AI term'"],
    re: /^ATLAS technique inherited from ATT&CK, no explicit AI term$/,
    fr: () => 'Technique ATLAS reprise d’ATT&CK, sans terme d’IA explicite.' },
  { sources: ["'weak_term_only:' + ','.join(weak)"], re: /^weak_term_only:(.*)$/s,
    fr: (m) => `Seulement des termes d’IA faibles (${quotedTerms(m[1]!)}) : à arbitrer par la classification de la partie 4.` },
  { sources: ["f\"'llms' only in a name that is not AI ({', '.join(not_ai)}), no other AI term\""],
    re: /^'llms' only in a name that is not AI \((.*)\), no other AI term$/s,
    fr: (m) => `« llms » n’apparaît que dans un nom sans rapport avec l’IA (${m[1]!}), sans autre terme d’IA.` },
  { sources: ["'no explicit AI term'"], re: /^no explicit AI term$/, fr: () => 'Aucun terme d’IA explicite dans le texte.' },
];

/** classification_reason itself: "weakness: ... | ai: ..." (read by splitReason). */
export const CLASSIFICATION_SOURCES = ["f'weakness: {wwhy} | ai: {awhy}'"];

function readWith(patterns: Pattern[], text: string, notes: Notes = {}): string | null {
  for (const p of patterns) {
    const m = p.re.exec(text.trim());
    if (m) return p.fr(m, notes);
  }
  return null;
}

/** Every pattern, for the completeness test. */
export const ALL_PATTERNS: Pattern[] = [
  ...WEAKNESS_PATTERNS, ...AI_EVIDENCE, ...AI_PATTERNS, ...AGENT_PATTERNS, ...ASI_EVIDENCE, ...ASI_HEAD,
  ...RELEVANCE_PATTERNS,
];

export const weaknessReasonFr = (text: string): string | null => (text ? readWith(WEAKNESS_PATTERNS, text) : null);
export const aiReasonFr = (text: string, notes: Notes = {}): string | null =>
  (text ? readWith(AI_PATTERNS, text, notes) : null);
export const relevanceReasonFr = (text: string): string | null => (text ? readWith(RELEVANCE_PATTERNS, text) : null);
export const exclusionFr = (labelText: string): string | null => EXCLUSION_FR[labelText] ?? null;

/** asi_reason: "<head>; agent: <why the row is an agent row>", or the agent part alone. */
export function asiReasonFr(text: string, notes: Notes = {}): string | null {
  if (!text) return null;
  const cut = text.indexOf('; agent: ');
  if (cut < 0) return readWith(AGENT_PATTERNS, text, notes);
  const head = readWith(ASI_HEAD, text.slice(0, cut), notes);
  const agent = readWith(AGENT_PATTERNS, text.slice(cut + '; agent: '.length), notes);
  return head && agent ? `${head} ${agent}` : null;
}

