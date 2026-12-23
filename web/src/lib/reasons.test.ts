import { describe, expect, it } from 'vitest';
import templates from './reason_templates.json';
import {
  AGENT_SIGNAL_FR, ALL_PATTERNS, CLASSIFICATION_SOURCES, EXCLUSION_FR, TRUSTED_SOURCE_FR, aiReasonFr, asiReasonFr,
  exclusionFr, relevanceReasonFr, weaknessReasonFr,
} from './reasons';

const ruleTemplates = Object.values(templates.functions).flatMap((f) => f.templates);
const translated = new Set([...ALL_PATTERNS.flatMap((p) => p.sources), ...CLASSIFICATION_SOURCES]);

describe('every reason the rules can write has a French sentence pattern', () => {
  it.each(ruleTemplates)('%s', (t) => {
    expect(translated.has(t), `no French pattern for the rule template ${t} (web/src/lib/reasons.ts)`).toBe(true);
  });

  it('no pattern names a template the rules no longer write', () => {
    expect([...translated].filter((t) => !ruleTemplates.includes(t))).toEqual([]);
  });

  it('every fixed value inserted in a reason is translated, and only those', () => {
    expect(Object.keys(AGENT_SIGNAL_FR).sort()).toEqual(templates.values.agent_signal);
    expect(Object.keys(TRUSTED_SOURCE_FR).sort()).toEqual(templates.values.trusted_source);
    expect(Object.keys(EXCLUSION_FR).sort()).toEqual(templates.values.exclusion);
  });
});

describe('sentences', () => {
  it('weakness axis', () => {
    expect(weaknessReasonFr('CWE-862 -> authz')).toBe(
      'CWE-862 correspond à la classe « Contrôle d’accès » dans la table de correspondance.');
    expect(weaknessReasonFr("CWE-22, CWE-200 -> path_traversal; also ['info_disclosure']")).toBe(
      'CWE-22, CWE-200 correspondent à la classe « Traversée de chemin » dans la table de correspondance ; '
      + 'd’autres CWE renvoient à « Fuite d’information », l’ordre de priorité des classes retient « Traversée de chemin ».');
    expect(weaknessReasonFr('only generic CWE (CWE-20); text names ssrf')).toBe(
      'Seulement des CWE génériques (CWE-20) ; le texte nomme la classe « SSRF ».');
    expect(weaknessReasonFr('only generic CWE (CWE-116) -> other')).toContain('la classe « Autre »');
    expect(weaknessReasonFr('CWE not in the table ()')).toBe('CWE absent de la table de correspondance.');
    expect(weaknessReasonFr("no CWE; text names xss (also ['xss', 'csrf'])")).toBe(
      'Pas de CWE ; le texte nomme la classe « XSS », retenue parmi celles qu’il nomme : « XSS », « CSRF ».');
    expect(weaknessReasonFr('technique: not a flaw')).toBe(
      'Technique d’attaque : ce n’est pas une faille, l’axe ne s’applique pas.');
  });

  it('AI axis: category, evidence quoted from the text, other categories detected', () => {
    expect(aiReasonFr('LLM01: prompt injection; detected: LLM01, LLM05')).toBe(
      'LLM01 (Injection de prompt) : terme « prompt injection » trouvé dans le texte. '
      + 'Autres catégories détectées : LLM05 ; l’ordre de priorité retient LLM01.');
    expect(aiReasonFr('LLM06: exec approval: guardrail on agent actions; detected: LLM06')).toBe(
      'LLM06 (Agentivité excessive) : « exec approval » dans le texte : garde-fou sur les actions de l’agent.');
    expect(aiReasonFr('LLM03: deserialization of a model artifact (pickle); detected: LLM03')).toContain(
      'désérialisation d’un artefact de modèle (« pickle » dans le texte)');
    expect(aiReasonFr('ATLAS AML.T0051.000: LLM prompt injection (from parent technique)')).toBe(
      'Technique ATLAS AML.T0051.000, classée par la table de correspondance (règle de la technique parente) ; '
      + 'note de la table : « LLM prompt injection ».');
    expect(aiReasonFr('flaw with no AI mechanism named in the text')).toBe(
      'Faille classique : le texte ne nomme aucun mécanisme propre à l’IA.');
  });

  it('agent axis: risk, evidence, and why the row is an agent row', () => {
    expect(asiReasonFr('ASI02: LLM01 that makes the agent use its tools (exfiltrat); detected: ASI01, ASI02; '
      + 'agent: mcp in text (MCP)')).toBe(
      'ASI02 (Mauvais usage des outils) : LLM01 qui fait utiliser ses outils à l’agent (« exfiltrat »). '
      + 'Autres catégories détectées : ASI01 ; l’ordre de priorité retient ASI02. '
      + 'Signal d’agent dans le texte : MCP (Model Context Protocol) (« MCP »).');
    expect(asiReasonFr('ASI04: LLM03; detected: ASI04; agent: agent product smolagents (agent framework (Hugging Face smolagents))'))
      .toBe('ASI04 (Chaîne d’approvisionnement agentique) : déduite de la catégorie IA LLM03 (Chaîne d’approvisionnement). '
        + 'Produit agent répertorié : smolagents (description de la liste : « agent framework (Hugging Face smolagents) »).');
    expect(asiReasonFr('classic flaw in an agent product or component; agent: tool calling in text (function calling)'))
      .toBe('Faille classique dans un produit ou un composant d’agent : aucun risque propre aux agents. '
        + 'Signal d’agent dans le texte : appel d’outils (« function calling »).');
    expect(asiReasonFr('no agent product, no strong agent signal')).toBe(
      'Aucun produit agent connu et aucun signal fort d’agent dans le texte.');
  });

  it('config/ notes in French when the API gives them, else quoted in English', () => {
    const notes = {
      'LLM prompt injection (direct, indirect, triggered)': 'injection de prompt dans un LLM (directe, indirecte, déclenchée)',
      'builder of LLM agent flows with tools (Langflow)': 'constructeur de flux d’agents LLM dotés d’outils (Langflow)',
      '3 of 6 steps adversarial_ml': '3 étapes sur 6 classées attaques adversariales',
    };
    expect(aiReasonFr('ATLAS AML.T0051.000: LLM prompt injection (direct, indirect, triggered) (from parent technique)', notes))
      .toBe('Technique ATLAS AML.T0051.000, classée par la table de correspondance (règle de la technique parente) ; '
        + 'note de la table : « injection de prompt dans un LLM (directe, indirecte, déclenchée) ».');
    expect(aiReasonFr('ATLAS case study, from its procedure steps (3 of 6 steps adversarial_ml)', notes)).toContain(
      'note de la table : « 3 étapes sur 6 classées attaques adversariales »');
    expect(asiReasonFr('classic flaw in an agent product or component; agent: agent product langflow '
      + '(builder of LLM agent flows with tools (Langflow))', notes)).toContain(
      'Produit agent répertorié : langflow (description de la liste : « constructeur de flux d’agents LLM dotés d’outils (Langflow) »).');
    expect(aiReasonFr('ATLAS AML.T0002: acquiring public datasets/models/configs: preparation step')).toContain(
      '« acquiring public datasets/models/configs: preparation step »');
  });

  it('relevance and exclusions', () => {
    expect(relevanceReasonFr("explicit AI term: 'LLM'")).toBe('Terme d’IA explicite dans le texte : « LLM ».');
    expect(relevanceReasonFr('explicit AI term: "model\'s output"')).toBe(
      'Terme d’IA explicite dans le texte : « model\'s output ».');
    expect(relevanceReasonFr('weak_term_only:agent,model')).toBe(
      'Seulement des termes d’IA faibles (« agent », « model ») : à arbitrer par la classification de la partie 4.');
    expect(relevanceReasonFr('trusted source: MITRE ATLAS only documents attacks on AI systems (scrapers/atlas_scraper.py)'))
      .toBe('Source de confiance : MITRE ATLAS ne documente que des attaques contre des systèmes d’IA.');
    expect(exclusionFr('duplicates linked to another row')).toBe('doublon relié à une autre fiche');
  });

  it('a reason no pattern reads gives null (the card shows the original text)', () => {
    expect(weaknessReasonFr('set by hand during the 2025 review')).toBeNull();
    expect(asiReasonFr('ASI02: something new; agent: mcp in text (MCP)')).toBeNull();
    expect(relevanceReasonFr('')).toBeNull();
    expect(exclusionFr('rows of an unknown kind')).toBeNull();
  });
});
