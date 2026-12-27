/**
 * Display labels (French) for the codes the API returns. Presentation only:
 * the codes and their meaning are defined in core/classification_rules.py
 * and core/agent_rules.py.
 */

export const LLM_LABELS: Record<string, string> = {
  LLM01: 'Injection de prompt',
  LLM02: 'Divulgation d’informations sensibles',
  LLM03: 'Chaîne d’approvisionnement',
  LLM04: 'Empoisonnement des données et du modèle',
  LLM05: 'Gestion incorrecte des sorties',
  LLM06: 'Autonomie excessive',
  LLM07: 'Fuite du prompt système',
  LLM08: 'Faiblesses des vecteurs et des embeddings',
  LLM09: 'Désinformation',
  LLM10: 'Consommation non bornée',
  adversarial_ml: 'Attaques adversariales',
};

/**
 * Wording written on the LLM bars: complete, never cut off. The official name
 * (LLM_LABELS) stays in the tooltip and the table view.
 */
export const LLM_SHORT: Record<string, string> = {
  LLM01: 'Injection de prompt',
  LLM02: 'Données sensibles',
  LLM03: 'Chaîne d’approvisionnement',
  LLM04: 'Empoisonnement',
  LLM05: 'Gestion des sorties',
  LLM06: 'Autonomie excessive',
  LLM07: 'Prompt système',
  LLM08: 'Vecteurs et embeddings',
  LLM09: 'Désinformation',
  LLM10: 'Consommation non bornée',
  adversarial_ml: 'Attaques adversariales',
};

/** Short code shown before the label (adversarial ML is not an OWASP LLM id). */
export const llmCode = (v: string): string => (v === 'adversarial_ml' ? 'ML' : v);

export const ASI_LABELS: Record<string, string> = {
  ASI01: 'Détournement d’objectif',
  ASI02: 'Mauvais usage des outils',
  ASI03: 'Abus d’identité et de privilèges',
  ASI04: 'Chaîne d’approvisionnement agentique',
  ASI05: 'Exécution de code inattendue',
  ASI06: 'Empoisonnement de la mémoire et du contexte',
  ASI07: 'Communication inter-agents non sécurisée',
  ASI08: 'Défaillances en cascade',
  ASI09: 'Exploitation de la confiance humain-agent',
  ASI10: 'Agents hors de contrôle',
};

/** Wording written on the ASI lollipops: complete, never cut off; official name in tooltip and table. */
export const ASI_SHORT: Record<string, string> = {
  ASI01: 'Détournement d’objectif',
  ASI02: 'Mauvais usage des outils',
  ASI03: 'Abus d’identité',
  ASI04: 'Chaîne d’approvisionnement',
  ASI05: 'Code inattendu',
  ASI06: 'Mémoire empoisonnée',
  ASI07: 'Échanges inter-agents',
  ASI08: 'Défaillances en cascade',
  ASI09: 'Confiance humain-agent',
  ASI10: 'Agents hors de contrôle',
};

export const WEAKNESS_LABELS: Record<string, string> = {
  authz: 'Contrôle d’accès',
  authn: 'Authentification',
  path_traversal: 'Traversée de chemin',
  ssrf: 'SSRF',
  injection_code: 'Injection de code',
  injection_command: 'Injection de commande',
  injection_sql: 'Injection SQL',
  dos_resource: 'Déni de service',
  info_disclosure: 'Fuite d’information',
  xss: 'XSS',
  csrf: 'CSRF',
  deserialization: 'Désérialisation',
  memory_safety: 'Sécurité mémoire',
  config: 'Configuration',
  crypto: 'Cryptographie',
  race_condition: 'Accès concurrents',
  supply_chain_malicious: 'Paquet malveillant',
};

/** Wording under a CWE column: two short lines at most (\n), as in the mockup. */
export const WEAKNESS_SHORT: Record<string, string> = {
  authz: 'Contrôle\nd’accès',
  authn: 'Authenti-\nfication',
  path_traversal: 'Traversée\nde chemin',
  ssrf: 'SSRF',
  injection_code: 'Injection\nde code',
  injection_command: 'Injection\ncommande',
  injection_sql: 'Injection\nSQL',
  dos_resource: 'Déni de\nservice',
  info_disclosure: 'Fuite\nd’info',
  xss: 'XSS',
  csrf: 'CSRF',
  deserialization: 'Désériali-\nsation',
  memory_safety: 'Sécurité\nmémoire',
  config: 'Configu-\nration',
  crypto: 'Crypto-\ngraphie',
  race_condition: 'Accès\nconcurrent',
  supply_chain_malicious: 'Paquet\npiégé',
};

/** One item (the card): "Vulnérabilité", not "Vulnérabilités". */
export const ITEM_TYPE_LABEL_ONE: Record<string, string> = {
  vulnerability: 'Vulnérabilité',
  technique: 'Technique',
  tool: 'Outil',
  research: 'Recherche',
  incident: 'Incident',
  placeholder: 'Donnée factice',
};

export const ITEM_TYPE_LABELS: Record<string, string> = {
  vulnerability: 'Vulnérabilités',
  technique: 'Techniques',
  tool: 'Outils',
  research: 'Recherche',
  incident: 'Incidents',
  placeholder: 'Données factices',
};

/** Values of the AI axis that are not an AI mechanism. */
export const AI_OTHER_LABELS: Record<string, string> = {
  not_ai_specific: 'Faille classique (aucun mécanisme propre à l’IA)',
  unknown: 'Non déterminée',
};

/** Values of the agent axis that are not an ASI risk. */
export const ASI_OTHER_LABELS: Record<string, string> = {
  not_agent_specific: 'Faille classique dans un agent',
  unknown: 'Indéterminé (agent)',
  not_applicable: 'Sans lien avec un agent',
};

export const WEAKNESS_OTHER_LABELS: Record<string, string> = {
  other: 'Autre (CWE générique)',
  not_applicable: 'Non applicable',
  unknown: 'Inconnu',
};

export const SEVERITY_LABELS: Record<string, string> = {
  critical: 'Critique',
  high: 'Haute',
  medium: 'Moyenne',
  low: 'Basse',
  none: 'Aucune',
  unknown: 'Inconnue',
  not_applicable: 'Non applicable',
};

/** Where a severity comes from: never mixed in one average. */
export const SEVERITY_SOURCE_LABELS: Record<string, string> = {
  cvss: 'CVSS publié',
  cvss_computed: 'CVSS calculé à partir du vecteur',
  vendor: 'Éditeur (sans score)',
  estimated: 'Estimée',
  not_applicable: 'Non applicable',
  unknown: 'Inconnue',
};

export const METHOD_LABELS: Record<string, string> = {
  native: 'donnée de la source',
  cwe_map: 'table CWE',
  keywords: 'mots-clés',
  combined: 'règles combinées',
  ai_map: 'déduite de la catégorie IA',
  default: 'valeur par défaut',
  manual: 'relue à la main',
  group: 'reprise d’un doublon',
};

export const CONFIDENCE_LABELS: Record<string, string> = { high: 'haute', medium: 'moyenne', low: 'basse' };

export const PRECISION_LABELS: Record<string, string> = {
  day: 'au jour',
  month: 'au mois',
  year: 'à l’année',
  unknown: 'précision inconnue',
};

export const PRODUCT_SOURCE_LABELS: Record<string, string> = {
  package: 'paquet de l’avis',
  repo: 'dépôt GitHub',
  cpe: 'CPE de la NVD',
  cna: 'déclaration du CNA',
  manual: 'relu à la main',
};

/** Markers a record may carry (core.data_quality.RECORD_FLAGS, the five in use). */
export const FLAG_LABELS: Record<string, string> = {
  relevance_review: 'Pertinence à relire',
  role_review: 'Rôle de l’IA à arbitrer',
  no_cve_reference: 'Sans référence CVE',
  source_unavailable: 'Source indisponible',
  source_disabled: 'Source désactivée',
  cve_alias_rejected: 'CVE associée rejetée',
};

export const label = (map: Record<string, string>, v: string): string => map[v] ?? v;
