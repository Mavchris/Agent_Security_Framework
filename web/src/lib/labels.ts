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
  LLM05: 'Sortie mal gérée',
  LLM06: 'Agentivité excessive',
  LLM07: 'Fuite du prompt système',
  LLM08: 'Faiblesses des vecteurs et embeddings',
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
  LLM05: 'Sortie mal gérée',
  LLM06: 'Agentivité excessive',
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

export const ITEM_TYPE_LABELS: Record<string, string> = {
  vulnerability: 'Vulnérabilités',
  technique: 'Techniques',
  tool: 'Outils',
  research: 'Recherche',
  incident: 'Incidents',
  placeholder: 'Données factices',
};

export const label = (map: Record<string, string>, v: string): string => map[v] ?? v;
