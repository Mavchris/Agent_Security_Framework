/**
 * Our own one-line definitions of each value of the three axes (French, presentation
 * only). They are not the text of the standards: the official names and the links come
 * from GET /v1/axis-reference (core/taxonomy.py). The agent definitions follow
 * core.agent_rules.ASI_DEFINITIONS.
 */

export const WEAKNESS_DEFINITIONS: Record<string, string> = {
  injection_code: 'Du code fourni par l’attaquant est évalué ou exécuté par l’application (eval, gabarits, pollution de prototype).',
  injection_command: 'Une commande système est construite avec une entrée non maîtrisée.',
  injection_sql: 'Une requête SQL est construite avec une entrée non maîtrisée.',
  xss: 'Du script injecté s’exécute dans le navigateur d’un autre utilisateur.',
  ssrf: 'Le serveur est amené à émettre des requêtes vers une adresse choisie par l’attaquant.',
  path_traversal: 'Un chemin de fichier sort du répertoire prévu (lecture ou écriture de fichiers arbitraires).',
  deserialization: 'Des données sérialisées non fiables sont désérialisées, au risque d’exécuter du code.',
  authn: 'L’identité n’est pas vérifiée, ou mal : authentification absente, contournable ou faible.',
  authz: 'Un utilisateur authentifié accède à ce qui ne lui est pas permis (droits, objets d’un autre).',
  info_disclosure: 'Des informations sensibles sont exposées (secrets, données, détails internes).',
  memory_safety: 'Erreur de gestion de la mémoire (dépassement, use-after-free…), surtout en C et C++.',
  dos_resource: 'Une ressource (calcul, mémoire, disque) peut être épuisée et rendre le service indisponible.',
  crypto: 'Chiffrement, signature ou aléa absents, faibles ou mal employés.',
  config: 'Réglage par défaut ou configuration dangereuse.',
  supply_chain_malicious: 'Paquet publié volontairement piégé (code malveillant), pas une erreur de programmation.',
  csrf: 'Une action est déclenchée à l’insu d’un utilisateur connecté, depuis un autre site.',
  race_condition: 'Deux accès concurrents à une même ressource ouvrent une faille (vérification puis usage).',
};

export const WEAKNESS_OUT_DEFINITIONS: Record<string, string> = {
  other: 'La CWE publiée est générique (validation d’entrée, contrôle insuffisant…) ou absente de la table : elle ne dit pas le type de faille.',
  unknown: 'Aucune CWE publiée et aucun mot-clé suffisant dans le texte.',
  not_applicable: 'Pas une faille par nature : technique d’attaque, article de recherche, étude de cas.',
};

export const LLM_DEFINITIONS: Record<string, string> = {
  LLM01: 'Un texte fourni ou lu par le modèle détourne ses instructions (directement ou par un contenu externe).',
  LLM02: 'Le modèle ou l’application livre des données sensibles (personnelles, secrets, données d’entraînement).',
  LLM03: 'Un composant tiers propre à l’IA (modèle, jeu de données, adaptateur, chargeur de modèle) est compromis ou dangereux.',
  LLM04: 'Les données d’entraînement, d’ajustement ou les poids du modèle sont empoisonnés.',
  LLM05: 'La sortie du modèle est utilisée sans contrôle (exécutée, affichée, passée à un autre système).',
  LLM06: 'Le modèle peut agir au-delà de ce qu’il faut : outils, droits ou autonomie en trop.',
  LLM07: 'Le prompt système, et ce qu’il contient, peut être extrait.',
  LLM08: 'Faiblesse de la recherche par vecteurs (RAG) : accès, empoisonnement ou fuite via les embeddings.',
  LLM09: 'Le modèle produit des informations fausses présentées comme vraies.',
  LLM10: 'L’usage du modèle n’est pas borné (coût, calcul, déni de service, extraction).',
  adversarial_ml: 'Attaque du modèle lui-même (exemples adverses, évasion, inversion, vol de modèle), au sens de MITRE ATLAS.',
};

export const AI_OUT_DEFINITIONS: Record<string, string> = {
  not_ai_specific: 'Faille classique dans un système d’IA : le texte ne nomme aucun mécanisme propre à l’IA.',
  unknown: 'Pas assez d’éléments pour dire si un mécanisme propre à l’IA est en jeu.',
};

export const ASI_DEFINITIONS: Record<string, string> = {
  ASI01: 'Un attaquant change ce que l’agent cherche à faire (son but, ses tâches).',
  ASI02: 'L’agent est amené à se servir de ses outils légitimes de façon nuisible.',
  ASI03: 'L’identité de l’agent, ses jetons, ses droits délégués ou ses permissions sont détournés.',
  ASI04: 'Un composant tiers dont l’agent dépend (outil, serveur MCP, extension, modèle) est malveillant ou compromis.',
  ASI05: 'Du code généré ou lancé par l’agent mène à l’exécution de code sur la machine hôte.',
  ASI06: 'Ce que l’agent garde ou retrouve (mémoire, RAG, contexte) est empoisonné.',
  ASI07: 'Les messages entre agents peuvent être lus, forgés ou rejoués.',
  ASI08: 'Une erreur se propage d’agent en agent et d’étape en étape (comportement à l’exécution).',
  ASI09: 'La confiance qu’inspire l’agent sert à tromper l’humain qui l’utilise.',
  ASI10: 'Un agent agit hors de sa fonction prévue (comportement à l’exécution).',
};

export const ASI_OUT_DEFINITIONS: Record<string, string> = {
  not_agent_specific: 'Faille classique dans un produit ou un composant d’agent : aucun risque propre aux agents.',
  unknown: 'Lié à un agent, sans assez d’éléments pour retenir un risque.',
  not_applicable: 'Aucun produit agent connu et aucun signal fort d’agent dans le texte.',
};

/** Risks that an advisory rarely shows (run-time behaviour): never assigned by the rules. */
export const ASI_NEVER_ASSIGNED = ['ASI08', 'ASI10'];
