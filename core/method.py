"""
Page Méthode et sources (Vague D1 part 5, step 7): what the figures rest on.

- SOURCES: every source, by status (kept, filtered, disabled, dropped), with its
  licence, its collection frequency and the `source` values of its rows. The
  counts and the last collection come from the database (core.stats.source_rows,
  core.collection_log), never from this file. `licence_checked` is the date of
  the check DATA_SOURCES.md records, "recorded" when it states the licence
  without a date, None when nothing was checked (the page says "à vérifier").
- MEASURE: the published measure of the rules (32/40 on the sealed test half),
  with its 95 % interval computed here (Wilson) and its limits.
- CHANGES: the changes made after that measure, each pointing at its entry in
  DATA_SOURCES.md (`ref`, checked by a test).
- LIMITS: known limits.

Texts are in French (they are shown as they are); facts and figures come from
DATA_SOURCES.md and the database.
"""

import math
from typing import Dict, List, Tuple

STATUSES = ("kept", "filtered", "disabled", "dropped")

# Frequencies of the planned collection (core.collection_schedule, scripts/run_collection.*):
# the page reads them from there, so the two cannot drift apart.
FREQUENCY_TEXT = {"daily": "quotidienne (collecte planifiée, au plus une fois en 20 h)",
                  "weekly": "hebdomadaire (collecte planifiée, au plus une fois en 6 jours 20 h)",
                  "monthly": "mensuelle (collecte planifiée, au plus une fois en 28 jours)"}
ON_DEMAND = "à la demande (hors collecte planifiée)"

SOURCES: List[dict] = [
    # --- kept: collected in full on a scope chosen in advance ---
    {"id": "osv", "name": "GHSA / OSV", "status": "kept", "db_sources": ["GHSA", "OSV"], "pipeline": "OSV",
     "content": "Avis de sécurité de 78 paquets d’IA (PyPI, npm, Go ; liste validée), via l’API OSV.dev.",
     "licence": "GitHub Advisory Database, PyPA et Go : CC BY 4.0 ; OpenSSF (MAL-*) et OSV.dev : Apache-2.0",
     "licence_checked": "2026-12-11", "frequency": None, "url": "https://osv.dev/"},
    {"id": "atlas", "name": "MITRE ATLAS", "status": "kept", "db_sources": ["MITRE ATLAS"], "pipeline": "ATLAS",
     "content": "Techniques et études de cas d’attaques contre des systèmes d’IA (publication officielle atlas-data).",
     "licence": "Apache-2.0", "licence_checked": "recorded",
     "frequency": None, "url": "https://atlas.mitre.org/"},
    {"id": "kev", "name": "CISA KEV (enrichissement)", "status": "kept", "db_sources": [], "pipeline": "KEV",
     "content": "Catalogue des vulnérabilités exploitées : n’ajoute aucune ligne, marque les vulnérabilités dont la CVE y figure.",
     "licence": "CC0 1.0", "licence_checked": "2026-12-11",
     "licence_url": "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
     "frequency": None, "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
    # --- filtered: collected by AI search terms, then the relevance rules decide ---
    {"id": "nvd", "name": "NVD (NIST)", "status": "filtered", "db_sources": ["NVD"], "pipeline": "NVD",
     "content": "CVE liées à l’IA : une recherche par terme d’IA sur la période écoulée, puis le filtre de pertinence.",
     "licence": "Mention obligatoire : « not endorsed or certified by the NVD »", "licence_checked": None,
     "frequency": None, "url": "https://nvd.nist.gov/"},
    {"id": "euvd", "name": "EUVD (ENISA)", "status": "filtered", "db_sources": ["EUVD"], "pipeline": "EUVD",
     "content": "Base européenne des vulnérabilités (ENISA, directive NIS2).",
     "licence": "ENISA", "licence_checked": None, "frequency": None, "url": "https://euvd.enisa.europa.eu/"},
    {"id": "cve", "name": "CVE (CIRCL cve-search)", "status": "filtered", "db_sources": ["CVE"], "pipeline": "CVE",
     "content": "CVE de fournisseurs et produits d’IA, via l’API publique cve-search du CIRCL.",
     "licence": "CVE Program Terms of Use (MITRE), via CIRCL", "licence_checked": None, "frequency": None, "url": "https://cve.circl.lu/"},
    {"id": "circl", "name": "CIRCL Vulnerability-Lookup", "status": "filtered",
     "db_sources": ["CNVD", "FSTEC", "JVN", "CERT-FR"], "pipeline": "CIRCL",
     "content": "CNVD (Chine), FSTEC/BDU (Russie), JVN (Japon), CERT-FR : les 25 dernières entrées de chaque sous-source, "
                "filtrées sur le texte d’origine. CNVD et FSTEC (licence non vérifiée) et JVN (aucune ligne pertinente "
                "dans la vue ; la citation demande une notification à JVN, non faite) sont désactivées par défaut "
                "depuis le 27 déc. 2026 : leurs lignes restent en base, hors de la vue par défaut.",
     "licence": "selon chaque sous-source : CERT-FR sous Licence Ouverte Etalab 2.0 ; JVN, citation avec "
                "notification (désactivée par défaut) ; CNVD et FSTEC non vérifiées", "licence_checked": None, "frequency": None,
     "url": "https://vulnerability.circl.lu/"},
    {"id": "github", "name": "GitHub (dépôts)", "status": "filtered", "db_sources": ["GitHub"], "pipeline": "GitHub",
     "content": "Dépôts publics sur la sécurité de l’IA et des agents (outils, preuves de concept).",
     "licence": "métadonnées de dépôts publics", "licence_checked": None, "frequency": None, "url": "https://github.com/"},
    {"id": "arxiv", "name": "arXiv", "status": "filtered", "db_sources": ["ArXiv"], "pipeline": "ArXiv",
     "content": "Articles de recherche sur la sécurité de l’IA et des agents, via l’API officielle.",
     "licence": "CC0 1.0 pour les métadonnées descriptives ; chaque article garde sa licence",
     "licence_checked": "2026-12-23", "licence_url": "https://info.arxiv.org/help/api/tou.html", "frequency": None,
     "url": "https://arxiv.org/"},
    # --- disabled: off, rows kept in the database, out of the default view ---
    {"id": "attack", "name": "MITRE ATT&CK", "status": "disabled", "db_sources": ["MITRE ATT&CK"], "pipeline": None,
     "content": "Désactivée le 2026-12-11, remplacée par MITRE ATLAS : matrice généraliste, 1 ligne sur 51 liée à l’IA.",
     "licence": "licence MITRE ATT&CK (gratuite, recherche et usage commercial ; reproduire la mention de copyright MITRE)",
     "licence_checked": "2026-12-23",
     "licence_url": "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/", "frequency": None,
     "url": "https://attack.mitre.org/"},
    {"id": "censys", "name": "Censys", "status": "disabled", "db_sources": ["Censys"], "pipeline": None,
     "content": "Module retiré en v2 : données factices, n’a jamais interrogé la vraie API. Ses lignes factices restent en base, hors vue.",
     "licence": None, "licence_checked": None, "frequency": None, "url": None},
    {"id": "opencti", "name": "OpenCTI", "status": "disabled", "db_sources": ["OpenCTI"], "pipeline": None,
     "content": "Module retiré en v2 : flux factices, jamais une vraie collecte. Ses lignes factices restent en base, hors vue.",
     "licence": None, "licence_checked": None, "frequency": None, "url": None},
    {"id": "misp", "name": "MISP", "status": "disabled", "db_sources": ["MISP"], "pipeline": None,
     "content": "Module retiré en v2 : jamais branché, aucune donnée MISP dans la base.",
     "licence": None, "licence_checked": None, "frequency": None, "url": None},
    # --- dropped: checked, then not used ---
    {"id": "avid", "name": "AVID (AI Vulnerability Database)", "status": "dropped", "db_sources": [], "pipeline": None,
     "content": "Abandonnée le 2026-12-11 : dépôt figé, API en 403, rapports surtout des CVE réimportées.",
     "licence": "MIT (dépôt avidml/avid-db)", "licence_checked": "2026-12-11", "frequency": None,
     "url": "https://avidml.org/"},
    {"id": "aiid", "name": "AI Incident Database", "status": "dropped", "db_sources": [], "pipeline": None,
     "content": "Abandonnée le 2026-12-11 : aucune licence de données ouverte, API réservée ; beaucoup d’incidents hors sujet.",
     "licence": "aucune licence de données ouverte", "licence_checked": "2026-12-11", "frequency": None,
     "url": "https://incidentdatabase.ai/"},
]

MEASURE = {
    "date": "2026-12-12",
    "reference_rows": 80,
    "dev": {"right": 35, "rows": 40},
    "test": {"right": 32, "rows": 40},
    "test_weakness": {"right": 35, "rows": 40},
    "test_ai": {"right": 37, "rows": 40},
    "axes": ["weakness", "ai"],
    "log": "logs/golden_test_measure_20261212.json",
}


def wilson(right: int, rows: int, z: float = 1.96) -> Tuple[float, float]:
    """95 % Wilson score interval of a share right/rows."""
    if not rows:
        return 0.0, 0.0
    p = right / rows
    d = 1 + z * z / rows
    c = (p + z * z / (2 * rows)) / d
    h = z * math.sqrt(p * (1 - p) / rows + z * z / (4 * rows * rows)) / d
    return round(c - h, 3), round(c + h, 3)


MEASURE_LIMITS = [
    "Mesurée une seule fois, règles et étiquettes figées, sur la moitié « test » scellée : 40 lignes seulement, "
    "d’où un intervalle large.",
    "Juste « sur les deux axes » : le type de faille et la catégorie IA de la ligne sont tous deux corrects.",
    "Étiquettes de référence proposées par Claude puis relues par le mainteneur ; règles réglées sur la moitié "
    "« dev » seulement.",
    "L’axe agent (OWASP Agentic) n’est pas mesuré.",
    "Les changements faits après la mesure ne sont pas recomptés dans ce chiffre.",
]

# axis: weakness / ai / asi / label; ref: a string of its DATA_SOURCES.md entry (checked by a test)
CHANGES: List[dict] = [
    {"date": "2026-12-13", "axis": "label", "rows": 1, "ref": "GHSA-26jh-r8g2-6fpr",
     "text": "Une étiquette de test incohérente avec la définition, corrigée : GHSA-26jh-r8g2-6fpr « Autre » → « Inconnu »."},
    {"date": "2026-12-13", "axis": "ai", "rows": None, "ref": "-> LLM05, not LLM01",
     "text": "Un contenu injecté seulement affiché sans échappement (XSS, aucune action du modèle) relève de LLM05, pas de LLM01."},
    {"date": "2026-12-13", "axis": "ai", "rows": None, "ref": "GHSA-rmxw-jxxx-4cpc",
     "text": "LLM06 demande une liste d’autorisation des commandes, outils, actions ou domaines de l’agent, pas des utilisateurs."},
    {"date": "2026-12-13", "axis": "weakness", "rows": 11, "ref": "CWE-1321",
     "text": "Table CWE : CWE-1321 et CWE-1236 → injection de code ; CWE-378 et CWE-379 → contrôle d’accès."},
    {"date": "2026-12-13", "axis": "ai", "rows": None, "ref": "Agent products (2026-12-13",
     "text": "Sur un produit agent répertorié, contourner une approbation ou une liste d’autorisation compte comme garde-fou (LLM06)."},
    {"date": "2026-12-13", "axis": "ai", "rows": 1, "ref": "NVD-CVE-2026-40112",
     "text": "Un contenu entré par empoisonnement (LLM04, LLM08) puis seulement affiché relève de LLM05."},
    {"date": "2026-12-23", "axis": "asi", "rows": 4, "ref": "AUTO_EXEC_SIGNAL",
     "text": "Nouveau signal d’agent : « exécution automatique décidée par le modèle »."},
    {"date": "2026-12-23", "axis": "asi", "rows": 20, "ref": "asi_20261223_213940",
     "text": "20 lignes dont la catégorie agent précédait les règles actuelles, recalculées."},
    {"date": "2026-12-23", "axis": "weakness", "rows": 126, "ref": "classify_20261223_222313",
     "text": "« Autre » n’est jamais en confiance haute : plafonnée à moyenne (confiance seule, aucune classe ne change)."},
    {"date": "2026-12-23", "axis": "weakness+ai", "rows": 57, "ref": "classify_20261223_223329",
     "text": "57 lignes EUVD classées avant le chargement de leur CWE, recalculées (puis 3 lignes sur l’axe agent) : "
             "le compteur d’écarts tombe à 0."},
]

LIMITS: List[str] = [
    "« Faille classique » sur l’axe IA est une valeur par défaut : elle veut dire « aucun mécanisme d’IA trouvé dans le texte », pas « vérifié ».",
    "Sans CWE ni mot-clé de famille, le type de faille reste « Inconnu » (EUVD-2026-60377, BDU-2026-01839).",
    "La table CWE décide même quand le texte dit autre chose (NVD-CVE-2026-77329 : DNS rebinding classé authentification).",
    "Un mot de conséquence peut être lu comme le mécanisme (PYSEC-2025-201 classé sécurité mémoire).",
    "Un garde-fou d’agent décrit sans vocabulaire d’outil, de commande ou de domaine est manqué (GHSA-qcc4-p59m-p54m).",
    "ASI08 et ASI10 ne sont jamais attribués : ce sont des comportements à l’exécution, qu’un avis montre rarement.",
    "Les sources ne s’accordent pas sur la gravité ; aucune moyenne n’est calculée, chaque source de gravité reste à part.",
    "CIRCL Vulnerability-Lookup ne rend que les dernières entrées de chaque sous-source : presque rien de lié à l’IA.",
    "La collecte planifiée (scripts/run_collection) ne tourne que si une tâche planifiée la lance sur la machine ; sinon la date de dernière collecte le montre, et la Vue d’ensemble alerte au-delà de 48 heures.",
    "Plusieurs licences restent à vérifier : elles sont signalées dans le tableau des sources.",
]


def _with_frequency(source: dict) -> dict:
    from core.collection_schedule import PLANNED
    source = {"licence_url": None, **source}
    if source["status"] not in ("kept", "filtered"):
        return source
    freq = PLANNED.get(source["pipeline"])
    return {**source, "frequency": FREQUENCY_TEXT[freq] if freq else ON_DEMAND}


SOURCES = [_with_frequency(s) for s in SOURCES]


def sources_by_status() -> Dict[str, List[dict]]:
    return {s: [x for x in SOURCES if x["status"] == s] for s in STATUSES}
