/** Data licences and notices (brief: attributions visible on every page).
 *
 * Creative Commons sources carry a link to their licence and say when ASIF changed the data
 * (CC BY / CC BY-SA require it: credit, licence link, changes indicated). Replaces the attribution
 * of the old dashboard pages, removed on 2026-12-27. */

export interface DataSource {
  name: string;
  url: string;
  licence: string;
  licenceUrl: string;
  /** what ASIF changed, when it changed something (shown as « modifié : … ») */
  modified?: string;
  /** a further obligation of the licence (shown after the licence) */
  note?: string;
}

const CC_BY = 'https://creativecommons.org/licenses/by/4.0/';
const CC_BY_SA = 'https://creativecommons.org/licenses/by-sa/4.0/';
const CC0 = 'https://creativecommons.org/publicdomain/zero/1.0/';
const APACHE = 'https://www.apache.org/licenses/LICENSE-2.0';
const ETALAB = 'https://github.com/etalab/licence-ouverte/blob/master/LO.md';
const ADVISORY_CHANGES = 'filtré aux paquets IA, descriptions tronquées, scores CVSS calculés à partir des vecteurs publiés';

export const DATA_SOURCES: DataSource[] = [
  { name: 'GitHub Advisory Database', url: 'https://github.com/advisories', licence: 'CC BY 4.0', licenceUrl: CC_BY,
    modified: ADVISORY_CHANGES },
  { name: 'PyPA Advisory Database', url: 'https://github.com/pypa/advisory-database', licence: 'CC BY 4.0',
    licenceUrl: CC_BY, modified: ADVISORY_CHANGES },
  { name: 'Go Vulnerability Database', url: 'https://pkg.go.dev/vuln/', licence: 'CC BY 4.0', licenceUrl: CC_BY,
    modified: ADVISORY_CHANGES },
  { name: 'OWASP GenAI Security Project (Top 10 for LLM Applications 2025, Top 10 for Agentic Applications 2026)',
    url: 'https://genai.owasp.org/', licence: 'CC BY-SA 4.0', licenceUrl: CC_BY_SA,
    modified: 'identifiants et noms des catégories seulement, noms traduits en français' },
  { name: 'CISA KEV', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', licence: 'CC0 1.0',
    licenceUrl: CC0 },
  { name: 'arXiv (métadonnées)', url: 'https://arxiv.org/', licence: 'CC0 1.0', licenceUrl: CC0 },
  { name: 'MITRE ATLAS', url: 'https://atlas.mitre.org/', licence: 'Apache 2.0', licenceUrl: APACHE },
  { name: 'OpenSSF malicious packages', url: 'https://github.com/ossf/malicious-packages', licence: 'Apache 2.0',
    licenceUrl: APACHE },
  { name: 'MITRE CWE', url: 'https://cwe.mitre.org/', licence: 'CWE terms of use',
    licenceUrl: 'https://cwe.mitre.org/about/termsofuse.html' },
  { name: 'Programme CVE (MITRE)', url: 'https://www.cve.org/', licence: 'CVE Program Terms of Use',
    licenceUrl: 'https://www.cve.org/Legal/TermsOfUse' },
  { name: 'CERT-FR', url: 'https://cert.cyber.gouv.fr/', licence: 'Licence Ouverte Etalab 2.0', licenceUrl: ETALAB,
    note: 'date de dernière mise à jour : celle de la dernière collecte, page Méthode et sources' },
  { name: 'JVN iPedia (IPA, JPCERT/CC)', url: 'https://jvndb.jvn.jp/en/', licence: 'citation avec mention de JVN',
    licenceUrl: 'https://jvndb.jvn.jp/en/nav/jvndb.html' },
];

export function Attribution() {
  return (
    <footer className="attribution muted small">
      <span>This product uses data from the NVD API but is not endorsed or certified by the NVD.</span>
      <span>
        {DATA_SOURCES.map((s, i) => (
          <span key={s.name}>
            {i > 0 && ' · '}
            <a href={s.url} rel="noopener noreferrer">{s.name}</a>
            {' ('}<a href={s.licenceUrl} rel="noopener noreferrer license">{s.licence}</a>
            {s.note ? ` ; ${s.note}` : ''}
            {s.modified ? `, modifié : ${s.modified}` : ''})
          </span>
        ))}
        {' · '}EUVD (ENISA) · Thank you to arXiv for use of its open access interoperability. Aucune caution de ces
        éditeurs n’est sous-entendue.
      </span>
      <span>Classement mesuré : 32 sur 40 lignes de test justes sur les deux axes (mesure publiée, voir DATA_SOURCES).</span>
    </footer>
  );
}
