import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Attribution, DATA_SOURCES } from './Attribution';

// Replaces the attribution test of the old dashboard pages (removed 2026-12-27): every Creative Commons
// source links to its licence and says what ASIF changed.
describe('Attribution', () => {
  it('links every Creative Commons source to its licence', () => {
    render(<Attribution />);
    const links = within(screen.getByRole('contentinfo')).getAllByRole('link');
    const cc = DATA_SOURCES.filter((x) => x.licence.startsWith('CC'));
    for (const s of cc) {
      const name = links.findIndex((a) => a.textContent === s.name);
      expect(name).toBeGreaterThanOrEqual(0);
      const licence = links[name + 1]!;          // the licence link right after the source's name
      expect(licence.textContent).toBe(s.licence);
      expect(licence.getAttribute('href')).toBe(s.licenceUrl);
      expect(s.licenceUrl).toMatch(/^https:\/\/creativecommons\.org\//);
    }
    expect(links.filter((a) => a.getAttribute('href')?.includes('creativecommons.org'))).toHaveLength(cc.length);
  });

  it('says "modifié" for the CC BY and CC BY-SA sources ASIF changed', () => {
    render(<Attribution />);
    const text = screen.getByRole('contentinfo').textContent ?? '';
    expect(text).toContain('GitHub Advisory Database (CC BY 4.0, modifié : filtré aux paquets IA');
    expect(text).toContain('OWASP GenAI Security Project (Top 10 for LLM Applications 2025, Top 10 for Agentic '
      + 'Applications 2026) (CC BY-SA 4.0, modifié : identifiants et noms des catégories seulement, noms traduits en français)');
    for (const s of DATA_SOURCES.filter((x) => x.licence.startsWith('CC BY'))) expect(s.modified).toBeTruthy();
    expect(text).toContain('CISA KEV (CC0 1.0)');
  });

  it('names the CVE Program and CERT-FR (Licence Ouverte, date of last update); not JVN, off by default', () => {
    render(<Attribution />);
    const footer = screen.getByRole('contentinfo');
    const text = footer.textContent ?? '';
    expect(text).toContain('Programme CVE (MITRE) (CVE Program Terms of Use)');
    expect(text).toContain('CERT-FR (Licence Ouverte Etalab 2.0 ; date de dernière mise à jour : celle de la dernière '
      + 'collecte, page Méthode et sources)');
    expect(text).not.toContain('JVN');   // disabled by default 2026-12-27: its data is no longer shown
    const hrefs = within(footer).getAllByRole('link').map((a) => a.getAttribute('href'));
    expect(hrefs).toContain('https://www.cve.org/Legal/TermsOfUse');
    expect(hrefs).toContain('https://github.com/etalab/licence-ouverte/blob/master/LO.md');
  });

  it('keeps the NVD notice and no endorsement', () => {
    render(<Attribution />);
    const text = screen.getByRole('contentinfo').textContent ?? '';
    expect(text).toContain('This product uses data from the NVD API but is not endorsed or certified by the NVD.');
    expect(text).toContain('Aucune caution de ces éditeurs n’est sous-entendue.');
  });
});
