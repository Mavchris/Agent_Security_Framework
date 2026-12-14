import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { PAGES, pageHref } from '../nav';
import { Kpi } from './Kpi';

describe('Kpi', () => {
  it('is not a link while its page does not exist', () => {
    render(<Kpi label="EXPLOITÉES (CISA KEV)" value={11} note="n" alert href={undefined} linkLabel="Voir la page" />);
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('the whole tile becomes a link to its page once the page has an address', () => {
    const pages = PAGES.map((p) => (p.id === 'severity' ? { ...p, href: '/gravite' } : p));
    render(<Kpi label="EXPLOITÉES (CISA KEV)" value={11} note="exploitées" alert
                href={pageHref('severity', pages)} linkLabel="Voir la page Gravité et exploitation" />);
    const link = screen.getByRole('link');
    expect(link).toHaveAttribute('href', '/gravite');
    expect(link).toHaveTextContent('11');
    expect(link).toHaveTextContent('Voir la page Gravité et exploitation');
  });

  it('the severity page has no address yet', () => {
    expect(pageHref('severity')).toBeUndefined();
    expect(pageHref('overview')).toBe('/');
  });
});
