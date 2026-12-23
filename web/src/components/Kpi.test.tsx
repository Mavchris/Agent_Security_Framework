import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { PAGES, pageForPath, pageHref } from '../nav';
import { Kpi } from './Kpi';

describe('Kpi', () => {
  it('is not a link while its page does not exist', () => {
    render(<Kpi label="EXPLOITÉES (KEV)" value={11} note="n" alert href={undefined} linkLabel="Voir la page" />);
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('the whole tile becomes a link to its page once the page has an address', () => {
    const pages = PAGES.map((p) => (p.id === 'severity' ? { ...p, href: '/gravite' } : p));
    render(<Kpi label="EXPLOITÉES (KEV)" value={11} note="exploitées" alert
                href={pageHref('severity', pages)} linkLabel="Voir la page Gravité et exploitation" />);
    const link = screen.getByRole('link');
    expect(link).toHaveAttribute('href', '/gravite');
    expect(link).toHaveTextContent('11');
    expect(link).toHaveTextContent('Voir la page Gravité et exploitation');
  });

  it('a page not built yet has no address; the built ones have one', () => {
    expect(pageHref('method')).toBe('/methode');
    expect(pageHref('scanner')).toBeUndefined();
    expect(pageHref('axes')).toBe('/axes');
    expect(pageHref('severity')).toBe('/gravite');
    expect(pageHref('products')).toBe('/produits');
    expect(pageHref('overview')).toBe('/');
    expect(pageHref('catalogue')).toBe('/catalogue');
  });

  it('each path shows its page, any other path the overview', () => {
    expect(pageForPath('/catalogue')).toBe('catalogue');
    expect(pageForPath('/catalogue/')).toBe('catalogue');
    expect(pageForPath('/')).toBe('overview');
    expect(pageForPath('/nope')).toBe('overview');
  });
});
