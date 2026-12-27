import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { PAGES, type Page } from '../nav';
import { Sidebar } from './Sidebar';

describe('Sidebar', () => {
  it('lists every page, none hidden: the current one as a link, the others "à venir"', () => {
    render(<Sidebar active="overview" />);
    const nav = screen.getByRole('navigation', { name: 'Navigation principale' });
    for (const p of PAGES) expect(within(nav).getByText(p.name)).toBeInTheDocument();
    expect(within(nav).getByRole('link', { name: 'Vue d’ensemble' })).toHaveAttribute('aria-current', 'page');
    expect(within(nav).queryAllByText('· à venir', { exact: false })).toHaveLength(PAGES.filter((p) => !p.href).length);
    expect(within(nav).getByRole('link', { name: 'Catalogue' })).toHaveAttribute('href', '/catalogue');
  });

  it('a page that gets an href becomes a link, with no other change', () => {
    const pages: Page[] = PAGES.map((p) => (p.id === 'severity' ? { ...p, href: '/gravite' } : p));
    render(<Sidebar active="overview" pages={pages} />);
    expect(screen.getByRole('link', { name: 'Gravité et exploitation' })).toHaveAttribute('href', '/gravite');
  });

  it('small screens: the Menu button opens and closes the list, Escape gives the focus back', () => {
    render(<Sidebar active="overview" />);
    const button = screen.getByRole('button', { name: /Menu/ });
    expect(button.tagName).toBe('BUTTON'); // reachable with Tab, opened with Enter or Space
    expect(button).toHaveAttribute('aria-expanded', 'false');
    const panel = document.getElementById(button.getAttribute('aria-controls')!)!;
    expect(within(panel).getByRole('link', { name: 'Scanner d’agents' })).toHaveAttribute('href', '/scanner');

    fireEvent.click(button);
    expect(button).toHaveAttribute('aria-expanded', 'true');
    const first = within(panel).getByRole('link', { name: 'Vue d’ensemble' });
    first.focus();
    fireEvent.keyDown(first, { key: 'Escape' });
    expect(button).toHaveAttribute('aria-expanded', 'false');
    expect(button).toHaveFocus();
  });

  it('Surveillance is out of the menu until it is rebuilt', () => {
    render(<Sidebar active="scanner" />);
    expect(screen.queryByText('Surveillance')).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Scanner d’agents' })).toHaveAttribute('aria-current', 'page');
  });

  it('a page without href is shown "à venir", not as a link', () => {
    const pages: Page[] = [...PAGES, { id: 'scanner', name: 'Page future', group: 'OPÉRATIONS' }];
    render(<Sidebar active="overview" pages={pages} />);
    expect(screen.getByText('Page future').closest('[aria-disabled]')).toHaveAttribute('aria-disabled', 'true');
  });

  it('the button names the current page', () => {
    render(<Sidebar active="overview" />);
    expect(screen.getByRole('button', { name: /^Menu\s*·\s*Vue d’ensemble$/ })).toBeInTheDocument();
  });
});
