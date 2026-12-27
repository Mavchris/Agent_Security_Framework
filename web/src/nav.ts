/**
 * The pages of the front, in menu order. A page without href does not exist yet:
 * the menu shows it as "Page à venir" and nothing links to it. Giving a page its
 * href is the only change needed to turn on its menu entry and every link to it
 * (for instance the KEV tile of the overview, which points to 'severity').
 */
export type PageId = 'overview' | 'catalogue' | 'axes' | 'products' | 'severity' | 'method' | 'scanner';

export interface Page {
  id: PageId;
  name: string;
  group: 'VEILLE' | 'OPÉRATIONS';
  href?: string;
}

export const PAGES: readonly Page[] = [
  { id: 'overview', name: 'Vue d’ensemble', group: 'VEILLE', href: '/' },
  { id: 'catalogue', name: 'Catalogue', group: 'VEILLE', href: '/catalogue' },
  { id: 'axes', name: 'Trois axes', group: 'VEILLE', href: '/axes' },
  { id: 'products', name: 'Produits', group: 'VEILLE', href: '/produits' },
  { id: 'severity', name: 'Gravité et exploitation', group: 'VEILLE', href: '/gravite' },
  { id: 'method', name: 'Méthode et sources', group: 'VEILLE', href: '/methode' },
  { id: 'scanner', name: 'Scanner d’agents', group: 'OPÉRATIONS', href: '/scanner' },
  // Surveillance is out of the menu until it is rebuilt (Vague E brief, step 6)
];

/** Page shown for a path ("/catalogue", "/catalogue/"); the overview for any other path. */
export function pageForPath(pathname: string, pages: readonly Page[] = PAGES): PageId {
  const path = pathname.replace(/\/+$/, '') || '/';
  return pages.find((p) => p.href === path)?.id ?? 'overview';
}

/** Address of a page, or undefined while the page does not exist. */
export function pageHref(id: PageId, pages: readonly Page[] = PAGES): string | undefined {
  return pages.find((p) => p.id === id)?.href;
}
