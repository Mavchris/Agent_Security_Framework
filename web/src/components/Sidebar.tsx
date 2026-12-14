import { useEffect, useId, useRef, useState } from 'react';
import { PAGES, type Page, type PageId } from '../nav';

/**
 * Main navigation. On a wide screen, the full menu on the left. Under 768 px,
 * a top bar with the current page and a "Menu" button that opens the full list
 * (every page visible, none hidden in a scroll); Escape closes it and gives the
 * focus back to the button.
 */
export function Sidebar({ active, pages = PAGES }: { active: PageId; pages?: readonly Page[] }) {
  const [open, setOpen] = useState(false);
  const button = useRef<HTMLButtonElement>(null);
  const panelId = useId();
  const current = pages.find((p) => p.id === active);

  useEffect(() => {
    if (!open) return;
    const close = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') { setOpen(false); button.current?.focus(); }
    };
    document.addEventListener('keydown', close);
    return () => document.removeEventListener('keydown', close);
  }, [open]);

  const item = (p: Page) => {
    if (p.id === active) {
      return <a key={p.id} href={p.href ?? '#'} className="nav-item active" aria-current="page">{p.name}</a>;
    }
    if (p.href) return <a key={p.id} href={p.href} className="nav-item">{p.name}</a>;
    return (
      <span key={p.id} className="nav-item disabled" aria-disabled="true" title="Page à venir">
        {p.name}<span className="nav-soon"> · à venir</span>
      </span>
    );
  };
  const group = (g: Page['group']) => (
    <div className="nav-group" role="group" aria-label={g}>
      <span className="nav-title" aria-hidden="true">{g}</span>
      {pages.filter((p) => p.group === g).map(item)}
    </div>
  );

  return (
    <nav className={open ? 'sidebar open' : 'sidebar'} aria-label="Navigation principale">
      <div className="sidebar-bar">
        <div className="brand">
          <svg width="32" height="32" viewBox="0 0 32 32" aria-hidden="true">
            <rect width="32" height="32" rx="8" fill="#7C5CD6" />
            <path d="M16 6l8 3.6v5.6c0 5-3.4 8.4-8 9.8-4.6-1.4-8-4.8-8-9.8V9.6z" fill="none" stroke="#FFFFFF" strokeWidth="1.8" />
            <circle cx="16" cy="15" r="2.6" fill="#FFFFFF" />
          </svg>
          <div className="brand-text">
            <span className="brand-name">ASIF</span>
            <span className="brand-sub">Agent Security Intelligence</span>
          </div>
        </div>
        <button ref={button} type="button" className="menu-button" aria-expanded={open} aria-controls={panelId}
                onClick={() => setOpen((o) => !o)}>
          <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
            {open
              ? <path d="M3.5 3.5l9 9M12.5 3.5l-9 9" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
              : <path d="M2 4h12M2 8h12M2 12h12" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />}
          </svg>
          <span>Menu</span>
          {current && <span className="menu-current"> · {current.name}</span>}
        </button>
      </div>
      <div id={panelId} className="nav-panel">
        {group('VEILLE')}
        {group('OPÉRATIONS')}
      </div>
    </nav>
  );
}
