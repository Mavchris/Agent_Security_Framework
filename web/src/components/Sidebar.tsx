const VEILLE = ['Vue d’ensemble', 'Catalogue', 'Trois axes', 'Produits', 'Gravité et exploitation', 'Méthode et sources'];
const OPERATIONS = ['Scanner d’agents', 'Surveillance'];

/** Main navigation. Only the overview exists for now; the other pages come in the next steps. */
export function Sidebar({ active }: { active: string }) {
  const item = (name: string) =>
    name === active ? (
      <a key={name} href="#" className="nav-item active" aria-current="page">{name}</a>
    ) : (
      <span key={name} className="nav-item disabled" aria-disabled="true" title="Page à venir">{name}</span>
    );
  return (
    <nav className="sidebar" aria-label="Navigation principale">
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
      <div className="nav-group">
        <span className="nav-title">VEILLE</span>
        {VEILLE.map(item)}
      </div>
      <div className="nav-group">
        <span className="nav-title">OPÉRATIONS</span>
        {OPERATIONS.map(item)}
      </div>
    </nav>
  );
}
