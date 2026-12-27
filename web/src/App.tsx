import { Sidebar } from './components/Sidebar';
import { pageForPath } from './nav';
import { AxesPage } from './pages/Axes';
import { Catalogue } from './pages/Catalogue';
import { MethodPage } from './pages/Method';
import { Overview } from './pages/Overview';
import { ProductsPage } from './pages/Products';
import { ScannerPage } from './pages/Scanner';
import { SeverityPage } from './pages/Severity';

/** One page per path; the menu links are plain links (each page loads its own data from /v1). */
export function App() {
  const page = pageForPath(window.location.pathname);
  return (
    <div className="shell">
      <a className="skip" href="#contenu">Aller au contenu</a>
      <Sidebar active={page} />
      {page === 'catalogue' ? <Catalogue /> : page === 'axes' ? <AxesPage /> : page === 'method' ? <MethodPage /> : page === 'products' ? <ProductsPage />
        : page === 'severity' ? <SeverityPage /> : page === 'scanner' ? <ScannerPage /> : <Overview />}
    </div>
  );
}
