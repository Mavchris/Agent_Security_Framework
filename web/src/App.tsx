import { Sidebar } from './components/Sidebar';
import { Overview } from './pages/Overview';

export function App() {
  return (
    <div className="shell">
      <a className="skip" href="#contenu">Aller au contenu</a>
      <Sidebar active={'Vue d’ensemble'} />
      <Overview />
    </div>
  );
}
