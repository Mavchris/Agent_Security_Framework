import { useId, useState, type ReactNode } from 'react';
import type { Datum } from '../charts/options';
import { fmt, pct } from '../lib/format';

interface Props {
  title: string;
  subtitle: string;
  rows: Datum[];
  /** Denominator of the "Part" column. */
  total: number;
  explanation: string;
  children: ReactNode;
}

/** A chart with its table view (same figures) and one sentence that says what it shows. */
export function ChartCard({ title, subtitle, rows, total, explanation, children }: Props) {
  const [table, setTable] = useState(false);
  const id = useId();
  return (
    <section className="card" aria-labelledby={`${id}-t`}>
      <div className="card-head">
        <h2 id={`${id}-t`}>{title}</h2>
        <span className="muted small">{subtitle}</span>
      </div>
      {table ? (
        <div className="table-wrap">
          <table className="t">
            <caption className="sr-only">{title}</caption>
            <thead>
              <tr><th scope="col">Catégorie</th><th scope="col" className="num">Nombre</th><th scope="col" className="num">Part</th></tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.key}><th scope="row">{r.label}</th><td className="num">{fmt(r.value)}</td><td className="num">{pct(r.value, total)}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : children}
      <div className="card-foot">
        <p className="muted small">{explanation}</p>
        <button type="button" className="link-button" aria-pressed={table} onClick={() => setTable((t) => !t)}>
          {table ? 'Voir le graphique' : 'Voir le tableau'}
        </button>
      </div>
    </section>
  );
}
