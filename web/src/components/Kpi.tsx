import { fmt } from '../lib/format';

interface Props {
  label: string;
  value: number;
  note: string;
  alert?: boolean;
}

export function Kpi({ label, value, note, alert = false }: Props) {
  return (
    <div className={alert ? 'card kpi kpi-alert' : 'card kpi'}>
      <span className="kpi-label">
        {alert && (
          <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true">
            <path d="M7 1.5l6 11H1z" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
            <path d="M7 5.5v3.2M7 10.4v.2" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
          </svg>
        )}
        {label}
      </span>
      <span className="kpi-value">{fmt(value)}</span>
      <span className="kpi-note">{note}</span>
    </div>
  );
}
