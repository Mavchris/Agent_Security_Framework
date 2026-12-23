import type { ReactNode } from 'react';
import { fmt } from '../lib/format';

interface Props {
  label: ReactNode;
  value: number;
  note: string;
  alert?: boolean;
  /** When the page behind this figure exists, the whole tile links to it. */
  href?: string;
  /** Accessible name of that link (the tile text is read as well). */
  linkLabel?: string;
}

export function Kpi({ label, value, note, alert = false, href, linkLabel }: Props) {
  const className = ['card', 'kpi', alert ? 'kpi-alert' : '', href ? 'kpi-link' : ''].filter(Boolean).join(' ');
  const body = (
    <>
      <span className="kpi-label">
        {alert && (
          <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true">
            <path d="M7 1.5l6 11H1z" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
            <path d="M7 5.5v3.2M7 10.4v.2" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
          </svg>
        )}
        <span>{label}</span>
      </span>
      <span className="kpi-value">{fmt(value)}</span>
      <span className="kpi-note">{note}</span>
      {href && linkLabel && <span className="sr-only">{linkLabel}</span>}
    </>
  );
  return href ? <a className={className} href={href}>{body}</a> : <div className={className}>{body}</div>;
}
