import type { ViewInfo } from '../api/types';

/** Says which rows the figures count: the default view, or what else it includes. */
export function ViewBadge({ view }: { view: ViewInfo }) {
  if (view.default) {
    return (
      <span className="pill">
        <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true">
          <path d="M3 7.5l2.5 2.5L11 4.5" fill="none" stroke="#1E7B4F" strokeWidth="2" strokeLinecap="round" />
        </svg>
        Vue par défaut : réelles, pertinentes, sans doublon
      </span>
    );
  }
  return <span className="pill pill-warn" role="status">Vue élargie : inclut aussi {view.included.join(', ')}</span>;
}
