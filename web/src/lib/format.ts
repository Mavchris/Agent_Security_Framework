const INT = new Intl.NumberFormat('fr-FR');
const PCT = new Intl.NumberFormat('fr-FR', { maximumFractionDigits: 0 });

/** 4025 -> "4 025" (French grouping). */
export const fmt = (n: number): string => INT.format(n);

/** part / whole as a whole percentage, "84 %"; "–" when whole is 0. */
export function pct(part: number, whole: number): string {
  if (!whole) return '–';
  return `${PCT.format((part / whole) * 100)} %`;
}

/** The number of pct() without its sign, for a display that sets the % apart: "84"; "–" when whole is 0. */
export function pctValue(part: number, whole: number): string {
  if (!whole) return '–';
  return PCT.format((part / whole) * 100);
}

/** ISO date -> "13 déc. 2026". */
export function frDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString('fr-FR', { day: 'numeric', month: 'short', year: 'numeric' });
}
