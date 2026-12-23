const INT = new Intl.NumberFormat('fr-FR');
const PCT = new Intl.NumberFormat('fr-FR', { maximumFractionDigits: 0 });

/** 4025 -> "4 025" (French grouping). */
export const fmt = (n: number): string => INT.format(n);

/** part / whole as a whole percentage, "84 %"; "–" when whole is 0. */
export function pct(part: number, whole: number): string {
  if (!whole) return '–';
  return `${PCT.format((part / whole) * 100)}\u00a0%`; // no line break before the sign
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

/** Publication date at its precision: "13 oct. 2026", "mars 2026", "2025". Read without time zone shift. */
export function published(at: string | null, precision: string | null): string {
  if (!at) return 'inconnue';
  const m = /^(\d{4})(?:-(\d{2}))?(?:-(\d{2}))?/.exec(at);
  if (!m) return at;
  const [y, mo, d] = [Number(m[1]), Number(m[2] ?? 1), Number(m[3] ?? 1)];
  const date = new Date(y, mo - 1, d);
  if (precision === 'year') return String(y);
  if (precision === 'month') return date.toLocaleDateString('fr-FR', { month: 'long', year: 'numeric' });
  return date.toLocaleDateString('fr-FR', { day: 'numeric', month: 'short', year: 'numeric' });
}

/** The sources put the identifier before the title ("CVE-2026-1: Roo Code..."): not repeated next to it. */
export const cleanTitle = (title: string | null): string =>
  (title ?? '').replace(/^(?:CVE|GHSA|EUVD|PYSEC|GO|MAL|OSV|CNVD|BDU|JVN|ATLAS|AML)[\w.-]*:\s*/i, '').trim();

/** A product name without its package-ecosystem prefix ("PyPI/torch" -> "torch"); the card still gives the raw name and the ecosystem. */
export const productName = (raw: string): string =>
  raw.replace(/^(pypi|npm|go|maven|crates\.io|packagist|rubygems|nuget)\//i, '');

/** A link from the data is followed only if it is http(s): never javascript:, data: or a relative path. */
export function safeUrl(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : null;
  } catch {
    return null;
  }
}
