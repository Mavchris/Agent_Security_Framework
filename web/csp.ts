/**
 * Content-Security-Policy of the built front (index.html <meta>). Only the
 * production build gets it: the dev server injects inline scripts for hot
 * reload. frame-ancestors cannot be set in a <meta>: the server that serves
 * web/dist must send it as a header (see web/README.md).
 */
export function contentSecurityPolicy(apiBase: string | undefined): string {
  // The API is same-origin by default (/v1 behind the same host or the
  // dev/preview proxy); a separate origin is allowed only when the build is
  // told about it (VITE_API_BASE=https://api.example/v1).
  let connect = "'self'";
  if (apiBase && /^https?:\/\//i.test(apiBase)) {
    connect += ' ' + new URL(apiBase).origin;
  }
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src ${connect}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'none'",
  ].join('; ');
}
