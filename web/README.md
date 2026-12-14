# ASIF front (`web/`)

Read-only pages over the `/v1` API (Vague D1 part 5). React + TypeScript + Vite,
charts with [ECharts](https://echarts.apache.org) (Apache-2.0, SVG renderer, only
the modules in `src/charts/echarts.ts`), IBM Plex fonts (SIL OFL 1.1) served from
the build. No SQL and no business rule here: every figure comes from the API,
which computes it with the same functions as `scripts/audit_counts.py`.

## Run locally

```bash
python -m api.app          # API on 127.0.0.1:8000 (read-only /v1, local only)
cd web
npm ci
npm run dev                # http://127.0.0.1:5173, /v1 proxied to the API
npm run build && npm run preview   # the production build, http://127.0.0.1:4173
```

`ASIF_API_URL` changes the API the dev/preview servers proxy to.

## Checks (also run by the CI on Linux and Windows)

`npm run lint`, `npm run typecheck`, `npm test`, `npm run build`, `npm audit`.

## Security

- The front only sends `GET` requests to `/v1`, without credentials; it holds no key
  and no secret (nothing is read from the environment but `VITE_API_BASE`).
- The build puts a Content-Security-Policy in `index.html` (`csp.ts`): scripts,
  styles and fonts from the same origin only; `connect-src` is the same origin,
  plus the origin of `VITE_API_BASE` when the API lives elsewhere.
- `frame-ancestors` cannot be set in a `<meta>`: the server that serves `web/dist`
  must send `Content-Security-Policy: frame-ancestors 'none'` as a header.
- API on another origin: set `CORS_ALLOWED_ORIGINS` on the API to that front's
  origin only. `/v1` has no key: it stays on 127.0.0.1 until it has authentication
  and rate limiting.
