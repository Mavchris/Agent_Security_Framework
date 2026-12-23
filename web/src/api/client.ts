import { useEffect, useState } from 'react';

/**
 * Read-only client of the /v1 API. Same origin by default (the dev and
 * preview servers proxy /v1 to the API); VITE_API_BASE points elsewhere at
 * build time. No key, no credentials: /v1 is public and local-only.
 */
export const API_BASE: string = (import.meta.env.VITE_API_BASE as string | undefined) ?? '/v1';

export class ApiError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
    this.name = 'ApiError';
  }
}

export async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    credentials: 'omit',
    signal,
  });
  if (!res.ok) throw new ApiError(`${path} : réponse ${res.status}`, res.status);
  if (!(res.headers.get('content-type') ?? '').includes('application/json')) {
    throw new ApiError(`${path} : réponse qui n'est pas du JSON`);
  }
  return (await res.json()) as T;
}

export type Loadable<T> = { state: 'loading' } | { state: 'error'; message: string } | { state: 'ready'; data: T };

/** Loads several endpoints at once; one failure fails the whole page. */
export function useApi<T extends Record<string, unknown>>(paths: { [K in keyof T]: string }): Loadable<T> {
  const [result, setResult] = useState<Loadable<T>>({ state: 'loading' });
  const key = JSON.stringify(paths);
  useEffect(() => {
    const ctrl = new AbortController();
    const entries = Object.entries(JSON.parse(key) as Record<string, string>);
    Promise.all(entries.map(([, p]) => getJson<unknown>(p, ctrl.signal)))
      .then((values) => {
        setResult({ state: 'ready', data: Object.fromEntries(entries.map(([k], i) => [k, values[i]])) as T });
      })
      .catch((e: unknown) => {
        if (ctrl.signal.aborted) return;
        setResult({ state: 'error', message: e instanceof Error ? e.message : String(e) });
      });
    return () => ctrl.abort();
  }, [key]);
  return result;
}

export interface Fetched<T> {
  /** Last data received: kept while the next request runs, so a list does not blink. */
  data: T | null;
  loading: boolean;
  error: string | null;
}

/** One endpoint whose path changes (filters, page); null path: nothing to load. */
export function useJson<T>(path: string | null): Fetched<T> {
  const [last, setLast] = useState<{ path: string; data: T | null; error: string | null } | null>(null);
  useEffect(() => {
    if (path === null) return;
    const ctrl = new AbortController();
    getJson<T>(path, ctrl.signal)
      .then((data) => setLast({ path, data, error: null }))
      .catch((e: unknown) => {
        if (ctrl.signal.aborted) return;
        setLast({ path, data: null, error: e instanceof Error ? e.message : String(e) });
      });
    return () => ctrl.abort();
  }, [path]);
  if (path === null) return { data: null, loading: false, error: null };
  const done = last?.path === path;
  return { data: last?.data ?? null, loading: !done, error: done ? (last?.error ?? null) : null };
}
