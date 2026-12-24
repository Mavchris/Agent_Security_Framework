/// <reference types="vitest/config" />
import { defineConfig, loadEnv, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { contentSecurityPolicy } from './csp.ts';

// The read-only API (python -m api.app) listens on 127.0.0.1:8000 by default.
const API_TARGET = process.env.ASIF_API_URL ?? 'http://127.0.0.1:8000';

function cspMeta(apiBase: string | undefined): Plugin {
  return {
    name: 'asif-csp-meta',
    apply: 'build',
    transformIndexHtml() {
      return [{ tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: contentSecurityPolicy(apiBase) },
                injectTo: 'head-prepend' }];
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_');
  const proxy = { '/v1': { target: API_TARGET, changeOrigin: false } };
  return {
    plugins: [react(), cspMeta(env.VITE_API_BASE)],
    server: { host: '127.0.0.1', port: 5173, strictPort: true, proxy },
    preview: { host: '127.0.0.1', port: 4173, strictPort: true, proxy },
    build: { sourcemap: false, assetsInlineLimit: 0, chunkSizeWarningLimit: 900 },
    test: {
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
      // CSS is not processed in tests, except app.css read as text by styles/contrast.test.ts
      css: { include: [/app\.css/] },
    },
  };
});
