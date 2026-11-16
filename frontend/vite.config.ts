
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  base: './',
  server: {
    port: 5173,
    proxy: {
      '/auth': 'http://127.0.0.1:8000',
      '/investigations': 'http://127.0.0.1:8000',
      '/investigate': 'http://127.0.0.1:8000',
      '/approvals': 'http://127.0.0.1:8000',
      '/audit': 'http://127.0.0.1:8000',
      '/stats': 'http://127.0.0.1:8000',
      '/health': 'http://127.0.0.1:8000',
      '/users': 'http://127.0.0.1:8000',
      '/ingest': 'http://127.0.0.1:8000',
    },
  },
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
  },
});
