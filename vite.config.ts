import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Use domain root '/' on Vercel (VERCEL=1 is injected automatically by Vercel).
// Keep '/hackday2.0/' as default for GitHub Pages subdirectory deployments.
// Android Capacitor builds override this via CLI flag `--base=./`.
const base = process.env.VITE_APP_BASE || (process.env.VERCEL ? '/' : '/hackday2.0/');

export default defineConfig({
  plugins: [react()],
  base,
  build: {
    outDir: 'dist',
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ['react', 'react-dom', 'react-router-dom'],
          motion: ['framer-motion'],
        },
      },
    },
  },
});
