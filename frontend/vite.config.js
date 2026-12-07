import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
  ],
  server: {
    port: 5173,
    // Fail loudly if an old dev server still holds the port, instead of silently using another
    strictPort: true,
    proxy: {
      '/api': {
        // 127.0.0.1, not localhost: on Windows localhost may resolve to IPv6 (::1),
        // where uvicorn is not listening by default. Override with API_PROXY_TARGET.
        target: process.env.API_PROXY_TARGET || 'http://127.0.0.1:8000',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
})
