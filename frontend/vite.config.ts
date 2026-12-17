import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The build goes into the Flask package, which serves it at http://localhost:5000.
// During `npm run dev`, API calls are passed to that Flask server.
export default defineConfig({
  plugins: [react()],
  build: { outDir: '../webapp/static', emptyOutDir: true, chunkSizeWarningLimit: 1500 },
  server: { proxy: { '/api': 'http://127.0.0.1:5000' } },
})
