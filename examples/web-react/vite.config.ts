import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    // native example apps (emulator/simulator) reach the dev server over LAN
    host: true,
  },
})
