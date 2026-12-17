import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'
import { vocs } from 'vocs/vite'

export default defineConfig({
  publicDir: 'docs/public',
  build: { outDir: 'docs/dist' },
  plugins: [
    react(),
    vocs(),
    {
      // Vocs 2.14.1 bundles Scalar and its localStorage auth store behind this
      // provider. Keep the reference and samples, with no live client or Try UI.
      name: 'hpm-read-only-openapi',
      enforce: 'pre',
      transform(_code, id) {
        if (!/\/vocs\/(?:dist|src)\/react\/internal\/openapi\/Playground\.client\.(?:js|tsx)$/.test(id))
          return
        return `
          export function PlaygroundProvider({ children }) { return children }
          export function TestRequestButton() { return null }
        `
      },
    },
  ],
})
