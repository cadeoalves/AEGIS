import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { readFileSync } from 'node:fs'

const frontendVersion = process.env.AEGIS_BUILD_VERSION || JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')).version
if (!/^[0-9A-Za-z.+-]+$/.test(frontendVersion)) throw new Error('Invalid frontend build version')

export default defineConfig({
  plugins: [vue(), { name: 'aegis-build-identity', transformIndexHtml: {
    order: 'post',
    handler: html => ({
      html: html.replace(/(\/assets\/(?:app\.js|style\.css))(?=")/g, '$1?v=' + encodeURIComponent(frontendVersion)),
      tags: [{ tag: 'meta', attrs: { name: 'aegis-build-version', content: frontendVersion }, injectTo: 'head' }]
    })
  } }],
  base: '/',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    cssCodeSplit: false,
    assetsInlineLimit: 0,
    rollupOptions: {
      output: {
        entryFileNames: 'assets/app.js',
        chunkFileNames: 'assets/[name].js',
        assetFileNames: (assetInfo) => {
          if (assetInfo.name && assetInfo.name.endsWith('.css')) return 'assets/style.css'
          return 'assets/[name][extname]'
        }
      }
    }
  }
})
