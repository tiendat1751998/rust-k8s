import { fileURLToPath, URL } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import vue from '@vitejs/plugin-vue';
import ui from '@nuxt/ui/vite';

function stubNuxtUiRuntimeColorsPlugin(): Plugin {
  return {
    name: 'k8sagents-stub-nuxt-ui-runtime-colors',
    enforce: 'pre',
    load(id) {
      const normalized = id.split('?')[0]?.replaceAll('\\', '/') ?? '';
      if (normalized.endsWith('/@nuxt/ui/dist/runtime/plugins/colors.js')) {
        return 'export default { install() {} };';
      }
      return null;
    },
  };
}

export default defineConfig({
  plugins: [
    stubNuxtUiRuntimeColorsPlugin(),
    vue(),
    ui({
      colorMode: false,
      autoImport: {
        dts: 'src/types/auto-imports.d.ts',
      },
      components: {
        dirs: [],
        dts: 'src/types/components.d.ts',
      },
      theme: {
        colors: ['primary', 'secondary', 'success', 'info', 'warning', 'error'],
      },
      ui: {
        colors: {
          primary: 'sky',
          secondary: 'cyan',
          info: 'sky',
          success: 'emerald',
          warning: 'amber',
          error: 'rose',
          neutral: 'zinc',
        },
      },
    }),
  ],
  build: {
    assetsInlineLimit: 0,
    rollupOptions: {
      output: {
        manualChunks(id: string): string | undefined {
          const normalized = id.replaceAll('\\', '/');
          if (
            normalized.includes('/src/views/SecurityCenterView.vue') ||
            normalized.includes('/src/components/secops/')
          ) {
            return 'view-secops';
          }
          if (normalized.includes('/src/views/NetworkingCenterView.vue')) {
            return 'view-networking';
          }
          if (normalized.includes('/src/views/DatabasesCenterView.vue')) {
            return 'view-databases';
          }
          if (normalized.includes('/src/views/CicdCenterView.vue')) {
            return 'view-cicd';
          }
          if (!normalized.includes('/node_modules/')) {
            return undefined;
          }
          if (normalized.includes('/node_modules/@xterm/')) {
            return 'vendor-xterm';
          }
          if (normalized.includes('/node_modules/uplot/')) {
            return 'vendor-uplot';
          }
          if (normalized.includes('/node_modules/@tanstack/')) {
            return 'vendor-table';
          }
          if (normalized.includes('/node_modules/@iconify')) {
            return 'vendor-icons';
          }
          if (
            normalized.includes('/node_modules/@nuxt/ui/') ||
            normalized.includes('/node_modules/reka-ui/') ||
            normalized.includes('/node_modules/tailwind-variants/')
          ) {
            return 'vendor-ui';
          }
          if (
            normalized.includes('/node_modules/vue/') ||
            normalized.includes('/node_modules/@vue/') ||
            normalized.includes('/node_modules/vue-router/') ||
            normalized.includes('/node_modules/pinia/')
          ) {
            return 'vendor-vue';
          }
          return undefined;
        },
      },
    },
  },
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    host: '127.0.0.1',
    port: 3000,
    strictPort: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
        ws: true,
      },
      '/ws': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
        ws: true,
      },
      '/healthz': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
      },
      '/readyz': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
      },
    },
  },
});
