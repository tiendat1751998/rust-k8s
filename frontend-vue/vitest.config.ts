import { fileURLToPath, URL } from 'node:url';
import { defineConfig } from 'vitest/config';
import type { Plugin } from 'vite';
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
      dts: false,
      autoImport: {
        dts: false,
      },
      components: {
        dirs: [],
        dts: false,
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
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  test: {
    environment: 'jsdom',
    environmentOptions: {
      jsdom: {
        url: 'http://localhost:3000/',
      },
    },
    setupFiles: ['./src/test-setup.ts'],
    globals: false,
    clearMocks: true,
    testTimeout: 15_000,
  },
});
