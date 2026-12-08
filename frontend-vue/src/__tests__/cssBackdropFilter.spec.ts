// @vitest-environment node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { build } from 'vite';
import ui from '@nuxt/ui/vite';

interface CompiledCssRule {
  selector: string;
  body: string;
}

function extractLeafCssRules(css: string): CompiledCssRule[] {
  const rules: CompiledCssRule[] = [];
  const rulePattern = /([^{}]+)\{([^{}]+)\}/g;
  let match: RegExpExecArray | null;
  while ((match = rulePattern.exec(css)) !== null) {
    rules.push({
      selector: match[1].trim(),
      body: match[2],
    });
  }
  return rules;
}

describe('Vite + LightningCSS backdrop-filter emission', () => {
  it('emits standard backdrop-filter alongside -webkit-backdrop-filter on every frosted surface', { timeout: 30000 }, async () => {
    const frontendRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
    const styleEntry = path.resolve(frontendRoot, 'src/style.css');

    const buildOutput = await build({
      configFile: false,
      root: frontendRoot,
      logLevel: 'silent',
      plugins: [
        ui({
          colorMode: false,
          dts: false,
          autoImport: { dts: false },
          components: { dirs: [], dts: false },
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
        write: false,
        assetsInlineLimit: 0,
        rollupOptions: {
          input: styleEntry,
        },
      },
    });

    const outputs = Array.isArray(buildOutput)
      ? buildOutput
      : 'output' in buildOutput
        ? [buildOutput]
        : [];
    const compiledCss = outputs
      .flatMap((chunk) => chunk.output)
      .filter(
        (item): item is Extract<typeof item, { type: 'asset' }> =>
          item.type === 'asset' && item.fileName.endsWith('.css'),
      )
      .map((item) =>
        typeof item.source === 'string' ? item.source : new TextDecoder().decode(item.source),
      )
      .join('\n');

    expect(compiledCss.length).toBeGreaterThan(1000);

    const leafRules = extractLeafCssRules(compiledCss);
    const webkitOnlyRules = leafRules.filter((rule) => {
      const hasWebkit = /(?:^|;)\s*-webkit-backdrop-filter\s*:/.test(rule.body);
      const hasStandard = /(?:^|;)\s*backdrop-filter\s*:/.test(rule.body);
      return hasWebkit && !hasStandard;
    });
    expect(webkitOnlyRules).toEqual([]);

    const requiredCustomFrostedSelectors = [
      '.top-hud',
      '.mobile-bottom-bar',
      '.drawer-backdrop',
      '.modal-backdrop',
      '.sidebar-mobile-backdrop',
    ];

    for (const selectorNeedle of requiredCustomFrostedSelectors) {
      const matching = leafRules.filter(
        (rule) =>
          rule.selector.includes(selectorNeedle) &&
          /(?:^|;)\s*backdrop-filter\s*:[^;]*blur\(/.test(rule.body) &&
          /(?:^|;)\s*-webkit-backdrop-filter\s*:[^;]*blur\(/.test(rule.body),
      );
      expect(
        matching.length,
        `Expected standard backdrop-filter and -webkit-backdrop-filter blur() in compiled rule for ${selectorNeedle}`,
      ).toBeGreaterThan(0);
    }

    const requiredUtilityFrostedSelectors = ['.backdrop-blur-sm', '.backdrop-blur-md'];
    for (const selectorNeedle of requiredUtilityFrostedSelectors) {
      const matching = leafRules.filter(
        (rule) =>
          rule.selector === selectorNeedle &&
          /--tw-backdrop-blur\s*:\s*blur\(/.test(rule.body) &&
          /(?:^|;)\s*backdrop-filter\s*:[^;]*var\(--tw-backdrop-blur/.test(rule.body) &&
          /(?:^|;)\s*-webkit-backdrop-filter\s*:[^;]*var\(--tw-backdrop-blur/.test(rule.body),
      );
      expect(
        matching.length,
        `Expected Tailwind utility ${selectorNeedle} to emit both -webkit-backdrop-filter and standard backdrop-filter`,
      ).toBeGreaterThan(0);
    }
  });
});
