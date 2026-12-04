// Measures the advance widths of the fonts the SVGs embed (Geist and Geist Mono, and the brand faces
// shared with openfix.dev: Space Grotesk for titles, JetBrains Mono for labels) and writes
// tools/brand/metrics.json, which build.mjs uses to lay out text. Run it only when the fonts
// change; it needs Playwright (npx playwright install chromium):
//   node tools/brand/metrics.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const require = createRequire(join(ROOT, 'package.json'));
let chromium;
try {
  ({ chromium } = require('playwright'));
} catch {
  ({ chromium } = await import('playwright'));
}
const file = (pkg, name) => readFileSync(join(ROOT, 'node_modules', pkg, 'files', name)).toString('base64');
const SANS = file('@fontsource-variable/geist', 'geist-latin-wght-normal.woff2');
const MONO = file('@fontsource-variable/geist-mono', 'geist-mono-latin-wght-normal.woff2');
const brand = (name) => readFileSync(join(ROOT, 'site/src/fonts', name)).toString('base64');
const DISPLAY = { 500: brand('space-grotesk-latin-500-normal.woff2'), 700: brand('space-grotesk-latin-700-normal.woff2') };
const LABEL = { 500: brand('jetbrains-mono-latin-500-normal.woff2'), 700: brand('jetbrains-mono-latin-700-normal.woff2') };
const BRAND_WEIGHTS = [500, 700];
const CHARS = [...Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i)), ...'·→←↑↓×≥≤’‘“”…≠%°–•✓'].join('');
const WEIGHTS = [400, 500, 600, 700];

const browser = await chromium.launch();
const page = await browser.newPage();
await page.setContent(`<style>
@font-face{font-family:S;src:url(data:font/woff2;base64,${SANS}) format('woff2');font-weight:100 900}
@font-face{font-family:M;src:url(data:font/woff2;base64,${MONO}) format('woff2');font-weight:100 900}
${BRAND_WEIGHTS.map((w) => `@font-face{font-family:D;src:url(data:font/woff2;base64,${DISPLAY[w]}) format('woff2');font-weight:${w}}@font-face{font-family:L;src:url(data:font/woff2;base64,${LABEL[w]}) format('woff2');font-weight:${w}}`).join('\n')}
</style><span style="font-family:S">a</span><span style="font-family:M">a</span><span style="font-family:D">a</span><span style="font-family:L">a</span>`);
const out = await page.evaluate(
  async ({ chars, weights, brandWeights }) => {
    await document.fonts.ready;
    for (const w of weights) for (const f of ['S', 'M']) await document.fonts.load(`${w} 100px ${f}`);
    for (const w of brandWeights) for (const f of ['D', 'L']) await document.fonts.load(`${w} 100px ${f}`);
    const ctx = document.createElement('canvas').getContext('2d');
    const res = { unitsPerEm: 1000, sans: {}, mono: {}, display: {}, label: {} };
    for (const [key, fam, ws] of [['sans', 'S', weights], ['mono', 'M', weights], ['display', 'D', brandWeights], ['label', 'L', brandWeights]]) {
      for (const w of ws) {
        ctx.font = `${w} 1000px ${fam}`;
        const row = {};
        for (const ch of chars) row[ch] = Math.round(ctx.measureText(ch).width);
        res[key][w] = row;
      }
    }
    return res;
  },
  { chars: CHARS, weights: WEIGHTS, brandWeights: BRAND_WEIGHTS },
);
await browser.close();
writeFileSync(join(HERE, 'metrics.json'), JSON.stringify(out) + '\n');
console.log('wrote tools/brand/metrics.json');
