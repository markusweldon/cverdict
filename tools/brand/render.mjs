// Renders docs/assets/social-preview.svg to docs/assets/social-preview.png (1280x640) for the
// repository's social preview (Settings, General, Social preview), and the same picture to
// site/public/og/site.png (1200x630) for links to the site. With --preview <dir> it also
// renders every SVG in docs/assets/ at 2x on GitHub's light and dark page colours, loaded through
// <img> as GitHub shows them, so they can be checked by eye. Needs Playwright with Chromium:
//   node tools/brand/render.mjs [--preview <dir>]
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const ASSETS = join(ROOT, 'docs', 'assets');
const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require('playwright'));
} catch {
  ({ chromium } = await import('playwright'));
}
const i = process.argv.indexOf('--preview');
const preview = i > 0 ? process.argv[i + 1] : null;

const TMP = mkdtempSync(join(tmpdir(), 'cverdict-brand-'));
const browser = await chromium.launch();
async function shot(file, out, { scale, bg, width }) {
  const page = await browser.newPage({ deviceScaleFactor: scale, viewport: { width, height: 400 } });
  // A file:// page, so the <img> may load the file:// SVG.
  const html = join(TMP, 'shot.html');
  writeFileSync(html, `<body style="margin:0;background:${bg}"><img id="i" src="${pathToFileURL(join(ASSETS, file))}" style="display:block;width:${width}px"></body>`);
  await page.goto(pathToFileURL(html).href);
  await page.waitForFunction(() => { const i = document.getElementById('i'); return i.complete && i.naturalWidth > 0; });
  await page.waitForTimeout(150);
  await page.locator('#i').screenshot({ path: out, omitBackground: false });
  await page.close();
}

/** The site's own share card: the same picture, 630 high with the sides trimmed to 1200. */
async function siteCard() {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 } });
  const html = join(TMP, 'card.html');
  writeFileSync(html, `<body style="margin:0;overflow:hidden"><img id="i" src="${pathToFileURL(join(ASSETS, 'social-preview.svg'))}" style="display:block;width:1260px;margin-left:-30px"></body>`);
  await page.goto(pathToFileURL(html).href);
  await page.waitForFunction(() => { const i = document.getElementById('i'); return i.complete && i.naturalWidth > 0; });
  await page.waitForTimeout(150);
  await page.screenshot({ path: join(ROOT, 'site', 'public', 'og', 'site.png') });
  await page.close();
}

await shot('social-preview.svg', join(ASSETS, 'social-preview.png'), { scale: 1, bg: '#0a0b0d', width: 1280 });
console.log('wrote docs/assets/social-preview.png');
await siteCard();
console.log('wrote site/public/og/site.png; now run node tools/og/render.mjs to shrink it and update its hash');

if (preview) {
  mkdirSync(preview, { recursive: true });
  const github = { dark: '#0d1117', light: '#ffffff' };
  for (const f of readdirSync(ASSETS).filter((n) => n.endsWith('.svg'))) {
    // 880 px is about the width of a README on github.com; the narrow variants are for phones,
    // where the README is about 358 px wide. Every image is dark, on its own card: check it on both
    // of GitHub's page colours.
    const narrow = f.includes('-narrow-');
    for (const page of ['dark', 'light']) {
      await shot(f, join(preview, f.replace(/\.svg$/, `.on-${page}.png`)), { scale: narrow ? 3 : 2, bg: github[page], width: narrow ? 358 : f.startsWith('logo') ? 440 : 880 });
    }
  }
  console.log(`previews in ${preview}`);
}
await browser.close();
rmSync(TMP, { recursive: true, force: true });
