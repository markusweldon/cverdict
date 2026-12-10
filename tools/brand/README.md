# CVErdict brand images

The README's logo, diagrams, screenshots, demo GIF, the repository's social preview and the site's share image are made by
the scripts in this folder, from the site's own tokens, fonts and icons and from real data. Do not
hand-edit the files in `docs/assets/`; change a script and run it again.

| Command | Writes | Needs |
| --- | --- | --- |
| `npm run brand` | `docs/assets/*-dark.svg`, `social-preview.svg` (1280x640) and `og-site.svg` (1200x630, the site's share image) | nothing beyond `npm ci`; reads the live data branch, and OWASP NodeGoat's lockfile at a pinned commit for `check-terminal-*` |
| `npm run brand -- --data <dir>` | the same, from a local data tree (`site/public/data`, a pipeline `--out`) | |
| `node tools/brand/render.mjs` | `docs/assets/social-preview.png` (1280x640), to upload in the repository's settings | Playwright with Chromium |
| `node tools/og/render.mjs` | `site/public/og/site.png` from `og-site.svg` (256 colours, under 120 KB), the tier images and `shared/share-images.ts` | `npm --prefix tools/og ci`, Playwright |
| `node tools/brand/render.mjs --preview <dir>` | also every SVG as a 2x PNG on GitHub's light and dark page colours, to check by eye | Playwright |
| `node tools/brand/screens.mjs --url <site>` | `docs/assets/screens/*.webp`, `docs/assets/demo-dark.gif` and `docs/assets/check-repo-dark.gif` from a running production build | Playwright, ffmpeg, git |
| `node tools/brand/metrics.mjs` | `tools/brand/metrics.json`, the font widths `build.ts` lays text out with; only when the fonts change | Playwright |

For the screenshots, build the site (`npm run build`) and serve `site/dist` with `/data/` pointing
at a data tree, for example `npm run preview` after `npm run pipeline` or `npm run mock`. The page
clock is set nine minutes after the data's `generated_at`. The repository check GIF and the terminal
image both check OWASP NodeGoat, an intentionally vulnerable app, at the same pinned commit: the GIF
replays GitHub's answers from that commit (fetched with git), so it needs no API quota and shows the
same files as the terminal.

When the data changes, rerun `npm run brand`, `render.mjs` and `screens.mjs` together and update the
numbers and dates in the README text and alt text to the same run: `build.ts` prints the counts it
used.

## Rules

- **Real numbers only.** Every count comes from `meta.json`, `stats.json`, `receipts.json`,
  `batches.json` or a CVE shard, and every image names the run it shows. Points and thresholds come
  from `shared/model.ts`, `shared/contract.ts` and `site/src/state.ts`.
- **The site's look.** Colours are read from `site/src/styles/tokens.css` (`:root`), icons from `site/src/components/icons.tsx`, and the mark
  is the site's: a flat noise floor with one signal spike rising out of it.
- **Dark only, on its own card.** The site is dark only (like openfix.dev), and so is every image:
  each sits on its own rounded dark card, so it reads the same on GitHub's light and dark pages.
  The screenshots and the GIFs are dark too.
- **Phones too.** The hero (`signal-*`) and the scoring card also come in a 540-wide
  `*-narrow-*` version that `<picture>` shows below 600 px, so their text stays readable on
  GitHub's mobile layout. The other diagrams scale down; their alt text carries every number.
- **The site's waterfall.** The waterfall in `signal-*` and the share images is drawn the way
  `site/src/components/Waterfall.tsx` draws it: 2-hour slots, ticks by the square root of the
  count, lit ticks on top, and the ring for CVEs newly exploited in the last 72 hours.
- **One screenshot shape.** Every still is cropped to 1216 by 684 CSS px (16:9, 2x) below the
  site header, starting at the part of the page that matters.
- **Safe on GitHub.** No scripts, no external references, no `foreignObject`. The fonts are embedded
  as data URIs, so the text looks the same in GitHub's image sandbox as on the site.
- **Plain copy.** Short sentences, no em dashes. Each image has full alt text in the README that
  carries every number it shows.

## Colour

| Token | Dark | Light | Means |
| --- | --- | --- | --- |
| `--accent` | `#c6f432` | `#4d7c0f` | the signal, what is worth your time; the mark |
| `--exploited` | `#ff4d4f` | `#d92d20` | Exploited |
| `--likely` | `#ff8a3d` | `#c2410c` | Likely next |
| `--watch` | `#f5c542` | `#a16207` | Watch |
| `--quiet` / `--muted` | `#3a3f47` / `#8a919c` | `#9ca3af` / `#5b616b` | Quiet, noise |
| `--ai` | `#8b7cff` | `#6d28d9` | AI credits, CISA SSVC, the MCP server |
| `--bg` | `#0a0b0d` | `#fafaf9` | card background |

## Type

Geist for text and Geist Mono for IDs, paths, numbers in tables and eyebrows, both under the SIL
Open Font License 1.1 (see [ATTRIBUTIONS.md](../../ATTRIBUTIONS.md#fonts)). The wordmark sets
"CVE" in Geist 600 and "rdict" in Geist 400.
