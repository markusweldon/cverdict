/**
 * CVE nicknames (v1/names.json): "Log4Shell", "NemesIIS", "Copy Fail".
 *
 * Three sources, and a name is shown only when one of them is strong enough on its own or two
 * independent ones agree:
 *
 *   curated   pipeline/data/names.json, reviewed in pull requests. Always accepted; it can also
 *             block a wrong name.
 *   wikidata  A Wikidata vulnerability item with that CVE ID. Accepted alone when the item has an
 *             English Wikipedia article (patrolled); otherwise it counts as one source.
 *   news      A security news or research site that puts the name next to the CVE ID in a headline
 *             or summary ("NemesIIS (CVE-2026-142748)", "CVE-2026-99362, known as NFS2ROOT").
 *             Each site counts once. Sightings are remembered in the state file, since a feed
 *             only holds its last few dozen items.
 *
 * Names are for display and search only: nothing here feeds a score, tier or chip.
 */
import { BRAND, REPO_URL } from '../../shared/brand';
import { SCHEMA_VERSION, type NameEntry, type NameSource, type NamesFile } from '../../shared/contract';
import { WIKIDATA } from './config';
import type { FeedItem, WikidataName } from './sources/names';
import { readFileSync } from 'node:fs';
import type { StateSection } from './state';
import { asObject, asString } from './util/json';
import { normalizeCveId, sanitizeLine, sanitizeUrl } from './util/text';

export const CURATED_URL = `${REPO_URL}/blob/main/pipeline/data/names.json`;
export const NAMES_RULE =
  `A name is shown when the ${BRAND.name} curated list gives it, when Wikidata gives it and has an English Wikipedia article about it, or when two independent sources put it next to the CVE ID (Wikidata and security news sites, each site once). Names never change a score.`;

/** News sightings are kept this long (a famous name keeps its receipts for a year). */
export const SIGHTING_DAYS = 400;
/** Most sightings kept in the state file. */
const SIGHTING_MAX = 3_000;
/** Most sources listed per name. */
const SOURCES_MAX = 6;

/** A news site that put `name` next to `cve`. */
export interface Sighting {
  cve: string;
  name: string;
  site: string;
  host: string;
  url: string;
  title: string;
  /** YYYY-MM-DD this pipeline first saw it. */
  seen: string;
}

export interface CuratedName {
  cve: string;
  name: string;
}
export interface CuratedList {
  names: CuratedName[];
  /** Names never shown for a CVE (a wrong Wikidata label, a product name a site used). */
  blocked: CuratedName[];
}

// ── What looks like a name ─────────────────────────────────────────────────────────────────

const CVE = 'CVE-\\d{4}-\\d{4,7}';
const TOKEN = "[\\p{L}\\p{N}](?:[\\p{L}\\p{N}'’+-]*[\\p{L}\\p{N}])?";
const PHRASE = `${TOKEN}(?: ${TOKEN}){0,2}`;

/** Words that describe a flaw rather than name it: a candidate made of them, or starting with one, is not a name. */
const GENERIC = new Set(
  (
    'a an the this that its new old critical high severe major serious remote local code execution rce lpe bypass authentication auth unauthenticated ' +
    'injection command sql xss ssrf csrf xxe idor overflow buffer heap stack escalation privilege privileges elevation attack attacks exploit exploits ' +
    'exploited exploitation exploiting vulnerability vulnerabilities vuln flaw flaws bug bugs issue issues zero-day zero day 0-day patch patched patches ' +
    'update updates fix fixed security advisory cve cvss score part analysis poc proof concept research report summary overview faq frequently asked ' +
    'questions about details technical deep dive dos denial service memory corruption use-after-free path traversal deserialization disclosure ' +
    'information leak spoofing tampering hijacking takeover chain chained and or of in on for to with via from by kernel linux windows microsoft'
  ).split(' '),
);

/** Words no nickname contains: dates and the verbs around them ("Published Nov 17"). */
const NEVER = new Set(
  (
    'published released disclosed reported discovered added fixed updated assigned reserved rejected tracked rated scored ' +
    'jan feb mar apr jun jul aug sep sept oct nov dec january february march april may june july august september october november december'
  ).split(' '),
);

/** Mixed case inside the word ("NemesIIS", "vBulletin2Shell") or letters with digits ("NFS2ROOT", "Log4Shell"). */
export function isCoined(token: string): boolean {
  const lettersAndDigits = /\p{L}/u.test(token) && /\p{N}/u.test(token);
  const innerCapital = /\p{Ll}/u.test(token) && /\p{Lu}/u.test(token.slice(1));
  return lettersAndDigits || innerCapital;
}

/** A plausible nickname: 3 to 40 characters of letters, digits and a few joiners, not a CVE ID or a description. */
export function plausibleName(name: string): boolean {
  if (name.length < 3 || name.length > 40) return false;
  if (!/^[\p{L}\p{N}][\p{L}\p{N} .'’+&-]*[\p{L}\p{N}]$/u.test(name)) return false;
  if (/^CVE-/i.test(name) || /^\d[\d.]*$/.test(name)) return false;
  const words = name.toLowerCase().split(/[\s]+/);
  if (GENERIC.has(words[0]!) || words.every((w) => GENERIC.has(w))) return false;
  if (words.some((w) => NEVER.has(w))) return false;
  return true;
}

/** Comparison key: letters and digits only, lower case ("IIS2Bleed" and "iis2bleed" agree). */
export const nameKey = (name: string) => name.toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');

/** Wikidata labels sometimes carry the kind of thing ("DROWN attack", "ROCA vulnerability"). */
export function cleanLabel(label: string): string {
  const cut = label.replace(/\s+(?:attack|vulnerability)$/i, '');
  return cut.length >= 3 ? cut : label;
}

/** Leading words of `phrase` that read as a name (capitalised, coined or numeric), up to the first that does not. */
function leadingName(phrase: string): string {
  const out: string[] = [];
  for (const word of phrase.split(' ')) {
    if (!/^[\p{Lu}\p{N}]/u.test(word) && !isCoined(word)) break;
    out.push(word);
  }
  return out.join(' ');
}

const RE = {
  /** NemesIIS (CVE-2026-142748) */
  before: new RegExp(`(?<![\\p{L}\\p{N}'’+-])(${TOKEN})\\s*\\(\\s*(${CVE})\\s*\\)`, 'gu'),
  /** (NemesIIS CVE-2026-142748) */
  inside: new RegExp(`\\(\\s*(${TOKEN})\\s+(${CVE})\\s*\\)`, 'gu'),
  /** CVE-2026-142748 (NemesIIS) */
  after: new RegExp(`(${CVE})\\s*\\(\\s*(${PHRASE})\\s*\\)`, 'gu'),
  /** “NemesIIS” CVE-2026-142748 */
  quoted: new RegExp(`["“‘](${PHRASE})["”’]\\s*\\(?\\s*(${CVE})`, 'gu'),
  /** …dubbed NemesIIS… / known as “Copy Fail” (with exactly one CVE ID in the sentence) */
  called: new RegExp(`\\b(?:dubbed|codenamed|code-named|nicknamed|called|known as)\\s+(?:["“‘](${PHRASE})["”’]|(${PHRASE}))`, 'giu'),
};

/** (CVE, name) pairs one item's text gives, deduplicated by CVE and name key. */
export function namesInText(text: string): { cve: string; name: string }[] {
  const out = new Map<string, { cve: string; name: string }>();
  const add = (cve: string | undefined, name: string | undefined) => {
    const id = normalizeCveId(cve);
    const n = name?.trim();
    if (!id || !n || !plausibleName(n)) return;
    out.set(`${id}|${nameKey(n)}`, { cve: id, name: n });
  };
  for (const m of text.matchAll(RE.before)) if (isCoined(m[1]!)) add(m[2], m[1]);
  for (const m of text.matchAll(RE.inside)) if (isCoined(m[1]!)) add(m[2], m[1]);
  for (const m of text.matchAll(RE.after)) add(m[1], leadingName(m[2]!) === m[2] ? m[2] : undefined);
  for (const m of text.matchAll(RE.quoted)) add(m[2], m[1]);
  for (const sentence of text.split(/(?<=[.!?])\s+/)) {
    const ids = new Set(sentence.match(new RegExp(CVE, 'g')) ?? []);
    if (ids.size !== 1) continue;
    const [cve] = ids;
    for (const m of sentence.matchAll(RE.called)) add(cve, m[1] ?? leadingName(m[2]!));
  }
  return [...out.values()];
}

/** Every (CVE, name, site) sighting in this run's feed items, dated `today`. */
export function extractSightings(items: readonly FeedItem[], today: string): Sighting[] {
  const out = new Map<string, Sighting>();
  for (const item of items) {
    for (const { cve, name } of namesInText(item.text)) {
      const key = `${cve}|${nameKey(name)}|${item.host}`;
      if (!out.has(key)) out.set(key, { cve, name, site: item.site, host: item.host, url: item.url, title: item.title, seen: today });
    }
  }
  return [...out.values()];
}

// ── State: sightings carried between runs ──────────────────────────────────────────────────

function parseSighting(value: unknown): Sighting | null {
  const o = asObject(value);
  const cve = normalizeCveId(o?.cve);
  const name = sanitizeLine(o?.name, 80);
  const site = sanitizeLine(o?.site, 80);
  const host = asString(o?.host);
  const url = sanitizeUrl(o?.url);
  const title = sanitizeLine(o?.title, 300);
  const seen = asString(o?.seen);
  if (!cve || !name || !site || !host || !url || !seen || !/^\d{4}-\d{2}-\d{2}$/.test(seen)) return null;
  return { cve, name, site, host, url, title, seen };
}

export const NAMES_SECTION: StateSection<Sighting[]> = {
  key: 'names',
  version: 1,
  parse(data) {
    if (!Array.isArray(data)) return null;
    return data.map(parseSighting).filter((s): s is Sighting => s !== null);
  },
};

/** Previous sightings plus new ones: the first sighting per CVE, name and site wins; old ones expire. */
export function mergeSightings(previous: readonly Sighting[] | null, fresh: readonly Sighting[], today: string): Sighting[] {
  const cutoff = new Date(Date.parse(`${today}T00:00:00Z`) - SIGHTING_DAYS * 86_400_000).toISOString().slice(0, 10);
  const out = new Map<string, Sighting>();
  for (const s of [...(previous ?? []), ...fresh]) {
    if (s.seen < cutoff) continue;
    const key = `${s.cve}|${nameKey(s.name)}|${s.host}`;
    const prev = out.get(key);
    if (!prev || s.seen < prev.seen) out.set(key, s);
  }
  return [...out.values()].sort((a, b) => b.seen.localeCompare(a.seen) || a.cve.localeCompare(b.cve) || a.host.localeCompare(b.host)).slice(0, SIGHTING_MAX).reverse();
}

// ── The curated list ───────────────────────────────────────────────────────────────────────

/** Parse pipeline/data/names.json. Invalid entries are dropped and reported. */
export function parseCurated(doc: unknown): { list: CuratedList; problems: string[] } {
  const problems: string[] = [];
  const root = asObject(doc);
  const read = (key: 'names' | 'blocked'): CuratedName[] => {
    const arr = root?.[key];
    if (!Array.isArray(arr)) {
      problems.push(`"${key}" is not an array`);
      return [];
    }
    return arr.flatMap((v, i) => {
      const o = asObject(v);
      const cve = normalizeCveId(o?.cve);
      const name = sanitizeLine(o?.name, 80);
      if (!cve || !name || (key === 'names' && !plausibleName(name))) {
        problems.push(`${key}[${i}] is not a valid CVE ID and name`);
        return [];
      }
      return [{ cve, name }];
    });
  };
  return { list: { names: read('names'), blocked: read('blocked') }, problems };
}

/** Read the curated list from the repository. A missing or broken file gives an empty list and a problem. */
export function loadCurated(file: URL | string = new URL('../data/names.json', import.meta.url)): { list: CuratedList; problems: string[] } {
  try {
    return parseCurated(JSON.parse(readFileSync(file, 'utf8')));
  } catch (e) {
    return { list: { names: [], blocked: [] }, problems: [`unreadable (${(e as Error).message})`] };
  }
}

// ── Building v1/names.json ─────────────────────────────────────────────────────────────────

export interface NamesInput {
  /** Null when Wikidata could not be read and no copy is cached. */
  wikidata: readonly WikidataName[] | null;
  sightings: readonly Sighting[];
  curated: CuratedList;
  /**
   * Vendor and product names of each CVE this run knows. A candidate that is one of them is a
   * product, not a nickname ("TeamCity (CVE-…)"). News names are only kept for CVEs listed here.
   */
  products: ReadonlyMap<string, readonly string[]>;
  generatedAt: string;
}

interface Candidate {
  cve: string;
  key: string;
  spellings: Map<string, number>;
  curated: string | null;
  wikidata: WikidataName | null;
  news: Sighting[];
}

/** True when `name` is the CVE's vendor or product, or one word of them. */
function isProductName(name: string, products: readonly string[] | undefined): boolean {
  if (!products) return false;
  const key = nameKey(name);
  for (const p of products) {
    if (nameKey(p) === key) return true;
    for (const word of p.split(/[\s/,()]+/)) if (word && nameKey(word) === key) return true;
  }
  return false;
}

export function buildNames({ wikidata, sightings, curated, products, generatedAt }: NamesInput): NamesFile {
  const blocked = new Set(curated.blocked.map((b) => `${b.cve}|${nameKey(b.name)}`));
  const candidates = new Map<string, Candidate>();
  const candidate = (cve: string, name: string): Candidate | null => {
    const key = nameKey(name);
    if (!key || blocked.has(`${cve}|${key}`)) return null;
    const id = `${cve}|${key}`;
    let c = candidates.get(id);
    if (!c) {
      c = { cve, key, spellings: new Map(), curated: null, wikidata: null, news: [] };
      candidates.set(id, c);
    }
    c.spellings.set(name, (c.spellings.get(name) ?? 0) + 1);
    return c;
  };

  for (const n of curated.names) {
    const c = candidate(n.cve, n.name);
    if (c) c.curated = n.name;
  }
  for (const item of wikidata ?? []) {
    const name = cleanLabel(item.name);
    if (!plausibleName(name)) continue;
    for (const cve of item.cves) {
      if (isProductName(name, products.get(cve))) continue;
      const c = candidate(cve, name);
      if (c && !c.wikidata) c.wikidata = item;
    }
  }
  for (const s of sightings) {
    if (!products.has(s.cve) || isProductName(s.name, products.get(s.cve))) continue;
    const c = candidate(s.cve, s.name);
    if (c && !c.news.some((n) => n.host === s.host)) c.news.push(s);
  }

  const accepted = [...candidates.values()].filter((c) => c.curated !== null || (c.wikidata?.article ?? null) !== null || (c.wikidata ? 1 : 0) + c.news.length >= 2);
  const weight = (c: Candidate) => (c.curated ? 1_000 : 0) + (c.wikidata?.article ? 100 : 0) + (c.wikidata ? 1 : 0) + c.news.length;
  const best = new Map<string, Candidate>();
  for (const c of accepted) {
    const prev = best.get(c.cve);
    if (!prev || weight(c) > weight(prev)) best.set(c.cve, c);
  }

  const names: NameEntry[] = [...best.values()]
    .sort((a, b) => a.cve.localeCompare(b.cve))
    .map((c) => ({ cve: c.cve, name: c.curated ?? spelling(c), sources: sources(c) }));
  return { schema_version: SCHEMA_VERSION, generated_at: generatedAt, rule: NAMES_RULE, names };
}

/** The spelling most sources use; one with capitals wins a tie ("IIS2Bleed" over "iis2bleed"). */
function spelling(c: Candidate): string {
  return [...c.spellings].sort((a, b) => b[1] - a[1] || Number(/\p{Lu}/u.test(b[0])) - Number(/\p{Lu}/u.test(a[0])) || a[0].localeCompare(b[0]))[0]![0];
}

function sources(c: Candidate): NameSource[] {
  const out: NameSource[] = [];
  if (c.curated) out.push({ kind: 'curated', site: BRAND.name, url: CURATED_URL });
  if (c.wikidata?.article) out.push({ kind: 'wikidata', site: 'Wikipedia', url: c.wikidata.article });
  if (c.wikidata) out.push({ kind: 'wikidata', site: 'Wikidata', url: WIKIDATA.itemUrl(c.wikidata.qid) });
  const news = [...c.news].sort((a, b) => a.seen.localeCompare(b.seen) || a.site.localeCompare(b.site));
  for (const s of news) out.push({ kind: 'news', site: s.site, url: s.url, title: s.title, seen: s.seen });
  return out.slice(0, SOURCES_MAX);
}
