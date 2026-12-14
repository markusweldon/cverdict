/**
 * Nickname sources for v1/names.json (names.ts):
 *
 *   wikidata  Wikidata items that are a vulnerability with a CVE ID (P3587), with their English
 *             label and English Wikipedia article (CC0-1.0), once a day.
 *   news      Security news and research feeds: each item's headline, summary and link, hourly.
 *
 * Neither feeds a score, chip or unknown: an outage only means no new names this run.
 */
import type { SourceStatus } from '../../../shared/contract';
import { NEWS, NEWS_FEEDS, WIKIDATA, type NewsFeed, type SanityLimits } from '../config';
import type { HttpClient, Parsed } from '../util/http';
import { asObject, asString, parseJson } from '../util/json';
import { clip, normalizeCveId, sanitizeLine, sanitizeText, sanitizeUrl } from '../util/text';
import { requireAtLeast, SanityError, statusFromFetch, type SourceResult } from './source';

/** One Wikidata item: a vulnerability with its English label and CVE IDs. */
export interface WikidataName {
  /** "Q125498109". */
  qid: string;
  /** English label, e.g. "Heartbleed". */
  name: string;
  /** Sorted CVE IDs (P3587). */
  cves: string[];
  /** The English Wikipedia article about it, if any. */
  article: string | null;
}

/** One feed item, as plain text. */
export interface FeedItem {
  site: string;
  host: string;
  url: string;
  title: string;
  /** Headline, then summary (or the post itself when the feed carries it), at most TEXT_MAX characters. */
  text: string;
  /** YYYY-MM-DD, when the feed dates it. */
  published: string | null;
}

/** Plain text kept per item: enough for a long post's opening sections, where names are given. */
const TEXT_MAX = 12_000;
const NAME_MAX = 80;

/** Parse a SPARQL JSON result of WIKIDATA's query into items, grouped by Q-id. */
export function parseWikidata(doc: unknown): WikidataName[] {
  const bindings = asObject(asObject(doc)?.results)?.bindings;
  if (!Array.isArray(bindings)) throw new Error('Wikidata: missing results.bindings');
  const items = new Map<string, WikidataName>();
  for (const b of bindings) {
    const row = asObject(b);
    const value = (key: string) => asString(asObject(row?.[key])?.value);
    const qid = /\/(Q\d+)$/.exec(value('item') ?? '')?.[1];
    const name = sanitizeLine(value('name'), NAME_MAX);
    const cve = normalizeCveId(value('cve'));
    if (!qid || !name || !cve) continue;
    const article = sanitizeUrl(value('article'));
    const item = items.get(qid) ?? { qid, name, cves: [], article: null };
    if (!item.cves.includes(cve)) item.cves.push(cve);
    if (article && new URL(article).hostname === 'en.wikipedia.org') item.article = article;
    items.set(qid, item);
  }
  return [...items.values()].map((i) => ({ ...i, cves: i.cves.sort() })).sort((a, b) => a.qid.localeCompare(b.qid));
}

export async function loadWikidataNames(http: HttpClient, limits: SanityLimits, signal?: AbortSignal): Promise<SourceResult<WikidataName[]>> {
  const fetched = await http.getSource({
    key: WIKIDATA.info.id,
    ext: 'json',
    urls: WIKIDATA.urls,
    parse: (body): Parsed<WikidataName[]> => {
      const items = parseWikidata(parseJson(body, WIKIDATA.info.name));
      requireAtLeast(items.length, limits.wikidataItems, 'Wikidata vulnerability items');
      return { value: items, records: items.length, version: null };
    },
    minIntervalMs: WIKIDATA.minIntervalMs,
    signal,
  });
  // The query URL is long: meta.json names the property page instead, and errors the host.
  const status = statusFromFetch(WIKIDATA.info, fetched);
  return { data: fetched.value, status: { ...status, url: WIKIDATA.info.home, error: status.error?.replaceAll(WIKIDATA.urls[0], 'query.wikidata.org') ?? null } };
}

// ── Feeds ──────────────────────────────────────────────────────────────────────────────────

const NAMED_ENTITIES: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  rsquo: '’',
  lsquo: '‘',
  rdquo: '”',
  ldquo: '“',
  ndash: '–',
  mdash: '—',
  hellip: '…',
};

/** Decode the character references a feed uses (numeric and the common named ones). */
export function decodeEntities(text: string): string {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (whole, ref: string) => {
    if (ref[0] === '#') {
      const code = ref[1] === 'x' || ref[1] === 'X' ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    }
    return NAMED_ENTITIES[ref.toLowerCase()] ?? whole;
  });
}

/** Element content as plain text: CDATA unwrapped, entities decoded, markup dropped (twice: feeds escape HTML inside XML). */
function plain(xml: string | undefined, max: number): string {
  if (!xml) return '';
  let text = xml.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');
  text = decodeEntities(text.replace(/<[^>]*>/g, ' '));
  text = decodeEntities(text.replace(/<[^>]*>/g, ' '));
  return sanitizeText(clip(text, max * 2), max).replace(/\s+/g, ' ');
}

function element(block: string, names: readonly string[]): string | undefined {
  for (const name of names) {
    const m = new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`, 'i').exec(block);
    if (m) return m[1];
  }
  return undefined;
}

function itemLink(block: string): string | null {
  const href = /<link\b[^>]*\bhref="([^"]+)"[^>]*\/?>/i.exec(block)?.[1];
  const text = element(block, ['link']);
  return sanitizeUrl(decodeEntities((href ?? text ?? '').replace(/<!\[CDATA\[|\]\]>/g, '').trim()));
}

function itemDate(block: string): string | null {
  const raw = plain(element(block, ['pubDate', 'published', 'updated', 'dc:date']), 64);
  const t = Date.parse(raw);
  return Number.isFinite(t) ? new Date(t).toISOString().slice(0, 10) : null;
}

const onHost = (url: string, host: string) => {
  const h = new URL(url).hostname.replace(/^www\./, '');
  return h === host || h.endsWith(`.${host}`);
};

/**
 * The items of an RSS 2.0 or Atom feed. Items that link off the site's own host are dropped, so a
 * receipt always points at the site it names.
 */
export function parseFeed(xml: string, feed: NewsFeed): FeedItem[] {
  const blocks = xml.match(/<item\b[\s\S]*?<\/item>|<entry\b[\s\S]*?<\/entry>/gi) ?? [];
  const items: FeedItem[] = [];
  for (const block of blocks) {
    const url = itemLink(block);
    const title = plain(element(block, ['title']), 300);
    if (!url || !title || !onHost(url, feed.host)) continue;
    const body = plain(element(block, ['description', 'summary', 'content:encoded', 'content']), TEXT_MAX);
    items.push({ site: feed.site, host: feed.host, url, title, text: clip(`${title}. ${body}`, TEXT_MAX), published: itemDate(block) });
  }
  return items;
}

/**
 * Every feed in NEWS_FEEDS, each cached on its own. The one status is ok while any feed is read;
 * its error lists the feeds that failed.
 */
export async function loadNewsFeeds(http: HttpClient, signal?: AbortSignal, feeds: readonly NewsFeed[] = NEWS_FEEDS): Promise<SourceResult<FeedItem[]>> {
  const results = await Promise.all(
    feeds.map(async (feed) => {
      const fetched = await http.getSource({
        key: `news-${feed.host}`,
        ext: 'xml',
        urls: [feed.url],
        parse: (body): Parsed<FeedItem[]> => {
          const items = parseFeed(body.toString('utf8'), feed);
          if (items.length === 0) throw new SanityError(`${feed.site}: no items`);
          const newest = items.reduce<string | null>((m, i) => (i.published && (!m || i.published > m) ? i.published : m), null);
          return { value: items, records: items.length, version: newest };
        },
        minIntervalMs: NEWS.minIntervalMs,
        signal,
      });
      return { feed, fetched };
    }),
  );
  const ok = results.filter((r) => r.fetched.value !== null);
  const items = ok.flatMap((r) => r.fetched.value!);
  const failed = results.filter((r) => r.fetched.value === null).map((r) => `${r.feed.site}: ${(r.fetched.error ?? 'unavailable').replaceAll(`${r.feed.url}: `, '')}`);
  const fetchedAt = ok.map((r) => r.fetched.fetchedAt).filter((t): t is string => t !== null).sort().at(-1) ?? null;
  const status: SourceStatus = {
    ...statusFromFetch(NEWS.info, { value: null, url: NEWS.info.home, fetchedAt, stale: false, records: null, version: null, error: null }),
    ok: ok.length > 0,
    stale: results.some((r) => r.fetched.stale),
    records: items.length,
    upstream_version: `${ok.length} of ${feeds.length} feeds`,
    error: failed.length ? failed.join('; ') : null,
  };
  return { data: ok.length ? items : null, status };
}
