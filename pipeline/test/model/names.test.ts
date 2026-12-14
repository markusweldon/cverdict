import { describe, expect, it } from 'vitest';
import { NEWS_FEEDS, type NewsFeed } from '../../src/config';
import {
  buildNames,
  cleanLabel,
  CURATED_URL,
  extractSightings,
  isCoined,
  loadCurated,
  mergeSightings,
  NAMES_SECTION,
  namesInText,
  parseCurated,
  plausibleName,
  type Sighting,
} from '../../src/names';
import { decodeEntities, parseFeed, parseWikidata, type FeedItem, type WikidataName } from '../../src/sources/names';

const feed = (host: string): NewsFeed => NEWS_FEEDS.find((f) => f.host === host)!;
const item = (host: string, text: string, url = `https://${host}/post`): FeedItem => ({ site: feed(host).site, host, url, title: text.slice(0, 40), text, published: '2026-12-10' });
const pairs = (text: string) => namesInText(text).map((p) => `${p.cve} ${p.name}`);

describe('namesInText', () => {
  it('finds a name next to its CVE ID in the ways headlines write it', () => {
    // Real headlines and summaries from the week of 2026-12-08.
    expect(pairs('NemesIIS (CVE-2026-142748), Unauthenticated Remote Code Execution in ASP.NET on .NET Framework')).toEqual(['CVE-2026-142748 NemesIIS']);
    expect(pairs('Microsoft IIS ASP.NET Remote Code Execution (NemesIIS CVE-2026-142748)')).toEqual(['CVE-2026-142748 NemesIIS']);
    expect(pairs('Analysis of Microsoft IIS flaws CVE-2026-142748 (NemesIIS), CVE-2026-145705 (IIS2Bleed) and CVE-2026-105519.')).toEqual([
      'CVE-2026-142748 NemesIIS',
      'CVE-2026-145705 IIS2Bleed',
    ]);
    expect(pairs('Active Exploitation Insights from “NemesIIS” CVE-2026-142748')).toEqual(['CVE-2026-142748 NemesIIS']);
    expect(pairs('CVE-2026-99362, known as NFS2ROOT, is an Out-of-bounds Write in the Linux kernel.')).toEqual(['CVE-2026-99362 NFS2ROOT']);
    expect(pairs('Microsoft fixed the flaw, tracked as CVE-2026-142748 and called NemesIIS, in yesterday’s monthly update.')).toEqual(['CVE-2026-142748 NemesIIS']);
    expect(pairs('The bug, dubbed “Copy Fail” and tracked as CVE-2026-31431, lets a local user write to the page cache.')).toEqual(['CVE-2026-31431 Copy Fail']);
  });

  it('ignores descriptions, products, dates and scores in brackets', () => {
    expect(pairs('JetBrains TeamCity Authentication Bypass (CVE-2026-136858)')).toEqual([]);
    expect(pairs('Patch TeamCity (CVE-2026-136858) now')).toEqual(['CVE-2026-136858 TeamCity']); // buildNames drops it: the product
    expect(pairs('DataSource connection-test SSRF (CVE-2026-93632)')).toEqual([]);
    expect(pairs('requests clarity on whether CVE-2026-129271 (Published Nov 17) is a duplicate')).toEqual([]);
    expect(pairs('The vulnerability, tracked as CVE-2026-142748 (CVSS score: 9.8), was discovered by researchers.')).toEqual([]);
    expect(pairs('NGINX HTTP/2 Use-After-Free: CVE-2026-123633')).toEqual([]);
    expect(pairs('CVE-2026-1234 (Critical) affects every release.')).toEqual([]);
  });

  it('takes "dubbed" and "called" only in a sentence with exactly one CVE ID', () => {
    expect(pairs('A cluster dubbed Plume Castle exploited the flaw.')).toEqual([]);
    expect(pairs('CVE-2026-1 and CVE-2026-2, dubbed TwinBleed, were fixed.'.replace(/CVE-2026-(\d)\b/g, 'CVE-2026-000$1'))).toEqual([]);
    expect(pairs('The issue, called NemesIIS in the advisory, is CVE-2026-142748.')).toEqual(['CVE-2026-142748 NemesIIS']);
  });
});

describe('what counts as a name', () => {
  it('coined words mix case inside the word or letters with digits', () => {
    for (const w of ['NemesIIS', 'vBulletin2Shell', 'NFS2ROOT', 'Log4Shell', 'IIS2Bleed', 'SAPBleed']) expect(isCoined(w)).toBe(true);
    for (const w of ['Heartbleed', 'SSRF', 'Bypass', 'Execution', 'GHOST']) expect(isCoined(w)).toBe(false);
  });

  it('plausible names are short, plain and not a description', () => {
    for (const n of ['NemesIIS', 'Copy Fail', 'Dirty COW', 'CitrixBleed 2', 'Blast-RADIUS', 'regreSSHion']) expect(plausibleName(n)).toBe(true);
    for (const n of ['CVE-2026-1234', 'Remote Code Execution', 'The Flaw', 'Published Nov 17', 'ab', '<script>', 'x'.repeat(41), 'HTTP/2']) expect(plausibleName(n)).toBe(false);
  });

  it('Wikidata labels lose a trailing "attack" or "vulnerability"', () => {
    expect(cleanLabel('DROWN attack')).toBe('DROWN');
    expect(cleanLabel('ROCA vulnerability')).toBe('ROCA');
    expect(cleanLabel('XZ Utils backdoor')).toBe('XZ Utils backdoor');
  });
});

describe('parseFeed and parseWikidata', () => {
  it('reads RSS items as plain text and keeps only links on the site', () => {
    const xml = `<?xml version="1.0"?><rss><channel><title>T</title>
      <item><title><![CDATA[NemesIIS (CVE-2026-142748): Critical RCE]]></title><link>https://www.rapid7.com/blog/post/nemesiis</link>
        <pubDate>Tue, 09 Dec 2026 15:00:00 +0000</pubDate><description>&lt;p&gt;The vulnerability, dubbed NemesIIS&amp;nbsp;&lt;/p&gt;</description></item>
      <item><title>Off-site</title><link>https://example.com/x</link></item>
      <item><title>No link</title></item>
    </channel></rss>`;
    const items = parseFeed(xml, feed('rapid7.com'));
    expect(items).toEqual([
      {
        site: 'Rapid7',
        host: 'rapid7.com',
        url: 'https://www.rapid7.com/blog/post/nemesiis',
        title: 'NemesIIS (CVE-2026-142748): Critical RCE',
        text: 'NemesIIS (CVE-2026-142748): Critical RCE. The vulnerability, dubbed NemesIIS',
        published: '2026-12-09',
      },
    ]);
  });

  it('reads Atom entries', () => {
    const xml = `<feed><entry><title>“NemesIIS” CVE-2026-142748</title><link rel="alternate" href="https://watchtowr.com/intel/a"/><updated>2026-12-10T08:00:00Z</updated><summary>x</summary></entry></feed>`;
    expect(parseFeed(xml, feed('watchtowr.com'))).toMatchObject([{ url: 'https://watchtowr.com/intel/a', title: '“NemesIIS” CVE-2026-142748', published: '2026-12-10' }]);
  });

  it('decodes numeric and named references', () => {
    expect(decodeEntities('&#8220;A&#x201D; &amp; &rsquo; &unknown;')).toBe('“A” & ’ &unknown;');
  });

  it('groups SPARQL rows by item and keeps only English Wikipedia articles', () => {
    const row = (q: string, name: string, cve: string, article?: string) => ({
      item: { value: `http://www.wikidata.org/entity/${q}` },
      name: { value: name },
      cve: { value: cve },
      ...(article ? { article: { value: article } } : {}),
    });
    const doc = {
      results: {
        bindings: [
          row('Q1', 'Heartbleed', 'CVE-2014-0160', 'https://en.wikipedia.org/wiki/Heartbleed'),
          row('Q2', 'nginx2root', 'CVE-2026-121810'),
          row('Q2', 'nginx2root', 'cve-2026-113425'),
          row('Q3', 'Bad', 'not a cve'),
          row('Q4', 'Spoof', 'CVE-2026-0001', 'https://evil.example/wiki/Spoof'),
        ],
      },
    };
    expect(parseWikidata(doc)).toEqual([
      { qid: 'Q1', name: 'Heartbleed', cves: ['CVE-2014-0160'], article: 'https://en.wikipedia.org/wiki/Heartbleed' },
      { qid: 'Q2', name: 'nginx2root', cves: ['CVE-2026-113425', 'CVE-2026-121810'], article: null },
      { qid: 'Q4', name: 'Spoof', cves: ['CVE-2026-0001'], article: null },
    ]);
    expect(() => parseWikidata({})).toThrow(/bindings/);
  });
});

describe('buildNames', () => {
  const wd = (qid: string, name: string, cves: string[], article: string | null = null): WikidataName => ({ qid, name, cves, article });
  const sight = (cve: string, name: string, host: string, seen = '2026-12-10'): Sighting => ({ cve, name, host, site: feed(host).site, url: `https://${host}/a`, title: 't', seen });
  const empty = { names: [], blocked: [] };
  const products = new Map<string, string[]>([
    ['CVE-2026-142748', ['Microsoft', '.NET Framework 4.8']],
    ['CVE-2026-145705', ['Microsoft', 'Internet Information Services']],
    ['CVE-2026-136858', ['JetBrains', 'TeamCity On-Premises']],
    ['CVE-2026-99362', ['Linux', 'Linux']],
  ]);
  const build = (input: Partial<Parameters<typeof buildNames>[0]>) => buildNames({ wikidata: [], sightings: [], curated: empty, products, generatedAt: '2026-12-14T00:00:00Z', ...input });

  it('accepts two independent sources, or Wikidata with a Wikipedia article, or the curated list', () => {
    const file = build({
      wikidata: [wd('Q1', 'Heartbleed', ['CVE-2014-0160'], 'https://en.wikipedia.org/wiki/Heartbleed'), wd('Q2', 'iis2bleed', ['CVE-2026-145705']), wd('Q3', 'Lonely', ['CVE-2026-0003'])],
      sightings: [
        sight('CVE-2026-142748', 'NemesIIS', 'rapid7.com'),
        sight('CVE-2026-142748', 'NemesIIS', 'watchtowr.com', '2026-12-09'),
        sight('CVE-2026-145705', 'IIS2Bleed', 'unit42.paloaltonetworks.com'),
        sight('CVE-2026-99362', 'NFS2ROOT', 'watchtowr.com'),
      ],
      curated: { names: [{ cve: 'CVE-2021-44228', name: 'Log4Shell' }], blocked: [] },
    });
    expect(file.names.map((n) => `${n.cve} ${n.name}`)).toEqual(['CVE-2014-0160 Heartbleed', 'CVE-2021-44228 Log4Shell', 'CVE-2026-142748 NemesIIS', 'CVE-2026-145705 IIS2Bleed']);
    const nemesiis = file.names.find((n) => n.name === 'NemesIIS')!;
    // News by first seen.
    expect(nemesiis.sources.map((s) => s.site)).toEqual(['watchTowr', 'Rapid7']);
    expect(file.names.find((n) => n.name === 'IIS2Bleed')!.sources.map((s) => `${s.kind} ${s.site}`)).toEqual(['wikidata Wikidata', 'news Unit 42']);
    expect(file.names.find((n) => n.name === 'Log4Shell')!.sources).toEqual([{ kind: 'curated', site: 'CVErdict', url: CURATED_URL }]);
    expect(file.rule).toMatch(/never change a score/);
  });

  it('counts each site once', () => {
    const file = build({ sightings: [sight('CVE-2026-142748', 'NemesIIS', 'rapid7.com'), { ...sight('CVE-2026-142748', 'NemesIIS', 'rapid7.com'), url: 'https://rapid7.com/b' }] });
    expect(file.names).toEqual([]);
  });

  it('drops product names, names for CVEs it does not know, and blocked names', () => {
    const file = build({
      wikidata: [wd('Q9', 'Microsoft SharePoint', ['CVE-2026-142748'])],
      sightings: [
        sight('CVE-2026-136858', 'TeamCity', 'watchtowr.com'),
        sight('CVE-2026-136858', 'TeamCity', 'rapid7.com'),
        sight('CVE-2026-0404', 'GhostName', 'watchtowr.com'),
        sight('CVE-2026-0404', 'GhostName', 'rapid7.com'),
        sight('CVE-2026-142748', 'Wrongname', 'watchtowr.com'),
        sight('CVE-2026-142748', 'Wrongname', 'rapid7.com'),
      ],
      curated: { names: [], blocked: [{ cve: 'CVE-2026-142748', name: 'WRONGNAME' }] },
    });
    // "Microsoft SharePoint" is one source only; TeamCity is the product; CVE-2026-0404 has no record.
    expect(file.names).toEqual([]);
  });

  it('keeps one name per CVE: curated, then the best supported', () => {
    const file = build({
      wikidata: [wd('Q1', 'OtherName', ['CVE-2026-142748'])],
      sightings: [sight('CVE-2026-142748', 'OtherName', 'rapid7.com'), sight('CVE-2026-142748', 'NemesIIS', 'watchtowr.com'), sight('CVE-2026-142748', 'NemesIIS', 'rapid7.com'), sight('CVE-2026-142748', 'NemesIIS', 'arcticwolf.com')],
    });
    expect(file.names.map((n) => n.name)).toEqual(['NemesIIS']);
    const curated = build({ curated: { names: [{ cve: 'CVE-2026-142748', name: 'Nemesis' }], blocked: [] }, sightings: [sight('CVE-2026-142748', 'NemesIIS', 'watchtowr.com'), sight('CVE-2026-142748', 'NemesIIS', 'rapid7.com')] });
    expect(curated.names.map((n) => n.name)).toEqual(['Nemesis']);
  });
});

describe('sightings across runs', () => {
  const s = (seen: string, host = 'rapid7.com'): Sighting => ({ cve: 'CVE-2026-142748', name: 'NemesIIS', host, site: 'x', url: `https://${host}/a`, title: 't', seen });

  it('keeps the first sighting per CVE, name and site, and forgets them after 400 days', () => {
    const merged = mergeSightings([s('2026-12-09'), s('2025-10-01', 'watchtowr.com')], [s('2026-12-14'), s('2026-12-14', 'arcticwolf.com')], '2026-12-14');
    expect(merged.map((m) => `${m.host} ${m.seen}`)).toEqual(['rapid7.com 2026-12-09', 'arcticwolf.com 2026-12-14']);
  });

  it('extracts sightings per site from feed items', () => {
    const items = [item('rapid7.com', 'NemesIIS (CVE-2026-142748) and again NemesIIS (CVE-2026-142748)'), item('watchtowr.com', 'CVE-2026-142748 (NemesIIS)')];
    expect(extractSightings(items, '2026-12-14').map((x) => `${x.host} ${x.name}`)).toEqual(['rapid7.com NemesIIS', 'watchtowr.com NemesIIS']);
  });

  it('state section round-trips and drops bad entries', () => {
    expect(NAMES_SECTION.parse([s('2026-12-09'), { cve: 'nope' }, { ...s('2026-12-09'), url: 'javascript:alert(1)' }])).toEqual([s('2026-12-09')]);
    expect(NAMES_SECTION.parse({})).toBeNull();
  });
});

describe('the curated list', () => {
  it('in the repository is valid', () => {
    const { list, problems } = loadCurated();
    expect(problems).toEqual([]);
    expect(list.names.length).toBeGreaterThan(30);
    expect(list.names.find((n) => n.cve === 'CVE-2021-44228')?.name).toBe('Log4Shell');
  });

  it('reports invalid entries', () => {
    expect(parseCurated({ names: [{ cve: 'x', name: 'y' }], blocked: 'no' }).problems).toEqual(['names[0] is not a valid CVE ID and name', '"blocked" is not an array']);
    expect(loadCurated('/nonexistent/names.json').problems[0]).toMatch(/^unreadable/);
  });
});
