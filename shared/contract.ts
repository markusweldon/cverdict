/**
 * Public data contract shared by the pipeline (producer) and the site (consumer).
 *
 * Everything under `data/v1/` is described here. Changing a field name or meaning is a
 * breaking change: bump SCHEMA_VERSION and the `v1` path segment together.
 */

export const SCHEMA_VERSION = 1;

/** Priority tiers, most to least urgent. */
export type Tier = 'exploited' | 'likely' | 'watch' | 'quiet';
export const TIERS: readonly Tier[] = ['exploited', 'likely', 'watch', 'quiet'];

/** `up` raises priority, `down` lowers it, `info` is context (0 pts), `unknown` is missing evidence (0 pts). */
export type Polarity = 'up' | 'down' | 'info' | 'unknown';

/**
 * Scoring families. Within a family only the strongest chip counts (except SSVC, whose two
 * decision points are independent and add); across families points add. See docs/SCORING.md.
 */
export type Family = 'E' | 'X' | 'SEV' | 'SSVC' | 'PRIOR' | 'NOISE' | 'INFO';

/** Identifier of an upstream source; matches `SourceStatus.id`. */
export type SourceId =
  | 'cvelist'
  | 'cisa-adp'
  | 'kev'
  | 'epss'
  | 'metasploit'
  | 'nuclei'
  | 'exploitdb'
  | 'poc-github'
  /** ENISA EU Known Exploited Vulnerabilities (EUVD). */
  | 'eu-kev'
  /** CIRCL's own known-exploited catalog in Vulnerability-Lookup. */
  | 'circl-kev'
  /** SiberKapan's honeypot catalog in CIRCL Vulnerability-Lookup. */
  | 'siberkapan'
  /** OSV.dev advisories behind v1/packages.json. Never feeds a score, chip or unknown. */
  | 'osv'
  /** Wikidata's named vulnerabilities (CVE ID, P3587), behind v1/names.json only. */
  | 'wikidata'
  /** Security news and research feeds, read for CVE nicknames behind v1/names.json only. */
  | 'news'
  | 'computed';

/**
 * Sources in meta.sources whose data never feeds a score, chip, unknown or the backtest (only their
 * own file). Their health explains nothing about a verdict, so the pipeline and the MCP server's
 * `data.sources_down`/`sources_stale` leave them out.
 */
export const NON_SCORING_SOURCES: ReadonlySet<SourceId> = new Set<SourceId>(['osv', 'wikidata', 'news']);

/** One human-readable reason ("chip") explaining a score. */
export interface Reason {
  /** Stable chip id, e.g. `kev.listed`, `x.metasploit`. Full catalogue in shared/model.ts. */
  id: string;
  /** Full label, e.g. "CISA KEV · added Oct 21 · due Oct 24". Plain text, never HTML. */
  label: string;
  polarity: Polarity;
  family: Family;
  /** Points this chip actually contributed (0 when it lost to a stronger chip in its family). */
  points: number;
  source: SourceId;
  /** Link to the evidence, when one exists. */
  url?: string;
  /** ISO date/time the evidence is dated (e.g. KEV dateAdded, PoC repo created_at). */
  at?: string;
}

/** Compact row used by list views (signal feed, explore, batches). */
export interface Row {
  /** CVE ID, e.g. "CVE-2026-104596". */
  id: string;
  /** datePublished, ISO 8601 UTC. */
  pub: string;
  /** CNA short name (cveMetadata.assignerShortName). */
  cna: string;
  /** Vendor of the first affected entry ("" if unknown). */
  v: string;
  /** Product of the first affected entry ("" if unknown). */
  p: string;
  /** Title, or the description truncated to 160 chars. Plain text. */
  t: string;
  /** Evidence score 0-100. */
  s: number;
  /** Tier at the default knob (meta.knob_default). Clients re-derive it with tierFor(). */
  tier: Tier;
  /** 1 when any E-family (confirmed exploitation) chip fired. */
  x: 0 | 1;
  /** 1 when a Metasploit module or Nuclei template exists (forces at least `likely`). */
  w: 0 | 1;
  /** 1 when the CVE is in CISA KEV. */
  k: 0 | 1;
  /** 1 when the CNA credits list matches an AI tool/vendor (information only). */
  ai: 0 | 1;
  /** Up to 4 chip ids, strongest first (positive chips before negative). For display. */
  c: string[];
  /**
   * Every chip id that fired for this CVE (including ones that lost within their family),
   * excluding unknown-polarity chips. For filtering; order carries no meaning.
   */
  r: string[];
  /** CVSS base score, if any (CNA preferred, then CISA-ADP). */
  cv: number | null;
  /** EPSS probability 0-1, if scored. */
  e: number | null;
  /** KEV due date (YYYY-MM-DD), if in KEV. */
  kd: string | null;
  /** Batch id (see Batch.id), if this CVE is part of a ≥50-record patch-day cohort. */
  b: string | null;
}

/** Column order used by columnar files (index.json, signal.json). */
export const ROW_COLS = ['id', 'pub', 'cna', 'v', 'p', 't', 's', 'tier', 'x', 'w', 'k', 'ai', 'c', 'r', 'cv', 'e', 'kd', 'b'] as const satisfies readonly (keyof Row)[];

/** Columnar encoding of Row[] — rows[i][j] is the value of column cols[j]. */
export interface RowTable {
  schema_version: number;
  generated_at: string;
  /** Rows included: e.g. "all CVEs published in the window" or "score >= 35 or exploited/weaponized". */
  scope: string;
  cols: typeof ROW_COLS;
  rows: unknown[][];
}

export interface Cvss {
  /** "4.0" | "3.1" | "3.0" | "2.0" */
  version: string;
  score: number;
  severity: string | null;
  vector: string;
  /** Who supplied it: the CNA, or CISA's ADP container. */
  source: 'cna' | 'cisa-adp';
}

export interface Ssvc {
  /** "none" | "poc" | "active" */
  exploitation: string;
  /** "yes" | "no" */
  automatable: string;
  /** "partial" | "total" */
  technical_impact: string;
  version: string | null;
  timestamp: string | null;
}

export interface KevInfo {
  date_added: string;
  due_date: string;
  /** "Known" | "Unknown" */
  ransomware: string;
  /** BOD 26-04 forensic triage flag, when present in the catalog. */
  forensic_triage: boolean | null;
  name: string;
  required_action: string;
  notes: string;
}

export interface EpssInfo {
  score: number;
  percentile: number;
  /** Score date YYYY-MM-DD. */
  date: string;
  /** Model version string from the CSV header, e.g. "v2026.06.15". */
  model: string;
}

export interface ExploitEvidence {
  metasploit: { name: string; fullname: string; rank: number | null; type: string; url: string; date: string | null }[];
  nuclei: { path: string; severity: string | null; url: string }[];
  exploitdb: { id: string; verified: boolean; url: string; date: string | null }[];
  poc: {
    /** Repos listed by PoC-in-GitHub (forks excluded). */
    count: number;
    /** Repos that pass validation (see docs/SCORING.md). */
    vetted: number;
    /** >50 repos within 7 days of the first one: attention, not weaponization. */
    hype: boolean;
    /** Up to 5 repos, most-starred first. Links are unverified and may be malware. */
    top: { url: string; stars: number; created: string }[];
  };
}

/** Full per-CVE record, stored in shards. */
export interface CveDetail {
  id: string;
  /** "PUBLISHED" (rejected records are not emitted). */
  state: string;
  published: string;
  reserved: string | null;
  updated: string | null;
  cna: string;
  title: string | null;
  /** English description, plain text, max 1,000 chars. */
  description: string;
  cvss: Cvss | null;
  cwe: string[];
  /** Up to 10 affected entries. */
  affected: { vendor: string; product: string; purl: string | null }[];
  ssvc: Ssvc | null;
  kev: KevInfo | null;
  epss: EpssInfo | null;
  exploits: ExploitEvidence;
  /** Matched text from the CNA credits when it names an AI tool/vendor. */
  ai_credit: string | null;
  /** CNA tags such as "disputed", "unsupported-when-assigned". */
  tags: string[];
  batch: string | null;
  score: {
    value: number;
    /** Tier at the default knob. */
    tier: Tier;
    /** Score before the E-family floor was applied. */
    raw: number;
    model: string;
  };
  /** All chips, ordered: E, X, SEV, SSVC, PRIOR, NOISE, then INFO/unknown. */
  reasons: Reason[];
  /** Human-readable list of evidence we could not see, e.g. "No CISA SSVC assessment yet". */
  unknowns: string[];
  /** Dated evidence, oldest first. */
  timeline: { at: string; event: string; source: SourceId }[];
  /** Up to 10 reference URLs from the CNA container. */
  references: string[];
  /** Set when the CVE was published before the window and woke up recently (see WokeFile). */
  woke: WokeInfo | null;
}

/** One shard file: data/v1/cve/<shard>.json where shard = shardOf(id). */
export interface CveShard {
  schema_version: number;
  generated_at: string;
  items: Record<string, CveDetail>;
}

export interface SourceStatus {
  id: SourceId;
  name: string;
  url: string;
  ok: boolean;
  /** True when we fell back to a cached copy because the live fetch failed. */
  stale: boolean;
  fetched_at: string | null;
  /** Upstream version marker, e.g. KEV catalogVersion, EPSS model+date, git commit. */
  upstream_version: string | null;
  records: number | null;
  error: string | null;
  license: string;
}

export interface Meta {
  schema_version: number;
  generated_at: string;
  score_model: string;
  knob_default: number;
  window: { from: string; to: string; days: number };
  counts: {
    /** Published (not rejected) CVEs with datePublished inside the window. */
    window_published: number;
    /** Of those, tier exploited or likely at the default knob. */
    window_passed: number;
    window_by_tier: Record<Tier, number>;
    published_24h: number;
    passed_24h: number;
    published_7d: number;
    passed_7d: number;
    /** Calendar month to date (UTC). */
    published_mtd: number;
    published_ytd: number;
    rejected_window: number;
    kev_total: number;
    kev_adds_30d: number;
    kev_adds_mtd: number;
    ai_credited_window: number;
    batches_window: number;
  };
  /** Plain-language definition of every count above. */
  definitions: Record<string, string>;
  sources: SourceStatus[];
}

export interface Batch {
  /** `${slug(cna)}-${YYYY-MM-DD}`, e.g. "microsoft-2026-10-13". */
  id: string;
  cna: string;
  date: string;
  count: number;
  by_tier: Record<Tier, number>;
  /** Most common affected products in the batch (max 8). */
  families: { name: string; count: number; passed: number }[];
  /** Highest-scoring rows in the batch (max 5). */
  top: Row[];
}

export interface BatchesFile {
  schema_version: number;
  generated_at: string;
  min_size: number;
  batches: Batch[];
}

export interface KevEntry {
  id: string;
  vendor: string;
  product: string;
  name: string;
  date_added: string;
  due_date: string;
  ransomware: string;
  forensic_triage: boolean | null;
  description: string;
  required_action: string;
  /** CVE was published inside the window (so it also appears in index.json). */
  in_window: boolean;
  /** Our score for the CVE, if we have its record. */
  score: number | null;
}

export interface KevFile {
  schema_version: number;
  generated_at: string;
  catalog_version: string | null;
  /** Entries added in the last 30 days, or due from 14 days ago onward. Newest first. */
  entries: KevEntry[];
}

export interface StatsFile {
  schema_version: number;
  generated_at: string;
  /** Every month since the first CVE (1999). `reserved` buckets published records by dateReserved. */
  monthly: { month: string; published: number; reserved: number; rejected: number; ai: number; kev_added: number }[];
  /** Window days, oldest first. */
  daily: { date: string; published: number; passed: number; exploited: number }[];
  /**
   * Hour buckets across the window for the waterfall: counts[h] = [exploited, likely, watch, quiet] for hour h after `start`.
   * Newly exploited: an Exploited CVE whose first exploited signal (a CISA KEV, ENISA EU KEV or CIRCL listing, SSVC
   * active, or the CNA's flag) is in the NEW_EXPLOITED_HOURS before `generated_at`, or that a CISA KEV, EU KEV or
   * confirmed CIRCL listing dated in those hours names (a new listing is news, whatever came before it).
   * `new_exploited` lists [h, n] for the hours (by publication) holding n newly exploited CVEs of the window, oldest
   * hour first, only hours with n > 0. Older files leave it out: read that as none.
   * `new_exploited_cves` names them, newest signal first, at most NEW_EXPLOITED_LIST_MAX. It also holds CVEs
   * published before the window that a catalog listed in those hours: those have no `hour` and carry `published`.
   * `new_exploited_total` counts the whole list before the cap (window and older). All three come from one list, so
   * below the cap the list's hours tally to `new_exploited` exactly. Older files leave the last two out.
   */
  hourly: {
    start: string;
    hours: number;
    counts: [number, number, number, number][];
    new_exploited?: [hour: number, count: number][];
    new_exploited_cves?: NewExploitedCve[];
    new_exploited_total?: number;
  };
  /** Top CNAs in the window. */
  cnas: { cna: string; count: number; passed: number; no_cvss: number; ssvc_missing: number }[];
  /** Most common AI credit strings in the window. */
  ai_credits: { text: string; count: number }[];
  /** Time to CISA KEV, one row per year CISA added CVEs, oldest first (see KevLagYear). Older files leave it out. */
  kev_lag?: KevLagYear[];
}

/**
 * How long after publication CISA lists a CVE in KEV, as stats.json kev_lag buckets: listed before the CVE record
 * was published, the same UTC day, 1 to 7 days later, 8 to 30, 31 to 365, and more than a year later.
 */
export const KEV_LAG_BUCKETS = ['before', 'day', 'week', 'month', 'year', 'later'] as const;
export type KevLagBucket = (typeof KEV_LAG_BUCKETS)[number];

/** Index in KEV_LAG_BUCKETS of a lag in whole days (KEV dateAdded minus the CVE's UTC publication day). */
export function kevLagBucket(days: number): number {
  return days < 0 ? 0 : days === 0 ? 1 : days <= 7 ? 2 : days <= 30 ? 3 : days <= 365 ? 4 : 5;
}

/**
 * The first year the site charts. KEV opened in November 2021 with hundreds of CVEs exploited years earlier, and kept
 * adding that backlog through 2022, so those two years measure the catch-up, not the pace. They stay in the data.
 */
export const KEV_LAG_FIRST_YEAR = 2023;

/**
 * One stats.json kev_lag row: the CVEs CISA added to KEV in `year` whose CVE record is published, by days from
 * publication to the KEV dateAdded. Grouped by the year CISA added them, never by the year the CVE was published:
 * by publication year, recent years cannot have long lags yet, so they would read as faster than they are.
 */
export interface KevLagYear {
  year: number;
  /** KEV additions that year with a published CVE record; `buckets` sums to it. */
  count: number;
  /** Counts in KEV_LAG_BUCKETS order. */
  buckets: number[];
  /** Median lag in days over all `count` (negative for one listed before publication); null when count is 0. */
  median_days: number | null;
  /** True for the year of generated_at: added so far. */
  partial: boolean;
}

/** CVSS severity bands, by base score: Critical 9.0+, High 7.0+, Medium 4.0+, Low 0.1+, None (0.0 or no score). */
export const SEVERITY_BANDS = ['critical', 'high', 'medium', 'low', 'none'] as const;
export type SeverityBand = (typeof SEVERITY_BANDS)[number];

/** Index in SEVERITY_BANDS of a CVSS base score; null, out of range or 0.0 is "none". */
export function severityBand(score: number | null | undefined): number {
  if (typeof score !== 'number' || !(score > 0) || score > 10) return 4;
  return score >= 9 ? 0 : score >= 7 ? 1 : score >= 4 ? 2 : 3;
}

/** Number of top CNAs surge.json breaks out per month; the rest are "Other". */
export const SURGE_TOP_CNAS = 30;

/**
 * v1/surge.json: published CVEs per month split by CVSS band and by CNA, for The Surge's filters. Every
 * count is by datePublished, like stats.json `monthly[].published`, and band arrays follow SEVERITY_BANDS.
 * Row i of every series is month `start` + i. Sites without this file hide the filters that need it.
 */
export interface SurgeFile {
  schema_version: number;
  generated_at: string;
  /** First month, YYYY-MM (1999-01). The months run to generated_at's month, like stats.json `monthly`. */
  start: string;
  /** severity[i] splits month i's published count by band, so it sums to it exactly. */
  severity: number[][];
  /**
   * The SURGE_TOP_CNAS CNAs (assignerShortName) with the most published CVEs since 1999, most first.
   * `from` is the month index of the CNA's first CVE and severity[j] is month from + j; months past the
   * last row have none. "Other" is `severity` minus every CNA listed here.
   */
  cnas: { cna: string; from: number; severity: number[][] }[];
  /**
   * Published CVEs in the CISA KEV catalog by their publication month (not the month KEV added them):
   * [month index, CNA index in `cnas` or -1 for Other, band index, count]. Sorted by month, CNA, band.
   */
  kev: [month: number, cna: number, band: number, count: number][];
}

/** The signal that made a CVE newly exploited (stats.json hourly.new_exploited_cves). "Vendor" is the CNA's own flag. */
export const NEW_EXPLOITED_VIA = ['CISA KEV', 'EU KEV', 'CIRCL', 'CISA SSVC', 'Vendor'] as const;
export type NewExploitedVia = (typeof NEW_EXPLOITED_VIA)[number];

/** One newly exploited CVE (stats.json hourly.new_exploited_cves). */
export interface NewExploitedCve {
  id: string;
  /** Short name: "Vendor · Product" as the site shows it, else the CNA's display name, else the ID. Plain text, at most 80 chars. */
  title: string;
  /** The newest signal that makes it new. */
  via: NewExploitedVia;
  /** When that signal came: "YYYY-MM-DD" for a catalog listing (dated by day), else an ISO 8601 UTC time. */
  at: string;
  /** Its column in `hourly.counts` (by publication). Absent for a CVE published before the window. */
  hour?: number;
  /** "YYYY-MM-DD" it was published, only for a CVE published before the window (then a catalog listing is the signal). */
  published?: string;
}

export interface Change {
  id: string;
  /** When we first observed the change (pipeline run time). */
  at: string;
  from: Tier | null;
  to: Tier;
  /** Chip ids that appeared since the previous run. */
  added: string[];
}

export interface ChangesFile {
  schema_version: number;
  generated_at: string;
  /** Escalations only (tier went up, or a new E/X chip appeared), last 7 days, newest first. */
  items: Change[];
}

/**
 * Kind of verdict event in v1/events.json (docs/DATA.md "events.json"). Each says why a CVE's
 * verdict moved, or which new evidence arrived for it, in one run.
 */
export type EventType =
  | 'kev_added'
  | 'catalog_listed'
  | 'vendor_exploited'
  | 'tier_up'
  | 'fast_lane'
  | 'metasploit_module'
  | 'nuclei_template'
  | 'exploitdb_entry';
export const EVENT_TYPES: readonly EventType[] = ['kev_added', 'catalog_listed', 'vendor_exploited', 'tier_up', 'fast_lane', 'metasploit_module', 'nuclei_template', 'exploitdb_entry'];

/** One verdict event. `id` is stable across runs, so readers can dedupe on it. */
export interface EventItem {
  /** `<type>:<cve>`; `catalog_listed:<catalog>:<cve>`; `tier_up:<cve>:<tier_after>`. */
  id: string;
  /** When a run first saw it (run time), or the upstream date for a `backfill` item. ISO 8601 UTC. */
  at: string;
  type: EventType;
  cve: string;
  /** The row's vendor and product (Row.v / Row.p), the fields the site's watchlist matches. */
  vendor: string;
  product: string;
  /** Tier in the run we compared against; null when that run did not track the CVE. */
  tier_before: Tier | null;
  /** Tier in this run, at the run's default evidence bar. */
  tier_after: Tier;
  score: number;
  /** Plain text, e.g. "CVE-2026-1234 · Fortinet FortiOS · added to CISA KEV". */
  title: string;
  /** The source of the evidence, or `computed`. */
  via: SourceId;
  /** The upstream record, when there is one. */
  url: string | null;
  /** The cause in plain words. */
  detail: string;
  /** True only for items a first run dated from their upstream date. */
  backfill: boolean;
}

/** Snapshot of one exploited catalog as a run saw it (read by the fast check between runs). */
export interface CatalogSnapshot {
  /** Upstream version marker (CISA catalogVersion), or null. */
  version: string | null;
  count: number;
  /** SHA-256 (hex) of the sorted, unique, upper-cased CVE ids, one per line, each ending in "\n". */
  ids_sha256: string;
  /** When the run's copy was downloaded or last revalidated. */
  fetched_at: string | null;
}

/** v1/events.json: verdict events from the last `days` days, newest first. */
export interface EventsFile {
  schema_version: number;
  generated_at: string;
  /** generated_at of the run this one was compared against, or null (first run). */
  previous_at: string | null;
  days: number;
  max_items: number;
  /** Null for a catalog the run could not load. */
  catalogs: { kev: CatalogSnapshot | null; eu_kev: CatalogSnapshot | null };
  items: EventItem[];
}

/** Kind of new exploitation evidence that "woke up" an old CVE (see WokeFile). */
export type WakeKind = 'kev' | 'catalog' | 'exploitdb' | 'metasploit' | 'nuclei' | 'poc' | 'epss';
/** `catalog`: a first exploited listing in ENISA EU KEV or the CIRCL catalog (the eukev/circl E chips). */
export const WAKE_KINDS: readonly WakeKind[] = ['kev', 'catalog', 'exploitdb', 'metasploit', 'nuclei', 'poc', 'epss'];

/** One piece of new evidence for an old CVE. */
export interface WakeSignal {
  kind: WakeKind;
  /**
   * When the evidence appeared. YYYY-MM-DD for KEV dateAdded, a catalog's listing date, Exploit-DB date_added and the EPSS
   * score date; ISO 8601 date-time for a PoC repo's created_at and for first-seen times.
   */
  at: string;
  /**
   * True when `at` is when we first saw the evidence, because the source gives no date
   * (Metasploit, Nuclei) or cannot say when it changed (an EPSS jump between two daily files).
   */
  first_seen: boolean;
  /** Plain text that reads after "Woke up <date>:", e.g. "added to CISA KEV". */
  label: string;
  source: SourceId;
  /** Where to check the evidence, when there is a stable link. */
  url: string | null;
}

/** Why a CVE is in woke.json; also on its CveDetail. */
export interface WokeInfo {
  /** Date of the newest signal (sort key). */
  at: string;
  /** Oldest first. */
  signals: WakeSignal[];
}

export interface WokeItem extends WokeInfo {
  id: string;
  row: Row;
}

/** Where a CVE's nickname was found (v1/names.json). */
export type NameSourceKind = 'curated' | 'wikidata' | 'news';

export interface NameSource {
  kind: NameSourceKind;
  /** The page that uses the name: a Wikidata item, an article, or the curated list in the repository. */
  url: string;
  /** Site name for news ("Rapid7", "The Hacker News"); "Wikidata"; "CVErdict" for the curated list. */
  site: string;
  /** Headline of the article (news only). */
  title?: string;
  /** When this run's pipeline first saw it (news), YYYY-MM-DD. */
  seen?: string;
}

/** One nickname for one CVE. A CVE has at most one entry; one name can cover several CVEs. */
export interface NameEntry {
  cve: string;
  /** The nickname as most sources spell it, e.g. "NemesIIS", "Log4Shell". Plain text. */
  name: string;
  /** Curated first, then Wikidata, then news by first seen. At most 6. */
  sources: NameSource[];
}

/**
 * v1/names.json: nicknames researchers and the press gave CVEs ("Log4Shell", "NemesIIS"). For
 * display and search only: a name never changes a score, tier or chip.
 */
export interface NamesFile {
  schema_version: number;
  generated_at: string;
  /** How a name is accepted, in plain words. */
  rule: string;
  /** Sorted by CVE ID. */
  names: NameEntry[];
}

/** v1/woke.json: CVEs published before the window that gained exploitation evidence recently. */
export interface WokeFile {
  schema_version: number;
  generated_at: string;
  /** Signals dated on or after this instant count (generated_at minus `days`). */
  since: string;
  days: number;
  /** Only CVEs published before this instant (the start of the 30-day window) are included. */
  published_before: string;
  /**
   * First-seen kinds: since when they are tracked, or null when not tracked yet. Evidence that
   * was already there when tracking started is not shown, so nothing is dated wrongly.
   */
  tracking: { metasploit: string | null; nuclei: string | null; epss: string | null };
  /** Signals this run could not check, and why. Missing data is never read as "nothing new". */
  skipped: { kind: WakeKind; reason: string }[];
  /** Items with at least one signal of each kind. */
  counts: Record<WakeKind, number>;
  /** Newest `at` first. */
  items: WokeItem[];
}

/** Ways of deciding what to patch first that the Receipts page compares (see ReceiptsFile). */
export type ReceiptMethod = 'cverdict' | 'cvss7' | 'epss10';
export const RECEIPT_METHODS: readonly ReceiptMethod[] = ['cverdict', 'cvss7', 'epss10'];

/** Lead time in whole UTC days. Median and quartiles interpolate linearly between ranks. */
export interface LeadDays {
  median: number;
  q1: number;
  q3: number;
}

/** How one method did on one set of CISA KEV additions. Every count shares the same `n`. */
export interface MethodScore {
  method: ReceiptMethod;
  /** KEV additions in the set. */
  n: number;
  /** Flagged before the listing: `earlier` + `same_day`. */
  before: number;
  /** Flagged at least one whole UTC day before the KEV dateAdded. */
  earlier: number;
  /** Flagged on the KEV dateAdded itself, by a run before the one that saw the listing (0 days). */
  same_day: number;
  /** Lead days over the `before` CVEs; null when `before` is 0, and always null in the backtest. */
  lead: LeadDays | null;
}

/** Alert volume: how many CVEs a method flags out of `n`. */
export interface AlertVolume {
  method: ReceiptMethod;
  n: number;
  flagged: number;
}

/**
 * One method's verdict on one KEV addition in the forward log. `earlier` and `same_day` count as
 * flagged before the listing; `after` means it was flagged only at or after the listing; `never`
 * means it was not flagged while we watched it.
 */
export type ReceiptOutcome = 'earlier' | 'same_day' | 'after' | 'never';

export interface ReceiptFlag {
  /** Hour of the first run that flagged the CVE while we watched it (rounded down), or null. */
  at: string | null;
  outcome: ReceiptOutcome;
  /** KEV dateAdded minus the UTC day of `at`, for `earlier` and `same_day`; else null. */
  lead: number | null;
}

/** A KEV addition the forward log can judge: we saw the CVE before CISA listed it. */
export interface ReceiptItem {
  id: string;
  /** KEV dateAdded (YYYY-MM-DD). */
  kev_added: string;
  /** Hour of the first run that saw the CVE (rounded down). */
  first_seen: string;
  flags: Record<ReceiptMethod, ReceiptFlag>;
  /**
   * The CVE as it is scored now, for display; null when its record is not in this run, or when
   * the listing is more than a year old (to keep the file small; the CVE page has it).
   */
  row: Row | null;
}

/** A KEV addition since logging started that the forward log cannot judge, and why. */
export interface UncountedListing {
  id: string;
  kev_added: string;
  /**
   * `older`: the CVE was not in the log, because it was published before the window when the log
   * could have seen it (these are the ones Woke up covers). `listed_first`: the first run that saw
   * the CVE already saw its KEV listing, or saw the CVE only after the listing date. `no_record`:
   * there is no published CVE record for it yet, so no method could have seen it.
   */
  reason: 'older' | 'listed_first' | 'no_record';
}

/** The forward log: real-time observations, recorded run by run, no hindsight. */
export interface ForwardReceipts {
  /** First run of the log. Nothing before it is known. */
  since: string;
  /** Last run that updated the log. */
  last: string;
  runs: number;
  /** Stretches of more than 3 hours without a run (the most recent 50), oldest first. */
  gaps: { from: string; to: string }[];
  /** Every such stretch since `since`, not only the most recent 50: how many, and their hours in all. */
  gap_total: { n: number; hours: number };
  /** Each CVE is watched while it is in the window (its first `watch_days` days, or from `since`). */
  watch_days: number;
  /** KEV additions dated from the `since` day to today. */
  listed: number;
  /** Of those, the CVEs we had seen before the listing: the set `methods` scores. */
  eligible: number;
  methods: MethodScore[];
  /** Out of every CVE the log has watched so far, how many each method flagged at least once. */
  volume: AlertVolume[];
  /** Eligible KEV additions, newest listing first. */
  items: ReceiptItem[];
  /** The other KEV additions since `since`, newest first. */
  uncounted: UncountedListing[];
}

/** How the backtest treated one kind of evidence. */
export interface BacktestSignal {
  key: string;
  label: string;
  /**
   * `time_matched`: only evidence dated before the listing day is used. `hindsight`: the source has
   * no usable date, so the strict scores leave it out and `upper` uses today's value.
   * `excluded`: never used, because it is the listing itself or follows from it.
   * `today`: used as it is today in both variants, because no earlier version can be read
   * (vendor and product names, tags, description text).
   */
  treatment: 'time_matched' | 'hindsight' | 'excluded' | 'today';
  note: string;
  /**
   * Backtest CVEs this touched: for `hindsight` signals, how many the strict scores had to leave
   * out; for `excluded` ones, how many it was set aside or lowered for; for `today` ones, every CVE.
   */
  affected: number;
}

export interface BacktestSet {
  /** `recent`: published at most `old_years` before the listing. `old`: published longer before. */
  key: 'recent' | 'old';
  n: number;
  /** Time-matched evidence only; signals without a usable date are left out. */
  strict: MethodScore[];
  /**
   * The same, plus today's value of every signal without a usable date ("with undated evidence").
   * Usually the higher figure, but not a guaranteed bound: undated evidence can also cost points.
   */
  upper: MethodScore[];
}

export interface BacktestItem {
  id: string;
  kev_added: string;
  published: string;
  old: boolean;
  strict: Record<ReceiptMethod, boolean>;
  upper: Record<ReceiptMethod, boolean>;
  /** CVErdict's score and chips (fired, as in Row.r) with time-matched evidence. */
  score: number;
  chips: string[];
  /** CVSS base score used by the strict scores (null when left out or absent). */
  cvss: number | null;
  /** EPSS score on the day before the listing (null: no score that day, or no file). */
  epss: number | null;
  /** Score date of the EPSS file used, or null when no file for that day could be loaded. */
  epss_date: string | null;
  /** Keys of the signals (BacktestSignal.key) the strict scores had to leave out for this CVE. */
  left_out: string[];
  row: Row | null;
}

/** The hindsight backtest: KEV additions of the last `days` days, re-scored as of the day before. */
export interface BacktestReceipts {
  /** Always true: this is a reconstruction after the fact, not a real-time record. */
  hindsight: true;
  /** When the backtest was computed (it is refreshed about weekly). */
  computed_at: string;
  /**
   * Score model the backtest ran with (absent in copies written before this field existed). A copy
   * from another model is recomputed, never carried forward.
   */
  score_model?: string;
  /** KEV dateAdded range, inclusive. */
  from: string;
  to: string;
  days: number;
  old_years: number;
  /** KEV additions in the range. */
  listed: number;
  /**
   * Additions left out of every figure. `no_record`: no PUBLISHED CVE record. `not_public`: the
   * CVE was published on or after the listing day, so no method could have flagged it before.
   */
  excluded: { code: 'no_record' | 'not_public'; reason: string; ids: string[] }[];
  sets: BacktestSet[];
  /**
   * Alert volume over the same period: CVEs published from `from` on, flagged with today's
   * evidence (hindsight for CVErdict and EPSS). Null when it was not measured.
   */
  volume: { from: string; n: number; methods: AlertVolume[] } | null;
  signals: BacktestSignal[];
  /** Days before a listing whose EPSS file could not be loaded (EPSS left out for those CVEs). */
  epss_missing: string[];
  /**
   * Sources with no usable data when it was computed (their evidence is missing from every figure;
   * it is recomputed a day later). Absent in copies from before the field existed.
   */
  sources_down?: string[];
  items: BacktestItem[];
  /** Command that reproduces the backtest. */
  command: string;
}

/** v1/receipts.json: how often CVErdict flagged a CVE before CISA listed it as exploited. */
export interface ReceiptsFile {
  schema_version: number;
  generated_at: string;
  score_model: string;
  /** Knob the CVErdict method uses (always KNOB_DEFAULT). */
  knob: number;
  /** Plain-language definition of each method and figure. */
  definitions: Record<string, string>;
  forward: ForwardReceipts;
  /** Null until the first backtest has run. */
  backtest: BacktestReceipts | null;
}

/** Application package ecosystems in v1/packages.json, named as OSV.dev names them. */
export type AppEcosystem = 'npm' | 'PyPI' | 'Maven' | 'Go' | 'crates.io' | 'RubyGems' | 'Packagist' | 'NuGet';
export const PACKAGE_ECOSYSTEMS: readonly AppEcosystem[] = ['npm', 'PyPI', 'Maven', 'Go', 'crates.io', 'RubyGems', 'Packagist', 'NuGet'];
/**
 * Operating system package ecosystems, in v1/os/ (one file per release, docs/DATA.md). Package keys
 * there are "<release>/<source package>", e.g. "12/openssl", "22.04/openssl" or "v3.20/openssl".
 */
export type OsEcosystem = 'Debian' | 'Ubuntu' | 'Alpine';
export const OS_ECOSYSTEMS: readonly OsEcosystem[] = ['Debian', 'Ubuntu', 'Alpine'];
/** Every ecosystem a package can be checked in. */
export type PackageEcosystem = AppEcosystem | OsEcosystem;
export const ALL_ECOSYSTEMS: readonly PackageEcosystem[] = [...PACKAGE_ECOSYSTEMS, ...OS_ECOSYSTEMS];
export const isOsEcosystem = (eco: PackageEcosystem): eco is OsEcosystem => (OS_ECOSYSTEMS as readonly string[]).includes(eco);

/**
 * One advisory saying that versions of a package are affected by a tracked CVE.
 *
 * `ranges`: one array of events per OSV range. Each event is a string: ">=V" (introduced),
 * "<V" (fixed), "<=V" (last_affected). ">=0" means from the first release. An event of any other
 * kind is written "?kind=V"; a range with one cannot be evaluated ("unknown"). The pipeline also
 * writes the ranges ["?git=unknown"] (only GIT ranges upstream) and ["?versions=capped"] (more
 * than 1,000 listed versions), so those cases read as "not checked", never as "not affected".
 * `versions` (optional): versions the advisory lists as affected that its ranges do not cover or
 * that cannot be compared. They match as exact strings.
 */
export type PackageAffect = [cve: string, advisory: string, ranges: string[][], versions?: string[]];

/** Advisory data for one ecosystem in this run. */
export interface PackageSourceStatus {
  ecosystem: PackageEcosystem;
  /** A copy was available (fresh or cached). When false, the ecosystem has no `packages` entry. */
  ok: boolean;
  /** The live update failed and the last good copy was used. */
  stale: boolean;
  /** When the copy was last brought up to date with OSV.dev. */
  fetched_at: string | null;
  /** Newest OSV `modified` time applied to the copy. */
  modified: string | null;
  /** OSV records of this ecosystem in the copy that name at least one CVE (tracked or not). */
  advisories: number;
  /** Of those, the records that name a CVE in `cves`. */
  matched: number;
  error: string | null;
}

/** An upstream advisory database whose data is in v1/packages.json. */
export interface PackageAttribution {
  name: string;
  url: string;
  license: string;
  /** Advisory ID prefixes from this database, e.g. ["GHSA"]. Records with other prefixes are not published. */
  prefixes: string[];
  /** Notice text a licence requires to travel with copies (the Drupal MIT notice), or null. */
  notice: string | null;
}

/** v1/packages.json: which package versions the tracked CVEs affect, for the in-browser check. */
export interface PackagesFile {
  schema_version: number;
  generated_at: string;
  /** Which CVEs are covered, and what is kept, in words. */
  scope: string;
  attribution: PackageAttribution[];
  /** One per PACKAGE_ECOSYSTEMS entry, in that order. */
  sources: PackageSourceStatus[];
  /**
   * Distinct advisory IDs over the ecosystems with a copy: an advisory that covers several
   * ecosystems counts once (the sums of `sources[]` count it once in each). `matched`: those that
   * name a CVE in `cves`, which are exactly the advisories in `packages`.
   */
  distinct: { advisories: number; matched: number };
  /** Every CVE named in `packages`, one row each, with the same columns and values as index.json. */
  cves: { cols: typeof ROW_COLS; rows: unknown[][] };
  /** Ecosystem → package key (packageKey() in shared/packages.ts) → affects, by CVE then advisory. */
  packages: Partial<Record<PackageEcosystem, Record<string, PackageAffect[]>>>;
}

/** One distro release in v1/os/index.json. */
export interface OsReleaseEntry {
  ecosystem: OsEcosystem;
  /** The key part before the "/" in package keys: "12", "22.04", "v3.20". */
  release: string;
  /** "Debian 12", "Ubuntu 22.04", "Alpine 3.20". */
  name: string;
  /**
   * Still followed by its distro tracker: it was named for at least a tenth as many CVEs published
   * in the last 180 days as the distro's most-named release. A release that is not followed (past
   * its end of life) has no file, and its packages are "not checked", never clean.
   */
  followed: boolean;
  /** Its file under v1/ ("os/debian-12.json"), or null when it is not followed. */
  file: string | null;
  /** Source packages and CVEs the tracker names for this release. */
  packages: number;
  cves: number;
  /** Of those CVEs, the ones published in the last 180 days. */
  recent: number;
}

/** v1/os/index.json: which distro releases v1/os/ covers, and how fresh each tracker copy is. */
export interface OsIndexFile {
  schema_version: number;
  generated_at: string;
  scope: string;
  attribution: PackageAttribution[];
  /** One per OS_ECOSYSTEMS entry, in that order. */
  sources: PackageSourceStatus[];
  /** Every release a tracker names, followed or not, by ecosystem then newest release first. */
  releases: OsReleaseEntry[];
}

/**
 * One CVE for a package in a v1/os/ file, written compactly: [CVE ID, ranges, advisory?]. The
 * advisory is "<prefix>-<CVE ID>" (OsReleaseFile.prefix) unless given. Each range starts at the
 * first release unless it opens with ">=V": the ">=0" every tracker range opens with is left out,
 * so [] is every version. expandOsFile() in shared/os-load.ts turns entries back into PackageAffect.
 */
export type OsAffect = [cve: string, ranges: string[][], advisory?: string];

/**
 * v1/os/<distro>-<release>.json: one release, in the PackagesFile shape except `packages`, which
 * maps "<release>/<source package>" to compact entries (OsAffect). Rows are slim (no chips, titles
 * of at most 80 characters); a Quiet CVE keeps only its ID, publication date and score. `tracked`
 * lists the CVEs with a detail shard (a CVE page); the others link to cve.org.
 */
export interface OsReleaseFile extends Omit<PackagesFile, 'packages'> {
  ecosystem: OsEcosystem;
  release: string;
  /** The advisory ID prefix of the distro's tracker records: "DEBIAN", "UBUNTU" or "ALPINE". */
  prefix: string;
  tracked: string[];
  packages: Record<string, OsAffect[]>;
}

/** Tier for a score at a given knob. Shared so the site and pipeline always agree. */
export function tierFor(score: number, exploited: boolean, weaponized: boolean, knob: number): Tier {
  if (exploited) return 'exploited';
  if (weaponized || score >= knob) return 'likely';
  if (score >= WATCH_FLOOR) return 'watch';
  return 'quiet';
}

/** Scores below this are `quiet` regardless of the knob. */
export const WATCH_FLOOR = 25;
export const KNOB_DEFAULT = 50;
export const KNOB_MIN = 30;
export const KNOB_MAX = 80;
/** signal.json contains every row with score >= this, plus all exploited/weaponized rows. */
export const SIGNAL_MIN_SCORE = 35;
/** How far back from generated_at a first exploited signal counts as new (stats.json hourly.new_exploited). */
export const NEW_EXPLOITED_HOURS = 72;
/** stats.json hourly.new_exploited_cves keeps the newest this many; hourly.new_exploited still counts them all. */
export const NEW_EXPLOITED_LIST_MAX = 50;

export function rowFromColumns(cols: readonly string[], values: unknown[]): Row {
  const out: Record<string, unknown> = {};
  for (let i = 0; i < cols.length; i++) out[cols[i]] = values[i];
  return out as unknown as Row;
}

export function rowsFromTable(table: Pick<RowTable, 'cols' | 'rows'>): Row[] {
  return table.rows.map((r) => rowFromColumns(table.cols, r));
}

// ── MCP tool results ─────────────────────────────────────────────────────────────────────────
// What the MCP server (mcp/src/tools.ts) returns. Computed from the v1 files above when a tool is
// called; none of these are files on the data branch. Same rule as v1: additive changes only.

/** The run and the files behind an MCP answer. */
export interface McpData {
  /** meta.generated_at of the run the answer is based on. */
  generated_at: string;
  /** Whole hours from generated_at to the moment the server answered. */
  age_hours: number;
  score_model: string;
  knob_default: number;
  window: Meta['window'];
  /** Sources with ok: false in that run: their evidence is unknown there, not absent. */
  sources_down: SourceId[];
  /** Sources that served a cached copy in that run. */
  sources_stale: SourceId[];
  /** Every file read for this answer: its path on the data branch, the URL it came from and its own generated_at. */
  files: { path: string; url: string; generated_at: string }[];
  /** Set when a refresh failed and the server answered from its last good copy. */
  warning: string | null;
}

/** A Row for agents: readable names, tier at the requested knob. */
export interface McpRow {
  id: string;
  tier: Tier;
  score: number;
  published: string;
  cna: string;
  vendor: string;
  product: string;
  /** Row.t on one line. Untrusted. */
  title: string;
  exploited: boolean;
  weaponized: boolean;
  in_kev: boolean;
  kev_due: string | null;
  cvss: number | null;
  epss: number | null;
  /** Row.c: up to 4 chip ids, strongest first. */
  chips: string[];
  batch: string | null;
}

export interface McpPage<T> {
  data: McpData;
  total: number;
  offset: number;
  next_offset: number | null;
  items: T[];
}

export interface McpVerdict {
  id: string;
  found: true;
  /** Tier at `knob`. */
  tier: Tier;
  /** Plain-language verdict for the tier (shared/mcp.ts). */
  verdict: string;
  knob: number;
  score: number;
  /** base + the sum of reasons[].points is score for an exploited CVE, and raw for any other (score is raw clamped to 0 to 100). */
  score_math: { base: number; raw: number };
  exploited: boolean;
  weaponized: boolean;
  published: string;
  cna: string;
  vendor: string;
  product: string;
  /** CNA title, or the description cut to 160 characters, on one line. Untrusted. */
  title: string;
  cvss: Pick<Cvss, 'score' | 'version' | 'source'> | null;
  epss: Pick<EpssInfo, 'score' | 'percentile' | 'date'> | null;
  kev: Pick<KevInfo, 'date_added' | 'due_date' | 'ransomware'> | null;
  /** Every chip, as in CveDetail.reasons (family losers with points 0, info and unknown chips). */
  reasons: Pick<Reason, 'id' | 'label' | 'points' | 'polarity' | 'url' | 'at'>[];
  unknowns: string[];
  woke: WokeInfo | null;
  links: { page: string; json: string; cve_org: string };
  /** Only with detail: true. */
  detail?: Pick<CveDetail, 'description' | 'affected' | 'cwe' | 'ssvc' | 'kev' | 'epss' | 'exploits' | 'tags' | 'timeline' | 'references'>;
}

export interface McpNotFound {
  id: string;
  found: false;
  note: string;
  links: { cve_org: string } | null;
}

export interface McpVerdictResult {
  data: McpData;
  items: (McpVerdict | McpNotFound)[];
}

export interface McpSignalResult extends McpPage<McpRow> {
  knob: number;
  tiers: Tier[];
  /** The file the rows came from. */
  file: 'signal.json' | 'index.json';
}

export interface McpSearchResult extends McpPage<McpRow> {
  query: string;
  knob: number;
  /** What was searched, in words. */
  scope: string;
}

export interface McpKevDue {
  id: string;
  vendor: string;
  product: string;
  /** Untrusted. */
  name: string;
  date_added: string;
  due_date: string;
  /** due_date minus today (UTC calendar days); negative when overdue. */
  days_left: number;
  ransomware: string;
  forensic_triage: boolean | null;
  /** Untrusted. */
  required_action: string;
  score: number | null;
}

export interface McpKevDueResult {
  data: McpData;
  today_utc: string;
  /** The due-date range searched, inclusive. */
  from: string;
  to: string;
  catalog_version: string | null;
  total: number;
  offset: number;
  next_offset: number | null;
  items: McpKevDue[];
}

export interface McpWokeItem extends McpRow {
  woke_at: string;
  signals: WakeSignal[];
}

export interface McpWokeResult extends McpPage<McpWokeItem> {
  since: string;
  tracking: WokeFile['tracking'];
  skipped: WokeFile['skipped'];
}

export interface McpReceiptsResult {
  data: McpData;
  page: string;
  knob: number;
  definitions: Record<string, string>;
  forward: Omit<ForwardReceipts, 'items' | 'uncounted' | 'gaps'>;
  backtest:
    | (Pick<BacktestReceipts, 'hindsight' | 'computed_at' | 'from' | 'to' | 'days' | 'listed' | 'sets' | 'volume'> & {
        score_model: string | null;
        excluded: { code: 'no_record' | 'not_public'; n: number }[];
        epss_missing: number;
        sources_down: string[];
      })
    | null;
  /** Only with id: that CVE's entries, with rows as McpRow. */
  cve?: {
    id: string;
    forward: (Omit<ReceiptItem, 'row'> & { row: McpRow | null }) | UncountedListing | null;
    backtest: (Omit<BacktestItem, 'row'> & { row: McpRow | null }) | null;
  };
}

/** One matching CVE in check_inventory: an McpRow cut to what triage needs, with its verdict. */
export interface McpInventoryItem extends Pick<McpRow, 'id' | 'tier' | 'score' | 'published' | 'vendor' | 'product' | 'title' | 'exploited' | 'weaponized' | 'in_kev' | 'kev_due'> {
  /** Plain-language verdict for the tier (shared/mcp.ts). */
  verdict: string;
}

/** check_inventory's answer for one name. */
export interface McpInventoryName {
  /** The name as matched: trimmed, lower case, runs of whitespace as one space (shared/watch.ts). */
  name: string;
  /**
   * The Atom feed for the name's slug (`/feeds/v/<slug>.xml`), or null when it has no ASCII letter
   * or digit. The feed matches by slug, so it can also carry spellings this name does not match
   * (accents, punctuation) and can be shared with another name.
   */
  feed: string | null;
  /** Tracked CVEs whose vendor or product is this name, in any tier. 0: nothing has this name. */
  matched: number;
  /** Of those, the ones in the chosen tiers. */
  total: number;
  /** In the chosen tiers but left out by the per-name cap: total minus items.length. */
  omitted: number;
  /** True when matched is 0: no tracked CVE has this exact vendor or product name (a typo, or nothing recent). */
  no_match: boolean;
  /** Most urgent first: tier, then the soonest KEV due date, then score, then newest. */
  items: McpInventoryItem[];
}

export interface McpInventoryResult {
  data: McpData;
  knob: number;
  tiers: Tier[];
  /** The most CVEs shown per name, as asked. */
  per_name: number;
  /** Set when the least urgent CVEs, across all names, were left out to keep the answer within its size budget, saying how many were shown. */
  note: string | null;
  /** What was searched and how names match, in words. */
  scope: string;
  names: McpInventoryName[];
}

/** One package hit by one CVE in one file (check_dependencies). */
export interface McpDependencyFinding {
  cve: string;
  /** Tier at the evidence bar; "possible" when the version in the file could not be compared. */
  group: Tier | 'possible';
  verdict: string;
  score: number;
  in_kev: boolean;
  kev_due: string | null;
  exploited: boolean;
  weaponized: boolean;
  ecosystem: PackageEcosystem;
  /** As the file names it; `named` is the advisory's spelling when they differ (Go). */
  package: string;
  named: string | null;
  version: string | null;
  /** The lowest version that fixes every matching advisory, if one is known. */
  fixed_in: string | null;
  advisories: string[];
  /** Relative to the server's working directory, with forward slashes. */
  file: string;
  line: number | null;
  /** True for a tracked CVE (it has a page and get_verdict knows it); false for an older one from packages-older.json. */
  tracked: boolean;
  url: string;
  /** Upstream text, cut to 160 characters. */
  title: string;
}

export interface McpDependenciesResult {
  data: McpData;
  knob: number;
  /** What was checked and what was not, in words. */
  scope: string;
  /** Set when findings were left out to keep the answer within its size budget, or older CVEs could not be loaded. */
  note: string | null;
  files: { path: string; format: string | null; packages: number; error: string | null }[];
  /** Distinct CVEs per group, over every finding (shown or not). */
  counts: Record<Tier | 'possible', number>;
  packages_checked: number;
  coverage: { tracked_cves: number; older_cves: number; advisories: number; older_missing: string | null };
  /** Findings before the cut; `omitted` of them are left out (least urgent first). */
  total: number;
  omitted: number;
  items: McpDependencyFinding[];
}

export interface McpChangesResult extends McpPage<EventItem> {
  /** `since` as asked, as a full ISO date-time. A date-time is exclusive; a date takes that whole day. */
  since: string;
  /** `until` as asked (events at or before it only), or null. */
  until: string | null;
  /**
   * The span events.json covers: `days` days up to its generated_at. `capped`: the log holds
   * max_items events, so the pipeline dropped its lower-ranked ones and some changes in the span are missing.
   */
  log: { from: string; to: string; days: number; previous_at: string | null; max_items: number; capped: boolean };
  /**
   * Pass it as `since` next time: events.json's generated_at, or `until` when that is earlier. The
   * same on every page when `until` is the first page's next_since.
   */
  next_since: string;
  names: string[] | null;
  types: EventType[] | null;
}
