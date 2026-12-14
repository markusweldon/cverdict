/**
 * Loads the public data contract (shared/contract.ts) from `${BASE_URL}data/v1/`.
 *
 * Every file is fetched at most once per page load and kept in memory; a failed fetch is evicted
 * so a retry refetches. Row tables are decoded with rowsFromTable; CVE details come from the
 * shard named by shardOf(). After reloadFresh() the next page load revalidates every file with
 * the server instead of trusting the browser's HTTP cache.
 */
import {
  SCHEMA_VERSION,
  rowsFromTable,
  type BatchesFile,
  type ChangesFile,
  type EventsFile,
  type CveDetail,
  type CveShard,
  type KevFile,
  type Meta,
  type NameEntry,
  type NamesFile,
  type OsIndexFile,
  type OsReleaseFile,
  type PackagesFile,
  type ReceiptsFile,
  type Row,
  type RowTable,
  type StatsFile,
  type SurgeFile,
  type WokeFile,
} from '../../shared/contract';
import { CVE_ID_RE, shardOf } from '../../shared/shard';
import { setNicknames } from './filters';

export const DATA_BASE = `${import.meta.env.BASE_URL}data/v1/`;
export const FEEDS_BASE = `${import.meta.env.BASE_URL}data/feeds/`;

export class DataError extends Error {
  constructor(
    message: string,
    readonly url: string,
    readonly status: number | null = null,
  ) {
    super(message);
    this.name = 'DataError';
  }
}

/** A cached remote value: `peek()` is synchronous once `load()` has resolved. */
export interface Loader<T> {
  readonly key: string;
  load(): Promise<T>;
  peek(): T | undefined;
  /** Drop a load that has not finished, so the next load() asks the server again. */
  forget?(): void;
}

export interface DataClient {
  readonly base: string;
  readonly meta: Loader<Meta>;
  /** Rows with score ≥ SIGNAL_MIN_SCORE or exploited/weaponized (enough for any knob ≥ 35). */
  readonly signal: Loader<Row[]>;
  /** Every CVE in the window (~700 KB gzip): loaded lazily. */
  readonly index: Loader<Row[]>;
  readonly stats: Loader<StatsFile>;
  /** Monthly breakdowns for The Surge's filters. Older data has none (a 404). */
  readonly surge: Loader<SurgeFile>;
  readonly batches: Loader<BatchesFile>;
  readonly kev: Loader<KevFile>;
  readonly changes: Loader<ChangesFile>;
  /** Verdict events of the last 7 days (about 9 KB gzip), for Today's Heating up strip. */
  readonly events: Loader<EventsFile>;
  /** Old CVEs that woke up (404 on data published before woke.json existed). */
  readonly woke: Loader<WokeFile>;
  /** CVE nicknames ("NemesIIS") by CVE ID, a few KB (404 on data published before names.json existed). */
  readonly names: Loader<ReadonlyMap<string, NameEntry>>;
  /** Receipts: the forward log and the hindsight backtest (404 before receipts.json existed). */
  readonly receipts: Loader<ReceiptsFile>;
  /**
   * Package versions the tracked CVEs affect (about 120 KB gzip): loaded only when someone starts a
   * check on the Check page (404 on data published before packages.json existed).
   */
  readonly packages: Loader<PackagesFile>;
  /** Every other CVE an OSV.dev advisory names (packages-older.json, ~2 MB gzip): no CVE page. Older data has none (a 404). */
  readonly packagesOlder: Loader<PackagesFile>;
  /** Which Debian, Ubuntu and Alpine releases v1/os/ covers (about 2 KB gzip). Older data has none (a 404). */
  readonly osIndex: Loader<OsIndexFile>;
  /** One release's file, by its index entry's `file` ("os/debian-12.json", 0.1 to 0.8 MB gzip). */
  osRelease(file: string): Loader<OsReleaseFile>;
  /** The CVE's full record, or null when it is not in our data (outside the window, not in KEV and not listed as exploited by EU KEV or CIRCL). */
  detail(id: string): Loader<CveDetail | null>;
  /** generated_at of the newest meta.json, bypassing every cache (null when unreachable). */
  latestGeneratedAt(): Promise<string | null>;
  url(path: string): string;
}

export function normalizeCveId(id: string): string | null {
  const n = id.trim().toUpperCase();
  return CVE_ID_RE.test(n) ? n : null;
}

const REVALIDATE_KEY = `${import.meta.env.BASE_URL}revalidate`;

/**
 * Reload the page for a newer pipeline run. A plain reload can be served the previous run's
 * files from the HTTP cache (max-age / stale-while-revalidate), so flag the next load to revalidate.
 */
export function reloadFresh(): void {
  try {
    sessionStorage.setItem(REVALIDATE_KEY, '1');
  } catch {
    // Blocked storage: a plain reload is the best we can do.
  }
  window.location.reload();
}

/** Read and clear the reloadFresh() flag. */
function takeRevalidateFlag(): boolean {
  try {
    const set = sessionStorage.getItem(REVALIDATE_KEY) === '1';
    sessionStorage.removeItem(REVALIDATE_KEY);
    return set;
  } catch {
    return false;
  }
}

export function createDataClient(
  base: string = DATA_BASE,
  fetchImpl: typeof fetch = (input, init) => fetch(input, init),
  /** Revalidate every file with the server (cache: 'no-cache') instead of using fresh cached copies. */
  revalidate = false,
): DataClient {
  const pending = new Map<string, Promise<unknown>>();
  const resolved = new Map<string, unknown>();

  async function getJson(path: string, init?: RequestInit): Promise<unknown> {
    const url = base + path;
    let res: Response;
    try {
      res = await fetchImpl(url, init);
    } catch {
      throw new DataError(`Network error while loading ${path}`, url);
    }
    if (!res.ok) throw new DataError(`${path} returned HTTP ${res.status}`, url, res.status);
    let json: unknown;
    try {
      json = await res.json();
    } catch {
      throw new DataError(`${path} is not valid JSON`, url, res.status);
    }
    const version = (json as { schema_version?: unknown } | null)?.schema_version;
    if (version !== SCHEMA_VERSION) {
      throw new DataError(`${path} uses schema version ${String(version)}; this site reads version ${SCHEMA_VERSION}`, url, res.status);
    }
    return json;
  }

  function resource<T>(path: string, parse: (json: unknown) => T): Loader<T> {
    return {
      key: path,
      peek: () => resolved.get(path) as T | undefined,
      forget: () => void (resolved.has(path) || pending.delete(path)),
      load() {
        let p = pending.get(path) as Promise<T> | undefined;
        if (!p) {
          p = getJson(path, revalidate ? { cache: 'no-cache' } : undefined).then(parse);
          pending.set(path, p);
          p.then(
            (value) => resolved.set(path, value),
            () => pending.delete(path),
          );
        }
        return p;
      },
    };
  }

  /**
   * A file the site can do without: a failed load settles on `fallback` for this page view, so
   * the many components that read it never ask the server again (names.json is a 404 on older data).
   */
  function optional<T>(inner: Loader<T>, fallback: T): Loader<T> {
    let failed = false;
    return {
      key: inner.key,
      peek: () => inner.peek() ?? (failed ? fallback : undefined),
      load: () =>
        inner.load().catch(() => {
          failed = true;
          return fallback;
        }),
    };
  }

  const json = <T>(value: unknown) => value as T;
  const table = (value: unknown) => rowsFromTable(value as RowTable);
  const shards = new Map<string, Loader<CveShard>>();
  const osFiles = new Map<string, Loader<OsReleaseFile>>();
  const shard = (name: string): Loader<CveShard> => {
    let l = shards.get(name);
    if (!l) shards.set(name, (l = resource<CveShard>(`cve/${name}.json`, json)));
    return l;
  };

  return {
    base,
    meta: resource<Meta>('meta.json', json),
    signal: resource('signal.json', table),
    index: resource('index.json', table),
    stats: resource<StatsFile>('stats.json', json),
    surge: resource<SurgeFile>('surge.json', json),
    batches: resource<BatchesFile>('batches.json', json),
    kev: resource<KevFile>('kev.json', json),
    changes: resource<ChangesFile>('changes.json', json),
    events: resource<EventsFile>('events.json', json),
    woke: resource<WokeFile>('woke.json', json),
    names: optional(
      resource('names.json', (v) => {
        const names = new Map((v as NamesFile).names.map((n) => [n.cve, n] as const));
        setNicknames(names);
        return names;
      }),
      new Map(),
    ),
    receipts: resource<ReceiptsFile>('receipts.json', json),
    packages: resource<PackagesFile>('packages.json', json),
    packagesOlder: resource<PackagesFile>('packages-older.json', json),
    osIndex: resource<OsIndexFile>('os/index.json', json),
    osRelease(file) {
      let l = osFiles.get(file);
      if (!l) osFiles.set(file, (l = resource<OsReleaseFile>(file, json)));
      return l;
    },
    detail(id) {
      const norm = normalizeCveId(id);
      if (!norm) return { key: `cve:?${id}`, peek: () => null, load: () => Promise.resolve(null) };
      const s = shard(shardOf(norm));
      const pick = (items: CveShard['items']) => (Object.prototype.hasOwnProperty.call(items, norm) ? items[norm] : null);
      return {
        key: `cve:${norm}`,
        peek: () => {
          const v = s.peek();
          return v ? pick(v.items) : undefined;
        },
        load: async () => pick((await s.load()).items),
      };
    },
    async latestGeneratedAt() {
      try {
        return ((await getJson('meta.json', { cache: 'no-store' })) as Meta).generated_at;
      } catch {
        return null;
      }
    },
    url: (path) => base + path,
  };
}

export const data: DataClient = createDataClient(DATA_BASE, undefined, typeof window !== 'undefined' && takeRevalidateFlag());
