/**
 * Ingest stage: fetch every source (primary → fallback → cache, SPEC §2), stream the whole CVE
 * List once, and return normalised window ∪ KEV ∪ exploited-catalog ∪ woke records with History counters, enrichment data
 * restricted to those records, and a SourceStatus per source.
 */
import { SANITY, type SanityLimits } from './config';
import { euKevListings, exploitedCatalogIds, loadCirclKev, loadEuKev, loadSiberKapan, mergeCatalogs } from './sources/catalogs';
import { cvelistStatuses, openCvelist, scanCvelist, type CvelistRepo, type CvelistScan } from './sources/cvelist';
import { loadEpss, loadEpssOn } from './sources/epss';
import { loadExploitDb } from './sources/exploitdb';
import { loadKev } from './sources/kev';
import { loadMetasploit } from './sources/metasploit';
import { loadNewsFeeds, loadWikidataNames } from './sources/names';
import { loadNuclei, nucleiStatus } from './sources/nuclei';
import { loadNucleiDates } from './sources/nuclei-history';
import { loadOsv } from './sources/osv';
import { osvCveIds } from './packages';
import { openPoc, readPocRepos } from './sources/poc';
import { loadEpssAsOf, type BacktestInputs } from './backtest';
import { EMPTY_STATE, readSection } from './state';
import type { EpssTable, ExploitIndex, IngestOptions, IngestResult, KevCatalog, RunContext } from './types';
import { HttpClient } from './util/http';
import { ymd } from './util/dates';
import { since } from './util/log';
import { detectWakes, epssPastDates, failedWakeDetection, WOKE_SECTION, type WakeDetection } from './woke';

export interface IngestDeps {
  http: HttpClient;
  limits: SanityLimits;
}

export async function ingest(ctx: RunContext, opts: IngestOptions): Promise<IngestResult> {
  const http = new HttpClient({ cacheDir: ctx.cacheDir, offline: ctx.offline, log: ctx.log, fresh: ctx.fresh });
  return ingestWith(ctx, opts, { http, limits: SANITY });
}

/** Keep only the entries for `ids`. */
function restrict<V>(map: Map<string, V> | null, ids: ReadonlySet<string>): Map<string, V> {
  const out = new Map<string, V>();
  if (!map) return out;
  for (const id of ids) {
    const value = map.get(id);
    if (value !== undefined) out.set(id, value);
  }
  return out;
}

/** ingest() with injectable HTTP client and sanity limits (tests, tools). */
export async function ingestWith(ctx: RunContext, opts: IngestOptions, deps: IngestDeps): Promise<IngestResult> {
  const { log } = ctx;
  const { http, limits } = deps;
  const started = performance.now();
  const abort = new AbortController();
  const { signal } = abort;

  // Independent downloads run while the CVE List streams; none of them ever throws.
  const kevP = loadKev(http, limits, signal);
  const epssP = loadEpss(http, ctx.now, limits, signal);
  const metasploitP = loadMetasploit(http, limits, signal);
  const nucleiP = loadNuclei(http, limits, signal);
  // When each CVE's first template landed (git history); only the backtest and the chip date need it.
  const nucleiDatesP = loadNucleiDates({ cacheDir: ctx.cacheDir, offline: ctx.offline, log, limits, repoDir: opts.nucleiDir, signal });
  const exploitDbP = loadExploitDb(http, limits, signal);
  // Known-exploited catalogs besides CISA KEV (E and INFO chips); small, cached for hours.
  const euKevP = loadEuKev(http, limits, signal);
  const circlKevP = loadCirclKev(http, limits, signal);
  const siberKapanP = loadSiberKapan(http, limits, signal);
  // The listings of the catalogs that set the Exploited tier (EU KEV dated against CISA KEV, and
  // CIRCL). Their CVEs are kept whatever their age, like CISA KEV's, and their dated listings are
  // wake signals. SiberKapan is information only: its CVEs are never kept for it.
  const exploitedCatalogsP = Promise.all([euKevP, circlKevP, kevP]).then(([eu, circl, kev]) => ({
    'eu-kev': eu.data ? euKevListings(eu.data, kev.data) : null,
    'circl-kev': circl.data,
  }));
  // Nickname sources for v1/names.json (names.ts): display only, never scored.
  const wikidataP = loadWikidataNames(http, limits, signal);
  const newsP = loadNewsFeeds(http, signal);
  const pocP = openPoc(ctx, opts.pocDir, limits, signal);
  // OSV.dev advisories for packages.json; its own 5-minute budget, and never scored.
  const osvP = loadOsv({ http, cacheDir: ctx.cacheDir, offline: ctx.offline, log, limits, osvDir: opts.osvDir, signal });
  // Every PoC file is read (wake detection needs each CVE's first repo); the scan keeps its own.
  const pocReadP = pocP.then((tree) => readPocRepos(tree, tree.data?.files.keys() ?? [], log, signal));
  // EPSS from WAKE_DAYS before the current score date, for EPSS jumps.
  const epssPastP = epssP.then((e) =>
    e.data?.scoreDate ? loadEpssOn(http, epssPastDates(e.data.scoreDate), limits, signal) : { data: null, error: 'no current EPSS score date' },
  );
  // Wake detection runs as soon as its inputs are in, while the CVE List is still streaming, so
  // old CVEs that woke up are recognised in the pass (or looked up by path right after it).
  const previousState = opts.previousState ?? EMPTY_STATE;
  const previousWoke = readSection(previousState, WOKE_SECTION, log);
  const wakeP: Promise<WakeDetection> = Promise.all([kevP, exploitDbP, metasploitP, nucleiP, pocReadP, epssP, epssPastP, exploitedCatalogsP]).then(
    ([kev, exploitDb, metasploit, nuclei, pocRead, epss, epssPast, catalogs]) => {
      const t0 = performance.now();
      const wake = detectWakes({
        now: ctx.now,
        kev: kev.data,
        exploitdb: exploitDb.data,
        metasploit: metasploit.data?.byCve ?? null,
        metasploitModified: metasploit.data?.firstModified ?? null,
        nuclei: nuclei.data,
        // A stale cached copy is fine for scoring, but cannot date what is new.
        stale: { metasploit: metasploit.status.stale, nuclei: nuclei.status.stale },
        poc: pocRead.status.ok ? pocRead.repos : null,
        epss: epss.data,
        epssPast: epssPast.data,
        epssPastError: epssPast.error,
        catalogs,
        previous: previousWoke,
        previousAt: previousState.generatedAt,
      });
      for (const note of wake.notes) log.info(`woke: ${note}`);
      for (const s of wake.skipped) log.warn(`woke: ${s.kind} skipped: ${s.reason}`);
      log.info(`woke: ${wake.signals.size} CVEs with a wake signal in the period (${since(t0)})`);
      return wake;
    },
  ).catch((err: unknown) => {
    // Never fatal: keep the previous state and say every signal was skipped.
    const message = err instanceof Error ? err.message : String(err);
    log.error(`woke: detection failed (${message})`);
    return failedWakeDetection(previousWoke, message);
  });
  // Backtest refresh only: EPSS of the days before recent KEV listings, downloaded while the CVE List streams.
  const plan = opts.backtest;
  const epssAsOfP = plan ? kevP.then((kev) => loadEpssAsOf(http, kev.data, ctx.now, plan, limits, log, signal)) : Promise.resolve(null);
  const pending = [kevP, epssP, metasploitP, nucleiP, nucleiDatesP, exploitDbP, euKevP, circlKevP, siberKapanP, pocP, pocReadP, epssPastP, wakeP, epssAsOfP, osvP, wikidataP, newsP];

  let repo: CvelistRepo;
  let scan: CvelistScan;
  try {
    repo = await openCvelist(ctx, opts.cvelistDir, limits, signal);
    log.info(`cvelist: reading ${repo.dir} at ${repo.commit.slice(0, 12)}${repo.stale ? ' (stale)' : ''}`);
    scan = await scanCvelist(repo, {
      windowStart: ctx.windowStart,
      now: ctx.now,
      kevIds: kevP.then((kev) => new Set(kev.data?.entries.keys())),
      // Old CVEs that woke up, and those listed as exploited by EU KEV or CIRCL (not SiberKapan,
      // not CIRCL suspected or attempts-only).
      // Every CVE an OSV.dev advisory names for a package, too: v1/packages-older.json scores them
      // for the dependency check (they get no detail shard unless one of the rules above keeps them).
      extraIds: Promise.all([wakeP, exploitedCatalogsP, osvP]).then(
        ([w, c, o]) => new Set([...w.signals.keys(), ...exploitedCatalogIds([c['eu-kev'], c['circl-kev']], ymd(ctx.now)), ...osvCveIds(o.data)]),
      ),
      keepFrom: plan?.volumeFrom,
      minRecords: limits.cvelistRecords,
      log,
      signal,
    });
  } catch (err) {
    // The CVE List is the one fatal source: stop the other downloads before failing.
    abort.abort();
    await Promise.allSettled(pending);
    throw err;
  }

  const ids = new Set(scan.cves.map((c) => c.id));
  const [kev, epss, metasploit, nuclei, nucleiDates, exploitDb, euKev, circlKev, siberKapan, pocRead, wake, epssAsOf, osv, exploitedCatalogs, wikidata, news] = await Promise.all([
    kevP,
    epssP,
    metasploitP,
    nucleiP,
    nucleiDatesP,
    exploitDbP,
    euKevP,
    circlKevP,
    siberKapanP,
    pocReadP,
    wakeP,
    epssAsOfP,
    osvP,
    exploitedCatalogsP,
    wikidataP,
    newsP,
  ]);

  const epssTable: EpssTable = {
    model: epss.data?.model ?? null,
    scoreDate: epss.data?.scoreDate ?? null,
    scores: restrict(epss.data?.scores ?? null, ids),
  };
  const exploits: ExploitIndex = {
    metasploit: restrict(metasploit.data?.byCve ?? null, ids),
    nuclei: restrict(nuclei.data, ids),
    nucleiAdded: restrict(nucleiDates.dates, ids),
    exploitdb: restrict(exploitDb.data?.byCve ?? null, ids),
    // EU KEV dates are checked against the CISA catalog (sources/catalogs.ts).
    catalogs: mergeCatalogs(ids, exploitedCatalogs['eu-kev'], exploitedCatalogs['circl-kev'], siberKapan.data),
    poc: restrict(pocRead.repos, ids),
  };
  const kevCatalog: KevCatalog = kev.data ?? { version: null, dateReleased: null, entries: new Map() };
  const sources = [...cvelistStatuses(repo, scan), kev.status, epss.status, metasploit.status, nucleiStatus(nuclei.status, nucleiDates), exploitDb.status, euKev.status, circlKev.status, siberKapan.status, pocRead.status, osv.status, wikidata.status, news.status];

  const kevInWindow = scan.cves.filter((c) => c.inWindow && (kevCatalog.entries.has(c.id) || c.adpKev)).length;
  log.info(
    `ingest: ${scan.cves.length.toLocaleString('en-US')} records (${scan.windowPublished.toLocaleString('en-US')} in window, ` +
      `${kevInWindow} of them KEV) · EPSS ${epssTable.scores.size} · Metasploit ${exploits.metasploit.size} · ` +
      `Nuclei ${exploits.nuclei.size} · Exploit-DB ${exploits.exploitdb.size} · PoC ${exploits.poc.size} · other KEV catalogs ${exploits.catalogs?.size ?? 0} · ${since(started)}`,
  );
  for (const s of sources) {
    if (!s.ok || s.stale) log.warn(`ingest: source ${s.id} ${s.ok ? 'stale' : 'unavailable'}${s.error ? `: ${s.error}` : ''}`);
  }

  return {
    cves: scan.cves,
    history: scan.history,
    rejectedInWindow: scan.rejectedInWindow,
    kev: kevCatalog,
    epss: epssTable,
    exploits,
    sources,
    cvelistCommit: repo.commit,
    wake,
    osv: osv.data,
    names: { wikidata: wikidata.data, feeds: news.data },
    euKevIds: euKev.data ? [...euKev.data.keys()] : null,
    ...(plan && epssAsOf
      ? {
          backtest: {
            epss: epssAsOf,
            reuse: plan.reuse,
            metasploitModified: restrict(metasploit.data?.firstModified ?? null, ids),
            // Null when no dates could be read: the backtest then lists them as missing.
            nucleiAdded: nucleiDates.dates ? restrict(nucleiDates.dates, ids) : null,
            exploitdbAdded: exploitDb.data?.added ?? new Map(),
            volumeFrom: plan.volumeFrom.toISOString(),
          } satisfies BacktestInputs,
        }
      : {}),
  };
}
