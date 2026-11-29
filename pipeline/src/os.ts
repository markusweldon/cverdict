/**
 * v1/os/index.json and v1/os/<distro>-<release>.json (docs/DATA.md): which Debian, Ubuntu and
 * Alpine package versions CVEs affect, one file per release the distro still follows, for the
 * Check page, the CLI and the MCP server. Built every run from the OSV mirror (sources/osv.ts),
 * whose distro copies key packages "<release>/<source package>".
 *
 * The Linux kernel is left out (sources/osv.ts): a container runs on its host's. Entries are compact
 * (compactAffect): the advisory ID and the leading ">=0" every tracker range has are left out.
 *
 * Kept apart from v1/packages.json because the licences differ (OS_ATTRIBUTION in
 * shared/packages.ts): Ubuntu's and Alpine's data is share-alike, and Debian states no licence.
 * Each release file carries only its own distro's attribution.
 */
import {
  OS_ECOSYSTEMS,
  ROW_COLS,
  SCHEMA_VERSION,
  WATCH_FLOOR,
  type OsEcosystem,
  type OsAffect,
  type OsIndexFile,
  type OsReleaseEntry,
  type OsReleaseFile,
  type PackageAffect,
  type PackageSourceStatus,
  type Row,
} from '../../shared/contract';
import { osFile, osReleaseName } from '../../shared/os';
import { OS_ATTRIBUTION } from '../../shared/packages';
import { slimRow } from './packages';
import type { OsvData } from './sources/osv';

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** The advisory ID prefix of each distro's tracker records (OS_ATTRIBUTION). */
const OS_PREFIX: Readonly<Record<OsEcosystem, string>> = { Debian: 'DEBIAN-CVE', Ubuntu: 'UBUNTU-CVE', Alpine: 'ALPINE-CVE' };

/** CVEs published this recently decide whether a release is still followed. */
export const OS_RECENT_DAYS = 180;
/** A release is followed when it is named for at least this share of the busiest release's recent CVEs. */
export const OS_FOLLOWED_SHARE = 0.1;

export function osScope(): string {
  return (
    'Every CVE that the Debian Security Tracker, the Ubuntu CVE Tracker or the Alpine SecDB (through OSV.dev) names for a source package of a release, ' +
    'one file per release the tracker still follows, scored by the same model. The Linux kernel is left out (a container runs on its host\'s). ' +
    'Only advisory IDs, package names and version ranges are kept.'
  );
}

/** Newest release first: numerically by each dotted part, "v" prefixes aside. */
function cmpRelease(a: string, b: string): number {
  const x = a.replace(/^v/, '').split('.').map(Number);
  const y = b.replace(/^v/, '').split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (y[i] ?? 0) - (x[i] ?? 0);
  return 0;
}

/**
 * An entry as an OS file writes it (OsAffect): no advisory when it is "<prefix>-<CVE ID>", and no
 * leading ">=0" in a range (expandOsFile in shared/os-load.ts puts both back).
 */
export function compactAffect([cve, advisory, ranges]: PackageAffect, prefix: string): OsAffect {
  const r = ranges.map((range) => (range[0] === '>=0' ? range.slice(1) : [...range]));
  return advisory === `${prefix}-${cve}` ? [cve, r] : [cve, r, advisory];
}

/** A row as an OS file keeps it: slim, and for a Quiet CVE no text at all (it never leaves Quiet at any bar). */
export function osRow(r: Row): Row {
  const slim = slimRow(r);
  const quiet = r.s < WATCH_FLOOR && r.x !== 1 && r.w !== 1;
  return quiet ? { ...slim, cna: '', v: '', p: '', t: '' } : slim;
}

export interface OsFiles {
  index: OsIndexFile;
  /** Path under v1/ ("os/debian-12.json") → file. */
  releases: Map<string, OsReleaseFile>;
}

/**
 * The index and one file per followed release. `rows` holds a row for every scored CVE (tracked
 * ones and older ones alike); `tracked` the CVEs with a detail shard. A CVE without a row (not in
 * the CVE List, or rejected) is left out, as in packages.json.
 */
export function buildOsFiles(osv: OsvData, rows: ReadonlyMap<string, Row>, tracked: ReadonlySet<string>, generatedAt: string, now: number): OsFiles {
  const recentFrom = now - OS_RECENT_DAYS * 86_400_000;
  const sources: PackageSourceStatus[] = [];
  const entries: OsReleaseEntry[] = [];
  const releases = new Map<string, OsReleaseFile>();
  for (const eco of OS_ECOSYSTEMS) {
    const status = osv.statuses[eco];
    const copy = osv.mirror.ecosystems[eco];
    const ok = status.ok && copy !== undefined;
    // Release → package key → "cve advisory" → entry.
    const byRelease = new Map<string, Map<string, Map<string, PackageAffect>>>();
    let matched = 0;
    if (ok) {
      for (const [id, , cves, affected] of copy.records) {
        const hit = cves.filter((c) => rows.has(c));
        if (hit.length === 0) continue;
        matched++;
        for (const [key, ranges, extra] of affected) {
          const slash = key.indexOf('/');
          if (slash <= 0) continue;
          const release = key.slice(0, slash);
          let pkgs = byRelease.get(release);
          if (!pkgs) byRelease.set(release, (pkgs = new Map()));
          let list = pkgs.get(key);
          if (!list) pkgs.set(key, (list = new Map()));
          for (const cve of hit) {
            const k = `${cve} ${id}`;
            const cur = list.get(k);
            if (!cur) {
              list.set(k, extra && extra.length > 0 ? [cve, id, ranges.map((r) => [...r]), [...extra]] : [cve, id, ranges.map((r) => [...r])]);
              continue;
            }
            for (const r of ranges) if (!cur[2].some((x) => x.join('\n') === r.join('\n'))) cur[2].push([...r]);
          }
        }
      }
    }
    const source: PackageSourceStatus = {
      ecosystem: eco,
      ok,
      stale: status.stale,
      fetched_at: status.fetched_at,
      modified: status.modified,
      advisories: status.advisories,
      matched,
      error: status.error,
    };
    sources.push(source);

    const stats = [...byRelease].map(([release, pkgs]) => {
      const cves = new Set<string>();
      for (const list of pkgs.values()) for (const e of list.values()) cves.add(e[0]);
      let recent = 0;
      for (const c of cves) if (Date.parse(rows.get(c)!.pub) >= recentFrom) recent++;
      return { release, pkgs, cves, recent };
    });
    const busiest = Math.max(0, ...stats.map((s) => s.recent));
    for (const s of stats.sort((a, b) => cmpRelease(a.release, b.release))) {
      const followed = busiest > 0 && s.recent >= busiest * OS_FOLLOWED_SHARE;
      const file = followed ? osFile(eco, s.release) : null;
      entries.push({ ecosystem: eco, release: s.release, name: osReleaseName(eco, s.release), followed, file, packages: s.pkgs.size, cves: s.cves.size, recent: s.recent });
      if (!file) continue;
      const ids = [...s.cves].sort(byText);
      const idPrefix = OS_PREFIX[eco].replace(/-CVE$/, '');
      releases.set(file, {
        schema_version: SCHEMA_VERSION,
        generated_at: generatedAt,
        scope: `${osReleaseName(eco, s.release)}: ${osScope()}`,
        attribution: OS_ATTRIBUTION.filter((a) => a.prefixes.includes(OS_PREFIX[eco])).map((a) => ({ ...a, prefixes: [...a.prefixes] })),
        sources: [{ ...source, matched: s.cves.size }],
        distinct: { advisories: status.advisories, matched },
        cves: { cols: ROW_COLS, rows: ids.map((id) => ROW_COLS.map((c) => osRow(rows.get(id)!)[c])) },
        packages: Object.fromEntries(
          [...s.pkgs.keys()].sort(byText).map((key) => [key, [...s.pkgs.get(key)!.values()].sort((a, b) => byText(a[0], b[0]) || byText(a[1], b[1])).map((e) => compactAffect(e, idPrefix))]),
        ),
        ecosystem: eco,
        release: s.release,
        prefix: idPrefix,
        tracked: ids.filter((id) => tracked.has(id)),
      });
    }
  }
  return {
    index: {
      schema_version: SCHEMA_VERSION,
      generated_at: generatedAt,
      scope: osScope(),
      attribution: OS_ATTRIBUTION.map((a) => ({ ...a, prefixes: [...a.prefixes] })),
      sources,
      releases: entries,
    },
    releases,
  };
}

/** For the run summary: releases with a file, their CVEs, and the release files' total size. */
export function osSummary(files: OsFiles): { releases: number; notFollowed: number; byEcosystem: { ecosystem: OsEcosystem; releases: string[] }[] } {
  return {
    releases: files.releases.size,
    notFollowed: files.index.releases.filter((r) => !r.followed).length,
    byEcosystem: OS_ECOSYSTEMS.map((ecosystem) => ({ ecosystem, releases: files.index.releases.filter((r) => r.ecosystem === ecosystem && r.followed).map((r) => r.release) })),
  };
}
