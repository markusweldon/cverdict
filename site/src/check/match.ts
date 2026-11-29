/**
 * Matches parsed packages against v1/packages.json: which tracked CVEs affect which versions.
 *
 * The rule is OSV's, through shared/versions.ts (the pipeline uses the same code): a version is
 * affected when an advisory lists it or one of its ranges contains it. Anything that cannot be
 * compared is "possibly affected", never clean. Lookups go through Maps built once from the file,
 * so a package named `__proto__` or `constructor` cannot reach Object.prototype.
 */
import { ALL_ECOSYSTEMS, isOsEcosystem, rowsFromTable, tierFor, type OsEcosystem, type PackageAffect, type PackageEcosystem, type PackagesFile, type Row, type Tier } from '../../../shared/contract';
import { isKernelSource, osPackageKey } from '../../../shared/os';
import { packageKey } from '../../../shared/packages';
import { COMPARATORS, compileRanges, matchAffect, parseEvent } from '../../../shared/versions';
import type { Component, FormatId, NoVersionReason, Parsed, SkipReason } from './parse';

export interface AdvisoryHit {
  id: string;
  ranges: string[][];
  /** Listed versions the ranges do not cover. */
  versions: string[];
  /** The advisory lists this exact version. */
  listed: boolean;
  /** The next fixed version above the user's, from the range that matched. */
  fixedIn: string | null;
}

/**
 * Why a package is only possibly affected. For Go: 'name-case', the advisory names the module
 * with other capital letters (package URLs are often lowercased, Go paths are case-sensitive);
 * 'go-package', the advisory names a path inside the module (a package, or a nested module).
 */
export type UncheckedReason = NoVersionReason | 'version' | 'range' | 'name-case' | 'go-package';

export interface PackageHit {
  eco: PackageEcosystem;
  name: string;
  version: string | null;
  /** Distro packages: the release, and the installed package when it differs from the source. */
  release?: string;
  binary?: string;
  /** null: affected. */
  unchecked: UncheckedReason | null;
  /** For 'name-case' and 'go-package': the package as the advisory names it. */
  named?: string;
  advisories: AdvisoryHit[];
}

export interface CveHit {
  row: Row;
  /** At least one package is affected; otherwise every package is only possibly affected. */
  affected: boolean;
  packages: PackageHit[];
}

/**
 * 'eco-down': no advisory data for the ecosystem (or the distro release) in this run. 'os-eol': the
 * distro tracker no longer follows the release (past its end of life). 'os-unknown': the tracker
 * has never named the release. 'os-kernel': a Linux kernel source package (linux-libc-dev and the
 * like): a container runs on its host's kernel, so v1/os/ leaves the kernel out.
 */
export type NotCheckedReason = SkipReason | 'eco-down' | 'os-eol' | 'os-unknown' | 'os-kernel';

export interface NotCheckedGroup {
  reason: NotCheckedReason;
  /** For 'eco-down', 'os-eol' and 'os-unknown': the ecosystem whose advisory data is missing. */
  eco?: PackageEcosystem;
  /** For a distro: the release. */
  release?: string;
  items: Component[];
}

/** "Debian/12": how a distro release is named in OsCoverage. */
export const osTag = (eco: OsEcosystem, release: string): string => `${eco}/${release}`;

/**
 * Which distro releases this check has data for (the v1/os/ files merged into the index), which
 * the tracker no longer follows, and which could not be loaded. Without it, every distro package
 * is "not checked".
 */
export interface OsCoverage {
  loaded: ReadonlySet<string>;
  notFollowed: ReadonlySet<string>;
  failed: ReadonlySet<string>;
}

export interface CheckResult {
  format: FormatId;
  /** Packages read from the file, and distinct ones (ecosystem, name, version). */
  total: number;
  distinct: number;
  /** Distinct packages that were compared (not in `notChecked`). */
  checked: number;
  /** CVEs in the index this result was checked against. */
  indexCves: number;
  cves: CveHit[];
  /** Distinct packages with at least one affecting CVE; and those only possibly affected. */
  affectedPackages: number;
  possiblePackages: number;
  notChecked: NotCheckedGroup[];
  /** Compared, and no tracked CVE affects them. */
  clean: Component[];
  notes: string[];
}

const NOT_CHECKED_ORDER: readonly NotCheckedReason[] = ['eco-down', 'os-eol', 'os-unknown', 'os-release', 'os-kernel', 'ecosystem', 'no-purl', 'bad-purl', 'not-registry', 'dev-branch', 'go-stdlib'];

/** The fixed version the matching range names next above `version`, if any. */
function fixedIn(eco: PackageEcosystem, version: string, ranges: readonly (readonly string[])[]): string | null {
  const c = COMPARATORS[eco];
  const v = c.parse(version);
  if (v === null) return null;
  for (const range of ranges) {
    if (compileRanges(eco, [range])(version) !== true) continue;
    let best: { key: unknown; text: string } | null = null;
    for (const e of range) {
      const p = parseEvent(e);
      if (p?.op !== '<') continue;
      const key = c.parse(p.v);
      if (key !== null && c.cmp(key, v) > 0 && (best === null || c.cmp(key, best.key) < 0)) best = { key, text: p.v };
    }
    if (best) return best.text;
  }
  return null;
}

const isAffect = (a: unknown): a is PackageAffect => Array.isArray(a) && typeof a[0] === 'string' && typeof a[1] === 'string' && Array.isArray(a[2]);

interface Lookup {
  /** The package key as the index writes it. */
  key: string;
  list: readonly PackageAffect[];
  /** null: the exact key. */
  reason: 'name-case' | 'go-package' | null;
}

const GO_MAJOR = /^v[0-9]+$/;

/**
 * Go paths an advisory names that may belong to a module in the file: the same path in other
 * letter case, and paths inside the module. A path belongs to the longest module of the file that
 * is a prefix of it (Go's rule), never across a /vN major-version element, which starts another
 * module. Prefixes compare in any letter case, so a lowercased package URL of a module owns the
 * paths inside it too. Built once per check from the file's own Go modules.
 */
function goLookups(go: ReadonlyMap<string, PackageAffect[]>, modules: ReadonlySet<string>): { lower: Map<string, Lookup[]>; inside: Map<string, Lookup[]> } {
  const lower = new Map<string, Lookup[]>();
  const inside = new Map<string, Lookup[]>();
  const add = <T>(m: Map<string, T[]>, k: string, v: T) => {
    const list = m.get(k);
    if (list) list.push(v);
    else m.set(k, [v]);
  };
  // The file's modules by lowercased path (a file can list one module in two spellings).
  const byLower = new Map<string, string[]>();
  for (const m of modules) add(byLower, m.toLowerCase(), m);
  for (const [key, list] of go) {
    if (!Array.isArray(list)) continue;
    add(lower, key.toLowerCase(), { key, list, reason: 'name-case' });
    if (byLower.has(key.toLowerCase())) continue;
    const parts = key.split('/');
    for (let i = parts.length - 1; i > 0; i--) {
      if (GO_MAJOR.test(parts[i])) break;
      const owners = byLower.get(parts.slice(0, i).join('/').toLowerCase());
      if (owners) {
        for (const owner of owners) add(inside, owner, { key, list, reason: 'go-package' });
        break;
      }
    }
  }
  return { lower, inside };
}

/** The key a component has in the index: its package key, after its release for a distro package. */
const keyOf = (c: Component, eco: PackageEcosystem) => (isOsEcosystem(eco) ? osPackageKey(c.release ?? '', c.name) : packageKey(eco, c.name));

/** Check every package of `parsed` against the index. Pure: no I/O. */
export function checkComponents(parsed: Parsed, file: PackagesFile, os: OsCoverage | null = null): CheckResult {
  const rows = new Map(rowsFromTable(file.cves).map((r) => [r.id, r]));
  const index = new Map<PackageEcosystem, Map<string, PackageAffect[]>>();
  const ok = new Set(file.sources.filter((s) => s.ok).map((s) => s.ecosystem));
  for (const eco of ALL_ECOSYSTEMS) {
    const pkgs: unknown = file.packages?.[eco];
    if (ok.has(eco) && typeof pkgs === 'object' && pkgs !== null) index.set(eco, new Map(Object.entries(pkgs as Record<string, PackageAffect[]>)));
  }

  // One entry per (ecosystem, package key, version, reason).
  const distinct = new Map<string, Component>();
  const binaries = new Map<string, string[]>();
  for (const c of parsed.components) {
    const k = [c.eco ?? `~${c.type ?? ''}`, c.eco ? keyOf(c, c.eco) : c.name, c.version ?? '', c.skip ?? c.noVersion ?? ''].join('\u0000');
    const seen = distinct.get(k);
    if (!seen) distinct.set(k, c.eco && isOsEcosystem(c.eco) ? { ...c } : c);
    // Binaries of one distro source package ("libssl3", "openssl") are one entry, listing each.
    if (c.eco && isOsEcosystem(c.eco)) {
      const list = binaries.get(k) ?? [];
      if (!list.includes(c.binary ?? c.name)) list.push(c.binary ?? c.name);
      binaries.set(k, list);
    }
  }

  for (const [k, list] of binaries) {
    const c = distinct.get(k)!;
    if (list.length === 1 && list[0] === c.name) delete c.binary;
    else c.binary = list.join(', ');
  }

  const goIndex = index.get('Go');
  const goModules = new Set<string>();
  for (const c of distinct.values()) if (c.eco === 'Go' && !c.skip) goModules.add(packageKey('Go', c.name));
  const go = goIndex ? goLookups(goIndex, goModules) : null;

  const notChecked = new Map<string, NotCheckedGroup>();
  const skip = (reason: NotCheckedReason, c: Component, eco?: PackageEcosystem, release?: string) => {
    const k = `${reason}:${eco ?? ''}:${release ?? ''}`;
    let g = notChecked.get(k);
    if (!g) notChecked.set(k, (g = release === undefined ? { reason, eco, items: [] } : { reason, eco, release, items: [] }));
    g.items.push(c);
  };
  const byCve = new Map<string, PackageHit[]>();
  const clean: Component[] = [];
  const affectedKeys = new Set<string>();
  const possibleKeys = new Set<string>();

  for (const c of distinct.values()) {
    if (c.skip || !c.eco) {
      skip(c.skip ?? 'ecosystem', c);
      continue;
    }
    const eco = c.eco;
    if (isOsEcosystem(eco)) {
      const release = c.release ?? '';
      if (isKernelSource(c.name)) {
        skip('os-kernel', c, eco, release);
        continue;
      }
      const tag = osTag(eco, release);
      if (!os || !os.loaded.has(tag)) {
        skip(!os || os.failed.has(tag) ? 'eco-down' : os.notFollowed.has(tag) ? 'os-eol' : 'os-unknown', c, eco, release);
        continue;
      }
    }
    const pkgs = index.get(eco);
    if (!pkgs) {
      skip('eco-down', c, eco);
      continue;
    }
    const key = keyOf(c, eco);
    const found: unknown = pkgs.get(key);
    const exact = Array.isArray(found) ? (found as PackageAffect[]) : undefined;
    const lookups: Lookup[] = exact ? [{ key, list: exact, reason: null }] : [];
    if (eco === 'Go' && go) {
      // A lowercased package URL of a mixed-case module: only when the exact path has no entry.
      if (!exact) lookups.push(...(go.lower.get(key.toLowerCase()) ?? []));
      lookups.push(...(go.inside.get(key) ?? []));
    }
    // A CVE the exact path names keeps the exact path's answer, "not affected" included.
    const named = new Set((exact ?? []).filter(isAffect).map((a) => a[0]));
    const perCve = new Map<string, { affected: AdvisoryHit[]; unchecked: AdvisoryHit[]; via: Lookup }>();
    for (const via of lookups) {
      for (const a of via.list) {
        if (!isAffect(a)) continue;
        const [cve, id, ranges, versions = []] = a;
        if (via.reason && named.has(cve)) continue;
        const verdict = matchAffect(eco, c.version, ranges, versions);
        if (verdict === 'not_affected') continue;
        let e = perCve.get(cve);
        if (e && e.via !== via) continue;
        if (!e) perCve.set(cve, (e = { affected: [], unchecked: [], via }));
        const listed = c.version !== null && versions.includes(c.version);
        const hit: AdvisoryHit = { id, ranges, versions, listed, fixedIn: verdict === 'affected' && c.version !== null && !listed ? fixedIn(eco, c.version, ranges) : null };
        (verdict === 'affected' ? e.affected : e.unchecked).push(hit);
      }
    }
    const id = `${eco}\u0000${key}\u0000${c.version ?? ''}`;
    let any = false;
    for (const [cve, e] of perCve) {
      if (!rows.has(cve)) continue;
      any = true;
      const inRange = e.affected.length > 0;
      const affected = inRange && e.via.reason === null;
      const unchecked: UncheckedReason | null = affected
        ? null
        : (e.via.reason ?? c.noVersion ?? (c.version !== null && COMPARATORS[eco].parse(c.version) === null ? 'version' : 'range'));
      let hits = byCve.get(cve);
      if (!hits) byCve.set(cve, (hits = []));
      const hit: PackageHit = { eco, name: c.name, version: c.version, unchecked, advisories: inRange ? e.affected : e.unchecked };
      if (c.release) hit.release = c.release;
      if (c.binary) hit.binary = c.binary;
      if (e.via.reason) hit.named = e.via.key;
      hits.push(hit);
      (affected ? affectedKeys : possibleKeys).add(id);
    }
    if (!any) clean.push(c);
  }

  const cves: CveHit[] = [];
  for (const [cve, packages] of byCve) {
    const row = rows.get(cve);
    if (row) cves.push({ row, affected: packages.some((p) => p.unchecked === null), packages });
  }
  for (const k of affectedKeys) possibleKeys.delete(k);
  const groups = [...notChecked.values()].sort((a, b) => NOT_CHECKED_ORDER.indexOf(a.reason) - NOT_CHECKED_ORDER.indexOf(b.reason) || (a.eco ?? '').localeCompare(b.eco ?? ''));
  const skipped = groups.reduce((n, g) => n + g.items.length, 0);
  return {
    format: parsed.format,
    total: parsed.components.length,
    distinct: distinct.size,
    checked: distinct.size - skipped,
    indexCves: rows.size,
    cves,
    affectedPackages: affectedKeys.size,
    possiblePackages: possibleKeys.size,
    notChecked: groups,
    clean,
    notes: parsed.notes,
  };
}

export type Group = Tier | 'possible';
export const GROUP_ORDER: readonly Group[] = ['exploited', 'likely', 'watch', 'quiet', 'possible'];

/** CVEs grouped by tier at `knob` (possibly affected ones apart), each group by score, then newest. */
export function groupByTier(cves: readonly CveHit[], knob: number): Map<Group, CveHit[]> {
  const out = new Map<Group, CveHit[]>(GROUP_ORDER.map((g) => [g, []]));
  for (const c of cves) out.get(c.affected ? tierFor(c.row.s, c.row.x === 1, c.row.w === 1, knob) : 'possible')!.push(c);
  for (const list of out.values()) list.sort((a, b) => b.row.s - a.row.s || b.row.pub.localeCompare(a.row.pub) || a.row.id.localeCompare(b.row.id));
  return out;
}
