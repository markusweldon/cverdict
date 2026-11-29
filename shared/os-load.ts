/**
 * Which v1/os/ release files a check needs, and how they join the package index: shared by the
 * Check page, the CLI and the MCP server, which each fetch the files their own way. Only the
 * releases the user's packages name are fetched, so a check without distro packages fetches nothing.
 */
import { OS_RELEASE_RE, osFile } from './os';
import { isOsEcosystem, rowsFromTable, type OsEcosystem, type OsIndexFile, type OsReleaseFile, type PackageAffect, type PackagesFile } from './contract';

/** A compact OS entry (OsAffect) as the PackageAffect the matcher reads: its advisory, and ">=0" back at the start of each range. */
export function expandAffect(entry: unknown, prefix: string): PackageAffect | null {
  if (!Array.isArray(entry) || typeof entry[0] !== 'string' || !Array.isArray(entry[1])) return null;
  const [cve, ranges, advisory] = entry as [string, unknown[], unknown];
  const out: string[][] = [];
  for (const r of ranges) {
    if (!Array.isArray(r) || !r.every((e) => typeof e === 'string')) return null;
    out.push(r.length > 0 && (r[0] as string).startsWith('>=') ? [...(r as string[])] : ['>=0', ...(r as string[])]);
  }
  return [cve, typeof advisory === 'string' ? advisory : `${prefix}-${cve}`, out];
}

export interface OsNeed {
  eco: OsEcosystem;
  release: string;
}

/** The distro releases a list of packages names (packages without a release, or skipped, need none). */
export function osNeeds(components: readonly { eco: string | null; release?: string | null; skip?: string }[]): OsNeed[] {
  const out = new Map<string, OsNeed>();
  for (const c of components) {
    if (!c.eco || c.skip || !c.release || !isOsEcosystem(c.eco as OsEcosystem)) continue;
    const eco = c.eco as OsEcosystem;
    out.set(`${eco}/${c.release}`, { eco, release: c.release });
  }
  return [...out.values()];
}

/** What the index says about each needed release: its file to fetch, or why there is none. */
export interface OsPlan {
  /** "Debian/12" → file under v1/ ("os/debian-12.json"). */
  files: Map<string, string>;
  notFollowed: Set<string>;
  /** No data in this run: the index or the distro's copy is missing. */
  failed: Set<string>;
}

export function osPlan(index: OsIndexFile | null, needs: readonly OsNeed[]): OsPlan {
  const plan: OsPlan = { files: new Map(), notFollowed: new Set(), failed: new Set() };
  for (const n of needs) {
    const tag = `${n.eco}/${n.release}`;
    const source = index?.sources?.find((s) => s.ecosystem === n.eco);
    if (!index || !source?.ok) {
      plan.failed.add(tag);
      continue;
    }
    const entry = index.releases.find((r) => r.ecosystem === n.eco && r.release === n.release);
    if (!entry) continue; // Never named by the tracker: "os-unknown".
    // The path is made here from a checked release name, never taken from the (remote) index.
    const file = OS_RELEASE_RE.test(n.release) ? osFile(n.eco, n.release) : null;
    if (!entry.followed || entry.file !== file || file === null) plan.notFollowed.add(tag);
    else plan.files.set(tag, file);
  }
  return plan;
}

/**
 * The package index with distro release files merged in: their packages, their source status (so
 * the ecosystem counts as available) and the rows of CVEs the index does not have yet. `noPage`:
 * the CVEs added that have no CVE page (no detail shard), which link to cve.org.
 */
export function mergeOsFiles(base: PackagesFile, files: readonly OsReleaseFile[]): { file: PackagesFile; noPage: Set<string> } {
  if (files.length === 0) return { file: base, noPage: new Set() };
  const have = new Set(rowsFromTable(base.cves).map((r) => r.id));
  const packages: PackagesFile['packages'] = { ...base.packages };
  const sources = [...base.sources];
  const rows = [...base.cves.rows];
  const noPage = new Set<string>();
  for (const f of files) {
    const eco = f.ecosystem;
    const merged = new Map<string, PackageAffect[]>(Object.entries(packages[eco] ?? {}));
    for (const [key, list] of Object.entries(f.packages ?? {})) {
      if (!Array.isArray(list)) continue;
      merged.set(key, list.map((e) => expandAffect(e, f.prefix)).filter((e): e is PackageAffect => e !== null));
    }
    packages[eco] = Object.fromEntries(merged);
    for (const s of f.sources) if (!sources.some((x) => x.ecosystem === s.ecosystem)) sources.push(s);
    const tracked = new Set(f.tracked);
    const order = base.cves.cols.map((c) => f.cves.cols.indexOf(c));
    const idCol = f.cves.cols.indexOf('id');
    for (const r of f.cves.rows) {
      const id = r[idCol] as string;
      if (have.has(id)) continue;
      have.add(id);
      rows.push(order.map((j) => (j < 0 ? null : r[j])));
      if (!tracked.has(id)) noPage.add(id);
    }
  }
  return { file: { ...base, packages, sources, cves: { cols: base.cves.cols, rows } }, noPage };
}
