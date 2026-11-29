import { describe, expect, it } from 'vitest';
import { ROW_COLS, type Row } from '../../../shared/contract';
import { osFile } from '../../../shared/os';
import { buildOsFiles, osRow } from '../../src/os';
import { compactRecord, emptyOsvData, isValidLite, keepsRecord, osvRelease, type OsvData, type OsvLite } from '../../src/sources/osv';

/** A Debian tracker record as OSV.dev publishes it (DEBIAN-CVE-2024-1234 style, trimmed). */
const debianRecord = {
  schema_version: '1.9.0',
  id: 'DEBIAN-CVE-2026-0001',
  modified: '2026-11-20T00:00:00Z',
  upstream: ['CVE-2026-0001'],
  affected: [
    { package: { name: 'openssl', ecosystem: 'Debian:12' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.15-1~deb12u1' }] }], versions: ['3.0.11-1~deb12u2', '3.0.13-1~deb12u1'] },
    { package: { name: 'openssl', ecosystem: 'Debian:13' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] },
    { package: { name: 'linux-signed-amd64', ecosystem: 'Debian:12' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] },
    { package: { name: 'linux', ecosystem: 'Debian:12' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] },
  ],
};

const ubuntuRecord = {
  id: 'UBUNTU-CVE-2026-0002',
  modified: '2026-11-21T00:00:00Z',
  upstream: ['CVE-2026-0002'],
  affected: [
    { package: { name: 'curl', ecosystem: 'Ubuntu:22.04:LTS' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '7.81.0-1ubuntu1.20' }] }] },
    { package: { name: 'curl', ecosystem: 'Ubuntu:Pro:20.04:LTS' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '7.68.0-1ubuntu2.25+esm1' }] }] },
    { package: { name: 'curl', ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] },
    { package: { name: 'linux-aws', ecosystem: 'Ubuntu:22.04:LTS' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] },
  ],
};

const alpineRecord = {
  id: 'ALPINE-CVE-2026-0003',
  modified: '2026-11-22T00:00:00Z',
  upstream: ['CVE-2026-0003'],
  affected: [{ package: { name: 'busybox', ecosystem: 'Alpine:v3.20' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.36.1-r29' }] }] }],
};

describe('distro records in the OSV mirror', () => {
  it('names releases as OSV does, folding Ubuntu Pro into its release and dropping special builds', () => {
    expect(osvRelease('Debian', 'Debian:12')).toBe('12');
    expect(osvRelease('Debian', 'Debian:6.0')).toBe('6.0');
    expect(osvRelease('Ubuntu', 'Ubuntu:22.04:LTS')).toBe('22.04');
    expect(osvRelease('Ubuntu', 'Ubuntu:25.10')).toBe('25.10');
    expect(osvRelease('Ubuntu', 'Ubuntu:Pro:20.04:LTS')).toBe('20.04');
    expect(osvRelease('Ubuntu', 'Ubuntu:Pro:FIPS-updates:22.04:LTS')).toBeNull();
    expect(osvRelease('Ubuntu', 'Ubuntu:Pro:Realtime:24.04:LTS')).toBeNull();
    expect(osvRelease('Ubuntu', 'Ubuntu:22.04:LTS:for:NVIDIA:BlueField')).toBeNull();
    expect(osvRelease('Alpine', 'Alpine:v3.20')).toBe('v3.20');
    expect(osvRelease('Alpine', 'Debian:12')).toBeNull();
  });

  it('keeps only the per-CVE tracker records of a distro', () => {
    expect(keepsRecord('Debian', 'DEBIAN-CVE-2026-0001')).toBe(true);
    expect(keepsRecord('Debian', 'DSA-5000-1')).toBe(false);
    expect(keepsRecord('Debian', 'DLA-4000-1')).toBe(false);
    expect(keepsRecord('Ubuntu', 'USN-7000-1')).toBe(false);
    expect(keepsRecord('Alpine', 'ALPINE-CVE-2026-0003')).toBe(true);
    expect(keepsRecord('npm', 'MAL-2026-1')).toBe(false);
    expect(keepsRecord('npm', 'GHSA-aaaa-bbbb-cccc')).toBe(true);
  });

  it('reads the CVE from `upstream`, keys packages by release and source, and drops the kernel and listed versions', () => {
    expect(compactRecord(debianRecord, 'Debian')).toEqual([
      'DEBIAN-CVE-2026-0001',
      '2026-11-20T00:00:00Z',
      ['CVE-2026-0001'],
      [
        ['12/openssl', [['>=0', '<3.0.15-1~deb12u1']]],
        ['13/openssl', [['>=0']]],
      ],
    ]);
    expect(compactRecord(ubuntuRecord, 'Ubuntu')?.[3]).toEqual([
      ['22.04/curl', [['>=0', '<7.81.0-1ubuntu1.20']]],
      ['20.04/curl', [['>=0', '<7.68.0-1ubuntu2.25+esm1']]],
    ]);
    // linux-pam is Alpine's PAM, not the kernel: kept.
    expect(compactRecord({ ...alpineRecord, affected: [{ package: { name: 'linux-pam', ecosystem: 'Alpine:v3.20' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }] }, 'Alpine')?.[3]).toEqual([['v3.20/linux-pam', [['>=0']]]]);
    const alpine = compactRecord(alpineRecord, 'Alpine');
    expect(alpine?.[3]).toEqual([['v3.20/busybox', [['>=0', '<1.36.1-r29']]]]);
    expect(isValidLite(alpine)).toBe(true);
  });

  it('skips a distro notice that repeats the tracker, and a tracker record in the wrong ecosystem', () => {
    expect(compactRecord({ ...debianRecord, id: 'DSA-5000-1' }, 'Debian')).toBeNull();
    expect(compactRecord(debianRecord, 'Ubuntu')).toBeNull();
    expect(compactRecord({ ...debianRecord, withdrawn: '2026-11-25T00:00:00Z' }, 'Debian')).toBeNull();
  });
});

const NOW = Date.parse('2026-11-28T12:00:00Z');

function row(id: string, pub: string, s: number, extra: Partial<Row> = {}): Row {
  const r = Object.fromEntries(ROW_COLS.map((c) => [c, null])) as unknown as Row;
  return { ...r, id, pub, cna: 'mitre', v: 'openssl', p: 'openssl', t: `A long title for ${id} `.repeat(8), s, tier: s >= 50 ? 'likely' : s >= 25 ? 'watch' : 'quiet', x: 0, w: 0, k: 0, ai: 0, c: [{ id: 'x', p: 1 }] as never, r: ['r'] as never, ...extra };
}

function osv(records: Partial<Record<'Debian' | 'Ubuntu' | 'Alpine', OsvLite[]>>): OsvData {
  const data = emptyOsvData();
  for (const [eco, recs] of Object.entries(records) as ['Debian' | 'Ubuntu' | 'Alpine', OsvLite[]][]) {
    data.mirror.ecosystems[eco] = { full_sync_at: '2026-11-28T00:00:00Z', zip_etag: null, cursor: '2026-11-28T00:00:00Z', fetched_at: '2026-11-28T00:00:00Z', records: recs };
    data.statuses[eco] = { ok: true, stale: false, fetched_at: '2026-11-28T00:00:00Z', modified: '2026-11-28T00:00:00Z', advisories: recs.length, error: null };
  }
  return data;
}

describe('v1/os/ files', () => {
  const recent = '2026-10-01T00:00:00Z';
  const old = '2019-01-01T00:00:00Z';
  // Debian 12 and 13 get the recent CVEs; Debian 9 only old ones, so it is no longer followed.
  const records: OsvLite[] = [
    ['DEBIAN-CVE-2026-0001', recent, ['CVE-2026-0001'], [['12/openssl', [['>=0', '<3.0.15-1~deb12u1']]], ['13/openssl', [['>=0']]]]],
    ['DEBIAN-CVE-2026-0002', recent, ['CVE-2026-0002'], [['12/glibc', [['>=0']]]]],
    ['DEBIAN-CVE-2019-0003', old, ['CVE-2019-0003'], [['9/glibc', [['>=0', '<2.24-11+deb9u4']]], ['12/glibc', [['>=0', '<2.28-1']]]]],
    ['DEBIAN-CVE-2026-0099', recent, ['CVE-2026-0099'], [['12/zlib', [['>=0']]]]],
  ];
  const rows = new Map([
    ['CVE-2026-0001', row('CVE-2026-0001', recent, 70)],
    ['CVE-2026-0002', row('CVE-2026-0002', recent, 30)],
    ['CVE-2019-0003', row('CVE-2019-0003', old, 12)],
  ]);
  const built = buildOsFiles(osv({ Debian: records }), rows, new Set(['CVE-2026-0001']), '2026-11-28T12:00:00Z', NOW);

  it('lists every release, and only followed ones get a file', () => {
    expect(built.index.releases.map((r) => [r.release, r.followed, r.file])).toEqual([
      ['13', true, 'os/debian-13.json'],
      ['12', true, 'os/debian-12.json'],
      ['9', false, null],
    ]);
    expect([...built.releases.keys()].sort()).toEqual([osFile('Debian', '12'), osFile('Debian', '13')]);
    expect(built.index.sources.map((s) => [s.ecosystem, s.ok])).toEqual([
      ['Debian', true],
      ['Ubuntu', false],
      ['Alpine', false],
    ]);
  });

  it('writes one release per file, in the packages.json shape, with its own attribution', () => {
    const f = built.releases.get('os/debian-12.json')!;
    expect(f.prefix).toBe('DEBIAN');
    expect(Object.keys(f.packages)).toEqual(['12/glibc', '12/openssl']);
    // Compact: no advisory when it is DEBIAN-<CVE>, no leading ">=0" (so [] is every version).
    expect(f.packages['12/glibc']).toEqual([
      ['CVE-2019-0003', [['<2.28-1']]],
      ['CVE-2026-0002', [[]]],
    ]);
    expect(f.attribution.map((a) => a.prefixes)).toEqual([['DEBIAN-CVE']]);
    expect(f.tracked).toEqual(['CVE-2026-0001']);
    // A CVE with no row (not in the CVE List) is left out, as in packages.json.
    expect(JSON.stringify(f)).not.toContain('CVE-2026-0099');
  });

  it('keeps slim rows, and a Quiet CVE keeps no text', () => {
    const f = built.releases.get('os/debian-12.json')!;
    const byId = new Map(f.cves.rows.map((r) => [r[0], Object.fromEntries(ROW_COLS.map((c, i) => [c, r[i]])) as unknown as Row]));
    expect(byId.get('CVE-2026-0001')!.t.length).toBeLessThanOrEqual(80);
    expect(byId.get('CVE-2026-0001')!.c).toEqual([]);
    expect(byId.get('CVE-2019-0003')).toMatchObject({ t: '', v: '', p: '', cna: '', s: 12 });
    expect(osRow(row('CVE-1', old, 10, { x: 1 })).t).not.toBe('');
  });
});
