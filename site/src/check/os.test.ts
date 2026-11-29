import { describe, expect, it } from 'vitest';
import { ROW_COLS, type OsIndexFile, type OsReleaseFile, type PackagesFile, type Row } from '../../../shared/contract';
import { expandAffect, mergeOsFiles, osNeeds, osPlan } from '../../../shared/os-load';
import { osRelease } from '../../../shared/os';
import { checkComponents, osTag, type OsCoverage } from './match';
import { parse, purlComponent } from './parse';

describe('distro packages in SBOMs', () => {
  it('reads a Syft Debian package: source from `upstream`, release from `distro`', () => {
    expect(purlComponent('pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&upstream=openssl&distro=debian-12')).toEqual({
      eco: 'Debian',
      name: 'openssl',
      binary: 'libssl3',
      version: '3.0.11-1~deb12u2',
      release: '12',
    });
    // A source version that differs from the binary's (`upstream=name@version`) is the one compared.
    expect(purlComponent('pkg:deb/debian/libgcc-s1@12.2.0-14?upstream=gcc-12%4012.2.0-14%2Bdeb12u1&distro=debian-12')).toMatchObject({ name: 'gcc-12', version: '12.2.0-14+deb12u1' });
  });

  it('reads Ubuntu and Alpine, and puts an epoch qualifier back into the version', () => {
    expect(purlComponent('pkg:deb/ubuntu/zlib1g@1.2.11.dfsg-2ubuntu9.2?upstream=zlib&distro=ubuntu-22.04&epoch=1')).toMatchObject({ eco: 'Ubuntu', name: 'zlib', version: '1:1.2.11.dfsg-2ubuntu9.2', release: '22.04' });
    expect(purlComponent('pkg:apk/alpine/busybox-binsh@1.36.1-r28?arch=x86_64&upstream=busybox&distro=alpine-3.20.3')).toMatchObject({ eco: 'Alpine', name: 'busybox', version: '1.36.1-r28', release: 'v3.20' });
    // Trivy writes the Alpine release without the distro name.
    expect(purlComponent('pkg:apk/alpine/musl@1.2.5-r0?distro=3.20.3')).toMatchObject({ eco: 'Alpine', name: 'musl', release: 'v3.20' });
  });

  it('names releases from codenames and point releases, and none for rolling ones', () => {
    expect(osRelease('Debian', 'bookworm')).toBe('12');
    expect(osRelease('Debian', 'debian-12.8')).toBe('12');
    expect(osRelease('Debian', 'sid')).toBeNull();
    expect(osRelease('Ubuntu', 'jammy')).toBe('22.04');
    expect(osRelease('Ubuntu', '24.04 LTS')).toBe('24.04');
    expect(osRelease('Alpine', 'edge')).toBeNull();
    // Another distro under pkg:deb is not covered.
    expect(purlComponent('pkg:deb/raspbian/libc6@2.36-9?distro=raspbian-12')).toMatchObject({ eco: null, skip: 'ecosystem' });
  });

  it('takes the release from the SBOM operating-system entry when the package URL has none (Trivy CycloneDX)', () => {
    const sbom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [
        { type: 'operating-system', name: 'debian', version: '12.8' },
        {
          type: 'library',
          name: 'libssl3',
          version: '3.0.11-1~deb12u2',
          purl: 'pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64',
          properties: [
            { name: 'aquasecurity:trivy:SrcName', value: 'openssl' },
            { name: 'aquasecurity:trivy:SrcVersion', value: '3.0.11' },
            { name: 'aquasecurity:trivy:SrcRelease', value: '1~deb12u2' },
          ],
        },
      ],
    });
    expect(parse(sbom, 'image.cdx.json').components).toEqual([{ eco: 'Debian', name: 'openssl', binary: 'libssl3', version: '3.0.11-1~deb12u2', release: '12' }]);
  });

  it('does not guess a release: a distro package without one is not checked', () => {
    const p = parse('pkg:deb/debian/libc6@2.36-9+deb12u4?arch=amd64\n', 'list.txt');
    expect(p.components).toEqual([{ eco: 'Debian', name: 'libc6', version: '2.36-9+deb12u4', release: null, skip: 'os-release' }]);
    expect(osNeeds(p.components)).toEqual([]);
  });
});

const row = (id: string, s: number, tier: Row['tier']): unknown[] => {
  const r: Record<string, unknown> = Object.fromEntries(ROW_COLS.map((c) => [c, null]));
  Object.assign(r, { id, pub: '2026-10-01T00:00:00Z', cna: 'mitre', v: 'openssl', p: 'openssl', t: id, s, tier, x: tier === 'exploited' ? 1 : 0, w: 0, k: 0, ai: 0, c: [], r: [] });
  return ROW_COLS.map((c) => r[c]);
};

const base: PackagesFile = {
  schema_version: 1,
  generated_at: '2026-11-28T00:00:00Z',
  scope: '',
  attribution: [],
  sources: [],
  distinct: { advisories: 0, matched: 0 },
  cves: { cols: ROW_COLS, rows: [] },
  packages: {},
};

const debian12: OsReleaseFile = {
  ...base,
  ecosystem: 'Debian',
  release: '12',
  prefix: 'DEBIAN',
  tracked: ['CVE-2026-0001'],
  sources: [{ ecosystem: 'Debian', ok: true, stale: false, fetched_at: null, modified: null, advisories: 3, matched: 2, error: null }],
  cves: { cols: ROW_COLS, rows: [row('CVE-2026-0001', 95, 'exploited'), row('CVE-2019-0003', 12, 'quiet')] },
  packages: {
    '12/openssl': [['CVE-2026-0001', [['<3.0.15-1~deb12u1']]]],
    '12/glibc': [['CVE-2019-0003', [['<2.28-1']]]],
  },
};

const index: OsIndexFile = {
  schema_version: 1,
  generated_at: '2026-11-28T00:00:00Z',
  scope: '',
  attribution: [],
  sources: [
    { ecosystem: 'Debian', ok: true, stale: false, fetched_at: null, modified: null, advisories: 3, matched: 2, error: null },
    { ecosystem: 'Ubuntu', ok: false, stale: true, fetched_at: null, modified: null, advisories: 0, matched: 0, error: 'down' },
    { ecosystem: 'Alpine', ok: true, stale: false, fetched_at: null, modified: null, advisories: 1, matched: 1, error: null },
  ],
  releases: [
    { ecosystem: 'Debian', release: '12', name: 'Debian 12', followed: true, file: 'os/debian-12.json', packages: 2, cves: 2, recent: 1 },
    { ecosystem: 'Debian', release: '11', name: 'Debian 11', followed: false, file: null, packages: 1, cves: 1, recent: 0 },
  ],
};

describe('checking distro packages', () => {
  const sbom = [
    'pkg:deb/debian/libssl3@3.0.11-1~deb12u2?upstream=openssl&distro=debian-12',
    'pkg:deb/debian/openssl@3.0.11-1~deb12u2?upstream=openssl&distro=debian-12',
    'pkg:deb/debian/libc6@2.36-9+deb12u4?upstream=glibc&distro=debian-12',
    'pkg:deb/debian/libc6@2.31-13+deb11u5?upstream=glibc&distro=debian-11',
    'pkg:deb/debian/linux-libc-dev@6.1.115-1?upstream=linux&distro=debian-12',
    'pkg:deb/ubuntu/curl@7.81.0-1ubuntu1.15?distro=ubuntu-22.04',
    'pkg:apk/alpine/busybox@1.36.1-r28?distro=alpine-3.99',
  ].join('\n');
  const parsed = parse(sbom, 'image.txt');

  it('plans only the releases the packages name, and says why the others have no file', () => {
    const needs = osNeeds(parsed.components);
    expect(needs.map((n) => osTag(n.eco, n.release)).sort()).toEqual(['Alpine/v3.99', 'Debian/11', 'Debian/12', 'Ubuntu/22.04']);
    const plan = osPlan(index, needs);
    expect([...plan.files]).toEqual([['Debian/12', 'os/debian-12.json']]);
    expect([...plan.notFollowed]).toEqual(['Debian/11']);
    expect([...plan.failed]).toEqual(['Ubuntu/22.04']);
  });

  it('matches by release and source package, one line per source with its binaries', () => {
    const { file, noPage } = mergeOsFiles(base, [debian12]);
    expect([...noPage]).toEqual(['CVE-2019-0003']);
    const os: OsCoverage = { loaded: new Set(['Debian/12']), notFollowed: new Set(['Debian/11']), failed: new Set(['Ubuntu/22.04']) };
    const r = checkComponents(parsed, file, os);
    expect(r.cves.map((c) => c.row.id)).toEqual(['CVE-2026-0001']);
    expect(r.cves[0].packages).toEqual([
      expect.objectContaining({ eco: 'Debian', name: 'openssl', binary: 'libssl3, openssl', release: '12', version: '3.0.11-1~deb12u2', unchecked: null }),
    ]);
    expect(r.cves[0].packages[0].advisories[0].fixedIn).toBe('3.0.15-1~deb12u1');
    // glibc 2.36 is past the 2.28 fix: clean, never "affected".
    expect(r.clean.map((c) => `${c.name} ${c.release}`)).toEqual(['glibc 12']);
    expect(r.notChecked.map((g) => [g.reason, g.eco, g.release, g.items.length])).toEqual([
      ['eco-down', 'Ubuntu', '22.04', 1],
      ['os-eol', 'Debian', '11', 1],
      ['os-unknown', 'Alpine', 'v3.99', 1],
      // The kernel's headers: a container runs on its host's kernel, so never "clean".
      ['os-kernel', 'Debian', '12', 1],
    ]);
  });

  it('checks no distro package without coverage', () => {
    const r = checkComponents(parsed, base, null);
    expect(r.cves).toEqual([]);
    expect(r.notChecked.every((g) => g.reason === 'eco-down' || g.reason === 'os-kernel')).toBe(true);
  });
});

describe('release file paths', () => {
  it('never takes a path from the index: a file name that is not the release own is refused', () => {
    const evil: OsIndexFile = { ...index, releases: [{ ...index.releases[0], file: '../../packages.json' }] };
    const plan = osPlan(evil, [{ eco: 'Debian', release: '12' }]);
    expect([...plan.files]).toEqual([]);
    expect([...plan.notFollowed]).toEqual(['Debian/12']);
  });
});

describe('compact OS entries', () => {
  it('expand back to the advisory and ranges the tracker gave', () => {
    const { file } = mergeOsFiles(base, [debian12]);
    expect(file.packages.Debian!['12/openssl']).toEqual([['CVE-2026-0001', 'DEBIAN-CVE-2026-0001', [['>=0', '<3.0.15-1~deb12u1']]]]);
    expect(expandAffect(['CVE-1', [[]]], 'UBUNTU')).toEqual(['CVE-1', 'UBUNTU-CVE-1', [['>=0']]]);
    expect(expandAffect(['CVE-1', [['>=2.0', '<2.5']], 'DSA-1-1'], 'DEBIAN')).toEqual(['CVE-1', 'DSA-1-1', [['>=2.0', '<2.5']]]);
    expect(expandAffect(['CVE-1', 'not ranges'], 'DEBIAN')).toBeNull();
  });
});
