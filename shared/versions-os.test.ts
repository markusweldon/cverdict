import { describe, expect, it } from 'vitest';
import type { PackageEcosystem } from './contract';
import { COMPARATORS, compileRanges, matchAffect } from './versions';

function expectAscending(eco: PackageEcosystem, versions: string[]): void {
  const c = COMPARATORS[eco];
  for (let i = 0; i + 1 < versions.length; i++) {
    const a = c.parse(versions[i]);
    const b = c.parse(versions[i + 1]);
    expect(a, `${eco} parses ${versions[i]}`).not.toBeNull();
    expect(b, `${eco} parses ${versions[i + 1]}`).not.toBeNull();
    expect(Math.sign(c.cmp(a!, b!)), `${eco}: ${versions[i]} < ${versions[i + 1]}`).toBe(-1);
    expect(Math.sign(c.cmp(b!, a!)), `${eco}: ${versions[i + 1]} > ${versions[i]}`).toBe(1);
  }
}

function expectSame(eco: PackageEcosystem, a: string, b: string): void {
  const c = COMPARATORS[eco];
  expect(c.cmp(c.parse(a)!, c.parse(b)!), `${eco}: ${a} == ${b}`).toBe(0);
}

describe('dpkg (Debian, Ubuntu)', () => {
  it('orders tilde, letters, symbols and digits as dpkg does', () => {
    expectAscending('Debian', ['1.0~~', '1.0~~a', '1.0~', '1.0', '1.0a', '1.0+', '1.0.1', '1.1', '1.10', '2']);
    expectAscending('Debian', ['1.0~rc1', '1.0~rc2', '1.0', '1.0-1', '1.0-1ubuntu1', '1.0-2']);
  });

  it('puts the epoch first and the revision last', () => {
    expectAscending('Debian', ['9.9-9', '1:0.1-1', '1:0.1-2', '2:0-0']);
    expectAscending('Ubuntu', ['1:4.14-1.1', '1:4.14-1.2', '1:4.14-1.2+esm1']);
  });

  it('reads backported security versions in the right order', () => {
    expectAscending('Debian', ['3.0.11-1~deb12u1', '3.0.11-1~deb12u2', '3.0.11-1', '3.0.13-1~deb12u1', '3.0.15-1~deb12u1']);
    expectAscending('Ubuntu', ['3.0.2-0ubuntu1.15', '3.0.2-0ubuntu1.18', '3.0.2-0ubuntu1.18+esm1', '3.0.2-0ubuntu2']);
    expectAscending('Debian', ['2.36-9', '2.36-9+deb12u3', '2.36-9+deb12u4', '2.36-9+deb12u10']);
  });

  it('treats a missing revision and leading zeros as dpkg does', () => {
    expectSame('Debian', '1.0', '1.0-0');
    expectSame('Debian', '1.001', '1.1');
    expectSame('Debian', '0:1.0', '1.0');
  });

  it('accepts hyphens in the upstream part and colons only with an epoch', () => {
    expectAscending('Debian', ['2.04-dev-1sarge1', '2.04-dev-1sarge2']);
    expect(COMPARATORS.Debian.parse('1:2:3-1')).not.toBeNull();
    expect(COMPARATORS.Debian.parse('2:3-1x:y')).toBeNull();
    expect(COMPARATORS.Debian.parse('a1.0')).toBeNull();
    expect(COMPARATORS.Debian.parse('1.0 2')).toBeNull();
    expect(COMPARATORS.Debian.parse('')).toBeNull();
  });

  it('matches OSV ranges: unfixed, fixed and not affected', () => {
    expect(matchAffect('Debian', '3.0.11-1~deb12u2', [['>=0', '<3.0.13-1~deb12u1']])).toBe('affected');
    expect(matchAffect('Debian', '3.0.15-1~deb12u1', [['>=0', '<3.0.13-1~deb12u1']])).toBe('not_affected');
    expect(matchAffect('Debian', '2.36-9+deb12u4', [['>=0']])).toBe('affected');
    expect(compileRanges('Ubuntu', [['>=0', '<1:4.14-1.2']])('1:4.14-1.1')).toBe(true);
  });
});

describe('apk (Alpine)', () => {
  it('orders numbers, letters, suffixes and revisions as apk-tools does', () => {
    expectAscending('Alpine', ['1.2', '1.2-r1', '1.2.1', '1.2.10', '1.3']);
    expectAscending('Alpine', ['1.2_alpha', '1.2_alpha1', '1.2_beta2', '1.2_pre1', '1.2_rc1', '1.2', '1.2_p1', '1.2a', '1.2.0']);
    expectAscending('Alpine', ['2.4.54-r0', '2.4.55-r0', '2.4.55-r1', '2.4.56-r0']);
    expectAscending('Alpine', ['1.2_cvs1', '1.2_svn1', '1.2_git1', '1.2_hg1', '1.2_p1']);
  });

  it('reads a leading zero after the first part as a decimal fraction', () => {
    expectAscending('Alpine', ['1.01', '1.1']);
    expectAscending('Alpine', ['20230311', '20240101']);
  });

  it('ignores a commit hash and rejects what apk would not accept', () => {
    expectSame('Alpine', '1.2~abc123-r0', '1.2-r0');
    expect(COMPARATORS.Alpine.parse('1.2-r')).toBeNull();
    expect(COMPARATORS.Alpine.parse('v1.2')).toBeNull();
    expect(COMPARATORS.Alpine.parse('1.2_foo1')).toBeNull();
  });

  it('matches OSV ranges', () => {
    expect(matchAffect('Alpine', '2.4.54-r0', [['>=0', '<2.4.55-r0']])).toBe('affected');
    expect(matchAffect('Alpine', '2.4.55-r0', [['>=0', '<2.4.55-r0']])).toBe('not_affected');
  });
});
