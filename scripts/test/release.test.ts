/**
 * The release scripts (scripts/release/) with gh, npm and git replaced by fakes on PATH that
 * answer as the real tools do. The first automatic release failed because a missing tag was read
 * as a tag on another commit: gh api prints the 404 body on stdout and exits 1 (see the fake).
 */
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';

const SCRIPTS = resolve(__dirname, '../release');
const SHA = 'a'.repeat(40);
const OTHER = 'b'.repeat(40);

let dir: string;
let log: string;

function fake(name: string, body: string) {
  const p = join(dir, 'bin', name);
  writeFileSync(p, `#!/usr/bin/env bash\necho "${name} $*" >>"$FAKE_LOG"\n${body}\n`);
  chmodSync(p, 0o755);
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'release-'));
  mkdirSync(join(dir, 'bin'));
  log = join(dir, 'log');
  writeFileSync(log, '');
  // gh api: FAKE_TAG=missing → the real 404 (body on stdout, exit 1); <sha> → that ref;
  // broken → no answer (exit 1, message on stderr). A POST (-f fields) creates the ref.
  fake(
    'gh',
    `case "$*" in
  *" -f "*) exit 0 ;;
esac
case "$FAKE_TAG" in
  missing) echo '{"message":"Not Found","documentation_url":"https://docs.github.com/rest/git/refs#get-a-reference","status":"404"}'; exit 1 ;;
  broken) echo 'HTTP 401: Bad credentials' >&2; exit 1 ;;
  *) echo "{\\"ref\\":\\"refs/tags/x\\",\\"object\\":{\\"sha\\":\\"$FAKE_TAG\\",\\"type\\":\\"commit\\"}}" ;;
esac`,
  );
  // npm view prints the version when FAKE_NPM_HAS=1; npm publish succeeds.
  fake('npm', `[ "$1" = view ] && { [ "\${FAKE_NPM_HAS:-0}" = 1 ] && echo 1.2.3; exit 0; }; exit 0`);
  // git ls-remote --exit-code: 0 (found), 2 (not found) or anything else.
  fake('git', `exit "\${FAKE_GIT:-2}"`);
});

function run(script: string, args: string[], env: Record<string, string> = {}) {
  writeFileSync(log, '');
  const out = join(dir, 'out');
  writeFileSync(out, '');
  const r = spawnSync('bash', [join(SCRIPTS, script), ...args], {
    cwd: dir,
    encoding: 'utf8',
    env: { ...process.env, PATH: `${join(dir, 'bin')}:${process.env.PATH}`, FAKE_LOG: log, GITHUB_REPOSITORY: 'o/r', GITHUB_OUTPUT: out, ...env },
  });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, output: readFileSync(out, 'utf8'), calls: readFileSync(log, 'utf8') };
}

describe('tag.sh', () => {
  it('creates a missing tag (gh prints the 404 body on stdout)', () => {
    const r = run('tag.sh', ['check-v1.2.3', SHA], { FAKE_TAG: 'missing' });
    expect(r.code).toBe(0);
    expect(r.stdout).toContain(`Tagged ${SHA} as check-v1.2.3`);
    expect(r.calls).toContain(`-f ref=refs/tags/check-v1.2.3 -f sha=${SHA}`);
  });

  it('accepts the tag already on the same commit, and refuses one on another', () => {
    expect(run('tag.sh', ['check-v1.2.3', SHA], { FAKE_TAG: SHA })).toMatchObject({ code: 0 });
    const other = run('tag.sh', ['check-v1.2.3', SHA], { FAKE_TAG: OTHER });
    expect(other.code).toBe(1);
    expect(other.stdout).toContain(`already exists on another commit (${OTHER})`);
  });

  it('never creates a tag when the lookup itself fails', () => {
    const r = run('tag.sh', ['check-v1.2.3', SHA], { FAKE_TAG: 'broken' });
    expect(r.code).toBe(1);
    expect(r.calls).not.toContain(' -f ');
  });

  it('only reports in a dry run', () => {
    const r = run('tag.sh', ['check-v1.2.3', SHA, '--dry-run'], { FAKE_TAG: 'missing' });
    expect(r.code).toBe(0);
    expect(r.stdout).toContain(`would tag ${SHA} as check-v1.2.3`);
    expect(r.calls).not.toContain(' -f ');
    expect(run('tag.sh', ['check-v1.2.3', SHA, '--dry-run'], { FAKE_TAG: OTHER })).toMatchObject({ code: 0 });
  });
});

describe('decide.sh', () => {
  beforeEach(() => {
    mkdirSync(join(dir, 'cli'));
    writeFileSync(join(dir, 'cli', 'package.json'), JSON.stringify({ version: '1.2.3' }));
  });

  it('releases a version with no tag, and skips one that has it', () => {
    expect(run('decide.sh', ['check', 'cli'], { FAKE_GIT: '2' }).output).toBe('tag=check-v1.2.3\nrelease=true\n');
    expect(run('decide.sh', ['check', 'cli'], { FAKE_GIT: '0' }).output).toBe('tag=check-v1.2.3\nrelease=false\n');
  });

  it('fails when the tags cannot be listed, rather than releasing', () => {
    const r = run('decide.sh', ['check', 'cli'], { FAKE_GIT: '128' });
    expect(r.code).toBe(1);
    expect(r.output).not.toContain('release=');
  });
});

describe('npm-publish.sh', () => {
  beforeEach(() => {
    mkdirSync(join(dir, 'package'));
    writeFileSync(join(dir, 'package', 'package.json'), JSON.stringify({ name: 'cverdict-check', version: '1.2.3' }));
    spawnSync('tar', ['-czf', 'pkg.tgz', 'package'], { cwd: dir });
  });

  it('publishes a new version, a dry run with --dry-run, and nothing already on npm', () => {
    expect(run('npm-publish.sh', ['pkg.tgz']).calls).toContain('npm publish ./pkg.tgz --access public\n');
    expect(run('npm-publish.sh', ['pkg.tgz', '--dry-run']).calls).toContain('npm publish ./pkg.tgz --access public --dry-run');
    const again = run('npm-publish.sh', ['pkg.tgz'], { FAKE_NPM_HAS: '1' });
    expect(again.code).toBe(0);
    expect(again.calls).not.toContain('npm publish');
    // npm refuses even a dry run over a published version: a dry run of one only reports.
    const dryAgain = run('npm-publish.sh', ['pkg.tgz', '--dry-run'], { FAKE_NPM_HAS: '1' });
    expect(dryAgain.code).toBe(0);
    expect(dryAgain.calls).not.toContain('npm publish');
    expect(dryAgain.stdout).toContain('cverdict-check@1.2.3 is already on npm');
  });
});

describe('check-commit.sh (backfill)', () => {
  // A real repository: main has 0.1.0 then 0.2.0 of cli/; a side branch is not on main.
  function repo() {
    const g = (...a: string[]) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...a], { cwd: dir, encoding: 'utf8' }).stdout.trim();
    mkdirSync(join(dir, 'cli'), { recursive: true });
    g('init', '-q', '-b', 'main');
    const commit = (v: string) => {
      writeFileSync(join(dir, 'cli', 'package.json'), JSON.stringify({ version: v }));
      g('add', '-A');
      g('commit', '-q', '-m', v);
      return g('rev-parse', 'HEAD');
    };
    const first = commit('0.1.0');
    const second = commit('0.2.0');
    g('update-ref', 'refs/remotes/origin/main', second);
    g('checkout', '-q', '-b', 'side', first);
    writeFileSync(join(dir, 'side.txt'), 'not on main');
    const side = commit('0.1.0');
    return { first, second, side };
  }
  const real = (args: string[]) => {
    const r = spawnSync('bash', [join(SCRIPTS, 'check-commit.sh'), ...args], { cwd: dir, encoding: 'utf8' });
    return { code: r.status, stdout: r.stdout.trim(), stderr: r.stderr };
  };

  it('gives the full SHA of a commit on main with the tag version', () => {
    const { first } = repo();
    expect(real([first.slice(0, 7), 'check-v0.1.0', 'cli'])).toMatchObject({ code: 0, stdout: first });
  });

  it('refuses a commit with another version, one not on main, and one that does not exist', () => {
    const { second, side } = repo();
    expect(real([second, 'check-v0.1.0', 'cli']).stderr).toContain('is version 0.2.0, not 0.1.0');
    expect(real([side, 'check-v0.1.0', 'cli']).stderr).toContain('is not on main');
    expect(real(['deadbeef', 'check-v0.1.0', 'cli']).code).toBe(1);
  });
});
