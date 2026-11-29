/**
 * Operating system packages (Debian, Ubuntu, Alpine) as SBOMs name them and as v1/os/ keys them:
 * which distro a package URL belongs to, which release it was built for, and its source package.
 * Shared by the pipeline (which writes the keys), the site, the CLI and the MCP server. No Node or
 * DOM APIs.
 *
 * Distro advisories are written against source packages ("glibc", "openssl"), while an SBOM lists
 * the binary packages installed ("libc6", "libssl3"). Syft puts the source in the package URL's
 * `upstream` qualifier and Trivy in its SrcName property; without either the binary name is used,
 * which is the same as the source for most packages.
 */
import type { OsEcosystem } from './contract';

/** Debian releases by codename (OSV names them by number: "Debian:12"). sid has no number. */
const DEBIAN_CODENAMES: Readonly<Record<string, string>> = {
  buzz: '1.1',
  hamm: '2.0',
  slink: '2.1',
  potato: '2.2',
  woody: '3.0',
  sarge: '3.1',
  etch: '4.0',
  lenny: '5.0',
  squeeze: '6.0',
  wheezy: '7',
  jessie: '8',
  stretch: '9',
  buster: '10',
  bullseye: '11',
  bookworm: '12',
  trixie: '13',
  forky: '14',
  duke: '15',
};

/** Ubuntu releases by codename (OSV names them by number: "Ubuntu:22.04:LTS"). */
const UBUNTU_CODENAMES: Readonly<Record<string, string>> = {
  trusty: '14.04',
  xenial: '16.04',
  bionic: '18.04',
  focal: '20.04',
  jammy: '22.04',
  kinetic: '22.10',
  lunar: '23.04',
  mantic: '23.10',
  noble: '24.04',
  oracular: '24.10',
  plucky: '25.04',
  questing: '25.10',
  resolute: '26.04',
};

/** The distro of a package URL type and namespace (`pkg:deb/debian/…`, `pkg:apk/alpine/…`), or null. */
export function osEcosystemOfPurl(type: string, namespace: string | null): OsEcosystem | null {
  const t = type.toLowerCase();
  const ns = (namespace ?? '').toLowerCase();
  if (t === 'deb' && ns === 'debian') return 'Debian';
  if (t === 'deb' && ns === 'ubuntu') return 'Ubuntu';
  if (t === 'apk' && ns === 'alpine') return 'Alpine';
  return null;
}

/** A distro name as SBOMs write it ("debian", "Ubuntu", "alpine"), or null. */
export function osEcosystemOfName(name: string): OsEcosystem | null {
  const n = name.trim().toLowerCase();
  return n === 'debian' ? 'Debian' : n === 'ubuntu' ? 'Ubuntu' : n === 'alpine' ? 'Alpine' : null;
}

/**
 * The release key v1/os/ uses ("12", "22.04", "v3.20") from what an SBOM says: a package URL's
 * `distro` qualifier ("debian-12", "debian-12.8", "bookworm", "ubuntu-22.04", "jammy",
 * "alpine-3.20.3", "3.20.3") or an operating-system component's version. Null when it names no
 * release we can read (sid, edge, or nothing).
 */
export function osRelease(eco: OsEcosystem, text: string | null | undefined): string | null {
  if (!text) return null;
  let t = text.trim().toLowerCase();
  if (t.length > 64) return null;
  t = t.replace(/^(?:debian|ubuntu|alpine)[-_ ]?/, '');
  if (eco === 'Debian') {
    if (Object.hasOwn(DEBIAN_CODENAMES, t)) return DEBIAN_CODENAMES[t];
    const m = /^(\d{1,2})(?:\.\d+)*$/.exec(t);
    if (!m) return null;
    // Before Debian 7, releases were numbered x.y (OSV keeps "6.0", "5.0").
    return Number(m[1]) >= 7 ? m[1] : /^\d\.\d/.test(t) ? t.slice(0, 3) : null;
  }
  if (eco === 'Ubuntu') {
    if (Object.hasOwn(UBUNTU_CODENAMES, t)) return UBUNTU_CODENAMES[t];
    const m = /^(\d{2}\.\d{2})(?:\.\d+)?(?:[ -]?lts)?$/.exec(t);
    return m ? m[1] : null;
  }
  const m = /^v?(\d{1,2}\.\d{1,3})(?:\.\d+)?$/.exec(t);
  return m ? `v${m[1]}` : null;
}

/** How a release is named to people: "Debian 12", "Ubuntu 22.04", "Alpine 3.20". */
export function osReleaseName(eco: OsEcosystem, release: string): string {
  return `${eco} ${eco === 'Alpine' ? release.replace(/^v/, '') : release}`;
}

/** The package key in a v1/os/ file: "<release>/<source package>". */
export const osPackageKey = (release: string, source: string): string => `${release}/${source}`;

/** The v1/os/ file of a release, relative to v1/: "os/debian-12.json". */
export const osFile = (eco: OsEcosystem, release: string): string => `os/${eco.toLowerCase()}-${release}.json`;

/** Release keys are short and plain, so they are safe in a file name. */
export const OS_RELEASE_RE = /^(?:\d{1,2}(?:\.\d{1,2})?|v\d{1,2}\.\d{1,3})$/;

/** Userland source packages whose names start with "linux-": checked like any other package. */
const LINUX_USERLAND: ReadonlySet<string> = new Set(['linux-atm', 'linux-entra-sso', 'linux-ftpd', 'linux-ftpd-ssl', 'linux-pam']);

/**
 * The Linux kernel's source packages: "linux" itself (whose linux-libc-dev headers are what a
 * container image holds) and the kernel builds ("linux-6.1", "linux-lts", "linux-aws",
 * "linux-signed-amd64"). A container runs on its host's kernel, so v1/os/ leaves the kernel out and
 * a check reports these packages as not checked, never clean. An unknown "linux-…" name counts as a
 * kernel build, so it too is not checked rather than wrongly clean.
 */
export function isKernelSource(name: string): boolean {
  if (name === 'linux') return true;
  return name.startsWith('linux-') && !LINUX_USERLAND.has(name) && !name.startsWith('linux-firmware');
}
