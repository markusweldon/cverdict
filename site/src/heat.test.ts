import { describe, expect, it } from 'vitest';
import type { EventItem, EventType, Tier } from '../../shared/contract';
import { HEAT_DAYS, HEAT_MAX, heatingUp, productLabel } from './heat';

const NOW = '2026-11-26T18:00:00Z';
const hoursAgo = (h: number) => new Date(Date.parse(NOW) - h * 3_600_000).toISOString();
const ev = (cve: string, type: EventType, h: number, tier: Tier = 'exploited', score = 90): EventItem => ({
  id: `${type}:${cve}:${h}`,
  at: hoursAgo(h),
  type,
  cve,
  vendor: `Vendor ${cve}`,
  product: 'Product',
  tier_before: 'likely',
  tier_after: tier,
  score,
  title: '',
  via: 'kev',
  url: '',
  detail: '',
  backfill: false,
});
const file = (items: EventItem[]) => ({ generated_at: NOW, items });

describe('heatingUp', () => {
  it('ranks by evidence, newer evidence weighing more', () => {
    const cards = heatingUp(
      file([
        ev('CVE-A', 'nuclei_template', 2),
        ev('CVE-B', 'kev_added', 1),
        ev('CVE-B', 'metasploit_module', 5),
        ev('CVE-C', 'kev_added', 6 * 24), // same evidence as B's KEV listing, but six days old
        ev('CVE-D', 'catalog_listed', 3),
      ]),
    );
    expect(cards.map((c) => c.cve)).toEqual(['CVE-B', 'CVE-D', 'CVE-A', 'CVE-C']);
    expect(cards[0].what).toEqual(['kev_added', 'metasploit_module']);
    expect(cards[0].latest).toBe(hoursAgo(1));
  });

  it('keeps only Exploited and Likely next, by the newest event', () => {
    const cards = heatingUp(file([ev('CVE-A', 'nuclei_template', 1, 'watch'), ev('CVE-B', 'tier_up', 9, 'watch'), ev('CVE-B', 'nuclei_template', 2, 'likely', 61)]));
    expect(cards.map((c) => [c.cve, c.tier, c.score])).toEqual([['CVE-B', 'likely', 61]]);
  });

  it('gives the fast lane no points, and leaves out a CVE with nothing else', () => {
    const cards = heatingUp(file([ev('CVE-A', 'fast_lane', 1, 'likely'), ev('CVE-B', 'fast_lane', 1, 'likely'), ev('CVE-B', 'tier_up', 1, 'likely')]));
    expect(cards.map((c) => c.cve)).toEqual(['CVE-B']);
    expect(cards[0].what).toEqual(['tier_up']);
  });

  it('looks back HEAT_DAYS days, caps the list, and breaks ties by the newest then the ID', () => {
    const old = ev('CVE-OLD', 'kev_added', HEAT_DAYS * 24 + 1);
    const ids = Array.from({ length: HEAT_MAX + 1 }, (_, i) => `CVE-${i + 1}`);
    const same = [...ids].reverse().map((id) => ev(id, 'kev_added', 4));
    expect(heatingUp(file([old, ...same])).map((c) => c.cve)).toEqual(ids.slice(0, HEAT_MAX));
    expect(heatingUp(file([old]))).toEqual([]);
  });

  it('puts CVEs of one product on the hottest one\'s card', () => {
    const a = { ...ev('CVE-A1', 'kev_added', 1), vendor: 'Apache', product: 'Camel' };
    const b = { ...ev('CVE-A2', 'nuclei_template', 2, 'likely'), vendor: 'apache ', product: ' camel' };
    const c = { ...ev('CVE-B', 'nuclei_template', 1), vendor: 'OpenBSD', product: 'OpenSSH' };
    const cards = heatingUp(file([b, a, c]));
    expect(cards.map((x) => [x.cve, x.more])).toEqual([
      ['CVE-A1', ['CVE-A2']],
      ['CVE-B', []],
    ]);
  });

  it('keeps one vendor\'s different products apart, and never folds a CVE with no product', () => {
    const iis = { ...ev('CVE-IIS', 'kev_added', 1), vendor: 'Microsoft', product: 'Internet Information Services' };
    const dns = { ...ev('CVE-DNS', 'tier_up', 2, 'likely'), vendor: 'Microsoft', product: 'Windows DNS' };
    const x = { ...ev('CVE-X', 'kev_added', 1), vendor: 'Acme', product: '' };
    const y = { ...ev('CVE-Y', 'tier_up', 2, 'likely'), vendor: 'Acme', product: '' };
    expect(heatingUp(file([iis, dns, x, y])).map((c) => [c.cve, c.more])).toEqual([
      ['CVE-IIS', []],
      ['CVE-X', []],
      ['CVE-DNS', []],
      ['CVE-Y', []],
    ]);
  });

  it('names products through label before folding, so one component under two record names is one card', () => {
    const a = { ...ev('CVE-A1', 'kev_added', 1), vendor: 'Microsoft', product: 'Visual Studio 2017' };
    const b = { ...ev('CVE-A2', 'tier_up', 2, 'likely'), vendor: 'Microsoft', product: 'Windows Server 2022' };
    const cards = heatingUp(file([a, b]), HEAT_MAX, { label: () => 'Internet Information Services' });
    expect(cards.map((x) => [x.cve, x.more])).toEqual([['CVE-A1', ['CVE-A2']]]);
  });

  it('keeps what the card footer lists for each folded CVE: its own product, tier and score', () => {
    const a = { ...ev('CVE-A1', 'kev_added', 1), vendor: 'Danfoss', product: 'AK-SM800A' };
    const b = { ...ev('CVE-A2', 'nuclei_template', 2, 'likely'), vendor: 'Danfoss', product: 'AK-SM800A' };
    const [card] = heatingUp(file([a, b]), HEAT_MAX, { label: (_cve, _v, product) => `${product} controller` });
    expect(card.folded).toEqual([{ cve: 'CVE-A2', product: 'AK-SM800A controller', tier: 'likely', score: b.score, latest: b.at }]);
    expect(card.folded.map((f) => f.cve)).toEqual(card.more);
    expect(heatingUp(file([a, b]), HEAT_MAX, { fold: false }).every((c) => c.folded.length === 0)).toBe(true);
  });

  it('lays the card\'s own evidence out by day for the strip, folded CVEs and the fast lane left out', () => {
    const items = [ev('CVE-A', 'kev_added', 2), ev('CVE-A', 'nuclei_template', 3 * 24 + 1), ev('CVE-A', 'fast_lane', 4), ev('CVE-B', 'metasploit_module', 6 * 24 + 2, 'likely')];
    items[3].vendor = items[0].vendor;
    items[3].product = items[0].product;
    const [card] = heatingUp(file(items));
    expect(card.more).toEqual(['CVE-B']);
    expect(card.timeline).toEqual([
      { day: HEAT_DAYS - 1 - 3, type: 'nuclei_template' },
      { day: HEAT_DAYS - 1, type: 'kev_added' },
    ]);
  });

  it('never folds an exploited CVE into another card, so a second KEV addition for one product shows', () => {
    const iis = { ...ev('CVE-IIS', 'kev_added', 1), vendor: 'Microsoft', product: 'IIS' };
    const net = { ...ev('CVE-NET', 'kev_added', 30), vendor: 'Microsoft', product: 'IIS' };
    const tier = { ...ev('CVE-TIER', 'tier_up', 2, 'likely'), vendor: 'Microsoft', product: 'IIS' };
    const cards = heatingUp(file([net, tier, iis]));
    expect(cards.map((x) => [x.cve, x.more])).toEqual([
      ['CVE-IIS', ['CVE-TIER']],
      ['CVE-NET', []],
    ]);
  });

  it('puts Exploited cards before Likely ones on the strip, and ranks by evidence alone in the full list', () => {
    const fresh = ev('CVE-FRESH', 'nuclei_template', 1, 'likely');
    const old = ev('CVE-OLD', 'kev_added', 5 * 24);
    expect(heatingUp(file([fresh, old])).map((c) => c.cve)).toEqual(['CVE-OLD', 'CVE-FRESH']);
    expect(heatingUp(file([fresh, old]), Infinity, { fold: false }).map((c) => c.cve)).toEqual(['CVE-FRESH', 'CVE-OLD']);
  });

  it('lists every CVE on its own with fold: false, and names products through label', () => {
    const a = { ...ev('CVE-A1', 'kev_added', 1), vendor: 'Danfoss' };
    const b = { ...ev('CVE-A2', 'nuclei_template', 2, 'likely'), vendor: 'Danfoss' };
    const cards = heatingUp(file([a, b]), Infinity, { fold: false, label: (cve) => `P-${cve}` });
    expect(cards.map((x) => [x.cve, x.product, x.more.length])).toEqual([
      ['CVE-A1', 'P-CVE-A1', 0],
      ['CVE-A2', 'P-CVE-A2', 0],
    ]);
  });

  it('copes with no file and a bad generated_at', () => {
    expect(heatingUp(null)).toEqual([]);
    expect(heatingUp({ generated_at: 'nope', items: [ev('CVE-A', 'kev_added', 1)] })).toEqual([]);
  });
});

describe('productLabel', () => {
  it('takes the component from a "<product> <impact> Vulnerability" title, without the vendor', () => {
    expect(productLabel('Microsoft', 'Microsoft Visual Studio 2017 version 15.9', 'Microsoft Internet Information Services Remote Code Execution Vulnerability', 'Windows')).toBe('Internet Information Services');
    expect(productLabel('Microsoft', 'Microsoft .NET Framework 3.5', '.NET Framework Remote Code Execution Vulnerability')).toBe('.NET Framework');
    expect(productLabel('Microsoft', 'Windows 10', 'Windows Kernel Elevation of Privilege Vulnerability')).toBe('Windows Kernel');
  });

  it('falls back to the KEV product, then the record\'s', () => {
    expect(productLabel('Palo Alto Networks', 'Cloud NGFW', 'PAN-OS: Authentication bypass in SAML', 'PAN-OS')).toBe('PAN-OS');
    expect(productLabel('JetBrains', 'TeamCity', 'In JetBrains TeamCity before 2026.1 a path traversal was possible', null)).toBe('TeamCity');
    expect(productLabel('Microsoft', 'Microsoft Exchange Server', null, null)).toBe('Exchange Server');
    expect(productLabel('', '', null, null)).toBe('');
  });
});
