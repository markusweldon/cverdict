import { describe, expect, it } from 'vitest';
import { alertRatio, catchRows, funnel, perDay } from './triage';

// The live figures of 2026-12-01.
const meta = {
  knob_default: 50,
  window: { from: '2026-11-01T00:00:00Z', to: '2026-12-01T00:00:00Z', days: 30 },
  counts: { window_published: 17290, window_passed: 383, window_by_tier: { exploited: 38, likely: 345, watch: 2004, quiet: 14903 } },
} as never;

const forward = {
  methods: [
    { method: 'cverdict', n: 31, before: 15, earlier: 13, same_day: 2, lead: { median: 3, q1: 2, q3: 6.5 } },
    { method: 'cvss7', n: 31, before: 23, earlier: 21, same_day: 2, lead: { median: 5, q1: 2.5, q3: 6.5 } },
    { method: 'epss10', n: 31, before: 0, earlier: 0, same_day: 0, lead: null },
  ],
  volume: [
    { method: 'cverdict', n: 33485, flagged: 959 },
    { method: 'cvss7', n: 33485, flagged: 15981 },
    { method: 'epss10', n: 33485, flagged: 45 },
  ],
} as never;

describe('funnel', () => {
  it('narrows from every CVE to the exploited ones, each step including the tiers above it', () => {
    expect(funnel(meta).map((s) => s.n)).toEqual([17290, 2387, 383, 38]);
  });

  it('per day: what there is to read against what clears the bar', () => {
    expect(perDay(meta)).toEqual({ read: 576, act: 13 });
    expect(perDay({ ...(meta as object), window: { from: '', to: '', days: 0 } } as never)).toBeNull();
  });
});

describe('catchRows', () => {
  it('gives alerts per KEV listing caught in advance, and none for a method that caught none', () => {
    const rows = catchRows(forward);
    expect(rows.map((r) => [r.method, r.caught, r.listed, r.lead])).toEqual([
      ['cverdict', 15, 31, 3],
      ['cvss7', 23, 31, 5],
      ['epss10', 0, 31, null],
    ]);
    expect(rows[0].perCatch).toBeCloseTo(63.9, 1);
    expect(rows[1].perCatch).toBeCloseTo(694.8, 1);
    expect(rows[2].perCatch).toBeNull();
    expect(alertRatio(rows)).toBe(11);
  });

  it('has no ratio when either method caught nothing', () => {
    const none = catchRows({ ...(forward as object), methods: (forward as { methods: object[] }).methods.map((m) => ({ ...m, before: 0, lead: null })) } as never);
    expect(alertRatio(none)).toBeNull();
  });
});
