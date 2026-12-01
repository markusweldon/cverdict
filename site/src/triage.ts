/**
 * The Surge's "what reaches you" figures, from data the site already loads: the window's tiers
 * (meta.json) as a funnel, and the forward log (receipts.json) as alerts per KEV listing caught in
 * advance. Pure, so the page and the tests read the same numbers.
 */
import type { ForwardReceipts, Meta, ReceiptMethod } from '../../shared/contract';

export interface FunnelStep {
  key: 'published' | 'watch' | 'passed' | 'exploited';
  label: string;
  note: string;
  n: number;
}

/** Published, then each tier and the ones above it: every CVE, worth watching, cleared the bar, exploited. */
export function funnel(meta: Pick<Meta, 'counts' | 'knob_default'>): FunnelStep[] {
  const t = meta.counts.window_by_tier;
  return [
    { key: 'published', label: 'Published', note: 'every CVE in the window', n: meta.counts.window_published },
    { key: 'watch', label: 'Worth watching', note: 'Watch tier and above', n: t.watch + t.likely + t.exploited },
    { key: 'passed', label: 'Cleared the bar', note: `Likely next or Exploited at ${meta.knob_default}`, n: t.likely + t.exploited },
    { key: 'exploited', label: 'Exploited', note: 'evidence of exploitation now', n: t.exploited },
  ];
}

/** Per day over the window, rounded: how many to read, and how many clear the bar. */
export function perDay(meta: Pick<Meta, 'counts' | 'window'>): { read: number; act: number } | null {
  const days = meta.window.days;
  if (!(days > 0)) return null;
  return { read: Math.round(meta.counts.window_published / days), act: Math.round(meta.counts.window_passed / days) };
}

export interface CatchRow {
  method: ReceiptMethod;
  /** CVEs the method flagged out of every CVE the log watched. */
  flagged: number;
  watched: number;
  /** KEV listings it flagged before CISA listed them, out of `listed`. */
  caught: number;
  listed: number;
  /** Median days of warning over the caught ones, or null. */
  lead: number | null;
  /** Alerts raised for each listing caught in advance; null when it caught none. */
  perCatch: number | null;
}

/** One row per method in the forward log, in RECEIPT order: what it flagged and what that bought. */
export function catchRows(f: Pick<ForwardReceipts, 'methods' | 'volume'>): CatchRow[] {
  return f.methods.map((m) => {
    const v = f.volume.find((x) => x.method === m.method);
    const flagged = v?.flagged ?? 0;
    return {
      method: m.method,
      flagged,
      watched: v?.n ?? 0,
      caught: m.before,
      listed: m.n,
      lead: m.lead?.median ?? null,
      perCatch: m.before > 0 && v ? flagged / m.before : null,
    };
  });
}

/** How many times more alerts CVSS 7+ raises per listing caught than CVErdict, rounded; null when either caught none. */
export function alertRatio(rows: readonly CatchRow[]): number | null {
  const ours = rows.find((r) => r.method === 'cverdict')?.perCatch;
  const cvss = rows.find((r) => r.method === 'cvss7')?.perCatch;
  if (!ours || !cvss) return null;
  return Math.round(cvss / ours);
}
