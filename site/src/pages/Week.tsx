/**
 * Heating up, in full: every CVE with new exploitation evidence in the last 7 days (events.json), one row each, ranked
 * as Today's strip ranks them. Today shows the top eight with one card per product; here nothing is folded.
 */
import { useMemo } from 'preact/hooks';
import type { Tier } from '../../../shared/contract';
import { EmptyState, ErrorState, Loading } from '../components/States';
import { TierPill } from '../components/Tier';
import { IconCode, IconFlame } from '../components/icons';
import { data, DATA_BASE } from '../data';
import { fmtAge, fmtInt, plural, vendorProduct } from '../format';
import { HEAT_DAYS, HEAT_LABEL, heatLabeler, heatingUp } from '../heat';
import { useData, useNow, useTitle } from '../hooks';
import { cveHref, href, setQuery, useLocation } from '../router';
import { Aka } from '../components/Aka';

const TIERS: readonly Tier[] = ['exploited', 'likely'];
const TIER_LABEL: Partial<Record<Tier, string>> = { exploited: 'Exploited', likely: 'Likely next' };
const isTier = (t: string | null): t is 'exploited' | 'likely' => t === 'exploited' || t === 'likely';

export default function Week() {
  useTitle('Heating up');
  const loc = useLocation();
  const now = useNow(60_000);
  const events = useData(data.events);
  const kev = useData(data.kev);
  // Titles name the component that matters; the page works without them.
  const signal = useData(data.signal);
  const tierParam = loc.search.get('tier');
  const tier = isTier(tierParam) ? tierParam : null;

  const label = useMemo(() => heatLabeler(signal.status === 'ready' ? signal.data : null, kev.status === 'ready' ? kev.data.entries : null), [signal, kev]);
  const all = useMemo(() => heatingUp(events.status === 'ready' ? events.data : null, Infinity, { fold: false, label }), [events, label]);
  const shown = tier ? all.filter((c) => c.tier === tier) : all;
  const top = Math.max(...all.map((c) => c.heat), 1);
  const rank = new Map(all.map((c, i) => [c.cve, i + 1]));
  const json = new URL(`${DATA_BASE}events.json`, window.location.origin).href;

  return (
    <div class="page page--week">
      <header class="page__head">
        <p class="eyebrow">Last {HEAT_DAYS} days</p>
        <h1 class="page__title" tabIndex={-1}>
          <span class="heat__flame" aria-hidden="true">
            <IconFlame size={18} />
          </span>{' '}
          Heating up
        </h1>
        <p class="page__lede">
          Every CVE that gained exploitation evidence in the last {HEAT_DAYS} days and is Exploited or Likely next now, ranked by that evidence: KEV and catalog listings and vendor reports first, then exploit
          code. Newer counts more. <a href={href('')}>Today</a> shows eight, Exploited ones first.
        </p>
        <div class="page__actions">
          <a class="btn btn--ghost" href={json} target="_blank" rel="noopener noreferrer">
            <IconCode size={14} /> JSON
          </a>
        </div>
      </header>

      {events.status === 'error' ? (
        <ErrorState error={events.error} onRetry={events.retry} />
      ) : events.status !== 'ready' ? (
        <Loading label="Loading this week's evidence" lines={8} height="56px" />
      ) : (
        <>
          <div class="wokefilter" role="group" aria-label="Tier">
            <div class="seg">
              <button type="button" class="seg__btn" aria-pressed={tier === null ? 'true' : 'false'} onClick={() => setQuery({ tier: null })}>
                All <span class="seg__count">{fmtInt(all.length)}</span>
              </button>
              {TIERS.map((t) => {
                const n = all.filter((c) => c.tier === t).length;
                return (
                  <button key={t} type="button" class="seg__btn" aria-pressed={tier === t ? 'true' : 'false'} disabled={n === 0 && tier !== t} onClick={() => setQuery({ tier: tier === t ? null : t })}>
                    {TIER_LABEL[t]} <span class="seg__count">{fmtInt(n)}</span>
                  </button>
                );
              })}
            </div>
          </div>
          {shown.length === 0 ? (
            <EmptyState title="Nothing heated up this week">That can change any hour. Quiet is not the same as safe.</EmptyState>
          ) : (
            <ol class="weeklist" aria-label={plural(shown.length, 'CVE')}>
              {shown.map((c) => (
                <li key={c.cve} class={`weeklist__row weeklist__row--${c.tier}`} style={{ '--heat': `${Math.max(4, (c.heat / top) * 100)}%` }}>
                  <span class="weeklist__rank mono" aria-hidden="true">
                    {rank.get(c.cve)}
                  </span>
                  <a class="weeklist__link" href={cveHref(c.cve)}>
                    <span class="weeklist__who">{vendorProduct(c.vendor, c.product) || c.cve}</span>
                    <span class="weeklist__id mono">
                      {c.cve}
                      <Aka cve={c.cve} class="weeklist__aka" />
                    </span>
                  </a>
                  <span class="weeklist__meta">
                    <TierPill tier={c.tier} size="sm" />
                    <span class="heat__score">
                      <span class="muted">score</span> <span class="mono">{c.score}</span>
                    </span>
                    <time class="muted" dateTime={c.latest}>
                      {fmtAge(c.latest, now)}
                    </time>
                  </span>
                  <ul class="heat__what weeklist__what" aria-label="New this week">
                    {c.what.map((t) => (
                      <li key={t} class={`heat__tag heat__tag--${t}`}>
                        {HEAT_LABEL[t]}
                      </li>
                    ))}
                  </ul>
                  <span class="weeklist__meter" aria-hidden="true">
                    <span class="weeklist__fill" />
                  </span>
                </li>
              ))}
            </ol>
          )}
          <p class="fineprint">
            Points per event: CISA KEV 5, listed as exploited by another catalog or the vendor 4, Metasploit 3, Exploit-DB and Nuclei 2, a tier change 1. Evidence loses half its weight every 3 days.
            The bar shows heat against the hottest CVE. Products come from the CVE title or CISA KEV where the record names a less useful one.
          </p>
        </>
      )}
    </div>
  );
}
