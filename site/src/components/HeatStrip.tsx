/**
 * Today's Heating up strip: the few CVEs with the most new exploitation evidence this week
 * (site/src/heat.ts). Each card has a 7-day strip of its evidence, one glowing tick per event in
 * the waterfall's style (red for exploitation reports, orange for exploit code), and a heat meter
 * against the hottest card. Once on screen the cards rise, the ticks light up day by day and the
 * meters fill; reduced motion shows it all at once.
 */
import type { EventType, NameEntry } from '../../../shared/contract';
import { data } from '../data';
import { fmtAge, fmtInt, vendorProduct } from '../format';
import { HEAT_DAYS, HEAT_LABEL, type HeatCard } from '../heat';
import { useData, useNow, useReveal } from '../hooks';
import { cveHref, href } from '../router';
import { nameSites } from './Aka';
import { TierPill } from './Tier';
import { IconArrowRight, IconChevronDown, IconFlame } from './icons';

const NO_NAMES: ReadonlyMap<string, NameEntry> = new Map();

/** Exploitation reports glow red, working exploit code orange, a tier change grey. */
const KIND: Readonly<Record<EventType, 'hot' | 'code' | 'tier'>> = {
  kev_added: 'hot',
  catalog_listed: 'hot',
  vendor_exploited: 'hot',
  metasploit_module: 'code',
  exploitdb_entry: 'code',
  nuclei_template: 'code',
  tier_up: 'tier',
  fast_lane: 'tier',
};

function Strip({ timeline }: { timeline: HeatCard['timeline'] }) {
  const days = Array.from({ length: HEAT_DAYS }, (_, d) => timeline.filter((t) => t.day === d));
  return (
    <div class="heat__strip" aria-hidden="true">
      <div class="heat__days">
        {days.map((ev, d) => (
          <span key={d} class={`heat__day${d === HEAT_DAYS - 1 ? ' heat__day--today' : ''}`} style={{ '--d': d }}>
            {ev.slice(0, 6).map((t, k) => (
              <i key={k} class={`heat__tick heat__tick--${KIND[t.type]}`} />
            ))}
          </span>
        ))}
      </div>
      <span class="heat__axis mono">
        <span>{HEAT_DAYS}d ago</span>
        <span>now</span>
      </span>
    </div>
  );
}

/**
 * The CVEs folded into a card, spelled out: a footer to tap ("+3 more Apache Camel CVEs, Likely next, incl. <name>")
 * that opens the list on the card, each CVE linked with its nickname, how new its evidence is and its score. Tapping
 * works on phones, where a hover tooltip never shows.
 */
function Folded({ card, names, now }: { card: HeatCard; names: ReadonlyMap<string, NameEntry>; now: number }) {
  const n = card.folded.length;
  if (n === 0) return null;
  const named = [...new Set(card.folded.map((f) => names.get(f.cve)?.name).filter((x): x is string => !!x))];
  return (
    <details class="heat__more">
      <summary class="heat__moresum">
        <span class="heat__morelabel">
          <b>+{n}</b> more {card.product} {n === 1 ? 'CVE' : 'CVEs'}, Likely next
          {named.length > 0 && (
            <span class="heat__moreincl">
              , incl. <b>{named[0]}</b>
              {named.length > 1 && ` +${named.length - 1}`}
            </span>
          )}
        </span>
        <IconChevronDown size={14} class="heat__chev" />
      </summary>
      <p class="heat__morewhy">Same product, not exploited yet, so they share this card. The strip above is {card.cve} alone.</p>
      <ul class="heat__morelist">
        {card.folded.map((f) => {
          const nick = names.get(f.cve);
          return (
            <li key={f.cve}>
              <a class="heat__moreitem" href={cveHref(f.cve)}>
                <span class="heat__moreid mono">
                  {f.cve}
                  {nick && <span class="aka aka--sm">{nick.name}</span>}
                </span>
                <time class="heat__moreat" dateTime={f.latest}>
                  {fmtAge(f.latest, now)}
                </time>
                <span class="heat__morescore mono" title="Score">
                  {f.score}
                </span>
              </a>
            </li>
          );
        })}
      </ul>
    </details>
  );
}

export function HeatStrip({ cards, total }: { cards: readonly HeatCard[]; total: number }) {
  const now = useNow(60_000);
  const nameData = useData(data.names);
  const names = nameData.status === 'ready' ? nameData.data : NO_NAMES;
  const ref = useReveal<HTMLElement>([cards.length >= 2]);
  if (cards.length < 2) return null;
  const top = Math.max(...cards.map((c) => c.heat), 1);
  return (
    <section class="panel today__heat heat" aria-labelledby="heat-h" ref={ref}>
      <header class="panel__head heat__head">
        <div>
          <h2 id="heat-h" class="panel__title heat__title">
            <span class="heat__flame" aria-hidden="true">
              <IconFlame size={16} />
            </span>
            Heating up
            <span class="heat__live mono">last {HEAT_DAYS} days</span>
          </h2>
          <p class="panel__sub">Exploited CVEs first, then Likely next, each by new evidence: KEV and catalog listings and vendor reports, then exploit code. Newer counts more.</p>
          {total > cards.length && (
            <a class="heat__all" href={href('week')}>
              See all {fmtInt(total)} this week <IconArrowRight size={12} />
            </a>
          )}
        </div>
        <span class="heat__key mono" aria-hidden="true">
          <span>
            <i class="heat__tick heat__tick--hot" /> exploited
          </span>
          <span>
            <i class="heat__tick heat__tick--code" /> exploit code
          </span>
          <span>
            <i class="heat__tick heat__tick--tier" /> tier up
          </span>
        </span>
      </header>
      <ol class="heat__list">
        {cards.map((c, i) => {
          const nick = names.get(c.cve);
          return (
            <li key={c.cve} class={`heat__card heat__card--${c.tier}`} style={{ '--i': i, '--heat': `${Math.max(6, (c.heat / top) * 100)}%` }}>
              <a class={`heat__link${nick ? ' heat__link--named' : ''}`} href={cveHref(c.cve)}>
                <span class="heat__rank mono" aria-hidden="true">
                  {i + 1}
                </span>
                {nick && (
                  <span class="heat__name" data-tip={`Nickname used by ${nameSites(nick)}. Names never change a score.`}>
                    {nick.name}
                  </span>
                )}
                <span class="heat__who">{vendorProduct(c.vendor, c.product) || c.cve}</span>
                <span class="heat__id mono">{c.cve}</span>
              </a>
              <span class="heat__meta">
                <TierPill tier={c.tier} size="sm" />
                <span class="heat__score">
                  <span class="muted">score</span> <span class="mono">{c.score}</span>
                </span>
                <time class="heat__at muted" dateTime={c.latest}>
                  {fmtAge(c.latest, now)}
                </time>
              </span>
              <Strip timeline={c.timeline} />
              <span class="heat__meter" aria-hidden="true">
                <span class="heat__fill" />
              </span>
              <ul class="heat__what" aria-label="New this week">
                {c.what.map((t) => (
                  <li key={t} class={`heat__tag heat__tag--${t}`}>
                    {HEAT_LABEL[t]}
                  </li>
                ))}
              </ul>
              <Folded card={c} names={names} now={now} />
            </li>
          );
        })}
      </ol>
    </section>
  );
}
