/**
 * The Surge, told in order: the flood (volume since 1999), volume is not risk (KEV additions per
 * 1,000 CVEs), what reaches you (the window as a funnel), the receipts (alerts per KEV listing caught
 * in advance), how fast CISA lists, the last 30 days, who publishes, and AI credits. Sections are
 * numbered like the brand diagrams and play their animations as they scroll into view.
 */
import type { ComponentChildren } from 'preact';
import { useMemo, useState } from 'preact/hooks';
import type { ForwardReceipts, Meta, StatsFile } from '../../../shared/contract';
import { Ambient } from '../components/Ambient';
import { DailyChart } from '../components/DailyChart';
import { Decode } from '../components/Decode';
import { FunnelFlow } from '../components/FunnelFlow';
import { KevLagChart } from '../components/KevLagChart';
import { RiskGap } from '../components/RiskGap';
import { MonthlyChart } from '../components/MonthlyChart';
import { ErrorState, Loading } from '../components/States';
import { data } from '../data';
import { dailyAt, dailyTakeaway, kevByDay, lastDayPartial, type DayRow } from '../daily';
import { cnaName, fmtDate, fmtInt, fmtMonth, fmtPct } from '../format';
import { chartYears } from '../kevlag';
import { useData, useReveal, useTitle } from '../hooks';
import { METHOD_LABEL } from '../receipts';
import { alertRatio, catchRows, funnel, perDay } from '../triage';
import { Spark, sparkRows } from '../components/Spark';
import { href } from '../router';
import { knob, useStore } from '../state';
import { LEDE_FALLBACK, busiestComplete, growth, kevGrowth, ledeText, riskRows, windowLabel } from '../surge';

function DailyTable({ days, kev, kevReady, partialLast }: { days: readonly DayRow[]; kev: ReadonlyMap<string, number>; kevReady: boolean; partialLast: boolean }) {
  return (
    <details class="chart__table">
      <summary>View as table</summary>
      <div class="tablewrap">
        <table class="table table--compact">
          <thead>
            <tr>
              <th scope="col">Day</th>
              <th scope="col" class="num">
                All CVEs
              </th>
              <th scope="col" class="num">
                Cleared the bar
              </th>
              <th scope="col" class="num">
                Exploited
              </th>
              {kevReady && (
                <th scope="col" class="num">
                  Added to KEV
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {[...days].reverse().map((d, i) => (
              <tr key={d.date}>
                <th scope="row" class="chart__month">
                  {d.date}
                  {i === 0 && partialLast && <span class="muted"> so far</span>}
                </th>
                <td class="num">{fmtInt(d.published)}</td>
                <td class="num">{fmtInt(d.passed)}</td>
                <td class="num">{fmtInt(d.exploited)}</td>
                {kevReady && <td class="num">{fmtInt(kev.get(d.date) ?? 0)}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}


/** A numbered section, as in the brand diagrams: "01 The flood", then the panel title. */
function Section({ n, kicker, id, title, sub, aside, children, class: cls }: { n: string; kicker: string; id: string; title: string; sub?: ComponentChildren; aside?: ComponentChildren; children: ComponentChildren; class?: string }) {
  const ref = useReveal<HTMLElement>();
  return (
    <section class={`panel sect${cls ? ` ${cls}` : ''}`} aria-labelledby={id} ref={ref}>
      <header class="panel__head sect__head">
        <div>
          <p class="sect__kicker">
            <span class="sect__n mono">{n}</span>
            <span class="sect__type" style={{ '--n': kicker.length }}>
              {kicker}
            </span>
            <span class="sect__cursor" aria-hidden="true" />
          </p>
          <h2 id={id} class="panel__title sect__title">
            {title}
          </h2>
          {sub && <p class="panel__sub">{sub}</p>}
        </div>
        {aside}
      </header>
      {children}
    </section>
  );
}

function Hero({ stats, ytd }: { stats: StatsFile; ytd: number }) {
  const m = stats.monthly;
  const last = m[m.length - 1];
  const year = Number(last.month.slice(0, 4));
  const monthIdx = Number(last.month.slice(5)) - 1;
  const asOf = new Date(stats.generated_at);
  const dayFrac = asOf.getUTCDate() / new Date(Date.UTC(year, monthIdx + 1, 0)).getUTCDate();
  const prev = m.filter((x) => x.month.startsWith(`${year - 1}-`));
  const prevSame = prev.slice(0, monthIdx).reduce((a, x) => a + x.published, 0) + (prev[monthIdx]?.published ?? 0) * dayFrac;
  const peak = busiestComplete(m, stats.generated_at) ?? m[0];
  const all = m.reduce((a, x) => a + x.published, 0);
  const kevYear = m.filter((x) => x.month.startsWith(`${year}-`)).reduce((a, x) => a + x.kev_added, 0);
  const g = growth(m, stats.generated_at);
  const kg = kevGrowth(m, g);
  const spark = sparkRows(m, stats.generated_at);
  const tiles: { label: string; value: number; format: (v: number) => string; note: string }[] = [
    { label: `${year} so far`, value: ytd, format: fmtInt, note: prevSame > 0 ? `${ytd >= prevSame ? '+' : ''}${fmtPct(ytd / prevSame - 1)} vs the same days of ${year - 1}` : '' },
    { label: 'Busiest month ever', value: peak.published, format: fmtInt, note: fmtMonth(peak.month) },
    { label: 'Share of all CVEs since 1999', value: Math.round((ytd / Math.max(1, all)) * 100), format: (v) => `${v}%`, note: `published in ${year} alone` },
    { label: 'Added to KEV this year', value: kevYear, format: fmtInt, note: `about ${fmtPct(kevYear / Math.max(1, ytd))} of this year’s volume` },
  ];
  return (
    <div class="sh">
      {g && (
        <div class="sh__hero">
          <Ambient />
          <p class="sh__label">{windowLabel(g.start, g.end)}</p>
          <p class="sh__big">
            <Decode text={g.ratio.toFixed(1)} delay={150} />
            <span class="sh__x">×</span>
          </p>
          <p class="sh__note">
            as many CVEs as a year earlier.
            {kg && (
              <>
                {' '}
                CISA KEV additions in the same months: <strong class="sh__kev">{kg.ratio.toFixed(1)}×</strong>, {fmtInt(kg.now)} against {fmtInt(kg.before)}.
              </>
            )}
          </p>
          <Spark monthly={stats.monthly} generatedAt={stats.generated_at} lit={g} />
          {spark.length > 1 && (
            <p class="sh__axis mono" aria-hidden="true">
              <span>{fmtMonth(spark[0].month)}</span>
              <span>{fmtMonth(spark[spark.length - 1].month)}</span>
            </p>
          )}
        </div>
      )}
      <ul class="tiles sh__tiles">
        {tiles.map((t, i) => (
          <li key={t.label} class="tile">
            <span class="tile__label">{t.label}</span>
            <span class="tile__value">
              <Decode text={t.format(t.value)} delay={250 + i * 90} />
            </span>
            <span class="tile__note">{t.note}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** 03: the window as a funnel, from every CVE to the exploited ones, with what that means per day. */
function Triage({ meta }: { meta: Meta }) {
  const steps = useMemo(() => funnel(meta), [meta]);
  const day = perDay(meta);
  const top = steps[0].n;
  return (
    <div class="funnel">
      <FunnelFlow steps={steps} />
      <ol class="funnel__steps">
        {steps.map((st, i) => (
          <li key={st.key} class={`funnel__step funnel__step--${st.key}`} style={{ '--i': i }}>
            <span class="funnel__label">
              {st.label}
              <span class="funnel__note">{st.note}</span>
            </span>
            <span class="funnel__n">
              <Decode text={fmtInt(st.n)} delay={200 + i * 120} />
            </span>
            <span class="funnel__pct mono">{i ? fmtPct(st.n / Math.max(1, top)) : '100%'}</span>
          </li>
        ))}
      </ol>
      {day && (
        <p class="funnel__day">
          Reading every CVE is <strong class="mono">{fmtInt(day.read)}</strong> a day. <strong class="mono funnel__act">{fmtInt(day.act)}</strong> a day clear the bar.
        </p>
      )}
    </div>
  );
}

/** 04: what each method's alerts bought in the live log: KEV listings flagged before CISA listed them. */
function Catch({ forward }: { forward: ForwardReceipts }) {
  const rows = useMemo(() => catchRows(forward), [forward]);
  const ratio = alertRatio(rows);
  const max = Math.max(1, ...rows.map((r) => r.flagged));
  const cvss = rows.find((r) => r.method === 'cvss7');
  const ours = rows.find((r) => r.method === 'cverdict');
  return (
    <div class="catch">
      {ratio && ratio > 1 && (
        <p class="catch__head">
          <span class="catch__big">
            <Decode text={String(ratio)} delay={150} />
            <span class="sh__x">×</span>
          </span>
          <span class="catch__say">fewer alerts for each KEV listing flagged in advance than CVSS 7 or more.</span>
        </p>
      )}
      <ul class="catch__rows">
        {rows.map((r, i) => (
          <li key={r.method} class={`catch__row${r.method === 'cverdict' ? ' is-ours' : ''}`} style={{ '--i': i, '--w': `${(r.flagged / max) * 100}%` }}>
            <span class="catch__name">{METHOD_LABEL[r.method]}</span>
            <span class="catch__bar" />
            <span class="catch__stats mono">
              <span>
                <Decode text={fmtInt(r.flagged)} delay={300 + i * 120} /> alerts
              </span>
              <span>
                {r.caught} of {r.listed} caught{r.lead !== null ? `, median ${r.lead} ${r.lead === 1 ? 'day' : 'days'} early` : ''}
              </span>
              {r.perCatch !== null && <span class="catch__per">{fmtInt(Math.round(r.perCatch))} per catch</span>}
            </span>
          </li>
        ))}
      </ul>
      {cvss && ours && cvss.caught > ours.caught && (
        <p class="catch__fine">
          CVSS 7 or more caught more of them ({cvss.caught} against {ours.caught}) because it flags {fmtPct(cvss.flagged / Math.max(1, cvss.watched))} of every CVE. Alerts per catch is the
          cost of that.
        </p>
      )}
    </div>
  );
}

const CNA_TOP = 10;
const AI_TOP = 10;

export default function Surge() {
  useTitle('Trends');
  const stats = useData(data.stats);
  const meta = useData(data.meta);
  const cnas = useMemo(() => (stats.status === 'ready' ? stats.data.cnas : []), [stats]);
  const maxCna = Math.max(1, ...cnas.map((c) => c.count));
  const lede = useMemo(() => (stats.status === 'ready' ? ledeText(growth(stats.data.monthly, stats.data.generated_at)) : LEDE_FALLBACK), [stats]);
  const k = useStore(knob);
  // The day counts in stats.json are at the default bar; the signal rows re-tier them at the viewer's.
  // Both files are already cached when the visitor came from Today; kev.json is about 35 KB.
  const signal = useData(stats.status === 'ready' ? data.signal : null);
  const kev = useData(stats.status === 'ready' ? data.kev : null);
  // Only The Surge reads surge.json (about 18 KB gzip). Older data has none: the chart then hides its filters.
  const surge = useData(stats.status === 'ready' ? data.surge : null);
  // The live log, for 04 (about 30 KB gzip). Before it existed the section is left out.
  const receipts = useData(stats.status === 'ready' ? data.receipts : null);
  const forward = receipts.status === 'ready' && receipts.data.forward.eligible > 0 ? receipts.data.forward : null;
  const daily = useMemo<readonly DayRow[]>(() => {
    if (stats.status !== 'ready') return [];
    return signal.status === 'ready' ? dailyAt(stats.data.daily, signal.data, k) : stats.data.daily;
  }, [stats, signal, k]);
  const kevDays = useMemo(() => (kev.status === 'ready' ? kevByDay(kev.data.entries) : new Map<string, number>()), [kev]);
  const partialDay = stats.status === 'ready' && lastDayPartial(stats.data.daily, stats.data.generated_at);
  const takeaway = useMemo(() => dailyTakeaway(daily, partialDay), [daily, partialDay]);
  const lagYears = useMemo(() => (stats.status === 'ready' ? chartYears(stats.data.kev_lag) : []), [stats]);
  const risk = useMemo(() => (stats.status === 'ready' ? riskRows(stats.data.monthly, stats.data.generated_at) : []), [stats]);
  const maxAi = stats.status === 'ready' ? Math.max(1, ...stats.data.ai_credits.map((a) => a.count)) : 1;
  const [allCnas, setAllCnas] = useState(false);
  const [allAi, setAllAi] = useState(false);
  return (
    <div class="page page--surge">
      <header class="page__head">
        <p class="eyebrow">Trends · CVE volume since 1999</p>
        <h1 class="page__title" tabIndex={-1}>
          The Surge
        </h1>
        <p class="page__lede">{lede}</p>
      </header>
      {stats.status === 'error' ? (
        <ErrorState error={stats.error} onRetry={stats.retry} />
      ) : stats.status !== 'ready' ? (
        <Loading label="Loading statistics" lines={4} height="80px" />
      ) : (
        <>
          <Hero stats={stats.data} ytd={meta.status === 'ready' ? meta.data.counts.published_ytd : stats.data.monthly.filter((m) => m.month.startsWith(stats.data.monthly[stats.data.monthly.length - 1].month.slice(0, 4))).reduce((a, m) => a + m.published, 0)} />
          <Section n="01" kicker="The flood" id="monthly-h" title="CVEs per month" sub="By datePublished (or dateReserved). The figures above always count every CVE; the line under the chart follows your range and filters.">
            <MonthlyChart monthly={stats.data.monthly} generatedAt={stats.data.generated_at} surge={surge.status === 'ready' ? surge.data : surge.status === 'error' ? 'missing' : null} />
          </Section>
          {risk.length > 1 && (
            <Section n="02" kicker="Volume is not risk" id="risk-h" title="CISA KEV additions per 1,000 new CVEs" sub="Per year: CVEs published, and CVEs of any age CISA added to KEV, on the same scale. Since 2023, as KEV opened in late 2021 with a backlog of old CVEs.">
              <RiskGap rows={risk} />
            </Section>
          )}
          {meta.status === 'ready' && (
            <Section
              n="03"
              kicker="What reaches you"
              id="triage-h"
              title={`From ${fmtInt(meta.data.counts.window_published)} to ${fmtInt(meta.data.counts.window_by_tier.exploited)}`}
              sub={`The last ${meta.data.window.days} days of CVEs, tier by tier at the default evidence bar (${meta.data.knob_default}). The flow is illustrative; the figures are the real ones.`}
            >
              <Triage meta={meta.data} />
            </Section>
          )}
          {forward && (
            <Section
              n="04"
              kicker="The receipts"
              id="catch-h"
              title="Same catch, fewer alarms"
              sub={
                <>
                  The live log since {fmtDate(forward.since.slice(0, 10))}: of every CVE it watched ({fmtInt(forward.volume[0]?.n ?? 0)}), how many each method flagged, and how many of the{' '}
                  {forward.eligible} CVEs CISA then added to KEV it had flagged first. <a href={href('receipts')}>Every one of them, with dates</a>.
                </>
              }
            >
              <Catch forward={forward} />
            </Section>
          )}
          {lagYears.length > 0 && (
            <Section
              n="05"
              kicker="How fast CISA lists"
              id="lag-h"
              title="Time to KEV"
              sub={
                <>
                  Days from a CVE’s publication to its CISA KEV listing, by the year CISA listed it. Grouped by year listed, so every year is complete: grouped by year published, recent years look faster only
                  because their late listings have not happened yet. KEV lists exploitation CISA can confirm, often after it starts. 2021 and 2022 are left out for KEV’s opening backlog;{' '}
                  <a href={href('feeds')}>stats.json</a> has them.
                </>
              }
            >
              <KevLagChart years={lagYears} />
            </Section>
          )}
          <Section n="06" kicker="Right now" id="daily-h" title="The last 30 days" sub={`Grey is every CVE published that day; lit is what cleared your evidence bar (${k}). Square-root scale, so the few stay visible.`}>
            <figure class="chart">
              <DailyChart days={daily} kev={kevDays} kevReady={kev.status === 'ready'} partialLast={partialDay} knob={k} />
              {takeaway && <figcaption class="chart__take">{takeaway}</figcaption>}
              <DailyTable days={daily} kev={kevDays} kevReady={kev.status === 'ready'} partialLast={partialDay} />
            </figure>
          </Section>
          <div class="surge__grid">
            <Section n="07" kicker="Who files it" id="cna-h" title="Who publishes the window" aside={<span class="panel__sub">top {cnas.length} CNAs</span>}>
              <div class="tablewrap">
                <table class="table">
                  <thead>
                    <tr>
                      <th scope="col">CNA</th>
                      <th scope="col">CVEs</th>
                      <th scope="col" class="num">Passed</th>
                      <th scope="col" class="num" data-tip="Records without any CVSS score (CNA or CISA-ADP)">No CVSS</th>
                      <th scope="col" class="num" data-tip="Records CISA has not assessed with SSVC yet">No SSVC</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(allCnas ? cnas : cnas.slice(0, CNA_TOP)).map((c, i) => (
                      <tr key={c.cna} style={{ '--i': i }}>
                        <th scope="row">
                          <a href={`${href('explore')}?cna=${encodeURIComponent(c.cna)}`}>{cnaName(c.cna)}</a>
                        </th>
                        <td>
                          <span class="inlinebar">
                            <span class="inlinebar__fill" style={{ width: `${(c.count / maxCna) * 100}%` }} />
                            <span class="mono">{fmtInt(c.count)}</span>
                          </span>
                        </td>
                        <td class={`num${c.passed ? ' is-lit' : ''}`}>
                          {fmtInt(c.passed)} <span class="muted">{fmtPct(c.passed / Math.max(1, c.count))}</span>
                        </td>
                        <td class="num">{fmtPct(c.no_cvss / Math.max(1, c.count))}</td>
                        <td class="num">{fmtPct(c.ssvc_missing / Math.max(1, c.count))}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {cnas.length > CNA_TOP && (
                <button type="button" class="btn btn--sm btn--ghost sect__more" aria-expanded={allCnas ? 'true' : 'false'} onClick={() => setAllCnas(!allCnas)}>
                  {allCnas ? `Show the top ${CNA_TOP}` : `Show all ${cnas.length}`}
                </button>
              )}
            </Section>
            <Section
              n="08"
              kicker="Found with AI"
              id="ai-h"
              title="AI-credited discoveries"
              aside={<span class="panel__sub">{meta.status === 'ready' ? `${fmtInt(meta.data.counts.ai_credited_window)} in the window` : ''}</span>}
              sub="Credits that name an AI system or lab. Information only: AI-found bugs are exploited at about the base rate."
            >
              <ol class="ranklist ranklist--bars">
                {(allAi ? stats.data.ai_credits : stats.data.ai_credits.slice(0, AI_TOP)).map((a, i) => (
                  <li key={a.text} style={{ '--w': `${(a.count / maxAi) * 100}%`, '--i': i }}>
                    <span class="ranklist__text">“{a.text}”</span>
                    <span class="mono">{fmtInt(a.count)}</span>
                  </li>
                ))}
              </ol>
              {stats.data.ai_credits.length > AI_TOP && (
                <button type="button" class="btn btn--sm btn--ghost sect__more" aria-expanded={allAi ? 'true' : 'false'} onClick={() => setAllAi(!allAi)}>
                  {allAi ? `Show the top ${AI_TOP}` : `Show all ${stats.data.ai_credits.length}`}
                </button>
              )}
            </Section>
          </div>
        </>
      )}
    </div>
  );
}
