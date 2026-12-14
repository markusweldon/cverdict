import type { NameEntry } from '../../../shared/contract';
import { data } from '../data';
import { useData } from '../hooks';
import { ExtLink } from './ExtLink';

/** The CVE's nickname, once names.json is in (undefined before, and on older data without the file). */
export function useNickname(cve: string): NameEntry | undefined {
  const names = useData(data.names);
  return names.status === 'ready' ? names.data.get(cve) : undefined;
}

/** "Rapid7, watchTowr and 3 more": who uses the name, for tooltips. */
export function nameSites(n: NameEntry, max = 2): string {
  const sites = [...new Set(n.sources.map((s) => s.site))];
  const head = sites.slice(0, max).join(', ');
  return sites.length > max ? `${head} and ${sites.length - max} more` : head;
}

/** A small "aka NemesIIS" tag. Nothing when the CVE has no nickname. */
export function Aka({ cve, class: cls }: { cve: string; class?: string }) {
  const n = useNickname(cve);
  if (!n) return null;
  return (
    <span class={`aka${cls ? ` ${cls}` : ''}`} data-tip={`Nickname used by ${nameSites(n)}. Names never change a score.`}>
      <span class="aka__k">aka</span> {n.name}
    </span>
  );
}

/**
 * A card's folded CVEs ("+7 more") can hold a named one the card does not lead with: "incl. IIS2Bleed".
 * Nothing when none of them has a nickname.
 */
export function AkaFolded({ cves, class: cls }: { cves: readonly string[]; class?: string }) {
  const names = useData(data.names);
  if (names.status !== 'ready') return null;
  const named = cves.map((id) => names.data.get(id)).filter((n): n is NameEntry => !!n);
  if (named.length === 0) return null;
  const first = named[0]!;
  const label = [...new Set(named.map((n) => n.name))];
  return (
    <span class={`aka aka--folded${cls ? ` ${cls}` : ''}`} data-tip={`${named.map((n) => `${n.cve}, aka ${n.name}`).join('; ')}: among the CVEs folded into this card. Names never change a score.`}>
      <span class="aka__k">incl.</span> {first.name}
      {label.length > 1 && ` +${label.length - 1}`}
    </span>
  );
}

/** The CVE page's line: the name, and every source that uses it as a link. */
export function AkaLine({ n }: { n: NameEntry }) {
  return (
    <p class="cve__aka">
      <span class="aka aka--lg">
        <span class="aka__k">aka</span> {n.name}
      </span>
      <span class="cve__aka-by muted">
        named by{' '}
        {n.sources.map((s, i) => (
          <span key={s.url}>
            {i > 0 && (i === n.sources.length - 1 ? ' and ' : ', ')}
            <ExtLink href={s.url} icon={false}>
              {s.site}
            </ExtLink>
          </span>
        ))}
        . Names never change a score.
      </span>
    </p>
  );
}
