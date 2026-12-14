<div align="center">

<img alt="CVErdict" src="docs/assets/logo-dark.svg" width="480">

**Every CVE gets a verdict. Every verdict comes with receipts.**

Open-source CVE triage for the 2026 flood: the few CVEs that matter today, and exactly why.

<sub>Say it "C-V-E-rdict", like "CVE verdict" run together.</sub>

[![ci](https://github.com/markusweldon/cverdict/actions/workflows/ci.yml/badge.svg)](https://github.com/markusweldon/cverdict/actions/workflows/ci.yml)
[![refresh-data](https://github.com/markusweldon/cverdict/actions/workflows/refresh.yml/badge.svg)](https://github.com/markusweldon/cverdict/actions/workflows/refresh.yml)
[![npm: cverdict-mcp](https://img.shields.io/npm/v/cverdict-mcp?label=npm%3A%20cverdict-mcp&color=c6f432&labelColor=111317)](https://www.npmjs.com/package/cverdict-mcp)
[![npm: cverdict-check](https://img.shields.io/npm/v/cverdict-check?label=npm%3A%20cverdict-check&color=c6f432&labelColor=111317)](https://www.npmjs.com/package/cverdict-check)
[![npm: cverdict](https://img.shields.io/npm/v/cverdict?label=npm%3A%20cverdict&color=c6f432&labelColor=111317)](https://www.npmjs.com/package/cverdict)
[![code: MIT](https://img.shields.io/badge/code-MIT-c6f432?labelColor=111317)](LICENSE)
[![scores: CC0](https://img.shields.io/badge/scores-CC0-c6f432?labelColor=111317)](#license)

[**Live site**](https://cverdict.dev) · [Use it](#use-it) · [Am I affected?](#am-i-affected) · [How it works](#how-it-works) · [Scoring](#how-scoring-works) · [Receipts](#receipts) · [MCP](#ask-from-an-ai-agent-mcp) · [Open data API](#open-data-api)

</div>

---

CVErdict is open-source CVE triage for the 2026 flood. Every hour it reads every new CVE record,
joins it with CISA KEV, EPSS and the public exploit feeds, and sorts the last 30 days into four
tiers: **Exploited**, **Likely next**, **Watch** and **Quiet**. Each score is a plain sum of
*reason chips* that you can read and click through to the evidence. There is no machine learning,
no LLM-written text, no NVD dependency and no API key. It is a static site plus an open JSON feed,
rebuilt hourly by GitHub Actions, and a read-only MCP server that reads the same feed, so a fork
gives you your own copy.

<br>

<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/signal-narrow-dark.svg">
  <img alt="The last 30 days, Nov 4 to Dec 4, 2026: 18,587 new CVEs published, 393 worth your time. That is 2.1% of the flood, 1 in 47, Exploited or Likely next at the default evidence bar of 50. By tier: 37 Exploited, 356 Likely next, 1,813 Watch and 16,381 Quiet. Below, the signal waterfall as the site draws it: every CVE of the window in 2-hour slots, one column of small ticks per slot, taller for busier slots. Quiet ticks are grey and Watch ticks amber at the bottom of each column; the lit red and orange ticks on top are the Exploited and Likely next CVEs that cleared the bar. Red rings mark the 3 CVEs of the window newly exploited in the last 72 hours, and the legend reads 3 newly exploited. Patch days stand out as spikes, labelled Microsoft 1,094 on Nov 10, Oracle 578 on Nov 17 and Linux kernel 1,261 on Nov 30." src="docs/assets/signal-dark.svg" width="100%">
</picture>

**Thousands in, a few hundred out.** The rest is not hidden: every CVE keeps its score, its tier and its reasons.

<br>

<img alt="Demo of the Today page, dark only, in the site's navy Ink palette. The noise meter shows 18,587 new CVEs and 393 worth your time at the Balanced evidence bar of 50, about 13 a day, and the waterfall legend shows 3 newly exploited. Choosing Broad lowers the bar to 40: the count rises to 715, about 24 a day, and more ticks light up in the signal waterfall. Choosing Strict raises it to 60: 225, about 8 a day. Choosing Balanced brings it back to 393. Exploited CVEs and those with a Metasploit module or Nuclei template show at every setting." src="docs/assets/demo-dark.gif" width="100%">

<sub>The Today page with the data of Dec 4, 2026 07:54 UTC, recorded from the production build with
<a href="tools/brand/screens.mjs"><code>tools/brand/screens.mjs</code></a>. The evidence bar re-tiers the page live and the URL remembers it.</sub>

## Use it

| Where | How |
|---|---|
| **In the browser** | Open [cverdict.dev](https://cverdict.dev). No account, no cookies. |
| **On your dependencies** | Paste a public GitHub repo at [cverdict.dev/check](https://cverdict.dev/check). No SBOM needed ([more](#am-i-affected)) |
| **From an AI agent** | `claude mcp add cverdict -- npx -y cverdict-mcp` ([other clients](mcp/README.md)) |
| **From any AI agent, without MCP** | [`/llms.txt`](https://cverdict.dev/llms.txt) lists every file, feed and tool |
| **As JSON** | `curl -s https://raw.githubusercontent.com/markusweldon/cverdict/data/v1/meta.json` ([every file](#open-data-api)) |
| **One command for both tools** | `npx -y cverdict check` and `npx -y cverdict mcp` ([dispatcher/README.md](dispatcher/README.md)) |
| **In CI, on your repos** | `npx -y cverdict-check`, or the GitHub Action `markusweldon/cverdict/action` ([one click](#am-i-affected), [every option](cli/README.md)) |
| **Your own copy** | Fork it and deploy to Vercel or GitHub Pages ([how](docs/DEPLOY.md)) |

## Am I affected?

**We never see your code.** No account, no upload, no SBOM needed. Point CVErdict at your project
and it lists the dependencies with CVEs, most exploited first, by the same evidence as everything
else here. Every way in uses the same parser and matcher, and none of them sends your files to
CVErdict. Don't take our word for it: open your browser's network tab while the Check page runs, and
you will see public files from cverdict.dev and your files coming from GitHub. Nothing goes back.

| Check | How | What leaves your machine |
|---|---|---|
| **A public GitHub repo** | Paste `owner/repo` or its URL on the **Check a repo** tab at [cverdict.dev/check](https://cverdict.dev/check) | The repository name, to GitHub. Its lockfiles and SBOMs come from raw.githubusercontent.com and are matched in your browser |
| **Every push, pull request and day** | On the Check page's **Watch in CI** tab, press **Add to your repo on GitHub**, or commit the workflow below. Private repos too | Nothing. The Action reads the checkout in the runner and downloads only the public index |
| **Your project, in a terminal** | `npx -y cverdict check` | Nothing. Only the public index is downloaded |
| **A lockfile or SBOM** | Drop or paste it on the Check page's **Drop a file** tab | Nothing. It is read in your browser |
| **A container image** | Its SBOM from [Syft](https://github.com/anchore/syft) or [Trivy](https://trivy.dev) (CycloneDX or SPDX), dropped on the Check page or checked with `npx -y cverdict check` | Nothing from the file. To check its Debian, Ubuntu or Alpine packages, the public file of that release is downloaded (for example `os/debian-12.json`), so that request names the release |

Container images get their operating system packages checked against the distro's own security
tracker (Debian, Ubuntu and Alpine, through OSV.dev), the distro's way: Debian 12 ships
`openssl 3.0.15-1~deb12u1` with fixes upstream would call missing, so only the distro's own fixed
versions are used. A release its tracker no longer follows (past its end of life) is reported as
not checked, never as clean.

<img alt="Demo of the Check page, Am I affected?, dark only. The Check a repo tab is open, with its diagram: GitHub sends the lockfiles and SBOMs to your browser, on your device, where they are matched and ranked; only the repo name goes out; cverdict.dev sends the public index, and nothing goes back. github.com/OWASP/NodeGoat is typed into the Repository field and Check repo is pressed. The results for OWASP/NodeGoat@master read: Read 1 file from OWASP/NodeGoat (master): 1,479 packages (1,091 distinct). 199 CVEs affect 128 of them, 4 Likely next, 36 Watch and 159 Quiet. The page scrolls to Likely next: CVE-2021-23337 in lodash 4.17.20, 4.17.11, 4.13.1 and 2.4.2, fixed in 4.17.21, score 60; CVE-2026-106445 and CVE-2026-33937 in handlebars 4.0.5, score 56; then CVE-2025-7783 in form-data, score 54." src="docs/assets/check-repo-dark.gif" width="100%">

<sub>OWASP NodeGoat is an intentionally vulnerable app. Recorded from the production build with the data of
Dec 4, 2026 07:54 UTC by <a href="tools/brand/screens.mjs"><code>tools/brand/screens.mjs</code></a>, with GitHub's
answers replayed from commit <code>c5cb68a</code> so the recording can be made again.</sub>

<br>

<img alt="In a terminal or in CI. No SBOM needed: point it at your project. The output of npx -y cverdict check in a NodeGoat checkout: checked 1,090 packages in 1 file against the 34,992 CVEs OSV.dev advisories tie to package versions, data of 2026-12-04 07:54 UTC, evidence bar 50. Likely next (4): CVE-2021-23337, score 60, Lodash, in lodash 4.17.20 and 4.17.11, fixed in 4.17.21; CVE-2026-106445, score 56, and CVE-2026-33937, score 56, in handlebars 4.0.5, fixed in 4.7.10 and 4.7.9; and 1 more. Watch (36): CVE-2021-44906, score 49, in minimist 1.2.0 and 0.0.8; CVE-2026-106446, score 46, in handlebars 4.0.5; CVE-2020-7774, score 43, in y18n 3.2.1; and 33 more. Quiet (159). Result: pass. No confirmed CVE at Exploited. Each line names the lockfile line of the package." src="docs/assets/check-terminal-dark.svg" width="100%">

The workflow the **Add to your repo on GitHub** button fills in. It runs on pull requests, on pushes
and once a day, because a dependency can turn Exploited after you merge:

```yaml
# .github/workflows/cverdict.yml
name: cverdict
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: '17 6 * * *' # verdicts change after you merge: re-check every day
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: markusweldon/cverdict/action@check-v0.1.2
        with:
          fail-on: exploited
```

It writes a job summary, marks the lockfile lines in pull requests and fails the step when a
dependency is Exploited. SARIF for code scanning, other thresholds and every input:
[cli/README.md](cli/README.md). The same check is the MCP server's `check_dependencies` tool.

<a href="https://cverdict.dev/check"><img alt="The Watch in CI tab of the Check page, Am I affected?. Run it on every push, pull request and day: for private repositories, and to catch a dependency that turns Exploited after you merged. The GitHub Action reads your checkout in the runner: no SBOM, no app to install, no token, and nothing is sent to CVErdict. Above it, the diagram: your repo, private ones too, goes to your runner and the CVErdict Action, both inside a dashed box labelled In your CI; cverdict.dev sends the public index and nothing goes back; the result is a job summary, PR annotations and a failing step on Exploited. A Your repository field with the placeholder owner/repo and a button, Add to your repo on GitHub, which opens GitHub with .github/workflows/cverdict.yml filled in to review and commit." src="docs/assets/screens/check-ci.webp" width="100%"></a>

<sub>The <b>Watch in CI</b> tab. The button opens GitHub's own new-file page with the workflow filled in: no app, no token, no account here.</sub>

## Why

| Number | What it means |
|--:|:--|
| **109.8k** | CVEs published in 2026 through Dec 4: more than all of 2025 (48.2k) twice over[^ours] |
| **4,302 → 17,242** | CVEs per month, January → November 2026[^ours] |
| **18,587** | new CVEs in the last 30 days. **393** of them (1 in 47) are Exploited or Likely next[^ours] |
| **44** | CVEs added to [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) in the last 30 days: one KEV addition for every ~420 new CVEs[^ours] |
| **1,094** | Microsoft CVE records on Patch Tuesday, Nov 10. **1** exploited ([CVE-2026-124194](https://www.cve.org/CVERecord?id=CVE-2026-124194)), **17** Likely next[^ours] |
| **Apr 15** | NIST's NVD [stopped enriching most CVEs](https://www.helpnetsecurity.com/2026/04/16/nist-national-vulnerability-database-nvd-enrichment/): only KEV-listed, federal and critical software is still analysed |
| **15 → 274** | CVE records crediting AI tools, October 2025 → October 2026[^ours] |

> “…creating larger haystacks, but it isn't finding more needles.”
>
> Satnam Narang, Tenable, on AI-assisted vulnerability discovery ([iTWire](https://itwire.com/guest-articles/guest-opinion/tenable-patch-tuesday-commentary-september))

The needles are still there. CVErdict shows you the few that matter today, and exactly why.

[^ours]: Our counts from [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5), CISA KEV and
    EPSS data, from the run of Dec 4, 2026 07:54 UTC (`meta.json`, `stats.json` and `batches.json`
    on the data branch). CVE totals count records in PUBLISHED state by `datePublished`, as the
    site's charts do.

## How it works

<img alt="How CVErdict works, top to bottom. Public sources: CVE records from CVE List V5 (438,161 records) and CISA Vulnrichment (231,069), with SSVC and CVSS from CISA and nothing from NVD; confirmed exploitation from CISA KEV (1,811), ENISA EU KEV (151), the CIRCL catalog (30) and SiberKapan (information only); exploits and odds from Metasploit (7,284), Nuclei templates (4,914), Exploit-DB (47,182), PoC-in-GitHub (12,684) and EPSS (418,178); package versions from OSV.dev (145,058), for dependency checks only and never part of a score. They feed the pipeline, a GitHub Actions run every hour at minute 17 that never stops for one failing feed, in five steps: 01 Ingest (fetch, cache, keep the last good copy), 02 Score (reason chips, a plain sum from 15), 03 Tier (four tiers at the evidence bar of 50), 04 Emit (JSON, 256 CVE shards, Atom, iCal) and 05 Validate (every file checked, or nothing ships). The output goes to the data branch, one orphan commit replaced every run, holding v1/meta.json, signal.json, index.json, cve/00 to ff.json, receipts.json, packages.json, packages-older.json, the Atom feeds and kev-due.ics. Five readers use that branch: cverdict.dev, a static site on Vercel that rewrites /data/* to the branch so it needs no redeploy; the Atom and iCalendar feeds; the open JSON API on the data branch on GitHub, with no key and CC0 scores; the read-only MCP server, npx -y cverdict mcp; and Check, the dependency check: npx -y cverdict check or the GitHub Action, no SBOM needed. Record counts are from the run of Dec 4, 2026 07:54 UTC." src="docs/assets/how-it-works-dark.svg" width="100%">

**One writer, many readers.** The hourly run is the only thing that writes. The site, the feeds, the API and the MCP server all read the same files, so they always agree.

If a source is down, the last good copy is used and marked stale on the site; one failing feed
never stops a run. With no copy at all, that source's evidence is shown as unknown, not as absent.
The run writes the whole tree to a temporary folder, validates every file and only then swaps it
in, so a bad run publishes nothing.

<details>
<summary><b>Where each part lives in the repository</b></summary>

<br>

<img alt="CVErdict architecture by folder. At the top, .github/workflows/refresh.yml runs on cron at minute 17 every hour, or from an external timer, with four jobs: Build data, Publish, Deploy Pages (optional) and Watchdog. Three columns below. pipeline/src writes: sources/*.ts has one loader per feed (cvelist, kev, catalogs, epss, metasploit, nuclei, exploitdb, poc, osv); ingest.ts tries the primary, then the fallback, then the cache; normalize.ts turns untrusted CVE JSON 5 into plain, checked records; score.ts applies chips and points, strongest per family; woke.ts and receipts.ts track old CVEs that woke up, the forward log and the backtest; batches.ts, stats.ts and packages.ts build patch days, counts and OSV package ranges; emit/ holds json.ts, atom.ts and ics.ts; validate.ts and run.ts check every file and swap the tree in atomically. shared/ is the contract both sides import: contract.ts (every file format and tierFor), model.ts (every chip and its points, score model v0.4.0), verdict.ts (the one-line verdict), shard.ts (FNV-1a of the CVE ID picks one of 256 detail files), packages.ts and versions.ts (version ranges for eight ecosystems) and brand.ts. The readers only read: site/src (Preact and Vite), site/src/check (SBOM and lockfile parsers that run in the browser), api/share.ts (link previews for chat and social bots only), mcp/src (the npm package cverdict-mcp), cli/src and action/ (cverdict-check, the Check page’s matcher for terminals and CI, and the GitHub Action), dispatcher/ (the npm package cverdict: cverdict check and cverdict mcp) and vercel.json (rewrites /data/* and /feeds/* to the data branch). At the bottom, scripts/publish-data-branch.sh writes one parentless commit per run to the data branch, which the readers fetch. scripts/backtest.ts and calibrate.ts reproduce the numbers, and ci.yml runs typecheck, tests, and the builds and smoke tests of every package." src="docs/assets/architecture-dark.svg" width="100%">

</details>

## How scoring works

<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/scoring-narrow-dark.svg">
  <img alt="How a CVErdict score adds up. The score is a base of 15 plus five families: Exploits (exploit code, templates and EPSS) from minus 14 to plus 34, Severity (CVSS from the CNA or CISA) from minus 13 to plus 13, CISA SSVC (automatable, technical impact) from minus 8 to plus 14, KEV history (vendor or product exploited before) from minus 6 to plus 10, and Noise (tutorial code, disputed, WordPress) from minus 20 to 0. Confirmed exploitation adds 75 and floors the score at 90: CISA KEV, EU KEV, CIRCL, SSVC active or the vendor. On the 0 to 100 scale, at the default evidence bar of 50: Quiet below 25, Watch from 25 to 50, Likely next from 50, and Exploited from 90. The bar can be moved from 35 to 65 on the site and from 30 to 80 in the API and MCP server. Worked example, CVE-2026-119958, a Windows LDAP remote code execution vulnerability: base 15, plus 20 for 2 PoC repos (2 vetted), plus 13 for Critical 9.8 network, plus 8 for CISA SSVC total technical impact, plus 6 for automatable, plus 8 for Vendor in KEV (Microsoft, 391 times) equals 70, Likely next. Its EPSS score (1.6%, 76th percentile) and patch-day membership count 0 points, shown as context. The tier rules: Exploited means patch now, on any confirmed exploitation chip; Likely next means patch within days, for a score at or above the bar, or a Metasploit module or Nuclei template, which always passes; Watch means keep an eye on it, for a score from 25 up to the bar; Quiet means no evidence yet, below 25, and Quiet is not safe." src="docs/assets/scoring-dark.svg" width="100%">
</picture>

**Evidence over severity.** Half of all new CVEs are High or Critical, so CVSS is a small modifier here. What moves a score is evidence that someone can, or does, exploit the bug.

```text
score = 15 + X (exploit artifacts or the fast lane, strongest one) + SEV (CVSS) + SSVC (CISA) + PRIOR (KEV history) + NOISE
```

Any confirmed exploitation adds 75 and floors the score at 90. Within a family only the strongest
chip counts, so three PoCs and a Metasploit module are not four times the evidence. Points are
roughly 20 · log10 of how much each signal raised the odds of a later KEV listing, shrunk for
look-ahead bias: +20 points ≈ 10× the odds. For the first 14 days the feeds have not caught up,
so EPSS is ignored and "no exploit yet" costs 3 points instead of 14. On an internet-facing edge
device (VPN, firewall, gateway and the like, a [curated list](docs/SCORING.md#internet-facing-edge-devices))
it costs nothing, since those are often attacked before any exploit is public. In the same 14
days, a network bug with no user interaction that CISA calls automatable with total impact (or
CVSS 9 or more before CISA has assessed it), on an edge device or in a product already in KEV, gets
the [fast lane](docs/SCORING.md#fast-lane), +12. In a product already in KEV that is enough for
Likely next from day 0: attack tools can now turn a public reproducer into an exploit within hours
for some bugs. A feed that could not be loaded counts as unknown, never as "no
exploit".

Every CVE published in the last 30 days, every CVE in KEV (CISA's, or listed as exploited by ENISA
EU KEV or CIRCL) and every older CVE that woke up in the last 30 days gets a score from 0 to 100
and a tier:

| Tier | What it means | What puts a CVE here |
|---|---|---|
| **Exploited** | Patch now. | Confirmed exploitation: CISA KEV, ENISA's EU KEV, CIRCL's catalog, CISA's SSVC assessment says *active*, or the vendor says so |
| **Likely next** | Patch within days. | A Metasploit module or Nuclei template (always at least Likely), or a score at or above the evidence bar |
| **Watch** | Keep an eye on it. | Score from 25 up to the evidence bar |
| **Quiet** | No evidence yet. **Quiet ≠ safe.** | Score below 25 |

The **evidence bar** is the minimum score (out of 100) to flag a CVE as likely exploited next
("Likely next"). It defaults to 50 and the site's dial runs from 35 to 65 (the API and MCP server
accept 30 to 80, parameter `knob`). Lower it to see more, raise it for fewer CVEs with more
evidence behind each; the page re-tiers live and the URL remembers your setting.
[SCORING.md](docs/SCORING.md#tiers-and-the-evidence-bar) explains the range.

Every score is explained by reason chips, each linked to its source. These are the chips of
[CVE-2026-88771](https://www.cve.org/CVERecord?id=CVE-2026-88771), a NetScaler ADC remote code
execution bug, in the run of Nov 27:

```text
CISA KEV · added Sep 27 · due Sep 30
Listed in ENISA EU KEV
Listed by CIRCL (CC0) as exploited · added Sep 28
CISA SSVC: exploitation active · Sep 27
Metasploit: exploit/freebsd/http/citrix_netscaler_cve_2026_88771 (normal)
12 PoC repos (12 vetted), unverified, may be malware
EPSS 2.2% · 83rd pct
Critical 9.5 · network (v4.0)
CISA SSVC: total technical impact
CISA SSVC: automatable
Product in KEV (×5): Citrix NetScaler
KEV due Sep 30 · 58 days ago
CISA asks for forensic triage (BOD 26-04)
Internet-facing edge device: Citrix NetScaler ADC and Gateway (load balancer, gateway)
```

Other CVEs carry chips such as `Vendor CVSS: working exploit code exists (E:F)` (+24: weaponized,
not yet exploited), `Fast lane: network, automatable, total impact, product in KEV` (+12 in the
first 14 days), context worth 0 points such as `Part of Microsoft patch day · Nov 10 (1,094)`
or `AI-credited: “Claude Security”` or `Internet-facing edge device: F5 BIG-IP (load balancer, gateway)`, and unknowns
such as `Not settled: 1 PoC repo too new to vet (day 9 of 14)`.

Does it find exploited CVEs before KEV does? Hide the answer key (each CVE's own KEV listing, CISA's
SSVC *active* and any EPSS score from the listing day on) and re-score the 138 recent CVEs CISA
added to KEV from May 27 to Nov 23, 2026: **101 (73%)** still land in Exploited or Likely next,
while CVErdict flagged only **2.4%** of the 75,810 new CVEs of that period. Treat that as an upper
bound, since it counts evidence that has no date. With only evidence dated before each listing it is
65 (47%). From the backtest of Nov 23, 2026 (score model v0.4.0); `npm run backtest` reproduces it.

The full methodology, every chip with its points, the calibration and the known blind spots are in
[docs/SCORING.md](docs/SCORING.md).

## Receipts

<img alt="Receipts, a hindsight backtest: flagged before CISA listed it in KEV. 146 CVEs CISA added to KEV from Jun 3 to Nov 30, 2026, scored with only the evidence dated before each listing, next to two common rules. KEV CVEs caught before the listing, of 146: CVErdict 71 (49%), CVSS 7 or more 86 (59%), EPSS 10% or more 17 (12%). Alert volume, the share of all 78,390 CVEs scored: CVErdict 1,970 (2.5%), CVSS 7 or more 40,350 (51.5%), EPSS 10% or more 92 (0.12%). Below, the live record since Nov 3, 2026, 827 runs: of 32 KEV listings, CVErdict flagged 15 before CISA, a median of 3 days early; CVSS 7 flagged 24 and EPSS 10% flagged 0. From receipts.json: backtest of Nov 30, 2026 (score model v0.4.0), live record to Dec 4, 2026 07:54 UTC." src="docs/assets/receipts-dark.svg" width="100%">

**In the hindsight backtest, CVErdict catches four fifths of what CVSS 7 catches, with less than a twentieth of the alerts:** 65 of 138 against 81, while flagging 2.4% of new CVEs against 52.7%. The live record is still small: of 22 KEV listings, CVErdict flagged 10 before CISA listed them, against 18 for CVSS 7 (17 earlier and 1 on the listing day itself).

The [Receipts page](https://cverdict.dev/receipts) holds the stricter tests. A live record notes,
to the minute, when each method first flags a CVE and whether that came before CISA listed it; the
page shows how many listings it has judged so far. A backtest, marked as hindsight, uses only
evidence dated before each listing. On the inputs of Nov 23, 2026 (score model v0.4.0), for the
138 recent CVEs CISA added to KEV in the previous 180 days, it gave: CVErdict 65 flagged before the
listing, "CVSS 7 or more" 81, "EPSS 10% or more" 18. CVSS 7 or more catches more, but flags 52.7% of
all new CVEs against CVErdict's 2.4%. The Receipts page always shows the latest run.
`npm run backtest` reproduces it.

## On the site

<img alt="Twelve ways in, one verdict. No account, no tracking, no cookies, and keyboard first: j and k to move, slash to search, Ctrl K for everything. Today, at /: the noise meter, the waterfall, Heating up, a card for every page and the signal feed. Check, at /check: Am I affected? A public GitHub repo, a lockfile or an SBOM, matched in your browser. KEV Clock, at /kev: every KEV due date counting down, with ransomware and forensic flags. Woke Up, at /woke: old CVEs that gained exploitation evidence in the last 30 days. Trends, at /surge: the surge since 1999, KEV additions per 1,000 CVEs, Time to KEV and AI credits. Explore, at /explore: every CVE of the window, searchable and filterable by day. Patch days, at /batches: batches and bulk releases, and the few CVEs in each that matter. Receipts, at /receipts: flagged before KEV, next to CVSS 7 and EPSS 10%, every hit and miss. MCP, at /mcp: add the read-only MCP server to an AI agent in one command. API, at /feeds: Atom and iCalendar feeds, the open JSON files and llms.txt. Method, at /method: every chip, its points and the known blind spots. CVE pages, at /cve/ID: the verdict, the score chip by chip, what we could not see and Copy as ticket." src="docs/assets/surfaces-dark.svg" width="100%">

On Today, a card for every page shows what it holds right now. Check leads, with a tab for each way in and the flow of each:

<img alt="Demo of the Check card on the Today page, dark only. Am I affected? Find out in seconds, with tabs for Repo, File and CI. Repo is chosen: a box for a GitHub repo and a Check repo button, and beside it the flow: GitHub, your public repo, sends the lockfiles and SBOMs to your browser, which matches and ranks them inside a dashed box labelled On your device; only the repo name goes out; cverdict.dev, the same for everyone, sends the public index, and nothing goes back. Choosing File swaps in a drop zone, Drop a lockfile or SBOM, with a Choose a file button, and the flow changes: your file is read in place, never uploaded, and matched in your browser. Choosing CI shows the command npx -y cverdict check and an Add the GitHub Action button, and the flow changes again: your repo, private ones too, is read by the CVErdict Action in your runner, inside a box labelled In your CI, with no token and no app, and the result is a job summary, PR annotations and a failing step on Exploited. Then back to Repo. Dots move along each wire, and the matching step lights up as each one arrives." src="docs/assets/home-check-dark.gif" width="100%">

<table>
<tr>
<td width="50%" valign="top"><a href="https://cverdict.dev/cve/CVE-2026-119958"><img alt="The page of CVE-2026-119958, a Windows LDAP remote code execution bug in Microsoft Windows 10 Version 1607, published Nov 10 as part of a patch-day batch. Tier Likely next, with the verdict: public proof of concept (2 vetted repos). Buttons for Copy as ticket, Copy link, JSON and cve.org. The evidence by family: exploit artifacts plus 20 for 2 PoC repos (2 vetted), with EPSS 1.6%, 76th percentile, counted 0 because a stronger chip in the family won; severity plus 13 for Critical 9.8 network. The score dial reads 70 out of 100, and the arithmetic adds base 15, plus 20, 13, 8, 6 and 8." src="docs/assets/screens/cve.webp"></a><br><sub><b>CVE page.</b> The verdict, every chip and its points, and the sum.</sub></td>
<td width="50%" valign="top"><a href="https://cverdict.dev/check"><img alt="Check results for a sample package-lock.json with 7 packages: 61 CVEs affect 5 of them, 4 Exploited, 2 Likely next, 2 Watch and 53 Quiet, older CVEs included. The Exploited group lists CVE-2023-5217 and CVE-2023-4863 in electron 22.3.0 and CVE-2023-22894 in @strapi/strapi 4.5.0, each with its GitHub advisory, the affected ranges and the fixed version, then CVE-2025-54313 in eslint-config-prettier." src="docs/assets/screens/check.webp"></a><br><sub><b>Check.</b> Am I affected? A repo, a lockfile or an SBOM, matched in the browser.</sub></td>
</tr>
<tr>
<td valign="top"><a href="https://cverdict.dev/receipts"><img alt="The Receipts page: the live record since Nov 3, 2026. CISA added 32 CVEs CVErdict had already seen to KEV; CVErdict flagged 15 of them before CISA listed them, a median of 3 days earlier (2 on the listing day). A table compares CVErdict, CVSS 7 or more and EPSS 10% or more on flagged before KEV, same day, median lead and alert volume: 15 (47%), 24 (75%) and 0 of 32, with alert volumes of 1,004 (2.8%), 17,034 (47%) and 50 (0.14%) of the 36,177 CVEs watched. Below, how it is logged: 827 runs so far, and how it is measured." src="docs/assets/screens/receipts.webp"></a><br><sub><b>Receipts.</b> Every hit and every miss, against CVSS 7 and EPSS 10%.</sub></td>
<td valign="top"><a href="https://cverdict.dev/woke"><img alt="The Woke Up page: CVEs published more than 30 days ago that gained exploitation evidence in the last 30 days, 500 of them, filterable by CISA KEV (14), EU KEV or CIRCL (26), Exploit-DB (0), Metasploit (1), Nuclei (118), PoC repo (106) and EPSS jump (248). The week of Nov 30, 83 CVEs, opens with CVE-2023-35042 in GeoServer, Exploited, score 100, a vendor report of exploitation and a first Nuclei template on Dec 4, then CVE-2026-111560 in Barracuda Email Security Gateway, added to CISA KEV on Nov 10, its EPSS up from 0.47% to 66.5%." src="docs/assets/screens/woke.webp"></a><br><sub><b>Woke Up.</b> Old CVEs with new exploitation evidence, each with its dated proof.</sub></td>
</tr>
<tr>
<td valign="top"><a href="https://cverdict.dev/kev"><img alt="The KEV Clock page. The next deadline counts down in large red digits, 5 days 15:55:58: CVE-2025-41450, Danfoss AK-SM 800A Series, due Dec 9. Beside it: 0 due within 72 hours, 17 overdue in the last 7 days, 43 added in 30 days, 1 of them with known ransomware use. Below, Due within 72 hours is empty, Nothing here right now, and Overdue in the last 7 days lists CVE-2026-61500 in Rejetto HTTP File Server and CVE-2026-40217 in BerriAI LiteLLM, with the date added, the due date and the score." src="docs/assets/screens/kev.webp"></a><br><sub><b>KEV Clock.</b> Federal due dates, counting down.</sub></td>
<td valign="top"><a href="https://cverdict.dev/surge"><img alt="The Trends page, headed The Surge, over the drifting grid and lime glow of the page backdrop. A lime hero card: October and November 2026, 4.7 times as many CVEs as a year earlier; CISA KEV additions in the same months 1.9 times, 80 against 42; under it a sparkline of CVEs per month from December 2023 to November 2026 climbing steeply at the end. Beside it four tiles: 2026 so far 109,841, plus 153% on the same days of 2025; busiest month ever 17,242, November 2026; 26% of all CVEs since 1999 published in 2026 alone; 327 added to KEV this year, about 0.3% of the volume. Below, section 01, The flood: CVEs per month, with the range buttons on 5 years, the Total, By source and By severity switch, and a folded Options and filters row." src="docs/assets/screens/surge.webp"></a><br><sub><b>Trends.</b> The surge up front, then the story in six numbered sections.</sub></td>
</tr>
<tr>
<td valign="top"><a href="https://cverdict.dev/"><img alt="Heating up, on the Today page, headed by a flame and a Last 7 days chip, with a key: exploited, exploit code, tier up. The four vendors with the most new exploitation evidence in the last 7 days, each card with a 7-day strip of glowing ticks and a heat meter against the hottest. 1, Acronis Backup plugin for cPanel, CVE-2026-87887, Exploited, score 98, CISA KEV. 2, Semtech AirLink OS, CVE-2026-118856, Exploited, score 94, a vendor report of exploitation. 3, TYPO3 CMS, CVE-2026-125160, Exploited, score 90, CISA KEV. 4, rejetto hfs, CVE-2026-61500, Exploited, score 100, CISA KEV. Below, Everything in CVErdict, every page with what it shows right now, starting with 01 Act on it, What needs you now, and the top of the Check card: Am I affected? Find out in seconds, with tabs for Repo, File and CI and its flow diagram." src="docs/assets/screens/heat.webp"></a><br><sub><b>Heating up.</b> This week's new exploitation evidence by vendor.</sub></td>
<td valign="top"><a href="https://cverdict.dev/surge"><img alt="Section 05 of The Surge, How fast CISA lists, Time to KEV: days from a CVE's publication to its CISA KEV listing, by the year CISA listed it, as stacked bars from before publication through same day, a week, a month, a year and later. Medians: 12 days in 2023, 21.5 in 2024, 26 in 2025 and 11 in 2026 so far; listed within 7 days: 40%, 39%, 37% and 43%. The line under it reads: 2026 so far: CISA listed 327 CVEs, 43% of them within a week of publication, with a median of 11 days. That is up from 37% in 2025. Below, the start of section 06, The last 30 days: 18,293 CVEs, 389 cleared the bar, 36 exploited and 43 added to KEV." src="docs/assets/screens/time-to-kev.webp"></a><br><sub><b>Time to KEV.</b> Grouped by the year listed, so no year looks faster than it is.</sub></td>
</tr>
<tr>
<td valign="top"><a href="https://cverdict.dev/"><img alt="Act on it, What needs you now, on the Today page. A full-width lime Check card: Am I affected? Find out in seconds. A public GitHub repo, read straight from GitHub into your browser and ranked by exploitation. No SBOM, no account, no upload. Tabs for Repo, File and CI, with Repo chosen; a box for owner/repo or a github.com URL and a Check repo button; Try it: OWASP/NodeGoat, an intentionally vulnerable app; and How it works. Beside it, the flow: GitHub, your public repo, sends lockfiles and SBOMs, only its name going out, to your browser, which matches and ranks them inside a dashed box labelled On your device; cverdict.dev, the same for everyone, sends the public index, and nothing goes back; the result is your dependencies with CVEs, most exploited first. Under it: We never see your code: the repo name goes to GitHub, and the match runs in your browser; and Don't take our word for it: open your browser's network tab while it runs. Below, the KEV Clock card counting down to the next federal deadline, 5d 15h for CVE-2025-41450 in Danfoss AK-SM 800A Series, then CVE-2026-133311 in Mitel MiCollab due Dec 9, CVE-2026-125160 in TYPO3 CMS due Dec 14 and CVE-2026-87887 in Acronis Backup due Dec 17; and the Woke Up card: 500 and more old CVEs that gained exploitation evidence in the last 30 days, with 14 CISA KEV, 1 Metasploit and 118 Nuclei, starting with CVE-2023-35042, CVE-2024-30265 in voila-dashboards voila and CVE-2024-47769 in idurar-erp-crm." src="docs/assets/screens/home.webp"></a><br><sub><b>Act on it.</b> Check up front, with the flow of each way in, then the KEV deadlines and what woke up.</sub></td>
<td valign="top"><a href="https://cverdict.dev/"><img alt="Build with it, Bring the verdicts into your tools, on the Today page. The violet MCP card, for AI agents: Verdicts in your agent, one command. Tabs for Claude, Codex, Cursor, Copilot, Gemini and Antigravity, with Claude chosen: Claude Code, in a terminal, claude mcp add cverdict -- npx -y cverdict-mcp. Then an example, then ask your agent: Should I patch CVE-2026-87887?, and the get_verdict answer with that day's data: Exploited, score 98, Acronis Backup. Patch now. Exploitation is confirmed. In CISA KEV since Dec 3, federal deadline Dec 17. The green API card: Open data, no key; the same files this site reads, refreshed hourly; scores are CC0; chips for signal.json, kev.json, cve/00 to ff.json, feeds/*.xml, kev-due.ics and llms.txt; and a terminal, updated 9m ago, running curl -s cverdict.dev/data/v1/meta.json, with its answer: generated_at 2026-12-04T07:54, window_published 18587, window_passed 393 and kev_total 1811. The yellow Method card: 51 reason chips; each score is a plain sum of them, from a base of 15, with bars for CISA KEV +75, Metasploit +34, Nuclei template +30, EPSS of 10% or more +27 and PoC on GitHub +20." src="docs/assets/screens/build.webp"></a><br><sub><b>Build with it.</b> MCP for your agent, the open API and how a score is made.</sub></td>
</tr>
</table>

<sub>Screenshots of the production build with the data of Dec 4, 2026 07:54 UTC. The site is dark only, in the same Ink palette and brand fonts as openfix.dev.</sub>

What the card leaves out:

- **Today**: CVEs newly exploited in the last 72 hours pulse on the waterfall, and the legend
  opens a list of them. Click a waterfall column to see that day's CVEs in Explore, or a spike
  label to open its patch-day batch. The feed has filters and a vendor watchlist.
- **Today** has **Everything in CVErdict**, a live map of the site in the nav's three groups (act on it,
  look into it, build with it): a card for every page with what it shows right now, from the next KEV
  deadline counting down to the receipts lit square by square. Paste a GitHub repo into the Check card and
  the Check page runs it (the name rides in the URL fragment, which browsers never send to a server). On
  phones each group is a row of cards to swipe.
- **Today** also has **Heating up**: eight cards from the last 7 days of `events.json`, Exploited CVEs first,
  then Likely next, each ranked by new evidence (KEV and catalog listings and vendor reports first, then
  Metasploit, Exploit-DB and Nuclei). Newer evidence counts more; the fast lane counts for nothing, as it is not
  evidence of attacks. One card per product, except that every Exploited CVE gets its own; a card's other CVEs are
  listed on it, and its strip shows its own CVE's evidence only. **See all** opens
  `/week`: every CVE with new evidence that week, one row each.
- **Nicknames.** CVEs the world knows by name carry an **aka** tag (aka NemesIIS, aka Log4Shell) on their page,
  in lists, on Heating up and on `/week`, and search finds them by name. A name comes from our curated list,
  from Wikidata when Wikipedia has an article on it, or from two independent sources (Wikidata and security news
  sites) that put it next to the CVE ID. The CVE page links every source. Names never change a score
  ([`names.json`](docs/DATA.md#namesjson)).
- **Trends** (headed The Surge) reads as six numbered sections: the flood since 1999, **volume is not risk** (CISA KEV
  additions per 1,000 new CVEs, 6.5 in 2023 and 3.1 in 2026 so far), time to KEV, the last 30 days, who
  publishes and AI credits. Its charts draw themselves in as you scroll, unless you prefer reduced motion.
- **Trends** has **Time to KEV**: for each year since 2023, how many days CISA took to list a CVE after
  it was published (median and share within a week). It groups by the year CISA *listed* a CVE, never by
  the year it was published: that grouping would make recent years look faster only because their late
  listings have not happened yet.
- **CVE pages**: a link shared in Slack, X, LinkedIn, Mastodon, Discord or a messenger shows the
  verdict and score in its preview.
- **Woke Up** watches CVEs that left the window. It counts a CISA KEV, EU KEV or CIRCL listing,
  an EPSS jump or a first public exploit: an Exploit-DB entry, Metasploit module, Nuclei template,
  or a GitHub PoC repo at least 3 days old or with 2 stars (the code is not checked).
- **Check** (Am I affected?) reads a public GitHub repo's lockfiles, or CycloneDX, SPDX, package URL lists and npm, yarn, pnpm, pip, Poetry, uv,
  Pipenv, Go, Cargo, Bundler, Composer, NuGet and Gradle lockfiles, against every CVE an OSV.dev
  advisory ties to a package version (older ones come from `packages-older.json` and have no CVE page
  here), ranked by the same evidence. The same check runs in CI as [`cverdict-check`](cli/README.md), from npm
  or as a GitHub Action: job summary, annotations on the lockfile lines, SARIF for code scanning, and a
  failing step when a dependency is Exploited. Run it on a schedule too: verdicts change after you merge.
- **Keys**: `j`/`k`, `/`, `Ctrl K`, `?`.

## Data sources

Only free, public data. Nothing from NVD.

| Source | What we use | Checked | License |
|---|---|---|---|
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Every CVE record: CNA data, CVSS, exploit maturity, credits | hourly | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) |
| [CISA Vulnrichment](https://github.com/cisagov/vulnrichment) (ADP container in each record) | SSVC decision points; CVSS when the CNA gave none | hourly | CC0-1.0 |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Confirmed exploitation, due dates, ransomware use, vendor history | hourly | CC0-1.0 |
| [ENISA EU KEV](https://euvd.enisa.europa.eu/) (EUVD) | Exploitation reported by ENISA or a national CSIRT of the EU CSIRTs Network, and the date it was listed | every 6 h (published daily) | ENISA material, reproduced with acknowledgement of the source |
| [CIRCL known exploited catalog](https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/?catalog_uuid=1a89b78e-f703-45f3-bb86-59eb712668bd) | Exploitation CIRCL (Computer Incident Response Center Luxembourg, the CERT for Luxembourg's private sector) confirms or suspects | every 12 h | CC0-1.0 |
| [SiberKapan honeypot catalog](https://siberkapan.org/kev-catalog) (through CIRCL Vulnerability-Lookup) | Exploitation attempts seen by honeypot and web server sensors in Turkey, shown for information only | every 12 h | CC-BY-4.0 |
| [EPSS](https://www.first.org/epss/) (FIRST) | Probability of exploitation activity in the next 30 days | hourly (published daily) | Free use with attribution |
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework) | Modules that reference a CVE | hourly | BSD-3-Clause |
| [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates) | Templates that reference a CVE, and when the first one for each CVE landed (from the repository's history) | hourly | MIT |
| [Exploit-DB](https://gitlab.com/exploit-database/exploitdb) | Entries that reference a CVE (IDs and links only) | every 6 h | GPL-2.0 |
| [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | Public proof-of-concept repositories per CVE | hourly | CC0-1.0 |
| [OSV.dev](https://osv.dev/) (GitHub Advisory Database, PyPA, Go, RustSec and Drupal advisories) | Package versions each CVE affects, for the Check page, `cverdict-check` and the MCP server only; never part of a score | hourly (full copy weekly) | CC-BY-4.0 (GitHub, PyPA, Go), CC0-1.0 (RustSec), MIT (Drupal) |

What happens when a source is down is under [How it works](#how-it-works). Details and required
notices: [ATTRIBUTIONS.md](ATTRIBUTIONS.md).

## Open data API

Everything the site shows is plain JSON on the `data` branch, refreshed hourly. No key, no rate
limit beyond GitHub's, CC0 for our scores.

```sh
BASE=https://raw.githubusercontent.com/markusweldon/cverdict/data/v1

# Headline numbers for the window
curl -s $BASE/meta.json | jq '{generated_at, published: .counts.window_published, passed: .counts.window_passed}'

# Every CVE exploited in the last 30 days: id, score, vendor, product
curl -s $BASE/signal.json | jq -r '
  .cols as $c | .rows[] | [$c, .] | transpose | map({(.[0]): .[1]}) | add
  | select(.tier == "exploited") | [.id, .s, .v, .p] | @tsv'

# The full reasoning for one CVE (details are sharded by an FNV-1a hash of the ID)
id=CVE-2026-96951
shard=$(node -p 'let h=0x811c9dc5;for(const c of process.argv[1].toUpperCase())h=Math.imul(h^c.charCodeAt(0),0x01000193);((h>>>0)%256).toString(16).padStart(2,"0")' $id)
curl -s $BASE/cve/$shard.json | jq -r --arg id $id '.items[$id].reasons[] | "\(.points)\t\(.label)"'
```

Feeds: [Atom: Exploited + Likely next](https://raw.githubusercontent.com/markusweldon/cverdict/data/feeds/signal.xml) ·
[Atom: KEV additions](https://raw.githubusercontent.com/markusweldon/cverdict/data/feeds/kev.xml) ·
[Atom: old CVEs that woke up](https://raw.githubusercontent.com/markusweldon/cverdict/data/feeds/woke.xml) ·
[Atom: verdict events](https://raw.githubusercontent.com/markusweldon/cverdict/data/feeds/events.xml) ·
[iCalendar: KEV due dates](https://raw.githubusercontent.com/markusweldon/cverdict/data/feeds/kev-due.ics)
(also served from the site under `/feeds/`). `events.json` says why verdicts moved in the last 7
days (KEV and catalog listings, vendor reports, moves into Likely next or Exploited, new exploit
modules), one event per stable id. For one vendor or product, subscribe to
`https://cverdict.dev/feeds/v/<name>.xml` (for example `fortinet` or `palo-alto-networks`); the
watchlist copies the URL. A check every 15 minutes starts a run as soon as CISA or ENISA list a new
CVE. `woke.json` lists the old CVEs that woke up,
`receipts.json` holds the Receipts figures with every hit and miss, and `packages.json` and
`packages-older.json` the package versions the CVEs affect (tracked ones, then every other CVE an
OSV.dev advisory names), which the Check page compares with your files.

Every file, every field, sharding and the versioning policy: [docs/DATA.md](docs/DATA.md).

## Ask from an AI agent (MCP)

CVErdict also runs as a read-only [MCP](https://modelcontextprotocol.io) server, so an AI agent can
ask for verdicts and get the same score, chips and links as the site, with the time of the run and
the files behind every answer. No key, no account. It runs on your machine and reads the `data`
branch on GitHub directly, so it does not depend on the site. It is the npm package
[`cverdict-mcp`](https://www.npmjs.com/package/cverdict-mcp) (Node 22.12 or later):

```sh
claude mcp add cverdict -- npx -y cverdict-mcp      # Claude Code; other clients: mcp/README.md
```

To run a given commit or work on the server, run it from a clone instead:

```sh
git clone --single-branch https://github.com/markusweldon/cverdict.git
cd cverdict && npm ci
claude mcp add cverdict -- npm --prefix "$PWD" run -s mcp
```

Tools: `get_verdict` (1 to 15 CVE IDs), `list_signal`, `kev_due`, `woke_up`, `receipts`,
`search_cves`, `check_inventory` (1 to 200 vendor or product names), `check_dependencies` (the
lockfiles and SBOMs in the folder the server runs in, matched against every CVE an OSV.dev advisory
names; nothing leaves your machine) and `changes_since` (verdict events of the last 7 days). Setup for other clients, options and limits: [mcp/README.md](mcp/README.md); what
each answer contains: [docs/DATA.md](docs/DATA.md#mcp-server); copyable commands on the site:
[MCP Server](https://cverdict.dev/mcp).

## Run your own copy

Don't want to depend on cverdict.dev? Fork it: the site, the hourly data and the MCP server all run
from your copy, on the free tier of Vercel or GitHub Pages.
[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https://github.com/markusweldon/cverdict)
Every step, both platforms and renaming: [docs/DEPLOY.md](docs/DEPLOY.md).

## Local development

Requires Node 22.12+, git and about 1 GB of disk.

```sh
npm ci
npm run mock                   # instant: a deterministic mock dataset in site/public/data
npm run pipeline               # or the real data: the first run clones cvelistV5 (~400 MB), a few minutes
npm run dev                    # http://localhost:5173
```

Both write to `site/public/data/`, which the dev server serves. Useful pipeline flags:
`--offline` (replay the cache), `--now 2026-10-26T19:30:00Z` (freeze time),
`--cvelist-dir` / `--poc-dir` / `--nuclei-dir` (reuse existing clones). `npm run calibrate` takes the same flags
and prints the calibration tables. `npm test` and `npm run typecheck` run the main checks. CI also
builds the site and the MCP server, smoke-tests the server and tests the data-branch publisher (see
`.github/workflows/ci.yml`).
More in [CONTRIBUTING.md](CONTRIBUTING.md).

The README images in `docs/assets/` are generated from code and data: `npm run brand` rebuilds the
logo and the diagrams from the live data branch (or `-- --data <dir>`), `node tools/brand/render.mjs`
renders the social preview PNG and `node tools/brand/screens.mjs` retakes the screenshots and the
demo GIF from a running build. See [tools/brand/README.md](tools/brand/README.md).

## Roadmap

**v1.1**

- **CNA noise panel**: each CNA's volume over the years and how much of it reached KEV (The Surge
  already ranks the CNAs of the last 30 days).
- **EPSS sparklines** on CVE pages and rows.
- **MCP `changes_since`**: the verdict events since a given time, for agents, from `events.json`.
- **Open Graph images** per CVE. Shared CVE links already carry the verdict, score, KEV and exploit status in
  their preview text, with an image per tier; an image with each CVE's own score may follow.

**v2**

- **Red Hat, Rocky and AlmaLinux packages** (rpm), from their security data through OSV.dev
  (CC-BY-4.0, BSD and MIT).
- **Browser extension** that puts the verdict next to any CVE ID on the web.
- **MSRC exploitability index** as a chip for Microsoft CVEs.

## Honest limitations

- **Not in KEV ≠ not exploited.** KEV lists exploitation CISA can confirm, often days or weeks
  late, and it leans toward products US agencies run.
- **Quiet ≠ safe.** Quiet means no public evidence *yet*. Targeted zero-days often leave no
  public artifact until well after the damage.
- **Exposure is yours.** We do not know what you run, where it is reachable or what it protects.
  A Watch CVE on your internet-facing VPN can matter more than an Exploited one in software you
  do not have.
- **Many attacks need no CVE.** Stolen or weak passwords, a default password left unchanged,
  misconfiguration, exposed management interfaces and bugs in your own applications have no CVE of
  their own and never reach this data. The FBI FLASH on
  ARTEX ([FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf), 13 November 2026) describes AI agents that got in
  that way at machine speed. A verdict tells you what to patch first, not whether you are exposed;
  MFA and an inventory of your exposed interfaces do more for that.
- **The weights are v0 and retrospective.** They were fitted on history with look-ahead bias.
  Treat the score as an ordering, not a probability.
- **Upstream errors flow through.** Descriptions, product names and CVSS vectors are as the CNA
  published them.
- **PoC links are unverified third-party code** and may be malware. Never run one outside a lab.
- **Check is not a full scanner.** It knows the CVEs an OSV.dev advisory ties to a package
  version, in eight ecosystems, and the CVEs the Debian, Ubuntu and Alpine trackers name for their
  packages: not advisories without a CVE ID (malware reports among them), rpm-based distros (Red Hat,
  Rocky, AlmaLinux, SUSE), end-of-life releases or the Linux kernel (a container runs on its host's;
  for a host or a VM, use a scanner that knows the running kernel). "Affected" means the version is inside the
  advisory's range, not that your code reaches the vulnerable part.
- **Debian's tracker data has no stated licence.** It is republished as facts only (package names,
  version ranges, CVE IDs), as other scanners do, and removed if Debian asks
  ([ATTRIBUTIONS.md](ATTRIBUTIONS.md)).

## Contributing

Bug reports, data-source proposals and score disputes are all welcome; each has an
[issue template](https://github.com/markusweldon/cverdict/issues/new/choose). Every CVE page has a
"Disagree?" button that opens a prefilled one. To change the weights, open a pull request with a
calibration diff (`npm run calibrate` before and after): see [CONTRIBUTING.md](CONTRIBUTING.md).
Security issues go through [private reporting](SECURITY.md).

## License

- **Code**: [MIT](LICENSE).
- **Data we create** (scores, tiers, reason chips, batches, stats): [CC0-1.0](https://creativecommons.org/publicdomain/zero/1.0/).
- **Upstream data** stays under its own terms. CVE records are © The MITRE Corporation and used under
  the [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse); the rest is listed in
  [ATTRIBUTIONS.md](ATTRIBUTIONS.md).

## Acknowledgements

CVErdict stands entirely on public work: the [CVE Program](https://www.cve.org/) and its CNAs;
CISA for [KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and
[Vulnrichment](https://github.com/cisagov/vulnrichment); ENISA and the EU CSIRTs Network for the
[EU KEV](https://euvd.enisa.europa.eu/); CIRCL for [Vulnerability-Lookup](https://vulnerability.circl.lu/)
and its known exploited catalog; [SiberKapan](https://siberkapan.org/kev-catalog); the [FIRST EPSS SIG](https://www.first.org/epss/)
and Empirical Security; CERT/CC for [SSVC](https://github.com/CERTCC/SSVC); Rapid7 and the
[Metasploit](https://github.com/rapid7/metasploit-framework) community;
[ProjectDiscovery](https://github.com/projectdiscovery/nuclei-templates); OffSec's
[Exploit-DB](https://www.exploit-db.com/); [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub);
[OSV.dev](https://osv.dev/) and the GitHub Advisory Database, PyPA, Go, RustSec and Drupal advisory
databases it collects; and Vercel for the [Geist](https://vercel.com/font) typefaces. None of them endorse this project.
