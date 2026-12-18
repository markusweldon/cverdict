# Deploying CVErdict

CVErdict is a static site plus a JSON data branch. Two pieces run independently:

- **Data**: the `refresh-data` workflow (`.github/workflows/refresh.yml`) is scheduled every hour at
  minute 17. It builds the data from public sources and force-pushes it to the `data` branch. In a
  fork or copy, the hourly schedule is off until you opt in (see [Configuration](#configuration)).
  GitHub often runs the schedule late, so for a run every hour see
  [Reliable hourly refresh](#reliable-hourly-refresh).
- **Site**: a Vite build of `site/`, hosted on Vercel or GitHub Pages, that reads the data.

The site, the data and the workflows need no databases, accounts, API keys or repository secrets.
The one exception is optional: the external timer in [Reliable hourly refresh](#reliable-hourly-refresh)
needs a cron-job.org account and a GitHub token stored there. The only server-side
code is two optional Vercel Functions: one that link-preview bots reach and people never do (see
[Link previews](#link-previews)), and one that renders a feed of verdict events per vendor (see
[Vendor feeds](#vendor-feeds)). The site and the data work without them. A
[fast check](#fast-check) between hourly runs starts a run when CISA or ENISA list a new CVE.

## Vercel (recommended)

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https://github.com/markusweldon/cverdict)

1. Import the repository in Vercel (or use the button). There is nothing to configure:
   `vercel.json` sets the install command (`npm ci`), the build (`npm run build`), the output
   directory (`site/dist`) and the security headers.
2. Deploy.

The site itself contains no data. `vercel.json` rewrites `/data/*` and the feed files
`/feeds/*.xml` and `/feeds/*.ics` to the `data` branch on raw.githubusercontent.com, so every hourly
publish is live within minutes **without a redeploy**. `/feeds` itself is the site's Feeds & API page:
any path that is not a built file or one of those rewrites gets `index.html`. The rewrite target is
hard-coded:

```json
"destination": "https://raw.githubusercontent.com/markusweldon/cverdict/data/:path+"
```

A fresh deployment therefore serves this repository's data until you point both rewrites at your
own repository (see [Forking](#forking-and-renaming)). Until then, the copy of the repository that
the Deploy button creates needs no workflow runs of its own, which is why its hourly schedule stays
off unless you opt in.

Deploy from Git rather than uploading a local working copy with the Vercel CLI: Vite copies
`site/public/`, so a local `site/public/data/` from `npm run pipeline` would be baked into the build,
and Vercel serves files from the build before applying rewrites, so it would shadow the live data.

The data branch carries its own tiny `vercel.json` with `"git": { "deploymentEnabled": false }`, so
Vercel does not build a preview deployment of it every hour.

## Link previews

A CVE link pasted into Slack, X, LinkedIn, Mastodon, Discord, Teams or a messenger shows that
CVE's verdict: a title like `CVE-2026-109618: Exploited, score 100`, a description with the
verdict, the vendor and product, CISA KEV status, public exploits and the run time, and an image
for its tier (`site/public/og/`). Every other link shows the site card.

How it works:

- `site/index.html` has a share block between `<!--share:start-->` and `<!--share:end-->`. The
  build fills it with the site card (`genericHead()` in `shared/share.ts`). Image URLs must be
  absolute: the build uses `SITE_URL`, else Vercel's production domain
  (`VERCEL_PROJECT_PRODUCTION_URL`), else `BRAND.siteUrl`.
- `vercel.json` rewrites `/cve/<id>` to the function `api/share.ts` **only** when the user-agent
  is a link-preview bot (the `has` condition; the list is `BOT_UA_TOKENS` in `shared/share.ts`,
  and a test keeps the two equal). Browsers, in-app browsers and search or AI crawlers (Googlebot,
  GPTBot, ClaudeBot) get the static `index.html` as before. The rule also needs the link to carry
  no `id` query parameter of its own (`missing`): Vercel merges the link's query into the
  destination's, so `/cve/CVE-A?id=CVE-B` could otherwise show CVE-B's verdict under CVE-A's link.
- The function reads the CVE's detail shard from the `data` branch on raw.githubusercontent.com
  (the site's own `/data/` copy only when raw is rate-limiting or down), loads the production
  `index.html`, and returns it with the CVE's tags in the share block. It is read-only, has no
  npm dependencies, and answers with the plain site card whenever anything is wrong.

What it costs on Hobby, and why it cannot be the first limit to run out:

- Every bot fetch is one edge request and at most one invocation (the CDN keeps each answer for
  15 minutes per region); people never cause an invocation.
- A warm request takes about 2 ms of CPU (it parses one shard of about 250 KB). One deadline of
  1.5 s covers every fetch of a request, bodies are capped (2 MB per shard, 64 KB for the page),
  each shard is cached in memory for raw's own 5 minutes and then revalidated with its ETag, and
  after raw and the fallback both fail for a shard it answers with the site card for 60 seconds
  without fetching. `maxDuration` is 10 s as a backstop.
- The answer is about 4.5 KB (1.5 KB gzip); the images are static files of 31 to 53 KB.

So invocations stay below edge requests, Active CPU below 4 hours at 1M requests, and memory
below its limit unless GitHub is slow for most of a month while close to 1M bot requests arrive.
A Hobby overage pauses the whole project, the static site included, which is why the function is
bounded this way rather than relied on to fail gracefully.

**Check a preview** (on production; preview deployments sit behind Vercel's login):

```sh
curl -s -A 'Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)' \
  https://cverdict.dev/cve/CVE-2026-109618 | grep -E 'og:|twitter:|<title>'
curl -s -A 'Mastodon/4.3.0 (http.rb/5.2.0; +https://mastodon.social/) Bot' \
  -o /dev/null -w '%{http_code} %{content_type}\n' https://cverdict.dev/cve/CVE-2026-109618
# A browser gets the static page with the site card:
curl -s -A 'Mozilla/5.0 Chrome/130.0' https://cverdict.dev/cve/CVE-2026-109618 | grep og:title
# The second request in a region should say x-vercel-cache: HIT
curl -sI -A 'Twitterbot/1.0' https://cverdict.dev/cve/CVE-2026-109618 | grep -i x-vercel-cache
```

Then the platforms' own tools: Facebook's Sharing Debugger, LinkedIn's Post Inspector, a private
Slack channel. Chat apps keep a preview once they have it; every description ends with the time
of the run it was built from.

**Switch it off** by deleting the `/cve/:id(...)` rewrite with the `has` condition from
`vercel.json` and redeploying: every link falls back to the site card. A fork needs no change for
it: the function reads the data branch from `BRAND.repo` in `shared/brand.ts`.

**Change the images** by editing `tools/og/render.mjs` (the tier images' words),
`tools/brand/build.ts` (the site image, `socialPreview`) or `site/src/styles/tokens.css` (the
colours), then:

```sh
npm run brand                # writes docs/assets/og-site.svg from the live data, among others
npm --prefix tools/og ci
node tools/og/render.mjs     # writes site/public/og/*.png and shared/share-images.ts
```

and look at the PNGs before committing them. The renderer has its own lockfile; the root
`npm ci` (CI, the hourly job, Vercel) never installs it. The tier images carry no CVE data, so they
only change when the wording or the colours do. The site image is a dated snapshot: a newly
exploited CVE's receipt over the last 30 days' waterfall, naming its run; it changes when it is
drawn again. It needs Playwright's Chromium. The `?v=` in their URLs is the start of each
file's SHA-256, so chat apps that cache by URL fetch a changed image; a test checks it.

Every file directly in `api/` becomes a Vercel Function, so the functions' tests live in
`api/_test/` and their shared code in `api/_http.ts` (Vercel skips names that start with `_`).

GitHub Pages has no functions: links to a Pages copy show the site card, and its CVE pages are
served with status 404 (see below).

## Vendor feeds

`/feeds/v/<name>.xml` is an Atom feed of the verdict events (`v1/events.json`) for one vendor or
product, for apps that need a feed URL: a Slack or Teams feed app, a feed reader. The watchlist on
Today copies the URL for each watched name. `vercel.json` rewrites it to `api/feed.ts`, before the
static feed rule, and only when the request does not set `v` itself. A second rule sends every
other path under `/feeds/v/` to the function as well, which answers 404, so a mistyped or
upper-case name never gets the SPA's 200.

- The function reads one constant URL, `<raw>/v1/events.json`: nothing from the request reaches a
  URL or a header, redirects are errors, one 1.5 s deadline, 1 MB cap. The text is kept in memory,
  revalidated with its ETag after 5 minutes, and the last good copy is served while raw fails.
- The name must match `[a-z0-9]` runs joined by single hyphens, at most 64 characters (`SLUG_RE` in
  `shared/slug.ts`); anything else gets a plain-text 404, which the CDN keeps for a day (it does not
  cache a 400). At most 50 entries and 64 KB. A name with no events gets a valid empty feed, so
  readers keep the subscription. With no data at all the answer is a 503 with `Retry-After`, which
  the CDN does not cache: every such request reaches the function until raw answers again.
- Caching: the CDN keeps one copy per name until shortly after the next hourly publish
  (`generated_at` plus 70 minutes, within 120 to 1,800 s; once that is more than 10 minutes past, as
  after an hour with nothing new to publish, the same minute of the next hour), then serves it stale for up to 10 minutes
  while it refreshes, and for a day if the function fails. Clients get `max-age=300` and an ETag,
  so a poll with `If-None-Match` gets a 304. The `Cache-Control` header rule in `vercel.json` covers
  `/data/*` and `/feeds/<file>` only, so it never overrides the function's own headers.

What it costs on Hobby (monthly allowances: 1,000,000 CDN requests, 1,000,000 function
invocations, 4 h Active CPU, 360 GB-h memory, 100 GB Fast Data Transfer, 10 GB Fast Origin
Transfer). Going over pauses the whole project for up to 30 days, so none of these may run close.
Take 1,000 subscribers, 200 distinct names, a poll every 15 minutes:

| | Per month |
|---|--:|
| CDN requests | 2.88 M, 288% of Hobby |
| Invocations (200 names x 48 a day x 1 or 2 regions; subscribers do not add any) | 288 k to 576 k |
| Fast Origin Transfer (about 8 KB per response) | 2.3 to 4.6 GB |
| Active CPU (about 5 ms each) | 0.4 to 0.8 h |

The limit that binds is **CDN requests**, and it binds every file served from the site's domain,
the static `woke.xml` and `kev.xml` included: at the same 1,000 subscribers polling hourly it is
720 k a month, 72% of Hobby before any page views. So:

- The Feeds & API page gives the raw.githubusercontent.com URLs of `events.json` and `events.xml`
  first (they cost the site nothing) and asks pollers to poll hourly.
- Watch **Function Invocations** and **CDN Requests** on the Usage page. If invocations pass 60%
  by mid-month, change the destination of the first `/feeds/v/` rule in `vercel.json` to the
  static all-events feed, `https://raw.githubusercontent.com/markusweldon/cverdict/data/feeds/events.xml`.
  Every subscription keeps working (a valid feed with every vendor's events, the same entry ids)
  and the function is no longer called. Never just delete the rule: the URLs live in tools this
  project cannot reach, and a feed URL that suddenly returns a web page fails quietly.
- CDN requests count every response from the site's domain, function or not, so no rule change
  lowers them. If they pass 60%, the way out is the raw URLs above for heavy pollers, or Pro.

**Check it** on production:

```sh
curl -sI https://cverdict.dev/feeds/v/fortinet.xml | grep -i -E '^(http|content-type|etag|x-vercel-cache)'
curl -s -o /dev/null -w '%{http_code}\n' https://cverdict.dev/feeds/v/Not-A-Slug.xml   # 404
curl -s -o /dev/null -w '%{http_code}\n' 'https://cverdict.dev/api/feed?v=a/b'         # 404
```

A build for GitHub Pages links the watchlist's feed buttons to `BRAND.siteUrl`, since Pages has no
functions. The data branch does not carry these feeds.

## GitHub Pages

1. Settings → Pages → Build and deployment → Source: **GitHub Actions**.
2. In a fork or copy, set the repository variable `REFRESH_SCHEDULE` to `on` so the workflow runs
   hourly (see [Configuration](#configuration)).
3. Actions → **refresh-data** → **Run workflow** (or wait for the next hour).

The workflow detects that Pages deploys from Actions (`build_type: workflow`) and adds a `pages` job
to every run: it builds the site with `BASE=/<repo>/` (or `/` for a user site or a custom domain),
copies the fresh data into `site/dist/data/` and the feeds into `site/dist/feeds/`, and deploys with
`actions/deploy-pages`. When Pages is off or builds from a branch, the job is skipped and only the
data branch is updated.

The site is then at `https://<owner>.github.io/<repo>/`.

Pages has no rewrites, so the job copies `index.html` into a folder per page (`kev/`, `woke/`,
`receipts/`, `batches/`, `explore/`, `check/`, `surge/`, `method/`, `feeds/`), which are served with status 200. CVE pages
(`/cve/<id>`) are served from a copy at `404.html`: they work in a browser, but with HTTP status 404,
so crawlers, link previews and uptime checks treat them as missing. For CVE links you want to share,
prefer Vercel.

## First run

A new repository has no `data` branch, and both hosting options need one.

1. Actions → enable workflows if GitHub asks (forks start with Actions disabled).
2. Settings → Code security → **Private vulnerability reporting** → Enable (or
   `gh api -X PUT repos/<owner>/<repo>/private-vulnerability-reporting`). It is off by default, and
   `SECURITY.md` and the issue templates send security reports there.
3. Anywhere but `markusweldon/cverdict`: set the `REFRESH_SCHEDULE` variable to `on` if you want
   hourly runs (see [Configuration](#configuration)).
4. Recommended: Settings → Rules → Rulesets → New branch ruleset for the default branch, with
   *Restrict deletions*, *Block force pushes* and *Require a pull request before merging* (add
   *Repository admin* to the bypass list if you push directly). The publish job's token can write
   to every branch; the ruleset keeps it off `main`.
5. Actions → **refresh-data** → **Run workflow**.

The first run clones the CVE List (a few minutes), creates the `data` branch and starts with an
empty "what changed" list. From then on it runs hourly (in a copy, once step 3 is done). The run
summary shows the published data's age and the health of every source.

## Forking and renaming

1. Edit [`shared/brand.ts`](../shared/brand.ts): name, wordmark, slug, tagline, `repo` (`owner/name`),
   `siteUrl` (the address your site is served from) and `feedIdBase` (your first public address, kept
   for good in the Atom feeds' IDs so readers never see old entries again as new). The site, the pipeline's User-Agent, feed
   metadata, links and the MCP server's fallback data base all read from it.
2. Edit the two rewrite destinations in [`vercel.json`](../vercel.json), which cannot import
   `brand.ts`, to `https://raw.githubusercontent.com/<owner>/<repo>/data/...`.
3. Documentation and templates use the placeholders `CVErdict` and `cverdict`; replace them
   (for example with `git grep -l CVErdict | xargs sed -i 's/CVErdict/YourName/g'`, and the
   same for `cverdict` and `markusweldon`). This also rewrites the repository check at the top of
   `refresh.yml`, so the hourly schedule runs once it names your repository, with or without
   `REFRESH_SCHEDULE`.
4. Run the workflow once (see [First run](#first-run)).

### Configuration

| Setting | Where | Default | Purpose |
|---|---|---|---|
| `SITE_URL` | Settings → Secrets and variables → Actions → **Variables** | the Pages URL when Pages is on, else `BRAND.siteUrl` from `shared/brand.ts` | Public site URL used for links inside the Atom and iCalendar feeds, and for the share images of the Pages build. Set it when you use Vercel with a custom domain; for Vercel's own build and the link-preview function, set `SITE_URL` in the Vercel project's environment variables too (they default to the production domain) |
| `REFRESH_SCHEDULE` | same | off | `on` makes the hourly schedule run in a fork or copy. Scheduled runs only do work in `markusweldon/cverdict` (the check at the top of `refresh.yml`) or when this is `on`, so copies that only host the site, like the one the Vercel button creates, spend no Actions minutes. **Run workflow** works regardless |

There are no secrets to set. The workflow only uses the built-in `GITHUB_TOKEN`:

- `build` installs npm dependencies and runs the pipeline, so it gets a read-only token. It reads
  the `data` branch anonymously, so the repository must be public, as raw.githubusercontent.com
  requires anyway. `npm ci` installs every dev dependency, so also the MCP server's SDK and `zod`
  (14 packages with their dependencies, about 25 MB, no install scripts, pinned by
  `package-lock.json`), which the pipeline never imports; Vercel's install does the same. A
  separate lockfile in `mcp/` would keep them out, but needs its own install before the root
  typecheck and tests. The npm package does not need one: the bundle inlines both, so
  `cverdict-mcp` has no runtime dependencies.
- `publish` is the only job with `contents: write`, to push the data branch. It runs no npm code,
  only `scripts/publish-data-branch.sh` from a fresh checkout, and gets the build output as an
  artifact.
- `pages` gets `pages: write` + `id-token: write`.

## Reliable hourly refresh

GitHub starts scheduled workflows when it has capacity, not on the minute. Busy times delay or drop
runs, and in practice the hourly schedule often runs only every few hours. Your data is then hours
old, and the Woke Up and Receipts logs record gaps instead of hourly runs.

For a run every hour, let a free external timer start the workflow through GitHub's API. The
workflow already accepts these runs (`workflow_dispatch`, the same as **Run workflow**), and they
work in a fork or copy even without `REFRESH_SCHEDULE`. Keep the GitHub schedule as it is: if the
timer stops, the schedule still runs, just less reliably.

The steps below use [cron-job.org](https://cron-job.org), which is free. Replace `OWNER/REPO` with
your repository and `main` with its default branch.

### 1. Create a token for this one repository

GitHub → Settings → Developer settings → Personal access tokens → **Fine-grained tokens** →
Generate new token.

- **Token name**: for example `cverdict-refresh`.
- **Expiration**: pick a date and put it in your calendar. When the token expires, the timer stops
  working and you are back to GitHub's schedule.
- **Repository access**: *Only select repositories*, and pick just `OWNER/REPO`.
- **Permissions** → Repository permissions → **Actions: Read and write**. Leave everything else at
  *No access*. GitHub adds *Metadata: Read-only* by itself; that is required and fine.

Copy the token. In that one repository it can start, cancel and re-run workflows, turn them on or
off, and read or delete their run logs, artifacts and caches. It cannot read or change code, and it cannot read secrets.

### 2. Check that the token works

```sh
curl -sS -o /dev/null -w '%{http_code}\n' -X POST \
  -H 'Accept: application/vnd.github+json' \
  -H 'Authorization: Bearer <token>' \
  -H 'X-GitHub-Api-Version: 2022-11-28' \
  https://api.github.com/repos/OWNER/REPO/actions/workflows/refresh.yml/dispatches \
  -d '{"ref":"main"}'
```

`204` means it worked: a new run appears under Actions → refresh-data, marked
*workflow_dispatch*. `401` means the token is wrong or expired. `403` means the token has this
repository but not Actions write access. `404` means the repository or workflow file name is
wrong, or the token was not given this repository. `422` means the branch in the body does not
exist (use your default branch if it is not `main`).

### 3. Set up the timer

At cron-job.org, sign up and choose **Create cronjob**:

- **URL**: `https://api.github.com/repos/OWNER/REPO/actions/workflows/refresh.yml/dispatches`
- **Execution schedule**: every hour, at minute 47. That is half an hour away from the schedule's
  minute 17, so when both fire, the runs are spread out.
- **Advanced** → **Request method**: `POST`.
- **Advanced** → **Headers**:
  - `Accept: application/vnd.github+json`
  - `Authorization: Bearer <token>`
  - `X-GitHub-Api-Version: 2022-11-28`
  - `Content-Type: application/json`
- **Advanced** → **Request body**: `{"ref":"main"}`
- **Notifications**: turn on the email for failed runs, so an expired token does not go unnoticed.

Save, then use **Test run** and check for a `204` and a new run in Actions.

### What to expect

- The timer and the schedule can both start a run in the same hour. Runs queue rather than
  overlap (the workflow's `concurrency` group), and each one takes about 5 minutes of free Actions
  time in a public repository.
- If the token leaks, the worst anyone can do with it is start, cancel or turn off runs and delete
  run logs, artifacts or caches. Revoke it under Developer settings → Fine-grained tokens and make a new one.
- The **Freshness watchdog** checks the data right after each run, so it cannot notice runs that
  never started. Rely on cron-job.org's failure email to catch a broken timer.

## Troubleshooting

**The site says the data is hours old.** The site shows the age of `meta.generated_at` in the
ticker, and the Method page shows each source's status. Open Actions → refresh-data:

- A red run means the pipeline failed (the CVE List could not be read, or the output failed
  validation) and the previous data stayed up. The failing step has the log.
- The **Freshness watchdog** job checks what is actually published after every run. It fails the
  run when the data is more than 3 hours old, when a source is down, or when a source has served
  its cached copy for more than 48 hours, and it warns on shorter outages. GitHub emails the
  failure to whoever last changed the workflow's schedule.
- Individual sources falling back to their cache (CISA or FIRST briefly unreachable, GitLab
  rate-limiting Exploit-DB) is normal and does not stop a run; the source shows as *stale*.
- To retry a failed refresh, use *Run workflow*, not *Re-run failed jobs*. A re-run publishes that
  old run's data, and once a newer run has published, the publish step refuses it (it would roll
  back the state carried between runs).
- If you use the external timer, check its run history on cron-job.org: an expired or wrong token
  shows there as 401 or 403, and no new *workflow_dispatch* runs appear in Actions.

**No runs at all for days.** GitHub disables scheduled workflows in a **public repository with no
activity for 60 days**, and sends a warning email beforehand. The hourly bot push to the data branch
may not count as activity. Re-enable the workflow under Actions → refresh-data → *Enable workflow*;
any commit to the default branch also resets the timer. Forks never run scheduled workflows until
you enable Actions on them. In a fork or copy, a scheduled run whose jobs all show as *skipped*
means `REFRESH_SCHEDULE` is not set to `on`.

**Vercel shows a 404 or old data under `/data/`.** Check that the rewrite destinations in
`vercel.json` name a repository whose `data` branch exists and is public (raw.githubusercontent.com
cannot read private repositories), and remember that raw.githubusercontent.com caches files for up
to 5 minutes.

**The Check page says the package index is not published yet.** The `data` branch is from a run
before `v1/packages.json` existed; the next run publishes it. When it says some ecosystems are
stale, OSV.dev could not be reached and the last copy was used; the watchdog warns about it and
fails the run once it lasts 48 hours. An ecosystem that has never had a copy (every dump rejected,
or too large) counts from the first run without one, so it also fails the run after 48 hours. A
full dump that cannot be downloaded or fails its checks is downloaded again at most once a day.

**Pages shows a blank page or 404s for assets.** The site must be built with the base path Pages
serves it from. The workflow reads it from the Pages settings; if you build by hand, use
`BASE=/<repo>/ npm run build`.

**The Pages job is skipped.** It only runs when Settings → Pages → Source is *GitHub Actions*. The
"Detect GitHub Pages" step in the build job logs what it found.

**Repository size.** The data branch is one commit without history; each hourly push makes the
previous one unreachable, and GitHub garbage-collects it. A plain `git clone` still downloads that
one commit (tens of MB); `git clone --single-branch` skips it.

## Fast check

A new CISA KEV or EU KEV listing should not wait for the next hourly run. `fast-check.yml` starts
`refresh.yml` when upstream lists CVEs that the published data does not. Give it a reliable
trigger: GitHub's cron is best effort, and in this repository the hourly `17 * * * *` schedule
fires only about 3 times a day, at random minutes. So let the external timer dispatch it too:

- At cron-job.org, copy the hourly job (**Create cronjob** with the same headers and body), change
  the URL to `https://api.github.com/repos/OWNER/REPO/actions/workflows/fast-check.yml/dispatches`
  and the schedule to every 15 minutes (minutes 2, 17, 32 and 47 work; the script skips the
  one that falls near the hourly run). The token from [step 1](#1-create-a-token-for-this-one-repository)
  already allows it: *Actions: Read and write* covers every workflow in the repository.
- Keep the workflow's own schedule (minutes 5, 20 and 35) as the backup.

What one run does:

1. It lists recent `refresh.yml` runs. It stops if one is queued or running, or if the next hourly
   run is due within 10 minutes. The hour is timed from the newest hourly timer run (a
   `workflow_dispatch` that is not the fast check's own, in the last 2 hours), else from minute 47,
   never from the minute this run happens to start at.
2. It reads `catalogs` from the published `v1/events.json`: the CISA KEV and EU KEV id sets the
   last run saw, as a count and a SHA-256.
3. CISA KEV: one request with `If-Modified-Since` set to that run's own download time, so it needs
   no state of its own. A 304 means nothing changed; a 200 is hashed and compared. The GitHub
   mirror is the fallback.
4. EU KEV, once an hour, 10 to 25 minutes after the hourly run started (it has published by then):
   ENISA's dump has no ETag or Last-Modified and changes once a day, so it is fetched once an hour
   (267 KB) and compared the same way.
5. On a difference it runs `gh workflow run refresh.yml -f reason=fast-check -f fresh=<none|eu-kev>`.
   `fresh=eu-kev` makes the pipeline download the dump now instead of reusing its copy for up to
   6 hours. The step summary says what differed.

It cannot overlap or loop: its own concurrency group, no dispatch while a refresh is pending, at
most one dispatch per 45 minutes (EU KEV: one per 20 hours), none when a successful refresh started
after CISA's `Last-Modified`, none when the answer has no `Last-Modified` (the mirror) and a
successful refresh started after the fast check's own dispatch of the last 3 hours, and none once
the published data matches upstream. A refresh never starts it. Any network or API error is a
warning, not a failure: the hourly run is the safety net. Upstream text is printed on one line, so
it cannot start a workflow command. The job has `actions: write` and `contents: read` only, so it
cannot touch the data branch; a `GITHUB_TOKEN` with `actions: write` may start a
`workflow_dispatch` run (one of GitHub's documented exceptions).

Latency, with the timer dispatching it every 15 minutes: a CISA listing reaches the data within
about 15 minutes plus the run (before: up to an hour), an EU KEV listing within about an hour plus
the run (before: up to 7 hours). On GitHub's schedule alone it is best effort: a few checks a day
at random minutes, each still useful, none guaranteed.

Cost: up to 96 runs a day of 15 to 20 s, billed as about 2,900 runner minutes a month, free for a
public repository. Upstream: up to 96 conditional requests a day to CISA, mostly 304s, and 24
downloads a day of ENISA's dump. Extra refreshes: one per CISA release (2 or 3 a week) and at most
one a day for EU KEV. cron-job.org's free plan allows this. GitHub pauses scheduled runs after 60
days without repository activity; dispatches keep working.

The workflow follows `REFRESH_SCHEDULE` like `refresh.yml`, so a copy runs it only when it opts in.

## Costs

Free. The hourly run takes about 5 minutes of GitHub Actions time, and the [fast check](#fast-check)
about 2,900 minutes a month, which is free and unlimited for
public repositories; old source-cache entries are evicted automatically to stay within the free
10 GB. Private repositories have a monthly minutes quota that an hourly run would use up, one
reason why copies have to opt in to the schedule. GitHub Pages is free for public repositories.
Vercel's Hobby plan covers a static site of this size, the link-preview function and the vendor
feeds, for personal, non-commercial use (see [Link previews](#link-previews) and
[Vendor feeds](#vendor-feeds) for what the functions use); for
anything else, check Vercel's plans or use GitHub Pages.

The MCP server (`mcp/`) runs on each user's own machine, not on Vercel: there is no MCP endpoint,
and it adds no function. It reads the data branch on raw.githubusercontent.com, and only when GitHub
fails falls back to the site's `/data/` rewrite, which costs the same static CDN requests as a page
view.

The Check page (`/check`) adds no function either: the file is matched in the browser. A visit
costs the same static requests as any page, and `v1/packages.json` (about 120 KB gzip) is fetched
through the `/data/` rewrite only when the visitor touches the input, once per visit;
`robots.txt` keeps crawlers off it. On the GitHub side, the OSV.dev copy behind it lives in the
existing `.cache/sources` Actions cache (about 1.7 MB). A normal run spends 1 to 3 s on it; once
a week, or after the cache is evicted, a full download of about 300 MB adds about 10 s.

After the first deploy with the Check page, run this twice within a minute; the second answer
should say `x-vercel-cache: HIT`, which means the CDN, not GitHub, serves the file:

```sh
curl -sI https://cverdict.dev/data/v1/packages.json | grep -i -E 'x-vercel-cache|cache-control'
```

Then compare the Usage tab's edge requests and data transfer for the week before and the week
after. Edge requests are the Hobby limit that binds first (1,000,000 a month); every file under
`/data/` counts the same way, so this is the number to watch if a link to the site spreads.
