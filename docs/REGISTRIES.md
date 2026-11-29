# Names and registries

Where CVErdict is published and who owns each name. Check this before publishing a new package or renaming
anything.

| Thing | Name | Notes |
| --- | --- | --- |
| Brand | **CVErdict** | |
| npm | [`cverdict`](https://www.npmjs.com/package/cverdict) | The dispatcher: `npx -y cverdict check` and `npx -y cverdict mcp`. Published by `release-cverdict.yml`. |
| npm | [`cverdict-mcp`](https://www.npmjs.com/package/cverdict-mcp) | The MCP server in `mcp/`. Published by `release-mcp.yml`, which also lists it on the MCP Registry under `io.github.markusweldon`. |
| npm | [`cverdict-check`](https://www.npmjs.com/package/cverdict-check) | The dependency check in `cli/`. Published by `release-check.yml`. |
| npm organization | [`@cverdict`](https://www.npmjs.com/org/cverdict) | Owned by `markusweldon`, 2FA enforced. Held so nobody can publish official-looking `@cverdict/…` packages. Empty for now; the packages above stay unscoped. |
| GitHub Action | `markusweldon/cverdict/action` | Workflows refer to this path, so the repository stays at `markusweldon/cverdict`. |
| Website | [cverdict.dev](https://cverdict.dev) | Vercel project `cverdict`. |

All npm packages use trusted publishing: npm accepts a short-lived token from the release workflow, so no npm
token is stored anywhere. Set it up on npmjs.com for any new package (package → Settings → Trusted Publisher →
GitHub Actions) and require it.

Sister project: [OpenFix](https://github.com/markusweldon/openfix) (`openfix-cli` on PyPI and npm, `@openfix` on
npm, openfix.dev).
