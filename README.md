# Script Range

Test and pentest Google Apps Script without touching a real Google account.

Paste a script, or import a whole Apps Script project folder (`.gs`, `.html`,
`appsscript.json`). Script Range runs it against **mock** Sheets, Drive, Gmail,
Calendar, UrlFetch, Properties and more, records every call, and tells you what
went wrong. Everything happens in your browser: scripts and data never leave
your machine.

## What it does

- **Unit tests.** Call any function with arguments and check the return value,
  sheet cells, emails sent, URLs fetched, files shared, calendar events and
  properties.
- **Attacks.** Call web-app entry points (`doGet`, `doPost`) with hostile input,
  then detect whether the attack landed:
  reflected XSS, SSRF (including cloud metadata addresses), public Drive
  sharing, open mail relay, sensitive-data leaks, `eval` of request data,
  writes by anonymous callers, secrets in logs, and spreadsheet formula
  injection.
- **Static analysis.** Flags hard-coded keys, `eval` / `new Function`, public
  sharing, non-literal `UrlFetchApp.fetch` targets, secrets passed to
  `Logger.log`, `doGet` dumping sheet data, `getActiveUser()`-based auth,
  missing locks around Script Properties, web apps that run as the owner while
  anyone can call them, and OAuth scopes that are too broad.
- **Trace.** Every service call a run made, in order, with its arguments.

Eight sample projects (seven deliberately vulnerable, one clean control) show
each kind of finding.

## How the sandbox works

Untrusted script code only ever runs inside a throwaway Web Worker, one per
test case:

- The worker's network and storage APIs (`fetch`, `XMLHttpRequest`,
  `WebSocket`, `importScripts`, IndexedDB, caches, nested workers) are removed
  before any script runs, and `postMessage` is hidden so a script cannot forge
  its own results. The deployed worker script also carries
  `Content-Security-Policy: default-src 'none'`.
- Every route to `eval` and the `Function` constructor
  (`({}).constructor.constructor`, async and generator constructors,
  `globalThis.eval`, …) is replaced with a tracked stand-in that records the
  attempt and runs nothing. Dynamic `import()` is refused.
- A case that hangs (`while (true) {}`) is terminated after 3.5 seconds and
  reported as failed. Code never falls back to running on the page.

The mock services live in [`src/lib/gas/runtime.ts`](src/lib/gas/runtime.ts),
the attack detectors in [`src/lib/gas/evaluate.ts`](src/lib/gas/evaluate.ts),
and the static rules in [`src/lib/gas/analyze.ts`](src/lib/gas/analyze.ts).

## Develop

Requires Node.js 22.19 or newer.

```sh
npm install
npm run dev        # http://localhost:8080
npm run check      # typecheck + lint + tests
```

`NODE_ENV` must not be `development` when you build: `npm run build` refuses
to finish if the bundle comes out as a development build.

## Deploy (Cloudflare Workers)

The site deploys to Cloudflare Workers with the [`cf` CLI](https://developers.cloudflare.com/cf/).
The page is prerendered at build time and served as a static asset with strict
security headers (generated into `_headers` by
[`scripts/write-headers.ts`](scripts/write-headers.ts) from
[`src/lib/security-headers.ts`](src/lib/security-headers.ts)). The Worker
([`src/server.ts`](src/server.ts)) only answers unknown paths with a 404.

```sh
npm run build
npx cf deploy --prebuilt --dry-run   # check, no credentials needed
npx cf auth login
npm run deploy
```

**From GitHub:** every push to `main` runs [CI](.github/workflows/ci.yml) and
then deploys, once you add two repository secrets:

- `CLOUDFLARE_API_TOKEN`, an API token with permission to edit Workers
- `CLOUDFLARE_ACCOUNT_ID`, your Cloudflare account ID

Until those exist, CI still runs every check and simply skips the deploy.

## Project layout

```
src/
  components/range-app.tsx   the whole UI
  lib/gas/                   runtime, analyzer, detectors, sandbox, samples
  lib/security-headers.ts    CSP and security headers (page, sandbox, Worker)
  routes/                    TanStack Start routes
  server.ts                  Cloudflare Worker entry
scripts/write-headers.ts     post-build: writes _headers with CSP script hashes
cloudflare.config.ts         Cloudflare Workers config
```

## License

[MIT](LICENSE)
