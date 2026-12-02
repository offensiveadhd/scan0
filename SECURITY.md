# Security

SCAN 0.0 is a static page. There is no server of ours, no account and no database, so the
attack surface is the page itself, the APIs it reads, and the links people share.

## Reporting a vulnerability

Please report it privately through
[GitHub's advisory form](https://github.com/offensiveadhd/scan0/security/advisories/new)
so the fix can ship before the details do. A wrong
verdict (a false positive or a false negative) is a normal
[issue](https://github.com/offensiveadhd/scan0/issues/new/choose), since the
matching is the product and its mistakes belong in the open.

Worth a report:

- script execution or markup injection from any API response (the NVD, EPSS, the CVE Program,
  CISA's catalog, Red Hat, GitHub), from a link, or from anything typed into the box;
- a request to any host other than the seven in `scripts/csp.js`: `services.nvd.nist.gov`,
  `api.first.org`, `cveawg.mitre.org`, `raw.githubusercontent.com`, `access.redhat.com`,
  `explore.alas.aws.amazon.com` and `api.github.com`;
- the NVD API key leaving the browser by any route other than the `apiKey` header to the NVD;
- anything sent to a second-opinion source beyond a CVE id or an advisory id: a cookie, a
  token, a query;
- a request to `raw.githubusercontent.com` for anything but an issuer's own repository: CISA's
  KEV catalog, Canonical's Ubuntu notices, AlmaLinux's advisories;
- a link that spends a visitor's NVD or GitHub budget beyond what the page announces;
- an export (CSV, Markdown, JSON) that carries an injection into the tool that opens it.

Out of scope: the content of the data these bodies publish, rate limiting by any of them, and findings that need a browser extension or a compromised device.

The collector runs in CI, never in a visitor's browser. It makes plain GET requests to the
feeds listed in `scripts/collect.js`, sends no credentials, and writes only to the `data` branch.

Known limits: a query sent as `?q=` or through the installed app's share target is part of a
request the web host sees, which is why the page moves it into the hash at once and why links
it writes use the hash. Erase all cannot reach into another open tab's memory; close the other
tabs first.

## What the page does about it

| Risk | Defence |
|---|---|
| A CVE description carrying markup or script | Every API string reaches the page through `esc()`; `check.js` fails the build when one does not. A record is type-checked in `slim()` before anything reads it. |
| An escaping mistake slipping through anyway | The Content Security Policy has no `'unsafe-inline'`. The page's own inline blocks are allowed by SHA-256 hash, so injected script, inline handlers, `javascript:` URLs and style attributes do not run. `scripts/csp.js` writes the hashes and `check.js` verifies them. |
| The index saying something its source did not | The index is built by `scripts/collect.js` in this repository's own Action and served from this repository's `data` branch; the collector asks each program at its own address and no aggregator. The page treats the index as untrusted input all the same: `slimIndex()` type-checks every entry, a link is kept only when it is plain `https`, and the text reaches the page through `esc()`. The block is labelled as prebuilt, with its build date, and never mixed with the live answers. **Live only** does not read it. |
| A forged index | Whoever can write to the `data` branch can change what the index says, which is the same trust as the page's own files. `endpoints.index` must be a branch of a repository on `raw.githubusercontent.com`, and `check.js` refuses anything else. |
| Data going somewhere else | `connect-src` lists the seven hosts in `scripts/csp.js` and nothing more; `check.js` fails the build when the policy and that list differ. `default-src 'none'`, `form-action 'none'`, `base-uri 'none'`, `object-src 'none'`. Fonts, icons and scripts are served from the same origin, so no third party sees a visit. |
| GitHub learning more than it needs | It is asked only for the advisory of a CVE whose row you open, or for a GHSA id you type, with no token, no cookie and no referrer. The page has no field for a GitHub token and `check.js` fails the build if one appears. Settings switches GitHub off. |
| The second-opinion hosts learning more than they need | The CVE Program and Red Hat are asked only for a CVE whose row you open, by its id, with no key, cookie or referrer. Red Hat's address also carries this page's host as `o=`, the same value the browser's Origin header already sends, because Red Hat's edge caches the cross-origin header per address. CISA's catalog is one fixed file from CISA's own repository, and Ubuntu's and AlmaLinux's files come from Canonical's and AlmaLinux's own repositories; `check.js` refuses any other path on that host. Amazon Linux is asked the same way as Red Hat. Each source has a switch. |
| A CVE Program, CISA or Red Hat response carrying markup | `slimCveRecord()`, `slimKev()`, `slimRedHat()`, `slimOsv()` and `slimAmazon()` type-check every field, as `slim()` does, and the text reaches the page through `esc()`. An advisory id becomes a link only when it has the shape of one. |
| A GitHub advisory carrying markup or a hostile link | `slimAdvisory()` type-checks every field the way `slim()` does for a CVE record, and the text reaches the page through `esc()`. The link to an advisory is built from the checked GHSA id; the URL in the response is never used. |
| A reference link that is not a web link | A reference becomes a link only when it is plain `http(s)`; anything else is shown as text. Outbound links carry `rel="noopener noreferrer"` and the page's referrer policy is `no-referrer`. |
| The API key | Optional. Kept in `sessionStorage` (this tab) by default or `localStorage` (this browser) by choice, apart from the settings, and sent only to the NVD. It never appears in a link or an export. |
| A shared link that costs the visitor | A query is carried in the URL hash, which browsers do not send to the host. A link waits for a click, and says what it will cost, when it asks for more than five uncached CVEs, for a product with no version, for Thorough mode, or for more than about ten NVD requests, or for more than five GitHub advisories. A link's mode lasts for that link and is never written to the settings. |
| Things left on a shared computer | **Memory only** writes nothing to the browser and keeps the query out of the address bar, so it stays out of the browser's history too. **Erase all** removes the settings, the key, the cache and the recent searches. |
| The page inside someone else's frame | A `<meta>` policy cannot set `frame-ancestors` and GitHub Pages cannot send headers. Inside a frame the page runs no query, reads no stored key or cache, writes and erases nothing, and offers a link to open itself in its own tab. |
| One malformed record | `slim()` checks the whole record tree and drops what is not the expected type. A record that still cannot be read is left out and counted, and the rest of the table stands. |
| A pattern built from API text | CPE wildcards are matched by a linear matcher, with no regular expression compiled from a record. |
| A spreadsheet or a wiki reading an export | CSV cells are one line each, quoted when they hold a comma, a semicolon or a quote, and prefixed with an apostrophe when they start with `=`, `+`, `-` or `@`. Markdown cells are escaped, and `@` is written as an entity so a description cannot mention anyone. |

## Verifying it yourself

```bash
node scripts/check.js index.html     # CSP hashes, no inline style or handlers, nothing third-party
node scripts/test-engine.js          # includes the vectors for safeUrl(), slim() and slimAdvisory()
```

Open the browser's network panel on the live page: the requests go to
`services.nvd.nist.gov` and `api.first.org`; to `cveawg.mitre.org`, `access.redhat.com`,
`explore.alas.aws.amazon.com` and `api.github.com` when a row is opened; to
`raw.githubusercontent.com` for CISA's catalog and for Ubuntu's and AlmaLinux's files;
plus the page's own files.

## Supported versions

The version served at [scan0.offensiveadhd.com](https://scan0.offensiveadhd.com) is the
`main` branch, and it is the only one that receives fixes.
