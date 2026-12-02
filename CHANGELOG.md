# Changelog

Notable changes to SCAN 0.0. Versions follow `APP_VERSION` in `index.html`.

## Unreleased

### Changed

- **Every number names its source.** In an opened row, each CVSS score links to its NVD
  record, the KEV box to CISA's catalog, the EPSS line to FIRST's answer, and the CVE Program,
  Red Hat, Ubuntu, Amazon Linux and GitHub sections to that CVE's page at each issuer.
- The empty page drops its tagline and its introductory paragraph: the headline and the search
  box come first.

## 0.4.0 · 2026-12-01

### Added

- **GitHub advisories, as a second source.** An opened row asks GitHub's Advisory Database
  for the advisory filed under that CVE id and shows the GHSA id, whether GitHub reviewed it,
  GitHub's own severity, and each affected package with its vulnerable range and first fixed
  version. One request per opened row, cached for a day. It never changes a verdict.
- **Official second opinions in an opened row, governments first.** CISA's assessment from
  the CVE Program record (SSVC: exploited, automatable, impact; CISA's own CVSS), the issuing
  CNA's affected products in its own words, and Red Hat's severity, fixed releases and `RHSA`
  advisories. Each is read once per opened row and cached for a day.
- **The official index.** Many official programs refuse requests from a web page. A collector,
  `scripts/collect.js`, now reads each one's own feed every night and publishes an index the
  page shows in an opened row, clearly marked as prebuilt: ENISA's EUVD, CISA's ICS advisories,
  NCSC-NL, the BSI, CERT-FR, CERT/CC, CERT-EU, Canada's Cyber Centre, INCIBE-CERT, JPCERT/CC,
  HKCERT and GovCERT.HK; Microsoft, Android, Palo Alto Networks, Fortinet, Oracle, Siemens,
  ABB, SICK, Schneider Electric and the other CSAF publishers on the BSI's list; Debian, SUSE,
  Rocky, Oracle Linux, Azure Linux, Alpine, Arch, openEuler, Mageia, Photon OS, Gentoo and
  FreeBSD; Go, curl, Kubernetes, Xen, Node.js, Python, RustSec, Packagist, Drupal, Jenkins and
  more, with JVN iPedia, Apple and MinimOS: 68 programs in all (`node scripts/collect.js --list`). `check.js` fails the build if
  an OSV.dev address appears anywhere: records in the OSV file format are read from their
  issuer only. No aggregator is asked; every entry links to its issuer.
  The index lives on the `data` branch and is rebuilt by the **index** workflow.
- **Live only.** A switch in Settings ▸ Sources, the `/live/` address and `live=1` in a link
  leave the index alone: API calls to the issuers and nothing prebuilt.
- **Distributions, each about its own packages.** Ubuntu (priority, USN notices, the fixing
  version per release), Amazon Linux (per platform, fixed or not, the `ALAS` advisory) and
  AlmaLinux (its `ALSA` advisories, found through Red Hat's advisory numbers). All three are
  plain API calls from the browser to the issuer's own address.
- **The issuer's own pages.** The CVE Program block of an opened row lists the pages the CNA
  points to, its own site first and marked as such, then the vendor advisories it cites. A
  vendor with no feed of its own (Cisco, Intel, NVIDIA, Israel's INCD) is heard this way for
  the CVEs it issues. `cveProgram.references` carries them in the export.
- **Ransomware use, from CISA's own KEV catalog.** `RW` beside `KEV` in the table, a line in
  the opened row, `ransomware` on `kev` in the export, and `has:ransomware` as a filter. The
  catalog is one file, read once a day and only when a result has a KEV entry.
- An **EUVD** button on an opened row, to ENISA's entry for the CVE. ENISA's API refuses
  requests from other websites, so the page cannot ask it live; EUVD reaches the row through
  the index.
- **GHSA ids in the box.** `GHSA-jfh8-c2jp-5v3q`, alone or in a list with CVE ids, up to 10.
  GitHub says which CVE it is and the lookup continues as a CVE lookup. An advisory with no
  CVE id is reported with a link, not a row.
- `ghsa`, `cveProgram`, `redhat`, `ubuntu`, `amazonLinux` and `almaLinux` on each result in the JSON export (`null` until the row
  has been opened), and the new sources under `sources`. Each source has a switch in
  Settings ▸ Sources.

### Changed

- **The page now talks to seven hosts, not two.** `cveawg.mitre.org`, `raw.githubusercontent.com`
  (issuers' own repositories only), `access.redhat.com`, `explore.alas.aws.amazon.com` and
  `api.github.com` join the NVD and FIRST in
  the Content Security Policy's `connect-src`. The list lives in `scripts/csp.js` and
  `check.js` fails the build when the policy differs from it. None of them gets a key, a
  cookie or a referrer. GitHub is sent
  no token, no cookie and no referrer, only a CVE id or a GHSA id, and only when a row is
  opened or a GHSA id is typed. Without a token GitHub allows 60 requests an hour per address;
  when they are spent the row says when it answers again.
- A link that asks GitHub about more than five advisories waits for a click.
- The collector no longer loses a document silently: when a source cannot read some of its
  documents, `meta.json` says how many and why, and the next run asks for them again.
- **"Fetched live" now has an exception, stated where it applies.** With the index on, which
  is the default, an opened row also shows prebuilt data up to a day old. `connect-src` gains
  `'self'` so a local copy can read a local index.
- The source switches moved out of Matching into their own Settings ▸ Sources group.
- The tour's Rows step mentions the second opinions and the index, so `TOUR_VERSION` is 5 and returning visitors
  are offered the tour once more.

## 0.3.0 · 2026-12-01

### Added

- **A query language in the box.** Filters travel with the query: `cvss>=7`, `epss>=10%`,
  `sev:critical,high`, `kev:1`, `cwe:79`, `year:2021..2023`, `published>=2024-06`, `after:`,
  `before:`, `last:30d`, `has:exploit`, `has:cvss4`, `av:network pr:none ui:none`,
  `verdict:exact,range`, `kw:`, `ref:`, `sort:epss`, `top:20`. A minus in front inverts a
  filter. Anything that looks like a filter and is not one is shown as ignored.
- **Platforms.** `apache httpd 2.4.49 on windows`, `openssl 3.0.2 on ubuntu 22.04`,
  `os:"ubuntu 22.04"`, and the bracket of a `Server:` header (`Apache/2.4.41 (Ubuntu)`).
  A record that applies only on a named platform stops being `COND`; a record for another
  platform becomes `ELSEWHERE`, set aside and one click away.
- **Searching the NVD without a product.** `kev:1 last:30d`, `cwe:502 kev:1`,
  `"path traversal" last:14d`. The keyword, one CWE, the KEV flag and a publication window of
  up to 120 days are sent to the NVD; every other filter runs locally.
- **CVSS 4.0.** Every score a record carries is read. The column leads with CVSS 4.0 when the
  record has one and shows the 3.x score under it; Settings can swap them. An opened row lists
  each score with its source and the vector spelled out.
- **Lists of CVEs.** Up to 200 ids in one query, fetched one request each behind the budget,
  cached for 12 hours, shown as they arrive. Pasting a report picks the ids out of it.
- **Sharing.** A Share menu (link to the view, link to the rows as a fixed list of CVEs,
  Markdown link, a short text summary, the system share sheet), tick boxes on rows with a
  bar for exactly the ticked ones, and Copy link on every opened row. A list travels as
  `#cve=CVE-2021-44228,CVE-2021-41773`; the reader also accepts bare `2021-44228`.
- `sort=` in links, CSV download, CVSS 4 and 3 columns in the CSV, every score in the JSON.
- Number tiles above the table, a severity strip with its legend, and paging at 200 rows.
- Settings: where the API key is kept, **Memory only**, **Erase all**, which CVSS version
  leads, row density.
- `SECURITY.md`, this changelog, issue and pull request templates, `security.txt`.
- `verify-catalog.js` also checks the platform families against the CPE dictionary
  (`--platforms`). Its first run confirmed all 35 entries and showed that Amazon Linux is also
  filed as `amazon_linux`, which the Linux family now includes.
- A README section on versions: which parts are an interface (link parameters, verdict
  names, export fields, filter keys) and what 1.0 is waiting for.

### Changed

- The tagline. It was "It scans nothing. It asks."; it is now "Free CVE data, fetched live in
  your tab."
- The button in the box says **Look up**, since nothing is scanned. The repository is
  `offensiveadhd/scan0`, matching the site's address; the old address redirects.
- The whole view: a hero on the empty page, a diagram of where the data goes, a syntax sheet
  behind the `</>` button in the box, a redrawn table, detail row and settings drawer.
- The first-visit tour has fourteen steps and no longer starts by itself on a shared link.
- Typing a list of CVE ids waits for Enter, since each id is a request.

### Security

- The Content Security Policy lost `'unsafe-inline'`. Inline blocks are allowed by hash
  (`scripts/csp.js`), style attributes are gone from the page and from the HTML it builds,
  and `default-src` is `'none'`.
- The fonts are served from this origin. The page makes no third-party request any more
  (it used to load Google Fonts).
- Reference URLs from the NVD become links only when they are plain `http(s)`.
- Records are type-checked before use; a record whose id is not a CVE id is dropped.
- The API key moved out of the settings object, defaults to this tab only, and is validated
  before it is stored. Requests send no cookies and no referrer.
- A link waits for a click when it asks for more than five uncached CVEs, a product with no
  version, Thorough mode, or more than about ten requests. A link's mode is never stored.
- Inside a frame the page runs nothing, keeps nothing and erases nothing.
- `slim()` checks the whole record tree; a record that cannot be read is left out and counted
  where it used to take the table down. CPE wildcards use a linear matcher.
- CSV cells that a spreadsheet would read as a formula are defused; Markdown cells are escaped.
- An independent review of this release found nine issues, none of them script execution;
  each is fixed, with a vector in `test-engine.js` where the engine was involved.
- CI: actions pinned by commit, `contents: read`, the CSP check added.

## 0.2.1 · 2026-11-28

- OpenSSL patch letters `u` and `p` are asked for as typed, and found.
- Comparator: two-letter OpenSSL suffixes, pre-releases past trailing zeros.
- Links from other tools: `?q=`, `?cve=`, `?cpe=`, `?product=&version=`.

## 0.2.0 · 2026-10-30

- Phone cards, keyboard rows, recent searches, EPSS filter, severity strip.
- Head metadata, JSON-LD, a Content Security Policy, robots, sitemap, llms.txt, 404, icons.
- EPSS is truncated, never rounded up to 1.000.

## 0.1.0 · 2026-09-08

- The scanner: parse, resolve against the catalog or the CPE dictionary, ask the NVD,
  re-check every configuration locally, score with EPSS, flag KEV, show the working.
