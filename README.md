<p align="center">
  <img src="docs/media/banner.svg" width="100%" alt="SCAN 0.0, Offensive ADHD lab: passive vulnerability scanner. Free CVE data, fetched live in your tab. The query apache httpd 2.4.49 goes from the browser to services.nvd.nist.gov and api.first.org, to the official second-opinion sources when a row is opened, and nowhere else; the host itself is never contacted. The first five rows of a real session come back sorted by EPSS: CVE-2021-41773 and CVE-2021-42013 EXACT, 9.8, EPSS 0.999, in KEV; CVE-2021-44790, CVE-2021-44224 and CVE-2024-38475 RANGE. 90 records, 85 provable, 5 need eyes, 3 in KEV.">
</p>

<p align="center">
  <a href="https://scan0.offensiveadhd.com"><img src="https://img.shields.io/website?url=https%3A%2F%2Fscan0.offensiveadhd.com&label=scan0.offensiveadhd.com&up_message=live&up_color=B8FF3C&down_color=E5484D" alt="scan0.offensiveadhd.com: live"></a>
  <a href="https://github.com/offensiveadhd/scan0/actions/workflows/check.yml"><img src="https://github.com/offensiveadhd/scan0/actions/workflows/check.yml/badge.svg" alt="check"></a>
  <img src="https://img.shields.io/badge/runs%20in-your%20browser-FF6B1A" alt="runs in your browser">
  <img src="https://img.shields.io/badge/talks%20to-NVD%20%C2%B7%20FIRST%2C%20nothing%20else-a66bff" alt="talks to the NVD and FIRST, nothing else">
  <img src="https://img.shields.io/badge/CSP-hash%20only%2C%20no%20unsafe--inline-3776ab" alt="Content Security Policy: hashes only, no unsafe-inline">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-B8FF3C" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="#see-it-run">See it run</a> ·
  <a href="#what-you-can-type">What you can type</a> ·
  <a href="#the-query-syntax">Query syntax</a> ·
  <a href="#how-it-decides">How it decides</a> ·
  <a href="#sharing-and-links">Sharing</a> ·
  <a href="#export">Export</a> ·
  <a href="#versions-and-what-stays-put">Versions</a> ·
  <a href="#security-and-privacy">Security</a> ·
  <a href="#run-it">Run it</a> ·
  <a href="#limits-honestly">Limits</a> ·
  <a href="CONTRIBUTING.md">CONTRIBUTING</a>
</p>

**Passive vulnerability scanner. Free CVE data, fetched live in your tab.**

Type what is running. Your browser asks the NVD what is filed against that exact version,
re-checks every configuration itself, shows CVSS 4.0 beside 3.x, scores the hits with EPSS,
flags what CISA says is being exploited, and shows the working. Open a row and the official
second opinions arrive: CISA's own assessment and the issuing CNA's record from the CVE
Program, the fixes Red Hat, Ubuntu, Amazon Linux and AlmaLinux shipped, and GitHub's advisory
with the first fixed version. Every request goes from your browser to a public, free, keyless
API of the body that issued the data, so the page needs no backend, stores nothing about you
and never contacts the host you are looking at. The programs that refuse a browser (ENISA,
the national CERTs, Microsoft, Debian and more) are read each night by a collector into an
index the page also shows, clearly marked; **Live only** switches that off.

The whole thing is static files: one HTML page, one data file, six font files. It needs no
build, no account and no tracking. Use it at
**[scan0.offensiveadhd.com](https://scan0.offensiveadhd.com)**. Part of the
[Offensive ADHD](https://offensiveadhd.com) lab.

## See it run

<p align="center">
  <a href="docs/demo/session.md"><img src="docs/media/session.svg" width="800" alt="A real session with SCAN 0.0 in a browser, against the live NVD and FIRST APIs, in four screens. One: apache httpd 2.4.49 on windows resolves to cpe:2.3:a:apache:http_server:2.4.49 from the catalog, with the platform Windows; 90 records, 88 provable, 2 need eyes, 3 in KEV; sorted by EPSS, CVE-2021-41773 and CVE-2021-42013 EXACT at 0.999 on top. Two: CVE-2021-41773 opened, EXACT because the criteria names 2.4.49, with the CNA's affected statement, exploit-tagged references, its CVSS 3.1 and 2.0 scores with each vector spelled out, and the CISA KEV entry. Three: a whole Server header, Apache/2.4.41 (Ubuntu) PHP/7.4.3, becomes two targets on Ubuntu; 141 records, 126 provable, 6 set aside as on another platform. Four: kev:1 last:30d has:cvss4 sort:epss searches the NVD itself: 31 records in KEV from the last 30 days, the 8 that carry a CVSS 4.0 score shown with their 3.1 score under it."></a>
</p>

One real session in headless Chrome against the live site and the live APIs, recorded on
2026-12-01 from a fresh profile: no cache, an empty NVD budget, the default settings. The page
was v0.3.0, and the screenshots are the browser's own, with nothing redrawn. Select
the picture for the [transcript](docs/demo/session.md), which has the rows as the page's JSON
export gave them. The recorder and the renderer are in [docs/demo](docs/demo).

Four things the run shows. `apache httpd 2.4.49 on windows` brings back 90 records and the
page says which 88 it can prove; without `on windows` three of those are `COND`, because the
records apply only on Windows and nobody had said so. Opening a row shows *why*: the criteria
that matched, with its bound, next to what the CNA itself says is affected, and every CVSS
score with its vector. A `Server:` header pasted whole becomes one target per product and
takes the platform from its bracket, which sets 6 of 141 rows aside as belonging to another
platform. And `kev:1 last:30d has:cvss4` has no product at all: it asks the NVD for the
month's exploited CVEs and keeps the ones scored in CVSS 4.0.

## How it works

<p align="center">
  <img src="docs/media/how-it-works.svg" width="100%" alt="Everything runs in your browser tab, one HTML file plus catalog.js. Parse splits what you typed into product, version and update. Resolve maps it through catalog.js, about 250 products and zero requests, or ranks the NVD CPE dictionary, and snaps the version to the dictionary's spelling. Ask queries the NVD with cpeName and isVulnerable, 5 requests per 30 seconds or 50 with a key, queued and cached in IndexedDB. Re-check evaluates every configuration of every record locally with a documented comparator and NISTIR 7696 tri-state matching. Verdicts: EXACT, RANGE and ANY provable; COND, MAYBE and UNANALYSED need eyes; NVD and LOCAL mark a disagreement; PLATFORM hidden behind a toggle; labelled, never deleted. Score adds EPSS from FIRST, KEV and CVSS from the NVD record. Show the working: a sortable table, the match, references, the official second opinions for an opened row (CISA, Red Hat, Ubuntu, Amazon Linux, AlmaLinux, GitHub) and the nightly index of the programs that refuse a browser, JSON, CSV, Markdown and a link. The page's Content Security Policy allows the listed hosts only; the host you are asking about is never contacted.">
</p>

The page asks the NVD's own matcher first, then evaluates every record it gets back again,
locally, because the NVD answers *yes or no* and this needs *why*. A disagreement between the
two is shown as a row. The Content Security Policy in the page's head allows `connect-src` to
seven hosts and nothing else, so the browser enforces the privacy claim: the NVD and FIRST for
every query, CISA's repository for its KEV catalog once a day, and the CVE Program, Red Hat,
Amazon Linux, GitHub and the repositories of Canonical and AlmaLinux for the second opinions
of a CVE you open.

<details>
<summary>The same pipeline, function by function</summary>

```mermaid
flowchart TD
    you["you type: name version · Server: header · CVE ids · cpe:2.3 · on windows · cvss>=7 kev:1"] --> ops["parseInput · splitOps<br/>platform, filters, sort and CPE fields lifted out of the text"]
    ops --> parse["parseQuery · splitVersion<br/>product, version, update; several products split on ; , or per Server: token"]
    ops --> search["searchParams<br/>filters with no product: keyword, CWE, KEV, a window of up to 120 days"]
    parse --> alias["resolveAlias<br/>catalog.js: 253 products → 292 NVD vendor:product pairs, zero requests"]
    parse --> dict["rankProducts<br/>NVD CPE dictionary: exact name, Jaro–Winkler, trigram Dice, popularity"]
    alias & dict --> snap["snapVersion<br/>the dictionary's spelling of version + update; green chip if it exists"]
    snap --> ask["cveSearch<br/>cpeName + isVulnerable (Fast) · virtualMatchString + delta sync (Thorough)<br/>keywordSearch for recent unanalysed records"]
    search --> ask
    bucket["bucket<br/>5 or 50 requests per rolling 30 s, persisted · 403/429/503 back off"] --- ask
    ask --> cache["DB<br/>IndexedDB: CPE 7 d · CVE 12 h · EPSS 24 h · whole-product pulls by lastModified"]
    cache --> eval["slim · evalCve · evalNode · matchCriteria · vcmp<br/>each record type-checked, then every configuration, locally, tri-state"]
    plat["resolvePlatform<br/>on windows · os: · the bracket of a Server: header"] --> eval
    eval --> verdict["EXACT · RANGE · ANY · COND · MAYBE · PLATFORM · ELSEWHERE · NVD · LOCAL · UNANALYSED"]
    verdict --> score["metricsAll: CVSS 4.0, 3.1, 3.0, 2.0 · EPSS from api.first.org, 100 ids per request · KEV from the NVD record"]
    score --> table["rowMatch · renderRows · exportObj<br/>filter, sort, open a row · JSON · CSV · Markdown · share"]
    score --> kevx["kevCatalog · slimKev<br/>CISA's own KEV catalog, once a day: ransomware use"]
    table --> gov["cveorgFor · slimCveRecord<br/>an opened row: the CNA's own record and CISA's SSVC assessment, from the CVE Program"]
    table --> rh["redhatFor · slimRedHat<br/>an opened row: Red Hat's severity, fixed releases and their advisories"]
    table --> distro["ubuntuFor · amazonFor · slimOsv · slimAmazon<br/>an opened row: Ubuntu and Amazon Linux, per release, the version that fixes it"]
    rh --> alma["almaIds · almaFor<br/>Red Hat's advisory numbers say which AlmaLinux advisory files to read"]
    table --> gh["ghsaForCve · slimAdvisory<br/>an opened row: GitHub's advisory, the packages, the first fixed version<br/>one request per CVE, 60 an hour, no token, cached 24 h"]
    ghid["ghsaToCves<br/>a GHSA id in the box: GitHub says which CVE it is"] --> ask
    link["linkParams · linkHash<br/>?q= ?cve= ?cpe= ?product=&version= → #q=… or #cve=…"] --> ops
```

</details>

## What you can type

| Input | What happens |
|---|---|
| `apache httpd 2.4.49` | name + version. The catalog maps *httpd* to `a:apache:http_server`. |
| `nginx/1.18.0` | name/version, the way a `Server:` header spells it. nginx has been filed under three vendors; all three are asked. |
| `Server: Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f` | a whole header. Each `name/version` pair becomes a target, and the bracket is read as the platform. |
| `php 7.4.0 alpha1`, `php 7.4.0alpha1`, `jdk 1.8.0 update 5`, `windows 7 sp1`, `openssh 9.3p1` | the update field, in the spellings people use. Snapped to the dictionary's spelling (`update_5`, `alpha1`, `p1`) when the entry exists. |
| `windows 10 1809` | a product family. Asks both `windows_10` version `1809` and the `windows_10_1809` product. |
| `openssl 1.0.2k`, `apache 2.4.49-r1`, `thing 4.av4` | odd versions are kept whole, with alternatives tried against the dictionary. |
| `nginx 1.18.0; openssl 1.1.1k` | several products, separated by `;` or `,`. |
| `CVE-2021-44228 CVE-2021-41773 …` | direct lookup of up to 200 ids. Paste a report and the ids are picked out of it. |
| `GHSA-jfh8-c2jp-5v3q` | a GitHub advisory id, alone or in a list with CVE ids, up to 10. GitHub says which CVE it is and the NVD does the rest. An advisory with no CVE id (most malware advisories) gets a link to GitHub and no row. |
| `cpe:2.3:a:atlassian:confluence_server:7.13.0:*:*:*:*:*:*:*` | a CPE, verbatim. |
| `apache:http_server:2.4.49`, `vendor:apache product:http_server version:2.4.49` | the CPE fields, as shorthand or by name. |
| `apache httpd 2.4.49 on windows` | the same product, on a named platform. See below. |
| `nginx 1.18.0 cvss>=7 kev:1 sort:epss` | filters and an order, typed with the query. |
| `kev:1 last:30d`, `cwe:502 kev:1`, `"path traversal" last:14d` | filters with no product search the NVD itself. |

Results appear as you type; a list of CVE ids or a GHSA id waits for Enter, since each id is a
request.
`/` focuses the box and `?` opens the syntax sheet, where every example is a button.

## The query syntax

### A platform

Many NVD records apply only when the product runs on something: *vulnerable in httpd, when
running on Windows*. Without a platform those rows are `COND`. Name one and they are settled:

| You type | Means |
|---|---|
| `on windows`, `on linux`, `on macos`, `on android`, `on ios`, `on bsd`, `on unix` | a family. Linux covers the kernel entry and the distributions the NVD files. |
| `on ubuntu 22.04`, `on windows 10 1809`, `on windows server 2019`, `on debian` | one member, with its release when you give it. A member also answers to the family's generic entry, so *running on `linux_kernel`* holds on Ubuntu. |
| `os:linux`, `os:"ubuntu 22.04"` | the same, as a filter-style token. |
| `on windows or linux` | either. |
| `Server: Apache/2.4.41 (Ubuntu)` | the bracket of a header: `(Ubuntu)`, `(Debian)`, `(Win64)`, `(Unix)`. |

A record whose platform matches gets its normal verdict, and the opened row says which
criterion matched. A record that names only other operating systems becomes `ELSEWHERE`:
set aside with `PLATFORM`, counted in the summary, and one click on its button away. Hardware
requirements stay `COND`, because an operating system says nothing about the board under it.
The platform families live in [`catalog.js`](catalog.js) (`platforms`).

### Filters

They work on any result, and they travel in the link because they are part of the query.

| Filter | Means |
|---|---|
| `cvss>=7`, `cvss<4`, `cvss:7..8.9`, `cvss:9` | the leading CVSS score. A bare `:` means *at least*. |
| `epss>=10%`, `epss>0.5` | EPSS, as a percentage or a probability. |
| `sev:critical,high`, `sev>=high` | severity names. |
| `kev:1`, `kev:0`, `is:kev` | in CISA KEV, or absent from it. |
| `cwe:79`, `cwe:79,89` | weakness. |
| `year:2021`, `year:2021..2023`, `year>=2024` | the year in the CVE id. |
| `published:2024-06`, `published>=2024-06`, `after:2024-01-15`, `before:2025`, `last:30d`, `last:2w` | publication date. `modified:` takes the same forms. |
| `has:exploit`, `has:patch`, `has:advisory`, `has:cvss4`, `has:cvss3`, `has:epss`, `has:cpe`, `has:ransomware` | what the record carries. `exploit` and `patch` are the NVD's reference tags; `ransomware` is CISA's catalog saying ransomware campaigns use the bug. |
| `av:network`, `pr:none`, `ui:none`, `ac:low` | parts of the leading vector. `av:network pr:none ui:none` is reachable remotely with no login and no click. |
| `verdict:exact,range` | by verdict, overriding the set-aside toggles. |
| `kw:overflow`, `"path traversal"`, `ref:github.com` | a word or phrase in the description, a host in the references. |
| `sort:epss`, `sort:cvss`, `sort:newest`, `sort:oldest`, `sort:id`, `top:20` | order and a cut-off. |
| `-kev:1`, `-cwe:79`, `-kw:wordpress` | a minus inverts any filter. |

A token that looks like a filter and is not one (`cvss>=banana`) is shown as *ignored* in the
readout under the box. The menus above the table (minimum severity, minimum EPSS, KEV only,
free text) still exist and combine with these.

### Searching the NVD

Filters with no product are a search of the NVD itself. The NVD can narrow by a keyword
(`kw:` or a quoted phrase), one CWE, the KEV flag, and a publication window of up to 120 days;
at least one of those is required, and every other filter then runs locally on what comes back.

```text
kev:1 last:30d                       exploited in the wild, published this month
cwe:502 kev:1 sort:epss              deserialisation bugs in KEV, most likely first
"path traversal" last:14d cvss>=7    a phrase, a window, a floor
published:2026-10 cwe:79 has:cvss4   one month of XSS with a CVSS 4.0 score
```

Search hits and CVE ids have no target to match, so their verdict is `LOOKUP`. Add a platform
(`CVE-2021-41773 CVE-2021-34527 on linux`) and the ones for other platforms move to `ELSEWHERE`.

## How it decides

The NVD's own CPE matcher is asked first (`cpeName` + `isVulnerable`). Then every returned
record's `configurations` tree is evaluated again locally, because the NVD's matcher answers
*yes or no* and this needs *why*:

| Verdict | Meaning |
|---|---|
| `EXACT` | A vulnerable criteria names this exact version (`…:2.4.49:*`). |
| `RANGE` | Inside a `versionStart…`/`versionEnd…` range the comparator can prove. |
| `ANY` | The vulnerable criteria is `*`, every version. Often true. Sometimes lazy. |
| `COND` | The version matches, but the configuration is an `AND` with a platform node you did not specify: *"vulnerable when running on Windows"*. The platforms are listed. Name yours with `on …` to settle it. |
| `MAYBE` | The comparator will not guess: the version contains a word it cannot order (`4.av4` against `< 4.1`), or the record wants an update you did not give (`7.4.0:alpha1` when you typed `7.4.0`), or a pre-release sits on a range boundary and the answer depends on whether `7.4.0 alpha1` counts as `7.4.0`. The reason is shown. |
| `PLATFORM` | The product appears only as `vulnerable: false`, the thing the real bug runs on. This is where most CPE-based false positives come from. Hidden by default; a toggle shows them. |
| `ELSEWHERE` | The version matches, and the configuration requires an operating system other than the one you named. Hidden by default; a toggle shows them. |
| `NVD` | The NVD's matcher returned the record and the local evaluation found no configuration that fits. Kept and flagged, so a comparator disagreement can never hide a finding. |
| `LOCAL` | Thorough mode only: found by matching every record locally; the NVD's matcher did not return it. |
| `UNANALYSED` | Published in the last 120 days, mentions the product by name next to a version in the same major, but carries no CPE data yet (`Received`, `Awaiting Analysis`, `Deferred`). Invisible to every CPE matcher including the NVD's own. Found by an exact-phrase keyword search, capped at 60. |
| `LOOKUP` | A CVE id or a search hit. There is no target, so there is nothing to match. |

Above the table sit the numbers (records, provable, need eyes, in KEV, top EPSS, worst CVSS)
and the severity mix as one strip. Sort by any column. Expand a row for the matching criteria
with its range, the platform requirements, what the CNA itself says is affected, every CVSS
score, the KEV entry, the top references (exploit and patch tags kept), and links out.
The keyboard works too: `j` / `k` move between rows, `Enter` opens one, `x` ticks it, `Esc`
closes it, `/` goes back to the box. On a phone each row is a card. The table draws 200 rows
at a time.

### CVSS 4.0 and 3.x

Every score on the record is read: `cvssMetricV40`, `V31`, `V30`, `V2`, the NVD's own
(Primary) before a CNA's inside each version. The column leads with CVSS 4.0 when the record
has one and prints the 3.x score under it; Settings ▸ Display swaps the order. Sorting and the
`cvss` and `sev` filters use the leading score. An opened row lists each score with its source
and the vector spelled out (`AV:N` → *Attack vector: Network*), with the parts that make a bug
remotely reachable picked out. `has:cvss4` finds the records that carry a 4.0 score, which
today are mostly the ones a CNA scored.

### Official second opinions

The verdict comes from the NVD. An opened row then asks the bodies that speak with authority
about that CVE, each for itself, and shows what each says under its own name. Government
sources come first:

| Source | Who it is | What the row shows |
|---|---|---|
| **CISA**, through the CVE Program record | the US cybersecurity agency; its Vulnrichment sits in the record at `cveawg.mitre.org` | the SSVC decision points: is it being exploited (`none`, `poc`, `active`), can exploitation be automated, is the impact partial or total; CISA's own CVSS |
| **The CNA**, in the same record | the authority that assigned the id, usually the vendor | the affected products and versions in its own words, where it says the bug stops, and the pages it points to: its own site first, marked as such. That is how Cisco, Intel, NVIDIA, Huawei, Atlassian or Israel's INCD speak for the CVEs they issue, although none of them offers a feed a collector may read |
| **CISA's KEV catalog** | CISA's own file, from its repository | whether ransomware campaigns are known to use the bug: `RW` beside `KEV` in the table, and `has:ransomware` as a filter |
| **Red Hat** | the vendor, about its own products | its severity word, every release that carries a fix with its `RHSA` advisory, and what is still open |
| **Ubuntu** | Canonical, from its own repository | Ubuntu's priority, the USN notices, and per release the package version that fixes it, or that no fix is out |
| **Amazon Linux** | AWS, about its own packages | per platform (`amzn2`, `amzn2023`): fixed or not, and the `ALAS` advisory |
| **AlmaLinux** | the AlmaLinux project, from its own repository | its `ALSA` advisories and fixed package versions. AlmaLinux has no lookup by CVE; its advisories carry Red Hat's numbers, so Red Hat's answer says which files to read |
| **GitHub Advisory Database** | the advisory source behind npm, NuGet, pip, Go, Maven and RubyGems audits | the packages and the first fixed version; see below |

None of them changes a verdict. They are read once when the row is opened and kept for a day;
the KEV catalog is one file, read once a day and only when a result has a KEV entry. Each has
its own switch in Settings ▸ Sources. The **EUVD** button on an opened row opens ENISA's
entry for the CVE: ENISA's API refuses requests from other websites, so the page cannot ask
it live. What EUVD says reaches the row through [the index](#the-index-and-live-only).

### The GitHub advisory

The NVD says which versions are vulnerable. It rarely says which one fixes it, and it names
products, where a dependency file names packages. GitHub's Advisory Database has both, so an
opened row asks `api.github.com` for the advisory filed under that CVE id and shows:

- the GHSA id, linked, and whether GitHub **reviewed** it or only mirrors the NVD record
  (**unreviewed**), or filed it as **malware**;
- GitHub's own severity and CVSS score, which can differ from the NVD's;
- each affected package with its ecosystem (`maven`, `npm`, `pip`, `go`, …), the vulnerable
  range and the **first fixed version**.

It is a second opinion beside the verdict and never changes one: the verdict is still the
NVD's configuration against the version you typed. GitHub files packages, so an advisory for
nginx or the Linux kernel usually lists none. The row is asked once, when it is opened, and
the answer is kept for a day. Settings ▸ Sources switches it off.

### Modes

- **Fast** (default): one NVD request per target for the CVEs, one for the dictionary entries of
  that version, one for the unanalysed pass. Then EPSS in batches of 100.
- **Thorough**: pulls every CVE the NVD files under the product (`virtualMatchString`, 2,000
  per page), caches it in IndexedDB, refreshes it later by `lastModStartDate` (the NVD's own
  recommended delta sync; a cache older than 120 days is re-pulled), matches every record
  locally, and if the budget allows also asks the NVD's matcher and diffs the two. Rows in one
  set but not the other carry `NVD` or `LOCAL`. That diff is the false-positive / false-negative
  report, on the table, per version.

### The version comparator

`vcmp(a, b)` returns `{cmp, certain}`. Tokenise on `. - _ + ~` and at digit/letter boundaries
(rpmvercmp's idea), then compare token by token:

- numbers numerically, as strings, so `10.0.17763.1234` and `20240101` cost nothing;
- a missing trailing token is `0` (`2.4 == 2.4.0`), unless the longer side continues with a
  pre-release word, which sorts it *below* (`1.0-rc1 < 1.0`), or a post-release word, which
  sorts it above (`1.0-sp1 > 1.0`);
- words are ranked by `catalog.qualifiers`: `dev < snapshot < pre < alpha/a < beta/b <
  milestone/m < rc/cr < release/final/ga/esr (= 0) < build < p/patch/r < sp < update/u`;
- one or two letters glued to digits with nothing after them are a **patch letter**, ordered
  as text (`1.0.2k > 1.0.2j > 1.0.2`, `1.1.1z < 1.1.1za < 1.1.1zb`); a letter glued to digits
  *with* digits after it is a qualifier (`1.0a1` is alpha 1). This is the OpenSSL-versus-NCSA
  rule and it is decided by position, with no list behind it;
- a number beats a word (`1.0.1 > 1.0.rc1`);
- anything resting on a word the catalog does not know (`4.av4` against `4.1`) returns
  `certain: false`, and the caller turns that into `MAYBE` rather than a guess. `4.av4`
  against `4.av3` is still ordered, `4.av4` against `4.av4` is still equal.

Updates are compared after normalisation: `sp1` = `SP-1` = `Service Pack 1`; `u5` = `update_5`
= `Update 5`; `a1` = `alpha1`. For ranges, a pre-release update is folded into the version
(`7.4.0-alpha1`) and the range is tested both with and without it; when the two readings
disagree, the verdict is `MAYBE` with the disagreement spelled out. The NVD quietly picks one.

CPE strings follow NISTIR 7695 (formatted-string binding, `\`-escaping, `*` = ANY, `-` = NA)
and matching follows NISTIR 7696, tri-state: a criteria `*` matches anything, and a specific
criteria value against a target you did not specify is *unknown*. `edition`, `target_sw` and
friends never fail a match on their own; they are noted.

### Product resolution

1. **The catalog** ([`catalog.js`](catalog.js)): 253 products in the spellings people type,
   mapped to every `vendor:product` the NVD has used for them (292 pairs;
   `verify-catalog.js` asks the dictionary about each one). `httpd` → `apache:http_server`;
   `nginx` → `f5:nginx`, `nginx:nginx`, `igor_sysoev:nginx`. Zero requests.
2. **The CPE dictionary** (`/cpes/2.0?keywordSearch=`) for anything else. Every returned entry
   is grouped by `part:vendor:product` and ranked: exact name match, token containment,
   Jaro–Winkler on the product name, trigram Dice on the title, a small popularity prior
   (`log10` of the number of dictionary entries), a penalty when every entry is deprecated.
   The top candidates are chips; click another to re-run against it.
3. **Snap**: the typed version is looked up in the dictionary (`cpeMatchString`) and the exact
   dictionary spelling of version + update is used for the request, so `u5` asks for
   `update_5`. The NVD matches that field exactly, so `7.4.0 alpha1` is looked up as `7.4.0`
   (to see every update spelling) and `1.1.1u` as itself. Green chip = the version exists in
   the dictionary. Orange = it does not, and only ranges can catch it.

## Sharing and links

A result is a link. The page keeps the query, the mode, the filters and the sort in the URL
hash as you work, so the address bar is always shareable, and back and forward work.

**Share**, above the table, gives five things:

- **the link to this view**: the query and the filters, re-run by whoever opens it;
- **a link to these CVEs**: the rows on screen as a fixed list of ids, which opens the same
  for everyone whatever the NVD says about the product tomorrow;
- **a Markdown link**, for an issue or a wiki;
- **a short summary**: the counts, the top five rows and the link, as plain text for chat;
- **the system share sheet**, where the browser has one.

Tick rows (the boxes on the left, or `x`) and a bar offers the same for exactly those rows:
a link, the ids, a Markdown table, or *Open as a list*. An opened row has its own **Copy link**.

### Link parameters

Another tool can open a result with GET parameters. The page reads them, runs the query, then
moves them into the hash.

| Parameter | Means |
|---|---|
| `q` | the query, exactly as you would type it, filters included: `#q=apache%20httpd%202.4.49%20on%20windows` |
| `cve` | CVE ids, comma or space separated, up to 200. Full or bare: `#cve=CVE-2021-44228,2021-41773` |
| `cpe` | a CPE 2.3 string: `?cpe=cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*` |
| `product`, `version` | `?product=apache%20httpd&version=2.4.49` |
| `mode` | `thorough` for Thorough mode |
| `kev` | `1`: KEV only |
| `sev` | minimum CVSS, `0` to `10`: `?sev=7` |
| `epss` | minimum EPSS score, `0` to `1`: `?epss=0.1` |
| `filter` | the free-text row filter: `?filter=CWE-79` |
| `sort` | a column, with a minus for descending: `sort=-epss`, `sort=published` |

`q` wins over `cve`, `cpe` and `product`; the hash wins over the query string. A malformed value
reads as its default. The query string reaches the host that serves the page (GitHub Pages logs
it, like any URL), while the hash stays in the browser, so prefer `#q=…` for anything you
would keep out of a search engine. A link that asks for more than five CVEs this browser has
not cached, for a product with no version, for Thorough mode, or for more than about ten
requests shows what it would cost and waits for a click, so opening someone's link never
spends your NVD budget by surprise. The mode a link asks for lasts for that link only.

Installed as an app (the browser's *Install* entry), SCAN 0.0 also appears in the system
share sheet: text shared to it has its CVE ids picked out. That hand-over is a `?share=`
request, so the shared text reaches the web host like any query string.

## The budget

The NVD allows 5 requests in a rolling 30-second window without a key, 50 with one. The
meter in the header shows the window; requests queue behind it instead of failing, and `403`
/ `429` / `503` back off and retry. Timestamps persist across reloads because the limit is
per IP, whatever the tab. A key from
[nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key)
goes in Settings and is sent only to `services.nvd.nist.gov` as the `apiKey` header. It is
kept for this tab by default (`sessionStorage`) or for this browser if you choose
(`localStorage`).

A list of 200 CVEs is 200 requests: about twenty minutes without a key, two with one. The rows
arrive as they are fetched and stay cached for 12 hours.

GitHub has a budget of its own: 60 requests an hour per address without a token, and the page
sends none. That is why GitHub is asked one CVE at a time, when a row is opened, and never for
a whole table. When the hour is spent the row says when GitHub answers again, and everything
from the NVD keeps working.

The CVE Program allows thousands of requests a minute and Red Hat publishes no limit, so
neither has a meter.

Caches (IndexedDB): CPE lookups 7 days, CVE answers 12 hours, EPSS, the KEV catalog and the
second opinions of opened rows a day, whole-product pulls by last-modified. Settings shows the count and clears it.

## The index, and Live only

Some official programs answer a browser. Many do not: ENISA's EUVD, the BSI, CERT-FR, NCSC-NL,
CERT/CC, Microsoft, Debian, Alpine, Arch and others refuse requests that come from another
website, so no page can ask them. For those there is a collector. It reads 68 programs.

`scripts/collect.js` reads each program's own feed, at the program's own address, and writes an
index keyed by CVE id. No aggregator is asked. Every entry names the program that said it and
links to that program's own page. A scheduled GitHub Action runs the collector each night and
publishes the result as this repository's `data` branch: static files, one commit, replaced
every run. An opened row reads one small file from it (a hundred CVE ids to a file) and shows
what it holds under **Official index**, grouped by program, governments first.

| Kind | Programs | What the index holds |
|---|---|---|
| Governments and national CERTs | EUVD (ENISA), CISA (ICS advisories and vulnerability advisories), NCSC-NL, BSI, CERT-FR, CERT/CC, CERT-EU, Canada's Cyber Centre, INCIBE-CERT, JVN iPedia (IPA and JPCERT/CC), JPCERT/CC, HKCERT, GovCERT.HK | the advisory id, title, date and severity; for EUVD, ENISA's score and since when it is exploited |
| Vendors | Microsoft, Apple, Android, Palo Alto Networks, Fortinet, Oracle, Siemens, ABB, SICK, Schneider Electric, Open-Xchange, Nozomi, KUNBUS, Stackable, Intevation, Innomic, AWS, Google Cloud (GKE), Chainguard, Bitnami, BellSoft, CleanStart, TuxCare, Docker Hardened Images, Echo, Root | the advisory, its severity, and the build, patch or package version that fixes it where the vendor says |
| Distributions | Debian, SUSE and openSUSE, Rocky Linux, Oracle Linux, Azure Linux, Alpine, Arch, Wolfi, openEuler, Mageia, Photon OS, Gentoo, FreeBSD, MinimOS | per release or package, the version that fixes it |
| Projects and registries | Go, curl, Kubernetes, Xen, Node.js, Python (PSF), RustSec, Packagist, Drupal, Jenkins, Haskell, Julia, OCaml, Erlang | the project's own advisory and fixed version |

`node scripts/collect.js --list` names all 68 with their addresses.

**No aggregator, and that includes OSV.dev.** Several programs publish their own records in
the OSV file format; the collector reads those files from the program's own address and never
from `osv.dev`, its API, or the copies it keeps. `check.js` fails the build if an OSV.dev
address appears in the page, the catalog or the collector.

For the national CERTs and vendors that publish only an RSS feed, the collector also reads the
page each item links to and picks the CVE ids out of it. That finds what the advisory covers,
and it can also pick up an id the page merely mentions.

**What it costs, said plainly.** The index is prebuilt, so it is up to a day old and it is
this project's reading of those feeds, where everything else on the page is the issuer
answering your browser directly. The row says so: the index block carries its build date and
is never mixed with the live answers. Some sources are read whole on every run; others
(EUVD, the national CERTs, Microsoft) are read from a look-back window and grow run by run, so
their older history fills in over time. `meta.json` on the data branch lists each source, when
it was last read, whether that worked, and how many documents it could not read that night;
those are asked for again on the next run. If a source fails, what it gave before stays.

**Live only.** Settings ▸ Sources ▸ *Live only* leaves the index alone: API calls to the
issuers and nothing prebuilt. [`/live/`](https://scan0.offensiveadhd.com/live/) opens the page
that way, and `live=1` in a link does the same for that link. Without a published index the
page behaves as Live only and says so.

**Your own copy.** The page has no server either way. A clone served from your machine reads
the published index like any other source. To build your own:

```bash
node scripts/collect.js --first      # the first run, with longer look-back windows; writes ./data
node scripts/collect.js              # later runs
node scripts/collect.js --every 24   # stay running and repeat every 24 hours
node scripts/collect.js --only euvd,debian   # some sources; --list names them all
```

The collector needs Node 20 and nothing else, with two exceptions: Oracle publishes its feed as
bzip2 only and FreeBSD as xz only, so those two readers call the `bzip2` and `xz` commands.
Without them those two sources fail and the rest carry on. `data/state/` remembers which
documents each incremental source has already read.

A page served from `localhost` uses a `./data` folder when one is there. In a fork, enable
Actions, run the **index** workflow once by hand, and point `endpoints.index` in `catalog.js`
at the fork's own `data` branch.

## Export

**Export** opens a panel with the current rows, following the table's filters:

```json
{ "tool": "SCAN 0.0", "query": "apache httpd 2.4.49 on windows", "link": "https://scan0.offensiveadhd.com/#q=…", "mode": "fast",
  "targets": ["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"], "platforms": ["Windows"],
  "results": [ { "id": "CVE-2021-41773", "verdict": "EXACT", "flags": [],
    "matched": [ { "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "vulnerable": true, "range": ["= 2.4.49"] } ],
    "runningOn": [], "cvss": { "version": "3.1", "score": 9.8, "severity": "CRITICAL", "vector": "…" },
    "scores": [ { "version": "3.1", "score": 9.8, "severity": "CRITICAL", "vector": "…", "source": "nvd@nist.gov", "primary": true } ],
    "epss": { "score": 0.9999, "percentile": 0.9999, "date": "2026-12-01" },
    "kev": { "added": "2021-11-03", "due": "2021-11-17", "name": "…" },
    "published": "2021-10-05", "cwe": ["CWE-22"], "description": "…", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
    "ghsa": [ { "id": "GHSA-29h7-gr57-5f8r", "type": "unreviewed", "severity": "HIGH", "score": 7.5, "summary": "…", "withdrawn": null,
      "url": "https://github.com/advisories/GHSA-29h7-gr57-5f8r", "packages": [] } ] } ] }
```

`ghsa` is `null` for a row that was never opened, since GitHub is asked one CVE at a time, and
an empty list when GitHub files nothing under the id. More fields follow the same rule:
`cveProgram` (`cna`, `state`, `references`, `affected`, and `cisa` with `ssvc`, `cvss` and `kevAdded`),
`redhat` (`severity`, `score`, `fixed`, `states`, `statement`, `url`), `ubuntu` (`priority`,
`notices`, `packages`), `amazonLinux` (`severity`, `score`, `packages`) and `almaLinux` (a
list of advisories with `id`, `release`, `summary`, `packages`). `kev` gains
`ransomware` (`true` or `false`) once CISA's catalog has been read. `packages` is empty here because httpd is
not a registry package; for a library each entry reads
`{ "ecosystem": "npm", "name": "lodash", "range": "< 4.17.21", "patched": "4.17.21" }`.

Copy or download the JSON or a CSV (with `cvss4` and `cvss3` columns), or copy Markdown or the
bare CVE ids, for the report you are pretending not to write.

## Versions, and what stays put

The version is `APP_VERSION` in `index.html`, shown in the page footer and listed in
[CHANGELOG.md](CHANGELOG.md). It is 0.x on purpose: the filter syntax and platform matching
are new, and a 1.0 should follow real use.

Other tools and saved links depend on four things, so they are treated as an interface. A
change to any of them is called out in the changelog, and from 1.0 on it will need a major
version:

- **Link parameters**: `q`, `cve`, `cpe`, `product`, `version`, `mode`, `live`, `kev`, `sev`, `epss`,
  `filter`, `sort`, in the hash or the query string. An old link keeps opening the same view.
- **Verdict names**: `EXACT`, `RANGE`, `ANY`, `COND`, `MAYBE`, `PLATFORM`, `ELSEWHERE`, `NVD`,
  `LOCAL`, `UNANALYSED`, `LOOKUP`.
- **The JSON export**: the field names shown under [Export](#export). New fields may appear;
  existing ones keep their name and type.
- **Filter keys**: the keys in the [filter table](#filters). A key may gain values, and a
  query that parses today keeps its meaning.

The layout, the wording, the tour and the cache format carry no such promise.

What 1.0 is waiting for: a few weeks of public use with the wrong-verdict reports settled,
a pass in Firefox and Safari, and the installed-app share sheet tried on a phone.

## Security and privacy

The short version; [SECURITY.md](SECURITY.md) has the threat model and how to report a
vulnerability.

- **Seven hosts, API calls only.** `services.nvd.nist.gov` and `api.first.org` answer every
  query. `cveawg.mitre.org`, `access.redhat.com`, `explore.alas.aws.amazon.com` and
  `api.github.com` hear only the id of a CVE you open (GitHub also a GHSA id you type).
  `raw.githubusercontent.com` serves official files from their owners' repositories: CISA's
  KEV catalog, and Ubuntu's and AlmaLinux's advisories for a CVE you open. All over HTTPS,
  with GET, no cookies, no referrer, no key and no token. Nothing about you or your queries is
  stored anywhere but your own browser. Every source after the first two has a switch.
  The index is read from `raw.githubusercontent.com` too, as static files; reading it tells
  GitHub which hundred-id file you asked for and nothing else. **Live only** skips it. Fonts, icons and scripts come from the page's own origin, so no third party learns that
  you visited.
- **A strict Content Security Policy.** `default-src 'none'`, `connect-src` limited to those
  seven hosts, and no `'unsafe-inline'`: the page's inline blocks are allowed by SHA-256 hash.
  Everything the NVD returns reaches the page through `esc()`, and if an escape were ever
  missed, the policy still refuses to run what got injected. `check.js` fails the build when
  the hashes are stale, when a `style=` attribute or an inline handler appears, or when the
  head loads anything from another origin.
- **Untrusted data stays data.** Records are type-checked before use, a reference becomes a
  link only when it is plain `http(s)`, CSV cells that a spreadsheet would run as a formula
  are defused.
- **What is kept, and where.** Everything stays in your browser: the cache in IndexedDB, the
  last eight queries and the settings in `localStorage`, the API key in `sessionStorage`
  unless you pick `localStorage`. **Memory only** in Settings writes none of it and keeps the
  query out of the address bar, and **Erase all** removes it.
- **Inside a frame it does nothing.** A page cannot forbid framing from a `<meta>` tag, so a
  framed copy runs no query and offers a link to open itself in its own tab.
- **The target is never contacted.** The scanner learns what is running only from what you type.

## Run it

```bash
python -m http.server 8000
# http://localhost:8000
```

Or open `index.html` directly from disk (it loads `catalog.js` and `fonts/` next to it; the
browser logs one warning about the web manifest, which `file://` pages cannot load). The only
external dependencies are those APIs. The fonts (Barlow Condensed, IBM Plex Sans, IBM Plex
Mono, all SIL OFL 1.1) ship in [`fonts/`](fonts) with their licences. Ink (dark) by default;
Paper is the notebook page; System follows the OS and switches with it.

### Deploy

Static, no build step: publish the repository root on an isolated origin, never sharing a
cookie scope with anything else. `.nojekyll` tells GitHub Pages to serve the files as they
are, including `.well-known/security.txt`. A single-file build for attachments, with the
policy hashes recomputed for it:

```bash
node scripts/build-artifact.js index.html out.html --full
```

Next to the page: `robots.txt`, `sitemap.xml`, `llms.txt`, `404.html`, `site.webmanifest`, the
icons and the Open Graph card. `node scripts/build-brand.js` re-renders the images from the mark
with headless Chrome. A Claude artifact's sandbox blocks `fetch()` to third parties, so the
single file is for hosting; the artifact viewer cannot run it.

### Tests

```bash
node scripts/check.js index.html      # the page's contract: ids, tour selectors, CSP hashes, catalog shape, esc()
node scripts/test-engine.js           # 356 vectors against the engine, in Node, offline
node scripts/test-collect.js          # 49 vectors against the collector's readers, offline
node scripts/csp.js                   # rewrite the CSP hashes after editing an inline block
node scripts/verify-catalog.js        # asks the NVD whether every catalog pair and platform entry exists (~35 min unkeyed)
node scripts/verify-catalog.js --platforms   # only the platform families (~4 min)
```

`check.js` validates `catalog.js` (shape, no typed form claimed twice, platform families, no
LinkedIn words), confirms both inline scripts parse, checks that every element id the app
references exists exactly once, that API text only reaches `innerHTML` through `esc()`, that
every tour selector still resolves, the security contract (hashes, no inline style or
handlers, nothing third-party) and the public face (title, description, canonical, Open
Graph, icons). `test-engine.js` runs the engine block against version ordering, CPE parsing
and escaping, tri-state attribute matching, range edges, pre-release ambiguity, whole
configurations recorded from the NVD (the Ragnarok / Apache platform case, CVE-2021-41773,
running-on firmware, negated nodes), platforms, the filter language, every CVSS version, the
query parser, alias resolution, dictionary ranking, snapping, the link reader, GHSA ids,
recorded answers from GitHub, the CVE Program, CISA's catalog, Red Hat, Ubuntu, Amazon Linux
and AlmaLinux, and the functions that refuse bad data. **Every false positive or false negative anyone finds becomes
a line in that file** before it is fixed. GitHub Actions runs `check.js`, `test-engine.js` and
the hash check on every push and pull request.

<details>
<summary>The repository layout</summary>

```
index.html              the page: an engine block (window.SCAN0E, pure functions, no DOM) and an app block
catalog.js              typed product names → NVD vendor:product pairs, platform families, qualifier ranks, endpoints, limits
fonts/                  Barlow Condensed, IBM Plex Sans, IBM Plex Mono (woff2) and their OFL licences
scripts/                check.js · test-engine.js · csp.js · verify-catalog.js · build-artifact.js · build-brand.js
                        collect.js (the index collector) · test-collect.js
live/                   the shortcut to the page with Live only on
.github/workflows/      check.yml (every push) · index.yml (the nightly index, published as the data branch)
docs/media/             the pictures in this README
docs/demo/              the recorded session: record.js, render.js, session.json, session.md, frames/
404.html  llms.txt  robots.txt  sitemap.xml  site.webmanifest  icons  og-1200x630.png  CNAME  .nojekyll  .well-known/security.txt
README.md  CONTRIBUTING.md  SECURITY.md  CHANGELOG.md  LICENSE  .github/
```

</details>

## First-visit tutorial

A fourteen-step spotlight tour runs on the first visit to the bare page; a visitor who arrives
on a shared result is offered it instead. `→`/`Enter` next, `←` back, `Esc` skip. Replay from
the **Tour** button or Settings.

**Maintenance rule, read this before changing the view.** The tour is data: the `TOUR` array
near the bottom of the script, one step per entry with a CSS selector `t`, a heading `h`, copy
`p`, and an optional `before()` hook. Those selectors are the contract between the UI and the
tutorial. Every change to the view must update `TOUR` and bump `TOUR_VERSION`; bumping the
version makes returning users see "The scanner changed since your last visit" with a one-click
replay. `check.js` verifies every tour selector still resolves.

## The catalog

Products live in [`catalog.js`](catalog.js): typed forms → CPE pairs, the platform families,
the qualifier ranks, endpoints and limits, the loading lines, the examples. `index.html` never
needs touching to add a product. After editing, ask the NVD whether every pair exists:

```bash
node scripts/verify-catalog.js            # ~30 min at the public rate limit
NVD_API_KEY=… node scripts/verify-catalog.js
node scripts/verify-catalog.js --only=nginx,redis --gap=15000
```

Rules in [CONTRIBUTING.md](CONTRIBUTING.md).

## Limits, honestly

- The NVD is the source. A CVE with no CPE data is invisible to CPE matching; the unanalysed
  pass is a keyword net with a version check, which is weaker than a matcher. The NVD's
  enrichment backlog since 2024 is real, and it is why that pass exists.
- `ANY` records (`*`, no range) are trusted as written. Sometimes they are wrong.
- The comparator is deterministic and documented, and the data is neither. When they disagree,
  the disagreement is shown as a row.
- EPSS is a probability and KEV is a list. Neither proves exposure.
- The second opinions are what each body published, shown as published. CISA has not assessed
  every CVE, a CNA's version text is free-form, and Red Hat speaks only for Red Hat products.
- The index is a day old at worst and is this project's reading of each feed. A program that
  changes its format breaks its reader until someone fixes it; `meta.json` shows which
  sources were read and when.
- Not in the index: programs with no machine-readable feed, or that refuse automated
  requests or ask for a login. Israel's INCD, Cisco, Intel, NVIDIA, Fedora, Atlassian, Huawei,
  Australia's ACSC and Singapore's SingCERT are in that state today. For the CVEs they issue
  themselves, the CVE Program record in an opened row still carries their own words and links.
- MinimOS publishes about 190,000 records one file each, so it is read 2,500 a night and fills
  in over weeks. Apple publishes pages, not a feed: the CVE ids are picked out of each
  security release page.
- A feed shows the newest items only, so the sources read from a feed (the national CERTs,
  Fortinet, Oracle, AWS, Google Cloud, Jenkins, Gentoo) start from what the feed holds and
  grow from there. Their older advisories are not in the index.
- The incremental sources (EUVD, the national CERTs, Microsoft) start from a look-back window,
  so an old CVE may be missing from them until a wider run fills it in.
- GitHub's advisories cover packages: libraries from a registry. A server product, an
  operating system or firmware usually has an unreviewed advisory with no package and no fixed
  version, and the row says so. Sixty requests an hour means it is asked per opened row.
- A platform filter is as good as the record's platform nodes. Most records name none, and
  those are untouched by `on …`.
- CVSS 4.0 appears when the NVD record carries it, which depends on the CNA.
- The budget is the NVD's. A long list of ids without a key takes minutes.
- It knows what you tell it. A banner can lie, a backport can fix a bug without changing the
  version string, and a distribution's package differs from the upstream release. The answer
  is about the version you typed.

---

Any resemblance to a scanner you paid for is a coincidence, and cheaper.

MIT licensed. See [LICENSE](LICENSE). Fonts under the SIL Open Font License 1.1, see
[`fonts/`](fonts). Not affiliated with NIST, FIRST, CISA, MITRE, Red Hat, Canonical, AWS, AlmaLinux or GitHub,
which they would confirm. Part of
the [Offensive ADHD](https://github.com/offensiveadhd) lab.
