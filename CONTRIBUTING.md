# Contributing

Three kinds of change: products, matching, and the view. A wrong verdict or a missing
product can also just be reported with the issue templates; a vulnerability goes through
[SECURITY.md](SECURITY.md).

## Products (`catalog.js`)

Add an entry to `aliases`:

```js
{ q: ['grafana'], cpe: ['a:grafana:grafana'] },
{ q: ['nginx', 'nginx open source'], cpe: ['a:f5:nginx', 'a:nginx:nginx', 'a:igor_sysoev:nginx'] },
{ q: ['windows 10', 'win10'], cpe: ['o:microsoft:windows_10'],
  family: 'o:microsoft:windows_10_{v}', familyRe: '^(1[5-9]\\d\\d|20\\d\\d|2[0-2]h[12])$' }
```

- `q`: every spelling people type, including the `Server:` header spelling. Matched after
  normalisation (lowercase, punctuation → space), so `node.js`, `node js` and `nodejs` are
  three entries only if they differ after that. A typed form may belong to one entry.
- `cpe`: `part:vendor:product`, lowercase, exactly as the NVD spells it, escaped as in the
  dictionary (`joomla\\!`, `notepad\\+\\+`). List **every** vendor the NVD has used for the
  product over the years; the engine asks all of them. Find them with
  `https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=<name>`.
- `family` + `familyRe`: only when the NVD files releases as separate products.

Platform families (`platforms`) are what `on windows` and `os:linux` resolve to: `q` is what
people type, `match` lists `o:vendor:product` globs for every member, `generic` lists the
entries the NVD uses to mean *some member of this family* (`o:linux:linux_kernel`). An
operating system that is missing from a family makes its records `ELSEWHERE` for everyone who
types the family name, so add it with the record that showed the gap. After editing, run
`node scripts/verify-catalog.js --platforms`: an entry the dictionary does not have is a typo.

Then:

```bash
node scripts/check.js index.html
node scripts/verify-catalog.js --only=<typed form>
```

The verifier asks the NVD whether each pair exists in the dictionary. A pair that returns
`MISSING` is a typo or a product the NVD has never catalogued; either way it does not ship.

## Matching (`index.html`, the engine block)

The engine is the first `<script>` after `catalog.js`: `window.SCAN0E = (function(){ … })()`.
Pure functions, no DOM, so `scripts/test-engine.js` runs it in Node.

**A false positive or false negative is a test first.** Record the NVD configuration (trim it
to the nodes that matter), add the vector to `test-engine.js` with the verdict it should get
and why, watch it fail, fix the engine, run everything:

```bash
node scripts/test-engine.js
node scripts/check.js index.html
```

Rules the engine keeps:

- Tri-state. Unknown is not false. A platform the user did not name is `COND`, not a miss.
- Never guess an ordering. If the comparator is not certain, the verdict is `MAYBE` with the
  reason, and the row stays visible.
- Never drop what the NVD returned. If the local matcher cannot reproduce it, flag it `NVD`.
- Every string from the API reaches the page through `esc()`. CVE descriptions contain
  payloads on purpose. A record is type-checked in `slim()` before anything reads it, and a
  URL from the API becomes a link only through `safeUrl()`.
- A platform named in the query may settle a `COND` or set a row aside as `ELSEWHERE`. It
  never removes a row, and hardware nodes stay unknown.

## The index (`scripts/collect.js`)

A source is an official program's own feed, read at the program's own address: a government
body or national CERT first, then the vendor, distribution or project that issues the
advisories. Aggregators are not sources. To add one, write a reader (a pure function from the
feed's data to entries), add it to `SOURCES` with its name, home page and kind, and record a
trimmed real record as a vector in `scripts/test-collect.js` before the reader is trusted.
`node scripts/collect.js --only <key> --limit 5` tries it against the live feed.

## The view

**Every change to the view must update `TOUR` and bump `TOUR_VERSION`** in `index.html`. The
check script enforces that the selectors resolve; the version bump makes returning users see
the replay offer.

The Content Security Policy has no `'unsafe-inline'`, which sets three rules:

- **After editing an inline `<script>` or `<style>`, run `node scripts/csp.js`.** It rewrites
  the SHA-256 hashes in the `<meta>`; with stale hashes the page is blank, and `check.js`
  fails.
- **No `style=` attribute, in the markup or in HTML built as a string.** Use a class. For a
  width that comes from data, write `data-w="42"` and call `applyW(root)` after inserting it.
  Positions set from script (`el.style.left = …`) are fine.
- **No inline handlers and no new host.** Listeners are attached in the app block. A new
  entry in `connect-src`, `font-src` or `script-src` changes the privacy promise and needs a
  very good reason in the pull request.

A new filter is a `case` in `parseOp()` and one in `opTest()`, a line in the syntax sheet
(`#syntax` in the markup), a row in the README table, and vectors in `test-engine.js`.

## The public face

The files next to `index.html` that search engines, social cards and language models read:
`robots.txt`, `sitemap.xml`, `llms.txt`, `404.html`, `site.webmanifest`, the icons and
`og-1200x630.png`. The head carries the canonical URL, Open Graph and Twitter tags, JSON-LD
(`SoftwareApplication`, `WebSite`, `Organization`, `BreadcrumbList`) and a Content Security
Policy whose `connect-src` is the list of hosts in `scripts/csp.js` and nothing else. That last line is the privacy
promise in enforceable form; `check.js` refuses a CSP without it. `.well-known/security.txt`
carries an `Expires` date: move it forward once a year.

- Changed the copy, the verdicts or the inputs materially? Update `lastmod` in `sitemap.xml`
  and the summary in `llms.txt`.
- Changed the mark, the tagline or the palette? `node scripts/build-brand.js` re-renders the
  card and the icons with headless Chrome; commit the PNGs.
- Bumped `APP_VERSION`? The JSON-LD `softwareVersion` must match; `check.js` compares them.
  Add the entry to `CHANGELOG.md`.
- Every URL in those files derives from `CNAME`. Moving the site means changing `CNAME` and
  the head together; `check.js` names the one you forgot.

## Voice

The chrome is an instrument. Copy is short, flat, and rationed. Cynical about vendors,
standards bodies and "AI-powered" everything; never about a person or a beginner. Banned:
game-changer, leverage, deep dive, seamless, robust, revolutionise, buckle up. The check
script refuses them in both files.
