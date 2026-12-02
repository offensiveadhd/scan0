#!/usr/bin/env node
/* Static checks. No build step exists, so this plus test-engine.js is the whole CI.
   node scripts/check.js index.html
   - catalog.js parses and has the right shape (endpoints, limits, qualifiers numeric,
     every alias has typed forms and 'part:vendor:product' pairs, no typed form claimed twice,
     family templates carry {v} and a regex, tips/examples non-empty, no banned LinkedIn words)
   - the engine script and the app script both parse
   - every element id the app references exists exactly once in the markup
   - every TOUR step selector still resolves against the markup (the tutorial's contract)
   - the page's public face: one <title> and description of sane length, canonical and Open Graph
     URLs derived from CNAME, a 1200x630 card that exists, exactly one <h1>, a CSP that keeps
     connect-src to the hosts listed in csp.js, JSON-LD that parses and agrees with APP_VERSION, and
     robots.txt / sitemap.xml / llms.txt / 404.html / manifest / icons present and consistent
   - the security contract: a CSP with no 'unsafe-inline', whose hashes match the inline blocks
     (scripts/csp.js rewrites them); no style or on* attribute anywhere; nothing loaded from a
     third party; the fonts served from this origin; platform families well-formed */
const fs = require('fs');
const path = require('path');
const csp = require('./csp.js');
const file = process.argv[2] || 'index.html';
const dir = path.dirname(file);
const s = fs.readFileSync(file, 'utf8');
let bad = 0;
const fail = (m) => { console.error('FAIL ' + m); bad++; };
const ok = (m) => console.log('ok   ' + m);
const banned = /\b(game-changer|leverage|deep dive|seamless|robust|revolutioni[sz]e|buckle up|unlock the power|in today's landscape)\b/i;

/* ---- catalog.js ---- */
let C = null;
const libPath = path.join(dir, 'catalog.js');
if (!fs.existsSync(libPath)) fail('catalog.js missing');
else {
  const src = fs.readFileSync(libPath, 'utf8');
  try { const w = {}; new Function('window', src)(w); C = w.SCAN0; ok('catalog.js parses'); }
  catch (e) { fail('catalog.js does not parse: ' + e.message); }
}
if (C) {
  const HOSTS = { nvdCves: 'services.nvd.nist.gov', nvdCpes: 'services.nvd.nist.gov', epss: 'api.first.org', nvdCveUrl: 'nvd.nist.gov', epssUrl: 'api.first.org', ghsa: 'api.github.com', ghsaUrl: 'github.com',
    cveorg: 'cveawg.mitre.org', kevFeed: 'raw.githubusercontent.com', redhat: 'access.redhat.com', redhatUrl: 'access.redhat.com', redhatErrata: 'access.redhat.com', euvdUrl: 'euvd.enisa.europa.eu',
    ubuntu: 'raw.githubusercontent.com', ubuntuUrl: 'ubuntu.com', amazon: 'explore.alas.aws.amazon.com', alma: 'raw.githubusercontent.com', almaUrl: 'errata.almalinux.org', index: 'raw.githubusercontent.com' };
  Object.entries(HOSTS).forEach(([k, host]) => { let u = null; try { u = new URL((C.endpoints || {})[k]); } catch (e) { /* reported below */ }
    if (!u || u.protocol !== 'https:' || u.hostname !== host || u.username || u.port) fail('endpoints.' + k + ' must be an https URL on ' + host + '; an API key is sent there'); });
  Object.keys(C.endpoints || {}).forEach(k => { if (!(k in HOSTS)) fail('endpoints.' + k + ' is not an endpoint this page knows'); });
  if (!/^https:\/\/raw\.githubusercontent\.com\/cisagov\/kev-data\//.test((C.endpoints || {}).kevFeed || '')) fail('endpoints.kevFeed must be the catalog in CISA\'s own repository (cisagov/kev-data)');
  /* raw.githubusercontent.com serves every repository there is: the page may read only the issuers' own */
  Object.entries({ ubuntu: 'canonical/ubuntu-security-notices', alma: 'AlmaLinux/osv-database' }).forEach(([k, own]) => { if (!String((C.endpoints || {})[k] || '').startsWith('https://raw.githubusercontent.com/' + own + '/')) fail('endpoints.' + k + ' must be a path in the issuer\'s own repository (' + own + ')'); });
  /* the index is this project's own: a branch of a repository, whichever fork publishes it */
  if (!/^https:\/\/raw\.githubusercontent\.com\/[\w.-]+\/[\w.-]+\/[\w.-]+\/$/.test(String((C.endpoints || {}).index || ''))) fail('endpoints.index must be https://raw.githubusercontent.com/<owner>/<repo>/<branch>/');
  ['cveorg', 'kevFeed', 'redhat', 'ubuntu', 'amazon', 'alma', 'index', 'indexMeta'].forEach(k => { if (!Number.isFinite(((C.limits || {}).cacheHours || {})[k]) || C.limits.cacheHours[k] < 1) fail('limits.cacheHours.' + k + ' must be at least an hour'); });
  if (C.limits && C.limits.ghsaPerHour > 60) fail('limits.ghsaPerHour exceeds the 60 an hour GitHub allows without a token');
  if (C.limits && C.limits.ghsaIds * 3 > C.limits.ghsaPerHour) fail('limits.ghsaIds: one query would spend more than a third of the GitHub hour');
  if (!Number.isFinite(((C.limits || {}).cacheHours || {}).ghsa) || C.limits.cacheHours.ghsa < 1) fail('limits.cacheHours.ghsa must be at least an hour; every miss is one of 60 requests');
  ['publicPer30s', 'keyedPer30s', 'cvePage', 'cpePage', 'epssBatch', 'ghsaPerHour', 'ghsaIds', 'debounceMs', 'deltaDays'].forEach(k => { if (!Number.isFinite((C.limits || {})[k]) || C.limits[k] <= 0) fail('limits.' + k + ' must be a positive number'); });
  if (C.limits && C.limits.cvePage > 2000) fail('limits.cvePage exceeds the NVD CVE API cap of 2000');
  if (C.limits && C.limits.cpePage > 10000) fail('limits.cpePage exceeds the NVD CPE API cap of 10000');
  if (C.limits && C.limits.epssBatch * 15 > 2000) fail('limits.epssBatch: 15 characters per id would overflow the 2000-character cve parameter');
  Object.entries(C.qualifiers || {}).forEach(([k, v]) => { if (!/^[a-z_]+$/.test(k)) fail('qualifiers: "' + k + '" must be lowercase letters'); if (!Number.isFinite(v)) fail('qualifiers.' + k + ' must be a number'); });
  ['alpha', 'beta', 'rc', 'sp', 'update', 'p'].forEach(k => { if (!(k in (C.qualifiers || {}))) fail('qualifiers: "' + k + '" missing; the parser relies on it'); });
  const seen = new Map();
  const norm = q => String(q).toLowerCase().replace(/[^a-z0-9+]+/g, ' ').replace(/\s+/g, ' ').trim();
  (C.aliases || []).forEach((a, i) => {
    const w = 'aliases[' + i + '] (' + ((a.q || [])[0] || '?') + ')';
    if (!Array.isArray(a.q) || !a.q.length) fail(w + ': q must be a non-empty array');
    if (!Array.isArray(a.cpe) || !a.cpe.length) fail(w + ': cpe must be a non-empty array');
    (a.q || []).forEach(q => { const n = norm(q); if (!n) return fail(w + ': empty typed form'); if (seen.has(n) && seen.get(n) !== w) fail(w + ': "' + q + '" already claimed by ' + seen.get(n)); seen.set(n, w); });
    (a.cpe || []).forEach(c => { if (!/^[aoh]:[^:\s]+:[^:\s]+$/.test(c)) fail(w + ': cpe "' + c + '" is not part:vendor:product'); if (/[A-Z]/.test(c)) fail(w + ': cpe "' + c + '" must be lowercase'); });
    if (a.family) { if (!/\{v\}/.test(a.family)) fail(w + ': family template has no {v}'); if (!a.familyRe) fail(w + ': family without familyRe'); else { try { new RegExp(a.familyRe); } catch (e) { fail(w + ': familyRe does not compile'); } } }
  });
  (C.platforms || []).forEach((p, i) => {
    const w = 'platforms[' + i + '] (' + (p.label || '?') + ')';
    if (!p.label) fail(w + ': label missing');
    if (!Array.isArray(p.q) || !p.q.length) fail(w + ': q must be a non-empty array');
    if (!Array.isArray(p.match) || !p.match.length) fail(w + ': match must be a non-empty array');
    (p.match || []).concat(p.generic || []).forEach(g => { if (!/^[oh]:[a-z0-9_.*-]+:[a-z0-9_.*-]+$/.test(g)) fail(w + ': "' + g + '" is not an o: or h: part:vendor:product glob'); });
    (p.generic || []).forEach(g => { if (!(p.match || []).includes(g)) fail(w + ': generic "' + g + '" is not in match'); });
  });
  if (!Array.isArray(C.platforms) || !C.platforms.length) fail('catalog: "platforms" empty or missing; "on windows" relies on it');
  ['tips', 'examples', 'examples2'].forEach(k => { if (!Array.isArray(C[k]) || !C[k].length) fail('catalog: "' + k + '" empty or missing'); });
  const all = JSON.stringify(C); const bm = all.match(banned); if (bm) fail('catalog.js contains a banned LinkedIn word: ' + bm[0]);
  ok('catalog shape: ' + (C.aliases || []).length + ' aliases, ' + seen.size + ' typed forms, ' + Object.keys(C.qualifiers || {}).length + ' qualifiers');
}

/* ---- scripts ---- */
const eng = s.match(/<script>\nwindow\.SCAN0E=\(function\(\)\{([\s\S]*?)\n\}\)\(\);\n<\/script>/);
if (!eng) { fail('engine <script> (window.SCAN0E=(function(){...})()) not found'); process.exit(1); }
try { new Function(eng[1]); ok('engine script parses'); } catch (e) { fail('engine script does not parse: ' + e.message); process.exit(1); }
const app = s.match(/<script>\n\(function\(\)\{([\s\S]*)\n\}\)\(\);\n<\/script>/);
if (!app) { fail('app <script> ((function(){...})()) not found'); process.exit(1); }
const js = app[1];
try { new Function(js); ok('app script parses'); } catch (e) { fail('app script does not parse: ' + e.message); process.exit(1); }
if (!/<script src="catalog\.js"><\/script>/.test(s)) fail('index.html does not load catalog.js');
const bm2 = s.match(banned); if (bm2) fail('index.html contains a banned LinkedIn word: ' + bm2[0]);

const html = s.slice(0, s.indexOf('<script src="catalog.js">'));
const idCount = {};
for (const mm of html.matchAll(/\sid="([^"]+)"/g)) idCount[mm[1]] = (idCount[mm[1]] || 0) + 1;
Object.entries(idCount).forEach(([id, n]) => { if (n > 1) fail('id "' + id + '" appears ' + n + ' times in markup'); });
const refs = new Set();
for (const mm of js.matchAll(/\$\('#([A-Za-z0-9_-]+)'\)/g)) refs.add(mm[1]);
for (const mm of js.matchAll(/\$\('#'\+id\)/g)) { /* dynamic: the settings switches, listed below */ }
['setVuln', 'setPlat', 'setKw', 'setRej', 'setEpss', 'setKevx', 'setCveorg', 'setRedhat', 'setUbuntu', 'setAmazon', 'setAlma', 'setLive', 'setGhsa', 'setMotion', 'setMem', 'modeSeg', 'themeSeg', 'keySeg', 'cvssSeg', 'densSeg', 'kProduct', 'pProduct', 'kVersion', 'pVersion', 'kCpe', 'pCpe'].forEach(id => refs.add(id));
refs.forEach(id => { if (!idCount[id]) fail('script references #' + id + ' which is not in the markup'); });
ok(refs.size + ' element ids referenced by the app all resolve');

/* ---- tour ---- */
const tm = js.match(/const TOUR=\[([\s\S]*?)\n\];/);
if (!tm) fail('TOUR array not found');
else {
  const sels = [...tm[1].matchAll(/\{t:'([^']+)'/g)].map(x => x[1]);
  if (!sels.length) fail('TOUR has no steps');
  sels.forEach(sel => { const id = sel.replace(/^#/, ''); if (!/^#[A-Za-z0-9_-]+$/.test(sel)) return fail('TOUR selector "' + sel + '" must be a plain #id'); if (!idCount[id]) fail('TOUR selector ' + sel + ' does not resolve'); });
  if (!/const TOUR_VERSION=\d+;/.test(js)) fail('TOUR_VERSION missing');
  ok(sels.length + ' tour steps resolve');
}

/* ---- safety: every place API text meets innerHTML goes through esc() ---- */
const raw = js.match(/innerHTML=[^;]*\b(descOf|\.desc\b|\.criteria\b|\.title\b)/g) || [];
raw.forEach(r => { if (!/esc\(/.test(r)) fail('unescaped API text near: ' + r.slice(0, 80)); });
ok('API text reaches innerHTML through esc()');

/* ---- the security contract ---- */
csp.check(s).forEach(fail);
const e404 = path.join(dir, '404.html');
if (fs.existsSync(e404)) csp.check(fs.readFileSync(e404, 'utf8')).forEach(m => fail('404.html: ' + m));
/* in the markup, and in the HTML the app builds as strings */
const styleAttr = html.match(/<[a-z][^<>]*\sstyle\s*=\s*["'][^<>]*>/i) || js.match(/[\s'"]style=\\?["']/);
if (styleAttr) fail('style attribute found (the CSP forbids them; use a class, or data-w and applyW): ' + String(styleAttr[0]).slice(0, 70));
const onAttr = html.match(/<[a-z][^<>]*\son[a-z]+\s*=\s*["'][^<>]*>/i) || js.match(/[\s'"]on[a-z]+=\\?["']/);
if (onAttr) fail('inline event handler found: ' + onAttr[0].slice(0, 70));
const fullHead = s.slice(0, s.indexOf('</head>'));
const third = fullHead.match(/<(?:link|script)\b[^>]*\b(?:href|src)="https?:\/\/(?!scan0\.offensiveadhd\.com)[^"]*"/);
if (third) fail('the head loads something from a third party: ' + third[0].slice(0, 90));
for (const m of s.matchAll(/url\((fonts\/[^)]+)\)/g)) { if (!fs.existsSync(path.join(dir, m[1]))) fail('font file missing: ' + m[1]); }
if (/javascript:/i.test(html)) fail('a javascript: URL in the markup');
if (!/<meta name="referrer" content="no-referrer">/.test(fullHead)) fail('the referrer policy must be no-referrer');
ok('security contract: CSP hashes, no inline style or handlers, nothing third-party, fonts local');

/* ---- the public face: head metadata, structured data, and the files next to the page ---- */
const cname = fs.existsSync(path.join(dir, 'CNAME')) ? fs.readFileSync(path.join(dir, 'CNAME'), 'utf8').trim() : '';
if (!cname) fail('CNAME missing; the canonical URL is derived from it');
const origin = 'https://' + cname + '/';
const head = s.slice(0, s.indexOf('</head>'));
const attr = re => { const mm = head.match(re); return mm ? mm[1] : null; };
const read = f => fs.existsSync(path.join(dir, f)) ? fs.readFileSync(path.join(dir, f), 'utf8') : '';
const titles = head.match(/<title>[^<]*<\/title>/g) || [];
if (titles.length !== 1) fail('head must have exactly one <title>, found ' + titles.length);
else { const t = titles[0].slice(7, -8); if (t.length < 30 || t.length > 70) fail('<title> is ' + t.length + ' characters; keep it between 30 and 70'); }
const desc = attr(/<meta name="description" content="([^"]*)"/);
if (!desc) fail('meta description missing'); else if (desc.length < 70 || desc.length > 160) fail('meta description is ' + desc.length + ' characters; keep it between 70 and 160');
if (attr(/<link rel="canonical" href="([^"]*)"/) !== origin) fail('canonical must be ' + origin);
if (attr(/<meta property="og:url" content="([^"]*)"/) !== origin) fail('og:url must be ' + origin);
['og:type', 'og:site_name', 'og:title', 'og:description', 'og:image', 'og:image:width', 'og:image:height', 'og:image:alt'].forEach(p => { if (!head.includes('<meta property="' + p + '" content="')) fail('og: ' + p + ' missing'); });
['twitter:card', 'twitter:title', 'twitter:description', 'twitter:image'].forEach(p => { if (!head.includes('<meta name="' + p + '" content="')) fail('twitter: ' + p + ' missing'); });
const og = attr(/<meta property="og:image" content="([^"]*)"/) || '';
if (!og.startsWith(origin)) fail('og:image must be an absolute URL under ' + origin);
else {
  const f = path.join(dir, og.slice(origin.length));
  if (!fs.existsSync(f)) fail('og:image file missing: ' + og.slice(origin.length));
  else { const b = fs.readFileSync(f); if (b.slice(1, 4).toString() !== 'PNG') fail('og:image is not a PNG'); else { const wpx = b.readUInt32BE(16), hpx = b.readUInt32BE(20); if (wpx !== 1200 || hpx !== 630) fail('og:image is ' + wpx + 'x' + hpx + '; social cards want 1200x630'); } }
}
if ((html.match(/<h1[\s>]/g) || []).length !== 1) fail('the page must have exactly one <h1>');
if (!head.includes("connect-src 'self' " + csp.HOSTS.join(' ') + ';')) fail('CSP connect-src must be exactly the hosts in scripts/csp.js (' + csp.HOSTS.map(h => h.slice(8)).join(', ') + '); that is the privacy promise');
/* GitHub is asked without credentials: no token field, no Authorization header, anywhere in the app */
if (/authorization|bearer\s|github[_-]?token|ghp_/i.test(js)) fail('the app must send GitHub no token: found something that looks like one');
['favicon.svg', 'favicon.ico', 'apple-touch-icon-180.png', 'site.webmanifest', 'robots.txt', 'sitemap.xml', 'llms.txt', '404.html'].forEach(f => { if (!fs.existsSync(path.join(dir, f))) fail(f + ' missing next to index.html'); });
['favicon.ico', 'favicon.svg', 'apple-touch-icon-180.png', 'site.webmanifest'].forEach(f => { if (!head.includes('href="' + f + '"')) fail('head does not link ' + f); });
const ld = head.match(/<script type="application\/ld\+json">\n?([\s\S]*?)\n?<\/script>/);
if (!ld) fail('JSON-LD block missing');
else {
  try {
    const j = JSON.parse(ld[1]);
    if (j['@context'] !== 'https://schema.org') fail('JSON-LD @context must be https://schema.org');
    const g = j['@graph'] || [j];
    const app = g.find(x => x['@type'] === 'SoftwareApplication');
    if (!app) fail('JSON-LD has no SoftwareApplication');
    else {
      const v = (js.match(/const APP_VERSION='([^']+)'/) || [])[1];
      if (app.softwareVersion !== v) fail('JSON-LD softwareVersion ' + app.softwareVersion + ' disagrees with APP_VERSION ' + v);
      if (app.url !== origin) fail('JSON-LD SoftwareApplication.url must be ' + origin);
    }
    if (!g.find(x => x['@type'] === 'BreadcrumbList')) fail('JSON-LD has no BreadcrumbList');
    ok('JSON-LD parses: ' + g.map(x => x['@type']).join(', '));
  } catch (e) { fail('JSON-LD does not parse: ' + e.message); }
}
if (!read('robots.txt').includes('Sitemap: ' + origin + 'sitemap.xml')) fail('robots.txt must point at ' + origin + 'sitemap.xml');
const sm = read('sitemap.xml');
if (!sm.includes('<loc>' + origin + '</loc>')) fail('sitemap.xml must list ' + origin);
if ((sm.match(/<loc>/g) || []).length !== 1) fail('sitemap.xml should list exactly one URL; hash routes are not pages');
const lm = (sm.match(/<lastmod>([^<]+)<\/lastmod>/) || [])[1];
if (!lm || !/^\d{4}-\d{2}-\d{2}$/.test(lm) || isNaN(Date.parse(lm)) || Date.parse(lm) > Date.now() + 864e5) fail('sitemap.xml lastmod must be a YYYY-MM-DD date that is not in the future');
if (!/^# /.test(read('llms.txt'))) fail('llms.txt must start with an H1 line');
if (!/<meta name="robots" content="noindex/.test(read('404.html'))) fail('404.html must be noindex');
try { const mf = JSON.parse(read('site.webmanifest')); if (!mf.name) fail('site.webmanifest has no name'); (mf.icons || []).forEach(i => { if (!fs.existsSync(path.join(dir, i.src))) fail('manifest icon missing: ' + i.src); }); }
catch (e) { fail('site.webmanifest does not parse: ' + e.message); }
['llms.txt', '404.html'].forEach(f => { const bm3 = read(f).match(banned); if (bm3) fail(f + ' contains a banned LinkedIn word: ' + bm3[0]); });
/* security.txt (RFC 9116): present, served (Pages skips dot-folders unless .nojekyll exists), not expired */
const st = read('.well-known/security.txt');
if (!st) fail('.well-known/security.txt missing');
else {
  if (!fs.existsSync(path.join(dir, '.nojekyll'))) fail('.nojekyll missing; GitHub Pages will not serve .well-known/ without it');
  if (!/^Contact: https:\/\//m.test(st)) fail('security.txt needs a Contact: https:// line');
  if (!st.includes('Canonical: ' + origin + '.well-known/security.txt')) fail('security.txt Canonical must be ' + origin + '.well-known/security.txt');
  const exp = Date.parse((st.match(/^Expires: (\S+)/m) || [])[1]);
  if (!(exp > Date.now())) fail('security.txt Expires is missing or in the past; move it forward');
  else if (exp < Date.now() + 30 * 864e5) console.log('note security.txt expires within 30 days');
}
if (!fs.existsSync(path.join(dir, 'SECURITY.md'))) fail('SECURITY.md missing');
/* /live/ is a shortcut to the page with Live only on: a redirect, no script, not indexed */
const livePage = read('live/index.html');
if (!livePage) fail('live/index.html missing; it is the shortcut to the Live only view');
else { csp.check(livePage).forEach(m => fail('live/index.html: ' + m)); if (!/<meta http-equiv="refresh" content="0; ?url=\.\.\/#live=1">/.test(livePage)) fail('live/index.html must redirect to ../#live=1'); if (!/<meta name="robots" content="noindex/.test(livePage)) fail('live/index.html must be noindex'); if (/<script/i.test(livePage)) fail('live/index.html must carry no script'); }
/* no aggregator: neither the page nor the collector may ask OSV.dev, its API, or the buckets it publishes its own conversions in */
for (const f of ['index.html', 'catalog.js', 'scripts/collect.js']) { const m = read(f).match(/https?:\/\/[^\s'"<>)]*\bosv\.dev\b[^\s'"<>)]*|\b(?:cve-osv-conversion|debian-osv|osv-vulnerabilities)\b/i); if (m) fail(f + ' names an OSV.dev address (' + m[0].slice(0, 60) + '); sources are read from the issuer, never from an aggregator'); }
ok('no OSV.dev address in the page, the catalog or the collector');
/* the collector and the page must name an index file the same way */
try { const col = require('./collect.js'); const E2 = new Function(eng[1] + '\n')(); ['CVE-2021-44228', 'CVE-1999-0001', 'CVE-2026-125130', 'CVE-2024-99'].forEach(id => { if (col.shardOf(id) !== E2.indexShard(id)) fail('collect.js and the page disagree on the index file of ' + id); }); ok('the collector and the page agree on index file names'); }
catch (e) { fail('scripts/collect.js does not load: ' + e.message); }
ok('public face: title, description, canonical, Open Graph, CSP, icons, robots, sitemap, llms.txt, 404, manifest');

if (bad) { console.error(bad + ' problem(s)'); process.exit(1); }
console.log('all good');
