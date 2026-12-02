#!/usr/bin/env node
/* The collector. Many official programs that track vulnerabilities refuse requests from a web
   page, so the page cannot ask them. This script can: it reads each program's own feed, at the
   program's own address, and writes one small index keyed by CVE id that the page reads like
   any other source. No aggregator is asked, and that includes OSV.dev: several programs publish
   their own records in the OSV file format, and those files are read from the program's own
   address, never from osv.dev or its API. check.js fails the build if an osv.dev address appears
   here. Every entry names the program that issued it and links to that program's own page.

     node scripts/collect.js                      update ./data from every source
     node scripts/collect.js --only euvd,debian   only these
     node scripts/collect.js --skip chainguard    all but these
     node scripts/collect.js --first              the first run: longer look-back windows
     node scripts/collect.js --limit 20           at most 20 documents per source (a quick try)
     node scripts/collect.js --every 24           stay running and repeat every 24 hours
     node scripts/collect.js --list               the sources, and stop
     --out DIR (default data) · --days N · --months N · --years N

   The index: DIR/meta.json and DIR/cve/<year>/<n>xx.json, one hundred CVE ids to a file, each
   file {"CVE-…":[entry,…]}. An entry is {s:source, id, u:url, d:date, v:severity, c:cvss,
   t:title, f:[[where, fixed version],…], x:{flags}}; empty fields are left out.

   A source is "full" (its entries are replaced on every run) or "incremental" (new documents are
   added to what is there, so coverage grows run by run). When a source fails, what it gave last
   time stays, and meta.json says so. DIR/state/<source>.json remembers which documents an
   incremental source has read. No dependency beyond Node 20, except that the Oracle Linux
   reader needs the bzip2 command and the FreeBSD reader the xz command. */
'use strict';
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const CVE_G = /CVE-\d{4}-\d{4,}/g;
const BUCKET = 100;
const UA = process.env.COLLECT_UA || 'official-vuln-index/1 (static index of official advisories)';

/* ---- small tools ---- */
const line = (v, n) => (typeof v === 'string' ? v : '').replace(/\s+/g, ' ').trim().slice(0, n);
const list = v => (Array.isArray(v) ? v : []).filter(x => x && typeof x === 'object');
const obj = v => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
const day = v => { const m = /^(\d{4}-\d{2}-\d{2})/.exec(typeof v === 'string' ? v : ''); return m ? m[1] : ''; };
const MONTHS = { jan: '01', feb: '02', mar: '03', apr: '04', may: '05', jun: '06', jul: '07', aug: '08', sep: '09', oct: '10', nov: '11', dec: '12' };
/* 'Dec 1, 2026, 8:13:07 PM' → '2026-12-01' */
const dayWords = v => { const m = /^([A-Za-z]{3})[a-z]* (\d{1,2}), (\d{4})/.exec(typeof v === 'string' ? v : ''); const mo = m && MONTHS[m[1].toLowerCase()]; return mo ? m[3] + '-' + mo + '-' + m[2].padStart(2, '0') : ''; };
const cvesIn = v => [...new Set((String(v == null ? '' : v).toUpperCase().match(CVE_G) || []))];
const isoDay = ms => new Date(ms).toISOString().slice(0, 10);
function shardOf(id) { const m = /^CVE-(\d{4})-(\d{4,})$/.exec(id); return m ? 'cve/' + m[1] + '/' + Math.floor(Number(m[2]) / BUCKET) + 'xx.json' : ''; }
/* one entry, checked: a CVE id, a short id, an https link, and nothing longer than it should be */
function entry(cve, e) {
  const id = String(cve || '').toUpperCase(); if (!CVE_RE.test(id)) return null;
  const out = { id: line(String(e.id == null ? '' : e.id), 80) }; if (!out.id) return null;
  const u = line(e.u, 300); if (/^https:\/\/[^\s<>"'`\\]+$/.test(u)) out.u = u;
  const d = day(e.d); if (d) out.d = d;
  const v = line(e.v, 20).toLowerCase(); if (v) out.v = v;
  if (typeof e.c === 'number' && e.c > 0 && e.c <= 10) out.c = Math.round(e.c * 10) / 10;
  const t = line(e.t, 160); if (t) out.t = t;
  const f = (Array.isArray(e.f) ? e.f : []).filter(p => Array.isArray(p) && line(p[0], 80)).slice(0, 10).map(p => [line(p[0], 80), line(String(p[1] == null ? '' : p[1]), 80)]); if (f.length) out.f = f;
  const x = {}; for (const [k, val] of Object.entries(obj(e.x))) { if (!/^[a-z][a-zA-Z]{1,20}$/.test(k)) continue; if (val === true) x[k] = true; else if (line(val, 40)) x[k] = line(val, 40); } if (Object.keys(x).length) out.x = x;
  return { cve: id, e: out };
}
const worst = (words, order) => { let best = -1; for (const w of words) { const i = order.indexOf(String(w || '').toLowerCase()); if (i > best) best = i; } return best < 0 ? '' : order[best]; };

/* ---- network: GET, a few tries, a time limit, a plain User-Agent ---- */
async function get(url, kind, accept) {
  let last;
  for (let attempt = 0; attempt < 3; attempt++) {
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 240000);
    try {
      const res = await fetch(url, { headers: { 'User-Agent': UA, Accept: accept || (kind === 'json' ? 'application/json' : '*/*') }, redirect: 'follow', signal: ctl.signal });
      if (res.status === 404) return null;
      if (!res.ok) throw new Error('HTTP ' + res.status);
      return kind === 'json' ? await res.json() : kind === 'buffer' ? Buffer.from(await res.arrayBuffer()) : await res.text();
    } catch (e) { last = e; await new Promise(r => setTimeout(r, 1500 * (attempt + 1))); }
    finally { clearTimeout(timer); }
  }
  throw new Error(url.replace(/^https:\/\//, '').slice(0, 80) + ': ' + (last && last.name === 'AbortError' ? 'timed out' : (last && last.message) || 'failed'));
}
/* Many documents, a few at a time. One that cannot be read does not stop the rest, and it does
   not vanish either: it is counted, and the run says how many a source lost and why. */
const lost = { n: 0, why: '' };
async function pool(items, n, fn) { const out = new Array(items.length); let i = 0; await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { for (;;) { const k = i++; if (k >= items.length) return; try { out[k] = await fn(items[k], k); } catch (e) { out[k] = { error: e.message }; lost.n++; lost.why = lost.why || line(e.message, 120); } } })); return out; }

/* ---- a zip, read from memory: the central directory, then each file inflated on demand ---- */
function unzip(buf) {
  let eocd = -1; for (let i = buf.length - 22; i >= Math.max(0, buf.length - 66000); i--) if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('not a zip');
  let count = buf.readUInt16LE(eocd + 10), p = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || p === 0xffffffff) { /* zip64: more than 65,535 files; the counts are in a second end record */
    if (eocd < 20 || buf.readUInt32LE(eocd - 20) !== 0x07064b50) throw new Error('bad zip64 archive'); const z = Number(buf.readBigUInt64LE(eocd - 12));
    if (z + 56 > buf.length || buf.readUInt32LE(z) !== 0x06064b50) throw new Error('bad zip64 archive'); count = Number(buf.readBigUInt64LE(z + 32)); p = Number(buf.readBigUInt64LE(z + 48)); }
  const files = [];
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('bad zip directory');
    const method = buf.readUInt16LE(p + 10), csize = buf.readUInt32LE(p + 20), nlen = buf.readUInt16LE(p + 28), elen = buf.readUInt16LE(p + 30), clen = buf.readUInt16LE(p + 32), off = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nlen);
    files.push({ name, read() { const start = off + 30 + buf.readUInt16LE(off + 26) + buf.readUInt16LE(off + 28); const raw = buf.subarray(start, start + csize); return method === 0 ? raw : zlib.inflateRawSync(raw); } });
    p += 46 + nlen + elen + clen;
  }
  return files;
}

/* Oracle ships its OVAL files as bzip2 only, which Node cannot read on its own: the bzip2
   command does it. It is on every GitHub runner and in Git for Windows. */
function unpack(cmd, buf) { try { return require('child_process').execFileSync(cmd, ['-dc'], { input: buf, maxBuffer: 1 << 30 }); } catch (e) { throw new Error(e.code === 'ENOENT' ? 'the ' + cmd + ' command is not installed' : cmd + ' could not read the file'); } }
const bunzip = buf => unpack('bzip2', buf);

/* ================= readers: one pure function per feed format ================= */

/* ENISA's EUVD: items of its API. An item names its CVE under aliases. */
function parseEuvd(items) {
  const out = [];
  for (const it of list(items)) { const id = line(it.id, 40); if (!/^EUVD-\d{4}-\d+$/.test(id)) continue;
    const x = {}; const ex = dayWords(it.exploitedSince); if (ex) x.exploited = ex;
    for (const cve of cvesIn(it.aliases)) out.push(entry(cve, { id, u: 'https://euvd.enisa.europa.eu/vulnerability/' + id, d: dayWords(it.dateUpdated) || dayWords(it.datePublished), c: typeof it.baseScore === 'number' ? it.baseScore : 0, x })); }
  return out.filter(Boolean);
}
/* CSAF 2.0, the advisory format of CISA, NCSC-NL and others: one document, its id, the CVEs it covers. */
function parseCsaf(doc, web, own) {
  const d = obj(obj(doc).document), tr = obj(d.tracking), id = line(tr.id, 60); if (!id) return [];
  /* the publisher's own page for the advisory: a republished vendor advisory lists the vendor's page first */
  const pages = list(d.references).filter(r => r.category === 'self' && /^https:\/\//.test(line(r.url, 300)) && !/\.json$/i.test(r.url)), self = (own && pages.find(r => r.url.startsWith(own))) || pages[0];
  const e = { id, u: (self && self.url) || web || '', d: day(tr.current_release_date) || day(tr.initial_release_date), v: line(obj(d.aggregate_severity).text, 20), t: line(d.title, 160) };
  return [...new Set(list(doc.vulnerabilities).map(v => line(v.cve, 30).toUpperCase()))].map(cve => entry(cve, e)).filter(Boolean);
}
/* The BSI's WID portal: advisories with the CVEs each one covers. */
const BSI_SEV = { niedrig: 'low', mittel: 'medium', hoch: 'high', kritisch: 'critical' };
function parseBsi(content) {
  const out = [];
  for (const a of list(content)) { const id = line(a.name, 40); if (!/^WID-SEC-\d{4}-\d+$/.test(id)) continue;
    const e = { id, u: 'https://wid.cert-bund.de/portal/wid/securityadvisory?name=' + id, d: day(a.published), v: BSI_SEV[line(a.classification, 20).toLowerCase()] || '', t: line(a.title, 160), x: a.noPatch === true ? { noPatch: true } : {} };
    for (const cve of (Array.isArray(a.cves) ? a.cves : [])) out.push(entry(cve, e)); }
  return out.filter(Boolean);
}
/* CERT-FR: one avis or alerte as its /json/ address returns it. */
function parseCertFr(j, url) {
  const a = obj(j), id = line(a.reference, 40); if (!/^CERTFR-\d{4}-[A-Z]{3}-\d+$/.test(id)) return [];
  const dates = list(a.revisions).map(r => day(r.revision_date)).filter(Boolean).sort();
  const e = { id, u: url || 'https://www.cert.ssi.gouv.fr/' + (/-ALE-/.test(id) ? 'alerte' : 'avis') + '/' + id + '/', d: dates[dates.length - 1] || '', t: line(a.title, 160), x: /-ALE-/.test(id) ? { alert: true } : {} };
  return list(a.cves).map(c => entry(line(c.name, 30), e)).filter(Boolean);
}
/* CERT/CC: one vulnerability note. */
function parseCertCc(j) {
  const n = obj(obj(j).note && typeof j.note === 'object' ? j.note : j), num = line(String(n.idnumber == null ? '' : n.idnumber), 12); if (!/^\d{3,8}$/.test(num)) return [];
  const e = { id: 'VU#' + num, u: 'https://kb.cert.org/vuls/id/' + num, d: day(n.dateupdated) || day(n.datefirstpublished), t: line(n.name, 160) };
  return cvesIn((Array.isArray(n.cveids) ? n.cveids : []).join(' ')).map(cve => entry(cve, e)).filter(Boolean);
}
/* Microsoft: one monthly CVRF document. Per CVE, the worst severity Microsoft gave it, whether
   Microsoft saw it exploited, and the products with the build or KB that fixes them. */
function parseMsrc(doc) {
  const d = obj(doc), names = {}; for (const p of list(obj(d.ProductTree).FullProductName)) names[String(p.ProductID)] = line(p.Value, 80);
  const out = [];
  for (const v of list(d.Vulnerability)) { const cve = line(v.CVE, 30).toUpperCase(); if (!CVE_RE.test(cve)) continue;
    const sev = worst(list(v.Threats).filter(t => t.Type === 3).map(t => line(obj(t.Description).Value, 20)), ['low', 'moderate', 'important', 'critical']);
    const exploited = list(v.Threats).some(t => t.Type === 1 && /Exploited:Yes/i.test(line(obj(t.Description).Value, 300)));
    const f = [], seen = new Set();
    for (const r of list(v.Remediations)) { if (r.Type !== 2) continue; const kb = line(obj(r.Description).Value, 20), fix = line(r.FixedBuild, 60) || (/^\d{6,8}$/.test(kb) ? 'KB' + kb : ''); if (!fix) continue;
      for (const pid of (Array.isArray(r.ProductID) ? r.ProductID : [])) { const name = names[String(pid)]; if (!name || seen.has(name)) continue; seen.add(name); f.push([name, fix]); } }
    let score = 0; for (const s of list(v.CVSSScoreSets)) if (typeof s.BaseScore === 'number' && s.BaseScore > score) score = s.BaseScore;
    out.push(entry(cve, { id: cve, u: 'https://msrc.microsoft.com/update-guide/vulnerability/' + cve, d: day(obj(d.DocumentTracking).CurrentReleaseDate), v: sev, c: score, t: line(obj(v.Title).Value, 160), f: f.slice(0, 8), x: exploited ? { exploited: true } : {} })); }
  return out.filter(Boolean);
}
/* Debian's security tracker: per source package and CVE, the fixed version in each release. */
function parseDebian(j) {
  const out = [];
  for (const [pkg, cves] of Object.entries(obj(j))) for (const [cve, rec] of Object.entries(obj(cves))) { if (!CVE_RE.test(cve)) continue;
    const f = [], urg = [];
    for (const [rel, r] of Object.entries(obj(obj(rec).releases))) { if (rel === 'sid') continue; const st = line(obj(r).status, 20), fx = line(obj(r).fixed_version, 60); urg.push(line(obj(r).urgency, 20));
      if (st === 'resolved' && fx === '0') continue; /* never affected in this release */
      f.push([rel, st === 'resolved' ? fx : '']); }
    if (!f.length) continue;
    out.push(entry(cve, { id: pkg, u: 'https://security-tracker.debian.org/tracker/' + cve, v: worst(urg, ['low', 'medium', 'high']), f })); }
  return out.filter(Boolean);
}
/* The apk "secdb" format of Alpine, Wolfi and Chainguard: per package, the version that fixed each id. */
function parseSecdb(j, where, link) {
  const out = [];
  for (const p of list(obj(j).packages)) { const pkg = obj(p.pkg), name = line(pkg.name, 80); if (!name) continue;
    for (const [ver, ids] of Object.entries(obj(pkg.secfixes))) { if (ver === '0') continue; /* 0: never affected */
      for (const cve of cvesIn((Array.isArray(ids) ? ids : []).join(' '))) out.push(entry(cve, { id: name, u: link + cve, f: [[where, ver]] })); } }
  return out.filter(Boolean);
}
/* Arch Linux: vulnerability groups, each a set of packages and the CVEs it tracks. */
function parseArch(groups) {
  const out = [];
  for (const g of list(groups)) { const id = line(g.name, 20); if (!/^AVG-\d+$/.test(id)) continue; const st = line(g.status, 20);
    const e = { id, u: 'https://security.archlinux.org/' + id, v: line(g.severity, 20) === 'Unknown' ? '' : line(g.severity, 20), f: [[(Array.isArray(g.packages) ? g.packages : []).map(p => line(p, 40)).filter(Boolean).slice(0, 4).join(', ') || 'package', line(g.fixed, 60)]], x: st && st !== 'Fixed' && st !== 'Unknown' ? { status: st } : {} };
    for (const cve of (Array.isArray(g.issues) ? g.issues : [])) out.push(entry(cve, e)); }
  return out.filter(Boolean);
}
/* The OSV record format, as an issuer publishes it from its own address (Go, curl, Bitnami). */
function parseOsv(rec, link) {
  const r = obj(rec), id = line(r.id, 60); if (!id || r.withdrawn) return []; /* a withdrawn advisory says nothing any more */
  const f = []; for (const a of list(r.affected)) { let fixed = ''; for (const rg of list(a.ranges)) { if (rg.type === 'GIT') continue; for (const ev of list(rg.events)) if (line(ev.fixed, 60)) fixed = line(ev.fixed, 60); } const name = line(obj(a.package).name, 80) || 'package'; /* one line per package: module builds and architectures repeat it */ if (!f.some(p => p[0] === name)) f.push([name, fixed]); }
  const e = { id, u: typeof link === 'function' ? link(r) : link, d: day(r.modified) || day(r.published), v: line(obj(r.database_specific).severity, 20), t: line(r.summary, 160), f: f.slice(0, 8) };
  return cvesIn([].concat(r.aliases || [], r.upstream || [], r.related || []).join(' ')).map(cve => entry(cve, e)).filter(Boolean);
}
/* SUSE: one CSAF VEX document per CVE. SUSE's own rating, and the products it lists as fixed. */
function parseSuseVex(doc) {
  const d = obj(obj(doc).document), cve = line(obj(d.tracking).id, 30).toUpperCase(); if (!CVE_RE.test(cve)) return [];
  const v = list(obj(doc).vulnerabilities).find(x => line(x.cve, 30).toUpperCase() === cve) || {}, st = obj(v.product_status);
  const n = k => (Array.isArray(st[k]) ? st[k].length : 0), fixed = n('recommended') + n('fixed'), open = n('known_affected'), f = [], seen = new Set();
  for (const id of [].concat(Array.isArray(st.recommended) ? st.recommended : [], Array.isArray(st.fixed) ? st.fixed : [])) { const i = String(id).indexOf(':'); if (i < 1) continue; const product = line(String(id).slice(0, i), 80), pkg = line(String(id).slice(i + 1), 80); if (seen.has(product)) continue; seen.add(product); f.push([product, pkg]); if (f.length >= 6) break; }
  const status = open ? (fixed ? 'partly fixed' : 'affected') : fixed ? '' : n('known_not_affected') ? 'not affected' : 'under review';
  return [entry(cve, { id: cve, u: 'https://www.suse.com/security/cve/' + cve + '.html', d: day(obj(d.tracking).current_release_date), v: line(obj(d.aggregate_severity).text, 20), f, x: status ? { status } : {} })].filter(Boolean);
}
/* Oracle Linux: its OVAL file for one year. One definition per ELSA advisory: the CVEs, the
   severity, and the package versions the advisory brings. */
function parseOracleOval(xml) {
  const out = [], un = s => String(s).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  for (const m of String(xml == null ? '' : xml).matchAll(/<definition\b[^>]*class="patch"[^>]*>([\s\S]*?)<\/definition>/g)) { const d = m[1];
    const ref = /<reference source="elsa" ref_id="(EL[SBE]A-\d{4}-\d+)" ref_url="(https:\/\/linux\.oracle\.com\/errata\/[\w.-]+)"/.exec(d); if (!ref) continue;
    const title = un((/<title>\s*([\s\S]*?)\s*<\/title>/.exec(d) || [])[1] || '').replace(/^EL[SBE]A-\d{4}-\d+:\s*/, '').replace(/\s*\((CRITICAL|IMPORTANT|MODERATE|LOW)\)\s*$/i, '');
    const platform = un((/<platform>([^<]+)<\/platform>/.exec(d) || [])[1] || 'Oracle Linux'), f = [], seen = new Set();
    for (const c of d.matchAll(/comment="([^"]+?) is earlier than ([^"]+)"/g)) { const pkg = un(c[1]); if (seen.has(pkg)) continue; seen.add(pkg); f.push([platform + ' ' + pkg, un(c[2])]); if (f.length >= 6) break; }
    const e = { id: ref[1], u: ref[2], d: (/<issued date="(\d{4}-\d{2}-\d{2})"/.exec(d) || [])[1] || '', v: ((/<severity>([A-Za-z]+)<\/severity>/.exec(d) || [])[1] || '').toLowerCase(), t: title, f };
    for (const cve of new Set([...d.matchAll(/<reference source="CVE" ref_id="(CVE-\d{4}-\d{4,})"/g)].map(x => x[1]))) out.push(entry(cve, e)); }
  return out.filter(Boolean);
}
/* Android: one record of the Android security bulletins, as the Android team publishes them. */
function parseAndroid(rec) {
  const r = obj(rec), id = line(r.id, 40); if (!/^[A-Z]{3}-A-\d+$/.test(id)) return [];
  const f = [], sev = []; for (const a of list(r.affected)) { const es = obj(a.ecosystem_specific); sev.push(line(es.severity, 20)); const name = line(obj(a.package).name, 80).replace(/^:unknown:$/, ''), spl = line(es.spl, 12); if (spl && !f.some(p => p[0] === (name || 'Android') && p[1] === 'patch level ' + spl)) f.push([name || 'Android', 'patch level ' + spl]); }
  const adv = list(r.references).find(x => x.type === 'ADVISORY' && /^https:\/\/source\.android\.com\//.test(line(x.url, 200)));
  const e = { id, u: adv ? adv.url : 'https://source.android.com/docs/security/bulletin', d: day(r.published), v: worst(sev, ['low', 'moderate', 'high', 'critical']), f: f.slice(0, 6) };
  return cvesIn((Array.isArray(r.aliases) ? r.aliases : []).join(' ')).map(cve => entry(cve, e)).filter(Boolean);
}
/* RSS 2.0, RSS 1.0 and Atom, read just far enough: per item a title, a link, a date and its text. */
function parseFeed(xml) {
  const un = s => String(s == null ? '' : s).replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/<[^>]+>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;|&apos;/g, "'").replace(/&amp;/g, '&');
  const tag = (s, names) => { for (const n of names) { const m = new RegExp('<' + n + '\\b[^>]*>([\\s\\S]*?)</' + n + '>').exec(s); if (m) return m[1]; } return ''; };
  return [...String(xml == null ? '' : xml).matchAll(/<(item|entry)\b[\s\S]*?<\/\1>/g)].map(m => { const s = m[0], when = new Date(un(tag(s, ['pubDate', 'dc:date', 'updated', 'published'])).trim());
    const href = /<link\b[^>]*\bhref="([^"]+)"/.exec(s);
    return { title: line(un(tag(s, ['title'])), 160), link: line(un(tag(s, ['link'])) || (href ? un(href[1]) : ''), 300), date: isNaN(when) ? '' : when.toISOString().slice(0, 10), text: un(tag(s, ['description', 'summary', 'content', 'content:encoded'])).slice(0, 200000) }; });
}
/* Xen: its list of security advisories. */
function parseXen(j) {
  const out = [];
  for (const g of list(j)) for (const x of list(g.xsas)) { const n = line(String(x.xsa == null ? '' : x.xsa), 8); if (!/^\d+$/.test(n)) continue;
    const e = { id: 'XSA-' + n, u: 'https://xenbits.xen.org/xsa/advisory-' + n + '.html', d: day(x.public_time), t: line(x.title, 160) };
    for (const cve of (Array.isArray(x.cve) ? x.cve : [])) out.push(entry(cve, e)); }
  return out.filter(Boolean);
}
/* Node.js: the security working group's list of core vulnerabilities. */
function parseNodejs(j) {
  const out = [];
  for (const [k, v] of Object.entries(obj(j))) { const r = obj(v), fix = line(r.patched, 80);
    const e = { id: 'nodejs-' + line(k, 10), u: line(r.ref, 300), t: line(r.description || r.overview, 160), f: fix ? [['Node.js', fix]] : [] };
    for (const cve of (Array.isArray(r.cve) ? r.cve : [])) out.push(entry(cve, e)); }
  return out.filter(Boolean);
}
/* Packagist: the PHP registry's security advisories. */
function parsePackagist(j) {
  const out = [];
  for (const arr of Object.values(obj(obj(j).advisories))) for (const a of list(arr)) out.push(entry(line(a.cve, 30), { id: line(a.advisoryId, 40), u: line(a.link, 300), d: day(a.reportedAt), t: line(line(a.packageName, 80) + ': ' + line(a.title, 160), 160) }));
  return out.filter(Boolean);
}
/* Palo Alto Networks: its security advisories. Most are a CVE of its own; a bulletin names the CVEs it covers in its text. */
function parsePaloAlto(items) {
  const out = [];
  for (const it of list(items)) { const id = line(it.ID, 40); if (!/^(CVE-\d{4}-\d{4,}|PAN-SA-\d{4}-\d+)$/.test(id)) continue;
    const e = { id, u: 'https://security.paloaltonetworks.com/' + id, d: day(it.updated) || day(it.date), v: line(it.severity || it.baseSeverity, 20), c: typeof it.baseScore === 'number' ? it.baseScore : 0, t: line(it.title, 160) };
    for (const cve of (/^CVE-/.test(id) ? [id] : cvesIn(list(it.problem).map(p => typeof p.value === 'string' ? p.value : '').join(' ')))) out.push(entry(cve, e)); }
  return out.filter(Boolean);
}
/* Photon OS: per release, the package version that fixed each CVE. */
function parsePhoton(rows, release) {
  return list(rows).filter(r => r.status === 'Fixed').map(r => entry(line(r.cve_id, 30), { id: line(r.pkg, 80), u: 'https://packages.vmware.com/photon/photon_cve_metadata/', f: [['Photon OS ' + release, line(r.res_ver, 60)]] })).filter(Boolean);
}
/* FreeBSD: VuXML, the ports and base system vulnerability database. */
function parseVuxml(xml) {
  const out = [], un = s => String(s).replace(/<[^>]+>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');
  for (const m of String(xml == null ? '' : xml).matchAll(/<vuln vid="([0-9a-f-]{36})">([\s\S]*?)<\/vuln>/g)) { const v = m[2]; if (/<cancelled\b/.test(v)) continue;
    const f = []; for (const p of v.matchAll(/<package>([\s\S]*?)<\/package>/g)) { const name = line(un((/<name>([^<]+)<\/name>/.exec(p[1]) || [])[1] || ''), 80), lt = line(un((/<lt>([^<]+)<\/lt>/.exec(p[1]) || [])[1] || ''), 60); if (name && !f.some(q => q[0] === name)) f.push([name, lt]); if (f.length >= 4) break; }
    const dates = /<dates>([\s\S]*?)<\/dates>/.exec(v), e = { id: m[1].slice(0, 13), u: 'https://vuxml.freebsd.org/freebsd/' + m[1] + '.html', d: dates ? ((/<modified>(\d{4}-\d{2}-\d{2})/.exec(dates[1]) || /<entry>(\d{4}-\d{2}-\d{2})/.exec(dates[1]) || [])[1] || '') : '', t: line(un((/<topic>([\s\S]*?)<\/topic>/.exec(v) || [])[1] || ''), 160), f };
    for (const cve of new Set([...v.matchAll(/<cvename>(CVE-\d{4}-\d{4,})<\/cvename>/g)].map(x => x[1]))) out.push(entry(cve, e)); }
  return out.filter(Boolean);
}
/* JVN iPedia (IPA and JPCERT/CC, Japan): one of its yearly RDF files. An item names its CVE ids as references. */
function parseJvn(xml) {
  const out = [], un = s => String(s).replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');
  for (const m of String(xml == null ? '' : xml).matchAll(/<item\b[\s\S]*?<\/item>/g)) { const s = m[0], id = (/<sec:identifier>(JVNDB-\d{4}-\d{6})<\/sec:identifier>/.exec(s) || [])[1]; if (!id) continue;
    let score = 0, sev = ''; for (const c of s.matchAll(/<sec:cvss\b([^>]*)\/?>/g)) { const n = Number((/\bscore="([\d.]+)"/.exec(c[1]) || [])[1]); if (n > score) { score = n; sev = (/\bseverity="([A-Za-z]+)"/.exec(c[1]) || [])[1] || ''; } }
    const e = { id, u: 'https://jvndb.jvn.jp/en/contents/' + id.slice(6, 10) + '/' + id + '.html', d: day((/<dcterms:modified>([^<]+)</.exec(s) || /<dc:date>([^<]+)</.exec(s) || [])[1]), v: sev, c: score, t: line(un((/<title>([\s\S]*?)<\/title>/.exec(s) || [])[1] || ''), 160) };
    for (const cve of new Set([...s.matchAll(/<sec:references\b[^>]*\bid="(CVE-\d{4}-\d{4,})"/g)].map(x => x[1]))) out.push(entry(cve, e)); }
  return out.filter(Boolean);
}
/* Apple: the rows of a "security releases" page: each release, its page and its date. */
function parseAppleIndex(html) {
  const out = [];
  for (const m of String(html == null ? '' : html).matchAll(/<tr\b[\s\S]*?<\/tr>/g)) { const a = /href="(https:\/\/support\.apple\.com\/en-us\/(\d{6}))"[^>]*>([^<]+)</.exec(m[0]); if (!a) continue;
    const cells = [...m[0].matchAll(/<td\b[^>]*>([\s\S]*?)<\/td>/g)].map(c => c[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()), d = /^(\d{1,2}) ([A-Za-z]{3})[a-z]* (\d{4})$/.exec(cells[cells.length - 1] || ''), mo = d && MONTHS[d[2].toLowerCase()];
    out.push({ id: 'APPLE-' + a[2], url: a[1], name: line(a[3].replace(/&amp;/g, '&'), 160), date: mo ? d[3] + '-' + mo + '-' + d[1].padStart(2, '0') : '' }); }
  return out;
}
/* Kubernetes: its official CVE feed. */
function parseK8s(feed) {
  return list(obj(feed).items).map(it => entry(line(it.id, 30), { id: 'issue ' + line(String(obj(it._kubernetes_io).issue_number || ''), 12), u: line(it.url, 300), d: day(it.date_published), t: line(it.summary, 160) })).filter(Boolean);
}

/* a repository of OSV files, downloaded as one archive from its owner: every file whose path matches, read */
async function osvZip(url, re, link) { const out = []; for (const f of unzip(await get(url, 'buffer'))) { const m = re.exec(f.name); if (!m) continue; let rec; try { rec = JSON.parse(f.read().toString('utf8')); } catch (e) { continue; } out.push(...parseOsv(rec, link(m[1]))); } return out; }

/* a CSAF publisher: its ROLIE feeds and its directories name the documents; the new or changed ones are read */
async function csafDocs(c, o) {
  let docs = [];
  for (const u of o.feeds || []) for (const e of list(obj(obj(await get(u, 'json')).feed).entry)) { const self = list(e.link).find(l => l.rel === 'self' && /^https:\/\//.test(line(l.href, 300))); if (self) docs.push({ url: self.href, id: line(e.id, 80).toUpperCase(), date: day(e.updated) }); }
  for (const d of o.dirs || []) { const base = d.replace(/\/?$/, '/'); for (const l of String(await get(base + 'changes.csv', 'text') || '').split('\n')) { const m = /^"?([^",]+\.json)"?,"?(\d{4}-\d{2}-\d{2})/.exec(l.trim()); if (m) docs.push({ url: base + m[1], id: m[1].replace(/^.*\/|\.json$/g, '').toUpperCase(), date: m[2] }); } }
  docs = docs.filter(x => x.id && c.isNew(x.id, x.date));
  return (await pool(docs.slice(0, c.limit || o.max || 1500), 5, async x => { const got = parseCsaf(await get(x.url, 'json'), '', o.own); c.done(x.id, x.date); return got; })).flat().filter(x => x && !x.error);
}
/* a list of OSV records (all.json) with one file per id beside it: the newest changes first */
async function osvList(c, base, listFile, link, max) {
  /* asked for anything: one of these servers refuses a request that insists on JSON, and serves JSON all the same */
  const rows = list(await get(base + listFile, 'json', '*/*')).map(r => ({ id: line(r.id, 80), date: day(r.modified) })).filter(r => r.id && c.isNew(r.id, r.date)).sort((a, b) => b.date.localeCompare(a.date));
  return (await pool(rows.slice(0, c.limit || (max || 2500) * (c.first ? 2 : 1)), 8, async r => { const got = parseOsv(await get(base + encodeURIComponent(r.id) + '.json', 'json', '*/*'), link); c.done(r.id, r.date); return got; })).flat().filter(x => x && !x.error);
}
/* an RSS or Atom feed of advisories. A feed names few CVE ids itself, so with follow the page
   each item links to is read too and the CVE ids are picked out of it. */
async function feedSource(c, o) {
  const items = parseFeed(await get(o.url, 'text', 'application/rss+xml, application/atom+xml, application/xml, text/xml')).map(it => Object.assign(it, { id: line(o.id(it), 60) })).filter(it => it.id && /^https:\/\//.test(it.link) && c.isNew(it.id, it.date));
  return (await pool(items.slice(0, c.limit || o.max || 200), 3, async it => { let text = it.title + ' ' + it.text;
    if (o.follow) text += ' ' + String(await get(typeof o.follow === 'function' ? o.follow(it) : it.link, 'text', 'text/html, application/xml') || '');
    const e = { id: it.id, u: it.link, d: it.date, t: it.title }, got = cvesIn(text).slice(0, 2500).map(cve => entry(cve, e)).filter(Boolean); c.done(it.id, it.date || isoDay(c.now)); return got; })).flat().filter(x => x && !x.error);
}

/* ================= sources: who, where, and how much of it one run reads ================= */
const SOURCES = [
  { key: 'euvd', name: 'EUVD (ENISA)', home: 'https://euvd.enisa.europa.eu/', kind: 'government', mode: 'incremental',
    note: 'Exploited and critical lists, and everything published or updated in the look-back window. Grows run by run.',
    async run(c) { const api = 'https://euvdservices.enisa.europa.eu/api/'; let items = [];
      for (const ep of ['exploitedvulnerabilities', 'criticalvulnerabilities', 'lastvulnerabilities']) items = items.concat(list(await get(api + ep, 'json')));
      /* the search answers at most a hundred pages, so the window is walked a week at a time,
         newest first and unhurried; if ENISA stops answering part-way, what came so far is kept */
      try { for (let end = c.now + 864e5; end > c.now - c.days * 864e5; end -= 7 * 864e5) { const from = isoDay(Math.max(end - 7 * 864e5, c.now - c.days * 864e5)), to = isoDay(end);
          for (let page = 0; page < (c.limit ? 1 : 100); page++) { const r = await get(api + 'search?fromDate=' + from + '&toDate=' + to + '&size=100&page=' + page, 'json'); const got = list(obj(r).items); items = items.concat(got); if (got.length < 100) break; await new Promise(z => setTimeout(z, 250)); }
          if (c.limit) break; } }
      catch (e) { if (!items.length) throw e; c.warn('the dated search stopped early (' + e.message + '); the lists and the weeks read so far were kept'); }
      return parseEuvd(items); } },
  { key: 'cisa-ics', name: 'CISA ICS advisories', home: 'https://www.cisa.gov/news-events/ics-advisories', kind: 'government', mode: 'incremental',
    note: 'Industrial and medical control system advisories, from CISA\'s CSAF repository.',
    async run(c) { const base = 'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/';
      const files = String(await get(base + 'index.txt', 'text')).split('\n').map(s => s.trim()).filter(s => /^\d{4}\/[\w.-]+\.json$/.test(s)).filter(f => !c.have.has(f.replace(/^.*\/|\.json$/g, '').toUpperCase()));
      return (await pool(files.slice(0, c.limit || 6000), 8, async f => parseCsaf(await get(base + f, 'json'), '', 'https://www.cisa.gov/'))).flat().filter(x => x && !x.error); } },
  { key: 'ncsc-nl', name: 'NCSC-NL', home: 'https://advisories.ncsc.nl/', kind: 'government', mode: 'incremental',
    note: 'Dutch national CERT advisories (CSAF).',
    async run(c) { const base = 'https://advisories.ncsc.nl/csaf/v2/';
      const rows = String(await get(base + 'changes.csv', 'text')).split('\n').map(l => /^"([^"]+\.json)","(\d{4}-\d{2}-\d{2})/.exec(l)).filter(Boolean).filter(m => (c.have.get(m[1].replace(/^.*\/|\.json$/g, '').toUpperCase()) || '') < m[2]);
      return (await pool(rows.slice(0, c.limit || 3000), 6, async m => { const id = m[1].replace(/^.*\/|\.json$/g, '').toUpperCase(); return parseCsaf(await get(base + m[1], 'json'), 'https://advisories.ncsc.nl/advisory?id=' + id); })).flat().filter(x => x && !x.error); } },
  { key: 'bsi', name: 'BSI (CERT-Bund)', home: 'https://wid.cert-bund.de/', kind: 'government', mode: 'incremental',
    note: 'German federal advisories from the WID portal, newest first, back through the look-back window.',
    async run(c) { let out = []; const stop = isoDay(c.now - c.days * 864e5);
      for (let page = 0; page < (c.limit ? 1 : 60); page++) { const r = await get('https://wid.cert-bund.de/content/public/securityAdvisory?size=100&page=' + page + '&sort=published%2Cdesc', 'json'); const got = list(obj(r).content); out = out.concat(parseBsi(got)); if (got.length < 100 || got.every(a => day(a.published) < stop)) break; }
      return out; } },
  { key: 'cert-fr', name: 'CERT-FR (ANSSI)', home: 'https://www.cert.ssi.gouv.fr/', kind: 'government', mode: 'incremental',
    note: 'French national CERT: the avis and alertes in its current feeds. Grows run by run.',
    async run(c) { let links = [];
      for (const feed of ['avis', 'alerte']) { const xml = String(await get('https://www.cert.ssi.gouv.fr/' + feed + '/feed/', 'text', 'application/xml') || ''); for (const m of xml.matchAll(/<link>(https:\/\/[^<\s]+\/(?:avis|alerte)\/CERTFR-\d{4}-[A-Z]{3}-\d+\/)<\/link>/g)) links.push(m[1]); }
      links = [...new Set(links)];
      return (await pool(links.slice(0, c.limit || 400), 4, async u => parseCertFr(await get(u + 'json/', 'json'), u))).flat().filter(x => x && !x.error); } },
  { key: 'cert-cc', name: 'CERT/CC', home: 'https://kb.cert.org/vuls/', kind: 'government', mode: 'incremental',
    note: 'Vulnerability notes of the look-back years. Grows run by run.',
    async run(c) { let ids = []; const y = new Date(c.now).getUTCFullYear();
      for (let k = 0; k < c.years; k++) { const s = await get('https://kb.cert.org/vuls/api/' + (y - k) + '/summary/', 'json'); for (const n of (Array.isArray(obj(s).notes) ? s.notes : [])) { const m = /^VU#(\d+)$/.exec(String(n)); if (m) ids.push(m[1]); } }
      ids = [...new Set(ids)].filter((id, i) => !c.have.has('VU#' + id) || i < 40); /* the newest are read again: notes get updated */
      return (await pool(ids.slice(0, c.limit || 2000), 3, async id => parseCertCc(await get('https://kb.cert.org/vuls/api/' + id + '/', 'json')))).flat().filter(x => x && !x.error); } },
  { key: 'cisa-va', name: 'CISA vulnerability advisories', home: 'https://www.cisa.gov/', kind: 'government', mode: 'incremental',
    note: 'CISA advisories outside industrial control systems, from its CSAF repository.',
    async run(c) { return csafDocs(c, { feeds: ['https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/cisa-csaf-it-feed-tlp-white.json'], own: 'https://www.cisa.gov/' }); } },
  { key: 'cert-eu', name: 'CERT-EU', home: 'https://cert.europa.eu/publications/security-advisories/', kind: 'government', mode: 'incremental',
    note: 'The EU institutions\' CERT: the advisories in its feed, with the CVE ids of each advisory page. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://cert.europa.eu/publications/security-advisories-rss', follow: true, id: it => 'CERT-EU-' + ((/security-advisories\/(\d{4}-\d+)/.exec(it.link) || [])[1] || '') }).then(a => a.filter(x => x.e.id !== 'CERT-EU-')); } },
  { key: 'cccs', name: 'Canadian Centre for Cyber Security', home: 'https://www.cyber.gc.ca/en/alerts-advisories', kind: 'government', mode: 'incremental',
    note: 'Canada\'s alerts and advisories in its feed, with the CVE ids of each page. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en', follow: true, id: it => (/\((A[VL]\d{2}-\d+)\)/.exec(it.title) || [])[1] || it.link.replace(/\/$/, '').split('/').pop() }); } },
  { key: 'incibe', name: 'INCIBE-CERT', home: 'https://www.incibe.es/incibe-cert/alerta-temprana/avisos', kind: 'government', mode: 'incremental',
    note: 'Spain\'s national CERT: the avisos in its feed, with the CVE ids of each page. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed', follow: true, id: it => it.link.replace(/\/$/, '').split('/').pop() }); } },
  { key: 'jpcert', name: 'JPCERT/CC', home: 'https://www.jpcert.or.jp/english/', kind: 'government', mode: 'incremental',
    note: 'Japan\'s coordination centre: the alerts in its English feed, with the CVE ids of each page. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://www.jpcert.or.jp/english/rss/jpcert-en.rdf', follow: true, id: it => 'JPCERT-' + ((/\/(at\d+)\.html/.exec(it.link) || [])[1] || '').toUpperCase() }).then(a => a.filter(x => x.e.id !== 'JPCERT-')); } },
  { key: 'hkcert', name: 'HKCERT', home: 'https://www.hkcert.org/security-bulletin', kind: 'government', mode: 'incremental',
    note: 'Hong Kong\'s CERT: the security bulletins in its feed, with the CVE ids of each page. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://www.hkcert.org/getrss/security-bulletin', follow: true, id: it => it.link.replace(/\/$/, '').split('/').pop() }); } },
  { key: 'govcert-hk', name: 'GovCERT.HK', home: 'https://www.govcert.gov.hk/en/alerts.php', kind: 'government', mode: 'incremental',
    note: 'The Hong Kong government\'s security alerts, with the CVE ids of each alert page. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://www.govcert.gov.hk/en/rss_security_alerts.xml', follow: true, id: it => (/\((A\d{2}-\d{2}-\d{2})\)/.exec(it.title) || [])[1] || '' }); } },
  { key: 'jvn', name: 'JVN iPedia (IPA, JPCERT/CC)', home: 'https://jvndb.jvn.jp/en/', kind: 'government', mode: 'incremental',
    note: 'Japan\'s vulnerability database: its yearly files for the look-back years, and its newest entries.',
    async run(c) { let out = []; const y = new Date(c.now).getUTCFullYear(), files = ['jvndb_new.rdf'];
      for (let k = 0; k < (c.limit ? 1 : c.first ? 12 : 2); k++) files.push('years/jvndb_' + (y - k) + '.rdf');
      for (const f of files) { const x = await get('https://jvndb.jvn.jp/en/rss/' + f, 'text', 'application/rdf+xml, application/xml'); if (x) out = out.concat(parseJvn(x)); } return out; } },
  { key: 'msrc', name: 'Microsoft (MSRC)', home: 'https://msrc.microsoft.com/update-guide/', kind: 'vendor', mode: 'incremental',
    note: 'Monthly security update documents of the look-back months. Grows run by run.',
    async run(c) { const up = await get('https://api.msrc.microsoft.com/cvrf/v3.0/updates', 'json');
      const docs = list(obj(up).value).filter(d => /^\d{4}-[A-Z][a-z]{2}$/.test(line(d.ID, 12))).sort((a, b) => String(b.InitialReleaseDate).localeCompare(String(a.InitialReleaseDate))).slice(0, c.limit ? 1 : c.months);
      let out = []; for (const d of docs) out = out.concat(parseMsrc(await get('https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/' + d.ID, 'json'))); return out; } },
  { key: 'debian', name: 'Debian', home: 'https://security-tracker.debian.org/', kind: 'distribution', mode: 'full',
    note: 'The whole security tracker: per package, the fixed version in each release.',
    async run() { return parseDebian(await get('https://security-tracker.debian.org/tracker/data/json', 'json')); } },
  { key: 'alpine', name: 'Alpine Linux', home: 'https://security.alpinelinux.org/', kind: 'distribution', mode: 'full',
    note: 'The six newest releases and edge, main and community.',
    async run(c) { const html = String(await get('https://secdb.alpinelinux.org/', 'text') || '');
      const rel = [...new Set([...html.matchAll(/href="(v\d+\.\d+)\/"/g)].map(m => m[1]))].sort((a, b) => a.slice(1).split('.').map(Number).reduce((s, n) => s * 1000 + n, 0) - b.slice(1).split('.').map(Number).reduce((s, n) => s * 1000 + n, 0)).slice(-6).concat('edge');
      let out = []; for (const r of (c.limit ? rel.slice(-2) : rel)) for (const repo of ['main', 'community']) { const j = await get('https://secdb.alpinelinux.org/' + r + '/' + repo + '.json', 'json'); if (j) out = out.concat(parseSecdb(j, r === 'edge' ? 'edge' : r.slice(1), 'https://security.alpinelinux.org/vuln/')); }
      return out; } },
  { key: 'arch', name: 'Arch Linux', home: 'https://security.archlinux.org/', kind: 'distribution', mode: 'full',
    note: 'Every vulnerability group of the security tracker.',
    async run() { return parseArch(await get('https://security.archlinux.org/issues/all.json', 'json')); } },
  { key: 'wolfi', name: 'Wolfi', home: 'https://wolfi.dev/', kind: 'distribution', mode: 'full',
    note: 'The Wolfi security database.',
    async run() { return parseSecdb(await get('https://packages.wolfi.dev/os/security.json', 'json'), 'wolfi', 'https://images.chainguard.dev/security/'); } },
  { key: 'chainguard', name: 'Chainguard', home: 'https://images.chainguard.dev/security/', kind: 'vendor', mode: 'full',
    note: 'The Chainguard packages security database.',
    async run() { return parseSecdb(await get('https://packages.cgr.dev/chainguard/security.json', 'json'), 'chainguard', 'https://images.chainguard.dev/security/'); } },
  { key: 'suse', name: 'SUSE', home: 'https://www.suse.com/security/cve/', kind: 'distribution', mode: 'incremental',
    note: 'SUSE and openSUSE: one document per CVE, newest changes first, a few thousand per run. Grows run by run.',
    async run(c) { const base = 'https://ftp.suse.com/pub/projects/security/csaf-vex/';
      const rows = String(await get(base + 'changes.csv', 'text')).split('\n').map(l => /^"(\d{4}\/cve-(\d{4}-\d{4,})\.json)","(\d{4}-\d{2}-\d{2})/.exec(l)).filter(Boolean).filter(m => (c.have.get('CVE-' + m[2]) || '') < m[3]);
      return (await pool(rows.slice(0, c.limit || (c.first ? 6000 : 2500)), 6, async m => parseSuseVex(await get(base + m[1], 'json')))).flat().filter(x => x && !x.error); } },
  { key: 'rocky', name: 'Rocky Linux', home: 'https://errata.rockylinux.org/', kind: 'distribution', mode: 'full',
    note: 'Every Rocky Linux advisory, from the project\'s own errata service.',
    async run(c) { const out = []; for (let page = 1; page <= (c.limit ? 1 : 400); page++) { const r = await get('https://apollo.build.resf.org/api/v3/osv/?page=' + page + '&size=' + (c.limit ? 20 : 100), 'json'); const got = list(obj(r).advisories); for (const a of got) out.push(...parseOsv(a, x => 'https://errata.rockylinux.org/' + line(x.id, 40))); if (got.length < (c.limit ? 20 : 100)) break; } return out; } },
  { key: 'oracle', name: 'Oracle Linux', home: 'https://linux.oracle.com/security/', kind: 'distribution', mode: 'incremental',
    note: 'ELSA advisories of the look-back years, from Oracle\'s OVAL files. Needs the bzip2 command.',
    async run(c) { let out = []; const y = new Date(c.now).getUTCFullYear();
      for (let k = 0; k < (c.limit ? 1 : c.years); k++) { const buf = await get('https://linux.oracle.com/security/oval/com.oracle.elsa-' + (y - k) + '.xml.bz2', 'buffer'); if (!buf) continue; out = out.concat(parseOracleOval(bunzip(buf).toString('utf8'))); }
      return out; } },
  { key: 'azure-linux', name: 'Azure Linux', home: 'https://github.com/microsoft/AzureLinuxVulnerabilityData', kind: 'distribution', mode: 'full',
    note: 'Microsoft\'s Azure Linux vulnerability data, from its own repository.',
    async run() { const out = []; for (const f of unzip(await get('https://codeload.github.com/microsoft/AzureLinuxVulnerabilityData/zip/refs/heads/main', 'buffer'))) { const m = /^[^/]+\/(osv\/AZL-\d+\.json)$/.exec(f.name); if (!m) continue; let rec; try { rec = JSON.parse(f.read().toString('utf8')); } catch (e) { continue; } out.push(...parseOsv(rec, 'https://github.com/microsoft/AzureLinuxVulnerabilityData/blob/main/' + m[1])); } return out; } },
  { key: 'android', name: 'Android', home: 'https://source.android.com/docs/security/bulletin', kind: 'vendor', mode: 'incremental',
    note: 'Android, Pixel and Wear security bulletin records, as the Android team publishes them.',
    async run(c) { const base = 'https://storage.googleapis.com/android-osv/'; let keys = [], marker = '';
      for (let page = 0; page < 60; page++) { const xml = String(await get(base + '?marker=' + encodeURIComponent(marker), 'text', 'application/xml') || ''); for (const m of xml.matchAll(/<Key>([A-Z]{3}-A-\d+\.json)<\/Key>/g)) keys.push(m[1]); marker = (/<NextMarker>([^<]+)<\/NextMarker>/.exec(xml) || [])[1] || ''; if (!marker) break; }
      keys = keys.filter(k => !c.have.has(k.replace(/\.json$/, '')));
      return (await pool(keys.slice(0, c.limit || 8000), 12, async k => parseAndroid(await get(base + k, 'json')))).flat().filter(x => x && !x.error); } },
  { key: 'bellsoft', name: 'BellSoft', home: 'https://docs.bell-sw.com/security/', kind: 'vendor', mode: 'full',
    note: 'BellSoft advisories for its Java runtimes and Alpaquita Linux, from its own repository.',
    async run() { return osvZip('https://codeload.github.com/bell-sw/osv-database/zip/refs/heads/master', /^[^/]+\/(BELL-[\w-]+\/BELL-[\w.-]+\.json)$/, () => r => { const a = list(r.references).find(x => x.type === 'ADVISORY' && /^https:\/\/docs\.bell-sw\.com\//.test(line(x.url, 200))); return a ? a.url : 'https://docs.bell-sw.com/security/'; }); } },
  { key: 'cleanstart', name: 'CleanStart', home: 'https://github.com/cleanstart-dev/cleanstart-security-advisories', kind: 'vendor', mode: 'full',
    note: 'CleanStart advisories, from its own repository.',
    async run() { return osvZip('https://codeload.github.com/cleanstart-dev/cleanstart-security-advisories/zip/refs/heads/main', /^[^/]+\/(advisories\/\d{4}\/CLEANSTART-[\w.-]+\.json)$/, p => 'https://github.com/cleanstart-dev/cleanstart-security-advisories/blob/main/' + p); } },
  { key: 'siemens', name: 'Siemens ProductCERT', home: 'https://www.siemens.com/cert/advisories', kind: 'vendor', mode: 'incremental',
    note: 'Siemens ProductCERT advisories (CSAF), from its own address.',
    async run(c) { return csafDocs(c, { feeds: ['https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json'], own: 'https://cert-portal.siemens.com/', max: 600 }); } },
  { key: 'abb', name: 'ABB', home: 'https://global.abb/group/en/technology/cyber-security/alerts-and-notifications', kind: 'vendor', mode: 'incremental',
    note: 'ABB advisories (CSAF), from its own address.',
    async run(c) { return csafDocs(c, { feeds: ['https://psirt.abb.com/csaf/abb-csaf-feed-tlp-white.json'], own: 'https://search.abb.com/' }); } },
  { key: 'sick', name: 'SICK', home: 'https://www.sick.com/psirt', kind: 'vendor', mode: 'incremental',
    note: 'SICK advisories (CSAF), from its own address.',
    async run(c) { return csafDocs(c, { feeds: ['https://www.sick.com/.well-known/csaf/white/csaf-feed-tlp-white.json'], own: 'https://www.sick.com/' }); } },
  { key: 'schneider', name: 'Schneider Electric', home: 'https://www.se.com/ww/en/work/support/cybersecurity/security-notifications.jsp', kind: 'vendor', mode: 'incremental',
    note: 'Schneider Electric advisories (CSAF), from its own address.',
    async run(c) { return csafDocs(c, { dirs: ['https://www.se.com/.well-known/csaf/'], own: 'https://www.se.com/' }); } },
  { key: 'open-xchange', name: 'Open-Xchange', home: 'https://documentation.open-xchange.com/appsuite/security/advisories/', kind: 'vendor', mode: 'incremental',
    note: 'Open-Xchange App Suite and Dovecot advisories (CSAF).',
    async run(c) { return csafDocs(c, { dirs: ['https://documentation.open-xchange.com/appsuite/security/advisories/csaf/', 'https://documentation.open-xchange.com/dovecot/security/advisories/csaf/'], own: 'https://documentation.open-xchange.com/' }); } },
  { key: 'nozomi', name: 'Nozomi Networks', home: 'https://security.nozominetworks.com/', kind: 'vendor', mode: 'incremental',
    note: 'Nozomi Networks advisories (CSAF), from its own address.',
    async run(c) { return csafDocs(c, { feeds: ['https://security.nozominetworks.com/csaf/feed-tlp-white.json'], own: 'https://security.nozominetworks.com/' }); } },
  { key: 'kunbus', name: 'KUNBUS', home: 'https://psirt.kunbus.com/', kind: 'vendor', mode: 'incremental',
    note: 'KUNBUS advisories (CSAF), from its own address.',
    async run(c) { return csafDocs(c, { feeds: ['https://psirt.kunbus.com/.well-known/csaf/white/csaf-feed-tlp-white.json'], own: 'https://psirt.kunbus.com/' }); } },
  { key: 'stackable', name: 'Stackable', home: 'https://advisories.stackable.tech/', kind: 'vendor', mode: 'incremental',
    note: 'Stackable advisories (CSAF), from its own address.',
    async run(c) { return csafDocs(c, { dirs: ['https://advisories.stackable.tech/csaf/v2/advisories/'], own: 'https://advisories.stackable.tech/' }); } },
  { key: 'intevation', name: 'Intevation', home: 'https://intevation.de/', kind: 'vendor', mode: 'incremental',
    note: 'Intevation advisories (CSAF), from its own address.',
    async run(c) { return csafDocs(c, { feeds: ['https://intevation.de/.well-known/csaf/white/csaf-feed-tlp-white.json'], own: 'https://intevation.de/' }); } },
  { key: 'innomic', name: 'IDS Innomic', home: 'https://www.innomic.com/', kind: 'vendor', mode: 'incremental',
    note: 'IDS Innomic advisories (CSAF), from its own address.',
    async run(c) { return csafDocs(c, { dirs: ['https://www.innomic.com/.well-known/csaf/white/'], own: 'https://www.innomic.com/' }); } },
  { key: 'paloalto', name: 'Palo Alto Networks', home: 'https://security.paloaltonetworks.com/', kind: 'vendor', mode: 'incremental',
    note: 'Palo Alto Networks security advisories, newest first.',
    async run(c) { let out = []; for (let page = 0; page < (c.limit ? 1 : c.first ? 40 : 3); page++) { const got = list(await get('https://security.paloaltonetworks.com/json/?limit=100&page=' + (page + 1) + '&sort=-date', 'json')); out = out.concat(parsePaloAlto(got)); if (got.length < 100) break; } return out; } },
  { key: 'fortinet', name: 'Fortinet (FortiGuard PSIRT)', home: 'https://www.fortiguard.com/psirt', kind: 'vendor', mode: 'incremental',
    note: 'The advisories in FortiGuard\'s feed, each read from its CSAF document. Grows run by run.',
    async run(c) { const xml = String(await get('https://filestore.fortinet.com/fortiguard/rss/ir.xml', 'text', 'application/xml') || ''), docs = [];
      for (const m of xml.matchAll(/<item>[\s\S]*?<\/item>/g)) { const link = (/<link>(https:\/\/[^<\s]+)<\/link>/.exec(m[0]) || [])[1], doc = (/<csaf:link>(https:\/\/filestore\.fortinet\.com\/[^<\s]+\.json)<\/csaf:link>/.exec(m[0]) || [])[1], id = ((/(FG-IR-\d+-\d+)/i.exec(link || '') || [])[1] || '').toUpperCase(); if (link && doc && id && c.isNew(id, '')) docs.push({ id, link, doc }); }
      return (await pool(docs.slice(0, c.limit || 200), 4, async d => { const got = parseCsaf(await get(d.doc, 'json'), d.link, 'https://fortiguard.fortinet.com/').map(x => { x.e.u = d.link; return x; }); c.done(d.id, isoDay(c.now)); return got; })).flat().filter(x => x && !x.error); } },
  { key: 'oracle-cpu', name: 'Oracle security alerts', home: 'https://www.oracle.com/security-alerts/', kind: 'vendor', mode: 'incremental',
    note: 'Oracle Critical Patch Updates and security alerts in its feed, with the CVE ids of each page. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml', follow: true, max: 40, id: it => (/\/([\w-]+)\.html?$/.exec(it.link.trim()) || [])[1] || '' }); } },
  { key: 'aws', name: 'AWS security bulletins', home: 'https://aws.amazon.com/security/security-bulletins/', kind: 'vendor', mode: 'incremental',
    note: 'The bulletins in the AWS feed. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://aws.amazon.com/security/security-bulletins/rss/feed/', id: it => it.link.replace(/\/$/, '').split('/').pop() }); } },
  { key: 'gcp', name: 'Google Cloud (GKE) bulletins', home: 'https://cloud.google.com/kubernetes-engine/security-bulletins', kind: 'vendor', mode: 'incremental',
    note: 'The Kubernetes Engine security bulletins in Google Cloud\'s feed. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://cloud.google.com/feeds/kubernetes-engine-security-bulletins.xml', id: it => (/(GCP-\d{4}-\d+)/i.exec(it.title + ' ' + it.link) || [])[1] || '' }); } },
  { key: 'tuxcare', name: 'TuxCare', home: 'https://cve.tuxcare.com/', kind: 'vendor', mode: 'full',
    note: 'TuxCare extended-support advisories, from its own repository.',
    async run() { return osvZip('https://codeload.github.com/cloudlinux/tuxcare-osv/zip/refs/heads/main', /^[^/]+\/(data\/.+\/[A-Z]+-[\w.:-]+\.json)$/, p => 'https://github.com/cloudlinux/tuxcare-osv/blob/main/' + p); } },
  { key: 'docker-dhi', name: 'Docker Hardened Images', home: 'https://github.com/docker-hardened-images/advisories', kind: 'vendor', mode: 'full',
    note: 'Docker Hardened Images advisories, from their own repository.',
    async run() { return osvZip('https://codeload.github.com/docker-hardened-images/advisories/zip/refs/heads/main', /^[^/]+\/(.+\.json)$/, p => 'https://github.com/docker-hardened-images/advisories/blob/main/' + p); } },
  { key: 'echo', name: 'Echo', home: 'https://advisory.echohq.com/', kind: 'vendor', mode: 'incremental',
    note: 'Echo advisories, the newest changes first, a few thousand per run. Grows run by run.',
    async run(c) { return osvList(c, 'https://advisory.echohq.com/osv/', 'all.json', 'https://advisory.echohq.com/'); } },
  { key: 'root', name: 'Root', home: 'https://www.root.io/', kind: 'vendor', mode: 'incremental',
    note: 'Root patch advisories, the newest changes first, a few thousand per run. Grows run by run.',
    async run(c) { return osvList(c, 'https://api.root.io/external/osv/', 'all.json', 'https://www.root.io/'); } },
  { key: 'openeuler', name: 'openEuler', home: 'https://www.openeuler.org/en/security/security-bulletins/', kind: 'distribution', mode: 'incremental',
    note: 'openEuler security advisories, the newest changes first, a few thousand per run. Grows run by run.',
    async run(c) { return osvList(c, 'https://repo.openeuler.org/security/data/osv/', 'all.json', r => 'https://www.openeuler.org/en/security/security-bulletins/detail/?id=' + encodeURIComponent(line(r.id, 40).replace(/^OESA-/, 'openEuler-SA-'))); } },
  { key: 'mageia', name: 'Mageia', home: 'https://advisories.mageia.org/', kind: 'distribution', mode: 'incremental',
    note: 'Mageia security advisories, the newest changes first. Grows run by run.',
    async run(c) { return osvList(c, 'https://advisories.mageia.org/', 'vulns.json', r => 'https://advisories.mageia.org/' + encodeURIComponent(line(r.id, 40)) + '.html'); } },
  { key: 'photon', name: 'Photon OS', home: 'https://github.com/vmware/photon/wiki/Security-Advisories', kind: 'distribution', mode: 'full',
    note: 'Photon OS 4.0 and 5.0: the package version that fixed each CVE.',
    async run(c) { let out = []; for (const rel of (c.limit ? ['5.0'] : ['5.0', '4.0'])) out = out.concat(parsePhoton(await get('https://packages.vmware.com/photon/photon_cve_metadata/cve_data_photon' + rel + '.json', 'json'), rel)); return out; } },
  { key: 'freebsd', name: 'FreeBSD (VuXML)', home: 'https://vuxml.freebsd.org/freebsd/', kind: 'distribution', mode: 'full',
    note: 'The FreeBSD ports and base system vulnerability database. Needs the xz command.',
    async run() { return parseVuxml(unpack('xz', await get('https://vuxml.freebsd.org/freebsd/vuln.xml.xz', 'buffer')).toString('utf8')); } },
  { key: 'gentoo', name: 'Gentoo', home: 'https://security.gentoo.org/glsa/', kind: 'distribution', mode: 'incremental',
    note: 'The GLSA advisories in Gentoo\'s feed, each read from its own file. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://security.gentoo.org/glsa/feed.rss', id: it => 'GLSA-' + ((/glsa\/(\d{6}-\d+)/.exec(it.link) || [])[1] || ''), follow: it => 'https://gitweb.gentoo.org/data/glsa.git/plain/glsa-' + ((/glsa\/(\d{6}-\d+)/.exec(it.link) || [])[1] || '') + '.xml' }).then(a => a.filter(x => x.e.id !== 'GLSA-')); } },
  { key: 'xen', name: 'Xen Project', home: 'https://xenbits.xen.org/xsa/', kind: 'project', mode: 'full',
    note: 'Every Xen security advisory, from the project\'s own list.',
    async run() { return parseXen(await get('https://xenbits.xen.org/xsa/xsa.json', 'json')); } },
  { key: 'nodejs', name: 'Node.js', home: 'https://nodejs.org/en/about/security-reporting', kind: 'project', mode: 'full',
    note: 'Node.js core vulnerabilities, from the security working group\'s repository.',
    async run() { return parseNodejs(await get('https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json', 'json')); } },
  { key: 'python-psf', name: 'Python (PSF)', home: 'https://github.com/psf/advisory-database', kind: 'project', mode: 'full',
    note: 'CPython advisories from the Python Software Foundation\'s own repository.',
    async run() { return osvZip('https://codeload.github.com/psf/advisory-database/zip/refs/heads/main', /^[^/]+\/(advisories\/.+\/PSF-[\w.-]+\.json)$/, p => 'https://github.com/psf/advisory-database/blob/main/' + p); } },
  { key: 'rustsec', name: 'RustSec', home: 'https://rustsec.org/', kind: 'project', mode: 'full',
    note: 'The Rust advisory database, from its own repository.',
    async run() { return osvZip('https://codeload.github.com/rustsec/advisory-db/zip/refs/heads/osv', /^[^/]+\/(.+\/RUSTSEC-[\w.-]+\.json)$/, () => r => 'https://rustsec.org/advisories/' + line(r.id, 40) + '.html'); } },
  { key: 'packagist', name: 'Packagist', home: 'https://packagist.org/', kind: 'project', mode: 'incremental',
    note: 'The PHP registry\'s security advisories changed in the look-back window. Grows run by run.',
    async run(c) { return parsePackagist(await get('https://packagist.org/api/security-advisories/?updatedSince=' + Math.floor((c.now - (c.first ? 3650 : c.days) * 864e5) / 1000), 'json')); } },
  { key: 'drupal', name: 'Drupal', home: 'https://www.drupal.org/security', kind: 'project', mode: 'full',
    note: 'Drupal core and contributed project advisories, from the security team\'s own repository.',
    async run() { return osvZip('https://codeload.github.com/DrupalSecurityTeam/drupal-advisory-database/zip/refs/heads/main', /^[^/]+\/(advisories\/.+\/DRUPAL-[\w.-]+\.json)$/, p => r => { const a = list(r.references).find(x => /^https:\/\/www\.drupal\.org\//.test(line(x.url, 200))); return a ? a.url : 'https://github.com/DrupalSecurityTeam/drupal-advisory-database/blob/main/' + p; }); } },
  { key: 'jenkins', name: 'Jenkins', home: 'https://www.jenkins.io/security/advisories/', kind: 'project', mode: 'incremental',
    note: 'The security advisories in the Jenkins feed, with the CVE ids of each advisory page. Grows run by run.',
    async run(c) { return feedSource(c, { url: 'https://www.jenkins.io/security/advisories/rss.xml', follow: true, id: it => 'JENKINS-' + ((/advisory\/(\d{4}-\d{2}-\d{2})/.exec(it.link) || [])[1] || '') }).then(a => a.filter(x => x.e.id !== 'JENKINS-')); } },
  { key: 'haskell', name: 'Haskell', home: 'https://github.com/haskell/security-advisories', kind: 'project', mode: 'full',
    note: 'The Haskell security response team\'s advisories, from its own repository.',
    async run() { return osvZip('https://codeload.github.com/haskell/security-advisories/zip/refs/heads/generated/osv-export', /^[^/]+\/(.+\/HSEC-[\w.-]+\.json)$/, p => 'https://github.com/haskell/security-advisories/blob/generated/osv-export/' + p); } },
  { key: 'julia', name: 'Julia', home: 'https://github.com/JuliaLang/SecurityAdvisories.jl', kind: 'project', mode: 'full',
    note: 'Julia package advisories, from the project\'s own repository.',
    async run() { return osvZip('https://codeload.github.com/JuliaLang/SecurityAdvisories.jl/zip/refs/heads/generated/osv', /^[^/]+\/(.+\/JLSEC-[\w.-]+\.json)$/, p => 'https://github.com/JuliaLang/SecurityAdvisories.jl/blob/generated/osv/' + p); } },
  { key: 'ocaml', name: 'OCaml', home: 'https://github.com/ocaml/security-advisories', kind: 'project', mode: 'full',
    note: 'OCaml advisories, from the project\'s own repository.',
    async run() { return osvZip('https://codeload.github.com/ocaml/security-advisories/zip/refs/heads/generated-osv', /^[^/]+\/(.+\/OSEC-[\w.-]+\.json)$/, p => 'https://github.com/ocaml/security-advisories/blob/generated-osv/' + p); } },
  { key: 'erlang', name: 'Erlang Ecosystem Foundation', home: 'https://cna.erlef.org/', kind: 'project', mode: 'incremental',
    note: 'Erlang and Elixir advisories from the foundation\'s own CNA. Grows run by run.',
    async run(c) { return osvList(c, 'https://cna.erlef.org/osv/', 'all.json', r => 'https://cna.erlef.org/cves/' + encodeURIComponent(line(r.id, 40).replace(/^EEF-/, '')) + '.html', 600); } },
  { key: 'apple', name: 'Apple', home: 'https://support.apple.com/en-us/100100', kind: 'vendor', mode: 'incremental',
    note: 'Apple security releases, with the CVE ids each release page lists. Grows run by run.',
    async run(c) { const top = String(await get('https://support.apple.com/en-us/100100', 'text', 'text/html') || ''); let rows = parseAppleIndex(top);
      /* the first run also walks the pages of earlier years the index links to */
      if (c.first && !c.limit) for (const m of top.matchAll(/href="(https:\/\/support\.apple\.com\/en-us\/\d{6})"[^>]*>Apple security updates \(/g)) { const older = await get(m[1], 'text', 'text/html'); if (older) rows = rows.concat(parseAppleIndex(older)); }
      rows = rows.filter((r, i) => rows.findIndex(x => x.id === r.id) === i && c.isNew(r.id, r.date));
      return (await pool(rows.slice(0, c.limit || (c.first ? 1500 : 80)), 3, async r => { const e = { id: r.id, u: r.url, d: r.date, t: r.name }, got = cvesIn(await get(r.url, 'text', 'text/html')).map(cve => entry(cve, e)).filter(Boolean); c.done(r.id, r.date || isoDay(c.now)); return got; })).flat().filter(x => x && !x.error); } },
  { key: 'minimos', name: 'MinimOS', home: 'https://packages.mini.dev/advisories/osv/', kind: 'distribution', mode: 'incremental',
    note: 'MinimOS advisories: about 190,000 single files, read 2,500 a night with the newest changes first. Fills in over weeks.',
    async run(c) { return osvList(c, 'https://packages.mini.dev/advisories/osv/', 'all.json', 'https://packages.mini.dev/advisories/osv/'); } },
  { key: 'go', name: 'Go vulnerability database', home: 'https://pkg.go.dev/vuln/', kind: 'project', mode: 'full',
    note: 'The whole database, from the Go team\'s own archive.',
    async run() { const out = []; for (const f of unzip(await get('https://vuln.go.dev/vulndb.zip', 'buffer'))) { if (!/^ID\/GO-[\w-]+\.json$/.test(f.name)) continue; let rec; try { rec = JSON.parse(f.read().toString('utf8')); } catch (e) { continue; } out.push(...parseOsv(rec, r => 'https://pkg.go.dev/vuln/' + line(r.id, 40))); } return out; } },
  { key: 'bitnami', name: 'Bitnami', home: 'https://github.com/bitnami/vulndb', kind: 'vendor', mode: 'full',
    note: 'The Bitnami vulnerability database, from its own repository.',
    async run() { const out = []; for (const f of unzip(await get('https://codeload.github.com/bitnami/vulndb/zip/refs/heads/main', 'buffer'))) { const m = /^[^/]+\/(data\/[\w.+-]+\/BIT-[\w.+-]+\.json)$/.exec(f.name); if (!m) continue; let rec; try { rec = JSON.parse(f.read().toString('utf8')); } catch (e) { continue; } out.push(...parseOsv(rec, 'https://github.com/bitnami/vulndb/blob/main/' + m[1])); } return out; } },
  { key: 'curl', name: 'curl', home: 'https://curl.se/docs/security.html', kind: 'project', mode: 'full',
    note: 'Every curl advisory, from the project\'s own file.',
    async run() { return list(await get('https://curl.se/docs/vuln.json', 'json')).flatMap(r => parseOsv(r, x => line(obj(x.database_specific).www, 200) || 'https://curl.se/docs/security.html')); } },
  { key: 'kubernetes', name: 'Kubernetes', home: 'https://kubernetes.io/docs/reference/issues-security/official-cve-feed/', kind: 'project', mode: 'full',
    note: 'The official Kubernetes CVE feed.',
    async run() { return parseK8s(await get('https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json', 'json')); } }
];

/* ================= the index on disk ================= */
function load(dir) { const map = new Map(); const root = path.join(dir, 'cve'); if (!fs.existsSync(root)) return map;
  for (const y of fs.readdirSync(root)) for (const f of fs.readdirSync(path.join(root, y))) { if (!f.endsWith('.json')) continue; let j; try { j = JSON.parse(fs.readFileSync(path.join(root, y, f), 'utf8')); } catch (e) { continue; } for (const [cve, arr] of Object.entries(j)) if (CVE_RE.test(cve) && Array.isArray(arr)) map.set(cve, arr.filter(e => e && typeof e.s === 'string' && e.id != null)); }
  return map; }
/* put one source's fresh entries into the index: a full source replaces its own, an incremental one adds */
function merge(map, key, mode, fresh) {
  if (mode === 'full') for (const [cve, arr] of map) { const rest = arr.filter(e => e.s !== key); if (rest.length) map.set(cve, rest); else map.delete(cve); }
  for (const { cve, e } of fresh) { const arr = map.get(cve) || []; const i = arr.findIndex(o => o.s === key && o.id === e.id);
    if (i >= 0) { const old = arr[i]; /* the same package fixed in several releases arrives as several entries: keep every release */ const f = (old.f || []).concat((e.f || []).filter(p => !(old.f || []).some(q => q[0] === p[0]))).slice(0, 10); arr[i] = Object.assign({ s: key }, mode === 'full' ? old : {}, e, f.length ? { f } : {}); }
    else arr.push(Object.assign({ s: key }, e)); map.set(cve, arr); }
}
function write(dir, map, order) {
  const rank = k => { const i = order.indexOf(k); return i < 0 ? 999 : i; }, shards = new Map();
  for (const [cve, arr] of map) { const sh = shardOf(cve); if (!sh || !arr.length) continue; if (!shards.has(sh)) shards.set(sh, []); shards.get(sh).push([cve, arr.slice().sort((a, b) => rank(a.s) - rank(b.s) || String(a.id).localeCompare(String(b.id))).slice(0, 80)]); }
  let written = 0; const keep = new Set();
  for (const [sh, rows] of shards) { rows.sort((a, b) => Number(a[0].split('-')[2]) - Number(b[0].split('-')[2])); const text = '{\n' + rows.map(([cve, arr]) => JSON.stringify(cve) + ':' + JSON.stringify(arr)).join(',\n') + '\n}\n';
    const p = path.join(dir, sh); keep.add(path.resolve(p)); fs.mkdirSync(path.dirname(p), { recursive: true }); if (!fs.existsSync(p) || fs.readFileSync(p, 'utf8') !== text) { fs.writeFileSync(p, text); written++; } }
  const root = path.join(dir, 'cve'); if (fs.existsSync(root)) for (const y of fs.readdirSync(root)) for (const f of fs.readdirSync(path.join(root, y))) { const p = path.resolve(root, y, f); if (f.endsWith('.json') && !keep.has(p)) fs.unlinkSync(p); }
  return { files: shards.size, written };
}

async function once(o) {
  const dir = path.resolve(o.out), now = Date.now(); fs.mkdirSync(dir, { recursive: true });
  const map = load(dir); let prev = {}; try { prev = JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8')); } catch (e) { /* the first run */ }
  const before = new Map(list(prev.sources).map(s => [s.key, s])), report = [];
  for (const src of SOURCES) {
    const was = before.get(src.key) || {};
    const row = { key: src.key, name: src.name, home: src.home, kind: src.kind, mode: src.mode, note: src.note, ok: was.ok === true, fetched: was.fetched || '', error: '', warning: '' };
    if ((o.only.length && !o.only.includes(src.key)) || o.skip.includes(src.key)) { report.push(row); continue; }
    /* what this source already gave, by advisory id and date, so an incremental source reads only what is new */
    const have = new Map(); for (const arr of map.values()) for (const e of arr) if (e.s === src.key) have.set(String(e.id).toUpperCase(), e.d || '');
    const seenFile = path.join(dir, 'state', src.key + '.json'); let seen = {}, touched = false; try { seen = obj(JSON.parse(fs.readFileSync(seenFile, 'utf8'))); } catch (e) { /* nothing read yet */ }
    const own = Object.prototype.hasOwnProperty, isNew = (id, date) => { const k = String(id).toUpperCase(), prev = own.call(seen, k) ? seen[k] : have.get(k); return prev === undefined ? true : !!date && prev < date; }, done = (id, date) => { seen[String(id).toUpperCase()] = date || ''; touched = true; };
    const t0 = Date.now(); lost.n = 0; lost.why = '';
    try { const fresh = await src.run({ now, have, isNew, done, days: o.days, months: o.months, years: o.years, limit: o.limit, first: o.first, warn: m => { row.warning = line(m, 240); console.error('warn ' + src.key.padEnd(11) + row.warning); } });
      if (src.mode === 'full' && !fresh.length) throw new Error('the feed came back empty; keeping what was there');
      if (lost.n) { row.warning = line((row.warning ? row.warning + ' ' : '') + lost.n + ' document' + (lost.n === 1 ? '' : 's') + ' could not be read and will be tried again (' + lost.why + ')', 300); console.error('warn ' + src.key.padEnd(11) + row.warning); }
      merge(map, src.key, src.mode, fresh); if (touched) { fs.mkdirSync(path.dirname(seenFile), { recursive: true }); fs.writeFileSync(seenFile, JSON.stringify(seen) + '\n'); } row.ok = true; row.fetched = new Date(now).toISOString(); console.log('ok   ' + src.key.padEnd(11) + String(fresh.length).padStart(7) + ' entries  ' + ((Date.now() - t0) / 1000).toFixed(1) + ' s'); }
    catch (e) { row.ok = false; row.error = line(e.message, 200); console.error('FAIL ' + src.key.padEnd(11) + row.error); }
    report.push(row);
  }
  const count = {}; const cves = {}; for (const arr of map.values()) { const seen = new Set(); for (const e of arr) { count[e.s] = (count[e.s] || 0) + 1; if (!seen.has(e.s)) { seen.add(e.s); cves[e.s] = (cves[e.s] || 0) + 1; } } }
  for (const r of report) { r.entries = count[r.key] || 0; r.cves = cves[r.key] || 0; }
  const w = write(dir, map, SOURCES.map(s => s.key));
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({ format: 1, built: new Date(now).toISOString(), bucket: BUCKET, cves: map.size, sources: report }, null, 1) + '\n');
  console.log('index ' + map.size + ' CVE ids · ' + w.files + ' files (' + w.written + ' rewritten) · ' + dir);
  return report.filter(r => r.error).length;
}

module.exports = { shardOf, entry, unzip, merge, pool, lost, once, parseEuvd, parseCsaf, parseBsi, parseCertFr, parseCertCc, parseMsrc, parseDebian, parseSecdb, parseArch, parseOsv, parseK8s, parseSuseVex, parseOracleOval, parseAndroid, parseFeed, parseXen, parseNodejs, parsePackagist, parsePaloAlto, parsePhoton, parseVuxml, parseJvn, parseAppleIndex, SOURCES };

if (require.main === module) {
  const a = process.argv.slice(2), val = (k, d) => { const i = a.indexOf(k); return i >= 0 && a[i + 1] !== undefined ? a[i + 1] : d; }, csv = k => String(val(k, '')).split(',').map(s => s.trim()).filter(Boolean), num = (k, d) => { const n = Number(val(k, d)); return Number.isFinite(n) && n > 0 ? n : d; };
  if (a.includes('--list')) { for (const s of SOURCES) console.log(s.key.padEnd(14) + s.kind.padEnd(14) + s.mode.padEnd(12) + s.name + ' · ' + s.home); process.exit(0); }
  const first = a.includes('--first');
  const o = { first, out: val('--out', 'data'), only: csv('--only'), skip: csv('--skip'), limit: a.includes('--limit') ? num('--limit', 20) : 0, days: num('--days', first ? 120 : 14), months: num('--months', first ? 12 : 2), years: num('--years', first ? 5 : 2) };
  const unknown = o.only.concat(o.skip).filter(k => !SOURCES.some(s => s.key === k)); if (unknown.length) { console.error('no such source: ' + unknown.join(', ') + ' (see --list)'); process.exit(2); }
  const every = a.includes('--every') ? num('--every', 24) : 0;
  (async () => { for (;;) { const failed = await once(o); if (!every) process.exit(failed && failed === SOURCES.length ? 1 : 0); console.log('next run in ' + every + ' h'); await new Promise(r => setTimeout(r, every * 3600e3)); } })().catch(e => { console.error(e); process.exit(1); });
}
