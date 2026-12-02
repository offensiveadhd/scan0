#!/usr/bin/env node
/* Asks the NVD whether every vendor:product pair in catalog.js actually exists in the
   CPE dictionary, so an alias never points at a product the NVD has never heard of, and
   whether every entry of every platform family (`platforms`: what "on linux" expands to)
   names at least one product the dictionary has.

     node scripts/verify-catalog.js [catalog.js] [--only=apache,nginx] [--platforms] [--gap=ms]

   --only=a,b     only the aliases with these typed forms (skips the platforms)
   --platforms    only the platform families
   Rate limit: 5 requests per rolling 30 s without a key (6.5 s between calls here).
   Set NVD_API_KEY to use the keyed limit (50 / 30 s, 0.8 s between calls).
   Prints one line per pair: count of dictionary entries, or MISSING. For a platform glob it
   prints the products the glob matched. Exit 1 if anything is missing. */
const fs = require('fs');
const path = require('path');
const args = process.argv.slice(2);
const file = args.find(a => !a.startsWith('--')) || path.join(__dirname, '..', 'catalog.js');
const only = (args.find(a => a.startsWith('--only=')) || '').slice(7).split(',').filter(Boolean);
const platformsOnly = args.includes('--platforms');
const key = process.env.NVD_API_KEY || '';
const gapArg = +(args.find(a => a.startsWith('--gap=')) || '').slice(6);
const gap = gapArg || (key ? 800 : 6500);   // --gap=15000 leaves room for a browser on the same IP
const w = {}; new Function('window', fs.readFileSync(file, 'utf8'))(w);
const C = w.SCAN0;
const sleep = ms => new Promise(r => setTimeout(r, ms));
/* the key goes to the NVD and nowhere else, whatever the catalog file says */
if (new URL(C.endpoints.nvdCpes).origin !== 'https://services.nvd.nist.gov') { console.error('catalog endpoints.nvdCpes is not the NVD (' + C.endpoints.nvdCpes + '); refusing to run'); process.exit(2); }

const pairs = [];
if (!platformsOnly) for (const a of C.aliases) {
  if (only.length && !a.q.some(q => only.includes(q))) continue;
  for (const c of a.cpe) pairs.push({ q: a.q[0], cpe: c });
  if (a.family) pairs.push({ q: a.q[0] + ' (family sample)', cpe: a.family.replace('{v}', a.q[0].includes('11') ? '22h2' : '1809') });
}
/* Platform entries, once each. An entry with no * is a pair like any other. One with a * in
   the product is checked by listing the vendor's products and matching locally; a vendor
   written with a * cannot be asked for and is reported. */
const globs = [];
if (!only.length) {
  const seen = new Set(pairs.map(p => p.cpe));
  for (const p of C.platforms || []) for (const g of p.match) {
    if (seen.has(g)) continue; seen.add(g);
    if (!g.includes('*')) pairs.push({ q: 'platform ' + p.label, cpe: g });
    else globs.push({ q: 'platform ' + p.label, glob: g });
  }
}
const escRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const globRe = g => new RegExp('^' + g.split('*').map(escRe).join('.*') + '$');

async function ask(url) {
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const res = await fetch(url, { headers: key ? { apiKey: key } : {} });
      if (res.status === 403 || res.status === 429 || res.status === 503) { await sleep(gap * (attempt + 2)); continue; }
      if (!res.ok) return { error: 'HTTP ' + res.status };
      return { json: await res.json() };
    } catch (e) { await sleep(gap); if (attempt === 3) return { error: 'ERR ' + e.message }; }
  }
  return { error: 'the NVD kept refusing' };
}

(async () => {
  let missing = 0, n = 0;
  const total = pairs.length + globs.length;
  console.log(total + ' checks, ~' + Math.round(total * gap / 1000 / 60) + ' min');
  for (const p of pairs) {
    const r = await ask(C.endpoints.nvdCpes + '?resultsPerPage=1&cpeMatchString=' + encodeURIComponent('cpe:2.3:' + p.cpe));
    let line;
    if (r.error) { line = r.error; missing++; }
    else { const count = r.json.totalResults | 0; line = count ? String(count).padStart(6) + ' entries' : 'MISSING'; if (!count) missing++; }
    console.log(String(++n).padStart(3) + '/' + total + '  ' + line.padEnd(16) + ' ' + p.cpe.padEnd(58) + ' <- ' + p.q);
    await sleep(gap);
  }
  for (const g of globs) {
    const [part, vendor, product] = g.glob.split(':');
    let line;
    if (vendor.includes('*')) { line = 'UNCHECKED (a vendor glob cannot be asked for)'; }
    else if (product === '*') {
      const r = await ask(C.endpoints.nvdCpes + '?resultsPerPage=1&cpeMatchString=' + encodeURIComponent('cpe:2.3:' + part + ':' + vendor));
      const count = r.error ? 0 : r.json.totalResults | 0;
      line = r.error || (count ? String(count).padStart(6) + ' entries' : 'MISSING'); if (!count) missing++;
    } else {
      const re = globRe(g.glob), found = new Set(); let start = 0, count = 0, err = '';
      for (let page = 0; page < 4; page++) {
        const r = await ask(C.endpoints.nvdCpes + '?resultsPerPage=' + C.limits.cpePage + '&startIndex=' + start + '&cpeMatchString=' + encodeURIComponent('cpe:2.3:' + part + ':' + vendor));
        if (r.error) { err = r.error; break; }
        count = r.json.totalResults | 0;
        const got = (r.json.products || []).map(x => (x.cpe && x.cpe.cpeName || '').split(':').slice(2, 5).join(':'));
        got.forEach(k => { if (re.test(k)) found.add(k); });
        start += got.length; if (!got.length || start >= count) break;
        await sleep(gap);
      }
      line = err || (found.size ? found.size + ' products: ' + [...found].sort().slice(0, 40).map(k => k.split(':')[2]).join(' ') + (found.size > 40 ? ' …' : '') : 'MISSING');
      if (err || !found.size) missing++;
    }
    console.log(String(++n).padStart(3) + '/' + total + '  ' + g.glob.padEnd(34) + ' ' + line + '  <- ' + g.q);
    await sleep(gap);
  }
  console.log(missing ? missing + ' check(s) failed: missing from the dictionary, or not answered' : 'all pairs exist');
  process.exit(missing ? 1 : 0);
})();
