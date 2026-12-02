#!/usr/bin/env node
/* The Content Security Policy allows no inline code by default. The page's own inline
   <script> and <style> blocks are allowed one by one, by the SHA-256 of their exact text, so
   anything injected next to them (a forgotten esc(), a tampered copy) does not run.

     node scripts/csp.js [index.html 404.html]     rewrite the hashes in each file's CSP <meta>
     node scripts/csp.js --check index.html        exit 1 if the hashes are stale

   Run it after every edit to an inline block; check.js fails the build when you forget.
   JSON-LD blocks are data, never executed, and need no hash. */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const sha = text => "'sha256-" + crypto.createHash('sha256').update(text, 'utf8').digest('base64') + "'";
const META = /(<meta http-equiv="Content-Security-Policy" content=")([^"]*)(">)/;
/* Every host the page may talk to, in the order connect-src lists them. Adding one is a change
   to the privacy promise: it belongs in SECURITY.md and the README in the same commit. */
const HOSTS = ['https://services.nvd.nist.gov', 'https://api.first.org', 'https://cveawg.mitre.org', 'https://raw.githubusercontent.com', 'https://access.redhat.com', 'https://explore.alas.aws.amazon.com', 'https://api.github.com'];

/* The inline blocks a browser would execute or apply, in document order. */
function blocks(html) {
  const scripts = [], styles = [];
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
    if (/\bsrc=/.test(m[1])) continue;
    const type = (m[1].match(/\btype="([^"]*)"/) || [])[1];
    if (type && !/^(module|text\/javascript|application\/javascript)$/i.test(type)) continue;
    scripts.push(m[2]);
  }
  for (const m of html.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/g)) styles.push(m[1]);
  return { scripts, styles };
}

/* The policy this file should carry: the one it has, with script-src and style-src rebuilt. */
function policy(html) {
  const meta = html.match(META);
  if (!meta) return null;
  const b = blocks(html);
  const external = /<script\b[^>]*\bsrc=/.test(html);
  const set = (csp, name, value) => {
    const re = new RegExp('(^|;\\s*)' + name + '\\s[^;]*');
    return re.test(csp) ? csp.replace(re, '$1' + name + ' ' + value) : csp;
  };
  let csp = meta[2];
  if (b.scripts.length || external) csp = set(csp, 'script-src', [external ? "'self'" : '', ...b.scripts.map(sha)].filter(Boolean).join(' '));
  if (b.styles.length) csp = set(csp, 'style-src', b.styles.map(sha).join(' '));
  return csp;
}

function apply(html) {
  const want = policy(html);
  if (want === null) throw new Error('no Content-Security-Policy <meta> found');
  return html.replace(META, (all, a, old, z) => a + want + z);
}

/* Problems with the policy as it stands, as strings. Empty means good. */
function check(html) {
  const meta = html.match(META);
  if (!meta) return ['no Content-Security-Policy <meta>'];
  const out = [];
  const csp = meta[2];
  if (/'unsafe-inline'|'unsafe-eval'|\*/.test(csp.replace(/connect-src[^;]*/, ''))) out.push("the CSP must not contain 'unsafe-inline', 'unsafe-eval' or a wildcard");
  if (!/default-src 'none'/.test(csp)) out.push("the CSP must start from default-src 'none'");
  if (/\b[a-z]+-src-(elem|attr)\b/.test(csp)) out.push('the CSP must not use -elem or -attr directives; they override script-src and style-src');
  ["base-uri 'none'", "form-action 'none'"].forEach(d => { if (!csp.includes(d)) out.push('the CSP must keep ' + d); });
  const hosts = (csp.match(/https?:\/\/[^\s;]+/g) || []).filter(h => !HOSTS.includes(h));
  if (hosts.length) out.push('the CSP names a host the page does not use (' + HOSTS.join(', ') + '): ' + hosts.join(' '));
  if (csp !== policy(html)) out.push('the CSP hashes are stale; run: node scripts/csp.js');
  return out;
}

module.exports = { blocks, policy, apply, check, sha, HOSTS };

if (require.main === module) {
  const args = process.argv.slice(2);
  const checking = args.includes('--check');
  const root = path.join(__dirname, '..');
  const files = args.filter(a => !a.startsWith('--'));
  if (!files.length) files.push(path.join(root, 'index.html'), path.join(root, '404.html'));
  let bad = 0;
  for (const f of files) {
    const html = fs.readFileSync(f, 'utf8');
    if (checking) {
      const problems = check(html);
      problems.forEach(p => console.error('FAIL ' + path.basename(f) + ': ' + p));
      bad += problems.length;
      if (!problems.length) console.log('ok   ' + path.basename(f) + ': CSP hashes match');
    } else {
      const next = apply(html);
      if (next !== html) { fs.writeFileSync(f, next); console.log('csp  ' + path.basename(f) + ': hashes rewritten'); }
      else console.log('csp  ' + path.basename(f) + ': already current');
    }
  }
  process.exit(bad ? 1 : 0);
}
