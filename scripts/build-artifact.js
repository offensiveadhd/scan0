#!/usr/bin/env node
/* Builds the single-file version of the app (catalog.js inlined, document wrapper
   optionally stripped) for dropping anywhere that wants one file.
   node scripts/build-artifact.js index.html out.html [--full]
   --full keeps the <!doctype>/<html>/<head>/<body> wrapper (a normal single-file page).
   The Content Security Policy hashes are recomputed for the inlined script, so the single
   file stays as strict as the page. The fonts are not inlined: without the fonts/ folder next
   to it the page falls back to system faces.
   Note: a Claude artifact's sandbox blocks fetch() to the NVD and FIRST, so the single-file
   build is for hosting and attachments, not for the artifact viewer. */
const fs = require('fs');
const path = require('path');
const csp = require('./csp.js');
const [src, out, flag] = process.argv.slice(2);
if (!src || !out) { console.error('usage: build-artifact.js index.html out.html [--full]'); process.exit(2); }
let s = fs.readFileSync(src, 'utf8');
const dir = path.resolve(path.dirname(src));
s = s.replace(/<script src="([^"]+)"><\/script>/g, (m, file) => {
  /* only a file that sits next to the page: never a URL, never a path that climbs out */
  const p = path.resolve(dir, file);
  if (/^[a-z]+:|^\/\//i.test(file) || path.relative(dir, p).startsWith('..') || path.isAbsolute(path.relative(dir, p))) throw new Error('refusing to inline ' + file);
  const body = fs.readFileSync(p, 'utf8');
  if (/<\/script/i.test(body)) throw new Error(file + ' contains </script and cannot be inlined');
  return '<script>\n/* inlined from ' + file + ' */\n' + body + '\n</script>';
});
s = csp.apply(s);
if (flag !== '--full') {
  const drop = [/^<!doctype html>$/i, /^<html lang="en"/, /^<head>$/, /^<meta charset="utf-8">$/, /^<meta name="viewport"/, /^<\/head>$/, /^<body\b[^>]*>$/, /^<\/body>$/, /^<\/html>$/];
  s = s.split('\n').filter(l => !drop.some(re => re.test(l))).join('\n');
}
fs.writeFileSync(out, s);
console.log('wrote', out, s.length, 'bytes');
