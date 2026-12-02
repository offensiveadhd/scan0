#!/usr/bin/env node
/* Turns the recorded session (docs/demo/session.json + docs/demo/frames/*.webp) into the
   README's animated picture, docs/media/session.svg, and a readable transcript,
   docs/demo/session.md. No dependencies.

     node docs/demo/render.js

   The picture is a browser window: the address bar shows the page's real address at that
   moment, and the screenshots are the recorder's, embedded as they were taken (WebP), shown one
   after the other with a short crossfade. Nothing on the page is redrawn. */
'use strict';
const fs = require('fs');
const path = require('path');

const HERE = __dirname;
const SESSION = JSON.parse(fs.readFileSync(path.join(HERE, 'session.json'), 'utf8'));
const SVG_OUT = path.join(HERE, '..', 'media', 'session.svg');
const MD_OUT = path.join(HERE, 'session.md');

const W = 1280, PAD = 20, BAR = 46, IMG_W = W - 2 * PAD;
const HOLD = 6, FADE = 0.45;                       /* seconds per screen, crossfade */
const C = { ink: '#0B0D10', panel: '#14181D', line: '#252C34', text: '#D8DEE6', muted: '#8A94A2', soot: '#5A6068', hazard: '#FF6B1A', acid: '#B8FF3C' };
const MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace";
const SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif";

const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const fmt = n => +n.toFixed(4);

/* WebP header: VP8 / VP8L / VP8X carry the canvas size in different places. */
function webpSize(buf) {
  const kind = buf.toString('ascii', 12, 16);
  if (kind === 'VP8X') return { w: 1 + buf.readUIntLE(24, 3), h: 1 + buf.readUIntLE(27, 3) };
  if (kind === 'VP8 ') return { w: buf.readUInt16LE(26) & 0x3fff, h: buf.readUInt16LE(28) & 0x3fff };
  if (kind === 'VP8L') { const b = buf.readUInt32LE(21); return { w: 1 + (b & 0x3fff), h: 1 + ((b >> 14) & 0x3fff) }; }
  throw new Error('not a WebP file');
}

const screens = SESSION.screens.map(s => {
  const buf = fs.readFileSync(path.join(HERE, s.frame));
  return { ...s, buf, ...webpSize(buf) };
});
const IMG_H = Math.round(IMG_W * screens[0].h / screens[0].w);
const WIN_B = PAD + BAR + IMG_H;                   /* bottom edge of the window */
const PROG_Y = WIN_B + 14, CAP_Y = WIN_B + 46, H = CAP_Y + 20;
const N = screens.length, DUR = N * HOLD;

/* opacity keyframes for screen i: in at its start, out at its end, crossfading with the next */
function window_(i) {
  const a = i * HOLD, b = (i + 1) * HOLD;
  if (i === 0) return { values: '1;1;0;0;1', keyTimes: [0, (b - FADE / 2) / DUR, (b + FADE / 2) / DUR, (DUR - FADE) / DUR, 1] };
  const k = [0, (a - FADE / 2) / DUR, (a + FADE / 2) / DUR, Math.min(b - FADE / 2, DUR - FADE) / DUR, Math.min(b + FADE / 2, DUR) / DUR, 1];
  if (i === N - 1) return { values: '0;0;1;1;0;0', keyTimes: [0, k[1], k[2], (DUR - FADE) / DUR, 1 - 1e-4, 1] };
  return { values: '0;0;1;1;0;0', keyTimes: k };
}
const anim = (i, attr = 'opacity') => {
  const w = window_(i);
  return '<animate attributeName="' + attr + '" dur="' + DUR + 's" repeatCount="indefinite" values="' + w.values + '" keyTimes="' + w.keyTimes.map(fmt).join(';') + '"/>';
};

const addr = s => decodeURIComponent(s.href.replace(/^https?:\/\//, '')).replace(/%20/g, ' ');
const clip = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;
const summary = s => s.msg.replace(/\s*·\s*/g, ' · ');

/* What each screen shows, in words, for the alt text */
const tell = s => {
  const e = s.export, opened = e.results.find(r => r.matched), tr = (v, d = 3) => (Math.floor(v * 10 ** d) / 10 ** d).toFixed(d);
  if (opened) return 'Row ' + opened.id + ' opened: ' + opened.verdict + ' because ' + opened.matched.map(m => m.criteria + ' ' + (m.range || []).join(' ')).join('; ')
    + ', CVSS ' + opened.cvss.score + ', EPSS ' + tr(opened.epss.score) + (opened.kev ? ', in KEV since ' + opened.kev.added : '') + ', with its exploit and advisory references.';
  if (e.filters.kevOnly) return 'KEV only: ' + e.results.map(r => r.id).join(', ') + '; the JSON panel holds the same ' + e.rows + ' rows, following the table filters.';
  return '"' + e.query + (e.targets.length ? '" becomes ' + e.targets.join(' and ') + (e.platforms && e.platforms.length ? ', on ' + e.platforms.join(' or ') : '') + '. ' : '" searches the NVD itself. ') + summary(s) + '. Verdicts: '
    + s.verdicts.map(v => v.label).join(', ') + '. Sorted by EPSS, top: ' + e.results.slice(0, 3).map(r => r.id + ' ' + r.verdict + ' EPSS ' + tr(r.epss)).join(', ') + '.';
};
const desc = 'A real session with SCAN 0.0 in a browser, recorded on ' + SESSION.recorded.slice(0, 10)
  + ' against the live NVD and FIRST APIs from a fresh profile, in four screens. '
  + screens.map((s, i) => (i + 1) + ': ' + tell(s)).join(' ');

let svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-labelledby="st sd">\n'
  + '<title id="st">SCAN 0.0: a real session</title>\n<desc id="sd">' + esc(desc) + '</desc>\n'
  + '<style>text{font-family:' + MONO + ';white-space:pre}.u{font-family:' + SANS + '}</style>\n'
  + '<defs><clipPath id="win"><rect x="' + PAD + '" y="' + (PAD + BAR - 14) + '" width="' + IMG_W + '" height="' + (IMG_H + 14) + '" rx="12"/></clipPath></defs>\n'
  + '<rect x="1" y="1" width="' + (W - 2) + '" height="' + (H - 2) + '" rx="22" fill="' + C.ink + '" stroke="#ffffff" stroke-opacity=".1" stroke-width="2"/>\n'
  /* window chrome */
  + '<rect x="' + PAD + '" y="' + PAD + '" width="' + IMG_W + '" height="' + (BAR + IMG_H) + '" rx="12" fill="' + C.panel + '" stroke="' + C.line + '" stroke-width="1.5"/>\n'
  + [0, 1, 2].map(i => '<circle cx="' + (PAD + 22 + i * 20) + '" cy="' + (PAD + BAR / 2) + '" r="6" fill="' + C.line + '"/>').join('') + '\n'
  + '<rect x="' + (PAD + 92) + '" y="' + (PAD + 9) + '" width="' + (IMG_W - 112) + '" height="' + (BAR - 18) + '" rx="14" fill="' + C.ink + '" stroke="' + C.line + '"/>\n'
  + '<path d="M' + (PAD + 110) + ' ' + (PAD + BAR / 2 + 1) + 'h5l3-8 4 15 3-11 2 4h5" fill="none" stroke="' + C.hazard + '" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>\n';

screens.forEach((s, i) => {
  svg += '<g opacity="' + (i === 0 ? 1 : 0) + '">' + anim(i)
    + '<text x="' + (PAD + 140) + '" y="' + (PAD + BAR / 2 + 5) + '" font-size="14" fill="' + C.muted + '">'
    + esc(clip(addr(s), 128)).replace(/^([^/#]+)/, '<tspan fill="' + C.text + '">$1</tspan>') + '</text>'
    + '<image x="' + PAD + '" y="' + (PAD + BAR) + '" width="' + IMG_W + '" height="' + IMG_H + '" clip-path="url(#win)" preserveAspectRatio="xMidYMin slice" href="data:image/webp;base64,' + s.buf.toString('base64') + '"/>'
    + '<text class="u" x="' + PAD + '" y="' + CAP_Y + '" font-size="17" font-weight="600" fill="' + C.text + '">'
    + '<tspan fill="' + C.hazard + '">' + esc(s.step.split(/\s{2,}/)[0]) + '</tspan>  ' + esc(s.step.split(/\s{2,}/).slice(1).join(' ')) + '</text>'
    + '<text x="' + (W - PAD) + '" y="' + (CAP_Y - 1) + '" font-size="13" fill="' + C.muted + '" text-anchor="end">' + esc(clip(s.did.join(' → '), 70)) + '</text>'
    + '</g>\n';
});
/* the progress line under the window: one segment per screen, the current one filling */
const segW = (IMG_W - (N - 1) * 8) / N;
screens.forEach((s, i) => {
  const x = PAD + i * (segW + 8), y = PROG_Y;
  svg += '<rect x="' + fmt(x) + '" y="' + y + '" width="' + fmt(segW) + '" height="3" rx="1.5" fill="' + C.line + '"/>'
    + '<rect x="' + fmt(x) + '" y="' + y + '" width="0" height="3" rx="1.5" fill="' + C.hazard + '">'
    + '<animate attributeName="width" dur="' + DUR + 's" repeatCount="indefinite" values="0;0;' + fmt(segW) + ';' + fmt(segW) + '" keyTimes="0;' + fmt(i * HOLD / DUR) + ';' + fmt((i + 1) * HOLD / DUR) + ';1"/></rect>\n';
});
svg += '</svg>\n';
fs.mkdirSync(path.dirname(SVG_OUT), { recursive: true });
fs.writeFileSync(SVG_OUT, svg);
console.log('wrote docs/media/session.svg  ' + Math.round(svg.length / 1024) + ' KB, ' + W + 'x' + H + ', ' + DUR + ' s');

/* ---------------- the transcript ---------------- */
const num = (v, d) => v == null ? '' : (+v).toFixed(d);
/* EPSS is truncated, never rounded up, the way the page shows it: 0.99992 is 0.999, not 1.000 */
const epss = v => v == null ? '' : (Math.floor(v * 1000) / 1000).toFixed(3);
const row = r => '| ' + [r.id, '`' + r.verdict + '`', r.cvss == null ? '' : num(r.cvss, 1) + ' ' + (r.severity || '').toLowerCase(),
  epss(r.epss), r.kev || '', r.published || '', (r.cwe || []).join(' '), (r.target || '').replace(/^cpe:2\.3:[aoh]:/, '').replace(/(:\*)+$/, '')].join(' | ') + ' |';
const TOP = 12;
let md = '# SCAN 0.0: the session behind the README\n\n'
  + 'Recorded ' + SESSION.recorded.replace('T', ' ').slice(0, 16) + ' UTC by [`record.js`](record.js) in headless Chrome against\n'
  + '<' + SESSION.url + '> (' + SESSION.version.replace(/\s+/g, ' ') + '), from a fresh profile: an empty cache and an empty\n'
  + 'NVD budget. Viewport ' + SESSION.viewport.width + '×' + SESSION.viewport.height + ' at ' + SESSION.viewport.deviceScaleFactor + 'x. Everything below is read off\n'
  + 'the page after each step: the address bar, the summary line, the verdict buttons, and the\n'
  + 'page\'s own JSON export, in the table\'s order. The full rows are in [`session.json`](session.json);\n'
  + 'the screenshots are in [`frames/`](frames) and make up [`../media/session.svg`](../media/session.svg).\n';
for (const s of screens) {
  const e = s.export;
  md += '\n## ' + s.step.replace(/\s{2,}/, ' · ') + '\n\n'
    + s.did.map(d => '- ' + d).join('\n') + '  \n*(' + s.at + ' s into the session)*\n\n'
    + '```text\n' + addr(s) + '\n' + summary(s) + '\n' + s.count.replace(/\s*·\s*/g, ' · ') + '   '
    + s.verdicts.map(v => v.label + (v.on ? '' : ' (hidden)')).join(' · ') + '\n```\n\n';
  const opened = e.results.find(r => r.matched);
  if (opened) {
    md += 'Opened: **' + opened.id + '**, `' + opened.verdict + '`, CVSS ' + opened.cvss.version + ' ' + opened.cvss.score
      + ' `' + opened.cvss.vector + '`, EPSS ' + epss(opened.epss.score) + ' (percentile ' + epss(opened.epss.percentile) + ', ' + opened.epss.date + ')'
      + (opened.kev ? ', KEV since ' + opened.kev.added + ' (due ' + opened.kev.due + ')' : '') + '.\n\n'
      + 'Why: ' + opened.matched.map(m => '`' + m.criteria + '` ' + (m.range || []).join(' ')).join('; ') + '.'
      + (opened.runningOn && opened.runningOn.length ? ' Running on: ' + opened.runningOn.join(', ') + '.' : '') + '\n\n';
    continue;
  }
  const list = e.results.slice(0, TOP);
  md += (e.targets.length ? 'Targets: ' + e.targets.map(t => '`' + t + '`').join(', ') + '. ' : 'No target: a search of the NVD. ')
    + (e.platforms && e.platforms.length ? 'Platform: ' + e.platforms.join(', ') + '. ' : '')
    + (e.filters.query && e.filters.query.length ? 'Typed filters: ' + e.filters.query.map(f => '`' + f + '`').join(' ') + '. ' : '')
    + 'Filters: ' + (e.filters.kevOnly ? 'KEV only, ' : '') + 'hidden ' + (e.filters.hidden.join(', ') || 'none') + '.\n\n'
    + '| CVE | verdict | CVSS | EPSS | KEV | published | CWE | target |\n|---|---|---|---|---|---|---|---|\n'
    + list.map(row).join('\n') + '\n'
    + (e.rows > TOP ? '\n…and ' + (e.rows - TOP) + ' more rows in `session.json`.\n' : '');
}
fs.writeFileSync(MD_OUT, md);
console.log('wrote docs/demo/session.md');
