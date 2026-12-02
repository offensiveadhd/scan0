#!/usr/bin/env node
/* Renders the page's public face from the one SVG mark: the Open Graph card, the touch icon,
   the manifest icons, favicon.ico and favicon.svg. Headless Chrome does the drawing, the same
   recipe as the lab's brand pack. Fonts are system fonts, so the result is reproducible offline:
     display  Bahnschrift (condensed, bold)   ships with Windows 10/11; falls back to Impact
     mono     Cascadia Mono / Consolas         ships with Windows 10/11; falls back to monospace
   node scripts/build-brand.js [outdir]        default: the repo root, next to index.html
   CHROME=<path> overrides the browser binary. Re-run after changing the mark, the tagline or
   the palette, and commit the PNGs. check.js verifies the card is a 1200x630 PNG. */
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');
const { pathToFileURL } = require('url');
const { execFileSync } = require('child_process');

const OUT = path.resolve(process.argv[2] || path.join(__dirname, '..'));
const CHROME = process.env.CHROME || [
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].find(p => fs.existsSync(p));
if (!CHROME) { console.error('Chrome not found. Set CHROME=<path to the browser binary>.'); process.exit(2); }
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'scan0-brand-'));

/* Palette and type: the same tokens as index.html. */
const C = { ink: '#0B0D10', panel: '#14181D', line: '#252C34', text: '#D8DEE6', muted: '#8A94A2', hazard: '#FF6B1A', acid: '#B8FF3C' };
const DISPLAY = "Bahnschrift,'Bahnschrift SemiBold Condensed',Impact,'Arial Narrow',sans-serif";
const MONO = "'Cascadia Mono',Consolas,ui-monospace,monospace";
const TRACE = 'M8 60 L28 60 L36 30 L46 84 L56 44 L62 60 L92 60';
const trace = sw => '<path d="' + TRACE + '" fill="none" stroke="' + C.hazard + '" stroke-width="' + sw + '" stroke-linecap="round" stroke-linejoin="round"/>';
/* The mark as the favicon draws it: rounded ink square, the trace. */
const markSvg = (attrs, fill, stroke) => '<svg xmlns="http://www.w3.org/2000/svg" ' + attrs + 'viewBox="0 0 100 100"><rect width="100" height="100" rx="16" fill="' + fill + '"' + (stroke ? ' stroke="' + stroke + '" stroke-width="1.5"' : '') + '/>' + trace(7) + '</svg>';

let n = 0;
function png(out, body, w, h, { transparent = false } = {}) {
  const f = path.join(TMP, 'p' + (n++) + '.html');
  fs.writeFileSync(f, '<!doctype html><html><head><meta charset="utf-8"><style>html,body{margin:0;padding:0}body{width:' + w + 'px;height:' + h + 'px;overflow:hidden;background:' + (transparent ? 'transparent' : C.ink) + '}</style></head><body>' + body + '</body></html>');
  const args = ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--force-device-scale-factor=1', '--no-first-run', '--no-default-browser-check',
    '--user-data-dir=' + path.join(TMP, 'profile'), '--window-size=' + w + ',' + h, '--screenshot=' + path.resolve(out)];
  if (transparent) args.push('--default-background-color=00000000');
  args.push(pathToFileURL(f).href);
  execFileSync(CHROME, args, { stdio: 'pipe' });
  console.log('png  ' + path.relative(process.cwd(), out) + '  ' + w + 'x' + h);
}

/* Full-bleed ink square with the trace at `scale` of the side. Platforms round the corners
   themselves (iOS) or mask them (Android maskable), so the trace stays inside the safe zone. */
function icon(size, scale) {
  const inner = Math.round(size * scale);
  return '<div style="width:' + size + 'px;height:' + size + 'px;background:' + C.ink + ';display:flex;align-items:center;justify-content:center">'
    + '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="' + inner + '" height="' + inner + '">' + trace(7) + '</svg></div>';
}

function card() {
  const grid = '<div style="position:absolute;inset:0;background-image:linear-gradient(' + C.line + ' 1px,transparent 1px),linear-gradient(90deg,' + C.line + ' 1px,transparent 1px);background-size:48px 48px;opacity:.45"></div>';
  const sweep = '<svg style="position:absolute;left:0;bottom:0" width="1200" height="240" viewBox="0 0 1200 240"><path d="M0 170 H180 L215 170 L240 95 L275 215 L305 120 L330 170 H560 L590 170 L612 40 L640 230 L668 110 L690 170 H900 L930 170 L950 125 L975 200 L1000 150 L1020 170 H1200" fill="none" stroke="' + C.hazard + '" stroke-width="3" stroke-linejoin="round" stroke-linecap="round" opacity=".5"/></svg>';
  const chips = ['NVD', 'CVSS 4', 'EPSS', 'CISA KEV'].map(t => '<span style="display:inline-block;font-family:' + MONO + ';font-size:17px;letter-spacing:.14em;text-transform:uppercase;color:' + C.hazard + ';border:1.5px solid ' + C.hazard + ';border-radius:4px;padding:6px 12px;margin-right:12px">' + t + '</span>').join('');
  return '<div style="position:relative;width:1200px;height:630px;background:' + C.ink + ';overflow:hidden">' + grid + sweep
    + '<div style="position:absolute;left:72px;top:72px;right:440px">'
    + '<div style="font-family:' + MONO + ';font-size:19px;letter-spacing:.24em;text-transform:uppercase;color:' + C.muted + '">Offensive ADHD · lab</div>'
    + '<div style="font-family:' + DISPLAY + ';font-stretch:condensed;font-weight:700;font-size:190px;line-height:.9;letter-spacing:-.01em;text-transform:uppercase;color:' + C.text + ';white-space:nowrap;margin-top:14px">Scan <span style="color:' + C.hazard + '">0.0</span></div>'
    + '<div style="font-family:' + MONO + ';font-size:27px;letter-spacing:.1em;text-transform:uppercase;color:' + C.acid + ';margin-top:26px;line-height:1.35">Passive vulnerability scanner.<br><span style="color:' + C.text + '">Free CVE data, live in your tab.</span></div>'
    + '<div style="margin-top:34px;white-space:nowrap">' + chips + '</div>'
    + '</div>'
    + '<div style="position:absolute;right:84px;top:135px;width:330px;height:330px;filter:drop-shadow(0 20px 50px rgba(0,0,0,.6))">' + markSvg('width="330" height="330" ', C.panel, C.line) + '</div>'
    + '<div style="position:absolute;left:72px;bottom:40px;font-family:' + MONO + ';font-size:22px;letter-spacing:.08em;color:' + C.text + ';white-space:nowrap">scan0.offensiveadhd.com'
    + '<span style="color:' + C.muted + ';font-size:16px;letter-spacing:.14em;text-transform:uppercase;margin-left:22px">runs in your browser · asks the official sources directly</span></div>'
    + '</div>';
}

/* ICO container with PNG-encoded entries; every current browser reads it. */
function ico(out, pngPaths, sizes) {
  const imgs = pngPaths.map(p => fs.readFileSync(p));
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); header.writeUInt16LE(1, 2); header.writeUInt16LE(imgs.length, 4);
  const dir = Buffer.alloc(16 * imgs.length);
  let offset = 6 + dir.length;
  imgs.forEach((img, i) => {
    const s = sizes[i] >= 256 ? 0 : sizes[i];
    dir.writeUInt8(s, 16 * i); dir.writeUInt8(s, 16 * i + 1); dir.writeUInt8(0, 16 * i + 2); dir.writeUInt8(0, 16 * i + 3);
    dir.writeUInt16LE(1, 16 * i + 4); dir.writeUInt16LE(32, 16 * i + 6);
    dir.writeUInt32LE(img.length, 16 * i + 8); dir.writeUInt32LE(offset, 16 * i + 12);
    offset += img.length;
  });
  fs.writeFileSync(out, Buffer.concat([header, dir, ...imgs]));
  console.log('ico  ' + path.relative(process.cwd(), out) + '  ' + sizes.join('/'));
}

fs.mkdirSync(OUT, { recursive: true });
png(path.join(OUT, 'og-1200x630.png'), card(), 1200, 630);
png(path.join(OUT, 'apple-touch-icon-180.png'), icon(180, .78), 180, 180);
png(path.join(OUT, 'icon-192.png'), icon(192, .66), 192, 192);
png(path.join(OUT, 'icon-512.png'), icon(512, .66), 512, 512);
const favSizes = [16, 32, 48];
const favs = favSizes.map(s => { const f = path.join(TMP, 'fav' + s + '.png'); png(f, markSvg('width="' + s + '" height="' + s + '" style="display:block" ', C.ink), s, s, { transparent: true }); return f; });
ico(path.join(OUT, 'favicon.ico'), favs, favSizes);
fs.writeFileSync(path.join(OUT, 'favicon.svg'), markSvg('', C.ink) + '\n');
console.log('svg  favicon.svg');
try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (e) { /* Chrome may still hold the profile for a moment; the OS temp cleaner gets it */ }
