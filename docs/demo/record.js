#!/usr/bin/env node
/* Records the README's "See it run": one real session with SCAN 0.0 against the live NVD and
   FIRST APIs, in headless Chrome, driven over the DevTools protocol. No dependencies (Node 22+
   for the global WebSocket).

     node docs/demo/record.js [url]      default https://scan0.offensiveadhd.com/

   Writes docs/demo/frames/NN.webp (one screenshot per screen) and docs/demo/session.json (for
   each screen: what was done, the address bar, the summary line, the verdict buttons, and the
   page's own JSON export: every row, trimmed to the table's columns, and an opened row whole).
   Then `node docs/demo/render.js` turns them into docs/media/session.svg and
   docs/demo/session.md. CHROME=<path> overrides the browser binary.

   The profile is fresh, so the NVD budget starts empty and nothing comes from the cache. The
   tour is marked as seen, the way a returning visitor has it; everything else is the default. */
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn } = require('child_process');

const URL0 = process.argv[2] || 'https://scan0.offensiveadhd.com/';
const HERE = __dirname;
const FRAMES = path.join(HERE, 'frames');
const VIEW = { width: 1280, height: 860, deviceScaleFactor: 1.5 };
const CHROME = process.env.CHROME || [
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].find(p => fs.existsSync(p));
if (!CHROME) { console.error('Chrome not found. Set CHROME=<path to the browser binary>.'); process.exit(2); }

/* The session. Each screen is a list of steps, then one screenshot. `say` is what the step
   does, in the words the transcript uses; `view` scrolls that element to the top of the window
   before the screenshot (default: the top of the page). */
const SCREENS = [
  { step: '1/4  what hits this version, on this platform', steps: [
    { say: 'type apache httpd 2.4.49 on windows', type: 'apache httpd 2.4.49 on windows' },
    { say: 'sort by EPSS', click: '#thEpss' },
  ] },
  { step: '2/4  why it matched', view: '#tbl', steps: [
    { say: 'open CVE-2021-41773', click: 'tr.row[data-id="CVE-2021-41773"]' },
  ] },
  { step: '3/4  a whole Server header', steps: [
    { say: 'paste a Server header', type: 'Server: Apache/2.4.41 (Ubuntu) PHP/7.4.3', clear: true },
  ] },
  { step: '4/4  search the NVD itself', steps: [
    { say: 'type kev:1 last:30d has:cvss4 sort:epss', type: 'kev:1 last:30d has:cvss4 sort:epss', clear: true },
  ] },
];

const sleep = ms => new Promise(r => setTimeout(r, ms));

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'scan0-demo-'));
  const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run',
    '--no-default-browser-check', '--remote-debugging-port=0', '--user-data-dir=' + tmp, 'about:blank'], { stdio: 'ignore' });
  try {
    const portFile = path.join(tmp, 'DevToolsActivePort');
    for (let i = 0; i < 100 && !fs.existsSync(portFile); i++) await sleep(100);
    const port = fs.readFileSync(portFile, 'utf8').split('\n')[0].trim();
    const list = await (await fetch('http://127.0.0.1:' + port + '/json/list')).json();
    const cdp = await connect(list.find(t => t.type === 'page').webSocketDebuggerUrl);
    await cdp('Page.enable');
    await cdp('Runtime.enable');
    await cdp('Emulation.setDeviceMetricsOverride', { ...VIEW, mobile: false });
    /* A returning visitor: the tour was seen. Everything else stays the default. */
    await cdp('Page.addScriptToEvaluateOnNewDocument', { source:
      "try{ if(!localStorage.getItem('scan0.settings')) localStorage.setItem('scan0.settings', JSON.stringify({tourV:99})); }catch(e){}" });
    await cdp('Page.navigate', { url: URL0 });
    await until(cdp, "document.readyState==='complete' && !!document.querySelector('#q')", 30000);
    await until(cdp, 'document.fonts.status==="loaded"', 15000);
    const meta = await evaluate(cdp, "({version: document.querySelector('#ver').textContent, userAgent: navigator.userAgent})");

    fs.rmSync(FRAMES, { recursive: true, force: true });
    fs.mkdirSync(FRAMES, { recursive: true });
    const out = { tool: 'SCAN 0.0', recorded: new Date().toISOString(), url: URL0, version: meta.version,
      viewport: VIEW, browser: meta.userAgent.replace(/HeadlessChrome/, 'Chrome (headless)'), screens: [] };
    const t0 = Date.now();

    for (const [n, sc] of SCREENS.entries()) {
      const did = [];
      for (const st of sc.steps) {
        if (st.type !== undefined) {
          await evaluate(cdp, "(()=>{ const q=document.querySelector('#q'); q.focus(); q.select(); })()");
          if (st.clear) await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 });
          for (const ch of st.type) { await cdp('Input.insertText', { text: ch }); await sleep(35); }
          await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
          await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
          await settled(cdp, true);
        }
        if (st.click) {
          const ok = await evaluate(cdp, '(()=>{ const e=document.querySelector(' + JSON.stringify(st.click) + '); if(!e) return false; e.scrollIntoView({block:"center"}); e.click(); return true; })()');
          if (!ok) throw new Error('screen ' + (n + 1) + ': nothing matches ' + st.click);
          await sleep(600);
          await settled(cdp);
        }
        did.push(st.say);
      }
      await evaluate(cdp, sc.view
        ? '(()=>{ const e=document.querySelector(' + JSON.stringify(sc.view) + '); window.scrollTo(0, e.getBoundingClientRect().top + window.scrollY - document.querySelector(".top").offsetHeight - 12); })()'
        : 'window.scrollTo(0,0)');
      await sleep(400);
      const shot = await cdp('Page.captureScreenshot', { format: 'webp', quality: 82 });
      const file = String(n + 1).padStart(2, '0') + '.webp';
      fs.writeFileSync(path.join(FRAMES, file), Buffer.from(shot.data, 'base64'));
      const state = await evaluate(cdp, "({href: location.href, count: document.querySelector('#count').innerText.trim(), msg: document.querySelector('#msg').innerText.trim(), verdicts: [...document.querySelectorAll('#vBar [data-v]')].map(b=>({v: b.dataset.v, label: b.innerText.replace(/\\s+/g,' ').trim(), on: !b.classList.contains('off')}))})");
      /* The rows on screen, as the page's own JSON export has them: open the panel, read it,
         and close it again unless this screen is the panel. */
      const exp = JSON.parse(await evaluate(cdp, "(()=>{ const p=document.querySelector('#jsonPanel'), b=document.querySelector('#btnJson'), was=p.hidden; if(was) b.click(); const v=document.querySelector('#jsonOut').value; if(was) b.click(); return v; })()"));
      /* Every row of the export, trimmed to what the table shows; a row opened on this screen
         is kept whole (matched criteria, platforms, references). */
      const open = await evaluate(cdp, "[...document.querySelectorAll('#tbody tr.row.open')].map(r=>r.dataset.id)");
      const { results, ...head } = exp;
      state.export = { ...head, rows: results.length, results: results.map(r => open.includes(r.id) ? r : {
        id: r.id, verdict: r.verdict, cvss: r.cvss ? r.cvss.score : null, severity: r.cvss ? r.cvss.severity : null,
        epss: r.epss ? r.epss.score : null, kev: r.kev ? r.kev.added : null, published: r.published, cwe: r.cwe, target: r.target } ) };
      out.screens.push({ step: sc.step, did, at: +((Date.now() - t0) / 1000).toFixed(1), frame: 'frames/' + file, ...state });
      console.log('screen ' + (n + 1) + '  ' + sc.step + '  ' + results.length + ' rows  ' + file);
    }
    fs.writeFileSync(path.join(HERE, 'session.json'), JSON.stringify(out, null, 1) + '\n');
    console.log('wrote docs/demo/session.json');
    cdp.close();
  } finally {
    chrome.kill();
    await sleep(500);
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (e) { /* Chrome may still hold a lock */ }
  }
}

/* Wait until the page is quiet: the request trace in the header is off (it lingers three
   seconds after the last request, so the gap between the CVEs and EPSS does not count), no
   wait behind the rate limit is announced, and after a lookup the summary has a count. Three
   checks in a row, a second apart. */
async function settled(cdp, lookup) {
  const idle = "!document.querySelector('#trace').classList.contains('on') && !/…\\s*$|Rate limit|Backing off/.test(document.querySelector('#msg').innerText)"
    + (lookup ? " && /\\d/.test(document.querySelector('#count').innerText)" : '');
  await sleep(1500);
  for (let calm = 0, i = 0; calm < 3; i++) {
    if (i > 120) throw new Error('the page never settled');
    await sleep(1000);
    calm = (await evaluate(cdp, idle)) ? calm + 1 : 0;
  }
}

async function until(cdp, expr, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await evaluate(cdp, expr)) return; await sleep(200); }
  throw new Error('timed out waiting for ' + expr);
}

async function evaluate(cdp, expression) {
  const r = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(expression.slice(0, 80) + ': ' + (r.exceptionDetails.exception && r.exceptionDetails.exception.description || r.exceptionDetails.text));
  return r.result.value;
}

function connect(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const pending = new Map();
    let id = 0;
    ws.onmessage = ev => {
      const m = JSON.parse(ev.data);
      if (m.id && pending.has(m.id)) {
        const { ok, ko } = pending.get(m.id);
        pending.delete(m.id);
        m.error ? ko(new Error(m.error.message)) : ok(m.result);
      }
    };
    ws.onerror = reject;
    ws.onopen = () => {
      const send = (method, params = {}) => new Promise((ok, ko) => { pending.set(++id, { ok, ko }); ws.send(JSON.stringify({ id, method, params })); });
      send.close = () => ws.close();
      resolve(send);
    };
  });
}

main().catch(e => { console.error(e.message); process.exit(1); });
