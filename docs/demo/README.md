# The demo behind the README

`docs/media/session.svg` is one real session with SCAN 0.0 in headless Chrome, against the live
site (v0.3.0) and the live NVD and FIRST APIs, recorded on 2026-12-01. This folder holds
everything it was made from.

| File | What it is |
|---|---|
| [`record.js`](record.js) | Drives headless Chrome over the DevTools protocol through four screens, takes one screenshot per screen and reads the page after each step. Node 22+, no dependencies. |
| [`frames/`](frames) | The four screenshots, WebP, 1280×860 at 1.5×, as Chrome took them. |
| [`session.json`](session.json) | The recording: each screen's steps, the address bar, the summary line, the verdict buttons, and the page's own JSON export (every row trimmed to the table's columns; the opened row whole). |
| [`session.md`](session.md) | The same session as a readable transcript. |
| [`render.js`](render.js) | Turns the frames and `session.json` into `docs/media/session.svg` and `session.md`. |

## Record it again

From the repository root, with the network up and Chrome installed (`CHROME=<path>` if it is
somewhere unusual):

```bash
node docs/demo/record.js                         # the live site
node docs/demo/record.js http://localhost:8000/  # a local copy: python -m http.server 8000
node docs/demo/render.js
```

The recorder starts from a fresh profile, so the cache and the NVD budget are empty; the tour is
marked as seen, the way a returning visitor has it. It waits until the request trace in the
header is off and no rate-limit wait is announced before each screenshot, so a slow NVD only
makes the recording slower. The screens are the `SCREENS` table at the top of `record.js`;
`render.js` takes whatever the recording holds. The NVD and EPSS move daily, so a new
recording differs in the counts and the third decimal.

The picture embeds the screenshots as they are (about 750 KB); nothing on the page is redrawn.
