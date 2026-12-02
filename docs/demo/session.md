# SCAN 0.0: the session behind the README

Recorded 2026-12-01 19:55 UTC by [`record.js`](record.js) in headless Chrome against
<https://scan0.offensiveadhd.com/> (v0.3.0 · catalog 2), from a fresh profile: an empty cache and an empty
NVD budget. Viewport 1280×860 at 1.5x. Everything below is read off
the page after each step: the address bar, the summary line, the verdict buttons, and the
page's own JSON export, in the table's order. The full rows are in [`session.json`](session.json);
the screenshots are in [`frames/`](frames) and make up [`../media/session.svg`](../media/session.svg).

## 1/4 · what hits this version, on this platform

- type apache httpd 2.4.49 on windows
- sort by EPSS  
*(14.9 s into the session)*

```text
scan0.offensiveadhd.com/#q=apache httpd 2.4.49 on windows&sort=-epss
90 records · 88 provable · 2 need eyes · 3 in KEV · NVD 2026-12-01 19:55 · 97 unanalysed mentions skipped
90 of 90 shown   EXACT 3 · RANGE 85 · UNANALYSED 2
```

Targets: `cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*`. Platform: Windows. Filters: hidden PLATFORM, ELSEWHERE.

| CVE | verdict | CVSS | EPSS | KEV | published | CWE | target |
|---|---|---|---|---|---|---|---|
| CVE-2021-41773 | `EXACT` | 9.8 critical | 0.999 | 2021-11-03 | 2021-10-05 | CWE-22 | apache:http_server:2.4.49 |
| CVE-2021-42013 | `EXACT` | 9.8 critical | 0.999 | 2021-11-03 | 2021-10-07 | CWE-22 | apache:http_server:2.4.49 |
| CVE-2024-38475 | `RANGE` | 9.1 critical | 0.999 | 2025-05-01 | 2024-07-01 | CWE-116 | apache:http_server:2.4.49 |
| CVE-2021-44790 | `RANGE` | 9.8 critical | 0.965 |  | 2021-12-20 | CWE-787 | apache:http_server:2.4.49 |
| CVE-2024-27316 | `RANGE` | 7.5 high | 0.887 |  | 2024-04-04 | CWE-770 | apache:http_server:2.4.49 |
| CVE-2023-25690 | `RANGE` | 9.8 critical | 0.839 |  | 2023-03-07 | CWE-444 | apache:http_server:2.4.49 |
| CVE-2021-44224 | `RANGE` | 8.2 high | 0.822 |  | 2021-12-20 | CWE-476 | apache:http_server:2.4.49 |
| CVE-2022-22719 | `RANGE` | 7.5 high | 0.698 |  | 2022-03-14 | CWE-665 | apache:http_server:2.4.49 |
| CVE-2024-38472 | `RANGE` | 7.5 high | 0.694 |  | 2024-07-01 | CWE-918 | apache:http_server:2.4.49 |
| CVE-2022-37436 | `RANGE` | 5.3 medium | 0.527 |  | 2023-01-17 | CWE-113 CWE-436 | apache:http_server:2.4.49 |
| CVE-2022-23943 | `RANGE` | 9.8 critical | 0.501 |  | 2022-03-14 | CWE-190 CWE-787 | apache:http_server:2.4.49 |
| CVE-2022-22721 | `RANGE` | 9.1 critical | 0.418 |  | 2022-03-14 | CWE-190 | apache:http_server:2.4.49 |

…and 78 more rows in `session.json`.

## 2/4 · why it matched

- open CVE-2021-41773  
*(20.8 s into the session)*

```text
scan0.offensiveadhd.com/#q=apache httpd 2.4.49 on windows&sort=-epss
90 records · 88 provable · 2 need eyes · 3 in KEV · NVD 2026-12-01 19:55 · 97 unanalysed mentions skipped
90 of 90 shown   EXACT 3 · RANGE 85 · UNANALYSED 2
```

Opened: **CVE-2021-41773**, `EXACT`, CVSS 3.1 9.8 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, EPSS 0.999 (percentile 0.999, 2026-12-01), KEV since 2021-11-03 (due 2021-11-17).

Why: `cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*` = 2.4.49.


## 3/4 · a whole Server header

- paste a Server header  
*(60.3 s into the session)*

```text
scan0.offensiveadhd.com/#q=Server: Apache/2.4.41 (Ubuntu) PHP/7.4.3&sort=-epss
141 records · 126 provable · 9 need eyes · 6 on another platform · 4 in KEV · NVD 2026-12-01 19:55 · 1075 unanalysed mentions skipped
135 of 141 shown · 2 targets   RANGE 125 · ANY 1 · UNANALYSED 9 · ELSEWHERE 6 (hidden)
```

Targets: `cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*`, `cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*`. Platform: ubuntu. Filters: hidden PLATFORM, ELSEWHERE.

| CVE | verdict | CVSS | EPSS | KEV | published | CWE | target |
|---|---|---|---|---|---|---|---|
| CVE-2026-109619 | `RANGE` | 9.2 critical | 0.999 | 2026-10-26 | 2026-10-21 | CWE-416 CWE-755 CWE-824 CWE-1325 | php:php:7.4.3 |
| CVE-2026-109618 | `RANGE` | 9.2 critical | 0.999 | 2026-10-26 | 2026-10-21 | CWE-416 CWE-755 CWE-824 CWE-1325 | php:php:7.4.3 |
| CVE-2021-40438 | `RANGE` | 9.0 critical | 0.999 | 2021-12-01 | 2021-09-16 | CWE-918 | apache:http_server:2.4.41 |
| CVE-2024-38475 | `RANGE` | 9.1 critical | 0.999 | 2025-05-01 | 2024-07-01 | CWE-116 | apache:http_server:2.4.41 |
| CVE-2021-44790 | `RANGE` | 9.8 critical | 0.965 |  | 2021-12-20 | CWE-787 | apache:http_server:2.4.41 |
| CVE-2020-11984 | `RANGE` | 9.8 critical | 0.904 |  | 2020-08-07 | CWE-120 | apache:http_server:2.4.41 |
| CVE-2020-9490 | `RANGE` | 7.5 high | 0.888 |  | 2020-08-07 | CWE-444 | apache:http_server:2.4.41 |
| CVE-2024-27316 | `RANGE` | 7.5 high | 0.887 |  | 2024-04-04 | CWE-770 | apache:http_server:2.4.41 |
| CVE-2023-25690 | `RANGE` | 9.8 critical | 0.839 |  | 2023-03-07 | CWE-444 | apache:http_server:2.4.41 |
| CVE-2021-44224 | `RANGE` | 8.2 high | 0.822 |  | 2021-12-20 | CWE-476 | apache:http_server:2.4.41 |
| CVE-2022-22719 | `RANGE` | 7.5 high | 0.698 |  | 2022-03-14 | CWE-665 | apache:http_server:2.4.41 |
| CVE-2024-38472 | `RANGE` | 7.5 high | 0.694 |  | 2024-07-01 | CWE-918 | apache:http_server:2.4.41 |

…and 123 more rows in `session.json`.

## 4/4 · search the NVD itself

- type kev:1 last:30d has:cvss4 sort:epss  
*(69.2 s into the session)*

```text
scan0.offensiveadhd.com/#q=kev:1 last:30d has:cvss4 sort:epss
31 records · 31 in KEV · NVD 2026-12-01 19:56
8 of 31 shown   LOOKUP 31
```

No target: a search of the NVD. Typed filters: `kev:1` `last:30d` `has:cvss4`. Filters: hidden PLATFORM, ELSEWHERE.

| CVE | verdict | CVSS | EPSS | KEV | published | CWE | target |
|---|---|---|---|---|---|---|---|
| CVE-2026-116606 | `LOOKUP` | 9.3 critical | 0.770 | 2026-11-10 | 2026-11-02 | CWE-288 |  |
| CVE-2026-129243 | `LOOKUP` | 8.8 high | 0.711 | 2026-11-27 | 2026-11-30 | CWE-863 |  |
| CVE-2026-111560 | `LOOKUP` | 8.6 high | 0.664 | 2026-11-10 | 2026-11-02 | CWE-78 |  |
| CVE-2026-115731 | `LOOKUP` | 9.4 critical | 0.125 | 2026-11-17 | 2026-11-03 | CWE-94 CWE-502 |  |
| CVE-2026-131914 | `LOOKUP` | 9.3 critical | 0.042 | 2026-11-24 | 2026-11-19 | CWE-502 |  |
| CVE-2026-134624 | `LOOKUP` | 9.3 critical | 0.018 | 2026-11-23 | 2026-11-22 | CWE-918 |  |
| CVE-2026-125160 | `LOOKUP` | 6.3 medium | 0.011 | 2026-11-30 | 2026-11-17 | CWE-209 |  |
| CVE-2026-132224 | `LOOKUP` | 7.1 high | 0.010 | 2026-11-24 | 2026-11-18 | CWE-642 |  |
