#!/usr/bin/env node
/* The engine's regression harness. Loads the engine block out of index.html and runs it
   against hand-written vectors plus recorded NVD configurations (fixtures below are real
   records, trimmed). Every false positive or false negative anyone finds becomes a line here.
   node scripts/test-engine.js [index.html] */
const fs = require('fs');
const path = require('path');
const file = process.argv[2] || path.join(__dirname, '..', 'index.html');
const dir = path.dirname(file);
const html = fs.readFileSync(file, 'utf8');
const w = {}; new Function('window', fs.readFileSync(path.join(dir, 'catalog.js'), 'utf8'))(w);
const C = w.SCAN0, Q = C.qualifiers;
const m = html.match(/<script>\nwindow\.SCAN0E=\(function\(\)\{([\s\S]*?)\n\}\)\(\);\n<\/script>/);
if (!m) { console.error('engine block not found'); process.exit(1); }
const E = new Function(m[1] + '\n')() || (function () { const win = {}; new Function('window', 'window.SCAN0E=(function(){' + m[1] + '\n})();')(win); return win.SCAN0E; })();

let pass = 0, fails = 0;
const t = (name, got, want) => { const g = JSON.stringify(got), x = JSON.stringify(want); if (g === x) { pass++; } else { fails++; console.error('FAIL ' + name + '\n     got  ' + g + '\n     want ' + x); } };
const cmp = (a, b) => E.vcmp(a, b, Q).cmp;
const sure = (a, b) => E.vcmp(a, b, Q).certain;

/* ---- version ordering ---- */
t('2.4.49 < 2.4.50', cmp('2.4.49', '2.4.50'), -1);
t('2.4 == 2.4.0', cmp('2.4', '2.4.0'), 0);
t('2.4.1 > 2.4', cmp('2.4.1', '2.4'), 1);
t('10.0 > 9.9', cmp('10.0', '9.9'), 1);
t('1.0.2k > 1.0.2', cmp('1.0.2k', '1.0.2'), 1);
t('1.0.2k > 1.0.2a', cmp('1.0.2k', '1.0.2a'), 1);
t('1.0.2a > 1.0.2  (patch letter, not alpha)', cmp('1.0.2a', '1.0.2'), 1);
t('1.0.2k certain', sure('1.0.2k', '1.0.2'), true);
t('1.0a1 < 1.0  (alpha 1)', cmp('1.0a1', '1.0'), -1);
t('1.0b2 > 1.0a1', cmp('1.0b2', '1.0a1'), 1);
t('7.4.0-alpha1 < 7.4.0', cmp('7.4.0-alpha1', '7.4.0'), -1);
t('7.4.0-rc6 > 7.4.0-beta4', cmp('7.4.0-rc6', '7.4.0-beta4'), 1);
t('7.4.0-rc1 < 7.4.0.1', cmp('7.4.0-rc1', '7.4.0.1'), -1);
t('rc vs number certain', sure('7.4.0-rc1', '7.4.0.1'), true);
t('1.8.0-update_5 > 1.8.0', cmp('1.8.0-update_5', '1.8.0'), 1);
t('1.8.0 update 202 > update 5', cmp('1.8.0-update_202', '1.8.0-update_5'), 1);
t('9.3p1 == 9.3p1', cmp('9.3p1', '9.3p1'), 0);
t('9.3p2 > 9.3p1', cmp('9.3p2', '9.3p1'), 1);
t('9.3p1 > 9.3  (portable patch, post-release)', cmp('9.3p1', '9.3'), 1);
t('2.4.49-r1 > 2.4.49', cmp('2.4.49-r1', '2.4.49'), 1);
t('v2.4.49 == 2.4.49', cmp('v2.4.49', '2.4.49'), 0);
t('leading zeros 1.02 == 1.2', cmp('1.02', '1.2'), 0);
t('big build numbers', cmp('10.0.17763.1234', '10.0.17763.999'), 1);
t('date-like', cmp('20240101', '20231231'), 1);
t('4.av4 vs 4.av3', cmp('4.av4', '4.av3'), 1);
t('4.av4 vs 4.1 is uncertain', sure('4.av4', '4.1'), false);
t('4.av4 vs 4 is uncertain', sure('4.av4', '4'), false);
t('4.av4 == 4.av4 certain', E.vcmp('4.av4', '4.av4', Q), { cmp: 0, certain: true });
t('unknown word vs unknown word: uncertain', sure('1.0.foo', '1.0.bar'), false);
t('sp1 > sp0', cmp('6.0-sp1', '6.0'), 1);
t('esr == release', cmp('115.0esr', '115.0'), 0);
t('115.0esr < 115.1', cmp('115.0esr', '115.1'), -1);

/* ---- update normalisation ---- */
t('normUpd update_5 == u5', E.normUpd('update_5'), E.normUpd('u5'));
t('normUpd Service Pack 1 == sp1', E.normUpd('Service Pack 1'), E.normUpd('sp1'));
t('normUpd alpha1 == a1', E.normUpd('a1'), 'alpha1');

/* ---- CPE strings ---- */
const p = E.parseCpe('cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*');
t('parseCpe vendor/product/version', [p.part, p.vendor, p.product, p.version, p.update], ['a', 'apache', 'http_server', '2.4.49', '*']);
t('parseCpe escaped product', E.parseCpe('cpe:2.3:a:joomla:joomla\\!:3.9.0:*:*:*:*:*:*:*').product, 'joomla!');
t('parseCpe escaped ++', E.parseCpe('cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.5:*:*:*:*:*:*:*').product, 'notepad++');
t('formatCpe round trip', E.formatCpe(E.parseCpe('cpe:2.3:a:joomla:joomla\\!:3.9.0:*:*:*:*:*:*:*')), 'cpe:2.3:a:joomla:joomla\\!:3.9.0:*:*:*:*:*:*:*');
t('formatCpe escapes typed value', E.formatCpe(E.makeCpe('a', 'x', 'y', '1.0 (beta)', '*')), 'cpe:2.3:a:x:y:1.0\\ \\(beta\\):*:*:*:*:*:*:*');
t('parseCpe wildcard version', !!E.parseCpe('cpe:2.3:a:x:y:2.4.*:*:*:*:*:*:*:*')._re_version, true);
t('parseCpe short string pads', E.parseCpe('cpe:2.3:o:microsoft:windows_10:1607').other, '*');
t('parseCpe rejects junk', E.parseCpe('not a cpe'), null);

/* ---- attribute matching (NISTIR 7696 tri-state) ---- */
t('ANY criteria matches', E.attrMatch('*', 'sp1'), 1);
t('target unspecified vs specific: unknown', E.attrMatch('sp1', '*'), 0);
t('NA vs NA', E.attrMatch('-', '-'), 1);
t('NA vs value', E.attrMatch('-', 'sp1'), -1);
t('equal', E.attrMatch('sp1', 'sp1'), 1);
t('differs', E.attrMatch('sp1', 'sp2'), -1);

/* ---- criteria matching ---- */
const tgt = E.makeCpe('a', 'apache', 'http_server', '2.4.49', '*');
const exact = { vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', matchCriteriaId: 'x' };
t('exact hit', E.matchCriteria(exact, tgt, Q).r, 1);
t('exact miss', E.matchCriteria(exact, E.makeCpe('a', 'apache', 'http_server', '2.4.50', '*'), Q).r, -1);
const range = { vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', versionStartIncluding: '2.4.7', versionEndIncluding: '2.4.51', matchCriteriaId: 'y' };
t('range hit', E.matchCriteria(range, tgt, Q).r, 1);
t('range how', E.matchCriteria(range, tgt, Q).how, 'range');
t('range miss below', E.matchCriteria(range, E.makeCpe('a', 'apache', 'http_server', '2.4.6', '*'), Q).r, -1);
t('range miss above', E.matchCriteria(range, E.makeCpe('a', 'apache', 'http_server', '2.4.52', '*'), Q).r, -1);
t('range end excluding', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*', versionStartIncluding: '1.0.2', versionEndExcluding: '1.0.2k' }, E.makeCpe('a', 'openssl', 'openssl', '1.0.2k', '*'), Q).r, -1);
t('range end excluding, inside', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*', versionStartIncluding: '1.0.2', versionEndExcluding: '1.0.2k' }, E.makeCpe('a', 'openssl', 'openssl', '1.0.2j', '*'), Q).r, 1);
t('foreign product', E.matchCriteria(exact, E.makeCpe('a', 'nginx', 'nginx', '1.0', '*'), Q).foreign, true);
t('any-version criteria', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*' }, tgt, Q).how, 'any');
t('pre-release at the lower bound: unknown (the NVD would say inside)', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:php:php:*:*:*:*:*:*:*:*', versionStartIncluding: '7.4.0', versionEndExcluding: '7.4.5' }, E.makeCpe('a', 'php', 'php', '7.4.0', 'alpha1'), Q).r, 0);
t('pre-release at the upper bound: unknown (the NVD would say outside)', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:php:php:*:*:*:*:*:*:*:*', versionStartIncluding: '7.3.0', versionEndExcluding: '7.4.0' }, E.makeCpe('a', 'php', 'php', '7.4.0', 'alpha1'), Q).r, 0);
t('pre-release well inside a range: hit', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:php:php:*:*:*:*:*:*:*:*', versionStartIncluding: '7.3.0', versionEndExcluding: '7.4.5' }, E.makeCpe('a', 'php', 'php', '7.4.0', 'alpha1'), Q).r, 1);
t('post-release update well inside a range: hit', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:oracle:jdk:*:*:*:*:*:*:*:*', versionStartIncluding: '1.8.0', versionEndExcluding: '1.9.0' }, E.makeCpe('a', 'oracle', 'jdk', '1.8.0', 'update_5'), Q).r, 1);
t('pre-release inside as a version, outside as a pre-release: unknown', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:php:php:*:*:*:*:*:*:*:*', versionStartIncluding: '7.4.0', versionEndExcluding: '7.4.23' }, E.makeCpe('a', 'php', 'php', '7.4.0', 'alpha1'), Q).r, 0);
t('pre-release ambiguity is explained', /inside as 7.4.0/.test(E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:php:php:*:*:*:*:*:*:*:*', versionStartIncluding: '7.4.0', versionEndExcluding: '7.4.23' }, E.makeCpe('a', 'php', 'php', '7.4.0', 'alpha1'), Q).why), true);
t('pre-release clearly outside both ways: miss', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:php:php:*:*:*:*:*:*:*:*', versionStartIncluding: '8.0.0', versionEndExcluding: '8.0.10' }, E.makeCpe('a', 'php', 'php', '7.4.0', 'alpha1'), Q).r, -1);
t('unanalysed: phrase followed by a matching version', E.mentionsVersion('In PHP versions 7.4.x below 7.4.33 and 8.0.x below 8.0.1, something.', 'php', '7.4.0'), 'PHP versions 7.4.x');
t('unanalysed: phrase followed by another major only', E.mentionsVersion('In PHP versions 8.1.* before 8.1.29, something.', 'php', '7.4.0'), null);
t('unanalysed: plugin noise rejected', E.mentionsVersion('The plugin is vulnerable to PHP Object Injection in versions up to 3.2.1.', 'php', '7.4.0'), null);
t('unanalysed: multi-word phrase', E.mentionsVersion('Apache HTTP Server 2.4.49 and earlier', 'http server', '2.4.49'), 'HTTP Server 2.4.49');
t('unanalysed: no version on the target accepts any', E.mentionsVersion('nginx 1.18.0 through 1.20.0', 'nginx', '*'), 'nginx 1.18.0');
t('unanalysed: no version in prose', E.mentionsVersion('nginx has a bug.', 'nginx', '1.18.0'), null);
t('criteria wants an update the user did not give: unknown', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:php:php:7.4.0:alpha1:*:*:*:*:*:*' }, E.makeCpe('a', 'php', 'php', '7.4.0', '*'), Q).r, 0);
t('criteria NA update vs release target: hit', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:php:php:7.4.0:-:*:*:*:*:*:*' }, E.makeCpe('a', 'php', 'php', '7.4.0', '*'), Q).r, 1);
t('criteria NA update vs alpha target: miss', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:php:php:7.4.0:-:*:*:*:*:*:*' }, E.makeCpe('a', 'php', 'php', '7.4.0', 'alpha1'), Q).r, -1);
t('update spelled differently still matches', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:oracle:jdk:1.8.0:update_5:*:*:*:*:*:*' }, E.makeCpe('a', 'oracle', 'jdk', '1.8.0', 'u5'), Q).r, 1);
t('uncertain comparison is unknown, not a guess', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:x:y:*:*:*:*:*:*:*:*', versionEndExcluding: '4.1' }, E.makeCpe('a', 'x', 'y', '4.av4', '*'), Q).r, 0);
t('target_sw note, not a miss', E.matchCriteria({ vulnerable: true, criteria: 'cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:node.js:*:*' }, E.makeCpe('a', 'jquery', 'jquery', '3.4.1', '*'), Q).notes, ['target_sw=node.js']);

/* ---- whole configurations (recorded from the NVD, trimmed) ---- */
const ragnarok = { id: 'CVE-2007-4723', configurations: [{ operator: 'AND', nodes: [
  { operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:ragnarok_online_control_panel_project:ragnarok_online_control_panel:4.3.4a:*:*:*:*:*:*:*', matchCriteriaId: '12F2E1BB' }] },
  { operator: 'OR', negate: false, cpeMatch: [{ vulnerable: false, criteria: 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', matchCriteriaId: '5A6CD1F4' }] } ] }] };
t('platform-only mention is PLATFORM, not a hit', E.evalCve(ragnarok, [tgt], Q).verdict, 'PLATFORM');
t('the vulnerable side of the same record is COND', E.evalCve(ragnarok, [E.makeCpe('a', 'ragnarok_online_control_panel_project', 'ragnarok_online_control_panel', '4.3.4a', '*')], Q).verdict, 'COND');
t('COND lists the platform', E.evalCve(ragnarok, [E.makeCpe('a', 'ragnarok_online_control_panel_project', 'ragnarok_online_control_panel', '4.3.4a', '*')], Q).platforms, ['cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*']);
const cve41773 = { id: 'CVE-2021-41773', configurations: [
  { nodes: [{ operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', matchCriteriaId: 'B201CFB2' }] }] },
  { nodes: [{ operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:o:fedoraproject:fedora:34:*:*:*:*:*:*:*', matchCriteriaId: 'A930E247' }, { vulnerable: true, criteria: 'cpe:2.3:o:fedoraproject:fedora:35:*:*:*:*:*:*:*', matchCriteriaId: '80E516C0' }] }] } ] };
t('CVE-2021-41773 vs 2.4.49 is EXACT', E.evalCve(cve41773, [tgt], Q).verdict, 'EXACT');
t('CVE-2021-41773 vs 2.4.50 is NONE', E.evalCve(cve41773, [E.makeCpe('a', 'apache', 'http_server', '2.4.50', '*')], Q).verdict, 'NONE');
t('CVE-2021-41773 vs fedora 35 is EXACT (its own node)', E.evalCve(cve41773, [E.makeCpe('o', 'fedoraproject', 'fedora', '35', '*')], Q).verdict, 'EXACT');
const cve44790 = { id: 'CVE-2021-44790', configurations: [{ nodes: [{ operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', versionStartIncluding: '2.4.7', versionEndIncluding: '2.4.51', matchCriteriaId: '0AE8AF1A' }] }] }] };
t('CVE-2021-44790 vs 2.4.49 is RANGE', E.evalCve(cve44790, [tgt], Q).verdict, 'RANGE');
t('CVE-2021-44790 vs 2.4.52 is NONE', E.evalCve(cve44790, [E.makeCpe('a', 'apache', 'http_server', '2.4.52', '*')], Q).verdict, 'NONE');
t('CVE-2021-44790 vs 2.4.51 (inclusive end) is RANGE', E.evalCve(cve44790, [E.makeCpe('a', 'apache', 'http_server', '2.4.51', '*')], Q).verdict, 'RANGE');
const runningOn = { id: 'X', configurations: [{ operator: 'AND', nodes: [
  { operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:o:tesla:model_3_firmware:*:*:*:*:*:*:*:*', versionEndExcluding: '2022.8.2', matchCriteriaId: 'a' }] },
  { operator: 'OR', negate: false, cpeMatch: [{ vulnerable: false, criteria: 'cpe:2.3:h:tesla:model_3:-:*:*:*:*:*:*:*', matchCriteriaId: 'b' }] } ] }] };
t('running-on firmware is COND', E.evalCve(runningOn, [E.makeCpe('o', 'tesla', 'model_3_firmware', '2022.8.1', '*')], Q).verdict, 'COND');
t('running-on hardware is PLATFORM', E.evalCve(runningOn, [E.makeCpe('h', 'tesla', 'model_3', '-', '*')], Q).verdict, 'PLATFORM');
t('running-on with both targets given is RANGE', E.evalCve(runningOn, [E.makeCpe('o', 'tesla', 'model_3_firmware', '2022.8.1', '*'), E.makeCpe('h', 'tesla', 'model_3', '-', '*')], Q).verdict, 'RANGE');
const anyVer = { id: 'Y', configurations: [{ nodes: [{ operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', matchCriteriaId: 'c' }] }] }] };
t('all-versions record is ANY', E.evalCve(anyVer, [tgt], Q).verdict, 'ANY');
const negated = { id: 'Z', configurations: [{ operator: 'AND', nodes: [
  { operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', matchCriteriaId: 'c' }] },
  { operator: 'OR', negate: true, cpeMatch: [{ vulnerable: false, criteria: 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', matchCriteriaId: 'd' }] } ] }] };
t('negated node excludes the version', E.evalCve(negated, [tgt], Q).verdict, 'NONE');
t('negated node leaves other versions', E.evalCve(negated, [E.makeCpe('a', 'apache', 'http_server', '2.4.50', '*')], Q).verdict, 'ANY');
const noCfg = { id: 'N', configurations: [] };
t('no configurations is NONE', E.evalCve(noCfg, [tgt], Q).verdict, 'NONE');
t('MAYBE when the update is unspecified', E.evalCve({ id: 'M', configurations: [{ nodes: [{ operator: 'OR', cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:php:php:7.4.0:alpha1:*:*:*:*:*:*', matchCriteriaId: 'e' }] }] }] }, [E.makeCpe('a', 'php', 'php', '7.4.0', '*')], Q).verdict, 'MAYBE');
t('EXACT beats MAYBE across configurations', E.evalCve({ id: 'M2', configurations: [{ nodes: [{ operator: 'OR', cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:php:php:7.4.0:alpha1:*:*:*:*:*:*', matchCriteriaId: 'e' }, { vulnerable: true, criteria: 'cpe:2.3:a:php:php:7.4.0:*:*:*:*:*:*:*', matchCriteriaId: 'f' }] }] }] }, [E.makeCpe('a', 'php', 'php', '7.4.0', '*')], Q).verdict, 'EXACT');

/* ---- the query parser ---- */
const pq = s => E.parseQuery(s);
t('CVE id', pq('CVE-2021-44228').cves, ['CVE-2021-44228']);
t('several CVE ids', pq('cve-2021-44228, CVE-2021-45046').cves, ['CVE-2021-44228', 'CVE-2021-45046']);
t('cpe string', pq('cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*').items[0].cpe.version, '3.4.1');
t('shorthand vendor:product:version', pq('apache:http_server:2.4.49').items[0].cpe.product, 'http_server');
t('shorthand with part', pq('o:microsoft:windows_10:1809').items[0].cpe.part, 'o');
const s1 = pq('apache httpd 2.4.49').items[0].splits;
t('name + version: version-bearing split first', s1[0], { productText: 'apache httpd', versions: [{ v: '2.4.49', u: '*' }], tokens: 2 });
t('name + version: the whole text, versionless, last', s1[1], { productText: 'apache httpd 2 4 49', versions: [{ v: '*', u: '*' }], tokens: 3 });
t('colon as separator', pq('nginx:1.18.0').items[0].splits[0].productText, 'nginx');
t('name/version', pq('nginx/1.18.0').items[0].splits[0], { productText: 'nginx', versions: [{ v: '1.18.0', u: '*' }], tokens: 1 });
t('Server header, several products', pq('Server: Apache/2.4.49 (Ubuntu) OpenSSL/1.1.1f').items.map(i => i.splits[0].productText), ['apache', 'openssl']);
t('semicolon list', pq('nginx 1.18.0; openssl 1.1.1k').items.length, 2);
t('embedded qualifier', pq('php 7.4.0alpha1').items[0].splits[0].versions[0], { v: '7.4.0', u: 'alpha1' });
t('embedded qualifier keeps the raw form too', pq('php 7.4.0alpha1').items[0].splits[0].versions[1], { v: '7.4.0alpha1', u: '*' });
t('separate qualifier token', pq('php 7.4.0 alpha1').items[0].splits[0].versions[0], { v: '7.4.0', u: 'alpha1' });
t('update 5', pq('jdk 1.8.0 update 5').items[0].splits[0].versions[0], { v: '1.8.0', u: 'update_5' });
t('service pack', pq('windows 7 sp1').items[0].splits[0].versions[0].u, 'sp1');
t('openssh 9.3p1', pq('openssh 9.3p1').items[0].splits[0].versions[0], { v: '9.3', u: 'p1' });
t('gentoo revision keeps raw first', pq('apache 2.4.49-r1').items[0].splits[0].versions[0], { v: '2.4.49-r1', u: '*' });
t('gentoo revision alternatives', pq('apache 2.4.49-r1').items[0].splits[0].versions.length, 3);
t('v prefix stripped', pq('jquery v3.4.1').items[0].splits[0].versions[0].v, '3.4.1');
t('windows 10 1809 splits', pq('windows 10 1809').items[0].splits.map(s => s.productText), ['windows 10', 'windows 10 1809']);
t('windows 7 sp1 splits', pq('windows 7 sp1').items[0].splits.map(s => s.productText), ['windows', 'windows 7 sp1']);
t('4.av4 is version-like', pq('thing 4.av4').items[0].splits[0].versions[0].v, '4.av4');
t('no version', pq('wordpress').items[0].splits[0].versions[0].v, '*');
t('empty', pq('   ').kind, 'empty');

/* ---- alias resolution ---- */
t('alias: httpd', E.resolveAlias(pq('apache httpd 2.4.49').items[0], C).cpes, ['a:apache:http_server']);
t('alias: nginx has three vendors', E.resolveAlias(pq('nginx/1.18.0').items[0], C).cpes.length, 3);
t('alias: windows 10 1809 adds the family product', E.resolveAlias(pq('windows 10 1809').items[0], C).cpes, ['o:microsoft:windows_10', 'o:microsoft:windows_10_1809|*']);
t('alias: windows 10 alone has no family', E.resolveAlias(pq('windows 10').items[0], C).cpes, ['o:microsoft:windows_10']);
t('alias: unknown product', E.resolveAlias(pq('frobnicator 1.0').items[0], C), null);
t('alias: split carries the version', E.resolveAlias(pq('Server: nginx/1.18.0').items[0], C).split.versions[0].v, '1.18.0');

/* ---- ranking dictionary hits ---- */
const prods = [
  { cpeName: 'cpe:2.3:a:igor_sysoev:nginx:0.3.2:*:*:*:*:*:*:*', deprecated: false, titles: [{ lang: 'en', title: 'Nginx 0.3.2' }] },
  { cpeName: 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*', deprecated: false, titles: [{ lang: 'en', title: 'F5 NGINX 1.18.0' }] },
  { cpeName: 'cpe:2.3:a:f5:nginx:1.19.0:*:*:*:*:*:*:*', deprecated: false, titles: [{ lang: 'en', title: 'F5 NGINX 1.19.0' }] },
  { cpeName: 'cpe:2.3:a:f5:nginx_plus:r30:*:*:*:*:*:*:*', deprecated: false, titles: [{ lang: 'en', title: 'F5 NGINX Plus R30' }] },
  { cpeName: 'cpe:2.3:a:vector:ultra_mini_httpd:1.21:*:*:*:*:*:*:*', deprecated: false, titles: [{ lang: 'en', title: 'vector Ultra Mini HTTPD 1.21' }] } ];
const rk = E.rankProducts('nginx', prods);
t('rank: exact product names first', rk.slice(0, 2).map(g => g.key).sort(), ['a:f5:nginx', 'a:igor_sysoev:nginx']);
t('rank: nginx_plus below nginx', rk.findIndex(g => g.key === 'a:f5:nginx_plus') > 1, true);
t('rank: unrelated last', rk[rk.length - 1].key, 'a:vector:ultra_mini_httpd');
t('rank: versions collected', rk.find(g => g.key === 'a:f5:nginx').versions.length, 2);
t('jaro-winkler identical', E.jaroWinkler('nginx', 'nginx'), 1);
t('dice disjoint', E.dice('abc', 'xyz'), 0);

/* ---- snapping to the dictionary ---- */
const dict = ['cpe:2.3:a:oracle:jdk:1.8.0:*:*:*:*:*:*:*', 'cpe:2.3:a:oracle:jdk:1.8.0:update_5:*:*:*:*:*:*', 'cpe:2.3:a:php:php:7.4.0:alpha1:*:*:*:*:*:*', 'cpe:2.3:a:php:php:7.4.0:-:*:*:*:*:*:*'].map(E.parseCpe);
t('snap u5 → update_5', E.snapVersion([{ v: '1.8.0', u: 'u5' }], dict).u, 'update_5');
t('snap plain version to the star entry', E.snapVersion([{ v: '1.8.0', u: '*' }], dict).u, '*');
t('snap alpha1', E.snapVersion([{ v: '7.4.0alpha1', u: '*' }, { v: '7.4.0', u: 'alpha1' }], dict).u, 'alpha1');
t('snap: nothing fits', E.snapVersion([{ v: '9.9.9', u: '*' }], dict), null);

/* ---- reading records ---- */
const rec = { id: 'CVE-X', metrics: { cvssMetricV2: [{ source: 'nvd@nist.gov', type: 'Primary', cvssData: { version: '2.0', baseScore: 4.3, vectorString: 'AV:N/AC:M/Au:N/C:P/I:N/A:N' }, baseSeverity: 'MEDIUM' }], cvssMetricV31: [{ source: 'cna', type: 'Secondary', cvssData: { version: '3.1', baseScore: 7.5, baseSeverity: 'HIGH', vectorString: 'CVSS:3.1/…' } }, { source: 'nvd@nist.gov', type: 'Primary', cvssData: { version: '3.1', baseScore: 9.8, baseSeverity: 'CRITICAL', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }] }, weaknesses: [{ source: 'cna', type: 'Secondary', description: [{ lang: 'en', value: 'CWE-22' }] }, { source: 'nvd@nist.gov', type: 'Primary', description: [{ lang: 'en', value: 'NVD-CWE-Other' }] }], descriptions: [{ lang: 'es', value: 'hola' }, { lang: 'en', value: 'hello' }], cisaExploitAdd: '2021-11-03' };
t('metrics prefer v3.1 Primary', E.metrics(rec), { version: '3.1', score: 9.8, severity: 'CRITICAL', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', source: 'nvd@nist.gov' });
t('cwes real ids first', E.cwes(rec), ['CWE-22']);
t('english description', E.descOf(rec), 'hello');
t('kev', E.kev(rec).added, '2021-11-03');
t('v2 severity fallback', E.metrics({ metrics: { cvssMetricV2: rec.metrics.cvssMetricV2 } }).severity, 'MEDIUM');
t('sevOf', [E.sevOf(9.8), E.sevOf(7), E.sevOf(4), E.sevOf(0.1)], ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);

/* ---- EPSS display never rounds up to 1.000 ---- */
t('fmtProb 0.99992 truncates to 0.999, not 1.000', E.fmtProb(0.99992, 3), '0.999');
t('fmtProb 0.99964 truncates to 0.999', E.fmtProb(0.99964, 3), '0.999');
t('fmtProb 0.9684 truncates, no rounding up', E.fmtProb(0.9684, 3), '0.968');
t('fmtProb 0.5 exact', E.fmtProb(0.5, 3), '0.500');
t('fmtProb tiny non-zero shows a floor marker', E.fmtProb(0.00042, 3), '<0.001');
t('fmtProb 0.001 exact', E.fmtProb(0.001, 3), '0.001');
t('fmtProb zero', E.fmtProb(0, 3), '0.000');
t('fmtProb null', E.fmtProb(null, 3), '—');
t('fmtProb a genuine 1 is still capped below 1.000', E.fmtProb(1, 3), '0.999');

/* ---- found by the vulnlookup review, 2026-11-27: the same engine, the same two bugs ---- */
t('1.1.1u < 1.1.1za (two-letter OpenSSL suffix)', cmp('1.1.1u', '1.1.1za'), -1);
t('1.1.1za < 1.1.1zb', cmp('1.1.1za', '1.1.1zb'), -1);
t('1.1.1zb > 1.1.1za', cmp('1.1.1zb', '1.1.1za'), 1);
t('1.1.1z < 1.1.1za', cmp('1.1.1z', '1.1.1za'), -1);
t('1.1.1za vs 1.1.1zb certain', sure('1.1.1za', '1.1.1zb'), true);
t('1.0.0-rc1 < 1.0 (zeros say nothing)', cmp('1.0.0-rc1', '1.0'), -1);
t('7.4.0-alpha1 < 7.4', cmp('7.4.0-alpha1', '7.4'), -1);
t('1.0 > 1.0.0.0-beta2', cmp('1.0', '1.0.0.0-beta2'), 1);
t('1.0.0.5 > 1.0 still', cmp('1.0.0.5', '1.0'), 1);

/* ---- links: ?q= from other tools, #q= written by the page ---- */
const L = (s, h) => E.linkParams(s, h);
const none = { q: '', mode: '', kev: false, sev: 0, epss: 0, filter: '', sort: '' };
t('link: nothing', L('', ''), none);
t('link: ?q= free text', L('?q=apache%20httpd%202.4.49', '').q, 'apache httpd 2.4.49');
t('link: ?q= with + for spaces', L('?q=nginx+1.18.0', '').q, 'nginx 1.18.0');
t('link: hash still works', L('', '#q=openssl%201.1.1k&mode=thorough'), Object.assign({}, none, { q: 'openssl 1.1.1k', mode: 'thorough' }));
t('link: hash wins over the query string', L('?q=nginx', '#q=apache').q, 'apache');
t('link: query string fills what the hash lacks', L('?kev=1', '#q=apache').kev, true);
t('link: ?cve= list, deduplicated, upper-cased', L('?cve=cve-2021-44228,CVE-2021-41773%20CVE-2021-44228', '').q, 'CVE-2021-44228, CVE-2021-41773');
t('link: ?cve= with nothing CVE-shaped', L('?cve=hello', '').q, '');
t('link: ?cpe=', L('?cpe=cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', '').q, 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*');
t('link: ?product=&version=', L('?product=apache%20httpd&version=2.4.49', '').q, 'apache httpd 2.4.49');
t('link: ?product= alone', L('?product=openssl', '').q, 'openssl');
t('link: ?q= beats the structured forms', L('?q=nginx&cve=CVE-2021-44228', '').q, 'nginx');
t('link: filters', L('?q=x&kev=true&sev=7&epss=0.1&filter=CWE-79', ''), { q: 'x', mode: '', kev: true, sev: 7, epss: 0.1, filter: 'CWE-79', sort: '' });
t('link: malformed filters read as defaults', L('?sev=11&epss=2&kev=maybe&mode=turbo', ''), none);
t('link: negative and NaN read as defaults', L('?sev=-1&epss=abc', ''), none);
t('link: an overlong query is cut', L('?q=' + 'a'.repeat(3000), '').q.length, 2000);
t('hash: defaults left out', E.linkHash(none), '');
t('hash: spaces as %20, plus kept', E.linkHash(Object.assign({}, none, { q: 'c++ 1.0', kev: true })), '#q=c%2B%2B%201.0&kev=1');
t('hash: round trip', L('', E.linkHash({ q: 'apache httpd 2.4.49', mode: 'thorough', kev: true, sev: 9, epss: 0.5, filter: 'rce', sort: '-epss' })), { q: 'apache httpd 2.4.49', mode: 'thorough', kev: true, sev: 9, epss: 0.5, filter: 'rce', sort: '-epss' });

/* ---- found while recording the README demo, 2026-11-28: OpenSSL/1.1.1u asked about
   cpe:…:1.1.1:u (version 1.1.1, update "u") and came back as 58 MAYBE rows. A lone u or p after
   the digits is a patch letter, as the comparator already says; the update reading is second.
   And the dictionary matches the version field exactly, so a patch-letter version is asked
   whole: …:1.1.1 never returns 1.1.1u. ---- */
const SV = v => E.splitVersion(v);
t('1.1.1u is a patch letter, not update u', SV('1.1.1u')[0], { v: '1.1.1u', u: '*' });
t('1.1.1u keeps the update reading second', SV('1.1.1u')[1], { v: '1.1.1', u: 'u' });
t('1.0.2p is a patch letter, not patch p', SV('1.0.2p')[0], { v: '1.0.2p', u: '*' });
t('9.3p1 is still update p1', SV('9.3p1')[0], { v: '9.3', u: 'p1' });
t('8u202 is still update u202', SV('8u202')[0], { v: '8', u: 'u202' });
t('7.4.0alpha1 is still update alpha1', SV('7.4.0alpha1')[0], { v: '7.4.0', u: 'alpha1' });
t('Server header: OpenSSL/1.1.1u asks for 1.1.1u', pq('Server: nginx/1.18.0 OpenSSL/1.1.1u').items[1].splits[0].versions[0], { v: '1.1.1u', u: '*' });
t('typed: openssl 1.0.2u asks for 1.0.2u', pq('openssl 1.0.2u').items[0].splits[0].versions[0], { v: '1.0.2u', u: '*' });
const DV = v => E.dictVersion(v);
t('dictionary: a patch letter is asked whole', DV('1.1.1u'), '1.1.1u');
t('dictionary: two letters too', DV('1.1.1za'), '1.1.1za');
t('dictionary: 1.0.2k whole', DV('1.0.2k'), '1.0.2k');
t('dictionary: a plain version as it is', DV('2.4.49'), '2.4.49');
t('dictionary: an update spelling by its numeric part', DV('7.4.0'), '7.4.0');
t('dictionary: 2.4.49-r1 by its numeric part', DV('2.4.49-r1'), '2.4.49');
const D1u = [E.parseCpe('cpe:2.3:a:openssl:openssl:1.1.1u:*:*:*:*:*:*:*')];
t('snap: 1.1.1u found when asked whole', E.snapVersion(SV('1.1.1u'), D1u) && E.snapVersion(SV('1.1.1u'), D1u).v, '1.1.1u');

/* ==== 0.3: the query language, platforms, every CVSS version, lists by link ==== */
const pin = s => E.parseInput(s, C);

/* ---- CVSS 4.0 beside 3.x ---- */
const rec4 = { id: 'CVE-2024-0001', metrics: {
  cvssMetricV40: [{ source: 'cna@example.org', type: 'Secondary', cvssData: { version: '4.0', baseScore: 9.3, baseSeverity: 'CRITICAL', vectorString: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' } }],
  cvssMetricV31: [{ source: 'cna@example.org', type: 'Secondary', cvssData: { version: '3.1', baseScore: 7.5, baseSeverity: 'HIGH', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' } }, { source: 'nvd@nist.gov', type: 'Primary', cvssData: { version: '3.1', baseScore: 9.8, baseSeverity: 'CRITICAL', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }],
  cvssMetricV2: [{ source: 'nvd@nist.gov', type: 'Primary', cvssData: { version: '2.0', baseScore: 5, vectorString: 'AV:N/AC:L/Au:N/C:N/I:N/A:P' }, baseSeverity: 'MEDIUM' }] } };
const all4 = E.metricsAll(rec4);
t('metricsAll: every version, newest first', all4.map(x => x.version), ['4.0', '3.1', '3.1', '2.0']);
t('metricsAll: the NVD\'s own score first inside a version', all4[1].source, 'nvd@nist.gov');
t('metricsAll: v2 severity from the wrapper', all4[3].severity, 'MEDIUM');
t('pickScore: CVSS 4 leads by default', E.pickScore(all4).version, '4.0');
t('pickScore: CVSS 3 leads when asked', [E.pickScore(all4, '3').version, E.pickScore(all4, '3').score], ['3.1', 9.8]);
t('pickScore: falls back to what the record has', E.pickScore(E.metricsAll(rec), '4').version, '3.1');
t('pickScore: no score', E.pickScore(E.metricsAll({ id: 'X' })), null);
t('metricsAll: a score that is not a number is dropped', E.metricsAll({ metrics: { cvssMetricV31: [{ cvssData: { baseScore: '9.8<img>' } }] } }), []);
t('metricsAll: an invented severity is replaced by the score\'s own', E.metricsAll({ metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: 'x" onmouseover="y' } }] } })[0].severity, 'CRITICAL');
t('metricsAll: identical vectors listed once', E.metricsAll({ metrics: { cvssMetricV31: [rec4.metrics.cvssMetricV31[1], rec4.metrics.cvssMetricV31[1]] } }).length, 1);
t('parseVector: v3.1', E.parseVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N').map(p => p.k + '=' + p.label), ['AV=Network', 'AC=Low', 'PR=None', 'UI=Required', 'S=Changed', 'C=High', 'I=Low', 'A=None']);
t('parseVector: v4.0 names the new parts', E.parseVector('CVSS:4.0/AV:A/AT:P/VC:H/SC:L').map(p => p.name + '=' + p.label), ['Attack vector=Adjacent', 'Attack requirements=Present', 'Confidentiality=High', 'Downstream confidentiality=Low']);
t('parseVector: v2', E.parseVector('AV:N/AC:M/Au:N/C:P/I:N/A:C').map(p => p.label), ['Network', 'Medium', 'None', 'Partial', 'None', 'Complete']);
t('parseVector: junk', E.parseVector('__proto__:x/constructor:y/nonsense'), []);

/* ---- platforms: "on windows", os:, the bracket of a Server: header ---- */
const P = s => E.resolvePlatform(s, C);
t('platform: a family', [P('windows').label, P('windows').exact.length, P('windows').pats.length > 1], ['Windows', 0, true]);
t('platform: a member answers to its family\'s generic entries', [P('ubuntu').family, P('ubuntu').pats, P('ubuntu').exact], ['Linux', ['o:linux:linux_kernel'], [{ key: 'o:canonical:ubuntu_linux', version: '*' }]]);
t('platform: a member with its release', P('ubuntu 22.04').exact, [{ key: 'o:canonical:ubuntu_linux', version: '22.04' }]);
t('platform: windows 10 1809 names the product family too', P('windows 10 1809').exact.map(e => e.key), ['o:microsoft:windows_10', 'o:microsoft:windows_10_1809']);
t('platform: not a platform', [P('rails 6.0'), P('apache httpd'), P('')], [null, null, null]);
t('on: lifted out of the query', [pin('apache httpd 2.4.49 on windows').platforms.map(p => p.label), pin('apache httpd 2.4.49 on windows').items[0].splits[0].productText], [['Windows'], 'apache httpd']);
t('on: ruby on rails stays a product', [pin('ruby on rails 6.0.0').platforms.length, E.resolveAlias(pin('ruby on rails 6.0.0').items[0], C).cpes.length > 0], [0, true]);
t('on: a release, then a filter', [pin('openssl 3.0.2 on ubuntu 22.04 kev:1').platforms[0].label, pin('openssl 3.0.2 on ubuntu 22.04 kev:1').ops.length], ['ubuntu 22.04', 1]);
t('on: or', pin('nginx 1.18.0 on windows or linux').platforms.map(p => p.label), ['Windows', 'Linux']);
t('os: quoted', pin('os:"ubuntu 22.04" openssl 3.0.2').platforms[0].exact[0].version, '22.04');
t('os: unknown is reported, not guessed', pin('nginx 1.18.0 os:plan9').errors, ['os:plan9']);
t('Server header: the bracket names the platform', [pin('Server: Apache/2.4.41 (Ubuntu) PHP/7.4.3').platforms.map(p => p.label + (p.implied ? ' (implied)' : '')), pin('Server: Apache/2.4.41 (Ubuntu) PHP/7.4.3').items.length], [['ubuntu (implied)'], 2]);
t('Server header: (Win64)', pin('Server: Apache/2.4.49 (Win64) OpenSSL/1.1.1l').platforms[0].label, 'Windows');
t('Server header: (Unix) is not Windows', pin('Apache/2.4.49 (Unix)').platforms[0].label, 'Unix-like');
/* CVE-2022-22720-style record: vulnerable in the product, only when it runs on Windows */
const onWin = { id: 'W', configurations: [{ operator: 'AND', nodes: [
  { operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', versionEndIncluding: '2.4.52', matchCriteriaId: 'w1' }] },
  { operator: 'OR', negate: false, cpeMatch: [{ vulnerable: false, criteria: 'cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*', matchCriteriaId: 'w2' }] } ] }] };
const pl = s => pin('x 1 on ' + s).platforms;
t('no platform named: COND, as before', E.evalCve(onWin, [tgt], Q).verdict, 'COND');
t('on windows: the condition is met, RANGE', E.evalCve(onWin, [tgt], Q, pl('windows')).verdict, 'RANGE');
t('on windows: says which criterion matched the platform', E.evalCve(onWin, [tgt], Q, pl('windows')).platformOk, ['cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*']);
t('on windows 10: the generic Windows entry still counts', E.evalCve(onWin, [tgt], Q, pl('windows 10')).verdict, 'RANGE');
t('on linux: set aside as ELSEWHERE, never deleted', E.evalCve(onWin, [tgt], Q, pl('linux')).verdict, 'ELSEWHERE');
t('on linux: lists the platform it does apply on', E.evalCve(onWin, [tgt], Q, pl('linux')).platforms, ['cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*']);
t('on windows or linux: met', E.evalCve(onWin, [tgt], Q, pl('windows or linux')).verdict, 'RANGE');
t('a platform never rules out a record with no platform node', E.evalCve(cve44790, [tgt], Q, pl('linux')).verdict, 'RANGE');
t('hardware is not an operating system: still COND', E.evalCve(runningOn, [E.makeCpe('o', 'tesla', 'model_3_firmware', '2022.8.1', '*')], Q, pl('linux')).verdict, 'COND');
t('a platform-only mention stays PLATFORM', E.evalCve(ragnarok, [tgt], Q, pl('windows')).verdict, 'PLATFORM');
/* "not when running on Windows": a negated platform node is left unknown, so the row is never dropped */
const notWin = { id: 'NW', configurations: [{ operator: 'AND', nodes: [onWin.configurations[0].nodes[0], Object.assign({}, onWin.configurations[0].nodes[1], { negate: true })] }] };
t('a negated platform node: COND with or without a platform', [E.evalCve(notWin, [tgt], Q).verdict, E.evalCve(notWin, [tgt], Q, pl('windows')).verdict, E.evalCve(notWin, [tgt], Q, pl('linux')).verdict], ['COND', 'COND', 'COND']);
const onUbuntu20 = { id: 'U', configurations: [{ operator: 'AND', nodes: [
  { operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', matchCriteriaId: 'u1' }] },
  { operator: 'OR', negate: false, cpeMatch: [{ vulnerable: false, criteria: 'cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:lts:*:*:*', matchCriteriaId: 'u2' }] } ] }] };
t('on ubuntu 20.04: the release matches', E.evalCve(onUbuntu20, [tgt], Q, pl('ubuntu 20.04')).verdict, 'EXACT');
t('on ubuntu 22.04: another release, ELSEWHERE', E.evalCve(onUbuntu20, [tgt], Q, pl('ubuntu 22.04')).verdict, 'ELSEWHERE');
t('on ubuntu: any release', E.evalCve(onUbuntu20, [tgt], Q, pl('ubuntu')).verdict, 'EXACT');
t('on debian: another distribution, ELSEWHERE', E.evalCve(onUbuntu20, [tgt], Q, pl('debian')).verdict, 'ELSEWHERE');
t('on linux: the family covers Ubuntu', E.evalCve(onUbuntu20, [tgt], Q, pl('linux')).verdict, 'EXACT');
/* a record with no target: a CVE id or a search hit */
const winOnly = { id: 'CVE-2021-34527', configurations: [{ nodes: [{ operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:*:*', versionEndExcluding: '10.0.17763.2029', matchCriteriaId: 'p1' }, { vulnerable: true, criteria: 'cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:*:*', matchCriteriaId: 'p2' }] }] }] };
t('lookup: a Windows bug on linux is off-platform', E.platformVerdict(winOnly, pl('linux'), Q).v, 'off');
t('lookup: a Windows bug on windows', E.platformVerdict(winOnly, pl('windows'), Q).v, 'on');
t('lookup: windows 10 with no release covers windows_10_1809', E.platformVerdict(winOnly, pl('windows 10'), Q).v, 'on');
t('lookup: windows 11 is another Windows', E.platformVerdict(winOnly, pl('windows 11'), Q).v, 'off');
t('lookup: an application bug says nothing about the platform', E.platformVerdict(cve44790, pl('linux'), Q).v, '');
t('lookup: one configuration names the platform', E.platformVerdict(cve41773, pl('linux'), Q).v, 'on');
t('lookup: the application node keeps it open on another platform', E.platformVerdict(cve41773, pl('windows'), Q).v, '');
t('lookup: no configurations, no verdict', E.platformVerdict(noCfg, pl('windows'), Q).v, '');
t('lookup: no platform named', E.platformVerdict(winOnly, [], Q).v, '');
t('platformsOf', E.platformsOf(onWin).concat(E.platformsOf(runningOn)), ['o:microsoft:windows', 'o:tesla:model_3_firmware', 'h:tesla:model_3']);

/* ---- filters in the box ---- */
const ops = s => pin(s).ops.map(o => { const c = Object.assign({}, o); delete c.raw; delete c.neg; return c; });
t('filter: cvss>=7', ops('nginx 1.18.0 cvss>=7'), [{ k: 'cvss', op: '>=', a: 7 }]);
t('filter: cvss:7 means at least', ops('nginx cvss:7')[0].op, '>=');
t('filter: cvss range', ops('nginx cvss:7..8.9'), [{ k: 'cvss', op: 'range', a: 7, b: 8.9 }]);
t('filter: epss as a share', [ops('x 1 epss>=10%')[0].a, ops('x 1 epss>0.1')[0].a, ops('x 1 epss>=10')[0].a], [0.1, 0.1, 0.1]);
t('filter: severity list', ops('x 1 sev:crit,high')[0].vals, ['CRITICAL', 'HIGH']);
t('filter: sev>=high is a score', ops('x 1 sev>=high'), [{ k: 'cvss', op: '>=', a: 7 }]);
t('filter: cwe', ops('x 1 cwe:79,CWE-89')[0].vals, ['CWE-79', 'CWE-89']);
t('filter: published month', ops('x 1 published:2024-06'), [{ k: 'published', from: '2024-06-01', to: '2024-07-01' }]);
t('filter: published since', ops('x 1 published>=2024-06'), [{ k: 'published', from: '2024-06-01' }]);
t('filter: after and before', ops('x 1 after:2024-01-15 before:2025'), [{ k: 'published', from: '2024-01-15' }, { k: 'published', to: '2025-01-01' }]);
t('filter: last', [ops('x 1 last:30d')[0].last, ops('x 1 last:2w')[0].last, ops('x 1 last:3m')[0].last], [30, 14, 90]);
t('filter: year range', ops('x 1 year:2021..2023'), [{ k: 'year', op: 'range', a: 2021, b: 2023 }]);
t('filter: vector parts', ops('x 1 av:network pr:none'), [{ k: 'vec', m: 'AV', vals: ['N'] }, { k: 'vec', m: 'PR', vals: ['N'] }]);
t('filter: is:kev is kev:1', ops('x 1 is:kev'), ops('x 1 kev:1'));
t('filter: a minus inverts', pin('x 1 -kev:1').ops[0].neg, true);
t('filter: a bare phrase is a keyword', ops('"path traversal"'), [{ k: 'kw', v: 'path traversal', exact: true }]);
t('filter: nonsense is reported and nothing else is lost', [pin('nginx 1.18.0 cvss>=banana kev:maybe sort:sideways top:0').errors, pin('nginx 1.18.0 cvss>=banana').items[0].splits[0].productText], [['cvss>=banana', 'kev:maybe', 'sort:sideways', 'top:0'], 'nginx']);
t('filter: the old forms are untouched', [pin('nginx:1.18.0').ops.length, pin('apache:http_server:2.4.49').kind, pin('cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*').kind, pin('Server: Apache/2.4.49').ops.length], [0, 'cpe', 'cpe', 0]);
t('sort: default direction', pin('x 1 sort:epss').sort, { key: 'epss', dir: -1, raw: 'sort:epss' });
t('sort: oldest first', [pin('x 1 sort:oldest').sort.dir, pin('x 1 sort:cvss-asc').sort.dir, pin('x 1 sort:id').sort.dir], [1, 1, 1]);
t('top', pin('x 1 top:20').top, 20);
t('fields: vendor: product: version:', E.formatCpe(pin('vendor:apache product:http_server version:2.4.49').items[0].cpe), 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*');
t('fields: product alone is a name', pin('product:nginx version:1.18.0').items[0].splits[0], { productText: 'nginx', versions: [{ v: '1.18.0', u: '*' }], tokens: 1 });
t('kind: filters alone are a search', [pin('kev:1 last:30d').kind, pin('nginx kev:1').kind, pin('CVE-2021-44228 kev:1').kind, pin('').kind], ['search', 'product', 'cve', 'empty']);
/* rows */
const row = { id: 'CVE-2021-41773', cvss: 9.8, sev: 'CRITICAL', epss: 0.94, kev: { added: '2021-11-03' }, cwe: ['CWE-22'], published: '2021-10-05', lastModified: '2025-01-02', verdict: 'EXACT', flags: ['LOCAL'], status: 'Analyzed', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', desc: 'A flaw in path normalization allows Path Traversal.', scores: all4, refs: [{ url: 'https://github.com/x/y', tags: ['Exploit', 'Third Party Advisory'] }], hasCpe: true };
const NOW = Date.UTC(2021, 9, 20);
const hit = s => E.rowMatch(row, pin('x 1 ' + s).ops, NOW);
t('row: scores', [hit('cvss>=9'), hit('cvss<9'), hit('cvss:9..10'), hit('epss>=90%'), hit('epss<0.5')], [true, false, true, true, false]);
t('row: severity, kev, cwe', [hit('sev:critical'), hit('sev:low,medium'), hit('kev:1'), hit('-kev:1'), hit('cwe:22'), hit('cwe:79')], [true, false, true, false, true, false]);
t('row: dates', [hit('year:2021'), hit('year>=2022'), hit('published:2021-10'), hit('before:2021-10-05'), hit('after:2021-10-05'), hit('last:30d'), hit('last:7d'), hit('modified>=2025')], [true, false, true, false, true, true, false, true]);
t('row: has, verdict, vector', [hit('has:exploit'), hit('has:patch'), hit('has:cvss4,kev'), hit('verdict:range'), hit('verdict:local'), hit('av:network pr:none'), hit('av:local')], [true, false, true, false, true, true, false]);
t('row: words and references', [hit('kw:traversal'), hit('"path normalization"'), hit('"normalization path"'), hit('kw:"traversal flaw"'), hit('ref:github.com'), hit('-ref:github.com')], [true, true, false, false, true, false]);
t('row: an unscored row is severity none, and fails score filters', [E.rowMatch({ id: 'CVE-2024-1', cvss: null, sev: '', cwe: [], flags: [] }, pin('x 1 sev:none').ops, NOW), E.rowMatch({ id: 'CVE-2024-1', cvss: null, sev: '', cwe: [], flags: [] }, pin('x 1 cvss<5').ops, NOW)], [true, false]);
/* what the NVD itself can narrow */
const SPn = s => E.searchParams(pin(s).ops, Date.UTC(2026, 11, 1));
t('search: kev in a window', SPn('kev:1 last:30d').params, { hasKev: true, pubStartDate: '2026-11-01T00:00:00.000Z', pubEndDate: '2026-12-01T00:00:00.000Z' });
t('search: a phrase is exact', SPn('"path traversal" cvss>=7').params, { keywordSearch: 'path traversal', keywordExactMatch: true });
t('search: words', SPn('kw:overflow kw:heap').params, { keywordSearch: 'overflow heap' });
t('search: one CWE', SPn('cwe:502 kev:1').params, { cweId: 'CWE-502', hasKev: true });
t('search: a month', SPn('published:2026-10 cwe:79').params, { cweId: 'CWE-79', pubStartDate: '2026-10-01T00:00:00.000Z', pubEndDate: '2026-11-01T00:00:00.000Z' });
t('search: a score alone is the whole NVD', /whole NVD/.test(SPn('cvss>=9').error), true);
t('search: a year alone is too wide', /120 days/.test(SPn('published:2025').error), true);
t('search: a wide window is fine beside a keyword', SPn('published:2025 kw:nginx').params, { keywordSearch: 'nginx' });
t('search: an inverted filter narrows nothing', /whole NVD/.test(SPn('-kev:1').error), true);

/* ---- lists of CVE ids, and the links that carry them ---- */
t('cveIds: out of prose, once each, in order', E.cveIds('Fixed CVE-2021-44228 and cve-2021-41773 (see CVE-2021-44228).'), ['CVE-2021-44228', 'CVE-2021-41773']);
t('cveIds: capped', E.cveIds('CVE-2021-0001 CVE-2021-0002 CVE-2021-0003', 2).length, 2);
t('cveIds: bare ids only when asked', [E.cveIds('2021-44228'), E.cveIds('2021-44228,CVE-2023-4863', 0, true)], [[], ['CVE-2021-44228', 'CVE-2023-4863']]);
t('cveIds: a date is not an id', E.cveIds('2024-01-15T10:00', 0, true), []);
t('link: ?cve= with bare ids', L('?cve=2021-44228,2021-41773', '').q, 'CVE-2021-44228, CVE-2021-41773');
const many = Array.from({ length: 260 }, (_, i) => 'CVE-2024-' + (10000 + i));
t('link: a long list is not cut mid-id', E.parseQuery(L('', '#cve=' + many.join(',')).q).cves.length, E.MAX_IDS);
t('hash: a list of ids travels as cve=, commas bare', E.linkHash({ q: 'CVE-2021-44228 cve-2021-41773', kev: true }), '#cve=CVE-2021-44228,CVE-2021-41773&kev=1');
t('hash: a list round trips', E.parseQuery(L('', E.linkHash({ q: many.slice(0, 150).join(' ') })).q).cves.length, 150);
t('hash: ids with a platform stay a query', E.linkHash({ q: 'CVE-2021-44228 on linux' }), '#q=CVE-2021-44228%20on%20linux');
t('share sheet: the CVE ids out of shared text', L('?share_title=Advisory&share=Patch%20CVE-2024-3094%20and%20cve-2021-44228%20now&share_url=https%3A%2F%2Fexample.org%2FCVE-2023-4863', '').q, 'CVE-2024-3094, CVE-2021-44228, CVE-2023-4863');
t('share sheet: no ids, the first line is the query', L('?share=nginx%201.18.0%0Asecond%20line', '').q, 'nginx 1.18.0');
t('share sheet: q still wins', L('?q=openssl&share=CVE-2024-3094', '').q, 'openssl');
t('link: sort', [L('?sort=-epss', '').sort, L('?sort=cvss', '').sort, L('?sort=__proto__', '').sort, L('?sort=--epss', '').sort], ['-epss', 'cvss', '', '']);

/* ---- what the page refuses to trust ---- */
t('safeUrl: http(s) only', ['https://nvd.nist.gov/vuln/detail/CVE-2021-41773', 'http://example.org/a?b=c#d', 'javascript:alert(1)', ' JaVaScRiPt:alert(1)', 'data:text/html,<script>1</script>', '//evil.example/x', 'https://a.example/"><img src=x onerror=1>', 'https://a.example/a b', '', null].map(E.safeUrl), ['https://nvd.nist.gov/vuln/detail/CVE-2021-41773', 'http://example.org/a?b=c#d', '', '', '', '', '', '', '', '']);
const dirty = E.slim({ id: 'CVE-2024-1234"><script>', published: 5, descriptions: [{ lang: 'en', value: { toString: 1 } }, { lang: 'en', value: 'ok' }], metrics: 'x', weaknesses: 'y', configurations: [{ nodes: 'z' }, { nodes: [] }], references: [{ url: 7 }, { url: 'https://a.example', tags: ['Exploit', 9] }, null] });
t('slim: an id that is not a CVE id is dropped', dirty.id, '');
t('slim: every field is the type the page expects', [dirty.published, dirty.descriptions, dirty.metrics, dirty.weaknesses, dirty.configurations, dirty.references], ['', [{ lang: 'en', value: 'ok' }], {}, [], [{ operator: 'OR', negate: false, nodes: [] }], [{ url: 'https://a.example', tags: ['Exploit'] }]]);
t('slim: a good record passes', [E.slim(rec4).id, E.metricsAll(E.slim(rec4)).length, E.slim(null).id], ['CVE-2024-0001', 4, '']);
t('slim: KEV fields kept', E.kev(E.slim({ id: 'CVE-2021-41773', cisaExploitAdd: '2021-11-03', cisaActionDue: '2021-11-17' })), { added: '2021-11-03', due: '2021-11-17', name: '', action: '' });
/* found by the security review, 2026-12-01: one malformed record took the whole table down */
const broken = E.slim({ id: 'CVE-2024-9999', published: '[x](//a.b)', lastModified: '2024-05-01T10:00:00.000', weaknesses: [{ description: [null, { value: 5 }, { value: 'CWE-79' }] }, null], configurations: [{ operator: 1, nodes: [null, { operator: 7, cpeMatch: [null, {}, { criteria: 9 }, { criteria: 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', versionEndExcluding: 3 }] }] }], affected: [{ affectedData: [null, { vendor: 1, product: 'x', versions: [null, { version: 2 }] }] }], cisaExploitAdd: '<b>' });
t('slim: a date that is not a date is dropped', [broken.published, broken.lastModified, E.kev(broken)], ['', '2024-05-01T10:00:00.000', null]);
t('slim: nested junk is filtered, the good criterion survives', broken.configurations, [{ operator: 'OR', negate: false, nodes: [{ operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', matchCriteriaId: '' }] }] }]);
t('slim: the record still evaluates', [E.evalCve(broken, [tgt], Q).verdict, E.cwes(broken), E.affectedText(broken), E.platformsOf(broken)], ['EXACT', ['CWE-79'], ['x: 2'], []]);
t('readers survive an unslimmed mess', [E.cwes({ weaknesses: [{ description: [null] }, null, { description: 'x' }] }), E.affectedText({ affected: [null, { affectedData: [null] }] })], [[], []]);
/* a criteria with many wildcards used to be a regular expression that never came back */
const wc = E.parseCpe('cpe:2.3:a:*a*a*a*a*a*a*a*a*b:prod:*:*:*:*:*:*:*:*');
const t0w = Date.now(); const wr = wc._re_vendor.test('a'.repeat(4000));
t('wildcards: linear, and still right', [wr, Date.now() - t0w < 500, wc._re_vendor.test('xaxaxaxaxaxaxaxab'), E.parseCpe('cpe:2.3:a:micro*:win?ows:*:*:*:*:*:*:*:*')._re_product.test('WINDOWS'), E.parseCpe('cpe:2.3:a:micro*:win?ows:*:*:*:*:*:*:*:*')._re_product.test('winows'), E.parseCpe('cpe:2.3:a:a\\*b*:p:*:*:*:*:*:*:*:*')._re_vendor.test('a*bcd'), E.parseCpe('cpe:2.3:a:a\\*b*:p:*:*:*:*:*:*:*:*')._re_vendor.test('axbcd')], [false, true, true, true, false, true, false]);
const t0m = Date.now(); E.mentionsVersion('-'.repeat(8000) + ' 1.2', 'a___b---c   d', '1.0');
t('unanalysed: a product name full of separators stays fast', Date.now() - t0m < 500, true);
t('unanalysed: separators in the name still match prose', E.mentionsVersion('Foo-Bar Baz 2.1 is affected', 'foo_bar_baz', '2.0'), 'Foo-Bar Baz 2.1');
t('filter: a word that is only on the prototype is not a severity or a sort', [pin('x 1 sev:constructor').errors, pin('x 1 sort:constructor').errors, pin('x 1 sort:__proto__').sort], [['sev:constructor'], ['sort:constructor'], null]);
t('descOf: always a string', [E.descOf({ descriptions: [{ lang: 'en', value: 12 }] }), E.descOf({})], ['12', '']);

/* ---- GitHub advisories: GHSA ids in the box, and the advisory an opened row shows ---- */
t('ghsa: ids out of text, any case, once each', E.ghsaIds('see GHSA-JFH8-C2JP-5V3Q and ghsa-jfh8-c2jp-5v3q, GHSA-7rjr-3q55-vv33; not GHSA-aaaa-bbbb-cccc or xGHSA-jfh8-c2jp-5v3q or GHSA-jfh8-c2jp-5v3q-x'), ['GHSA-jfh8-c2jp-5v3q', 'GHSA-7rjr-3q55-vv33']);
t('ghsa: a cap', E.ghsaIds('GHSA-jfh8-c2jp-5v3q GHSA-7rjr-3q55-vv33 GHSA-8489-44mv-ggj8', 2).length, 2);
t('query: a GHSA id is a lookup', E.parseQuery('ghsa-jfh8-c2jp-5v3q'), { raw: 'ghsa-jfh8-c2jp-5v3q', kind: 'cve', cves: [], items: [], ghsas: ['GHSA-jfh8-c2jp-5v3q'] });
const mixed = E.parseQuery('CVE-2021-45046, GHSA-jfh8-c2jp-5v3q; GHSA-jfh8-c2jp-5v3q');
t('query: GHSA and CVE ids in one list', [mixed.kind, mixed.cves, mixed.ghsas], ['cve', ['CVE-2021-45046'], ['GHSA-jfh8-c2jp-5v3q']]);
t('query: CVE ids alone carry no ghsas key', 'ghsas' in E.parseQuery('CVE-2021-44228'), false);
t('query: a GHSA id beside a product is not a lookup', [E.parseQuery('nginx GHSA-jfh8-c2jp-5v3q').kind, E.parseQuery('GHSA-aaaa-bbbb-cccc').kind], ['product', 'product']);
t('query: filters still lift off a GHSA lookup', [pin('GHSA-jfh8-c2jp-5v3q on linux').kind, pin('GHSA-jfh8-c2jp-5v3q on linux').ghsas, pin('GHSA-jfh8-c2jp-5v3q on linux').platforms.length], ['cve', ['GHSA-jfh8-c2jp-5v3q'], 1]);
t('link: a GHSA query travels as q=, a CVE list as cve=', [E.linkHash({ q: 'GHSA-jfh8-c2jp-5v3q' }), E.linkHash({ q: 'CVE-2021-44228' })], ['#q=GHSA-jfh8-c2jp-5v3q', '#cve=CVE-2021-44228']);
/* GHSA-jfh8-c2jp-5v3q as api.github.com returned it on 2026-12-01, trimmed */
const adv = { ghsa_id: 'GHSA-jfh8-c2jp-5v3q', cve_id: 'CVE-2021-44228', html_url: 'https://github.com/advisories/GHSA-jfh8-c2jp-5v3q', summary: 'Remote code injection in Log4j', type: 'reviewed', severity: 'critical', published_at: '2021-12-10T00:40:56Z', updated_at: '2025-10-22T19:13:26Z', withdrawn_at: null, cvss: { vector_string: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H', score: 10 },
  vulnerabilities: [{ package: { ecosystem: 'maven', name: 'org.apache.logging.log4j:log4j-core' }, vulnerable_version_range: '>= 2.13.0, < 2.15.0', first_patched_version: '2.15.0', vulnerable_functions: [] }, { package: { ecosystem: 'maven', name: 'com.guicedee.services:log4j-core' }, vulnerable_version_range: '<= 1.2.1.2-jre17', first_patched_version: null, vulnerable_functions: [] }] };
t('advisory: a real record', E.slimAdvisory(adv), { ghsa: 'GHSA-jfh8-c2jp-5v3q', cve: 'CVE-2021-44228', type: 'reviewed', severity: 'CRITICAL', score: 10, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H', summary: 'Remote code injection in Log4j', published: '2021-12-10', updated: '2025-10-22', withdrawn: '',
  packages: [{ ecosystem: 'maven', name: 'org.apache.logging.log4j:log4j-core', range: '>= 2.13.0, < 2.15.0', patched: '2.15.0' }, { ecosystem: 'maven', name: 'com.guicedee.services:log4j-core', range: '<= 1.2.1.2-jre17', patched: '' }] });
t('advisory: junk in, typed fields out', E.slimAdvisory({ ghsa_id: 'GHSA-jfh8-c2jp-5v3q"><script>', cve_id: 7, html_url: 'javascript:alert(1)', summary: { toString: 1 }, type: '<b>', severity: 'constructor', published_at: '[x](//a.b)', withdrawn_at: 5, cvss: { score: '10', vector_string: 9 }, vulnerabilities: [null, 'x', { package: 'y' }, { package: { name: 7 } }, { package: { ecosystem: 'NPM', name: ' left-pad\n<img> ' }, vulnerable_version_range: 3, first_patched_version: { identifier: '1.3.0' } }] }),
  { ghsa: '', cve: '', type: '', severity: '', score: null, vector: '', summary: '', published: '', updated: '', withdrawn: '', packages: [{ ecosystem: 'npm', name: 'left-pad <img>', range: '', patched: '1.3.0' }] });
t('advisory: nothing at all', [E.slimAdvisory(null).ghsa, E.slimAdvisory('x').packages, E.slimAdvisory({ vulnerabilities: 'x' }).packages], ['', [], []]);
t('advisory: a long package list is cut at 40', E.slimAdvisory(Object.assign({}, adv, { vulnerabilities: Array.from({ length: 90 }, (_, i) => ({ package: { ecosystem: 'npm', name: 'p' + i } })) })).packages.length, 40);
const advWd = Object.assign({}, adv, { ghsa_id: 'GHSA-7rjr-3q55-vv33', withdrawn_at: '2022-01-01T00:00:00Z' }), advUn = Object.assign({}, adv, { ghsa_id: 'GHSA-8489-44mv-ggj8', type: 'unreviewed' }), advOther = Object.assign({}, adv, { ghsa_id: 'GHSA-p6xc-xr62-6r2g', cve_id: 'CVE-2021-45105' });
t('advisories: only this CVE, standing and reviewed first', E.advisoriesFor([advWd, advUn, advOther, null, adv], 'CVE-2021-44228').map(a => a.ghsa), ['GHSA-jfh8-c2jp-5v3q', 'GHSA-8489-44mv-ggj8', 'GHSA-7rjr-3q55-vv33']);
t('advisories: an answer that is not a list is no advisories', [E.advisoriesFor({ message: 'API rate limit exceeded' }, 'CVE-2021-44228'), E.advisoriesFor(null, 'CVE-2021-44228')], [[], []]);

/* ---- official second opinions: the CVE Program record with CISA's Vulnrichment, CISA's KEV catalog, Red Hat ---- */
/* CVE-2021-44228 as cveawg.mitre.org returned it on 2026-12-01, trimmed */
const cveRec = { dataType: 'CVE_RECORD', cveMetadata: { state: 'PUBLISHED', cveId: 'CVE-2021-44228', assignerShortName: 'apache', dateUpdated: '2025-10-21T23:25:23.121Z', datePublished: '2021-12-10T00:00:00.000Z' },
  containers: { cna: { references: [{ url: 'http://www.openwall.com/lists/oss-security/2021/12/10/1', tags: ['mailing-list'] }, { url: 'https://security.netapp.com/advisory/ntap-20211210-0007/', tags: ['third-party-advisory'] }, { url: 'https://logging.apache.org/log4j/2.x/security.html', tags: ['vendor-advisory'] }, { url: 'javascript:alert(1)', tags: ['vendor-advisory'] }, { url: 'https://logging.apache.org/log4j/2.x/security.html' }], affected: [{ vendor: 'Apache Software Foundation', product: 'Apache Log4j2', versions: [{ version: '2.0-beta9', status: 'affected', lessThan: 'log4j-core*', versionType: 'custom', changes: [{ at: '2.3.1', status: 'unaffected' }, { at: '2.4', status: 'affected' }, { at: '2.15.0', status: 'unaffected' }] }] }] },
    adp: [{ title: 'CVE Program Container', providerMetadata: { shortName: 'CVE' }, references: [] },
      { title: 'CISA ADP Vulnrichment', providerMetadata: { shortName: 'CISA-ADP' }, metrics: [{ cvssV3_1: { version: '3.1', baseScore: 10, baseSeverity: 'CRITICAL', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' } }, { other: { type: 'ssvc', content: { id: 'CVE-2021-44228', role: 'CISA Coordinator', options: [{ Exploitation: 'active' }, { Automatable: 'yes' }, { 'Technical Impact': 'total' }], version: '2.0.3', timestamp: '2025-02-04T14:25:34.416117Z' } } }, { other: { type: 'kev', content: { dateAdded: '2021-12-10', reference: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2021-44228' } } }] }] } };
t('cve record: the CNA in its own words, CISA beside it', E.slimCveRecord(cveRec), { cve: 'CVE-2021-44228', state: 'PUBLISHED', cna: 'apache', published: '2021-12-10', updated: '2025-10-21',
  affected: [{ vendor: 'Apache Software Foundation', product: 'Apache Log4j2', versions: ['affected 2.0-beta9 to before log4j-core*; unaffected from 2.3.1, affected from 2.4, unaffected from 2.15.0'], more: 0 }],
  refs: [{ u: 'https://logging.apache.org/log4j/2.x/security.html', adv: true, own: true }, { u: 'https://security.netapp.com/advisory/ntap-20211210-0007/', adv: false, own: false }],
  cisa: { ssvc: { exploitation: 'active', automatable: 'yes', impact: 'total', date: '2025-02-04' }, cvss: { version: '3.1', score: 10, severity: 'CRITICAL', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' }, kevAdded: '2021-12-10' } });
const refOrder = E.slimCveRecord({ cveMetadata: { cveId: 'CVE-2024-3400', assignerShortName: 'palo_alto' }, containers: { cna: { references: [{ url: 'https://www.volexity.com/blog/x' }, { url: 'https://tools.cisco.com/security/center/x', tags: ['vendor-advisory'] }, { url: 'https://security.paloaltonetworks.com/CVE-2024-3400', tags: ['vendor-advisory'] }, { url: 'https://unit42.paloaltonetworks.com/cve-2024-3400/' }, { url: 'https://a.example/5' }] } } }).refs;
t('cve record: the issuer\'s own site first, then vendor advisories, which may be another vendor\'s, then the rest; four at most', refOrder, [{ u: 'https://security.paloaltonetworks.com/CVE-2024-3400', adv: true, own: true }, { u: 'https://unit42.paloaltonetworks.com/cve-2024-3400/', adv: false, own: true }, { u: 'https://tools.cisco.com/security/center/x', adv: true, own: false }, { u: 'https://www.volexity.com/blog/x', adv: false, own: false }]);
t('cve record: a short or missing CNA name claims no page as its own', [E.slimCveRecord({ cveMetadata: { cveId: 'CVE-2024-0001', assignerShortName: 'hp' }, containers: { cna: { references: [{ url: 'https://support.hp.com/x' }] } } }).refs, E.slimCveRecord({ cveMetadata: { cveId: 'CVE-2024-0001' }, containers: { cna: { references: [{ url: 'https://support.hp.com/x' }] } } }).refs], [[{ u: 'https://support.hp.com/x', adv: false, own: false }], [{ u: 'https://support.hp.com/x', adv: false, own: false }]]);
t('cve record: only CISA speaks for CISA', E.slimCveRecord({ cveMetadata: { cveId: 'CVE-2024-0001' }, containers: { adp: [{ providerMetadata: { shortName: 'someone-else' }, metrics: [{ other: { type: 'ssvc', content: { options: [{ Exploitation: 'active' }] } } }] }] } }).cisa, null);
t('cve record: junk in, typed fields out', E.slimCveRecord({ cveMetadata: { cveId: 'CVE-2024-1"><script>', state: 9, assignerShortName: ['x'], dateUpdated: '<b>' }, containers: { cna: { affected: [null, 'x', { vendor: 5 }, { product: ' a\n<img> ', versions: [null, { version: 7 }, { version: '1.0', status: '<I>', lessThanOrEqual: '2.0', changes: 'x' }] }] },
  adp: [null, { providerMetadata: { shortName: 'CISA-ADP' }, metrics: [null, { cvssV3_1: { baseScore: '10' } }, { other: { type: 'ssvc', content: { options: [null, { Exploitation: 'constructor' }, { __proto__: 'yes' }, { 'Technical Impact': 'TOTAL' }], timestamp: 5 } } }] }] } }),
  { cve: '', state: '', cna: '', published: '', updated: '', affected: [{ vendor: '', product: 'a <img>', versions: ['<i> 1.0 up to 2.0'], more: 0 }], refs: [], cisa: { ssvc: { exploitation: '', automatable: '', impact: 'total', date: '' }, cvss: null, kevAdded: '' } });
t('cve record: nothing at all', [E.slimCveRecord(null), E.slimCveRecord({ error: 'CVE_RECORD_DNE' }).cve], [{ cve: '', state: '', cna: '', published: '', updated: '', affected: [], refs: [], cisa: null }, '']);
/* two entries of CISA's catalog as its repository served it on 2026-12-01, trimmed */
const kevCat = E.slimKev({ title: 'CISA Catalog of Known Exploited Vulnerabilities', catalogVersion: '2026.11.30', dateReleased: '2026-11-30T19:44:39.2733Z', count: 1810, vulnerabilities: [{ cveID: 'CVE-2021-44228', dateAdded: '2021-12-10', dueDate: '2021-12-24', knownRansomwareCampaignUse: 'Known' }, { cveID: 'cve-2021-41773', dateAdded: '2021-11-03', knownRansomwareCampaignUse: 'Unknown' }, { cveID: '__proto__', knownRansomwareCampaignUse: 'Known' }, { cveID: 'CVE-2024-1"><script>' }, null, 'x'] });
t('kev catalog: ransomware use by CVE, nothing else gets in', kevCat, { version: '2026.11.30', released: '2026-11-30', count: 2, cves: { 'CVE-2021-44228': { added: '2021-12-10', ransomware: true }, 'CVE-2021-41773': { added: '2021-11-03', ransomware: false } } });
t('kev catalog: a prototype word is not an entry', [Object.getPrototypeOf(kevCat.cves), 'constructor' in kevCat.cves, E.slimKev(null).count, E.slimKev({ vulnerabilities: 'x' }).cves], [null, false, 0, {}]);
const kevRow = { id: 'CVE-2021-44228', kev: { added: '2021-12-10', ransomware: true }, refs: [], scores: [] };
t('filter: has:ransomware', [E.rowMatch(kevRow, pin('x 1 has:ransomware').ops), E.rowMatch(Object.assign({}, kevRow, { kev: { added: '2021-11-03', ransomware: false } }), pin('x 1 has:ransomware').ops), E.rowMatch(Object.assign({}, kevRow, { kev: null }), pin('x 1 has:ransomware').ops), E.rowMatch(kevRow, pin('x 1 -has:ransomware').ops)], [true, false, false, false]);
/* CVE-2021-44228 as access.redhat.com returned it on 2026-12-01, trimmed */
const rhRec = { threat_severity: 'Critical', public_date: '2021-12-10T02:01:00Z', name: 'CVE-2021-44228', cvss3: { cvss3_base_score: '9.8', cvss3_scoring_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', status: 'verified' }, statement: 'This issue only affects log4j versions between 2.0  and 2.14.1.\nIn order to exploit this flaw you need a log statement.', mitigation: { value: 'For Log4j versions >=2.10\nset the system property', lang: 'en:us' },
  affected_release: [{ product_name: 'OpenShift Logging 5.0', release_date: '2021-12-14T00:00:00Z', advisory: 'RHSA-2021:5137', cpe: 'cpe:/a:redhat:logging:5.0::el8', package: 'openshift-logging/elasticsearch6-rhel8:v5.0.10-1' }],
  package_state: [{ product_name: 'A-MQ Clients 2', fix_state: 'Not affected', package_name: 'log4j-core', cpe: 'cpe:/a:redhat:a_mq_clients:2' }, { product_name: 'Red Hat Integration Camel Quarkus 1', fix_state: 'Affected', package_name: 'log4j-core' }] };
t('red hat: its severity, what is fixed and under which advisory, what is open', E.slimRedHat(rhRec), { cve: 'CVE-2021-44228', severity: 'Critical', published: '2021-12-10', score: 9.8, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', statement: 'This issue only affects log4j versions between 2.0 and 2.14.1. In order to exploit this flaw you need a log statement.', mitigation: 'For Log4j versions >=2.10 set the system property',
  fixed: [{ product: 'OpenShift Logging 5.0', advisory: 'RHSA-2021:5137', package: 'openshift-logging/elasticsearch6-rhel8:v5.0.10-1', date: '2021-12-14' }], states: [{ product: 'A-MQ Clients 2', package: 'log4j-core', state: 'Not affected' }, { product: 'Red Hat Integration Camel Quarkus 1', package: 'log4j-core', state: 'Affected' }] });
t('red hat: junk in, typed fields out', E.slimRedHat({ name: 'CVE-2021-44228"><script>', threat_severity: 'constructor', public_date: 5, cvss3: { cvss3_base_score: '', cvss3_scoring_vector: 9 }, statement: { toString: 1 }, mitigation: 7, affected_release: [null, { product_name: 3 }, { product_name: 'P', advisory: 'RHSA-2021:5137/../../x', package: 4, release_date: '<b>' }], package_state: [null, { product_name: 'P' }, { product_name: 'P', fix_state: 'Will not fix', package_name: 8 }] }),
  { cve: '', severity: '', published: '', score: null, vector: '', statement: '', mitigation: '', fixed: [{ product: 'P', advisory: '', package: '', date: '' }], states: [{ product: 'P', package: '', state: 'Will not fix' }] });
/* ---- distributions, each from its own address: Ubuntu and AlmaLinux (the OSV file format), Amazon Linux ---- */
/* UBUNTU-CVE-2024-6387 from Canonical's repository and ALSA-2024:4312 from AlmaLinux's, 2026-12-01, trimmed */
const ubu = { schema_version: '1.9.2', id: 'UBUNTU-CVE-2024-6387', upstream: ['CVE-2024-6387'], aliases: [], related: ['USN-6859-1'], published: '2024-07-01T00:00:00Z', modified: '2026-11-24T10:01:54Z', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', source: 'NVD' }, { type: 'Ubuntu', score: 'high', source: 'SELF' }],
  affected: [{ package: { ecosystem: 'Ubuntu:22.04:LTS', name: 'openssh' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1:8.9p1-3ubuntu0.10' }] }] }, { package: { ecosystem: 'Ubuntu:20.04:LTS', name: 'openssh' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }] };
t('osv file: Ubuntu, per release, the fixing version or none', E.slimOsv(ubu), { id: 'UBUNTU-CVE-2024-6387', summary: '', published: '2024-07-01', modified: '2026-11-24', cves: ['CVE-2024-6387'], related: ['USN-6859-1'], severity: 'high', packages: [{ ecosystem: 'Ubuntu:22.04:LTS', name: 'openssh', fixed: '1:8.9p1-3ubuntu0.10' }, { ecosystem: 'Ubuntu:20.04:LTS', name: 'openssh', fixed: '' }] });
const alsa = E.slimOsv({ schema_version: '1.7.0', id: 'ALSA-2024:4312', summary: 'Important: openssh security update', published: '2024-07-03T00:00:00Z', related: ['CVE-2024-6387', 'cve-2024-6387'], affected: [{ package: { ecosystem: 'AlmaLinux:9', name: 'openssh' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '8.7p1-38.el9_4.1' }] }] }] });
t('osv file: AlmaLinux, the CVE once, no priority word', [alsa.id, alsa.cves, alsa.related, alsa.severity, alsa.packages], ['ALSA-2024:4312', ['CVE-2024-6387'], [], '', [{ ecosystem: 'AlmaLinux:9', name: 'openssh', fixed: '8.7p1-38.el9_4.1' }]]);
t('osv file: junk in, typed fields out', E.slimOsv({ id: 'X"><script>', summary: 5, published: '<b>', upstream: 'CVE-2024-1', related: [null, 7, 'a b', 'USN-1-1', '<img>'], aliases: { 0: 'CVE-2024-1' }, severity: [null, { type: 'Ubuntu', score: 'constructor' }, { type: 'Ubuntu', score: ['high'] }], affected: [null, 'x', { package: 'y' }, { package: { name: 9 } }, { package: { ecosystem: 3, name: ' pkg\n<i> ' }, ranges: [null, { events: 'x' }, { events: [null, { fixed: 4 }, { fixed: ' 1.2 ' }] }] }] }),
  { id: '', summary: '', published: '', modified: '', cves: [], related: ['USN-1-1'], severity: '', packages: [{ ecosystem: '', name: 'pkg <i>', fixed: '1.2' }] });
t('osv file: nothing at all, and a long list is cut', [E.slimOsv(null).id, E.slimOsv({ affected: Array.from({ length: 200 }, (_, i) => ({ package: { name: 'p' + i } })) }).packages.length], ['', 60]);
/* CVE-2024-6387 as explore.alas.aws.amazon.com returned it on 2026-12-01, trimmed */
const amz = { cve_id: 'CVE-2024-6387', public_date: '2024-07-01', modified_date: '2024-07-04', severity: 'Important', scores: [{ type: 'CVSSv3', source: 'AMAZON_LINUX', score: '8.1', vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H' }, { type: 'CVSSv3', source: 'NVD', score: '9.9', vector: 'x' }],
  affected_packages: [{ name: 'openssh', platform: 'amzn2', advisories: [], status: 'NotAffected', opt_in_repo: null }, { name: 'openssh', platform: 'amzn2023', advisories: [{ id: 'ALAS2023-2024-649', url: 'https://alas.aws.amazon.com/AL2023/ALAS2023-2024-649.html', release_date: '2024-06-26' }], status: 'Fixed', opt_in_repo: null }] };
t('amazon linux: its own score, and per platform the advisory that fixed it', E.slimAmazon(amz), { cve: 'CVE-2024-6387', severity: 'Important', published: '2024-07-01', modified: '2024-07-04', score: 8.1, vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
  packages: [{ name: 'openssh', platform: 'amzn2', status: 'NotAffected', advisories: [] }, { name: 'openssh', platform: 'amzn2023', status: 'Fixed', advisories: [{ id: 'ALAS2023-2024-649', url: 'https://alas.aws.amazon.com/AL2023/ALAS2023-2024-649.html', date: '2024-06-26' }] }] });
t('amazon linux: junk in, typed fields out', E.slimAmazon({ cve_id: 'CVE-2024-6387"><script>', severity: 'constructor', public_date: 7, scores: [null, { source: 'AMAZON_LINUX', score: '' }, { source: 'AMAZON_LINUX', score: '99' }], affected_packages: [null, { name: 3, platform: 'amzn2' }, { name: 'p', platform: 'amzn2', status: 9, advisories: [null, { id: '<img>' }, { id: 'ALAS-2021-1553', url: 'javascript:alert(1)', release_date: '<b>' }, { id: 'ALAS2-2021-1730', url: 'https://alas.aws.amazon.com.evil.example/x.html' }] }] }),
  { cve: '', severity: '', published: '', modified: '', score: null, vector: '', packages: [{ name: 'p', platform: 'amzn2', status: '', advisories: [{ id: 'ALAS-2021-1553', url: '', date: '' }, { id: 'ALAS2-2021-1730', url: '', date: '' }] }] });
t('almalinux: Red Hat Enterprise Linux fixes name the ALSA files, and nothing else does', E.almaIds([{ product: 'Red Hat Enterprise Linux 9', advisory: 'RHSA-2024:4312' }, { product: 'Red Hat Enterprise Linux 9', advisory: 'RHSA-2024:4312' }, { product: 'Red Hat Enterprise Linux 9.2 Extended Update Support', advisory: 'RHSA-2024:4340' }, { product: 'Red Hat OpenShift Container Platform 4.16', advisory: 'RHSA-2024:4469' }, { product: 'Red Hat Enterprise Linux 8', advisory: 'RHSA-2024:4312/../x' }, { product: 'Red Hat Enterprise Linux 10', advisory: 'RHSA-2025:1' }, null]), [{ release: '9', id: 'ALSA-2024:4312' }, { release: '10', id: 'ALSA-2025:1' }]);
t('almalinux: not a list is no files', [E.almaIds(null), E.almaIds('x'), E.almaIds([{ product: 7, advisory: 8 }])], [[], [], []]);
/* ---- the index: programs that refuse a browser, collected nightly, read like any other answer ---- */
t('index: the file of a CVE, one hundred ids each', ['CVE-2021-44228', 'CVE-1999-0001', 'CVE-2026-125130', 'cve-2021-44228', 'CVE-2024-99', null].map(E.indexShard), ['cve/2021/442xx.json', 'cve/1999/0xx.json', 'cve/2026/1251xx.json', '', '', '']);
t('index: an entry as the collector writes it', E.slimIndex([{ s: 'euvd', id: 'EUVD-2026-117752', u: 'https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-117752', d: '2026-11-10', c: 9.8, x: { exploited: '2026-11-09' } }, { s: 'debian', id: 'openssh', u: 'https://security-tracker.debian.org/tracker/CVE-2024-6387', v: 'HIGH', f: [['bookworm', '1:9.2p1-2+deb12u3'], ['trixie', '']] }]),
  [{ s: 'euvd', id: 'EUVD-2026-117752', u: 'https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-117752', d: '2026-11-10', v: '', c: 9.8, t: '', f: [], exploited: '2026-11-09', noPatch: false, alert: false, status: '' },
    { s: 'debian', id: 'openssh', u: 'https://security-tracker.debian.org/tracker/CVE-2024-6387', d: '', v: 'high', c: null, t: '', f: [['bookworm', '1:9.2p1-2+deb12u3'], ['trixie', '']], exploited: false, noPatch: false, alert: false, status: '' }]);
t('index: junk in, typed fields out, and a tampered link is not a link', E.slimIndex([null, 'x', { s: 'Bad Key', id: 'a' }, { s: 'ok', id: '' }, { s: 'ok', id: 'A"><script>', u: 'javascript:alert(1)', d: '<b>', v: 7, c: '9', t: { toString: 1 }, f: [null, 'x', [5, 'v'], ['rel', 9], ['rel2', ' 1.0 ']], x: { exploited: 'yes', noPatch: 'true', alert: 1, status: ['x'] } }, { s: 'ok', id: 'b', u: 'http://plain.example/x', x: 'y' }]),
  [{ s: 'ok', id: 'A"><script>', u: '', d: '', v: '', c: null, t: '', f: [['rel', ''], ['rel2', '1.0']], exploited: false, noPatch: false, alert: false, status: '' }, { s: 'ok', id: 'b', u: '', d: '', v: '', c: null, t: '', f: [], exploited: false, noPatch: false, alert: false, status: '' }]);
t('index: not a list, and a long one is cut', [E.slimIndex(null), E.slimIndex({ 0: { s: 'ok', id: 'a' } }), E.slimIndex(Array.from({ length: 300 }, (_, i) => ({ s: 'ok', id: 'a' + i }))).length], [[], [], 80]);
t('index meta: who was read and when', E.slimIndexMeta({ format: 1, built: '2026-12-01T22:09:25.158Z', bucket: 100, cves: 78886, sources: [{ key: 'euvd', name: 'EUVD (ENISA)', home: 'https://euvd.enisa.europa.eu/', kind: 'government', mode: 'incremental', ok: true, fetched: '2026-12-01T22:09:25.158Z', entries: 108, cves: 108 }, { key: 'Bad', name: 'x' }, { key: 'ok', name: '', home: 'javascript:alert(1)' }, null] }),
  { format: 1, built: '2026-12-01', cves: 78886, sources: [{ key: 'euvd', name: 'EUVD (ENISA)', home: 'https://euvd.enisa.europa.eu/', kind: 'government', ok: true, fetched: '2026-12-01', cves: 108 }] });
t('index meta: an unknown format is no index', [E.slimIndexMeta({ format: 2, sources: [] }).format, E.slimIndexMeta(null), E.slimIndexMeta('x').sources], [0, { format: 0, built: '', cves: 0, sources: [] }, []]);
t('link: live=1 asks for API calls only, and is absent otherwise', [L('', '#q=nginx&live=1').live, 'live' in L('', '#q=nginx'), 'live' in L('', '#q=nginx&live=yes'), E.linkHash({ q: 'nginx', live: true }), E.linkHash({ live: true }), E.linkHash({ q: 'nginx', live: false })], [true, false, false, '#q=nginx&live=1', '#live=1', '#q=nginx']);
t('red hat: nothing at all, and a long list is cut', [E.slimRedHat(null).cve, E.slimRedHat({ affected_release: Array.from({ length: 200 }, (_, i) => ({ product_name: 'p' + i })) }).fixed.length], ['', 80]);

console.log(pass + ' passed, ' + fails + ' failed');
process.exit(fails ? 1 : 0);
