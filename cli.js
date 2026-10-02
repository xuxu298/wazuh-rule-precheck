#!/usr/bin/env node
/*
 * ATK Rule Pre-check for Wazuh: command line.
 * Usage:
 *   node cli.js [--wazuh 4.14.7] [--json] <file.xml|dir> [...]
 *   node cli.js /var/ossec/etc/rules /var/ossec/etc/decoders
 * Exit code: 2 = something stops the manager, 1 = rules will be ignored, 0 = nothing found.
 * Reads files only. Sends nothing anywhere.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const C = require('./precheck-core.js');

function usage(code) {
  console.log('usage: node cli.js [--wazuh <version>] [--json] [--v5] <file.xml|dir> [...]');
  console.log('versions: ' + fs.readdirSync(path.join(__dirname, 'data')).map(f => (f.match(/^stock-(.+)\.json$/) || [])[1]).filter(Boolean).join(', '));
  process.exit(code);
}

const args = process.argv.slice(2);
let ver = '4.14.7', json = false, v5 = false;
const inputs = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--wazuh') ver = args[++i];
  else if (args[i] === '--json') json = true;
  else if (args[i] === '--v5') v5 = true;
  else if (args[i] === '-h' || args[i] === '--help') usage(0);
  else inputs.push(args[i]);
}
if (!inputs.length) usage(64);

const dataFile = path.join(__dirname, 'data', 'stock-' + ver + '.json');
if (!fs.existsSync(dataFile)) { console.error('no stock index for Wazuh ' + ver); usage(64); }
const stock = JSON.parse(fs.readFileSync(dataFile, 'utf8'));

const files = [];
for (const p of inputs) {
  const st = fs.statSync(p);
  const list = st.isDirectory() ? fs.readdirSync(p).filter(f => f.endsWith('.xml')).map(f => path.join(p, f)) : [p];
  for (const f of list) files.push({ name: path.basename(f), path: f, text: fs.readFileSync(f, 'utf8') });
}
const names = {};
for (const f of files) {
  if (names[f.name]) console.error('warning: two files named ' + f.name + ' (' + names[f.name] + ', ' + f.path + '); load order is by name');
  names[f.name] = f.path;
}

if (v5) {
  const r5 = C.analyze50(files.map(f => ({ name: f.name, text: f.text })));
  if (json) { console.log(JSON.stringify({ precheck: C.VERSION, target: 'Wazuh 5.0', basis: 'based on the 5.0 migration guide (v5.0.0-beta5), not run on a 5.0 engine', ...r5 }, null, 2)); process.exit(0); }
  for (const r of r5.rules) if (r.blockers.some(b => b.category !== 'external')) console.log(`${r.file}:${r.line} rule ${r.rule}: ${r.blockers.map(b => b.element).join(', ')}`);
  for (const d of r5.decoders) if (d.unsupported.length) console.log(`${d.file}:${d.line} decoder ${d.decoder}: ${d.unsupported.join(', ')}`);
  const c = r5.counts;
  console.log(`\nWazuh 5.0 readiness: based on the 5.0 migration guide (wazuh/wazuh v5.0.0-beta5 docs/guide/migration), not run on a 5.0 engine. Every XML rule and decoder must be rewritten (5.0 does not load etc/rules or etc/decoders; no converter).`);
  console.log(`${c.rules} rules: ${c.selfContained} self-contained · ${c.chaining} use rule chaining (if_sid/if_group/if_level) · ${c.correlation} correlation (frequency, if_matched_*, same_*) · ${c.lookup} CDB/check_diff · ${c.time} time/weekday · ${c.external} options/var to move outside the rule`);
  console.log(`${c.decoders} decoders: ${c.decodersWithUnsupported} use elements listed as unsupported (pcre2, plugin_decoder, accumulate, fts, ...)`);
  process.exit(0);
}
const res = C.analyze(files.map(f => ({ name: f.name, text: f.text })), stock);
const n = { error: 0, warn: 0, info: 0 };
res.forEach(r => n[r.severity]++);

if (json) {
  console.log(JSON.stringify({ precheck: C.VERSION, wazuh: ver, files: files.length, summary: n, findings: res }, null, 2));
} else {
  const LABEL = { error: 'STOPS MANAGER', warn: 'RULE IGNORED', info: 'note' };
  for (const r of res) {
    console.log(`${LABEL[r.severity].padEnd(13)} ${r.file}:${r.line}${r.rule ? ' rule ' + r.rule : ''}`);
    console.log(`              ${r.message}`);
    if (r.wazuh) console.log(`              wazuh: ${r.wazuh}`);
  }
  console.log(`\npre-check ${C.VERSION} vs Wazuh ${ver}: ${files.length} file(s), ${n.error} stop the manager, ${n.warn} ignored-rule warnings, ${n.info} notes`);
  if (!res.length) console.log('Nothing found by these checks. This does not test regex, decoders on real events, or files you did not pass.');
}
process.exit(n.error ? 2 : n.warn ? 1 : 0);
