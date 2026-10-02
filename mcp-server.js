#!/usr/bin/env node
/*
 * ATK Rule Pre-check for Wazuh: MCP server (stdio, no dependencies).
 * Tools:
 *   wazuh_rule_precheck   predict wazuh-analysisd load messages for custom rule/decoder XML (Wazuh 4.x)
 *   wazuh_v5_readiness    list per rule/decoder the elements the Wazuh 5.0 migration guide marks unsupported
 * Offline, read-only, no credentials. Files are passed as text by the client.
 * Claude Desktop / Claude Code config:  { "command": "node", "args": ["/path/to/mcp-server.js"] }
 */
'use strict';
const fs = require('fs');
const path = require('path');
const C = require('./precheck-core.js');

const PROTOCOL = '2025-06-18';
const dataDir = path.join(__dirname, 'data');
const versions = fs.readdirSync(dataDir).map(f => (f.match(/^stock-(.+)\.json$/) || [])[1]).filter(Boolean);
const stockCache = {};
function stock(v) { return stockCache[v] || (stockCache[v] = JSON.parse(fs.readFileSync(path.join(dataDir, 'stock-' + v + '.json'), 'utf8'))); }

const filesSchema = {
  type: 'array', minItems: 1,
  description: 'Custom rule and decoder files. Use the real file names: Wazuh loads stock and custom rule files together in file-name order.',
  items: { type: 'object', required: ['name', 'content'], properties: {
    name: { type: 'string', description: 'File name, e.g. local_rules.xml or 0010-my_rules.xml' },
    content: { type: 'string', description: 'Full XML text of the file' } } }
};
const TOOLS = [
  { name: 'wazuh_rule_precheck',
    description: 'Predict what wazuh-analysisd will report when it loads these custom Wazuh rule/decoder files: rules ignored at load (7610, 7612, 7617/7619, 7620), overwrite of a missing ID (7613), and mistakes that stop the manager (static field in <field name>, XML errors, missing decoder parent). Calibrated against wazuh-analysisd -t ' + versions.join(', ') + '. Only sees the files given plus the stock ruleset index; does not run Wazuh or test regex/events.',
    inputSchema: { type: 'object', required: ['files'], properties: { files: filesSchema,
      wazuh_version: { type: 'string', enum: versions, default: '4.14.7' } } } },
  { name: 'wazuh_v5_readiness',
    description: 'For Wazuh 4.x rule/decoder XML, list per rule and decoder the elements that the Wazuh 5.0 migration guide (v5.0.0-beta5) marks as unsupported (rule chaining if_sid/if_group/if_level, correlation, CDB lists, pcre2, plugin_decoder, accumulate, ...). Based on the 5.0 migration guide, not run on a 5.0 engine.',
    inputSchema: { type: 'object', required: ['files'], properties: { files: filesSchema } } }
];

function callTool(name, args) {
  const files = (args.files || []).map(f => ({ name: String(f.name || 'local_rules.xml'), text: String(f.content || '') }));
  if (!files.length) throw new Error('files is empty');
  if (name === 'wazuh_rule_precheck') {
    const v = args.wazuh_version || '4.14.7';
    if (!versions.includes(v)) throw new Error('no stock index for Wazuh ' + v + '; available: ' + versions.join(', '));
    const res = C.analyze(files, stock(v));
    const n = { error: 0, warn: 0, info: 0 }; res.forEach(r => n[r.severity]++);
    const lines = [`pre-check ${C.VERSION} vs Wazuh ${v}: ${n.error} stop the manager, ${n.warn} ignored-rule warnings, ${n.info} notes (${files.length} file(s)).`];
    res.forEach(r => lines.push(`[${r.severity}] ${r.file}:${r.line}${r.rule ? ' rule ' + r.rule : ''}: ${r.message}${r.wazuh ? '  | wazuh: ' + r.wazuh : ''}`));
    if (!res.length) lines.push('Nothing found by these checks. This does not test regex, decoders on real events, or files not provided.');
    return { content: [{ type: 'text', text: lines.join('\n') }], structuredContent: { wazuh: v, summary: n, findings: res } };
  }
  if (name === 'wazuh_v5_readiness') {
    const r = C.analyze50(files); const c = r.counts;
    const lines = ['Based on the 5.0 migration guide (wazuh/wazuh v5.0.0-beta5 docs/guide/migration), not run on a 5.0 engine. 5.0 does not load etc/rules or etc/decoders and has no converter: every rule and decoder is rewritten.',
      `${c.rules} rules: ${c.selfContained} self-contained, ${c.chaining} use rule chaining, ${c.correlation} correlation, ${c.lookup} CDB/check_diff, ${c.time} time/weekday. ${c.decoders} decoders: ${c.decodersWithUnsupported} use unsupported elements.`];
    r.rules.filter(x => x.blockers.length).forEach(x => lines.push(`${x.file}:${x.line} rule ${x.rule}: ${x.blockers.map(b => b.element).join(', ')}`));
    r.decoders.filter(x => x.unsupported.length).forEach(x => lines.push(`${x.file}:${x.line} decoder ${x.decoder}: ${x.unsupported.join(', ')}`));
    return { content: [{ type: 'text', text: lines.join('\n') }], structuredContent: r };
  }
  throw new Error('unknown tool ' + name);
}

function send(msg) { process.stdout.write(JSON.stringify(msg) + '\n'); }
function handle(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') return send({ jsonrpc: '2.0', id, result: {
    protocolVersion: (params && params.protocolVersion) || PROTOCOL,
    capabilities: { tools: {} },
    serverInfo: { name: 'atk-wazuh-rule-precheck', version: C.VERSION } } });
  if (method === 'notifications/initialized' || id === undefined) return;
  if (method === 'ping') return send({ jsonrpc: '2.0', id, result: {} });
  if (method === 'tools/list') return send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
  if (method === 'tools/call') {
    try { return send({ jsonrpc: '2.0', id, result: callTool(params.name, params.arguments || {}) }); }
    catch (e) { return send({ jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text: String(e.message || e) }] } }); }
  }
  send({ jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found: ' + method } });
}

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', d => {
  buf += d; let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
    if (!line) continue;
    let msg; try { msg = JSON.parse(line); } catch (e) { send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); continue; }
    handle(msg);
  }
});
