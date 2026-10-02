/*
 * ATK Rule Pre-check for Wazuh: static core.
 * Reads custom rule/decoder XML as text and predicts what wazuh-analysisd will say at load,
 * for the cases calibrated against wazuh-analysisd -t (see CALIBRATION in the README).
 * It does not run Wazuh. It only knows the files you give it plus the stock ruleset index
 * of the chosen version. No network, no dependencies.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.WazuhPrecheck = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------- tolerant XML reader with line numbers ----------
  function parseXml(text) {
    var root = { name: '#root', attrs: {}, children: [], text: '', line: 1 };
    var stack = [root];
    var errors = [];
    var i = 0, n = text.length, line = 1;
    function adv(to) { for (; i < to; i++) if (text.charCodeAt(i) === 10) line++; }
    while (i < n) {
      var lt = text.indexOf('<', i);
      if (lt === -1) { stack[stack.length - 1].text += text.slice(i); adv(n); break; }
      if (lt > i) { stack[stack.length - 1].text += text.slice(i, lt); adv(lt); }
      if (text.startsWith('<!--', i)) {
        var ce = text.indexOf('-->', i + 4);
        if (ce === -1) { errors.push({ line: line, msg: 'Comment not closed.' }); adv(n); break; }
        adv(ce + 3); continue;
      }
      if (text.startsWith('<?', i)) { var pe = text.indexOf('?>', i); adv(pe === -1 ? n : pe + 2); continue; }
      if (text.startsWith('<![CDATA[', i)) {
        var de = text.indexOf(']]>', i);
        stack[stack.length - 1].text += text.slice(i + 9, de === -1 ? n : de);
        adv(de === -1 ? n : de + 3); continue;
      }
      var gt = text.indexOf('>', i);
      if (gt === -1) { errors.push({ line: line, msg: 'Tag not closed.' }); adv(n); break; }
      var raw = text.slice(i + 1, gt);
      var tagLine = line;
      if (raw[0] === '/') {
        var cname = raw.slice(1).trim();
        var top = stack[stack.length - 1];
        if (stack.length > 1 && top.name === cname) stack.pop();
        else if (stack.length > 1) {
          errors.push({ line: tagLine, msg: "Element '" + top.name + "' not closed." });
          // recover: pop until matching
          for (var k = stack.length - 1; k > 0; k--) if (stack[k].name === cname) { stack.length = k; break; }
        } else errors.push({ line: tagLine, msg: "Closing tag '" + cname + "' without opening tag." });
        adv(gt + 1); continue;
      }
      var selfClose = raw.endsWith('/');
      if (selfClose) raw = raw.slice(0, -1);
      var m = raw.match(/^\s*([^\s\/>]+)/);
      var name = m ? m[1] : '';
      var attrs = {};
      raw.slice(m ? m[0].length : 0).replace(/([^\s=]+)\s*=\s*("([^"]*)"|'([^']*)')/g, function (_, k, __, v1, v2) {
        attrs[k] = v1 !== undefined ? v1 : v2; return '';
      });
      var el = { name: name, attrs: attrs, children: [], text: '', line: tagLine };
      stack[stack.length - 1].children.push(el);
      if (!selfClose) stack.push(el);
      adv(gt + 1);
    }
    for (var s = stack.length - 1; s > 0; s--) errors.push({ line: stack[s].line, msg: "Element '" + stack[s].name + "' not closed." });
    return { root: root, errors: errors };
  }

  function kids(el, name) { return el.children.filter(function (c) { return c.name === name; }); }
  function splitList(s) { return String(s || '').split(/[,\s]+/).map(function (x) { return x.trim(); }).filter(Boolean); }
  function txt(el) { return (el.text || '').trim(); }

  // ---------- analysis ----------
  // files: [{name, text}], stock: index JSON for one Wazuh version
  function analyze(files, stock) {
    var findings = [];
    function add(sev, code, file, line, rule, msg, wazuh) {
      findings.push({ severity: sev, code: code, file: file, line: line, rule: rule || null, message: msg, wazuh: wazuh || null });
    }
    var STATIC = {}; (stock.staticFields || []).forEach(function (f) { STATIC[f.toLowerCase()] = 1; });

    // Load order: stock rule files and custom rule files sorted together by file name.
    var units = [];
    stock.ruleFiles.forEach(function (f) { units.push({ name: f[0], stock: true, ids: f[1] }); });
    var customDecoderNames = {};
    var parsed = files.map(function (f) {
      var p = parseXml(f.text);
      p.errors.forEach(function (e) {
        add('error', 'XML', f.name, e.line, null, 'XML error: ' + e.msg + ' Wazuh refuses the whole file and the manager does not start.',
          "(1226): Error reading XML file ... XMLERR: " + e.msg);
      });
      var rules = [], decoders = [];
      (function walk(el, groupNames) {
        el.children.forEach(function (c) {
          if (c.name === 'group') walk(c, groupNames.concat(splitList(c.attrs.name)));
          else if (c.name === 'rule') rules.push({ el: c, groups: groupNames.concat(kids(c, 'group').reduce(function (a, g) { return a.concat(splitList(txt(g))); }, [])) });
          else if (c.name === 'decoder') decoders.push(c);
          else if (c.name === 'var' || c.name === '#root') {} else walk(c, groupNames);
        });
      })(p.root, []);
      decoders.forEach(function (d) { if (d.attrs.name) customDecoderNames[d.attrs.name] = 1; });
      return { file: f, parse: p, rules: rules, decoders: decoders };
    });
    parsed.forEach(function (p) { if (p.rules.length) units.push({ name: p.file.name, stock: false, p: p }); });
    units.sort(function (a, b) { return a.name < b.name ? -1 : a.name > b.name ? 1 : 0; });

    // Walk in load order, tracking which IDs and groups exist at each point.
    var loaded = {}, groupStrings = [], seenCustomIds = {};
    // Wazuh if_group uses OS_WordMatch: case-insensitive substring of a loaded rule's group string,
    // '|' separates alternatives, a leading '^' anchors at the start.
    function groupLoaded(pattern) {
      return String(pattern).split('|').some(function (alt) {
        if (!alt) return false;
        var anchor = alt[0] === '^'; var a = (anchor ? alt.slice(1) : alt).toLowerCase();
        return groupStrings.some(function (g) { return anchor ? g.indexOf(a) === 0 : g.indexOf(a) !== -1; });
      });
    }
    var stockIds = {}; stock.ruleFiles.forEach(function (f) { f[1].forEach(function (id) { stockIds[id] = 1; }); });
    var stockGroups = {}; (stock.groups || []).forEach(function (g) { stockGroups[g] = 1; });
    var definedAnywhere = Object.assign({}, stockIds);
    parsed.forEach(function (p) { p.rules.forEach(function (r) { var id = parseInt(r.el.attrs.id, 10); if (id) definedAnywhere[id] = 1; }); });

    units.forEach(function (u) {
      if (u.stock) {
        u.ids.forEach(function (id) { loaded[id] = 1; });
        return; // stock groups are added in bulk below (stock-internal order is Wazuh's, not ours to check)
      }
      // stock groups: treat every stock group as available once any stock file before this point has loaded;
      // a coarse approximation, see README.
      if (!groupStrings.stockAdded) { Object.keys(stockGroups).forEach(function (g) { groupStrings.push(g.toLowerCase() + ','); }); groupStrings.stockAdded = true; }
      u.p.rules.forEach(function (r) {
        var el = r.el, file = u.p.file.name, line = el.line;
        var id = parseInt(el.attrs.id, 10);
        var overwrite = String(el.attrs.overwrite || '').toLowerCase() === 'yes';
        if (!id) { add('error', 'NO_ID', file, line, null, 'Rule without a numeric id attribute.', null); return; }

        // static fields used through <field name="...">
        kids(el, 'field').forEach(function (fe) {
          var fname = String(fe.attrs.name || '');
          if (STATIC[fname.toLowerCase()]) {
            add('error', 'STATIC_FIELD', file, fe.line, id,
              "<field name=\"" + fname + "\"> uses a static field. wazuh-analysisd rejects the rule file and the manager does not start. Use the <" + fname.toLowerCase() + "> option instead.",
              "Failure to read rule " + id + ". Field '" + fname + "' is static. + CRITICAL (1220)");
          }
        });

        // duplicates
        if (loaded[id] && !overwrite) {
          add('warn', 'DUPLICATE', file, line, id,
            'Rule ID ' + id + ' is already defined earlier in the load order' + (stockIds[id] ? ' (stock ruleset)' : '') + '. Wazuh keeps the first one and ignores this one. Use overwrite="yes" if you meant to replace it.',
            "(7612): Rule ID '" + id + "' is duplicated. Only the first occurrence will be considered.");
        }
        if (overwrite && !loaded[id]) {
          add('info', 'OVERWRITE_NOTHING', file, line, id,
            'overwrite="yes" on rule ' + id + ', but no rule with that ID is loaded before it. Wazuh loads it as a new rule.',
            "(7613): Rule ID '" + id + "' does not exist but 'overwrite' is set to 'yes'. Still, the rule will be loaded.");
        }

        // if_sid
        var ignored = false;
        kids(el, 'if_sid').forEach(function (s) {
          var refs = splitList(txt(s)).map(function (x) { return parseInt(x, 10); }).filter(function (x) { return !isNaN(x); });
          var missing = refs.filter(function (x) { return !loaded[x]; });
          missing.forEach(function (x) {
            var later = definedAnywhere[x];
            add('warn', 'IF_SID_MISSING', file, s.line, id,
              later
                ? 'if_sid ' + x + ' is defined, but only later in the load order (same file further down, or a file whose name sorts after "' + file + '"). At the moment rule ' + id + ' loads, ' + x + ' does not exist yet.'
                : 'if_sid ' + x + ' is not defined in the stock ' + stock.version + ' ruleset or in the files you pasted.',
              "(7617): Signature ID '" + x + "' was not found and will be ignored in the 'if_sid' option of rule '" + id + "'.");
          });
          if (refs.length && missing.length === refs.length) {
            ignored = true;
            add('warn', 'RULE_IGNORED', file, s.line, id, 'Every if_sid of rule ' + id + ' is missing, so Wazuh ignores the whole rule. It loads cleanly and never fires.',
              "(7619): Empty 'if_sid' value. Rule '" + id + "' will be ignored.");
          }
        });
        kids(el, 'if_matched_sid').forEach(function (s) {
          var x = parseInt(txt(s), 10);
          if (!isNaN(x) && !loaded[x]) {
            ignored = true;
            add('warn', 'IF_MATCHED_SID_MISSING', file, s.line, id,
              'if_matched_sid ' + x + (definedAnywhere[x] ? ' is defined only later in the load order.' : ' is not defined anywhere we can see.') + ' Wazuh ignores rule ' + id + '.',
              "(7620): Signature ID '" + x + "' was not found. Invalid 'if_matched_sid'.Rule '" + id + "' will be ignored.");
          }
        });
        var hasSid = kids(el, 'if_sid').length > 0, hasLevel = kids(el, 'if_level').length > 0;
        kids(el, 'if_group').forEach(function (g) {
          var gn = txt(g);
          // rules_list.c checks if_sid first, then if_level, then if_group (else-if chain)
          if (gn && !hasSid && !hasLevel && !groupLoaded(gn)) {
            ignored = true;
            add('warn', 'IF_GROUP_MISSING', file, g.line, id,
              "if_group '" + gn + "' does not match the groups of any rule loaded before rule " + id + '. Wazuh ignores the rule.',
              "(7610): Group '" + gn + "' was not found. Invalid 'if_group'. Rule '" + id + "' will be ignored.");
          }
        });

        if (!(loaded[id] && !overwrite)) loaded[id] = 1;
        groupStrings.push(r.groups.map(function (x) { return x.toLowerCase(); }).join(',') + ',');
        if (id < 100000 && !overwrite && !stockIds[id]) {
          add('info', 'ID_RANGE', file, line, id, 'Rule ID ' + id + ' is below 100000. Custom rules are expected in 100000-120000 to avoid clashing with future stock rules.', null);
        }
      });
    });

    // decoders
    var stockDec = {}; (stock.decoders || []).forEach(function (d) { stockDec[d] = 1; });
    parsed.forEach(function (p) {
      p.decoders.forEach(function (d) {
        kids(d, 'parent').forEach(function (pe) {
          var pn = txt(pe);
          if (pn && !stockDec[pn] && !customDecoderNames[pn]) {
            add('error', 'DECODER_PARENT', p.file.name, pe.line, null,
              "Decoder '" + (d.attrs.name || '?') + "' has parent '" + pn + "', which is not a stock " + stock.version + ' decoder or one of your decoders. wazuh-analysisd refuses the configuration and the manager does not start.',
              "(2101): Parent decoder name invalid: '" + pn + "'.");
          }
        });
      });
    });

    var order = { error: 0, warn: 1, info: 2 };
    findings.sort(function (a, b) { return order[a.severity] - order[b.severity] || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) || a.line - b.line; });
    return findings;
  }


  // ---------- Wazuh 5.0 readiness (source: wazuh/wazuh v5.0.0-beta5 docs/guide/migration/rules-4x-to-5x.md
  //            and xml-decoders-migration.md, unsupported-feature tables). Not measured on a 5.0 engine. ----------
  var V5_RULE = [
    { k: 'if_sid', cat: 'chaining', note: 'Rule chaining is not supported; 5.0 rules are self-contained.' },
    { k: 'if_group', cat: 'chaining', note: 'Rule chaining is not supported.' },
    { k: 'if_level', cat: 'chaining', note: 'Rule chaining is not supported.' },
    { k: 'if_matched_sid', cat: 'correlation', note: 'Correlation is handled outside rules.' },
    { k: 'if_matched_group', cat: 'correlation', note: 'Correlation is handled outside rules.' },
    { k: '@frequency', cat: 'correlation', note: 'frequency/timeframe not supported in rules.' },
    { k: '@timeframe', cat: 'correlation', note: 'frequency/timeframe not supported in rules.' },
    { k: 'same_*', cat: 'correlation', note: 'same_*/different_* not supported in rules.' },
    { k: 'different_*', cat: 'correlation', note: 'same_*/different_* not supported in rules.' },
    { k: 'if_fts', cat: 'correlation', note: 'First-time-seen not supported in rules.' },
    { k: 'global_frequency', cat: 'correlation', note: 'Not supported in rules.' },
    { k: 'time', cat: 'time', note: 'Must be handled externally (e.g. scheduled queries).' },
    { k: 'weekday', cat: 'time', note: 'Must be handled externally.' },
    { k: 'list', cat: 'lookup', note: 'CDB lookups move to KVDBs at the decoder level.' },
    { k: 'check_diff', cat: 'lookup', note: 'Handled by a separate mechanism.' },
    { k: 'options', cat: 'external', note: 'no_log, no_full_log, alert_by_email etc. are configured outside the rule.' },
    { k: 'var', cat: 'external', note: 'Variables are not supported; inline the values.' },
    { k: '@maxsize', cat: 'external', note: 'No direct equivalent.' },
    { k: '@ignore', cat: 'external', note: 'Throttling must be handled externally.' }
  ];
  var V5_DEC = ['plugin_decoder', 'json_null_field', 'type', 'fts', 'ftscomment', 'accumulate', 'use_own_name'];

  function analyze50(files) {
    var out = { rules: [], decoders: [], counts: { rules: 0, selfContained: 0, chaining: 0, correlation: 0, time: 0, lookup: 0, external: 0, decoders: 0, decodersWithUnsupported: 0 } };
    files.forEach(function (f) {
      var p = parseXml(f.text);
      (function walk(el) {
        el.children.forEach(function (c) {
          if (c.name === 'rule') {
            var hits = [];
            V5_RULE.forEach(function (d) {
              var present = d.k[0] === '@' ? (d.k.slice(1) in c.attrs)
                : d.k.slice(-2) === '_*' ? c.children.some(function (x) { return x.name.indexOf(d.k.slice(0, -1)) === 0; })
                : kids(c, d.k).length > 0;
              if (present && !hits.some(function (h) { return h.k === d.k; })) hits.push(d);
            });
            var cats = {}; hits.forEach(function (h) { cats[h.cat] = 1; });
            out.counts.rules++;
            if (!hits.some(function (h) { return h.cat !== 'external'; })) out.counts.selfContained++;
            Object.keys(cats).forEach(function (k) { out.counts[k]++; });
            out.rules.push({ file: f.name, line: c.line, rule: parseInt(c.attrs.id, 10) || null, blockers: hits.map(function (h) { return { element: h.k.replace('@', ''), category: h.cat, note: h.note }; }) });
          } else if (c.name === 'decoder') {
            var dh = [];
            V5_DEC.forEach(function (k) { if (kids(c, k).length) dh.push(k); });
            c.children.forEach(function (x) { if ((x.name === 'regex' || x.name === 'prematch') && /pcre2/i.test(x.attrs.type || '')) if (dh.indexOf('pcre2') < 0) dh.push('pcre2'); });
            out.counts.decoders++; if (dh.length) out.counts.decodersWithUnsupported++;
            out.decoders.push({ file: f.name, line: c.line, decoder: c.attrs.name || null, unsupported: dh });
          } else walk(c);
        });
      })(p.root);
    });
    return out;
  }

  return { parseXml: parseXml, analyze: analyze, analyze50: analyze50, VERSION: '0.2.0' };
});
