---
name: wazuh-rule-precheck
description: Check Wazuh custom rule and decoder XML before a restart. Predicts what wazuh-analysisd 4.x will report at load (rules ignored because a parent is missing or loads later, duplicate IDs, static-field and XML mistakes that stop the manager) and, with --v5, which elements the Wazuh 5.0 migration guide marks unsupported. Use when someone shares Wazuh local_rules.xml / etc/rules / etc/decoders content, asks why a custom Wazuh rule never fires or was ignored, sees warnings 7610/7612/7613/7617/7619/7620, or plans a move to Wazuh 5.0.
---

# Wazuh rule pre-check

A static check. It reads XML files and needs Node.js 18+. It never runs Wazuh and never sends data anywhere.

## When to use

- The user pastes or points to Wazuh custom rules or decoders (`/var/ossec/etc/rules/*.xml`, `/var/ossec/etc/decoders/*.xml`, `local_rules.xml`).
- "My custom rule never fires", "rule ignored", "Signature ID was not found", "Empty 'if_sid' value", "Field 'x' is static", or the manager will not start after a rule change.
- Planning or sizing a migration of custom rules to Wazuh 5.0.

## How to run

Write the user's files to a temporary directory **with their real file names** (load order is by file name and changes the result), then:

```bash
node <skill-dir>/cli.js --json <dir-or-files>            # Wazuh 4.x load check (default stock index 4.14.7)
node <skill-dir>/cli.js --v5 --json <dir-or-files>       # Wazuh 5.0 readiness
```

Exit code: 2 = something stops the manager, 1 = rules will be ignored, 0 = nothing found.
If the MCP server (`mcp-server.js`) is configured, call `wazuh_rule_precheck` / `wazuh_v5_readiness` instead.

## How to report the result

- Lead with what breaks: findings of severity `error` stop the manager; `warn` means Wazuh loads cleanly but ignores that rule (it will never fire).
- For each finding give file:line, the rule ID, the plain explanation and the exact Wazuh message the tool predicts.
- For an `if_sid` defined "only later in the load order": the usual fix is to rename the custom file so it sorts after the file that defines the parent (for example `local_rules.xml`), or move the child below its parent in the same file.
- For a static field: replace `<field name="srcip">` (and the other static names) with the dedicated option, e.g. `<srcip>`.
- For `--v5`: say clearly that it is **based on the 5.0 migration guide (v5.0.0-beta5), not run on a 5.0 engine**, and that every XML rule must be rewritten anyway in 5.0.

## Limits to state when relevant

Only the files given plus the stock ruleset index are seen. It does not test regex, decoder extraction on real logs, CDB lists, or whether a rule fires on events. A clean result does not prove a rule works; testing on the user's exact Wazuh version with sample log lines (`wazuh-logtest`) does.
