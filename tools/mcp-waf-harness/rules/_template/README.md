# Rule set template

Copy with `scripts/new-ruleset.sh <name>` (creates `rules/<name>/`), or point
`--ruleset` at any folder with the same layout, for example one in your own repo.

| File | Required | Mounted / used as |
|---|---|---|
| `before-crs.conf` | yes | CRS `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`: runs before CRS. Custom rules, `ctl:` exclusions, `SecAction` variable overrides. |
| `after-crs.conf` | yes | CRS `RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf`: runs after CRS. `SecRuleRemoveById`, `SecRuleUpdateTargetById`. |
| `waf.env` | no | Container settings: paranoia, allowed methods, limits, `WAF_IMAGE` to pick a CRS version. Overrides `rules/defaults.env`. |
| `expect.json` | no | Per-case intended outcome for this rule set (`{"overrides": {"case-id": "block"}}`). |
| `extra/*.conf` | no | The whole folder is mounted read-only at `/etc/modsecurity.d/harness-ruleset/`. Pull extra files in with `Include /etc/modsecurity.d/harness-ruleset/extra/*.conf` from `before-crs.conf`. |

Use rule IDs 100000-199999 for your own rules (mcp-tuned uses 100100-100199); CRS owns 900000-999999.
Check syntax before a run with `scripts/lint-rules.sh <name>`.
