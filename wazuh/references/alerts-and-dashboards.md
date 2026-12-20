# Alerts (Indexer) and dashboards (saved objects)

## Contents
1. Where alerts live, and their key fields
2. `wazuh_api.py alerts`: ready-made queries
3. Raw OpenSearch queries (when the helper isn't enough)
4. Investigation playbooks
5. Noise-tuning loop
6. Dashboards: find, export, import
7. Building a dashboard with `make_dashboard.py`
8. Saved-object format (for hand edits)

---

## 1. Where alerts live

| | 4.x | 5.x (rc) |
|---|---|---|
| Alerts index | `wazuh-alerts-4.x-YYYY.MM.DD` → pattern `wazuh-alerts-*` | findings: `wazuh-findings-v5-<category>-*` |
| Time field | `timestamp` | `@timestamp` |
| Archives (all events, if enabled) | `wazuh-archives-4.x-*` | `wazuh-events-v5-*` |
| Vulnerabilities (current state, 4.8+) | `wazuh-states-vulnerabilities-<cluster or hostname>` (`vulns` helper, `references/vulnerabilities.md`) | `wazuh-states-vulnerabilities`, agent fields under `wazuh.agent.*` |

The server API doesn't serve alerts. They live only in the Indexer (port 9200, basic auth).

Key 4.x alert fields: `rule.id` (string), `rule.level`, `rule.description`, `rule.groups` (array),
`rule.mitre.id`, `rule.firedtimes`, `agent.id`, `agent.name`, `agent.ip`, `manager.name`,
`decoder.name`, `location` (log file / `EventChannel` / `syscheck`), `full_log` (text, not
aggregatable), and decoded fields under `data.*`: `data.srcip`, `data.dstip`, `data.srcuser`,
`data.dstuser`, `data.url`, `data.id`, `data.win.eventdata.*`, `data.win.system.eventID`.
FIM has `syscheck.path`, `syscheck.event`. Not sure a field exists? Check
`indexer GET /wazuh-alerts-*/_mapping`, or the index pattern's field list.

## 2. `wazuh_api.py alerts`

```bash
S=scripts/wazuh_api.py
python3 $S alerts top rule.id --since 24h --then data.srcip       # noisiest rules + their main sources
python3 $S alerts top agent.name --since 24h --min-level 10        # who raises serious alerts
python3 $S alerts top data.srcip --since 7d --where rule.groups=authentication_failed --then agent.name
python3 $S alerts list --since 1h --min-level 12                   # newest serious alerts
python3 $S alerts list --since 24h --where data.srcip=203.0.113.45 --size 50
python3 $S alerts histogram --since 24h --interval 1h --where rule.id=5710
```
- `--where` can be repeated: `field=value`, `field=a|b` (any of), `field!=value`, `field~phrase`,
  `field>N`. Equality is exact: `rule.id` is a string (`5710`), and `rule.groups` matches one
  group per value.
- `top rule.id` adds each rule's description, level and groups to the output.
- 5.x: `--index 'wazuh-findings-v5-*' --time-field @timestamp`, and check the field names with
  `_mapping` first.
- Always state the window and the total (`total_alerts`). "420 of 1,327 alerts in the last 24h"
  means much more than "420".

## 3. Raw queries

```bash
python3 $S indexer POST '/wazuh-alerts-*/_search' --data '{
  "size": 0,
  "query": {"bool": {"filter": [
      {"range": {"timestamp": {"gte": "now-24h"}}},
      {"terms": {"rule.groups": ["authentication_failed", "authentication_failures"]}}]}},
  "aggs": {"by_ip": {"terms": {"field": "data.srcip", "size": 10},
            "aggs": {"agents": {"cardinality": {"field": "agent.name"}},
                     "first": {"min": {"field": "timestamp"}}, "last": {"max": {"field": "timestamp"}}}}}}'
```
Prefer `bool.filter` with `term`/`terms`/`range` over `query_string`: it is exact, cached, and avoids
analyzer surprises. Use `"size": 0` for aggregations, and `"track_total_hits": true` when you need
exact counts above 10,000.

## 4. Investigation playbooks

**"What happened last night / today?"** Use `top rule.id --min-level 7`, then `list --min-level 12`.
Group the answer by theme (auth, web, FIM, Windows), and give counts, top sources and affected agents.

**"Is this IP / user / host bad?"** Use `list --where data.srcip=X --since 7d`, then
`top rule.id --where data.srcip=X`, then `histogram --where data.srcip=X`. Say which agents it
touched, when it started and stopped, and whether any *success* followed the failures (rule
groups `authentication_success`, rule 5715): that is the question that matters.

**"Did my new rule fire?"** Use `list --where rule.id=100112 --since 24h`. If nothing comes back,
check logtest, the agent's localfile config, and whether the ruleset was reloaded.

Separate facts from inference. "10.0.50.12 produced 300 of the 420 alerts for rule 5710" is a fact.
"It's probably the vulnerability scanner" is a guess for the user to confirm.

## 5. Noise-tuning loop

1. `top rule.id --since 7d --then data.srcip` (or `--then agent.name`, `syscheck.path`, `location`).
   A rule where one value of a second field dominates is a tuning candidate.
2. For each candidate, decide with the user: benign source (scanner, backup job, cache directory)
   → suppress it narrowly. A real problem → fix the cause, not the alert.
3. Write a level-0 child rule (`if_sid` + `srcip` / `field` / `match`), as described in
   `rules-decoders-4x.md` §6. For FIM noise, prefer `<ignore>` in the syscheck config of the
   agent group (`agent.conf`) over a rule, so the files aren't even scanned.
4. Deploy (Workflow A), then re-run the same `top` query after some time and report before/after.

## 6. Dashboards: find, export, import

The Wazuh dashboard is OpenSearch Dashboards. Saved objects (dashboards, visualizations, index
patterns, saved searches) are managed through its API on the dashboard host (usually :443).

```bash
python3 $S dashboard find --type index-pattern              # get the real index-pattern id first
python3 $S dashboard find --type dashboard --search ssh
python3 $S dashboard export --id dashboard:<id> -o backup.ndjson   # includes referenced visualizations
python3 $S dashboard export --type dashboard -o all-dashboards.ndjson
python3 $S dashboard import file.ndjson                     # fails on id conflicts
python3 $S dashboard import file.ndjson --overwrite         # replace same-id objects (confirm first)
```
- Credentials default to the indexer ones (`WAZUH_DASHBOARD_URL` must be set). With multi-tenancy,
  set `WAZUH_DASHBOARD_TENANT` (`global` = shared, `private` = only that user).
- The import response is per object: `success:false` with `errors[]` means some objects were *not*
  imported. Read every error. `conflict` means the id exists (re-import with `--overwrite` after
  confirming). `missing_references` means an index pattern or visualization id is wrong.
- Before overwriting, export the current version as a backup.
- Moving dashboards between environments is export → (fix the index-pattern id if it differs) →
  import.
- **Import success ≠ the dashboard renders.** The import API accepts objects the browser then
  rejects: every `panelsJSON` entry must carry a semver `version` field (e.g. `"2.19.0"`), or the
  dashboard app's panel migration (`migratePanelsTo730` → `semver.coerce(panel.version)`) throws
  on open and the dashboard renders **empty** (seen on Wazuh 4.14 / OSD 2.19). `dashboard import` fills
  any missing panel `version` with the dashboard's own version (from `/api/status`, also shown by
  `dashboard version`) and says so; `dashboard validate` (offline) reports them as errors. When a
  dashboard opens empty with data present, check the browser console for that TypeError.

## 7. Building a dashboard with `make_dashboard.py`

Write a small spec instead of raw saved objects:

```json
{
  "title": "SSH overview",
  "index_pattern_id": "wazuh-alerts-*",
  "query": "rule.groups:sshd",
  "time_from": "now-24h",
  "panels": [
    {"type": "metric", "title": "SSH alerts"},
    {"type": "histogram", "title": "SSH alerts over time", "split": "rule.description"},
    {"type": "table", "title": "Top source IPs", "field": "data.srcip", "then": "agent.name"},
    {"type": "pie", "title": "Targeted users", "field": "data.srcuser"},
    {"type": "bar", "title": "Top SSH rules", "field": "rule.description"}
  ]
}
```
```bash
python3 scripts/make_dashboard.py spec.json -o ssh-overview.ndjson
python3 scripts/wazuh_api.py dashboard import ssh-overview.ndjson
```
- Panel types: `metric`, `histogram` (time, optional `split`), `line`, `bar` (top N, horizontal),
  `pie`, `table` (top N, optional `then` sub-bucket). Each panel can have its own `query`.
- Queries are DQL: `rule.groups:sshd and not data.srcip:10.0.50.12`, `rule.level >= 10`.
- `field`/`split` must be aggregatable keyword fields that exist in the index pattern. Don't use
  `full_log`. `index_pattern_id` must be the *id* (from `dashboard find`), not just the title.
- The ids come from the titles, so changing the spec and re-importing with `--overwrite`
  updates the dashboard in place. Renaming the dashboard creates a new one.
- Panel entries are stamped with the spec key `panel_version` (default `2.19.0`). Set it to the
  target dashboard's version, from `wazuh_api.py dashboard version`; older Wazuh 4.x releases ship
  older OpenSearch Dashboards. The field is mandatory for the browser-side panel migrations (see §6).
- After importing, give the user the dashboard's title and id. They open it in the dashboard
  under *Dashboards*, or at `/app/dashboards#/view/<id>`.

## 8. Saved-object format (for hand edits)

NDJSON, one object per line. `visState`, `uiStateJSON`, `panelsJSON`, `optionsJSON` and
`kibanaSavedObjectMeta.searchSourceJSON` are **JSON strings inside JSON**, so they must be
serialized, not nested. Each panel's `panelRefName` (`panel_0`...) must match a `references[]`
entry `{name, type: "visualization", id}`. A visualization points at its index pattern with
`searchSourceJSON.indexRefName = "kibanaSavedObjectMeta.searchSourceJSON.index"` and a matching
reference `{name: that, type: "index-pattern", id}`. Changing the index pattern of an exported
dashboard therefore means editing the `references[].id` values, not the strings.
The safest way to make something unusual is to build one example in the UI, export it, and use it
as the template.
