# Indexer Alerting monitors and retention (ISM)

The Wazuh indexer is OpenSearch, and it ships the Alerting, Notifications and Index Management
plugins enabled. Everything in this file was tested on Wazuh 4.14.10 (OpenSearch 2.19.6) with
`scripts/wazuh_api.py monitor` and `ism`. Anything else is marked **[unverified]**.

## Contents
1. Rule, integration or monitor?
2. Notifications channels
3. Monitor types and how they behave
4. Message templates
5. Monitor recipes
6. Monitor workflow
7. Retention: how Wazuh indices age
8. Retention policy recipe and workflow

---

## 1. Rule, integration or monitor?

| Need | Use |
|---|---|
| Detect a pattern in one log stream, correlate a few events within minutes (brute force on one host) | analysisd rule (`frequency`, `if_matched_sid`): Workflow A |
| Notify on each alert above a level, or for given rule ids or groups | the manager's `<integration>` in `ossec.conf` (slack, pagerduty, custom script) |
| Count across agents, over long windows (hours, days), distinct values, or *absence* of events | Indexer Alerting monitor (this file) |
| Notify a channel that analysisd can't reach (webhook, Teams, Slack, email through the indexer) | a monitor action |

A monitor reads alerts that are already indexed. It runs on a schedule (every N minutes), so it adds
up to one interval of delay. It can't see events that produced no alert (level 0, or below
`log_alert_level`), unless archives indexing is on and the monitor queries `wazuh-archives-*`.

## 2. Notifications channels

Monitor actions send through a channel. A monitor stores only the channel id (`destination_id`).

```bash
python3 $S monitor channels                 # id, type, name, enabled
python3 $S monitor test-channel <id>        # sends a test message; exit 0 if delivered (HTTP 200)
```

Creating a channel is a change (ask first). Webhook, verified:

```bash
python3 $S indexer POST /_plugins/_notifications/configs --data '{"config_id": "soc-webhook",
  "config": {"name": "SOC webhook", "description": "", "config_type": "webhook", "is_enabled": true,
             "webhook": {"url": "https://hooks.example/abc", "method": "POST",
                         "header_params": {"Content-Type": "application/json"}}}}'
```

- The allowed types are `slack`, `chime`, `microsoft_teams`, `webhook`, `email`, `sns`, `ses_account`,
  `smtp_account` and `email_group`. Only `webhook` was tested end to end. **[unverified]** Slack and
  Teams use `{"config_type": "slack", "slack": {"url": ...}}` and the same shape for teams. Email
  needs an `smtp_account` channel first.
- `host_deny_list` is empty by default, so internal hosts are reachable.
- The test message's body is plain text, whatever `Content-Type` you set.
- The channel URL is a secret (a Slack webhook URL is a credential). Don't print it back.

## 3. Monitor types and how they behave

| Type | What it does | Verified behaviour |
|---|---|---|
| `query_level_monitor` | One query, one condition over the whole result | Creates **one** alert per trigger. While the condition holds, every run notifies again: an unthrottled action sent on each 1-minute run. Set `"throttle_enabled": true, "throttle": {"value": 60, "unit": "MINUTES"}` (the throttled action sent once in the same period). |
| `bucket_level_monitor` | An aggregation, and a condition per bucket (per IP, per agent) | Creates **one alert per bucket**. With `per_alert` + `actionable_alerts: ["NEW"]`, each new bucket notifies once. A bucket still over the threshold on the next run is deduplicated (no message). When a bucket drops below the threshold, its alert becomes `COMPLETED`, and a later return notifies again. |
| `doc_level_monitor` | Per-document queries | **Rejects index patterns**: `Index patterns are not supported for doc level monitors`. `wazuh-alerts-*` is a pattern, and Wazuh writes one index per day. It works on an alias, but see §7 for why adding an alias template is risky. For "one notification per matching alert", use `<integration>` instead. |

Facts that apply to all of them:
- `_execute?dryrun=true` (`monitor run`) runs the query, evaluates the triggers and **renders the
  messages, but sends nothing and stores no alert**. That makes it the test step.
- Time window: put `{"range": {"timestamp": {"gte": "{{period_end}}||-10m", "lte": "{{period_end}}",
  "format": "epoch_millis"}}}` in the query. If the window is shorter than the schedule interval,
  events between runs are never counted. If there's no range at all, every run scans every alert ever
  indexed.
- **Shard failures are silent.** If one index maps the field as `text`, its shards fail the
  aggregation, the monitor reports `error: null`, and it counts fewer events than really happened.
  `monitor run` shows `shards_failed` and exits 2. `monitor check` flags fields with conflicting
  mappings.
- Field names are those of the alerts index: `data.srcip`, `agent.name`, `rule.groups`, all already
  `keyword` in Wazuh's template. There is no `.keyword` subfield (`data.srcip.keyword` doesn't exist).
  `full_log` is `text` and can't be aggregated.
- Alerts that monitors raise live in the Alerting plugin, not in `wazuh-alerts-*`. Read them with
  `monitor alerts`.

## 4. Message templates

Templates use Mustache over `ctx`. Verified on bucket-level monitors:
- Inside `{{#ctx.newAlerts}}...{{/ctx.newAlerts}}` (and `dedupedAlerts`, `completedAlerts`), each
  alert has `bucket_keys`, `severity` and `start_time`. **`agg_alert_content` renders empty**, so
  counts aren't available there.
- With `per_alert` scope, each new bucket gets **its own message**, and `ctx.newAlerts` holds just
  that bucket. `ctx.results` still holds every bucket, so the counts line lists all of them.
- Counts come from `ctx.results.0.aggregations.<agg>.buckets` (`{{key}}`, `{{doc_count}}`, sub-aggs
  such as `{{agents.value}}`). This only works with a **`terms`** aggregation. With `composite`, the
  monitor pages through the results and `ctx.results` ends with an empty bucket list.
- To list only the buckets over the threshold in the message, put a `bucket_selector` with the same
  condition inside the query's aggregation. `ctx.results` then holds only those buckets.
- A missing path renders as an empty string, with no error. Always read the rendered message in
  `monitor run` before saving.

## 5. Monitor recipes

All three were dry-run, and the first was also run live, against real alerts on 4.14.10.

**a) Auth failures per source IP (bucket-level).** "5 or more failed logins from one IP in 10
minutes, across all agents". It notifies once per new IP:

```json
{
  "type": "monitor", "monitor_type": "bucket_level_monitor", "name": "Auth failures per source IP",
  "enabled": true, "schedule": {"period": {"interval": 5, "unit": "MINUTES"}},
  "inputs": [{"search": {"indices": ["wazuh-alerts-*"], "query": {
    "size": 0,
    "query": {"bool": {"filter": [
      {"range": {"timestamp": {"gte": "{{period_end}}||-10m", "lte": "{{period_end}}", "format": "epoch_millis"}}},
      {"term": {"rule.groups": "authentication_failed"}}]}},
    "aggregations": {"by_ip": {"terms": {"field": "data.srcip", "size": 50},
      "aggs": {"agents": {"cardinality": {"field": "agent.name"}},
               "over": {"bucket_selector": {"buckets_path": {"n": "_count"}, "script": "params.n >= 5"}}}}}}}}],
  "triggers": [{"bucket_level_trigger": {"name": "5+ failures from one IP in 10m", "severity": "2",
    "condition": {"buckets_path": {"n": "_count"}, "parent_bucket_path": "by_ip",
                  "script": {"source": "params.n >= 5", "lang": "painless"}},
    "actions": [{"name": "notify", "destination_id": "soc-webhook",
      "action_execution_policy": {"action_execution_scope": {"per_alert": {"actionable_alerts": ["NEW"]}}},
      "subject_template": {"source": "Auth failures by source IP"},
      "message_template": {"source": "New: {{#ctx.newAlerts}}{{bucket_keys}} {{/ctx.newAlerts}}\nCounts (10m): {{#ctx.results.0.aggregations.by_ip.buckets}}{{key}}={{doc_count}} on {{agents.value}} agent(s); {{/ctx.results.0.aggregations.by_ip.buckets}}"}}]}}]
}
```

**b) One source IP on many agents.** This is the same monitor with the condition on the cardinality
instead of the count: `"buckets_path": {"n": "agents"}` and `params.n >= 5`, in both the
`bucket_selector` and the trigger condition, over a longer window (`||-1h`). It catches a password
spray that stays under each host's own brute-force rule.

**c) Silent agents or log sources (query-level).** An expected agent sent nothing for an hour. The
Wazuh API's `disconnected` status doesn't catch this when the agent is connected but its log source
died. Use a `filters` aggregation with one entry per expected agent. A `terms` aggregation with
`min_doc_count: 0` **omits** an agent that has no documents at all, so it can't be used:

```json
"query": {"size": 0,
  "query": {"range": {"timestamp": {"gte": "{{period_end}}||-1h", "lte": "{{period_end}}", "format": "epoch_millis"}}},
  "aggregations": {"silent": {
    "filters": {"filters": {"web-01": {"term": {"agent.name": "web-01"}},
                            "db-01":  {"term": {"agent.name": "db-01"}}}},
    "aggs": {"none": {"bucket_selector": {"buckets_path": {"n": "_count"}, "script": "params.n == 0"}}}}}}
```

The trigger condition is `return ctx.results[0].aggregations.silent.buckets.size() > 0`. The message
is `Silent for 1h: {{ctx.results.0.aggregations.silent.buckets}}`, which renders as
`{db-01={doc_count=0}}`. Throttle the action. To watch a log source rather than the whole agent, add
`{"term": {"location": "/var/log/nginx/access.log"}}` to each filter. You maintain the list of names,
so give the user the list you used.

## 6. Monitor workflow

1. `monitor channels`: pick the channel, or ask for one. Creating a channel is a change.
2. Write the monitor JSON from a recipe. Run `monitor check m.json`, which reports:
   - fields that don't exist (with "did you mean"), or aren't aggregatable, or have conflicting
     mappings;
   - a missing time range, or a window shorter than the interval;
   - a composite aggregation, or `agg_alert_content` in templates;
   - unthrottled query-level actions, a doc-level monitor on a pattern, and unknown channel ids.
3. `monitor run m.json`: read the hit count, the per-bucket counts, which buckets trigger, and the
   **rendered message**. Tune the threshold against what the data actually shows. A monitor that would
   fire on today's normal traffic is noise, so show the user the numbers.
4. `monitor put m.json` (a change: confirm first). It checks and dry-runs again, refuses an existing
   name unless `--overwrite` (which backs up the old monitor to `wazuh-backups/`), and prints the id.
   To edit a saved monitor, run `monitor get NAME -o m.json`, edit that file, then `monitor put m.json
   --overwrite`.
5. Prove it end to end:
   - Produce a burst that should trigger it, with TEST-NET source IPs (`192.0.2.x`, `198.51.100.x`,
     `203.0.113.x`).
   - After the next scheduled run, `monitor alerts --monitor NAME` should show an `ACTIVE` alert for
     that bucket.
   - Ask the user to confirm the message arrived on the channel.
6. Report the monitor id, its schedule and window, the threshold and why, the channel, and the
   evidence from the dry run and the end-to-end test.

## 7. Retention: how Wazuh indices age

On a 4.14.10 install:
- There are **no ISM policies by default**, so nothing is ever deleted and disks fill up.
- Alerts go to daily indices, `wazuh-alerts-4.x-YYYY.MM.DD`, created by the `wazuh` legacy index
  template (3 shards, 0 replicas on single-node). Archives (if enabled) go to
  `wazuh-archives-4.x-YYYY.MM.DD`. Statistics go to weekly `wazuh-statistics-YYYY.NNw`.
- `wazuh-states-*` (inventory, vulnerabilities) hold **current state**, not history. Deleting them by
  age wipes the inventory and vulnerability views. Never include them in a retention pattern, and
  never use `wazuh-*`.

ISM behaviour, all verified:
- **`ism_template` only adopts indices created after the policy is saved.** Existing indices,
  including today's, stay unmanaged until you attach them (`_plugins/_ism/add`, which is
  `ism apply --attach-existing`).
- **Age is the index's creation date in this cluster, not the date in its name.**
  `index.creation_date` can't be set. An index named `...2026.01.01` but created today is 0 days
  old, and so is a reindexed index.
- When an index is attached to a delete policy and is already older than the delete age, it is deleted
  within a few ISM cycles (initialize, evaluate the transition, delete). That took about 10 minutes
  with a 1-minute job interval, so expect longer with the default.
- **Updating a policy doesn't change the indices already running it.** They keep the old version
  until `change_policy` (`ism apply --overwrite --update-managed`). Tested: after shortening the age,
  an index still on the old version was deleted on the old schedule, and an index switched to the new
  version followed the new one.
- Two policies whose `ism_template` patterns overlap with the **same priority** are refused by the
  API ("please use a different priority"). With different priorities, the higher one wins for new
  indices. A `wazuh-*` template at a lower priority still caught `wazuh-statistics-*`.
- `rollover` doesn't work on Wazuh's daily indices: `Missing rollover_alias index setting`. Age
  them out with `min_index_age` instead.
- ISM checks each index every `plugins.index_state_management.job_interval` minutes (default 5),
  so deletions happen late, never early.
- **Don't add a composable index template** (`_index_template`) matching `wazuh-alerts-*`, not even
  for an alias. It silently replaces Wazuh's legacy template for new indices: `data.srcip` became
  `text` and shards dropped to 1, which breaks dashboards and monitors. If you need an alias, a
  legacy `_template` with a higher `order` merges with Wazuh's and keeps the mappings.

## 8. Retention policy recipe and workflow

```json
{"policy": {
  "description": "Wazuh alerts and archives: delete 90 days after the index is created",
  "default_state": "hot",
  "states": [
    {"name": "hot", "actions": [], "transitions": [{"state_name": "delete", "conditions": {"min_index_age": "90d"}}]},
    {"name": "delete", "actions": [{"delete": {}}], "transitions": []}
  ],
  "ism_template": [{"index_patterns": ["wazuh-alerts-4.x-*", "wazuh-archives-4.x-*"], "priority": 200}]
}}
```

Archives grow much faster than alerts. If both are indexed, consider a separate, shorter policy for
`wazuh-archives-4.x-*` (a different id, and a priority above the alerts policy).

1. `ism show`: existing policies, then per index family the number of indices, size, oldest age, how
   many are managed, and any failed ISM actions. Work out the daily growth (size ÷ indices for daily
   families) and tell the user what N days will cost in disk.
2. Agree on the retention with the user. It is a compliance decision (PCI DSS asks for a year of
   audit logs, for example), not a technical one. Don't pick it yourself.
3. `ism check policy.json --id NAME`: lint, overlap with other policies, and a preview of the
   existing indices that match. `would_delete_now_if_attached` lists what attaching would delete
   immediately, with ages and sizes.
4. Apply (a change; deleting data can't be undone):
   - `ism apply policy.json --id NAME` saves the policy. New daily indices get it; nothing existing
     is touched.
   - Add `--attach-existing` to manage the existing indices too. If that would delete any of them, the
     command refuses and lists them. Show that list to the user, then re-run with `--yes` once they
     agree. If they want a copy first, the data needs a snapshot repository; set that up before
     attaching (`hardening-and-health.md` §8).
   - To change a policy: `--overwrite` (backs up the old one), plus `--update-managed` so indices
     already on it switch to the new version. An unchanged policy isn't re-saved.
5. After one or two ISM intervals, run `ism show` again. The indices should be managed, with no
   failures. Report the policy, the age, what was attached and deleted, and the expected disk use.
