---
name: wazuh
description: Operate a Wazuh SIEM/XDR deployment and write detection content for it. Use for agents (status, restart, upgrade, groups, removal, enrollment, duplicates), manager/cluster health, logs and config, agent.conf (FIM, whodata, log collection), SCA/CIS results, custom rules and decoders (4.x XML, 5.x YAML/Sigma) with logtest, alert investigation, noise tuning, dashboards, active response and IP blocking, fail2ban or CrowdSec alongside Wazuh, indexer monitors and notifications (Slack, Teams, email, webhook), retention (ISM, full disk), hardening Wazuh itself (CVEs, exposed ports, passwords, backups), lost or dropped events, and 4.x to 5.x migration. Use it whenever the user mentions Wazuh, OSSEC, ossec.conf, local_rules.xml, wazuh-logtest, wazuh-alerts, the Wazuh dashboard, rule IDs in the 100000 range, or wants a SIEM rule/decoder for a log line, even without saying "Wazuh skill".
license: MIT
---

# Wazuh

This skill covers ten jobs:
1. **Manager operations** through the Wazuh server API: agents, groups, config, health, logs.
2. **Detection content**: decoders and rules. You write them, check them offline, test them on the
   real engine, deploy them, and confirm they fire.
3. **Alert investigation and tuning** in the Wazuh Indexer: what fired, who is noisy, what to
   suppress.
4. **Dashboards**: find, back up, move and build saved objects in the Wazuh dashboard.
5. **Agent configuration**: group `agent.conf` (FIM, log collection), and SCA compliance results.
6. **Indexer monitors and retention**: Alerting monitors that notify a channel, and ISM policies that
   delete old indices.
7. **Active response**: automatic and manual responses (IP blocks) on agents.
8. **Enrollment and manager upgrades**: why agents re-enroll as duplicates, preventing it, recovering
   the original IDs.
9. **Hardening and health of Wazuh itself**: known vulnerabilities, exposure, accounts, lost events, backups.
10. **Host protection**: fail2ban, CrowdSec and the host firewall next to Wazuh.

Everything goes through `scripts/wazuh_api.py` (Python stdlib only), so login, token refresh, TLS,
backups and error handling are handled the same way every time. Run it with `-h`, or `<cmd> -h`,
to see all options. Paths below are relative to this skill's directory.

## Step 0: Connecting and identifying the version

The script reads `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD` (plus
`WAZUH_INDEXER_URL/USER/PASSWORD` for alerts and 5.x content, `WAZUH_DASHBOARD_URL` for
dashboards, and `WAZUH_CA_CERT` or `WAZUH_VERIFY_SSL` for TLS). Missing
variables are read from `$WAZUH_ENV_FILE`, `./.wazuh.env` or `~/.config/wazuh-skill/env`. Each shell
command may run in a fresh shell, so an env file is the dependable option. If nothing is configured,
ask the user to create `~/.config/wazuh-skill/env` (mode 600) with those keys. **Don't ask them to
paste the password into the chat, and never print it, write it into the conversation or put it on a
command line.**

Then run:

```bash
python3 scripts/wazuh_api.py info
```

`major_version` decides which reference to use:
- **4.x**: XML ruleset under `/var/ossec`, API on :55000, logtest on the manager. Read
  `references/rules-decoders-4x.md` for content work and `references/api-4x.md` for endpoints.
- **5.x**: the Engine has YAML decoders, rules are Sigma YAML evaluated in the Indexer, and content is
  managed with the Indexer Content Manager API. Read `references/wazuh-5x.md`. Workflows A and C to I
  describe 4.x, and many of their endpoints are gone in 5.x. 5.0.0 came out on 15 Dec 2026 and the
  reference is untested on a live 5.x, so check what the server answers and say when it differs.

Also read these two fields, and mention a problem once, briefly, even if the user asked for something else:
- `security.status: outdated`: the manager lacks published security fixes. Give the version to upgrade to.
- `tls_verified: false`: credentials go to an unverified server. Suggest `WAZUH_CA_CERT`.

When there is no access to a manager (no credentials, or the user only wants files), you can still
write the content. Ask which version they run (assume 4.x if unknown and say so), run the offline
checker, and give exact deployment and test commands for them to run.

## Change discipline

Wazuh managers are security infrastructure. A bad rule file stops `wazuh-analysisd` from starting,
and while it's down, nothing is detected. So:

- **Read-only calls** (GET, logtest, `info`, `download`, `audit`, `alerts`, `dashboard find/export`,
  indexer `_search`, `monitor channels/list/check/run/get/alerts`, `ism show/check`, `ar list/check/history`,
  `enrollment check/duplicates/log`): run them freely.
  `monitor run` is a dry run and sends nothing.
- **Changes** (upload/overwrite files, PUT config or agent.conf, restart, upgrade, delete agents,
  group moves, active response, dashboard import, `monitor put`, `monitor test-channel`, creating a
  channel, `ism apply`, `ar run`, any `ossec.conf` upload, writing an agent's `client.keys`): first tell the user exactly what will change
  and on which agents, files or objects, and wait for an OK. When the user's request already gives
  the go-ahead for a well-defined change ("delete them", "restart those"), that counts as the OK,
  but still preview the exact set first and stop if it differs from what they described.
  A go-ahead only counts for criteria you can state precisely. For "get rid of the dead agents"
  or "clean up the old stuff", you'd be choosing the definition yourself. Show the candidates
  grouped by what makes them candidates (disconnected for how long, never connected, duplicates)
  and ask which set to remove. Don't pick one yourself.
- **Bulk operations**: list the affected items first with a GET using *exactly* the same filters
  you'll use for the change, and show the count and names. Then make the change with those same
  filters (or the explicit ID list from the preview), and compare `affected_items` and
  `failed_items` with the preview.
- Before replacing a file, download it first. `upload --overwrite` saves the old copy to
  `./wazuh-backups/`.
- Before any restart: `get /manager/configuration/validation` (or `/cluster/configuration/validation`)
  must report OK. In a cluster, make changes on the master and restart with `put /cluster/restart`.
- After a restart, check `get /manager/status` and `get /manager/logs -p level=error -p limit=20`.
  If analysisd failed, restore the backup at once and tell the user.

**Secrets.** Manager and group configs can contain cluster keys, webhook URLs and cloud credentials.
`get` and `agentconf get` redact them on stdout. To edit and re-upload a config, save it with `-o FILE`
(mode 600), and never `cat` or quote its secret values. Uploads of a redacted or masked file are refused.

## Workflow A: writing a rule or decoder (4.x)

1. **Get real samples.** Ask for 2–5 raw log lines exactly as they reach the manager (with the syslog
   header if they have one), plus the condition to detect. Without samples you're guessing at the
   format, so make at least one realistic sample and label it as an assumption.
2. **See what Wazuh already does with them.** `scripts/wazuh_api.py logtest --event '<line>' --location /var/log/x.log`
   (add `--log-format json` etc. if needed). A stock decoder often parses the log already, and then
   you only need a child rule with `<if_sid>`. Write a decoder only for the fields that aren't decoded.
   Test **every line shape** of the source. If a custom decoder that belongs to another app claims
   one of them (an unanchored prematch such as `login] `), that's a collision: report it, because
   that app's rules and active responses will fire on this source.
   **If no decoder or the wrong decoder matches, find out what the decoders see before writing any
   regex.** Check `predecoder`: with a `program_name`, only `<program_name>` decoders are tried.
   Without one, run the marker probe (`references/rules-decoders-4x.md` §7). A log that looks like
   syslog, with its own `<date> <component> [pid]:` header, is half-parsed by the pre-decoder. Fix
   it on the agent with `out_format` and key the decoder on `program_name` (same §7).
3. **Write the XML** in a dedicated file (e.g. `acme_rules.xml`, `acme_decoders.xml`) instead of
   piling everything into local_rules.xml. Use the ID range 100000–120000 and check that it is free:
   `get /rules -p rule_ids=100100-100199`. Follow the patterns in `references/rules-decoders-4x.md`:
   a level-0 grouping rule keyed on `decoded_as`, child rules for each condition,
   `frequency`/`if_matched_sid`/`same_srcip` for correlation, a `<description>` with `$(field)`,
   MITRE IDs and compliance groups.
4. **Check offline**: `python3 scripts/check_ruleset.py acme_decoders.xml acme_rules.xml`. Pass
   the decoder and rule files **together**, so `<decoded_as>` and field references are
   cross-checked. Fix every ERROR and read every WARN. Confirm each "external reference" it lists
   with the API. `upload` runs the same check and refuses files with errors.
   When you write files through the shell, read them back before checking (`cat`, or `od -c` for
   backslashes): heredocs and `sed` can silently eat `\`.
5. **Upload** (needs confirmation): decoders first, then rules:
   `upload decoder acme_decoders.xml` then `upload rule acme_rules.xml` (add `--overwrite` to replace).
   If you are renaming or removing a decoder that rules use, the order is: new decoders (old
   names still present), then rules, then decoders without the old names. Otherwise the API
   rejects the upload with `Invalid decoder name`.
   The file on the manager is named after the **local basename** unless you pass `--name`: uploading
   a working copy like `/tmp/live-local_rules.xml` would create a second rules file. To replace a
   file, use `--name local_rules.xml --overwrite`. `upload rule` refuses when the file's rule IDs
   already exist in another file (duplicate IDs are silently ignored by analysisd), and says which
   file to target. Afterwards, `get /rules/files` should show no unexpected new file.
6. **Test on the engine**: run `logtest` again with the samples, including events that should *not*
   alert. Each `logtest` call opens a new session, which reads the uploaded files from disk, so no
   restart is needed for this step. For frequency rules, send N events in one call
   (`--events-file`, which shares the session) and confirm the correlation rule fires on the Nth
   one. The default output is a per-event summary (`decoder`, `decoded_fields`, `rule`, `alert`,
   `messages`); with `--full` the raw API data is returned and the decoder/rule/fields sit under
   `output`.
7. **Activate** (needs confirmation): validate the config, then restart with `put /manager/restart`
   (`put /cluster/restart` in a cluster). Very recent 4.x versions also offer the lighter
   `put /manager/analysisd/reload`. Try it only when you can see the answer: a 404 means it isn't
   there, so restart instead. When you give the user instructions to run themselves, give the
   restart as the main command. Then check the manager logs for errors.
8. **Prove it fires end to end.** Logtest passing doesn't show that the agent collects the file
   or that the format reaching the manager matches your samples. Content that is "shipped" can
   sit dormant for months, for example when a `<localfile>` lacks its `out_format`. Once the
   restart is done, append one clearly synthetic line to the collected log **on the agent**:
   a TEST-NET IP (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and an obvious test user. Then wait
   for its alert: `alerts wait --since 15m --where rule.id=100841 --where data.srcip=192.0.2.77`
   (exit 0 when found, 1 after `--timeout`). Level-0 rules produce no alert; check those in the
   archives if they are enabled (no `rule` field there, which is expected) or with logtest.
   Writing to the agent's log is outside the API: ask the user, or use their usual access, and
   tell them the test event will be visible in the dashboard.
9. **Report**: the files and rule IDs, what each rule detects and at what level, the logtest
   evidence (decoder name, extracted fields, rule ID and level per sample), the end-to-end result,
   and how to find the alerts (`rule.id:100112` in the dashboard).

When writing content without manager access, finish after step 4. Deliver the files, the checker
output, and the exact commands for steps 5–8.

**Audit what is deployed.** `wazuh_api.py audit` downloads every custom decoder and rule file
(`etc/decoders`, `etc/rules`) into `wazuh-audit/<timestamp>/` and lints them together. It also
checks on the manager that every `if_sid`/`if_matched_sid`, `decoded_as` and parent reference
exists. A missing one means analysisd ignored that condition and the rule is dead, with no error
and no alert. Run it before any ruleset work, after other people's changes, and on a schedule
(it only reads). Report each ERROR with the rule ID it kills.

**Debugging discipline.** When a decoder or rule doesn't match, change **one** thing per
experiment: use the marker probe for decoders and the diagnostic rule ladder for rules
(`references/rules-decoders-4x.md` §7). A test that changed two things at once proves nothing
about either. Write down only what an experiment actually separated, and label the rest as a
hypothesis. Wrong "engine quirks" written down as facts mislead every later session.

**Tuning false positives** works the same way: find the noisy rule in the alert (`rule.id`), then
prefer a level-0 child rule (`<if_sid>N</if_sid>` + narrow condition) over `overwrite="yes"`. The
child rule survives upgrades and leaves the original logic intact.

## Workflow B: detection content on 5.x

Follow `references/wazuh-5x.md`. In short: create an integration (Draft), then YAML decoders, then
logtest to learn the actual WCS field names, then Sigma rules against those fields, then promote to
Test and logtest again, then promote to Custom. Thresholds (brute force) are Alerting monitors, not
rules. A rule produces findings only once a detector includes it. For a whole deployment, the official
`wazuh-migrate.sh` converts rules, decoders and CDB lists (§6). For a few rules, translate each one's
intent by hand. Either way, flag the
4.x features that have no 5.x equivalent (`if_sid` chains, `frequency`, CDB lists, `time`).

## Workflow C: manager and agent operations

Use `references/api-4x.md` to find the endpoint. Typical calls:

```bash
S=scripts/wazuh_api.py
python3 $S get /agents/summary/status
python3 $S get /agents -p status=disconnected -p select=id,name,ip,lastKeepAlive,version -p limit=500
python3 $S get /agents -p q='lastKeepAlive>30d' -p select=id,name,lastKeepAlive
python3 $S get /agents/outdated -p select=id,name,version
python3 $S put /agents/restart -p agents_list=003,007          # confirm first
python3 $S download rule local_rules.xml -o local_rules.xml
python3 $S agentconf get linux-web -o agent.conf                # edit it, then see Workflow F
python3 $S indexer POST '/wazuh-alerts-*/_search' --data '{"size":10,"sort":[{"timestamp":"desc"}],"query":{"range":{"rule.level":{"gte":10}}}}'
```

Output conventions:
- Keep only the fields the user needs (`select=`), and summarize large lists (counts by status,
  version or OS) instead of pasting hundreds of rows. Offer to save the full list to a CSV file.
- Every bulk call returns `affected_items` and `failed_items`. Exit code 2 means a partial failure,
  so always report which items failed and why (`failed_items[].error.message`).
- Agent deletion: `DELETE /agents` needs `agents_list` (IDs, or `all`) **and `status`**. Without
  `status` the API answers 400 "Missing query parameter 'status'" (4.8 to 4.14). It then keeps only
  the agents matching `status` and `older_than`. `older_than` defaults to **7d** and is measured from the
  last keep-alive, or from the **registration date for never_connected agents**. So
  "disconnected for more than 30 days" is `status=disconnected&older_than=30d`. With `status=all`,
  long-registered never_connected agents are deleted too. Agents filtered out come back in
  `failed_items` (code 1731), which is expected; report it rather than retrying.
- Before a manager restart or upgrade, run `enrollment check`. Agents whose hostname differs from
  their registered name can re-enroll as duplicates (Workflow I).
- Restarts only reach **active** agents. Disconnected ones fail with code 1707, which is
  expected, so list them separately in the report.
- For alert questions ("what fired last night", "top attacking IPs"), use `indexer` searches or
  aggregations over `wazuh-alerts-*` (4.x) or `wazuh-findings-v5-*` (5.x).

## Workflow D: alert investigation and noise tuning

Read `references/alerts-and-dashboards.md` §1–5. Start with the `alerts` helper; use raw
`indexer` queries only for what it can't express:

```bash
python3 $S alerts top rule.id --since 24h --then data.srcip     # noisiest rules and who drives them
python3 $S alerts list --since 24h --min-level 12               # the serious stuff
python3 $S alerts top data.srcip --since 7d --where rule.groups=authentication_failed
```

- Always give the window, the total, and the share ("5710: 420 of 1,327 alerts in 24h, 300 of them
  from 10.0.50.12"). Compare with a longer window (7d) before calling something new or a spike.
- For each noisy rule, name the dominant source (srcip, agent, path, location) and propose the
  narrowest fix: a level-0 child rule for a benign source, `<ignore>` in syscheck for FIM churn,
  or a real fix for real problems. Don't suppress anything that looks like an actual attack
  (external IPs brute-forcing, success after failures). Point those out instead.
- Writing the suppression rule is Workflow A. After it is deployed, re-run the same query to show
  the effect.

## Workflow E: dashboards

Read `references/alerts-and-dashboards.md` §6–8.
- **Find / back up / move**: `dashboard find`, `dashboard export --id dashboard:<id> -o x.ndjson`
  (includes its visualizations), then `dashboard import` on the target.
- **Build**: first run `dashboard find --type index-pattern` to get the real index-pattern id. Check
  that the fields you want exist (`alerts top <field> --since 7d` should return buckets). Write a
  spec and generate it with `scripts/make_dashboard.py spec.json -o x.ndjson`, then import it
  (needs confirmation, but creating a brand-new dashboard the user asked for is that
  confirmation). Keep the spec file next to the NDJSON so the dashboard can be edited and
  regenerated later.
- `dashboard import` first checks the objects against the real index pattern: missing fields
  (with "did you mean"), non-aggregatable fields such as `full_log`, and broken references. If it
  refuses, fix the spec. Use `dashboard validate x.ndjson` to check without importing.
- Every dashboard panel needs a `version`, or the dashboard imports fine but opens **empty**.
  `make_dashboard.py` sets it from the spec's `panel_version` (use `dashboard version`), and
  `dashboard import` fills any missing ones from the target dashboard.
- Read the import response: `success:false` means some objects weren't imported. Fix them and
  re-import. Use `--overwrite` only for your own objects or with the user's OK, and back up first.
- Report the dashboard title and id, what each panel shows, and the files to keep.

## Workflow F: agent configuration (agent.conf, FIM, SCA)

Read `references/agent-config.md`.
- **Edit a group's config**: `agentconf get G -o G.conf`, edit *that* file (add to it, don't rewrite
  it), then `agentconf check`, then `agentconf put G G.conf` (needs OK; it reaches every agent in the
  group, so give the count), then `agentconf status G`. `put` lints the file, backs up the current
  one, prints the diff, and refuses to drop existing lines unless `--allow-removals` is given.
- **FIM noise**: prefer a narrow `<ignore type="sregex">` in the group's syscheck over a level-0
  rule, and say what stops being monitored. **New sensitive paths**: `whodata="yes"` (needs auditd
  or the eBPF provider on Linux, so say so) or `realtime="yes"`, plus `report_changes="yes"` for text files.
- **Compliance**: `sca failing --group G` for the checks failing on the most agents (with
  remediation), and `sca scores --group G` per agent
  (output: `results[]` with `agent`, `id`, `status`, `policy`, `score`, `pass`, `fail`, `end_scan`,
  lowest score first, plus `skipped` for agents without results). Report coverage gaps (agents with no results).
- Mixed-OS groups: wrap OS-specific blocks in `<agent_config os="Linux">` / `os="Windows"`.

## Workflow G: Indexer monitors and retention

Read `references/monitors-and-retention.md`. Decide first whether this needs a monitor at all (§1):
- A per-host correlation within minutes is an analysisd rule (Workflow A).
- One notification per alert is the manager's `<integration>`.
- Monitors are for counts across agents, long windows, distinct values, and the absence of events.

**Monitors:**
1. `monitor channels` lists the notification channels. If there isn't one, ask the user for one.
2. Write the monitor JSON from a recipe in §5, then run `monitor check m.json` and fix every ERROR.
3. `monitor run m.json` is a dry run that sends nothing. Show the user the hit and bucket counts, the
   buckets that trigger, and the rendered message. Set the threshold from those numbers, and say how
   often it would have fired on current data.
4. `monitor put m.json` saves it (a change). `--overwrite` replaces an existing monitor and backs it up.
5. Prove it end to end: send a synthetic burst from TEST-NET IPs, then after one interval run
   `monitor alerts --monitor NAME`, and ask the user to confirm the message arrived.

Pitfalls:
- Bucket-level message templates get counts only from `ctx.results` with a `terms` aggregation.
  `agg_alert_content` and `composite` render empty.
- Query-level actions repeat on every run unless throttled.
- Doc-level monitors refuse `wazuh-alerts-*`.
- `monitor run` exits 2 when shards failed: the counts are low. That's usually a field mapped as
  text in some index.

**Retention (ISM):**
1. `ism show` gives the policies, then per index family the size, oldest age, how many indices are
   managed, and failed actions. Turn that into GB per day, and tell the user what the retention they
   ask for will cost in disk.
2. The retention period is the user's decision (compliance). Write the policy from §8, then run
   `ism check policy.json --id NAME`. Never use a `wazuh-*` pattern: it would delete
   `wazuh-states-*`, the inventory and vulnerability state.
3. `ism apply` saves the policy. Only indices created after that get it.
   - `--attach-existing` manages the existing indices too. It refuses, and lists them, when that
     would delete indices right away. Show the user that list and re-run with `--yes` only after
     their OK.
   - Updating a policy needs `--overwrite --update-managed`, or indices already on it keep the old
     version.
4. Run `ism show` again after a few ISM cycles: indices managed, nothing failed. Report the
   deletions.

## Workflow H: active response

Read `references/active-response.md`, and `references/host-protection.md` if the host runs fail2ban,
CrowdSec, firewalld or nftables. Active response changes production hosts on its own, and a bad
trigger locks out users, admins or the manager.
1. `ar list` and `ar check` show what is configured. A fresh install has no response blocks.
2. Design the response with the user. Trigger on exact rule ids or a full group name, and include
   the sibling rules: sshd brute force is 5712 for unknown users and 5763 for existing ones.
   - `rules_group` is a substring match.
   - `level` means ≥ N, and covers hundreds of rules.
   - Set a timeout well above the trigger rule's `ignore`.
   - Use `location local` (`all` runs on every agent).
   - Fill `<white_list>` first: the manager, jump hosts, scanners, monitoring, proxies.
3. Download the manager's `ossec.conf` (`get /manager/configuration -p raw=true -o ossec.conf`). Add a new
   `<ossec_config>` block at the end, then run `ar check new.conf --since 30d`. Show the user the impact
   preview: alerts and IPs it would have acted on, internal addresses, alerts without `srcip`.
4. Upload it (`put /manager/configuration`, octet-stream; the API refuses invalid files), validate,
   and restart (a change). Pilot it on one agent with `defined-agent` first.
5. Prove it on the pilot:
   - Send synthetic lines from a TEST-NET IP.
   - Check that the IP is in the host's firewall and in `ar history --srcip IP`.
   - Check that it's unblocked after the timeout.
6. Manual blocks: `ar run --agent ID --command firewall-drop --srcip IP` uses the configured timeout.
   - It refuses allowlisted IPs, and needs `--yes` for internal or permanent blocks.
   - The API can't unblock. Removing a block means running the script's `delete` on the host (§6).
7. Tell the user that agent restarts (including `agent.conf` pushes and upgrades) lift every active
   block.

## Workflow I: enrollment, duplicate agents and manager upgrades

Read `references/enrollment-and-upgrades.md`. An agent with a valid key falls back to enrolling
(port 1515) after about 50 s without remoted (1514). If its registered name differs from its hostname
and it has no `<agent_name>`, it becomes a new agent with a new ID.
1. Diagnose with read-only calls:
   - `enrollment log --since 24h`: authd decisions, bursts, and when authd and remoted started.
   - `enrollment duplicates`: entries that look like the same host.
   - `enrollment check`: which active agents would enroll under another name.
   Present any explanation of why it happened as a hypothesis until it has been reproduced.
2. Syntax: `<enrollment>` (with `<agent_name>`) goes inside `<client>`, in the **agent's own
   `ossec.conf`**. It is rejected in `agent.conf`. No `<enrollment>` block means enabled, and no
   `<agent_name>` means the OS hostname.
3. Recover (a change, per host):
   - Stop the agent.
   - Pipe the original line into it: `enrollment key-line --agent OLD_ID | ssh HOST 'sudo sh -c "cat > /var/ossec/etc/client.keys"'`.
     Never print a key.
   - Start the agent and check the old ID is active.
   - Only then delete the duplicate ID.
4. Prevent it: an explicit `<agent_name>` equal to the registered name, password enrollment, or
   enrollment disabled on registered agents (§5 has the trade-offs). Keep authd's
   `<force><key_mismatch>` at yes: with no, authd deletes agents and gives their names new IDs.
5. Before a manager upgrade or restart, follow §8: check, back up `client.keys`, keep the window
   between authd and remoted short, then check `enrollment log` afterwards.

## Workflow J: hardening, health and backup

Read `references/hardening-and-health.md`. Use it for "is our Wazuh secure?", before upgrades, and when
events or alerts are missing.
1. Run the read-only checks in §1. Ask about what the API can't show: firewall, default passwords, backups.
2. Missing events: follow §6 from the agent to the indexer. Compare two readings of each counter, and
   fix the flooding source before raising limits.
3. Before a major change or upgrade, ask whether a tested backup exists: the files **and** an indexer
   snapshot (§8).
4. Report by urgency, with the evidence for each finding and what you couldn't check. Every fix is a
   change: ask first.

## Workflow K: fail2ban, CrowdSec and Wazuh together

Read `references/host-protection.md`.
1. Find out which tool already blocks on each host, and which firewall is active.
2. Agree on **one owner per kind of block** and one allowlist copied to every tool. The default is that the
   local tool bans, and Wazuh collects, correlates and alerts.
3. Set up visibility before any new blocking: decoder and rules in `references/rules-decoders-4x.md` §7.
4. Pilot on one host, and check both the block and the unblock in the real firewall.

## When things fail

- `is for Wazuh 4.x only`: the manager is 5.x. Use `references/wazuh-5x.md`.
- `CERTIFICATE_VERIFY_FAILED`: the CA is wrong or the URL's host isn't in the certificate. Fix those; don't
  turn verification off yourself.
- `refusing to upload ... masked secrets`: the file came from stdout or from a user who can't read secrets.
  Download it again with `-o`.

- `authentication failed (HTTP 401)`: wrong credentials, or the user has no API RBAC permission.
- `no permissions for [cluster:admin/opendistro/alerting/...]` or `.../ism/...` (HTTP 403 from the
  indexer): the indexer user lacks a role, such as `alerting_read_access` or `alerting_full_access`,
  `notifications_read_access` or `notifications_full_access`, or `index_management_full_access`.
  Ask the admin to map one. Don't switch to other credentials yourself.
- More agents than before after a manager restart or upgrade, or agents registered under their
  hostnames: spurious re-enrollment. Go to Workflow I.
- `cannot reach`: wrong URL or port, a firewall, or the API is bound to localhost only (`api.yaml`
  `host`).
- HTTP 404 on an endpoint listed in the reference: older or newer version. Check `info` and tell the
  user instead of guessing a different endpoint.
- Rule matches in logtest but no alert shows up: the ruleset wasn't reloaded, the level is below
  `log_alert_level` (3), or the agent sends a different `location`/format than you tested with.
  Logtest should use the agent's real `location` (the log file path).
