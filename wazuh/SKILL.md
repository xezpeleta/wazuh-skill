---
name: wazuh
description: Operate a Wazuh SIEM/XDR deployment and write detection content for it. Use for agents (status, restart, upgrade, groups, removal, enrollment, duplicates), manager/cluster health, logs and config, agent.conf (FIM, whodata, log collection), SCA/CIS results, host vulnerabilities (CVEs per agent, package or severity, patch priorities), custom rules and decoders (4.x XML, 5.x YAML/Sigma) with logtest, alert investigation, noise tuning, dashboards, active response and IP blocking, fail2ban or CrowdSec alongside Wazuh, indexer monitors and notifications (Slack, Teams, email, webhook), retention (ISM, full disk), hardening Wazuh itself (CVEs, exposed ports, passwords, backups), lost or dropped events, and 4.x to 5.x migration. Use it whenever the user mentions Wazuh, OSSEC, ossec.conf, local_rules.xml, wazuh-logtest, wazuh-alerts, the Wazuh dashboard, rule IDs in the 100000 range, or wants a SIEM rule/decoder for a log line, even without saying "Wazuh skill".
license: MIT
---

# Wazuh

This skill covers eleven jobs:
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
11. **Vulnerabilities of monitored hosts**: CVEs per agent, package and severity, and what to patch first.

Everything goes through `scripts/wazuh_api.py` (Python stdlib only), so login, token refresh, TLS,
backups and error handling are handled the same way every time. Run it with `-h`, or `<cmd> -h`,
to see all options. Paths below are relative to this skill's directory.

## Step 0: Connecting and identifying the version

The script reads `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD` (plus
`WAZUH_INDEXER_URL/USER/PASSWORD` for alerts and 5.x content, `WAZUH_DASHBOARD_URL` for
dashboards, and `WAZUH_CA_CERT` or `WAZUH_VERIFY_SSL` for TLS). Missing
variables are read from `$WAZUH_ENV_FILE`, `./.wazuh.env` or `~/.config/wazuh-skill/env`. Each shell
command may run in a fresh shell, so an env file is the dependable option. When the user names an env file,
set `WAZUH_ENV_FILE` to its absolute path in **every** command: without it, the default file is used, which may
be another deployment. If nothing is configured,
ask the user to create `~/.config/wazuh-skill/env` (mode 600) with those keys. **Don't ask them to
paste the password into the chat, and never print it, write it into the conversation or put it on a
command line.**

Then run:

```bash
python3 scripts/wazuh_api.py info
```

`info` only proves the server API. The indexer (alerts, vulns, monitors, retention) and the dashboard are
reached separately, and one can be down while the others work. Before the first indexer or dashboard
command, or when one fails to connect, run `doctor`: one line per component (OK, UNREACHABLE, AUTH FAILED,
NOT CONFIGURED) with the fix and what each missing variable unlocks. Diagnose and tell the user; don't
start tunnels or change their env file yourself.

Check that `api_url` is the deployment the user means. `major_version` decides which reference to use:
- **4.x**: XML ruleset under `/var/ossec`, API on :55000, logtest on the manager. Read
  `references/rules-decoders-4x.md` for content work and `references/api-4x.md` for endpoints.
- **5.x**: the Engine has YAML decoders, rules are Sigma YAML evaluated in the Indexer, and content is
  managed with the Indexer Content Manager API. Read `references/wazuh-5x.md`. Workflows A and C to K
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

- **Read-only calls** (GET, logtest, `info`, `doctor`, `download`, `audit`, `alerts`, `dashboard find/export`,
  indexer `_search`, `vulns`, `monitor channels/list/check/run/get/alerts`, `ism show/check`, `ar list/check/history`,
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
Alerts aren't redacted: command lines in them (`data.command` in sudo rule 5402, Docker exec events) can contain
passwords. Aggregate by rule or user before listing commands, and if one shows up, tell the user to change it.

## Workflow A: writing a rule or decoder (4.x)

Syntax, engine behaviour and recipes: `references/rules-decoders-4x.md`.

1. **Get real samples**: 2–5 raw lines exactly as they reach the manager, plus the condition to detect. If
   there are none, write a realistic one and label it as an assumption.
2. **See what Wazuh already does with them**: `logtest --event '<line>' --location /var/log/x.log`
   (`--log-format json` etc. if needed). Often a stock decoder works and you only need a child rule with
   `<if_sid>`. Test **every line shape**. If another app's custom decoder claims one, report the
   collision: its rules and active responses will fire on this source.
   **If no decoder or the wrong one matches, find out what the decoders see before writing any regex**:
   check `predecoder`, then use the marker probe (§7).
3. **Write the XML** in a dedicated file (`acme_rules.xml`, `acme_decoders.xml`), with free IDs in
   100000–120000 (`get /rules -p rule_ids=100100-100199`): a level-0 grouping rule on `decoded_as`, child
   rules per condition, correlation (it can miss fast bursts, §4), `$(field)` descriptions, MITRE IDs and compliance groups.
4. **Check offline**: `python3 scripts/check_ruleset.py acme_decoders.xml acme_rules.xml`, both files
   **together**. Fix every ERROR, read every WARN, and confirm the "external references" with the API.
   Read files written through the shell back first: heredocs and `sed` can eat `\`.
5. **Estimate the volume**: before deploying, count how often the condition already occurs
   (`alerts top` or `alerts histogram` on the parent rule and conditions, over 7d) and tell the user the
   expected alerts per day. If it's noise, narrow it or lower the level. Events that produce no alert
   today can only be counted in the archives, if they're indexed. Otherwise say the volume is unknown.
6. **Upload** (needs confirmation): decoders first, then rules (`upload decoder F`, `upload rule F`;
   `--overwrite` to replace). Renaming or removing a decoder in use needs a specific order (§8).
   The remote file is named after the **local basename** unless you pass `--name`, so to replace a file use
   `--name local_rules.xml --overwrite`.
7. **Test on the engine**: `logtest` again, including events that must *not* alert. No restart is needed
   for this. For frequency rules, send N events in one call with `--events-file`.
8. **Activate** (needs confirmation): validate, restart, and check the logs (see Change discipline).
9. **Prove it fires end to end.** Logtest doesn't show that the agent collects the file or sends that
   format. After the restart, append one clearly synthetic line to the log **on the agent** (TEST-NET IP
   `192.0.2.x`, `198.51.100.x` or `203.0.113.x`, obvious test user), then wait for it:
   `alerts wait --since 15m --where rule.id=100841 --where data.srcip=192.0.2.77`. Level-0 rules produce no
   alert. Writing to the agent's log is outside the API: ask the user, or use their usual access.
10. **Report**: files and rule IDs, what each detects and its level, expected volume, logtest evidence per
    sample, the end-to-end result, and how to find the alerts.

Without manager access, finish after step 4, then deliver the files, the checker output, and the exact
commands for the remaining steps. Give the restart as the main command, not the newer reload endpoint.

**Audit what is deployed:** `audit` downloads all custom decoders and rules, lints them together and finds
references to missing rules or decoders, which make a rule dead with no error. It only reads. Run it
before ruleset work and after other people's changes. Report each ERROR with the rule it kills.

**Debugging:** change **one** thing per experiment (§7), and label anything an experiment didn't separate
as a hypothesis. Wrong "engine quirks" written down as facts mislead later sessions.

**False positives:** prefer a level-0 child rule (`<if_sid>N</if_sid>` + narrow condition) over
`overwrite="yes"`. It survives upgrades and leaves the original logic intact.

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
- Keep only the fields the user needs (`select=`), and summarize large lists by status, version or OS. Offer
  a CSV for the full list.
- Exit code 1 is a request error, or problems found by a check command. 2 means a partial failure: report which items failed and why (`failed_items[].error.message`).
- **Agent deletion** needs `agents_list` **and `status`**. `older_than` defaults to **7d**, measured from the
  last keep-alive, or from the **registration date for never_connected agents**. "Disconnected for more
  than 30 days" is `status=disconnected&older_than=30d`; `status=all` would also delete long-registered
  never_connected agents. Agents filtered out come back as code 1731: report them, don't retry.
- Before a manager restart or upgrade, run `enrollment check` (Workflow I).
- Restarts only reach **active** agents. Disconnected ones fail with code 1707: list them separately.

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
- **Find / back up / move**: `dashboard find`, `dashboard export --id dashboard:<id> -o x.ndjson`, then
  `dashboard import` on the target.
- **Build**: get the index-pattern id (`dashboard find --type index-pattern`) and check that each field has
  data (`alerts top <field> --since 7d`). Write a spec, run `scripts/make_dashboard.py spec.json -o x.ndjson`,
  and import it. Creating a new dashboard the user asked for needs no further confirmation. Keep the spec
  next to the NDJSON.
- If the import refuses, fix the spec. `success:false` in the response means some objects weren't imported.
- Use `--overwrite` only for your own objects or with the user's OK, and back up first.
- Report the title and id, what each panel shows, and the files to keep.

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

Read `references/monitors-and-retention.md`. First decide whether this needs a monitor (§1): a per-host
correlation within minutes is a rule (Workflow A), and one notification per alert is the manager's
`<integration>`. Monitors are for counts across agents, long windows, distinct values and absent events.

**Monitors:** `monitor channels` → write the JSON from a recipe (§5) → `monitor check` → `monitor run` (a dry
run that sends nothing) → `monitor put` (a change) → prove it with a synthetic burst and `monitor alerts`.
- Set the threshold from the dry run. Show the user the counts, what triggers, the rendered message, and
  how often it would have fired.
- `monitor run` exits 2 when shards failed: the counts are too low.

**Retention (ISM):** `ism show` → policy from §8 → `ism check policy.json --id NAME` → `ism apply` (a change) →
`ism show` again after a few cycles.
- The retention period is the user's decision (compliance). Tell them what it costs in disk.
- Never use a `wazuh-*` pattern: it would delete `wazuh-states-*`, the inventory and vulnerability state.
- A policy only applies to new indices. `--attach-existing` refuses, with a list, when it would delete
  indices right away. Show the user that list, and use `--yes` only after their OK.
- Updating a policy needs `--overwrite --update-managed`, or managed indices keep the old version.

## Workflow H: active response

Read `references/active-response.md`, and `references/host-protection.md` if the host runs fail2ban,
CrowdSec, firewalld or nftables. Active response changes production hosts on its own, and a bad
trigger locks out users, admins or the manager.
1. `ar list` and `ar check` show what is configured. A fresh install has no response blocks.
2. Design it with the user. Fill `<white_list>` first: the manager, jump hosts, scanners, monitoring, proxies.
   Trigger on exact rule ids, including siblings (sshd brute force is 5712 **and** 5763). `rules_group` is a
   substring match, and `level` means ≥ N. Use `location local`, and a timeout well above the rule's `ignore`.
3. Download `ossec.conf` (`get /manager/configuration -p raw=true -o ossec.conf`), add a new
   `<ossec_config>` block at the end, and run `ar check ossec.conf --since 30d`. Show the user the impact
   preview: alerts and IPs it would have acted on, and internal addresses.
4. Upload, validate and restart (a change). Pilot on one agent with `defined-agent` first.
5. Prove it on the pilot with a TEST-NET IP: check the host's firewall for the block, `ar history --srcip IP`,
   and the unblock after the timeout.
6. Manual blocks: `ar run --agent ID --command firewall-drop --srcip IP`. The API can't unblock (§6).
7. Tell the user that agent restarts, including `agent.conf` pushes and upgrades, lift every active block.

## Workflow I: enrollment, duplicate agents and manager upgrades

Read `references/enrollment-and-upgrades.md`. An agent with a valid key enrolls again after about 50 s
without remoted (1514). If its registered name differs from its hostname and it has no `<agent_name>`, it
becomes a new agent with a new ID.
1. Diagnose (read-only): `enrollment log --since 24h`, `enrollment duplicates`, `enrollment check`. Present any
   explanation of why it happened as a hypothesis until it has been reproduced.
2. Recover (a change, per host, §7): stop the agent, pipe the original key line into its `client.keys` with
   `enrollment key-line`, start it, and check the old ID is active. **Only then** delete the duplicate.
   Never print a key.
3. Prevent it (§5). `<agent_name>` goes in the **agent's own `ossec.conf`**, not `agent.conf`. Keep authd's
   `<force><key_mismatch>` at yes.
4. Before a manager upgrade or restart, follow §8.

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

## Workflow L: host vulnerabilities

Read `references/vulnerabilities.md`. From 4.8 the state is in the indexer (`wazuh-states-vulnerabilities*`),
not the server API. It holds what is vulnerable **now**; the alerts hold what changed.
1. `vulns summary` (add `--group` or `--agent` to narrow it). Report records, distinct CVEs and hosts
   together, by severity, with unscored ones (`-`) apart. Name the worst hosts and the packages whose
   upgrade closes the most critical/high records.
2. Drill down: `vulns list --agent X`, `vulns list --cve CVE-...`, `vulns top package.name --severity critical`.
3. Always state coverage: agents with no results (inventory missing, OS unsupported), results from
   disconnected agents (stale), and that the manager itself isn't scanned by default. An empty index or
   a missing host: run the checks in §5 before calling anything clean.
4. A version match is not proof. For a CVE that drives a decision, check `vulnerability.scanner.condition`
   against the vendor advisory (backports, kernels), and don't invent exploit status.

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
- `cannot reach` (any component): the error names the variable behind the URL and the likely cause. A
  `localhost`/`127.0.0.1` URL that refuses usually means an SSH port-forward to a service bound to
  loopback on the manager is down: ask the user to start it, or to point the variable at a reachable
  address. Otherwise: wrong host or port, a firewall, or the service's binding (API: `host` in `api.yaml`;
  indexer: `network.host` in `opensearch.yml`). `doctor` checks all three components at once.
- HTTP 404 on an endpoint listed in the reference: older or newer version. Check `info` and tell the
  user instead of guessing a different endpoint.
- Rule matches in logtest but no alert shows up: the ruleset wasn't reloaded, the level is below
  `log_alert_level` (3), or the agent sends a different `location`/format than you tested with.
  Logtest should use the agent's real `location` (the log file path).
