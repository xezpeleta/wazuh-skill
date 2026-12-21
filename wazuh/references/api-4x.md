# Wazuh 4.x server API cheat-sheet

> Many of these endpoints were removed in 5.0. See `wazuh-5x.md` §7.

Base: `https://<manager>:55000`. JWT auth via `POST /security/user/authenticate` (basic auth). Tokens
last 900 s by default; `wazuh_api.py` caches and refreshes them for you.
Source: the official OpenAPI spec (`api/api/spec/spec.yaml` in wazuh/wazuh, v4.13). Older 4.x
releases may lack a few endpoints. When in doubt, `get /` shows `api_version`.

## Response envelope

```json
{"data": {"affected_items": [...], "total_affected_items": 3,
          "failed_items": [{"error": {"code": 1701, "message": "...", "remediation": "..."}, "id": ["005"]}],
          "total_failed_items": 1},
 "message": "Some agents were not restarted", "error": 2}
```
`error: 0` all ok · `1` all failed · `2` partial. Always read `failed_items`: a 200 response can
still hide failures. Errors outside items come back as `{title, detail, remediation, code}` with HTTP
400/401/403/404/406/413/429.

## Common query parameters (list endpoints)

`offset`, `limit` (default 500), `select=id,name,status` (fewer fields), `sort=-dateAdd`,
`search=text` (prefix with `-` to negate), `q=` (WQL filter), `distinct=true`,
`wait_for_complete=true` (for slow cluster-wide calls).

**WQL (`q`)**: `field=value`, `!=`, `<`, `>`, `~` (like); `;` = AND, `,` = OR, parentheses allowed.
Example: `q=status=disconnected;lastKeepAlive>7d`, `q=os.platform=ubuntu,os.platform=debian`.

## Agents

| Task | Call |
|---|---|
| List / filter | `GET /agents` · params `status=active\|disconnected\|never_connected\|pending`, `q`, `select`, `agents_list=001,002`, `group`, `older_than=7d`, `os.platform`, `version`, `name`, `ip`, `node_name` |
| Counts by status | `GET /agents/summary/status` |
| OS / version / group breakdown | `GET /agents/summary/os`, `GET /overview/agents` |
| Outdated agents | `GET /agents/outdated` |
| Agents without group | `GET /agents/no_group` |
| Agent config (live) | `GET /agents/{id}/config/{component}/{configuration}` e.g. `logcollector/localfile`, `syscheck/syscheck` |
| Restart | `PUT /agents/restart?agents_list=001,002` · `PUT /agents/{id}/restart` · `PUT /agents/group/{group}/restart` · `PUT /agents/node/{node}/restart` |
| Upgrade | `PUT /agents/upgrade?agents_list=...` (`upgrade_version`, `force`, `use_http`, `wpk_repo`) → poll `GET /agents/upgrade_result?agents_list=...` |
| Add (get key) | `POST /agents` `{"name": "web01", "ip": "any"}` → `GET /agents/{id}/key` (base64 of the agent's `client.keys` line: a secret, never print it; `enrollment key-line` pipes it) |
| Enrollment | Agent side, effective: `GET /agents/{id}/config/agent/client` (`enrollment`, `server[].max_retries`/`retry_interval`; active agents only) · authd, effective with defaults: `GET /manager/configuration/auth/auth` (`force.*`) · duplicates and authd decisions: `enrollment duplicates` / `enrollment log` |
| Delete | `DELETE /agents?agents_list=001,002&status=all&older_than=0s` (`status` is required: 400 without it; both `status` and `older_than` filter which listed agents really get removed; `older_than` defaults to 7d!) · add `purge=true` to also remove the key from client.keys |
| Syscollector inventory | `GET /syscollector/{id}/os\|hardware\|packages\|processes\|ports\|netaddr\|hotfixes` |
| FIM / SCA / rootcheck | `GET /syscheck/{id}` · `GET /sca/{id}` · `GET /sca/{id}/checks/{policy_id}` · `PUT /syscheck?agents_list=` (run scan) |
| Vulnerabilities | 4.8+: no API endpoint; state is in the indexer (`wazuh-states-vulnerabilities*`): use `wazuh_api.py vulns`, see `references/vulnerabilities.md`. Before 4.8: `GET /vulnerability/{id}` |
| Active response | `PUT /active-response?agents_list=001` body `{"command": "firewall-drop600", "arguments": [], "alert": {"data": {"srcip": "1.2.3.4"}}}`. The name is a configured response (command + timeout). `!firewall-drop` runs the script directly and is permanent. Use `ar run`, and see `references/active-response.md` §6 |

## Groups (centralized config)

| Task | Call |
|---|---|
| List | `GET /groups` |
| Create | `POST /groups` `{"group_id": "linux-web"}` |
| Delete | `DELETE /groups?groups_list=linux-web` |
| Members | `GET /groups/{group}/agents` |
| Assign | `PUT /agents/{id}/group/{group}` (`force_single_group=true` to make it the only group) · bulk: `PUT /agents/group?group_id=g&agents_list=001,002` |
| Unassign | `DELETE /agents/{id}/group/{group}` · bulk `DELETE /agents/group?group_id=g&agents_list=...` |
| Read agent.conf | `GET /groups/{group}/files/agent.conf?raw=true` (or `GET /groups/{group}/configuration` for parsed JSON) |
| Write agent.conf | `PUT /groups/{group}/configuration` with `Content-Type: application/xml`, body = whole `<agent_config>...</agent_config>` |
| Sync status | `GET /agents?q=group_config_status=not synced` |

Writing agent.conf replaces the whole file, so always download it first, edit, then upload.
Download: `wazuh_api.py agentconf get G -o agent.conf` (stdout is redacted).
Upload: `wazuh_api.py agentconf put G agent.conf`, which lints, backs up and shows the diff. Don't use a raw
`put /groups/G/configuration`: it skips all three.

## Manager / cluster

| Task | Call |
|---|---|
| Version, install path, type | `GET /` · `GET /manager/info` |
| Daemon status | `GET /manager/status` |
| Logs | `GET /manager/logs?level=error&limit=50&search=...` (`tag=wazuh-authd` etc.; `limit` max 500, page with `offset`; current `ossec.log` only) · `GET /manager/logs/summary` |
| ossec.conf (parsed / raw) | `GET /manager/configuration?section=ruleset` · `GET /manager/configuration?raw=true` (add `-o FILE` to edit it: stdout is redacted) |
| Replace ossec.conf | `PUT /manager/configuration` (octet-stream, whole file: download first, back up) |
| **Validate config** | `GET /manager/configuration/validation` (always run before a restart) |
| Restart | `PUT /manager/restart` |
| Hot-reload ruleset (recent 4.x) | `PUT /manager/analysisd/reload` · cluster: `PUT /cluster/analysisd/reload` (404 on older versions → restart instead) |
| Stats | `GET /manager/stats` · `/manager/stats/hourly` · `/manager/daemons/stats?daemons_list=wazuh-analysisd` |
| Update check | `GET /manager/version/check` |
| Cluster | `GET /cluster/status` · `/cluster/nodes` · `/cluster/healthcheck` · `GET /cluster/configuration/validation` · `PUT /cluster/restart` |

In a cluster, upload rules/decoders/lists and edit groups **on the master** (it syncs to workers),
then validate and restart the whole cluster with `PUT /cluster/restart`, not only the master.

## Ruleset

| Task | Call |
|---|---|
| Find rules | `GET /rules?rule_ids=5710,5712` · `search=sshd` · `group=authentication_failed` · `level=10-15` · `filename=0095-sshd_rules.xml` · `mitre=T1110` |
| Rule files | `GET /rules/files?relative_dirname=etc/rules` |
| Download file | `GET /rules/files/{file}?raw=true` (use `relative_dirname` if names clash) |
| Upload file | `PUT /rules/files/{file}?overwrite=true` octet-stream |
| Delete file | `DELETE /rules/files/{file}` |
| Decoders | same under `/decoders`, plus `GET /decoders?decoder_names=sshd`, `GET /decoders/parents` |
| CDB lists | `/lists`, `/lists/files/{file}` (same verbs; a new list also needs a `<list>` entry in ossec.conf) |
| Logtest | `PUT /logtest` `{"event": "...", "log_format": "syslog", "location": "/var/log/auth.log", "token": "<optional>"}` · end session `DELETE /logtest/sessions/{token}` |

Logtest notes: each session loads the ruleset from disk when it is created, so uploaded files are
testable straight away without a restart. Reusing the `token` keeps state between events, which you
need to test `frequency` rules. `log_format` values: `syslog`, `json`, `eventchannel`, `audit`,
`snort-full`, `squid`, `iis`, `mysql_log`, `postgresql_log`, `nmapg`, `djb-multilog`, `multi-line`,
`command`, `full_command`.

## Alerts

The server API doesn't serve alerts; they live in the Indexer (`wazuh-alerts-4.x-*`). Use
`wazuh_api.py indexer POST /wazuh-alerts-*/_search --data '{...}'`, for example:

```json
{"size": 20, "sort": [{"timestamp": "desc"}],
 "query": {"bool": {"filter": [
   {"term": {"rule.id": "100112"}},
   {"range": {"timestamp": {"gte": "now-24h"}}}]}}}
```
Useful fields: `rule.id`, `rule.level`, `rule.groups`, `agent.name`, `agent.id`, `data.srcip`,
`decoder.name`, `full_log`, `location`.

## RBAC / security (sensitive: confirm with the user first)

`GET /security/users`, `/security/roles`, `/security/policies`, `/security/rules`;
`PUT /security/config` `{"auth_token_exp_timeout": 3600}` (revokes all existing tokens).
