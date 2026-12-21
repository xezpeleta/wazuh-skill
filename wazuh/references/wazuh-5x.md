# Wazuh 5.x: what changes and how to work with it

> **Status (16 Dec 2026):** `v5.0.0` was released on 15 Dec 2026. Details below come from the official
> 5.0 docs, the API specs and the migration guides in `wazuh/wazuh/docs/guide/migration/`. The decoder
> and rule formats (§4, §5) were written against the release candidates. **Nothing here has been tested
> on a 5.x stack.** Doubtful points are marked **[unverified]**. The installed
> version always wins: when something here doesn't match the server's answer, believe the server
> and tell the user.

## Contents
1. Architecture in one paragraph
2. Detecting 5.x and connecting
3. Custom content workflow (Content Manager API)
4. Decoder format (Engine YAML)
5. Rule format (Sigma YAML + Wazuh extensions)
6. Migrating 4.x XML → 5.x
7. Manager API differences and paths
8. Active response

---

## 1. Architecture

The **Engine** (`wazuh-manager-analysisd`) decodes raw logs, normalizes them to the Wazuh Common Schema
(WCS, ECS-like: `source.ip`, `user.name`, `event.action`, `process.name`...), and indexes them into
`wazuh-events-v5-<category>-*`. The Engine has **no rules**. Detection runs **in the Indexer**:
Sigma-style YAML rules are evaluated by detectors (a fork of OpenSearch Security Analytics), and
matches become **findings** in `wazuh-findings-v5-<category>-*` (not "alerts" in `wazuh-alerts-4.x-*`).

Content is packaged as **integrations**: decoders + rules + KVDBs + one `category` (security,
system-activity, cloud-services, applications, network-activity, access-management, other,
unclassified). Content lives in **spaces**: *Standard* (Wazuh-provided, read-only), *Draft* (editable,
not evaluated), *Test* (loaded for logtest), *Custom* (live). Promotion path: Draft → Test → Custom.

## 2. Detecting 5.x and connecting

- `wazuh_api.py info` → `major_version: 5`. Also, `/var/ossec` no longer exists. The config lives in
  `/etc/wazuh-manager/` and the install root is `/var/wazuh-manager`. (Agents still use `/var/ossec`.)
- The manager API still listens on 55000 by default, on the **master node only**.
- `wazuh_api.py` commands for 4.x (`upload`, `download`, `audit`, `logtest`, `sca`, `ar`, `enrollment`)
  stop with an explanation on 5.x. `info`, `get`, `indexer` and `agentconf` still apply.
- Custom rules/decoders go through the **Indexer** (`WAZUH_INDEXER_URL`, usually `:9200`, basic auth).
  Use `wazuh_api.py indexer ...`.
- Credentials generated at install: `/etc/wazuh-indexer/export/credentials.env`
  (`WAZUH_INDEXER_ADMIN_PASSWORD`), `/etc/wazuh-manager/export/credentials.env`
  (`WAZUH_MANAGER_API_PASSWORD`). Both are root-only. Ask the user to export them; don't read them yourself.

## 3. Custom content workflow

All endpoints live under `/_plugins/_content_manager/`. They take **JSON** bodies. Keep the content
as YAML files (easier to review), and convert each one when you send it. Every command you give must
point at a file that actually exists, or convert it inline:
`python3 -c 'import sys,json,yaml;print(json.dumps({"integration":"<uuid>","resource":yaml.safe_load(open(sys.argv[1]))}))' rule.yaml > rule.json`
(needs PyYAML, which isn't always installed. If it's missing, produce the `.json` files yourself as well).

1. **Create an integration** in Draft (its `metadata.title` must be unique in Draft; a duplicate gets 409).
   Note the returned UUID.
2. **Create decoders**: `POST /_plugins/_content_manager/decoders`. The Engine validates them on
   creation, so read the error message if it refuses.
   **The space needs a root decoder**, the entry point every event goes through. Draft, Test and Custom start
   without one, and without the standard decoders, so a parent such as `decoder/syslog/0` exists only if you
   create it in the same space. Look at the draft policy first (`wazuh_api.py indexer GET
   '/wazuh-threatintel-policies/_search?size=10'`, the document whose space is `draft`). If it already has a root decoder, keep it and
   hang yours below it. If not, create one (§4) and set it:
   `PUT /_plugins/_content_manager/policy/draft` with `{"resource": {"root_decoder": "<decoder-uuid>",
   "metadata": {"title", "author", "description", "documentation", "references": []}, "enabled": true,
   "index_unclassified_events": false, "index_discarded_events": false}}`. All those fields are required except
   `title` and `root_decoder`; keep the current values when the policy already has them. The docs only say
   "identifier" for `root_decoder`: that it takes the UUID is **[unverified]**.
3. **Create rules**: `POST /_plugins/_content_manager/rules` with body
   `{"integration": "<uuid>", "resource": { ...rule YAML as JSON... }}` → `{"message": "<rule-uuid>", "status": 201}`.
   Creation fails on any field in `detection` that isn't a known WCS field.
4. **Promote to Test**: preview with `GET /_plugins/_content_manager/promote?space=draft`, show the user
   the changes, then `POST /_plugins/_content_manager/promote` with `{"space": "draft", "changes": {...}}`,
   using the `changes` from the preview. `space` is the **source**. A promotion also removes from the
   target whatever is no longer in the source. The Engine builds the whole policy only here, so mistakes in
   the draft surface now: `Missing root decoder` means step 2's policy update is missing, and `The root decoder
   ... is disabled` or `is not part of its enabled content` means its integration or decoder isn't enabled.
5. **Logtest**:
   ```bash
   wazuh_api.py indexer POST /_plugins/_content_manager/logtest --data '{
     "integration": "<uuid>", "space": "test", "queue": 1,
     "location": "/var/log/auth.log", "trace_level": "ASSET_ONLY",
     "event": "Dec 10 10:00:00 host sshd[123]: Failed password for root from 1.2.3.4 port 22 ssh2"}'
   ```
   Read `message.normalization.output` (decoded WCS fields) and `message.normalization.error.message`.
   Detection results appear under `message.detection.matches` / `rules_matched`. Without
   `integration`, only decoding runs. `.../logtest/normalization` and `.../logtest/detection` run each
   half separately.
   `trace_level`: `NONE`, `ASSET_ONLY`, `ALL`. Use `ALL` when a decoder silently doesn't match.
   A standard integration has to be *enabled* to decode anything, and most ship disabled.
6. **Promote to Custom** (`"space": "test"`). Decoders become active.
7. **Create a detector** that includes the rules. **A rule produces no findings until a detector in the
   custom space runs it**, and promotion doesn't create one. In the dashboard: *Ruleset management >
   Detectors*. Then prove it with a real event.

**Silencing a standard rule:** standard content is read-only. Stop its standard detector and right away
create a custom one with the same index and integration, leaving out that rule. Events indexed while
no detector runs are never evaluated.

The 4.x manager `/logtest`, `/rules`, `/decoders` and `/lists` endpoints were removed.
The dashboard also has a UI for this.

## 4. Decoder format (Engine YAML)

The root decoder of the space, with no `parents`. It reads the raw line and leaves the rest in `message`:

```yaml
name: decoder/custom-syslog/0
enabled: true
metadata:
  title: Custom syslog header
  description: Root decoder. Parses the syslog header.
  author: Security Team
parse|event.original:
  - "<event.start/SYSLOG> <_hostname/fqdn> <process.name>[<process.pid>]: <message>"
  - "<event.start/SYSLOG> <_hostname/fqdn> <process.name>: <message>"
normalize:
  - map:
      - "@timestamp": now()
      - event.kind: event
      - observer.hostname: $_hostname
```

It is built from the docs' syntax and **[unverified]**: logtest it with real lines. Events it doesn't match
never reach the decoders below it, so add an expression for each header format in use.

A decoder below it:

```yaml
name: decoder/acme-vpn-auth/0          # always decoder/<name>/0; no `id`: the API assigns it
enabled: true
parents:
  - decoder/custom-syslog/0            # must exist in this space; omit → integration default_parent, else the root decoder
metadata:
  title: Acme VPN authentication
  description: Extracts login results from acme-vpn syslog messages.
  author: Security Team
  date: 2026-12-11
check: $process.name == 'acme-vpn'     # or list form:  check: [ {process.name: acme-vpn} ]
parse|message:                          # logpar expressions, first that matches wins; ONE parse| per block
  - "auth <_result> user=<user.name> src=<source.ip>(? port <source.port>)"
normalize:
  - check: $_result == 'failed'
    map:
      - event.action: authentication-failure
      - event.outcome: failure
      - event.category: array_append(authentication)
  - check: $_result == 'ok'
    map:
      - event.action: authentication-success
      - event.outcome: success
```

logpar cheatsheet (this is **not** regex, and the expression must match the *whole* field):
- `<source.ip>`: the schema field and its type parser. `<event.start/RFC3339>` passes args to the type parser.
- `<_tmp>` / `<_tmp/long>`: temporary variables (underscore prefix), dropped after decoding.
- `<?field>`: optional field. `(? literal <field>)`: optional segment.
- `<~>`: skip up to the next literal or the end. End an expression with `<~>` when you don't need the rest.
- No offsets (`after_parent` etc.). Write the skipped text as literals instead.
- Structured parsers: `kv`, `csv`, `dsv`, `xml`, `json` (via `parse_json`).
- Helpers: `array_append`, `starts_with`, `contains`, `regex_match` (in check, RE2), `regex_extract` (in map, RE2).
- Each `normalize` block runs check → parse → map. A failed block is skipped, not fatal.

## 5. Rule format (Sigma YAML + Wazuh extensions)

```yaml
enabled: true
status: experimental            # stable | experimental | test | deprecated | unsupported
level: high                     # informational | low | medium | high | critical
metadata:
  title: "Acme VPN: authentication failure"
  description: Detects failed logins on the Acme VPN concentrator.
  author: Security Team
  date: "2026-12-11"
  references: []
logsource:
  product: "Acme VPN"           # MUST equal the integration's metadata.title
  service: vpn
detection:
  selection:
    event.action: authentication-failure
    source.ip|cidr: "0.0.0.0/0"
  filter_scanner:
    source.ip: "198.51.100.25"
  condition: selection and not filter_scanner
mitre:
  tactic:    {id: ["TA0006"], name: ["Credential Access"]}
  technique: {id: ["T1110"],  name: ["Brute Force"]}
compliance:
  pci_dss: ["10.2.4", "10.2.5"]
tags: ["attack.credential-access", "attack.t1110"]
falsepositives: ["Users mistyping their password"]
```

- Detection modifiers: `|contains`, `|startswith`, `|endswith`, `|re` (no `|re|i` flags; use
  character classes), `|cidr`, `|exists`, `|all`, `|base64`, `|base64offset|contains`, `|windash`,
  `|lt|lte|gt|gte`. Lists mean OR, `"*"` means the field exists. Matching is case-sensitive.
- Conditions: `and`, `or`, `not`, parentheses, `1 of selection_*`, `all of selection_*`.
- `event.original` is not searchable. Only the first 10,922 chars of `message` are matched.
- `{{ field }}` placeholders work in `title`, `tags`, `mitre`, `compliance`, but never in `detection`. In a
  `title` they create a different title per value, so keep titles fixed, and group or match findings by
  `wazuh.rule.id`.
- **Not supported** in rules: `if_sid`/`if_group` chains, `frequency`/`timeframe`, `same_*`/`different_*`,
  CDB lists (→ KVDB lookups in decoders), `time`/`weekday`, `noalert` (→ `enabled: false`), `overwrite`.
- **Thresholds / brute force**: use an Indexer *Alerting* bucket-level monitor over
  `wazuh-findings-v5-*` (`POST /_plugins/_alerting/monitors`), aggregated by e.g. `wazuh.agent.name` +
  `source.ip`, that triggers at N findings in a time window. `references/monitors-and-retention.md`
  covers monitors as tested on 4.14 (OpenSearch 2.19). On 5.x, use `--time-field @timestamp` with
  `monitor check`, and **[unverified]** field names from the findings index (check them with
  `_field_caps`).

## 6. Migrating 4.x XML → 5.x

**For a whole deployment, use the official tool**, `wazuh-migrate.sh`
(<https://documentation.wazuh.com/current/migration-guide/index.html>). It starts from any 4.14 version:
upgrade older ones to 4.14 first.
- `export` runs on the 4.14 manager, `import` on the new 5.0 one. **The export stops the 4.x manager and
  Filebeat**, and events produced meanwhile are lost. It's the user's decision, with a maintenance window
  and a tested backup.
- It carries agents, groups, users, settings, dashboards, alerts and archives, and **converts custom
  rules, decoders and CDB lists**.
- Read `/root/wazuh-migrate/import/report.md` and `reports/ruleset-report.md`. Rules it couldn't convert
  have steps in `reports/recipes/rule-<ID>.md`. **A `frequency` rule raises nothing until you create the
  Alerting monitor its recipe names.**
- **Not converted, per the docs:** custom rules that build on a 4.x default rule with `if_sid` (and probably
  their children), active responses (§8), email alerts and reports, integrations, syslog input and output, and
  modules that ran on the manager (`command`, `aws-s3`, `docker-listener`), which now run only on agents.
  Count these before estimating the work: they can be a large share of a tuned ruleset.
- **Server OS:** Ubuntu 24.04/26.04, RHEL 9/10 or Amazon Linux 2023. Debian isn't listed, so a 4.14 server on
  Debian needs a new host. All-in-one sizing: 4 vCPU/8 GB up to 25 agents, 8 vCPU/16 GB for 26–50.
- Prefer new hosts: 4.x stays intact for rolling back. Rolling back is simple only while the agents
  are still on 4.x.
- Verify the tool's checksum, and treat the export file as a secret: it holds the agent keys.

**For a few rules, or to review the tool's output**, translate each rule's *intent* by hand:

| 4.x | 5.x |
|---|---|
| `<decoder>` + `<regex>/<order>` | YAML decoder with `parse|message` logpar |
| `<prematch>` / `<program_name>` | `check:` (`$process.name == 'x'`) or a leading literal in `parse|` |
| `srcip`, `dstip`, `user`/`srcuser`, `action`, `status`, `id`, `url`, `program_name`, `hostname` | `source.ip`, `destination.ip`, `user.name`, `event.action`, `event.outcome`, `event.code`, `url.original`, `process.name`, `observer.hostname` |
| level 0 / 1–3 / 4–6 / 7–9 / 10–13 / 14–16 | disabled / informational / low / medium / high / critical (migration heuristic) |
| `if_sid` parent chain | flatten: copy the parent's conditions into this rule's `detection` |
| `frequency`/`timeframe` | Alerting monitor on findings |
| CDB `<list>` | KVDB lookup in the decoder |
| `<group>` compliance tags (`pci_dss_10.2.4`) | `compliance: {pci_dss: ["10.2.4"]}`; `gpg13` has no equivalent |
| `<mitre><id>` | `mitre.technique.id` (+ names) |

Workflow: pull the 4.x files (`wazuh_api.py download rule local_rules.xml`), list each rule's
dependencies, write the decoders first, logtest them to learn the real WCS field paths, then write the
rules against those paths.

## 7. Manager API & paths (5.x)

From the 5.0.0 API spec:

| 4.x | 5.0.0 |
|---|---|
| `/manager/info`, `/status`, `/logs`, `/configuration` | `/cluster/{node_id}/...`; validation is `/cluster/configuration/validation` |
| `PUT /manager/restart` | `PUT /cluster/restart`, or `/cluster/reload` |
| `/manager/daemons/stats` | `/cluster/{node_id}/daemons/stats?daemons_list=wazuh-manager-analysisd` |
| `/rules`, `/decoders`, `/lists`, `/logtest` | Removed: Content Manager API (§3) |
| `/syscheck`, `/sca`, `/syscollector`, `/rootcheck` | Removed: state is in the indexer (`wazuh-states-*`) |
| `PUT /active-response` | Removed, with no replacement (§8) |
| `/agents`, `/groups`, `/security`, `/mitre` | Kept. `GET /agents` no longer has `node_name` (HTTP 400 if used) |

- New: `POST|GET|DELETE /agents/enrollment-tokens`, `PUT /agents/scan/vulnerability` (queues a scan for 5.0
  agents; results are in the `wazuh-states-vulnerabilities` index, see `references/vulnerabilities.md`).
- Every installation is a cluster node. Use `GET /cluster/nodes` for the node id.
- 5.x agents use HTTPS on **1517** for everything, and enroll with a token. 4.x agents can still connect
  on 1514 and 1515; close those once every agent is upgraded.
- The manager no longer monitors its own host as agent 000: install an agent on it.
- Reading the cluster key or enrollment password in clear needs `cluster:read_secrets`.
- Paths: `/etc/wazuh-manager/` (`local.env`, `export/credentials.env`, `certs/`). Clustering is on by default.

## 8. Active response

The 4.x `<command>` and `<active-response>` blocks have no equivalent, and leaving one in the **manager's**
config stops it from starting. A response is now two objects, both created in the dashboard with no restart:

1. **The response** (*Explore > Active Responses*): executable, location (`local`, `defined-agent`, `all`),
   and stateful (undone after a timeout, 180 s by default) or stateless.
2. **The trigger** (*Explore > Alerting*): a monitor of type **Active Response** on a
   `wazuh-findings-v5-*` index, running every 60 s or less.

- Match on `wazuh.rule.id`, now a UUID. Titles often contain event data, such as the user name.
- **Each finding is evaluated alone**, so "block after N failures" isn't a direct translation. Blocking on
  a single failed login would lock out people who mistype: don't migrate 5712/5763 responses that way.
  Consider fail2ban or CrowdSec for it (`host-protection.md`).
- `block-ip` replaces `firewall-drop`, `firewalld-drop`, `host-deny`, `route-null` and `netsh`. On Linux it
  tries firewalld, iptables, `/etc/hosts.deny`, then a null route.
- The allowlist moves to each **agent's** `ossec.conf`: `<active-response><allowlist>`, one IP or CIDR per
  tag. Set it up **before** enabling a response: the manager's `<white_list>` is gone.
  `<repeated_offenders>` stays in the same block.
- Custom scripts must be rewritten: `enable`/`disable` instead of `add`/`delete`, and event fields such as
  `source.ip` at the top level.
- 4.x agents never receive responses from a 5.x manager.
- `wazuh-active-responses` records what was **requested**. Only the agent's `active-responses.log` shows
  what ran.
