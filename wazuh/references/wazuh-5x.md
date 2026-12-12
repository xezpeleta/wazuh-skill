# Wazuh 5.x: what changes and how to work with it

> **Status (written Dec 2026):** the latest 5.x build is `v5.0.0-rc3` (pre-release, 4 Dec 2026).
> No GA yet. Details below come from the official migration guides in `wazuh/wazuh/docs/guide/migration/`
> plus the rc release notes. Where sources disagree, it is marked **[unverified]**. The installed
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
  `/etc/wazuh-manager/` (install root reported as `/var/wazuh-manager` **[unverified]**).
- The manager API's default port isn't stated in the 5.x sources. Use whatever `WAZUH_API_URL` the user
  gives, and don't assume 55000.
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
3. **Create rules**: `POST /_plugins/_content_manager/rules` with body
   `{"integration": "<uuid>", "resource": { ...rule YAML as JSON... }}` → `{"message": "<rule-uuid>", "status": 201}`.
   Creation fails on any field in `detection` that isn't a known WCS field.
4. **Promote to Test**: `GET` then `POST /_plugins/_content_manager/promote` **[body unverified: inspect the GET response first]**.
5. **Logtest**:
   ```bash
   wazuh_api.py indexer POST /_plugins/_content_manager/logtest --data '{
     "integration": "<uuid>", "space": "test", "queue": 1,
     "location": "/var/log/auth.log", "trace_level": "ASSET_ONLY",
     "event": "Dec 10 10:00:00 host sshd[123]: Failed password for root from 1.2.3.4 port 22 ssh2"}'
   ```
   Read `message.normalization.output` (decoded WCS fields) and `message.normalization.error.message`.
   Detection results appear under `message.detection.matches` / `rules_matched`. Possible split endpoints
   `.../logtest/normalization` and `.../logtest/detection` exist **[unverified]**.
   `trace_level`: `NONE`, `ASSET_ONLY`, `ALL`. Use `ALL` when a decoder silently doesn't match.
   A standard integration has to be *enabled* to decode anything, and most ship disabled.
6. **Promote to Custom** to go live.

The 4.x manager `/logtest`, `/rules` and `/decoders` endpoints are reported as removed **[unverified, third-party]**.
The dashboard also has a UI for this.

## 4. Decoder format (Engine YAML)

```yaml
name: decoder/acme-vpn-auth/0          # always decoder/<name>/0
id: 7d3c2a1e-0000-4000-8000-000000000000   # any unique string, UUIDv4 by convention (assigned if omitted via API)
enabled: true
parents:
  - decoder/syslog/0                   # runs only after a parent accepted the event; omit → integration default_parent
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
  title: "Acme VPN: authentication failure for {{ user.name }}"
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
- `{{ field }}` placeholders work in `title`, `tags`, `mitre`, `compliance`, but never in `detection`.
- **Not supported** in rules: `if_sid`/`if_group` chains, `frequency`/`timeframe`, `same_*`/`different_*`,
  CDB lists (→ KVDB lookups in decoders), `time`/`weekday`, `noalert` (→ `enabled: false`), `overwrite`.
- **Thresholds / brute force**: use an Indexer *Alerting* bucket-level monitor over
  `wazuh-findings-v5-*` (`POST /_plugins/_alerting/monitors`), aggregated by e.g. `wazuh.agent.name` +
  `source.ip`, that triggers at N findings in a time window. `references/monitors-and-retention.md`
  covers monitors as tested on 4.14 (OpenSearch 2.19). On 5.x, use `--time-field @timestamp` with
  `monitor check`, and **[unverified]** field names from the findings index (check them with
  `_field_caps`).

## 6. Migrating 4.x XML → 5.x

There is no converter, so every rule is rewritten by hand. Translate each rule's *intent*:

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

- New in rc notes: `GET /cluster/{node_id}/daemons/stats` (Engine metrics), `POST|GET|DELETE /agents/enrollment-tokens`,
  `PUT /agents/scan/vulnerability`, `GET /cluster/local/config`, `PUT /active-response`.
- Agents talk HTTPS to the manager (enrollment on **1517**, `POST /enroll` with an enrollment token).
- Agent-management endpoints (`/agents`, groups, restart) are broadly kept. Probe with `wazuh_api.py get ...` and
  read the error before assuming an endpoint exists.
- Paths: `/etc/wazuh-manager/` (`local.env`, `export/credentials.env`, `certs/`). Clustering is on by default.
