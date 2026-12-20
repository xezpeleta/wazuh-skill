# Vulnerability detection (4.8+ and 5.x)

What hosts are vulnerable, to what, and what to patch first. Sources: wazuh/wazuh source v4.8.0 to
v4.14.11 and v5.0.0, wazuh-dashboard-plugins v4.14.1, the 4.14 docs. On a live 4.14.11 manager we
confirmed `GET /vulnerability` answers 404, the config section, the log lines in §5, the index name
and mapping in §1–2, the severity values and placeholders, and the `vulns` helper on a production
index. The alert rules (§4) and 5.x are from the source and docs only **[unverified]**.

## 1. Where the data is

| | 4.8 – 4.14 | 5.x |
|---|---|---|
| Current state | `wazuh-states-vulnerabilities-<suffix>` | `wazuh-states-vulnerabilities` (no suffix) |
| Agent fields | `agent.id`, `agent.name` | `wazuh.agent.id`, `wazuh.agent.name`, `wazuh.agent.groups` |
| Detected / solved events | alerts in `wazuh-alerts-*`, `rule.groups: vulnerability-detector` | `wazuh-events-v5-*` |
| Server API | none (`GET /vulnerability` was removed in 4.8) | `PUT /agents/scan/vulnerability` starts a scan, nothing to read |

- `<suffix>` is the cluster `<name>`, or the **manager's hostname** when the cluster is disabled, in
  lower case. Query `wazuh-states-vulnerabilities*`, which matches every 4.x and 5.x name. If several
  managers share one indexer, every manager's records land behind that pattern. The dashboard filters on
  `wazuh.cluster.name`, so add `--where wazuh.cluster.name=<name>` to match it.
- Before 4.8 the old module answered `GET /vulnerability/{agent_id}`. Don't mix the two.
- The state index holds **one record per agent + package + CVE, vulnerable now**. A fix (package
  upgraded or removed) deletes the record. Deleting an agent deletes its records. The index has no
  history. "When was it fixed" and "what changed this week" come from the alerts (§4).

## 2. Fields (4.14 template, `dynamic: strict`)

Every field is a `keyword`, so term filters are exact and case-sensitive. The exceptions:
`vulnerability.detected_at`, `vulnerability.published_at` and `package.installed` are dates,
`vulnerability.score.base` (also `.temporal` and `.environmental`) is a float, `package.size` is a long,
and `vulnerability.under_evaluation` is a boolean.

| Group | Fields |
|---|---|
| Agent | `agent.id` (`"001"`, a string), `agent.name`, `agent.version`, `agent.type` |
| Host | `host.os.full`, `host.os.name`, `host.os.version`, `host.os.platform`, `host.os.type`, `host.os.kernel` |
| Package | `package.name`, `package.version`, `package.architecture`, `package.type`, `package.path`, `package.installed` |
| Vulnerability | `vulnerability.id` (CVE), `severity`, `score.base`, `score.version`, `category` (`Packages` or `OS`), `classification`, `description`, `reference`, `published_at`, `detected_at`, `under_evaluation`, `enumeration` (`CVE`) |
| Scanner (4.12+) | `vulnerability.scanner.vendor` (`Wazuh`), `.source` (the feed, e.g. Canonical Security Tracker), `.reference` (cti.wazuh.com link), `.condition` (why it matched, e.g. "Package less than 1.2.3") |
| Wazuh | `wazuh.cluster.name`, `wazuh.cluster.node`, `wazuh.schema.version` |

Version drift: 4.8 and 4.9 also had `.text` subfields and `host.os.family`. `under_evaluation` arrived
in 4.10, and the `scanner.source/reference/condition` fields in 4.12. When a field isn't there, read
`indexer GET '/wazuh-states-vulnerabilities*/_mapping'`.

**Severity** values are `Critical`, `High`, `Medium` and `Low`, capitalized, plus two for CVEs not
scored yet, both with `score.base: -1` and `under_evaluation: true`:
- `-`: no CVSS at all (NVD analysis pending). `score.version` and `classification` are `-` too.
- `None`: a CVSS rating of "None", seen with a vendor source (Debian Security Tracker, condition
  "Package default status") and `classification: CVSS`.

Report both as "not scored yet", never as low risk. Leave them out of score averages, and expect
them to sort last by score. `Untriaged` appears only in an alert rule regex left over from before 4.8.

`detected_at` is the time of the scan that created the record. A rescan that re-creates a record resets
it, so `--since 7d` means "indexed in the last 7 days", not "first seen". For first sightings, use
the alerts.

## 3. The `vulns` helper

```bash
S=scripts/wazuh_api.py
python3 $S vulns summary                                   # totals, worst hosts, packages, CVEs, coverage
python3 $S vulns summary --group linux-web
python3 $S vulns list --agent web01 --severity critical,high --size 50   # one host, highest score first
python3 $S vulns list --cve CVE-2024-6387 --size 1000      # every host with this CVE, and the package version
python3 $S vulns top package.name --severity critical      # what to patch first
python3 $S vulns top host.os.full                          # exposure by OS
python3 $S vulns top agent.name --since 7d                 # records indexed in the last 7 days
python3 $S vulns list --min-score 9 --where vulnerability.category=OS
```

- `summary` returns:
  - `records`, `distinct_cves`, `agents_affected`, `by_severity` and `under_evaluation`;
  - `top_agents`, ranked by Critical, then High, then total;
  - `top_packages`, with the CVE and host counts of each;
  - `most_widespread_cves`;
  - `coverage`, which crosses the result with the server API:
    - `agents_without_results`: agents that are not never-connected but have no records;
    - `results_not_current`: agents that have records but aren't active, so their state is from their
      last scan.
- Filters combine with AND:
  - `--agent` takes agent ids or names, comma-separated.
  - `--group` resolves the group's agents through the API, because the 4.x state has no group field.
  - `--severity`, `--cve`, `--package` and `--min-score` filter on the vulnerability; `--min-score`
    drops the unscored records (-1).
  - `--since` filters on `detected_at`.
  - `--where` takes the same syntax as `alerts`.
- The helper detects the 5.x `wazuh.agent.*` layout from a sample document. 5.x is untested.
- `summary` makes a single aggregation request with per-agent buckets, up to 10,000 agents. With more
  agents than that, use `top` with filters.

## 4. Alerts: what changed (4.x)

The scanner raises an alert only when a CVE is added to or removed from an agent's inventory. The
first scan raises none, and neither do changes made while the agent was stopped. Rules are in
`0520-vulnerability-detector_rules.xml`:

| Rule | Level | Meaning |
|---|---|---|
| 23502 | 3 | Solved (`data.vulnerability.status: Solved`) |
| 23503 / 23504 / 23505 / 23506 | 5 / 7 / 10 / 13 | Active, severity Low / Medium / High / Critical |
| 23507 | 3 | Vulnerabilities cleared |
| 23508 | 3 | CVE awaiting analysis (severity `-`) |

Fields: `data.vulnerability.cve`, `.severity`, `.status`, `.score.base`, `.package.name`,
`.package.version`, `.package.condition`, `.published`, `.reference`.

```bash
python3 $S alerts top data.vulnerability.cve --since 7d --where 'rule.id=23506|23505' --then agent.name
python3 $S alerts top data.vulnerability.package.name --since 30d --where rule.id=23502   # what got fixed
```

## 5. Is it working? Why is a host missing?

Check in this order and report what you find. Each step is read-only.

1. **Module**: `get /manager/configuration -p section=vulnerability-detection` must show
   `enabled: yes` and `index-status: yes`. `-p section=indexer` must be enabled with hosts. The
   validator rejects `index-status` set to yes with the indexer disabled. `feed-update-interval` has a
   floor of 60m.
2. **Scanner log**: `get /manager/logs -p tag=wazuh-modulesd:vulnerability-scanner -p limit=50`. A
   healthy manager logs "Vulnerability scanner module started", the first feed decompression ("Database
   decompression finished"), and later "Feed update process completed" followed by "Triggered a re-scan
   after content update". "module is disabled" and errors explain empty indices. On 5.x the log is
   `wazuh-manager.log`.
3. **Inventory**: an agent without records needs Syscollector with `packages` and `os` set to yes.
   Check with `get /syscollector/{id}/packages -p limit=1` and `get /syscollector/{id}/os` (4.x; in 5.x the
   inventory is in `wazuh-states-inventory-packages*`). The `scan.time` field shows the last inventory. Syscollector runs at agent start, then every hour by default. With
   no packages there is nothing to match. **Windows** also needs `hotfixes` (on by default). Without it,
   patched CVEs stay open.
4. **Manager (000)**: it is **not scanned by default**, because `internal_options.conf` ships
   `vulnerability-detection.disable_scan_manager=1`. No records for 000 is expected, not a gap.
5. **OS support**: detection outside the docs' compatibility matrix isn't guaranteed. A distribution
   with zero CVEs while its siblings have many is suspect. Name the OS and say so.

There is no on-demand rescan in 4.x. The scanner rescans everything after each feed update and after
policy or cluster-name changes. Users report that deleting `queue/vd/*` or the agent databases doesn't force one
(issue #38357). In 5.x, `PUT /agents/scan/vulnerability?agents_list=001` (a change, so ask first) queues a scan
for 5.0 agents only. Older agents get error 1764, and an agent with no package inventory is skipped
silently.

## 6. Reading the results honestly

- **Detection relies on vendor feeds.** Wazuh matches package versions against the vendor feed (Canonical,
  Debian, Red Hat...) and NVD. Results can be wrong: backported fixes, HWE/extra kernels and package
  splits cause false positives, and a feed regression can wipe out results for a whole distro. Users
  have reported these in wazuh/wazuh issues #39056, #40129, #40702, #42539 and #42518. Before calling
  a host vulnerable to a CVE that matters, check `vulnerability.scanner.condition` and the installed
  version against the vendor advisory.
- **Kernel records** can name kernel packages other than the running one, and users have reported
  records for kernels that were already removed (#40129). Compare `package.name` with `host.os.kernel`
  before telling someone to reboot.
- **Stale state.** A disconnected agent keeps its last results until it reconnects or is deleted. Say how
  old they are, using `coverage.results_not_current`.
- **Prioritize** by severity and score, then reach (hosts), then exposure: internet-facing roles and
  domain controllers come first. Patch per *package*, since one upgrade often closes many CVEs. Severity
  alone isn't exploitability. If the user has a KEV or EPSS list, cross-check it. Don't make up
  exploit status.
- Large numbers mislead. 300 records can be one kernel package on 2 laptops. Give records, distinct CVEs
  and hosts together, as `summary` does.

## 7. Raw queries (when the helper isn't enough)

```bash
# severity counts the way the dashboard KPIs do it
python3 $S indexer POST '/wazuh-states-vulnerabilities*/_search' --data '{"size":0,
  "aggs":{"sev":{"terms":{"field":"vulnerability.severity"}},
          "eval":{"filter":{"term":{"vulnerability.under_evaluation":true}}}}}'
# hosts with a CVE and their package versions
python3 $S indexer POST '/wazuh-states-vulnerabilities*/_search' --data '{"size":500,
  "_source":["agent.name","package.name","package.version"],
  "query":{"term":{"vulnerability.id":"CVE-2024-6387"}}}'
```

The dashboard's Vulnerability Detection module reads the same index. It shows Critical/High/Medium/Low
KPIs, plus "Evaluation" for `under_evaluation:true`. It has top-5 panels on `vulnerability.id`,
`host.os.full`, `agent.name` and `package.name`, and a histogram by `published_at`. Its Events tab is
the alerts in §4. For a custom dashboard (Workflow E), build on an index pattern for
`wazuh-states-vulnerabilities*`, with no time field, so it shows current state.

Don't put `wazuh-states-*` in an ISM retention policy (`monitors-and-retention.md`). Deleting the index
erases the current state until a rescan rebuilds it **[unverified]**: when that happens isn't documented.
