# Wazuh Agent Skill

An [Agent Skill](https://agentskills.io) for operating a Wazuh SIEM/XDR deployment and writing detection content for it. It supports Wazuh 4.x and 5.x.

It follows the open Agent Skills format (a `SKILL.md` with instructions, plus references and scripts), so it works with any agent or harness that supports skills, such as Claude Code, Claude, and other coding agents. The scripts are plain Python 3 with no dependencies.

## What it does

- **Agents and manager:** list and filter agents, restart, upgrade, groups, removal, cluster health, logs and config. Destructive changes are previewed and need your explicit go-ahead.
- **Rules and decoders:** writes custom 4.x XML rules and decoders or 5.x YAML/Sigma content, lints them offline, tests them with logtest and uploads them with a backup.
- **Alert investigation:** queries the Wazuh indexer for the noisiest rules, top source IPs and timelines, and helps tune false positives.
- **Dashboards:** builds, validates, exports and imports OpenSearch Dashboards saved objects. Fields are checked against the index pattern before import.
- **Indexer monitors and retention:** builds Alerting monitors (threshold, password-spray and silent-agent alerts to a webhook, Slack, Teams or email), dry-runs them before saving, and manages ISM retention policies with a preview of what would be deleted.
- **Active response:** lints response blocks (trigger pitfalls, timeouts, allowlist) with a preview of what they would have blocked, runs manual blocks safely, and shows block/unblock history.
- **Enrollment and manager upgrades:** explains why agents re-enroll as duplicates after a manager restart, flags at-risk agents, finds duplicates, summarizes authd's decisions, and restores an agent's original key without ever printing it.
- **Agent configuration:** edits centralized `agent.conf` (FIM/syscheck, whodata, log collection) safely: lint, backup, diff and a guard against dropping existing settings. Also reports SCA/CIS results.
- **Host vulnerabilities:** reads Wazuh's vulnerability detection state (4.8+) to summarize CVEs by severity, rank the most exposed hosts and the packages to patch first, find every host with a given CVE, and flag hosts with missing or stale results.
- **Hardening and health:** flags manager versions with known vulnerabilities, and covers exposure, accounts, lost events, and backup and restore.
- **Host protection:** how to run fail2ban or CrowdSec alongside Wazuh without duplicate blocking.
- **Migration:** helps move 4.x rules to 5.x, and explains the official migration tool.

The skill ships with stdlib-only Python scripts in `wazuh/scripts/`:

| Script | Purpose |
|---|---|
| `wazuh_api.py` | CLI for the server API, indexer and dashboard (`doctor`, `info`, `get/put/post/delete`, `logtest`, `alerts`, `dashboard`, `agentconf`, `sca`, `vulns`, `monitor`, `ism`, `ar`, `enrollment`, ...) |
| `check_ruleset.py` | Offline lint for 4.x rule and decoder XML |
| `make_dashboard.py` | Builds dashboard NDJSON from a small spec |

## Install

Copy or symlink the `wazuh/` folder into the skills directory your agent reads. The agent picks the skill up from its `SKILL.md`.

**Example: Claude Code**

```bash
git clone https://github.com/xezpeleta/wazuh-skill.git
mkdir -p ~/.claude/skills
ln -s "$PWD/wazuh-skill/wazuh" ~/.claude/skills/wazuh
```

**Example: claude.ai / Claude Desktop:** download `wazuh.skill` from the [latest release](https://github.com/xezpeleta/wazuh-skill/releases/latest) and upload it in Settings → Capabilities → Skills.

## Connect to your Wazuh

The scripts read their connection from environment variables, or from an env file (`$WAZUH_ENV_FILE`, `./.wazuh.env` or `~/.config/wazuh-skill/env`):

```bash
WAZUH_API_URL=https://wazuh-manager:55000
WAZUH_API_USER=skill-readonly
WAZUH_API_PASSWORD=...
# optional: alert investigation, monitors, retention
WAZUH_INDEXER_URL=https://wazuh-indexer:9200
WAZUH_INDEXER_USER=skill-readonly
WAZUH_INDEXER_PASSWORD=...
# optional: dashboards
WAZUH_DASHBOARD_URL=https://wazuh-dashboard
WAZUH_DASHBOARD_USER=skill-readonly
WAZUH_DASHBOARD_PASSWORD=...
# TLS: the CA that signed your Wazuh certificates
WAZUH_CA_CERT=/path/to/root-ca.pem
```

`skill-readonly` is an example: create a user with the built-in `readonly` API role, and an indexer user that can read `wazuh-*`. Avoid `wazuh`, `wazuh-wui` and the indexer's `admin`, which are administrators. For changes, keep a second env file with more permissions and select it with `WAZUH_ENV_FILE`. If that file doesn't exist, the scripts stop instead of using another one.

Without `WAZUH_CA_CERT` (or `WAZUH_VERIFY_SSL=true`), certificates aren't verified and the script warns. `WAZUH_VERIFY_SSL=false` accepts that, for lab setups.

Keep the file readable only by you (`chmod 600`). The agent never needs to see the passwords. Check the connection:

```bash
python3 wazuh/scripts/wazuh_api.py doctor
```

`doctor` checks the API, the indexer and the dashboard separately, since one can be down while the others work. It reports which commands each one enables, and for each failure it names the variable to fix (for example a `127.0.0.1` URL whose SSH port-forward is down). It exits 2 if a configured component fails, and with `--strict` also if the indexer or dashboard isn't configured.

If your agent runs in a cloud sandbox, the scripts can only reach a manager that sandbox can reach over the network. For a manager on an internal network, use an agent that runs on your machine.

## Evals

`wazuh/evals/` holds test cases and a stateful mock of the Wazuh API, indexer and dashboard (`evals/mock/mock_wazuh.py`) for checking the skill without a real deployment. They are left out of the packaged `.skill` file.

## Status

Used in production on Wazuh 4.14 (OpenSearch Dashboards 2.19). Since v0.4.0, each new behaviour the
skill documents has been verified on a disposable Wazuh 4.14.10 Docker stack before it goes in
(4.14.11 for the upgrade tests). The v0.9.0 additions are the exception: they come from official docs,
source code and the mock, as the table shows. Anything that couldn't be verified is marked **[unverified]** in
the references. Fixes are listed in the [releases](https://github.com/xezpeleta/wazuh-skill/releases).

| Area | Status |
|---|---|
| Connection, `info`, server API reads | Tested in production |
| Manager `ossec.conf` upload (`put /manager/configuration`) and validation | Tested in production |
| Rules and decoders: `check_ruleset.py`, `download`/`upload`, `logtest` (including frequency rules), `audit`, validate and restart | Tested in production; engine behaviour (decoder matching, correlation, logtest timing) verified on 4.14.10 |
| Alert investigation: `alerts` (including `alerts wait`), raw indexer queries | Tested in production; `alerts wait` on 4.14.10 |
| Dashboards: `make_dashboard.py`, `find`/`export`/`validate`/`import` | Tested in production |
| Indexer Alerting monitors and Notifications (`monitor`) | Verified on 4.14.10 with a webhook channel; Slack, Teams and email channels not tested |
| Index retention with ISM (`ism`) | Verified on 4.14.10 |
| Active response (`ar`) | `list`/`check` tested in production; all of `ar` verified on 4.14.10 with a real Linux agent (`firewall-drop` on iptables); Windows agents not tested |
| Enrollment, duplicate agents, manager upgrades (`enrollment`) | `check`/`duplicates` tested in production; all of `enrollment` verified on 4.14.10 and an upgrade to 4.14.11, with Linux agents; clusters not tested |
| Agent configuration (`agentconf`) | Mock, plus 4.14.10 checks of upload validation and how agents handle a rejected file |
| SCA reports (`sca`) | Tested against the mock only |
| Host vulnerabilities (`vulns`) | Verified on 4.14.11 (index mapping, severity values, all queries) and the mock; alert rules from source only; 5.x untested |
| Agent removal (`delete /agents`) | Tested in production (duplicate-agent cleanup); `status` is required, else HTTP 400 |
| Agent restart and upgrade through the API | Tested against the mock only |
| Dashboard multi-tenancy | Not tested yet |
| Version check, secret redaction, 5.x guards | Tested against the mock only |
| Connectivity diagnosis (`doctor`, connection hints) | Verified on 4.14.11 (all components OK; indexer port-forward down; unresolvable and unanswering hosts) and the mock |
| Hardening and health, host protection | Written from the official docs, source and advisories (Dec 2026); not tested on a live stack, except the fail2ban decoder |
| Wazuh 5.x content | Updated from the 5.0.0 docs and API spec; not tested on a 5.x stack |

Issues and pull requests are welcome, especially reports from other Wazuh versions.

## License

[MIT](LICENSE)
