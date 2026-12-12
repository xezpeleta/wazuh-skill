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
- **Migration:** helps move 4.x rules to 5.x.

The skill ships with stdlib-only Python scripts in `wazuh/scripts/`:

| Script | Purpose |
|---|---|
| `wazuh_api.py` | CLI for the server API, indexer and dashboard (`info`, `get/put/post/delete`, `logtest`, `alerts`, `dashboard`, `agentconf`, `sca`, `monitor`, `ism`, `ar`, `enrollment`, ...) |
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
WAZUH_API_USER=wazuh-wui
WAZUH_API_PASSWORD=...
# optional: alert investigation, monitors, retention
WAZUH_INDEXER_URL=https://wazuh-indexer:9200
WAZUH_INDEXER_USER=admin
WAZUH_INDEXER_PASSWORD=...
# optional: dashboards
WAZUH_DASHBOARD_URL=https://wazuh-dashboard
WAZUH_DASHBOARD_USER=admin
WAZUH_DASHBOARD_PASSWORD=...
# TLS: WAZUH_VERIFY_SSL=false for self-signed lab setups, or WAZUH_CA_CERT=/path/to/ca.pem
```

Keep the file readable only by you (`chmod 600`). The agent never needs to see the passwords. Start with a read-only API user and check the connection:

```bash
python3 wazuh/scripts/wazuh_api.py info
```

If your agent runs in a cloud sandbox, the scripts can only reach a manager that sandbox can reach over the network. For a manager on an internal network, use an agent that runs on your machine.

## Evals

`wazuh/evals/` holds test cases and a stateful mock of the Wazuh API, indexer and dashboard (`evals/mock/mock_wazuh.py`) for checking the skill without a real deployment. They are left out of the packaged `.skill` file.

## Status

Used in production on Wazuh 4.14 (OpenSearch Dashboards 2.19). Fixes from that use are in the [releases](https://github.com/xezpeleta/wazuh-skill/releases).

| Area | Status |
|---|---|
| Connection, `info`, server API reads | Tested in production |
| Rules and decoders: `check_ruleset.py`, `download`/`upload`, `logtest` (including frequency rules), validate and restart | Tested in production |
| Alert investigation (`alerts`, raw indexer queries) | Tested in production |
| Dashboards: `make_dashboard.py`, `find`/`export`/`validate`/`import` | Tested in production |
| Agent configuration (`agentconf`), SCA reports | Tested against the mock only |
| Agent restart, upgrade and removal | Tested against the mock only |
| Dashboard multi-tenancy | Not tested yet |
| Wazuh 5.x content | Written against the 5.0 release candidate; may change |

Issues and pull requests are welcome, especially reports from other Wazuh versions.

## License

[MIT](LICENSE)
