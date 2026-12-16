# Hardening, pipeline health and backup (4.x)

Wazuh holds agent keys, can run commands as root on every agent, and is the place you look when
something goes wrong. This page covers keeping it patched, limiting who can reach it, checking that it
isn't losing events, and being able to restore it.

**Sources:** the official 4.14 docs, the 4.14.10 source and the published advisories (checked
2026-12-16). Unlike the other references, this page was **not** tested on a live stack. For 5.x, see
`wazuh-5x.md`.

## Contents
1. Quick posture check
2. Versions and advisories
3. Network exposure
4. Accounts and secrets
5. Enrollment security
6. Is Wazuh losing events?
7. Indexer health
8. Backup and restore
9. Report

---

## 1. Quick posture check

Every call here is read-only:

```bash
S=scripts/wazuh_api.py
python3 $S info                                        # version against advisories, tls_verified
python3 $S get /agents/outdated -p select=id,name,version -p limit=500
python3 $S get /manager/configuration                  # secrets are redacted on stdout
python3 $S get /manager/configuration/auth/auth        # effective enrollment settings
python3 $S get /security/users                         # API accounts and their roles
python3 $S get /manager/daemons/stats -p daemons_list=wazuh-analysisd,wazuh-remoted
python3 $S alerts top agent.name --since 7d --where rule.groups=agent_flooding
python3 $S indexer GET /_cluster/health
python3 $S ism show
```

The API can't show firewall rules, file permissions, default passwords or whether backups exist. Ask
the user about those. Don't try default passwords against a server to find out.

## 2. Versions and advisories

- `info` compares the manager with a minimum version hard-coded in `wazuh_api.py`
  (`ADVISORIES_CHECKED` is the date). If that date is old, read
  <https://github.com/wazuh/wazuh/security/advisories> before saying a version is safe.
- As of 2026-12-16, every published 4.x fix is in **4.14.10**, and 4.14.11 is the latest stable 4.x.
  Examples of what older versions lack:

  | Advisory | Fixed in | Why it matters |
  |---|---|---|
  | CVE-2026-147500 | 4.14.10 | Unauthenticated file write on the manager, through the syslog listener |
  | CVE-2026-147495 | 4.14.10 | One unauthenticated request can stop the API |
  | CVE-2026-147489 | 4.14.10 | FIM `report_changes` follows symlinks: a local user can read root's files |
  | CVE-2026-147492 | 4.14.10 | Read-only API roles see cloud and integration secrets in clear |
  | CVE-2026-74041 | 4.14.8 | Root command execution for users who can edit the manager's config |
  | CVE-2026-74040, 74043 | 4.14.8 | A cluster peer can write files on the master |
  | CVE-2026-74047 | 4.14.8 | The enrollment password is readable with `agent:read` |

- **Agents need upgrading too.** Several advisories are agent-side (FIM, logcollector, rootcheck, SCA,
  active response). Upgrade the manager first, then the agents: a 4.x agent shouldn't be newer than
  its manager.
- If the upgrade has to wait, reduce the exposure: close 514, 1516 and 55000 to everything that
  doesn't need them (§3). Say clearly that this isn't a fix.
- Before upgrading: §8 for the backup, and `enrollment-and-upgrades.md` §8 for duplicate agents.

## 3. Network exposure

| Port | Service | Who needs it |
|---|---|---|
| 1514/tcp (udp optional) | Agent traffic | Agents |
| 1515/tcp | Enrollment | Hosts being enrolled. It can stay closed the rest of the time |
| 1516/tcp | Manager cluster | Other manager nodes only |
| 514 | Syslog input (off by default) | The listed devices only: set `<allowed-ips>` and a firewall rule |
| 55000/tcp | Manager API | Dashboard, admins, automation |
| 9200/tcp | Indexer API | Manager (Filebeat), dashboard, automation |
| 9300-9400/tcp | Indexer cluster | Other indexer nodes only |
| 443/tcp | Dashboard | Analysts, ideally through a VPN or SSO |

- 55000, 9200, 1516 and 9300-9400 should never be reachable from the internet.
- The API listens on all interfaces by default (`host` in `/var/ossec/api/configuration/api.yaml`).
  The same file has the login limits: `max_login_attempts` 50 per `block_time` 300 s.
- `upload_configuration` in `api.yaml` can forbid uploading `<command>` blocks through the API.
  Consider it where nobody deploys those that way.
- **Closing 1515** also stops the spurious re-enrollments in `enrollment-and-upgrades.md`, but an agent
  that loses its key can't recover alone.

## 4. Accounts and secrets

- **Change every installed password**: indexer `admin` and `kibanaserver`, API `wazuh` and
  `wazuh-wui`. The tool is `wazuh-passwords-tool.sh`. Filebeat, the manager and the dashboard keep
  copies, so changing one by hand breaks the connection until they match. Docker has its own
  procedure. The user runs this; the new passwords must not reach the conversation.
- **Give this skill its own accounts.** `wazuh`, `wazuh-wui` and the indexer's `admin` are all
  administrators.
  - API: a new user with the built-in `readonly` role covers investigation. `logtest` additionally
    needs the `logtest:run` permission.
  - Indexer: a user with read access to `wazuh-*`. Monitors and ISM need more (see "When things fail"
    in `SKILL.md`).
  - Use a second, administrator env file through `WAZUH_ENV_FILE` only when making a change.
- **Read-only isn't harmless before 4.14.10**: that role could read several secrets (§2). Rotate
  secrets that untrusted read-only users could have seen.
- **TLS:** set `WAZUH_CA_CERT` to a copy of the deployment's `root-ca.pem`. Without it the script
  doesn't verify who it sends the password to, and warns. If verification fails on the hostname, use
  a name or IP that the certificate contains.
- **Secrets in configs.** `ossec.conf` and `agent.conf` can hold the cluster key, webhook URLs and
  cloud keys.
  - `wazuh_api.py` redacts them on stdout and saves them in full, mode 600, with `-o FILE`. Don't
    `cat` that file. Values inside `<command>` or `<extra_args>` aren't recognised as secrets.
  - Some Wazuh versions mask secrets as `*****` for users without permission. Uploading such a file
    would replace the real value, so the script refuses it.
  - Delete the saved copies, and treat `wazuh-backups/` as secret.
- **Remote commands** (`logcollector.remote_commands=1`, `wazuh_command.remote_commands=1`,
  `sca.remote_commands=1`) let whoever controls the manager run commands as root on that agent. Leave
  them off unless needed, or put the command in the agent's own `ossec.conf`.

## 5. Enrollment security

By default, any host that reaches 1515 can enroll as an agent and send events.

- Password: `<auth><use_password>yes</use_password></auth>` with the password in
  `/var/ossec/etc/authd.pass`. Trade-offs in `enrollment-and-upgrades.md` §5.
- Agents verifying the manager: `<client><enrollment><server_ca_path>` on the agent. Without it, the
  manager isn't verified during enrollment.
- The manager verifying agents: `<auth><ssl_agent_ca>`, with `agent_certificate_path` and
  `agent_key_path` on each agent. Stronger, but every agent needs a certificate.

## 6. Is Wazuh losing events?

Alerts stopping, or an agent being "active" while its logs are missing, often means dropped events.
Check from the agent towards the indexer:

| Stage | Where to look | Sign of loss |
|---|---|---|
| Agent buffer | Rules **202** (90% full), **203** (full), **204** (flooded), **205** (back to normal), group `agent_flooding` | 203 and 204: new events are dropped |
| `wazuh-remoted` | `/manager/daemons/stats`, or `discarded_count` in `/var/ossec/var/run/wazuh-remoted.state` | Grows between two readings |
| `wazuh-analysisd` | `/manager/daemons/stats`, or `events_dropped` and `*_queue_usage` in `wazuh-analysisd.state` | Drops grow, or a queue stays near 1.0 |
| Filebeat, indexer | `filebeat test output` on the manager; cluster health (§7) | Alerts in `alerts.json` but not in the index |
| One log source | Silent-source monitor, `monitors-and-retention.md` §5c | No events from a source that always has some |

These counters accumulate: **compare two readings** a few minutes apart.

**Fix the source first, the limits second:**
1. Find what floods: `alerts top rule.id --where agent.name=X`, then the agent's FIM paths and
   `<localfile>` entries. Usual causes:
   - real-time FIM on a directory that changes constantly, or on `/var/ossec/logs`;
   - Windows event 5156 (each allowed connection, including the agent's own);
   - an application retrying an error in a tight loop.
2. Stop collecting what nobody uses, with a narrow `<ignore>` or an event query.
3. Only then raise the limits, in `agent.conf`. The defaults are:

   ```xml
   <client_buffer>
     <disabled>no</disabled>
     <queue_size>5000</queue_size>
     <events_per_second>500</events_per_second>
   </client_buffer>
   ```

   Don't disable the buffer: the flood moves to the manager and affects every agent.
4. On the manager, analysisd queues default to 16384 (for example
   `analysisd.decode_event_queue_size`). Set them in `local_internal_options.conf`, which survives
   upgrades; `internal_options.conf` doesn't. They need a restart and more memory. `wazuh-remoted`
   has `<remote><queue_size>`.

## 7. Indexer health

- **Disk:** the most common failure. There is no retention by default; see
  `monitors-and-retention.md` §7. `indexer GET '/_cat/allocation?v=true'` shows use per node. A full
  disk makes OpenSearch refuse writes, so new alerts don't appear.
- **`/_cluster/health`:** `red` means some data is unavailable: act now. `yellow` means replicas are
  unassigned, which is normal when a single node is asked for replicas.
- **Heap:** set `-Xms` and `-Xmx` to the same value in `/etc/wazuh-indexer/jvm.options`, at most half
  of the RAM and under about 32 GB. Use less when the manager shares the host. Set
  `bootstrap.memory_lock: true` with `LimitMEMLOCK=infinity`.
- **Shards:** the default is 3 primaries and no replicas per daily index. The docs suggest as many
  primaries as nodes, so 1 on a single node.
  - Change it with a **legacy** template of `order` 1. Read the composable-template warning in
    `monitors-and-retention.md` §7 first.
  - It only affects new indices.
- **Replicas:** with none, losing one node loses data. Use at least 1 on multi-node clusters.

## 8. Backup and restore

A full backup has **two parts**. Copying files doesn't save the indexed alerts.

1. **Files, on each node**, as root:
   - Manager: `client.keys`, `ossec.conf`, `local_internal_options.conf`, `authd.pass`, certificates,
     `etc/rules`, `etc/decoders`, `etc/lists`, `etc/shared`, `api/configuration/` (API users and
     roles), `queue/keystore`, `var/multigroups`, custom scripts, `/etc/filebeat` and its keystore.
   - The manager's databases and logs: copy them with the manager stopped.
   - Indexer and dashboard: their config, certificates and keystores. Export the indexer's live
     security config with `securityadmin.sh -backup`, because changes made in the dashboard aren't in
     the files.
2. **An indexer snapshot.** Set `path.repo` on every node (shared storage in a cluster), restart the
   indexer, register the repository, then take snapshots. Later ones only copy what changed.

Full commands: <https://documentation.wazuh.com/4.14/migration-guide/creating/wazuh-central-components.html>

- Losing `client.keys` means enrolling every agent again. If only one file is backed up, it's that one.
- The backup contains every agent key and password hash: encrypt it and keep it off the manager.
- Take a snapshot before an ISM policy starts deleting old indices, if the user may want them.
- A backup nobody has restored is a hope. Suggest a test restore on a separate machine, without
  letting real agents connect to it.

## 9. Report

List findings by urgency, each with the evidence, the risk in one line and the fix:
1. **Now:** exposed management ports, versions with unauthenticated flaws, unchanged passwords,
   events being lost, red cluster, disk nearly full.
2. **Soon:** shared admin accounts, open enrollment, no tested backup, no retention.
3. **Later:** heap and shard tuning, agent verification.

Say what you couldn't check from the API. Every fix is a change, so ask before making it.
