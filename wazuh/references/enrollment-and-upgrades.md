# Agent enrollment, duplicate agents and manager upgrades (4.x)

An agent that already has a valid key can still enroll again on its own, and when its registered name
differs from its hostname that creates a **second agent with a new ID** for the same host. It tends
to show up around manager restarts and upgrades. This page explains why, how to prevent it, how to
detect it and how to put the original IDs back.

Everything here was tested on Wazuh 4.14.10 and 4.14.11 (Docker manager, five 4.14.10 Linux agents),
using `scripts/wazuh_api.py enrollment`, and checked against the agent source
(`src/client-agent/start_agent.c`, identical in both versions). Anything else is marked
**[unverified]**.

## Contents
1. How enrollment and connection fit together
2. Agent-side configuration: `<client>` and `<enrollment>`
3. Why an agent with a valid key enrolls again
4. What authd decides: `<auth><force>`
5. Preventing duplicate enrollment
6. Detecting it
7. Recovering the original IDs
8. Workflow: manager upgrade or restart

---

## 1. How enrollment and connection fit together

| Piece | Where | Role |
|-------|-------|------|
| `wazuh-authd` | manager, TCP **1515** | Enrollment: takes a name, returns `ID name IP key`. Writes it to the manager's `client.keys` |
| `wazuh-remoted` | manager, TCP/UDP **1514** | Agent traffic, encrypted with that key. It is what marks agents active or disconnected |
| `client.keys` | `/var/ossec/etc/client.keys` on both sides | One line per agent on the manager, and the agent's own line on the agent |
| `wazuh-agentd` | agent | Connects to 1514 with its key, and falls back to enrolling on 1515 (section 3) |

An agent is identified by its ID and key, not by its hostname. A new enrollment always produces a new
ID. **Deleted IDs are reused**: after deleting 006 and 007, the next two enrollments got 006 and 007
again, so alerts in the indexer under one ID can come from two different hosts over time.

## 2. Agent-side configuration: `<client>` and `<enrollment>`

`<enrollment>` is a child of `<client>`, in the **agent's own `ossec.conf`**:

```xml
<ossec_config>
  <client>
    <server>
      <address>wazuh.example.org</address>
      <port>1514</port>
      <protocol>tcp</protocol>
      <!-- <max_retries>5</max_retries> <retry_interval>10</retry_interval>  defaults -->
    </server>
    <enrollment>
      <enabled>yes</enabled>
      <manager_address>wazuh.example.org</manager_address>  <!-- default: the <server> address -->
      <port>1515</port>
      <agent_name>web-prod</agent_name>                    <!-- default: the OS hostname -->
      <groups>default</groups>
      <!-- <authorization_pass_path>etc/authd.pass</authorization_pass_path> -->
    </enrollment>
  </client>
</ossec_config>
```

Verified:
- **No `<enrollment>` block means enrollment is enabled.** An agent with the block deleted reported
  `"enabled": "yes"`.
- **Without `<agent_name>` the agent enrolls under its OS hostname**, as the system reports it
  (`lms01`, or an FQDN such as `vault.example.net`). The agent logs it: `Using agent name as:
  lms01`. The name it was first registered with doesn't matter (for example one given with
  `agent-auth -A`, at install time, or later through the API).
- **`<client><enrollment>` can't go in centralized `agent.conf`.** The API rejects the upload
  (`Invalid element in the configuration: 'enrollment'`). An agent that receives such a file anyway
  (copied straight into `shared/`) logs `(1207): Client remote configuration in
  'etc/shared/agent.conf' is corrupted` and doesn't restart. The API still reports its
  `group_config_status` as `synced`. `agentconf check` flags it.
- The effective configuration of an active agent, defaults included, comes from
  `GET /agents/{id}/config/agent/client` (`enrollment.enabled`, `enrollment.agent_name` only when set
  explicitly, `server[].max_retries`, `server[].retry_interval`). `enrollment check` reads it for every
  active agent.

Windows agents use the same XML in `C:\Program Files (x86)\ossec-agent\ossec.conf` **[unverified]**.

## 3. Why an agent with a valid key enrolls again

From `start_agent()` (identical in 4.14.10 and 4.14.11): when the agent loses its connection, or at
startup, it tries the handshake with remoted `max_retries` times (default 5), `retry_interval`
seconds apart (default 10). **If all of them fail and enrollment is enabled, it sends an enrollment
request to authd**, then tries the handshake once more, and the loop repeats.

So any period where **remoted doesn't accept the agent but authd answers** turns into a burst of
enrollments, about 40–60 s after the connections drop, all at the same moment because every agent
lost its connection at the same time:

- remoted stopped, crashed or slow to start while authd is already up;
- 1514 blocked by a firewall or load balancer while 1515 is open;
- a manager restart or upgrade where authd comes up well before remoted accepts agents.

Tested: with remoted stopped and authd up, the first requests came 41 s later. A plain manager
**upgrade 4.14.10 → 4.14.11 with 90 s of downtime caused no burst**: the agents did try to enroll at
the 60 s mark, but authd was down too, so nothing happened. authd started 3 s before remoted and the
agents reconnected 7 s after that. The burst needs a window where authd is up and remoted isn't. On a
real host, check that window in the manager's log (`enrollment log` lists `authd_started` and
`remoted_started`). Whether the package upgrade (deb/rpm) or a cluster opens a longer window is
**[unverified]**.

What each agent does when the burst hits depends on the name it sends:

| Agent | What happened (tested) |
|-------|------------------------|
| Hostname = registered name, no `<agent_name>` | Rejected: `Duplicate name 'alpha', rejecting enrollment.` Keeps its ID |
| Explicit `<agent_name>` = registered name | Rejected the same way. Keeps its ID |
| Hostname ≠ registered name, no `<agent_name>` | **Accepted as a new agent** under the hostname. It writes the new key to its `client.keys`, connects as the new ID, and the old ID goes disconnected |
| `<enrollment><enabled>no</enabled>` | Never asks. It keeps retrying 1514 and reconnects when remoted is back |

An agent that became a duplicate keeps asking on every later cycle, and is rejected while the new
entry is under an hour old.

## 4. What authd decides: `<auth><force>`

When a request uses a name (or, with `use_source_ip`, an IP) that already exists, authd either
rejects it or **deletes the existing agent and registers the name again under a new ID**. The
effective settings, defaults included, are in `GET /manager/configuration/auth/auth` (the plain
`section=auth` call shows only what `ossec.conf` sets). The defaults on 4.14.11:

```xml
<auth>
  <force>
    <enabled>yes</enabled>                                  <!-- replacement allowed at all -->
    <key_mismatch>yes</key_mismatch>                        <!-- only if the agent's key differs -->
    <disconnected_time enabled="yes">1h</disconnected_time> <!-- only if disconnected for this long -->
    <after_registration_time>1h</after_registration_time>   <!-- only if registered this long ago -->
  </force>
</auth>
```

All the conditions must allow the replacement. What the log says (tested unless noted):

| authd log | Meaning |
|-----------|---------|
| `Duplicate name 'X', rejecting enrollment. Agent 'N' can't be replaced since it is not disconnected.` | The existing agent is still active (or was when remoted stopped) |
| `... Agent 'N' has not been disconnected long enough to be replaced.` | Disconnected for less than `disconnected_time` (from the source; not seen in the lab) |
| `... Agent 'N' doesn't comply with the registration time to be removed.` | Registered less than `after_registration_time` ago |
| `... Agent 'N' key already exists on the manager.` | The agent sent the hash of the key it holds, and it matches: `key_mismatch` protects it |
| `Duplicate name. Removing old agent 'X' (id 'N').` then `Agent key generated for 'X'` | **Replaced**: the old ID is deleted and the same name gets a new ID |
| `Agent key generated for 'X' (requested by any)` alone | A new name: a new agent |
| `Invalid password provided by IP` | Password required and the agent has none (section 5) |

`key_mismatch` is what makes an agent's own-name re-enrollment harmless. With the time checks
disabled and `key_mismatch` at yes, the request was rejected (`key already exists`). With
**`key_mismatch` set to no, authd deleted the existing agents and gave them new IDs**, even though
they held valid keys. Keep it at yes.

## 5. Preventing duplicate enrollment

Pick per fleet; they combine.

| Option | Effect (tested) | Trade-off |
|--------|-----------------|-----------|
| **`<agent_name>` = the registered name** in each agent's `ossec.conf` where it differs from the hostname | A spurious enrollment is rejected as a duplicate name, and the agent keeps its ID | Needs a per-host edit and an agent restart. Relies on `key_mismatch` staying yes |
| **Password enrollment** (`<auth><use_password>yes</use_password>` and `etc/authd.pass` on the manager) | Agents without the password are refused (`Invalid password`) | New agents need the password. Agents installed with `WAZUH_REGISTRATION_PASSWORD` have `etc/authd.pass` and still enroll, so their names must be right too |
| **`<enrollment><enabled>no</enabled>`** on agents that are already registered | They never ask; they just keep reconnecting | An agent whose key is lost or deleted on the manager can't recover by itself: it needs a manual `agent-auth` |
| Keep `<force><key_mismatch>yes</key_mismatch>` | Own-name requests from agents holding a valid key are never turned into replacements | None |

Changing `<agent_name>` doesn't rename the agent on the manager. It only changes what the agent
would send if it enrolled again.

## 6. Detecting it

```bash
S=scripts/wazuh_api.py
python3 $S enrollment check              # per agent: would a fallback create a new agent? (exit 1 if any)
python3 $S enrollment duplicates         # entries that look like the same host (exit 1 if any)
python3 $S enrollment log --since 24h    # authd decisions: accepted, rejected (why), replaced, bursts
```

- `check` reads each active agent's effective `<client>` config. An agent is HIGH risk when
  enrollment is on and the name it would send (`<agent_name>`, else its hostname) differs from its
  registered name. It also reads authd's `<force>`: with `key_mismatch` at no, own-name agents are
  flagged too. Disconnected agents can't be read and are listed as not checked.
- `duplicates` groups agents by OS hostname (from `os.uname`, short and FQDN treated the same) and by
  "this agent's name is that agent's hostname". The oldest entry is marked as the likely original.
- `log` reads the manager's current `ossec.log` through the API (the API serves 500 lines a call; it
  pages up to `--limit`; rotated logs aren't included). `bursts_per_minute` shows minutes with
  `--burst` or more requests. `replaced` lists agents authd deleted. In a cluster, authd runs on
  the master **[unverified]**: point the API at it.

On the agent itself, its `ossec.log` shows the fallback: `Requesting a key from server`, `Using agent
name as: X`, then `Valid key received` or the manager's error.

## 7. Recovering the original IDs

The old entry is still in the manager's `client.keys` (it shows as disconnected). Put its line back
on the host, **then** delete the duplicate. In the other order, the host loses its connection and
enrolls yet again.

```bash
# 1. which entry does the host use now? Print ID and name only, never the key
ssh HOST "sudo awk '{print \$1, \$2}' /var/ossec/etc/client.keys"

# 2. stop the agent, overwrite its client.keys with the original line, start it
ssh HOST 'sudo systemctl stop wazuh-agent'
python3 $S enrollment key-line --agent 005 | ssh HOST 'sudo sh -c "cat > /var/ossec/etc/client.keys"'
#   or, with shell access to the manager:
#   ssh MANAGER "sudo grep '^005 ' /var/ossec/etc/client.keys" | ssh HOST 'sudo sh -c "cat > /var/ossec/etc/client.keys"'
ssh HOST 'sudo systemctl start wazuh-agent'

# 3. the original ID is active again, the duplicate disconnected
python3 $S get /agents -p agents_list=005,007 -p select=id,name,status

# 4. delete the duplicate (confirm first)
python3 $S delete /agents -p agents_list=007 -p status=all -p older_than=0s
```

- `enrollment key-line` gets the line from `GET /agents/{id}/key` (base64 of exactly the
  `client.keys` line; tested) and **refuses to write it to a terminal**, so the key never lands in
  the conversation or in scrollback. Writing with `cat >` keeps the file's owner and mode
  (`wazuh:wazuh 640` on the tested agent).
- Tested: after restoring, the agent connected as the old ID within seconds and the duplicate went
  disconnected.
- Alerts the duplicate sent stay in the indexer under its ID and name. If the ID is reused later
  (section 1), keep that in mind when filtering by `agent.id`.
- To fix the cause, apply section 5 before the next restart.

## 8. Workflow: manager upgrade or restart

1. **Before.** Run `enrollment check` and `enrollment duplicates`. Fix the HIGH-risk agents
   (section 5), or decide to watch them closely. Back up the manager's `etc/client.keys`,
   `etc/ossec.conf` and `etc/shared/` (without printing them).
2. **Keep the window short.** The fallback starts about `max_retries × retry_interval` (50 s by
   default) after agents lose the connection. If authd will be up well before remoted, block 1515 at
   the firewall or set `<auth><disabled>yes</disabled>` for the upgrade, and re-enable it afterwards
   **[unverified on a real upgrade]**.
3. **After.** Run `enrollment log --since 2h`. Any `accepted` entry you didn't expect is a duplicate,
   and any `replaced` entry is an agent that got a new ID. Then run `enrollment duplicates` and
   compare the agent count with the count from step 1.
4. **Recover** with section 7, then delete the duplicates.
5. **Report** to the user the timeline (`authd_started`, `remoted_started`, the bursts), which
   agents were affected and why (the name they sent), and what was changed. Present any explanation
   of *why* the window happened as a hypothesis until it has been reproduced.
