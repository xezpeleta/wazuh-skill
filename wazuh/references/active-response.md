# Active response (4.x)

> **5.x is different:** the `<active-response>` blocks, `PUT /active-response` and these scripts are gone.
> See `wazuh-5x.md` §8.

Active response (AR) runs a script on an agent, or on the manager, when an alert matches. The usual
example is `firewall-drop`, which blocks the alert's `srcip` in the host's firewall. It is the one
Wazuh feature that changes production hosts on its own, so a bad trigger can lock out users,
admins or the manager itself.

Everything here was tested on Wazuh 4.14.10 with a real agent (`firewall-drop` on iptables), using
`scripts/wazuh_api.py ar`. Anything else is marked **[unverified]**.

## Contents
1. How it fits together
2. Configuration
3. Triggers: what each one really matches
4. Timeouts, duplicates, restarts and repeat offenders
5. Allowlist
6. Running a response by hand (API)
7. Custom scripts: the JSON protocol
8. Evidence: logs and alerts
9. Workflow

---

## 1. How it fits together

1. An alert is generated on the manager.
2. analysisd checks every enabled `<active-response>` block in the **manager's** `ossec.conf`. If
   the block's trigger matches and the `srcip` isn't allowlisted, it sends the command to the
   location the block names.
3. On the agent, `wazuh-execd` runs `active-response/bin/<executable>` and writes a JSON message to
   the script's stdin.
4. The script logs to `/var/ossec/logs/active-responses.log` on the host. The agent reads that file
   by default, so blocks and unblocks come back as alerts 651/652.

On a fresh 4.14.10 install, the `<command>` entries exist (`firewall-drop`, `host-deny`,
`route-null`, `disable-account`, `restart-wazuh`, `netsh`, `win_route-null`) but **no
`<active-response>` block does**, so nothing runs automatically. The API then answers
`GET /manager/configuration?section=active-response` with error 1106 ("section not present").
Agents have AR enabled (`<disabled>no</disabled>`).

The scripts in the agent's `active-response/bin` include `firewall-drop` (iptables), `firewalld-drop`,
`host-deny` (`/etc/hosts.deny`), `route-null`, `disable-account`, `pf`, `ipfw`, `npf` and
`restart-wazuh`. On Windows, `netsh.exe` and `route-null.exe` **[unverified]**. `firewall-drop` needs
`iptables` on the host: the agent's container image didn't have it. Without it, the script only logs
`not accessible` and exits as a success. For firewalld and nftables hosts, and for hosts that
already run fail2ban or CrowdSec, read `host-protection.md` first.

## 2. Configuration

It goes in the manager's `ossec.conf`, never in `agent.conf`:

```xml
<ossec_config>
  <active-response>
    <disabled>no</disabled>                 <!-- the docs call it mandatory; blocks without it also worked -->
    <command>firewall-drop</command>        <!-- a <command><name> -->
    <location>local</location>              <!-- local | server | defined-agent (+ <agent_id>) | all -->
    <rules_group>authentication_failures</rules_group>
    <timeout>600</timeout>                  <!-- seconds; then the same script is called with "delete" -->
  </active-response>
</ossec_config>
```

- `local` runs it on the agent that produced the alert, `server` on the manager, `defined-agent` on
  `<agent_id>`, and `all` on **every** agent.
- Edit through the API:
  1. `get /manager/configuration -p raw=true -o ossec.conf`. Use `-o`: stdout is redacted, and the
     upload refuses a redacted file. The file holds secrets, so don't print it. Keep a copy as backup.
  2. Add a new `<ossec_config>` block at the end. The file already has several; don't `sed` the last
     `</ossec_config>`.
  3. `put /manager/configuration --data-file ossec.conf --content-type application/octet-stream`.
  4. `get /manager/configuration/validation`, then `put /manager/restart`.
- **The API validates on upload and keeps the old file when the new one is wrong**:
  - an unknown command gives `(1303) Invalid command`;
  - a bad location gives `(1302)`;
  - `defined-agent` without `<agent_id>` gives `(1304) No agent defined`.
- **It accepts a block with no trigger, which then never fires.** Tested with a logging script: no
  executions across all alerts. `ar check` reports it as an ERROR.

## 3. Triggers: what each one really matches

| Element | Behaviour (verified) |
|---|---|
| `<rules_id>` | Exact rule ids, comma-separated. Watch for sibling rules: sshd brute force is **5712** for non-existent users (built on 5710) and **5763** for existing users (built on 5760). A block on 5763 alone missed every invalid-user attack. |
| `<rules_group>` | **Substring** match on the rule's groups. `authentication_failures` matched 5712 and 5763. `authentication_fail` also matched `authentication_failed`, so it would block on a **single** failed login (5710, 5760). Use the full group name, and check with `ar check`, which lists every group it matches. |
| `<level>` | Alerts of level **≥ N**: `<level>7</level>` fired on 5712 (level 10) and not on 5710 (level 5). On 4.14.10, level ≥ 7 covers 1215 loaded rules, so it's almost never what you want for a blocking response. |

How several trigger kinds combine in one block is **[unverified]**. Use one kind per block.

The trigger rule must put the address in `data.srcip`, because that's what `firewall-drop`,
`host-deny` and `route-null` read. `ar check` with an indexer counts how many recent matching alerts
lack `data.srcip`.

## 4. Timeouts, duplicates, restarts and repeat offenders

- **Unblocking:** with `<timeout>N</timeout>`, execd calls the script again with `"command":"delete"`
  after N seconds, which produces alert 652. Without a timeout, the block is **permanent**.
- **Duplicates:** if the same key (the IP) is already blocked, execd answers the script's
  `check_keys` with `abort`, so no duplicate firewall rule is added. **Alert 651 is still raised**
  for the aborted attempt, so 651 counts overstate blocks.
- **`timeout` vs the rule's `ignore`:** stock brute-force rules have `ignore="60"`. During those 60 s
  the rule doesn't fire again for anyone: a second burst got its single-failure alerts but no
  brute-force alert. If the timeout is
  at most the `ignore`, an IP unblocked early can try again without being detected until the ignore
  window ends. Keep timeouts well above it (`ar check` warns).
- **An agent restart lifts every timed block early.** execd logs `Shutdown received. Deleting
  responses.` and runs `delete` for all pending timeouts. Pushing `agent.conf` restarts agents, and so
  do upgrades. Tested: two blocks with 300 s timeouts were lifted after under a minute by an
  `agent.conf` push. Re-blocking depends on the attacker retrying.
- **Repeat offenders:** `<repeated_offenders>1,5</repeated_offenders>` (minutes, per repeat) in the
  **agent's local `ossec.conf`** `<active-response>` block works. Tested: base timeout 30 s, second
  block of the same IP 61 s. The same setting in **`agent.conf` was ignored** (the second block
  stayed at 30 s), and the API's `GET /agents/{id}/config/com/active-response` doesn't show it either
  way.

## 5. Allowlist

`<white_list>` in the manager's `<global>` takes IPs, a hostname regex such as
`^localhost.localdomain$`, and CIDRs according to the docs (only a single IP was tested). An
allowlisted source got the alert (5763) but no response and no 651.
The default list has only `127.0.0.1` and `^localhost.localdomain$`. Before enabling any blocking
response, add:
- the manager(s);
- admin and jump hosts, VPN egress;
- vulnerability scanners and monitoring systems;
- load balancers and reverse proxies, whose address may be the `srcip` of every user.

`ar check` previews which internal addresses (RFC 1918, loopback, link-local, CGNAT) a block would
have hit over the last N days. TEST-NET ranges don't count as internal.

## 6. Running a response by hand (API)

`PUT /active-response?agents_list=001` with a body
`{"command": NAME, "arguments": [], "alert": {"data": {"srcip": "IP"}}}`. NAME rules:
- **A configured response is addressed as command plus timeout**, e.g. `firewall-drop600`. Plain
  `firewall-drop` is refused ("The command used is not defined in the configuration"), even though
  the `<command>` exists. That response is undone after its timeout like an automatic one.
- **`!<executable>`** (e.g. `!firewall-drop`) runs the script directly, with **no timeout: the block
  is permanent**.
- **The API can't unblock.** `"arguments": ["delete"]` just becomes `extra_args`, and the script
  ran `add` again, adding a second DROP rule. To remove a block, run the script's `delete` on the host
  (as root, from `/var/ossec`):

  ```bash
  echo '{"version":1,"origin":{"name":"manual","module":"active-response"},"command":"delete","parameters":{"extra_args":[],"alert":{"data":{"srcip":"IP"}},"program":"active-response/bin/firewall-drop"}}' \
    | active-response/bin/firewall-drop
  ```

  Repeat it once per duplicate rule, then check with `iptables -S INPUT`.

`ar run` resolves NAME for you. It refuses allowlisted IPs, and needs `--yes` for internal addresses
or for a permanent block.

## 7. Custom scripts: the JSON protocol

A script is `active-response/bin/<executable>` on the agent, owned by `root:wazuh`, mode 750. On the
manager it needs a `<command>` (with `<timeout_allowed>yes</timeout_allowed>` if a block uses a
timeout) and an `<active-response>` block. execd writes one JSON line to stdin:

```json
{"version":1,"origin":{"name":"node01","module":"wazuh-execd"},"command":"add",
 "parameters":{"extra_args":[],"alert":{ ...the full alert: rule, agent, data.srcip, full_log... },
               "program":"active-response/bin/firewall-drop"}}
```

The stock scripts are **stateful**:
1. execd sends `add`.
2. The script prints `{"version":1,"origin":{"name":"<script>","module":"active-response"},
   "command":"check_keys","parameters":{"keys":["<ip>"]}}` and reads the reply.
3. execd answers `continue` (act) or `abort` (already active for that key).
4. After the timeout, the script receives `delete`.

**A script that reads only the first line and never sends `check_keys` gets no `delete`.** Tested: a
30 s timeout produced no `delete` within 2.5 minutes. So any custom script that should undo itself
must implement the handshake. Write your own log line to `active-responses.log` too, or nothing
shows up in alerts (generic rule 657 matches logged `add`/`delete` JSON).

## 8. Evidence: logs and alerts

- On the host: `/var/ossec/logs/active-responses.log` (`Starting`, the JSON messages, `Ended` or
  `Aborted`) and the firewall itself (`iptables -S INPUT`).
- In the indexer:
  - 651 "Host Blocked by firewall-drop Active Response" and 652 "Host Unblocked";
  - 653/654 for host-deny, 655/656 for route-null, 657 generic;
  - all of them in group `active_response`.

  Fields: `data.srcip`, `data.command` (add/delete), `data.parameters.program`, and
  `data.parameters.alert.rule.id` (the trigger rule; empty for manual runs).

  `ar history --since 24h [--srcip IP] [--agent NAME]` lists them, plus the pairs whose last event is
  `add`. That list is a hint, not proof: aborted duplicates log `add`, and permanent or custom blocks
  may log nothing. Confirm on the host.

## 9. Workflow

1. `ar list`: commands, blocks, allowlist. `ar check` lints the live config and previews impact.
2. Design the response with the user:
   - Use exact rule ids or exact group names, and include all sibling rules (5712 + 5763).
   - Set a timeout well above the trigger rule's `ignore` (10–60 minutes is common).
   - Use `location local`.
   - Fill the allowlist first.
3. Write the new `ossec.conf` and run `ar check new.conf --since 30d`. Read the impact preview: how
   many alerts and IPs it would have acted on, which internal addresses, and how many alerts lack
   `srcip`. That preview is the main argument to show the user.
4. Upload, validate and restart (a change: confirm first). Pilot it on one agent first with
   `location defined-agent` + `<agent_id>`, then switch to `local`.
5. Prove it end to end on the pilot agent:
   - Write synthetic lines into a log it reads, with a TEST-NET source (`203.0.113.x`), enough to
     trigger the rule.
   - Check that the IP appears in `iptables -S INPUT` on the host, and that `ar history --srcip
     203.0.113.x` shows the add.
   - After the timeout, check that the rule is gone and the history shows the delete.
6. Report the blocks, triggers, timeout and allowlist, the impact preview numbers, and the
   end-to-end evidence. Also say that agent restarts lift active blocks.
