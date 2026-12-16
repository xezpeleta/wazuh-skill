# Agent configuration: agent.conf, FIM, SCA

## Contents
1. How centralized configuration works
2. Safe edit workflow (`wazuh_api.py agentconf`)
3. agent.conf syntax and filters
4. FIM (syscheck) recipes
5. Log collection (localfile) recipes
6. SCA: reading results and reporting
7. FIM data and scans through the API

---

## 1. How centralized configuration works

- Each agent group has a shared `agent.conf` on the manager
  (`/var/ossec/etc/shared/<group>/agent.conf`). Agents in the group download it on keep-alive and
  **restart automatically** when it changes. Nobody needs to log in to the agents.
- The agent's local `ossec.conf` still applies. `agent.conf` settings are applied on top of it:
  for lists like `<directories>` and `<localfile>` they **add** entries, and for the same directory
  or option the shared setting wins.
- An agent in several groups gets the files merged in the order the groups were assigned; later
  groups override earlier ones. Check an agent's groups with `get /agents -p agents_list=ID -p select=group`.
- Sync status: `agentconf status GROUP` (`group_config_status: synced | not synced`). Agents that
  are disconnected stay "not synced" until they come back. `synced` only means the agent received the
  file: an agent that rejects it logs `(1207) ... remote configuration ... is corrupted` and doesn't
  restart, and the API still says `synced` (tested on 4.14.10).
- Enrollment settings (`<client><enrollment>`, `<agent_name>`) can't be set here: the API rejects them.
  They go in each agent's own `ossec.conf`. See `enrollment-and-upgrades.md`.
- Windows and Linux agents can share a group. Use `os` filters (§3) so Linux paths don't end
  up on Windows.

## 2. Safe edit workflow

```bash
S=scripts/wazuh_api.py
python3 $S agentconf get db -o db-agent.conf       # 1. always start from the live file
# 2. edit db-agent.conf (add to it, don't rewrite it from scratch)
python3 $S agentconf check db-agent.conf           # 3. offline lint
python3 $S agentconf put db db-agent.conf          # 4. lint + backup + diff + upload (needs user OK)
python3 $S agentconf status db                     # 5. watch agents sync
```
- `put` replaces the **whole** file, so keep everything that was there. It refuses a file that drops
  existing lines unless `--allow-removals` is given. Use that flag only when the user asked to
  remove something, and show the diff.
- `agentconf get` without `-o` redacts secrets, so it's only for reading. `put` refuses a redacted file.
- The backup lands in `./wazuh-backups/agent.conf.<group>.<timestamp>.bak`. Mention its path.
- To verify the result on a specific agent once it has synced, run
  `get /agents/ID/config/syscheck/syscheck` (live config as the agent reports it) and check that
  the new paths or ignores are there.
- Changing one group affects every agent in it. Say how many agents that is
  (`get /groups/G/agents -p select=name`) before asking for the OK.

## 3. Syntax and filters

```xml
<agent_config>                                <!-- applies to every agent in the group -->
  <syscheck> ... </syscheck>
</agent_config>

<agent_config os="Linux">                     <!-- os: substring of the agent's OS name/platform -->
  <localfile> ... </localfile>
</agent_config>

<agent_config os="Windows">
  <localfile><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format></localfile>
</agent_config>

<agent_config name="db-01|db-02">             <!-- name: agent name regex -->
  ...
</agent_config>

<agent_config profile="payroll">              <!-- profile: matches <config-profile> set on the agent -->
  ...
</agent_config>
```
Valid sections inside `<agent_config>`: `syscheck`, `rootcheck`, `localfile`, `wodle`, `sca`,
`client_buffer`, `labels`, `active-response`, `socket`. Manager-only settings (`global`, `alerts`,
`remote`, `ruleset`, `vulnerability-detection`, `cluster`) are **not** valid here; they belong in the
manager's ossec.conf.

The `active-response` section is accepted in `agent.conf`, but `repeated_offenders` set there was
ignored on 4.14.10. It only worked in the agent's local `ossec.conf`. Response blocks
(`<command>`, triggers, `<timeout>`) live in the manager's `ossec.conf`. See
`references/active-response.md`. Pushing `agent.conf` restarts the agents, which lifts every timed
active-response block on them.

## 4. FIM (syscheck) recipes

```xml
<syscheck>
  <!-- monitor a directory in real time and keep text diffs -->
  <directories realtime="yes" report_changes="yes">/etc/payroll</directories>

  <!-- who-data: records the user and process behind each change (Linux: auditd or eBPF, see below; Windows uses SACLs) -->
  <directories whodata="yes">/etc/sudoers.d,/etc/ssh</directories>

  <!-- exclude churn: exact path, or a regex with type="sregex" -->
  <ignore>/var/lib/app/tmp</ignore>
  <ignore type="sregex">^/var/lib/app/cache/</ignore>
  <ignore type="sregex">\.log$|\.swp$</ignore>

  <!-- don't store diffs for secrets -->
  <nodiff>/etc/payroll/db.secret</nodiff>

  <!-- scheduled scan interval in seconds (default 43200 = 12 h) -->
  <frequency>43200</frequency>
</syscheck>
```
- `<directories>` attributes: `realtime`, `whodata`, `report_changes`, `check_all` (default yes),
  `check_sum`, `check_size`, `check_owner`, `check_group`, `check_perm`, `check_mtime`, `check_inode`,
  `restrict` (regex of files inside the directory to watch), `tags`, `recursion_level`,
  `follow_symbolic_link`, `diff_size_limit`.
- `whodata` already implies real-time; don't set both. On Linux there are two
  providers:
  - `audit` (the default) needs `auditd` installed and running. Mention that when adding whodata,
    because without auditd it falls back to real-time with no user information.
  - `ebpf` needs no auditd, but a kernel with BPF ring buffer and BTF (5.8+, or a backport such as RHEL
    8.10). Enable it with `<whodata><provider>ebpf</provider></whodata>` inside `<syscheck>`. It applies
    to every whodata directory. If its health check fails, the agent logs 6959 and uses `audit`
    instead. From the 4.14 docs **[unverified]**. Releases up to 4.14.11 fixed wrong users and missed
    events in this mode, so use a recent agent. Process names are short (`bash`, not `/usr/bin/bash`).
- `report_changes` before 4.14.10 follows symlinks (CVE-2026-147489), so a user who can write in the
  directory could expose root's files. Upgrade the agent first, and use it only where needed.
- Silencing noisy directories is better done with `<ignore>` here than with a level-0 rule. The
  files then aren't hashed or sent at all, which saves agent CPU and manager events.
- Ignoring a path stops alerts for every change in it. Keep the regex as narrow as the noise (cache
  files, not the whole app directory) and say what goes unmonitored as a result.
- `realtime` works on directories only, not single files. To watch one file, monitor its directory
  with `restrict="filename$"`.

## 5. Log collection (localfile) recipes

```xml
<localfile>
  <log_format>syslog</log_format>                 <!-- one event per line -->
  <location>/var/log/payroll/app.log</location>
</localfile>
<localfile>
  <log_format>json</log_format>
  <location>/var/log/app/*.json</location>        <!-- wildcards allowed -->
  <label key="app">payroll</label>                 <!-- extra fields in each event -->
</localfile>
<localfile>
  <log_format>multi-line-regex</log_format>       <!-- Java stack traces etc. -->
  <multiline_regex match="start">^\d{4}-\d\d-\d\d</multiline_regex>
  <location>/var/log/payroll/app.log</location>
</localfile>
<localfile>
  <log_format>full_command</log_format>           <!-- periodic command output as an event -->
  <command>ss -tulpn</command>
  <alias>listening-ports</alias>
  <frequency>3600</frequency>
</localfile>
```
In `agent.conf`, `command`/`full_command` only run when the agent allows remote commands
(`logcollector.remote_commands=1` in the agent's `local_internal_options.conf`), so say so. That lets
the manager run anything as root there. The same block in the agent's own `ossec.conf` doesn't need it.

**Give a log a real syslog header with `out_format`.** Use this when an application log has its
own header that looks like syslog (`2026-12-11 23:31:43,041 fail2ban.actions [813551]: ...`), so
the pre-decoder half-parses it, or when you want decoders keyed on `program_name`. See
`rules-decoders-4x.md` §7.

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/fail2ban.log</location>
  <out_format>$(timestamp) $(hostname) fail2ban: $(log)</out_format>
</localfile>
```

This was verified on 4.14.10. The event arrives as `Dec 12 11:54:02 web01 fail2ban: <original line>`,
the pre-decoder sets `program_name=fail2ban`, and the full original line stays available to
decoders. Keep the default `$(timestamp)`: it renders in the classic syslog format, which the
pre-decoder recognises.

**Rolling a `<localfile>` out to many hosts**: put it in the group's `agent.conf` with
`agentconf put` (§2: backup, diff, check). Don't run a shell loop over each host's `ossec.conf`.
`ossec.conf` often has several `<ossec_config>` blocks, so `sed` on `</ossec_config>` inserts the
block several times. When the hosts aren't in a suitable group yet, create one, move **one pilot
agent** into it, confirm events arrive decoded (logtest, then `alerts`/archives), and only then
add the rest.

## 6. SCA

```bash
python3 $S sca scores --group linux-web                 # per-agent score, pass/fail counts, last scan
python3 $S sca failing --group linux-web --size 10      # checks failing on the most agents, with remediation
python3 $S get /sca/001/checks/cis_ubuntu22-04 -p result=failed -p select=id,title,rationale,remediation
```
- For a compliance report, group by check, not by agent: "Ensure auditd is installed fails on
  12/12 web servers" is actionable. Give the remediation text and how many hosts each fix helps.
- Agents without results (never connected, disconnected for a long time, Windows without the Linux
  policy) are listed under `skipped`. Report them as coverage gaps; don't drop them silently.
- SCA rescans on its own interval (default 12 h). After a fix, the score changes at the next scan,
  or sooner if the agent restarts.
- SCA policies are configured under `<sca>` in agent.conf (`<policies><policy>...</policy></policies>`,
  `<interval>`), and custom policies are YAML files shipped to the agents.

## 7. FIM data and scans through the API

| Task | Call |
|---|---|
| Files tracked on an agent | `get /syscheck/ID -p search=/var/lib -p limit=50` |
| Most-changed files | `get /syscheck/ID -p sort=-changes -p limit=20` (where supported) or count alerts: `alerts top syscheck.path --where agent.name=X` |
| Trigger a scan | `put /syscheck -p agents_list=001,002` (needs OK: it costs CPU on the agents) |
| Last scan time | `get /syscheck/ID/last_scan` |
| Clear an agent's FIM DB | `delete /syscheck/ID` (rarely needed, so confirm first) |
