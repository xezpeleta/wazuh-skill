# Wazuh with fail2ban, CrowdSec and the host firewall (4.x)

How to combine local blocking tools with Wazuh without them fighting each other.

**Sources:** the official docs of each tool, fail2ban's shipped `jail.conf`, and the Wazuh 4.14.10
source. The fail2ban decoder it points to was tested on 4.14.10. Everything else here was **not**
tested on a live stack.

## Contents
1. Who should block what
2. Rules for combining them
3. Which Wazuh script blocks on this host?
4. fail2ban
5. CrowdSec
6. Reduce the attack surface first
7. Workflow

---

## 1. Who should block what

| Tool | Good at | Weak at |
|---|---|---|
| **fail2ban** | Fast bans on one host, from its own logs. Works when the manager is down | Each host is alone: no shared view |
| **CrowdSec** | Like fail2ban, plus shared reputation lists. Detection and blocking ("bouncers") are separate | Another service to run. Shares signals with its central service unless disabled |
| **Wazuh active response** | Reacting to any Wazuh rule, including correlated ones, and acting on another host | Needs the agent connected and the manager up. An agent restart lifts its blocks |
| **Firewall, VPN, key-only SSH** | Stopping the attempts before any log exists | Doesn't detect anything |

**Recommended default:** fail2ban or CrowdSec blocks brute force locally. Wazuh collects those bans,
correlates them across hosts, and uses active response only for what the local tool can't see. Use
Wazuh alone for blocking on hosts where you don't want another service.

## 2. Rules for combining them

- **One owner per kind of block.** If fail2ban bans SSH brute force on a host, don't also trigger
  `firewall-drop` on 5712 and 5763 there. Two tools hold separate rules and timers, so unbanning in one
  leaves the IP blocked by the other, and the user can't tell why.
- **One allowlist, copied everywhere.** Keep a single list of the manager, admin networks, VPN egress,
  scanners, monitoring and proxies, and put it in each tool:
  - fail2ban: `ignoreip`;
  - CrowdSec: an allowlist or whitelist parser;
  - Wazuh: `<global><white_list>`, one entry per tag.
- **Behind a reverse proxy, the source IP may be the proxy.** Blocking it blocks everyone. Make the
  application log the real client address first, trusting the forwarded header only from the proxy.
- **Don't turn one ban into a fleet-wide block** (`<location>all</location>`) without strict limits. A
  mistake, or a forged log line, then locks an address out everywhere.
- **Log content is attacker-controlled.** Usernames and URLs can imitate other log lines. Anchor the
  expressions that extract the IP.
- **Keep a way in:** console access, or an allowlisted admin address, before enabling any blocking.

## 3. Which Wazuh script blocks on this host?

Check the firewall before choosing: `systemctl is-active firewalld nftables ufw`, and
`iptables --version` (it prints `nf_tables` or `legacy`).

| Host | Script | Notes |
|---|---|---|
| iptables, or `iptables-nft` | `firewall-drop` | Adds DROP to `INPUT` and `FORWARD`. Tested |
| firewalld (RHEL and similar) | `firewalld-drop` | Adds a rich rule without `--permanent`, so a firewalld reload drops it |
| nftables with no `iptables` command | None built in | Custom script (`active-response.md` §7), or let fail2ban do it |
| Windows | `netsh.exe` | Windows Firewall must be on |

- **The failure is quiet:** when `iptables` is missing, `firewall-drop` logs `The iptables file ... is
  not accessible` in `active-responses.log` and still exits as a success. Always check the real firewall.
- `firewalld-drop` needs its own `<command>` with `<executable>firewalld-drop</executable>` and
  `<timeout_allowed>yes</timeout_allowed>`. A fresh install doesn't define it.
- Mixed fleet: a response with `<location>local</location>` runs the same script on every host that
  raises the alert. Use separate responses with `defined-agent`, or a custom script that picks the
  firewall.
- **Containers:** published ports pass through `FORWARD`, not `INPUT`. `firewall-drop` covers both.
  For fail2ban, see §4.

## 4. fail2ban

**Configuration.** Never edit `jail.conf`. Use `/etc/fail2ban/jail.local` or `jail.d/*.local`, which
are read last and win.

```ini
# /etc/fail2ban/jail.local
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 <ADMIN_NETWORK> <WAZUH_MANAGER_IP>
bantime  = 1h
findtime = 10m
maxretry = 5
# longer bans for addresses that come back
bantime.increment = true
bantime.maxtime   = 1w
# match the host's firewall; the upstream default is iptables-multiport
banaction          = nftables-multiport
banaction_allports = nftables-allports

[sshd]
enabled = true
# hosts that log only to the journal (no /var/log/auth.log)
backend = systemd
```

```ini
# /etc/fail2ban/fail2ban.local
[Definition]
dbpurgeage = 8d
```

- `<ADMIN_NETWORK>` and `<WAZUH_MANAGER_IP>` are placeholders for the user to fill in.
- **`dbpurgeage` is 1 day by default.** Increasing bans and `recidive` depend on remembered bans, so it
  must be longer than the longest period they look at.
- `bantime.increment` doubles each ban by default (1, 2, 4, 8...). Always set `bantime.maxtime`. With
  it on, the `recidive` jail is mostly redundant; `recidive` is still useful to ban an address on
  **all** ports.
- On firewalld hosts use `firewallcmd-ipset`. Distribution packages often set the right `banaction`
  already, so look before overriding it.
- For published container ports, the jail needs `chain = DOCKER-USER` (iptables actions); the default
  `INPUT` chain never sees that traffic.

**Check:** `fail2ban-client -t` (config), `fail2ban-client status sshd` (bans), `fail2ban-regex
<log> <filter>` (does the filter match?), and the firewall itself. To unban:
`fail2ban-client set sshd unbanip IP`.

**Send bans to Wazuh.** Collect `/var/log/fail2ban.log` with the `out_format` in `agent-config.md` §5,
and use the decoder and rules in `rules-decoders-4x.md` §7.
- Decoders found online match `[pid]: NOTICE [jail]` on the half-parsed line. They work until another
  decoder claims the line.
- Don't tag `Ban` as `authentication_failed` or `Unban` as `authentication_success`, as one popular
  guide does. A ban isn't a login: it would feed the brute-force rules and monitors, and make an
  unban look like a successful login.
- A level-3 to 5 alert per ban is enough. On an internet-facing host, bans are routine.

**What to alert on:**
- The same IP banned on several hosts: recipe (b) in `monitors-and-retention.md` §5, filtered on
  your ban rule (`rule.id: 100841` in the example).
- A successful login from an IP that was banned recently.
- fail2ban going silent or stopping: recipe (c), filtered on its log location.

**Hosts without `/var/log/auth.log`:** Wazuh needs the journal as well, or it never sees the SSH
failures. Agents support it natively (check that yours does: it's in the 4.14 docs):

```xml
<localfile>
  <location>journald</location>
  <log_format>journald</log_format>
  <filter field="_SYSTEMD_UNIT">^ssh.service$|^sshd.service$</filter>
</localfile>
```

Don't collect both the journal and `auth.log` for the same service: every failure counts twice, and
brute-force rules fire at half the attempts.

## 5. CrowdSec

CrowdSec documents a one-way integration: its alerts go to Wazuh
(<https://www.crowdsec.net/blog/crowdsec-and-wazuh-integration>). It asks for CrowdSec 1.6.3+ and
Wazuh 4.9.0+.

1. On the CrowdSec host, a `file` notification plugin (`/etc/crowdsec/notifications/file.yaml`) writes
   each alert as one JSON line under a `crowdsec` key. `profiles.yaml` must reference it by its `name`.
2. The Wazuh agent on that host collects the file with `<log_format>json</log_format>`.
3. Rules on the manager match `<decoded_as>json</decoded_as>` and
   `<field name="crowdsec.program">crowdsec</field>`.

Change these parts of the published example:
- **The path.** It writes to `/tmp/crowdsec_alerts.json`, where other local users could interfere. Use
  a directory only root can write to, such as `/var/log/crowdsec/`.
- **The level.** It gives every CrowdSec alert level 12. Use 3 to 5 for routine bans and keep high
  levels for what needs a person.
- **The rule ids** (100002, 100003). Check they're free.

Detection alone blocks nothing: CrowdSec needs a **bouncer** installed. To replace fail2ban safely, run
CrowdSec without a bouncer first, compare both for a while, then switch. Never leave both blocking.

## 6. Reduce the attack surface first

Blocking brute force treats a symptom. In order of value:
1. Key-only SSH (`PasswordAuthentication no`, and `KbdInteractiveAuthentication no` unless it provides
   MFA), and no root login. Confirm key access works in a second session before closing the first.
2. Admin services reachable only through a VPN or from known addresses.
3. Automatic security updates.
4. MFA on anything with a web login.

Wazuh can measure most of this: `sca failing --group G` shows which hosts miss which settings.

A slow or distributed attack stays under every per-IP limit. Detect it with the cross-host monitors,
and with success after failures (`rules-decoders-4x.md` §7).

## 7. Workflow

1. Take stock per host: which tool already blocks, which firewall is active, where the logs are, and
   what's in front of it (proxy, NAT, containers).
2. Agree with the user which tool owns blocking, and on the allowlist. Both are their decision.
3. Set up visibility first: bans decoded and alerting in Wazuh, no new blocking.
4. Measure: `alerts top data.srcip --since 7d --where rule.id=<ban rule>`. Look for internal addresses
   and known partners.
5. Pilot the blocking on one host (a change: confirm it). Test with an address you control that isn't
   your own session, and check the block **and** the unblock in the firewall.
6. Roll out, then report the owner of each block, the allowlist, the durations and how to unban.
