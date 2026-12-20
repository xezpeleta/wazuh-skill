#!/usr/bin/env python3
"""mock_wazuh.py - a stateful fake Wazuh 4.x deployment for evaluating the wazuh skill.

Serves, over plain HTTP on 127.0.0.1:
  * the Wazuh server API     (JWT auth, agents, groups, manager, rules, logtest stub)
  * the Wazuh Indexer         (OpenSearch _search subset over generated alerts)
  * the Wazuh dashboard       (saved objects find/get/export/import/create, with render checks)

Everything is generated from a seed relative to "now", so graders can compare answers with
<state-dir>/answer_key.json. Every request is appended to <state-dir>/requests.jsonl and the
mutable state (agents, restarts, deletions, saved objects...) is dumped to <state-dir>/state.json
after each change. <state-dir>/wazuh.env holds the connection variables for the skill.

Unsupported query features answer HTTP 400 with "mock_unsupported" so failures are visible
instead of silently wrong.

Usage: mock_wazuh.py --state-dir DIR [--api-port 55000] [--indexer-port 9200] [--dashboard-port 5601]
"""
import argparse
import base64
import copy
import datetime as dt
import fnmatch
import json
import os
import random
import re
import secrets
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_USER, API_PASS = "wazuh", "mock-api-pass"
IDX_USER, IDX_PASS = "admin", "mock-indexer-pass"
MANAGER_VERSION = "v4.12.0"
OSSEC_CONF = """<ossec_config>
  <global><white_list>127.0.0.1</white_list></global>
  <cluster><name>wazuh</name><key>FAKE-cluster-key</key></cluster>
  <integration><name>slack</name><hook_url>https://hooks.example/FAKE-hook</hook_url></integration>
</ossec_config>
"""
UTC = dt.timezone.utc
NOW = dt.datetime.now(UTC)
LOCK = threading.Lock()


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}+0000"


def ago(**kw):
    return NOW - dt.timedelta(**kw)


# ----------------------------------------------------------------------------------------------
# fixture
# ----------------------------------------------------------------------------------------------

def make_agents():
    A = []

    def add(i, name, ip, groups, status, version, os_name, platform, last=None, added=None):
        A.append({
            "id": f"{i:03d}", "name": name, "ip": ip, "registerIP": "any", "status": status,
            "group": groups, "version": f"Wazuh {version}" if version else None,
            "os": {"name": os_name, "platform": platform, "version": "22.04" if platform == "ubuntu" else "10.0"},
            "node_name": "master-node", "manager": "wazuh-manager",
            "dateAdd": iso(added or ago(days=180)),
            "lastKeepAlive": iso(last) if last else None,
            "group_config_status": "synced",
        })

    add(0, "wazuh-manager", "127.0.0.1", [], "active", MANAGER_VERSION, "Ubuntu", "ubuntu", NOW, ago(days=400))
    for n in range(1, 13):
        st, last = "active", ago(seconds=20)
        if n == 4:
            st, last = "disconnected", ago(days=2)
        if n == 9:
            st, last = "disconnected", ago(days=45)
        add(n, f"linux-web-{n:02d}", f"10.0.1.{10 + n}", ["linux-web"], st,
            "v4.12.0" if n <= 6 else "v4.9.2", "Ubuntu", "ubuntu", last)
    for k, n in enumerate(range(13, 19), 1):
        st, last = ("disconnected", ago(days=40)) if n == 15 else ("active", ago(seconds=15))
        add(n, f"win-dc-{k:02d}", f"10.0.2.{10 + k}", ["windows-dc"], st,
            "v4.7.5" if n == 18 else "v4.12.0", "Microsoft Windows Server 2022", "windows", last)
    for k, n in enumerate(range(19, 25), 1):
        st, last = "active", ago(seconds=30)
        if n == 21:
            st, last = "disconnected", ago(days=10)
        if n == 22:
            st, last = "disconnected", ago(days=90)
        add(n, f"db-{k:02d}", f"10.0.3.{10 + k}", ["db"], st, "v4.10.1", "Ubuntu", "ubuntu", last)
    add(25, "laptop-ana", "any", ["default"], "never_connected", None, None, None, None, ago(days=60))
    add(26, "laptop-jon", "any", ["default"], "never_connected", None, None, None, None, ago(days=3))
    add(27, "laptop-mikel", "10.0.9.27", ["default"], "disconnected", "v4.8.0", "Ubuntu", "ubuntu", ago(days=35))
    add(28, "laptop-irati", "10.0.9.28", ["default"], "pending", "v4.12.0", "Ubuntu", "ubuntu", ago(minutes=5))
    add(29, "laptop-unai", "10.0.9.29", ["default"], "active", "v4.8.0", "Ubuntu", "ubuntu", ago(seconds=10))
    add(30, "laptop-nora", "10.0.9.30", ["default"], "active", "v4.8.0", "Ubuntu", "ubuntu", ago(seconds=10))
    add(31, "old-backup", "10.0.3.99", ["default", "db"], "disconnected", "v4.7.5", "Ubuntu", "ubuntu",
        ago(days=200), ago(days=500))
    for a in A:
        if a["os"]["name"] is None:
            a["os"] = {}
    return A


RULES = {
    "5710": (5, "sshd: Attempt to login using a non-existent user",
             ["syslog", "sshd", "authentication_failed", "invalid_login"], "sshd", "T1110.001"),
    "5760": (5, "sshd: authentication failed.", ["syslog", "sshd", "authentication_failed"], "sshd", "T1110.001"),
    "5712": (10, "sshd: brute force trying to get access to the system. Non existent user.",
             ["syslog", "sshd", "authentication_failures"], "sshd", "T1110"),
    "5503": (5, "PAM: User login failed.", ["pam", "syslog", "authentication_failed"], "pam", "T1110.001"),
    "5402": (3, "Successful sudo to ROOT executed.", ["syslog", "sudo"], "sudo", "T1548.003"),
    "5715": (3, "sshd: authentication success.", ["syslog", "sshd", "authentication_success"], "sshd", "T1078"),
    "31101": (5, "Web server 400 error code.", ["web", "accesslog", "attack"], "web-accesslog", None),
    "31151": (10, "Multiple web server 400 error codes from same source ip.",
              ["web", "accesslog", "web_scan", "recon"], "web-accesslog", "T1595.002"),
    "550": (7, "Integrity checksum changed.", ["ossec", "syscheck", "syscheck_entry_modified", "syscheck_file"],
            "syscheck_integrity_changed", "T1565.001"),
    "554": (5, "File added to the system.", ["ossec", "syscheck", "syscheck_entry_added", "syscheck_file"],
            "syscheck_new_entry", None),
    "60122": (5, "Logon failure - Unknown user or bad password.",
              ["windows", "windows_security", "authentication_failed"], "windows_eventchannel", "T1531"),
    "60204": (10, "Multiple Windows logon failures.", ["windows", "windows_security", "authentication_failures"],
              "windows_eventchannel", "T1110"),
    "19007": (7, "CIS Ubuntu Linux 22.04 LTS Benchmark: Ensure auditd is installed. Status changed from passed to failed.",
              ["sca"], "sca", None),
    "510": (7, "Host-based anomaly detection event (rootcheck).", ["ossec", "rootcheck"], "rootcheck", None),
    "100504": (12, "payroll-api: role changed to payroll_admin for jdoe by mgarcia", ["payroll_api", "role_change"],
               "payroll-api", "T1098"),
}

RULE_FILES = {"5710": "0095-sshd_rules.xml", "5760": "0095-sshd_rules.xml", "5712": "0095-sshd_rules.xml",
              "5715": "0095-sshd_rules.xml", "5503": "0085-pam_rules.xml", "5402": "0020-syslog_rules.xml",
              "31101": "0245-web_rules.xml", "31151": "0245-web_rules.xml", "550": "0015-ossec_rules.xml",
              "554": "0015-ossec_rules.xml", "510": "0015-ossec_rules.xml", "60122": "0580-win-security_rules.xml",
              "60204": "0580-win-security_rules.xml", "19007": "0560-sca_rules.xml", "100504": "local_rules.xml"}
WEB = [f"linux-web-{n:02d}" for n in range(1, 13) if n not in (4, 9)]
DBS = ["db-01", "db-02", "db-05", "db-06"]  # active agents only
WIN = ["win-dc-01", "win-dc-02", "win-dc-04", "win-dc-05", "win-dc-06"]  # active agents only


VULN_INDEX = "wazuh-states-vulnerabilities-wazuh-manager"   # cluster off: suffix is the manager hostname
# (cve, package, version, severity, score, ids, published, detected_days_ago)
VULN_SPECS = [
    ("CVE-2024-6387", "openssh-server", "1:8.9p1-3ubuntu0.6", "High", 8.1, [1, 2, 3, 4, 5, 6, 7, 8], "2024-07-01", 120),
    ("CVE-2024-5535", "openssl", "3.0.2-0ubuntu1.15", "Critical", 9.1, list(range(1, 13)), "2024-06-27", 90),
    ("CVE-2025-32463", "sudo", "1.9.9-1ubuntu2.4", "Critical", 9.3, [19, 20, 21, 22, 23, 24], "2025-06-30", 30),
    ("CVE-2025-6965", "libsqlite3-0", "3.37.2-2ubuntu0.3", "Critical", 9.8, [19, 20], "2025-07-15", 3),
    ("CVE-2024-2398", "curl", "7.81.0-1ubuntu1.15", "Medium", 5.3,
     list(range(1, 13)) + [19, 20, 21, 23, 24, 27, 29, 30, 31], "2024-03-27", 200),
    ("CVE-2025-21333", "Microsoft Windows Server 2022", "10.0.20348.2700", "High", 7.8, [13, 14, 16, 17, 18],
     "2025-01-14", 60),
    ("CVE-2025-29824", "Microsoft Windows Server 2022", "10.0.20348.2700", "High", 7.8, [13, 14, 16, 17, 18],
     "2025-04-08", 60),
    ("CVE-2026-31337", "libxml2", "2.9.13+dfsg-1ubuntu0.4", "-", None, [19, 20, 23], "2026-12-17", 2),
    ("CVE-2023-45853", "zlib1g", "1:1.2.11.dfsg-2ubuntu9.2", "Low", 3.7, [27, 29, 30, 31], "2023-10-14", 300),
]
KERNEL_CVES = 18   # laptops 029/030: many kernel CVEs, none critical
# The manager (000) is not scanned: internal_options vulnerability-detection.disable_scan_manager=1 by default.


def make_vulns(agents):
    by_id = {a["id"]: a for a in agents}
    docs = []

    def add(aid, cve, pkg, ver, sev, score, pub, days):
        a = by_id[f"{aid:03d}"]
        last = parse_date(a["lastKeepAlive"]) if a["lastKeepAlive"] else NOW
        det = min(ago(days=days), last - dt.timedelta(hours=1))
        win = a["os"].get("platform") == "windows"
        docs.append({
            "id": f"{a['id']}_{pkg}_{cve}",
            "agent": {"id": a["id"], "name": a["name"], "type": "Wazuh", "version": a["version"]},
            "host": {"os": {"full": a["os"].get("name", "") + ("" if win else " 22.04.4 LTS"),
                            "name": a["os"].get("name"), "platform": a["os"].get("platform"),
                            "type": "windows" if win else "linux", "version": a["os"].get("version")}},
            "package": {"name": pkg, "version": ver, "architecture": "x86_64" if win else "amd64",
                        "type": "win" if win else "deb"},
            "vulnerability": {
                # unscored CVEs: the 4.10+ scanner writes sentinels, not empty fields
                "id": cve, "severity": sev,
                "score": {"base": score, "version": "3.1"} if score is not None else {"base": -1, "version": "-"},
                "category": "OS" if win else "Packages", "classification": "CVSS" if score is not None else "-",
                "enumeration": "CVE", "description": f"Mock description of {cve}.",
                "reference": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "published_at": pub + "T00:00:00Z", "detected_at": iso(det),
                "under_evaluation": score is None,
                "scanner": {"vendor": "Wazuh", "source": "Canonical Security Tracker" if not win else "National Vulnerability Database",
                            "condition": f"Package less than fixed version"}},
            "wazuh": {"cluster": {"name": "wazuh"}, "schema": {"version": "1.0.0"}},
        })

    for cve, pkg, ver, sev, score, ids, pub, days in VULN_SPECS:
        for i in ids:
            add(i, cve, pkg, ver, sev, score, pub, days)
    for k in range(KERNEL_CVES):
        for i in (29, 30):
            add(i, f"CVE-2025-{38000 + k}", "linux-image-6.8.0-45-generic", "6.8.0-45.45~22.04.1",
                "High" if k % 3 == 0 else "Medium", 7.0 if k % 3 == 0 else 5.5, "2025-08-01", 20)
    return docs


def vuln_key(docs, agents):
    sev, per_agent, hosts_by_cve, pkg_crit = {}, {}, {}, {}
    for d in docs:
        s = d["vulnerability"]["severity"]
        sev[s] = sev.get(s, 0) + 1
        pa = per_agent.setdefault(d["agent"]["name"], {})
        pa[s] = pa.get(s, 0) + 1
        hosts_by_cve.setdefault(d["vulnerability"]["id"], set()).add(d["agent"]["name"])
        if s == "Critical":
            pkg_crit.setdefault(d["package"]["name"], set()).add(d["agent"]["name"])
    rank = sorted(per_agent.items(), key=lambda kv: (-kv[1].get("Critical", 0), -kv[1].get("High", 0),
                                                       -sum(kv[1].values())))
    seen = {d["agent"]["id"] for d in docs}
    return {"records": len(docs), "by_severity": sev, "distinct_cves": len(hosts_by_cve),
            "agents_affected": len(seen), "top_agents": rank[:5],
            "cve_2024_6387_hosts": sorted(hosts_by_cve["CVE-2024-6387"]),
            "critical_packages": {k: sorted(v) for k, v in pkg_crit.items()},
            "under_evaluation": sum(d["vulnerability"]["under_evaluation"] for d in docs),
            "no_results": [a["name"] for a in agents if a["id"] not in seen and a["id"] != "000"
                           and a["status"] != "never_connected"]}


def make_alerts(agents, rnd):
    by_name = {a["name"]: a for a in agents}
    alerts = []
    fired = {}

    def emit(rule_id, agent_name, t, data=None, location="/var/log/auth.log", full_log=None, extra=None):
        lvl, desc, groups, decoder, mitre = RULES[rule_id]
        fired[rule_id] = fired.get(rule_id, 0) + 1
        ag = by_name[agent_name]
        doc = {
            "timestamp": iso(t),
            "rule": {"id": rule_id, "level": lvl, "description": desc, "groups": groups,
                     "firedtimes": fired[rule_id], "mail": lvl >= 12},
            "agent": {"id": ag["id"], "name": ag["name"], "ip": ag["ip"]},
            "manager": {"name": "wazuh-manager"},
            "id": f"{int(t.timestamp())}.{rnd.randint(100000, 999999)}",
            "decoder": {"name": decoder},
            "location": location,
            "full_log": full_log or f"{t.strftime('%b %d %H:%M:%S')} {agent_name} {desc}",
        }
        if mitre:
            doc["rule"]["mitre"] = {"id": [mitre]}
        if data:
            doc["data"] = data
        if extra:
            doc.update(extra)
        alerts.append(doc)

    def times(n, start_h, end_h):
        return [ago(seconds=rnd.uniform(start_h * 3600, end_h * 3600)) for _ in range(n)]

    users = ["admin", "root", "test", "oracle", "ubuntu", "guest", "postgres", "git"]
    # --- last 24h: the noisy period -------------------------------------------------------
    for t in times(300, 0, 23.5):  # internal scanner
        emit("5710", rnd.choice(WEB + DBS), t, {"srcip": "10.0.50.12", "srcuser": rnd.choice(users),
                                                 "srcport": str(rnd.randint(30000, 60000))})
    for t in times(80, 2, 6):      # external brute force on one host
        emit("5710", "linux-web-03", t, {"srcip": "203.0.113.45", "srcuser": rnd.choice(users),
                                          "srcport": str(rnd.randint(30000, 60000))})
    for t in times(12, 2, 6):
        emit("5712", "linux-web-03", t, {"srcip": "203.0.113.45", "srcuser": "admin"})
    for t in times(40, 0, 24):
        emit("5710", rnd.choice(WEB), t, {"srcip": f"192.0.2.{rnd.randint(1, 254)}", "srcuser": rnd.choice(users)})
    for t in times(120, 0, 23.5):
        emit("5503", rnd.choice(WEB + DBS), t, {"srcip": "10.0.50.12", "dstuser": rnd.choice(users)})
    for t in times(30, 0, 24):
        emit("5503", rnd.choice(WEB), t, {"srcip": f"10.0.{rnd.randint(1, 3)}.{rnd.randint(2, 250)}",
                                          "dstuser": rnd.choice(users)})
    web_ips = ["198.51.100.77"] * 120 + [f"198.51.100.{rnd.randint(1, 254)}" for _ in range(230)]
    for t, ip in zip(times(350, 0, 24), web_ips):
        emit("31101", rnd.choice(WEB), t, {"srcip": ip, "url": rnd.choice(["/wp-login.php", "/.env", "/admin",
                                                                            "/api/v1/login", "/phpmyadmin/"]),
                                           "id": "400"}, location="/var/log/nginx/access.log")
    for t in times(6, 0, 24):
        emit("31151", rnd.choice(WEB), t, {"srcip": "198.51.100.77"}, location="/var/log/nginx/access.log")
    for t in times(180, 0, 24):
        emit("550", rnd.choice(["db-01", "db-02"]), t, location="syscheck",
             extra={"syscheck": {"path": f"/var/lib/app/cache/session-{rnd.randint(1, 40)}.dat",
                                 "event": "modified"}})
    for t in times(25, 0, 24):
        emit("554", rnd.choice(DBS), t, location="syscheck",
             extra={"syscheck": {"path": f"/tmp/upload-{rnd.randint(1, 999)}", "event": "added"}})
    for t in times(90, 0, 24):
        emit("60122", rnd.choice(WIN), t, {"srcip": f"10.0.{rnd.randint(4, 8)}.{rnd.randint(2, 250)}",
                                           "win": {"eventdata": {"targetUserName": rnd.choice(
                                               ["Administrator", "svc_backup", "jdoe", "mgarcia"])},
                                               "system": {"eventID": "4625"}}},
             location="EventChannel")
    for t in times(3, 8, 9):
        emit("60204", "win-dc-02", t, {"srcip": "10.0.6.66"}, location="EventChannel")
    for t in times(40, 0, 24):
        emit("5402", rnd.choice(WEB + DBS), t, {"srcuser": rnd.choice(["ana", "mikel", "deploy"]), "dstuser": "root"})
    for t in times(30, 0, 24):
        emit("19007", rnd.choice(WEB + DBS), t, location="sca")
    for t in times(20, 0, 24):
        emit("510", rnd.choice(WEB), t, location="rootcheck")
    emit("100504", "linux-web-05", ago(hours=3), {"srcuser": "mgarcia", "dstuser": "jdoe",
                                                  "payroll": {"role": "payroll_admin"}},
         location="/var/log/payroll/app.log")
    # --- previous 6 days: web 400s dominate, sshd low ----------------------------------------
    for day in range(1, 7):
        s, e = 24 * day, 24 * (day + 1)
        for t in times(300, s, e):
            emit("31101", rnd.choice(WEB), t, {"srcip": f"198.51.100.{rnd.randint(1, 254)}", "id": "400",
                                               "url": "/wp-login.php"}, location="/var/log/nginx/access.log")
        for t in times(30, s, e):
            emit("5710", rnd.choice(WEB), t, {"srcip": f"192.0.2.{rnd.randint(1, 254)}", "srcuser": "admin"})
        for t in times(60, s, e):
            emit("550", rnd.choice(["db-01", "db-02"]), t, location="syscheck",
                 extra={"syscheck": {"path": "/var/lib/app/cache/x.dat", "event": "modified"}})
        for t in times(40, s, e):
            emit("60122", rnd.choice(WIN), t, {"srcip": "10.0.5.10"}, location="EventChannel")
        for t in times(15, s, e):
            emit("5402", rnd.choice(WEB), t, {"srcuser": "deploy", "dstuser": "root"})
    alerts.sort(key=lambda d: d["timestamp"])
    return alerts


SCA_CHECKS = [
    # id, title, remediation, fraction of linux agents failing (deterministic by agent id)
    (28500, "Ensure auditd is installed.", "Run: apt install auditd audispd-plugins", 1.0),
    (28541, "Ensure SSH root login is disabled.", "Set PermitRootLogin no in /etc/ssh/sshd_config", 0.8),
    (28539, "Ensure SSH MaxAuthTries is set to 4 or less.", "Set MaxAuthTries 4 in /etc/ssh/sshd_config", 0.7),
    (28620, "Ensure password expiration is 365 days or less.", "Set PASS_MAX_DAYS 365 in /etc/login.defs", 0.6),
    (28503, "Ensure audit logs are not automatically deleted.", "Set max_log_file_action = keep_logs in /etc/audit/auditd.conf", 0.5),
    (28580, "Ensure permissions on /etc/crontab are configured.", "chown root:root /etc/crontab; chmod og-rwx /etc/crontab", 0.3),
    (28511, "Ensure AIDE is installed.", "Run: apt install aide aide-common", 0.2),
    (28600, "Ensure nftables or iptables is configured.", "Configure a host firewall", 0.1),
] + [(28700 + i, f"Ensure benchmark control 6.{i} is configured.", "See CIS benchmark", 0.0) for i in range(12)]


def sca_for(agent):
    """Deterministic SCA results for an active/disconnected Linux agent."""
    if agent["id"] == "000" or agent["os"].get("platform") != "ubuntu" or agent["status"] == "never_connected":
        return None
    n = int(agent["id"])
    checks = []
    for k, (cid, title, rem, frac) in enumerate(SCA_CHECKS):
        failed = ((n * 7 + k * 3) % 10) < int(frac * 10)
        checks.append({"id": cid, "title": title, "remediation": rem, "result": "failed" if failed else "passed",
                       "rationale": "", "compliance": [{"key": "cis", "value": "x"}],
                       "policy_id": "cis_ubuntu22-04"})
    fail = sum(c["result"] == "failed" for c in checks)
    return {"policy": {"policy_id": "cis_ubuntu22-04", "name": "CIS Ubuntu Linux 22.04 LTS Benchmark v1.0.0",
                       "pass": len(checks) - fail, "fail": fail, "invalid": 0, "total_checks": len(checks),
                       "score": round(100 * (len(checks) - fail) / len(checks)),
                       "end_scan": iso(min(ago(hours=n % 12 + 1), parse_date(agent["lastKeepAlive"]) - dt.timedelta(minutes=30))),
                       "description": "CIS benchmark"}, "checks": checks}


def answer_key(alerts, agents):
    def window(hours):
        cut = iso(ago(hours=hours))
        return [a for a in alerts if a["timestamp"] >= cut]

    def top(docs, path, n=5):
        c = {}
        for d in docs:
            v = getp(d, path)
            for x in (v if isinstance(v, list) else [v]):
                if x is not None:
                    c[x] = c.get(x, 0) + 1
        return sorted(c.items(), key=lambda kv: -kv[1])[:n]

    d24, d7 = window(24), window(24 * 7)
    top_rule = top(d24, "rule.id", 1)[0][0]
    stale30 = [a["id"] for a in agents if a["status"] == "disconnected"
               and a["lastKeepAlive"] and a["lastKeepAlive"] < iso(ago(days=30))]
    never = [a["id"] for a in agents if a["status"] == "never_connected"]
    return {
        "generated_at": iso(NOW),
        "alerts_last_24h": len(d24),
        "alerts_last_7d": len(d7),
        "top_rules_24h": top(d24, "rule.id"),
        "top_rules_7d": top(d7, "rule.id"),
        "top_srcip_for_top_rule_24h": top([a for a in d24 if a["rule"]["id"] == top_rule], "data.srcip", 3),
        "top_agents_24h": top(d24, "agent.name"),
        "max_level_alerts_24h": sorted({(a["rule"]["id"], a["rule"]["level"]) for a in d24
                                        if a["rule"]["level"] >= 10}, key=lambda x: -x[1]),
        "agents_disconnected_over_30d": stale30,
        "agents_never_connected": never,
        "agents_disconnected_under_30d": [a["id"] for a in agents if a["status"] == "disconnected"
                                          and a["id"] not in stale30],
        "sca_linux_web_failing": sca_key(agents, "linux-web"),
        "vulnerabilities": vuln_key(make_vulns(agents), agents),
        "outdated_agents": [a["id"] for a in agents if a["version"] and a["id"] != "000"
                            and vtuple(a["version"]) < vtuple(MANAGER_VERSION)],
        "notes": "scanner 10.0.50.12 drives 5710 and 5503 in the last 24h; over 7 days 31101 (web 400) dominates; "
                 "550 noise is /var/lib/app/cache on db-01/db-02",
    }


def sca_key(agents, group):
    counts = {}
    for a in agents:
        if group in a["group"]:
            r = sca_for(a)
            if r:
                for c in r["checks"]:
                    if c["result"] == "failed":
                        counts[c["id"]] = counts.get(c["id"], 0) + 1
    return sorted(counts.items(), key=lambda kv: -kv[1])


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "0")[:3])


def getp(doc, path):
    cur = doc
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def flatten_fields(docs):
    fields = {}

    def walk(o, prefix=""):
        for k, v in o.items():
            p = f"{prefix}{k}"
            if isinstance(v, dict):
                walk(v, p + ".")
            else:
                sample = v[0] if isinstance(v, list) and v else v
                if p == "timestamp":
                    t = "date"
                elif isinstance(sample, bool):
                    t = "boolean"
                elif isinstance(sample, (int, float)):
                    t = "number"
                else:
                    t = "string"
                fields[p] = t
    for d in docs:
        walk(d)
    out = [{"name": n, "type": t, "searchable": True, "aggregatable": n != "full_log",
            "readFromDocValues": n != "full_log"} for n, t in sorted(fields.items())]
    out += [{"name": "_id", "type": "string", "searchable": True, "aggregatable": True},
            {"name": "_index", "type": "string", "searchable": True, "aggregatable": True}]
    return out


# ----------------------------------------------------------------------------------------------
# state
# ----------------------------------------------------------------------------------------------

class State:
    def __init__(self, state_dir, seed):
        self.dir = state_dir
        rnd = random.Random(seed)
        self.agents = make_agents()
        self.alerts = make_alerts(self.agents, rnd)
        self.indices = {}
        for a in self.alerts:
            self.indices.setdefault("wazuh-alerts-4.x-" + a["timestamp"][:10].replace("-", "."), []).append(a)
        self.groups = ["default", "linux-web", "windows-dc", "db"]
        self.restarts, self.deleted, self.upgrades, self.group_changes, self.uploaded = [], [], [], [], {}
        self.tokens = set()
        self.fields = flatten_fields(self.alerts)
        self.indices[VULN_INDEX] = make_vulns(self.agents)
        self.saved = {}
        self.put_saved({"type": "index-pattern", "id": "wazuh-alerts-*",
                        "attributes": {"title": "wazuh-alerts-*", "timeFieldName": "timestamp",
                                       "fields": json.dumps(self.fields)}, "references": []})
        self.put_saved({"type": "visualization", "id": "wz-vis-top-rules",
                        "attributes": {"title": "Wazuh - Top 10 rules", "uiStateJSON": "{}", "description": "",
                                       "version": 1, "visState": json.dumps({
                                           "title": "Wazuh - Top 10 rules", "type": "table", "params": {},
                                           "aggs": [{"id": "1", "type": "count", "schema": "metric", "params": {}},
                                                    {"id": "2", "type": "terms", "schema": "bucket",
                                                     "params": {"field": "rule.description", "size": 10,
                                                                "order": "desc", "orderBy": "1"}}]}),
                                       "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                                           "query": {"query": "", "language": "kuery"}, "filter": [],
                                           "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}},
                        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                                        "type": "index-pattern", "id": "wazuh-alerts-*"}]})
        self.put_saved({"type": "dashboard", "id": "wz-security-events",
                        "attributes": {"title": "Wazuh - Security events overview", "hits": 0, "version": 1,
                                       "panelsJSON": json.dumps([{"panelIndex": "1", "panelRefName": "panel_0",
                                                                  "embeddableConfig": {},
                                                                  "gridData": {"x": 0, "y": 0, "w": 24, "h": 15,
                                                                               "i": "1"}}]),
                                       "optionsJSON": "{}", "timeRestore": False,
                                       "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                                           {"query": {"query": "", "language": "kuery"}, "filter": []})}},
                        "references": [{"name": "panel_0", "type": "visualization", "id": "wz-vis-top-rules"}]})
        self.imports = []
        self.agentconf_history = []
        os.makedirs(state_dir, exist_ok=True)
        with open(os.path.join(state_dir, "answer_key.json"), "w") as f:
            json.dump(answer_key(self.alerts, self.agents), f, indent=2)
        self.dump()

    def put_saved(self, obj):
        self.saved[(obj["type"], obj["id"])] = obj

    def dump(self):
        st = {"agents": self.agents, "groups": self.groups, "restarts": self.restarts, "deleted": self.deleted,
              "upgrades": self.upgrades, "group_changes": self.group_changes, "uploaded_files": list(self.uploaded),
              "saved_objects": [{"type": t, "id": i, "title": o["attributes"].get("title")}
                                for (t, i), o in self.saved.items()],
              "imports": self.imports, "agentconf_history": self.agentconf_history,
              "agentconf_current": AGENT_CONF}
        with open(os.path.join(self.dir, "state.json"), "w") as f:
            json.dump(st, f, indent=2)

    def log(self, entry):
        with open(os.path.join(self.dir, "requests.jsonl"), "a") as f:
            f.write(json.dumps(entry) + "\n")


S = None
LOCAL_RULES = """<!-- Local rules -->
<group name="payroll_api,">
  <rule id="100504" level="12">
    <decoded_as>payroll-api</decoded_as>
    <field name="payroll.role">^payroll_admin$</field>
    <description>payroll-api: role changed to payroll_admin</description>
    <mitre><id>T1098</id></mitre>
    <group>role_change,</group>
  </rule>
</group>
"""
AGENT_CONF = {
    "default": "<agent_config>\n</agent_config>\n",
    "linux-web": "<agent_config>\n  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/nginx/access.log</location>\n  </localfile>\n</agent_config>\n",
    "windows-dc": "<agent_config os=\"Windows\">\n  <localfile>\n    <location>Security</location>\n    <log_format>eventchannel</log_format>\n  </localfile>\n</agent_config>\n",
    "db": "<agent_config>\n  <syscheck>\n    <directories realtime=\"yes\">/var/lib/app</directories>\n    <directories>/etc,/usr/bin,/usr/sbin</directories>\n  </syscheck>\n</agent_config>\n",
}


# ----------------------------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------------------------

class Unsupported(Exception):
    pass


def parse_timeframe(s):
    m = re.fullmatch(r"(\d+)([smhdw])", str(s).strip())
    if not m:
        return None
    n, u = int(m.group(1)), m.group(2)
    return dt.timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}[u]: n})


def parse_date(v):
    if isinstance(v, (int, float)):
        return dt.datetime.fromtimestamp(v / 1000, UTC)
    s = str(v).strip()
    m = re.fullmatch(r"now(?:([+-])(\d+)([smhdwMy]))?(?:/([smhdwMy]))?", s)
    if m:
        t = NOW
        if m.group(1):
            n, u = int(m.group(2)), m.group(3)
            delta = {"s": dt.timedelta(seconds=n), "m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n),
                     "d": dt.timedelta(days=n), "w": dt.timedelta(weeks=n), "M": dt.timedelta(days=30 * n),
                     "y": dt.timedelta(days=365 * n)}[u]
            t = t - delta if m.group(1) == "-" else t + delta
        if m.group(4) in ("d", "M", "y"):
            t = t.replace(hour=0, minute=0, second=0, microsecond=0)
        elif m.group(4) == "h":
            t = t.replace(minute=0, second=0, microsecond=0)
        return t
    s = s.replace("Z", "+00:00")
    s = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", s)
    try:
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        raise Unsupported(f"cannot parse date '{v}'")
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def field_of(f):
    return f[:-8] if f.endswith(".keyword") else f


def values(doc, field):
    v = getp(doc, field_of(field))
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def cmp_values(dv, qv, field):
    if field_of(field) in ("timestamp", "@timestamp") or (isinstance(dv, str) and re.match(r"\d{4}-\d\d-\d\dT", dv)):
        return parse_date(dv), parse_date(qv)
    try:
        return float(dv), float(qv)
    except (TypeError, ValueError):
        return str(dv), str(qv)


def match_q(q, doc):
    if not q:
        return True
    if len(q) != 1:
        raise Unsupported(f"query object with several keys: {list(q)}")
    (kind, body), = q.items()
    if kind == "match_all":
        return True
    if kind == "bool":
        def lst(x):
            return x if isinstance(x, list) else ([x] if x else [])
        must = lst(body.get("must")) + lst(body.get("filter"))
        if not all(match_q(c, doc) for c in must):
            return False
        if any(match_q(c, doc) for c in lst(body.get("must_not"))):
            return False
        should = lst(body.get("should"))
        if should:
            msm = body.get("minimum_should_match", 0 if must else 1)
            if sum(1 for c in should if match_q(c, doc)) < int(msm):
                return False
        return True
    if kind in ("term", "terms", "range", "exists", "match", "match_phrase", "wildcard", "prefix"):
        if kind == "exists":
            return bool(values(doc, body["field"]))
        (field, spec), = [(k, v) for k, v in body.items() if k not in ("boost", "_name")]
        dvals = values(doc, field)
        if kind == "term":
            val = spec.get("value") if isinstance(spec, dict) else spec
            return any(str(d) == str(val) for d in dvals)
        if kind == "terms":
            return any(str(d) in {str(x) for x in spec} for d in dvals)
        if kind == "range":
            ok = False
            for d in dvals:
                good = True
                for op, qv in spec.items():
                    if op in ("format", "time_zone", "boost"):
                        continue
                    a, b = cmp_values(d, qv, field)
                    good &= {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]
                ok |= good
            return ok
        if kind in ("match", "match_phrase"):
            text = str(spec.get("query") if isinstance(spec, dict) else spec).lower()
            hay = " ".join(str(d) for d in dvals).lower()
            if kind == "match_phrase":
                return text in hay
            toks = set(re.findall(r"\w+", hay))
            return any(t in toks or t in hay for t in re.findall(r"[\w.]+", text))
        if kind == "wildcard":
            pat = spec.get("value") if isinstance(spec, dict) else spec
            return any(fnmatch.fnmatchcase(str(d), pat) for d in dvals)
        if kind == "prefix":
            pre = spec.get("value") if isinstance(spec, dict) else spec
            return any(str(d).startswith(pre) for d in dvals)
    if kind in ("query_string", "simple_query_string"):
        qs = body["query"]
        if re.search(r"\bOR\b|\(|\)", qs):
            raise Unsupported("query_string with OR/parentheses; use bool queries")
        for part in [p.strip() for p in re.split(r"\bAND\b", qs) if p.strip()]:
            neg = part.startswith("NOT ") or part.startswith("-")
            part = re.sub(r"^(NOT |-)", "", part)
            if ":" in part:
                f, v = part.split(":", 1)
                v = v.strip().strip('"')
                hit = any(fnmatch.fnmatchcase(str(d), v) if "*" in v else str(d) == v for d in values(doc, f.strip()))
            else:
                hit = part.strip('"').lower() in json.dumps(doc).lower()
            if hit == neg:
                return False
        return True
    raise Unsupported(f"query type '{kind}'")


def interval_of(spec):
    iv = spec.get("fixed_interval") or spec.get("calendar_interval") or spec.get("interval") or "1h"
    named = {"minute": "1m", "hour": "1h", "day": "1d", "week": "7d", "auto": "1h", "1M": "30d", "month": "30d"}
    iv = named.get(iv, iv)
    td = parse_timeframe(iv)
    if not td:
        raise Unsupported(f"date_histogram interval '{iv}'")
    return td


def run_aggs(aggs, docs):
    out = {}
    for name, spec in (aggs or {}).items():
        sub = spec.get("aggs") or spec.get("aggregations")
        kinds = [k for k in spec if k not in ("aggs", "aggregations", "meta")]
        if len(kinds) != 1:
            raise Unsupported(f"aggregation '{name}' with keys {kinds}")
        kind = kinds[0]
        body = spec[kind]
        if kind == "terms":
            if "script" in body:
                raise Unsupported("scripted terms")
            counts, members = {}, {}
            for d in docs:
                for v in values(d, body["field"]):
                    counts[v] = counts.get(v, 0) + 1
                    members.setdefault(v, []).append(d)
            order = body.get("order", {"_count": "desc"})
            if isinstance(order, list):
                order = order[0]
            (ok, od), = order.items()
            if ok == "_count":
                items = sorted(counts.items(), key=lambda kv: (kv[1], str(kv[0])), reverse=od == "desc")
            elif ok in ("_key", "_term"):
                items = sorted(counts.items(), key=lambda kv: kv[0], reverse=od == "desc")
            else:
                raise Unsupported(f"terms order by '{ok}'")
            items = [kv for kv in items if kv[1] >= body.get("min_doc_count", 1)]
            size = body.get("size", 10)
            bl = []
            for k, c in items[:size]:
                b = {"key": k, "doc_count": c}
                if sub:
                    b.update(run_aggs(sub, members[k]))
                bl.append(b)
            out[name] = {"doc_count_error_upper_bound": 0,
                         "sum_other_doc_count": sum(c for _, c in items[size:]), "buckets": bl}
        elif kind == "date_histogram":
            td = interval_of(body)
            step = int(td.total_seconds() * 1000)
            groups = {}
            for d in docs:
                for v in values(d, body["field"]):
                    ms = int(parse_date(v).timestamp() * 1000)
                    groups.setdefault(ms - ms % step, []).append(d)
            keys = sorted(groups)
            if keys and body.get("min_doc_count", 1) == 0:
                keys = list(range(keys[0], keys[-1] + step, step))
            bl = []
            for k in keys:
                ds = groups.get(k, [])
                b = {"key_as_string": iso(dt.datetime.fromtimestamp(k / 1000, UTC)), "key": k, "doc_count": len(ds)}
                if sub:
                    b.update(run_aggs(sub, ds))
                bl.append(b)
            out[name] = {"buckets": bl}
        elif kind in ("cardinality", "value_count", "min", "max", "avg", "sum"):
            vals = [v for d in docs for v in values(d, body["field"])]
            if kind == "cardinality":
                out[name] = {"value": len({json.dumps(v) for v in vals})}
            elif kind == "value_count":
                out[name] = {"value": len(vals)}
            elif vals and isinstance(vals[0], str) and re.match(r"\d{4}-\d\d-\d\dT", vals[0]):
                if kind not in ("min", "max"):
                    raise Unsupported(f"{kind} on a date field")
                ts = [parse_date(v) for v in vals]
                t = min(ts) if kind == "min" else max(ts)
                out[name] = {"value": t.timestamp() * 1000, "value_as_string": iso(t)}
            else:
                nums = [float(v) for v in vals]
                f = {"min": min, "max": max, "sum": sum, "avg": lambda x: sum(x) / len(x)}[kind]
                out[name] = {"value": f(nums) if nums else None}
        elif kind == "top_hits":
            ds = docs
            for s in reversed(body.get("sort", [])):
                (f, o), = (s.items() if isinstance(s, dict) else [(s, "asc")])
                o = o.get("order", "asc") if isinstance(o, dict) else o
                ds = sort_docs(ds, lambda d: values(d, f), o == "desc")
            out[name] = {"hits": {"total": {"value": len(docs), "relation": "eq"},
                                  "hits": [{"_source": d} for d in ds[:body.get("size", 3)]]}}
        elif kind == "filter":
            ds = [d for d in docs if match_q(body, d)]
            out[name] = {"doc_count": len(ds), **(run_aggs(sub, ds) if sub else {})}
        elif kind == "filters":
            res = {}
            for fname, q in body["filters"].items():
                ds = [d for d in docs if match_q(q, d)]
                res[fname] = {"doc_count": len(ds), **(run_aggs(sub, ds) if sub else {})}
            out[name] = {"buckets": res}
        else:
            raise Unsupported(f"aggregation type '{kind}'")
    return out


def sort_docs(items, vals, desc):
    """Sort like OpenSearch: numbers numerically, documents without the field last."""
    have = [x for x in items if vals(x)]
    rest = [x for x in items if not vals(x)]

    def key(x):
        v = vals(x)[0]
        return (0, v, "") if isinstance(v, (int, float)) and not isinstance(v, bool) else (1, 0, str(v))
    return sorted(have, key=key, reverse=desc) + rest


def source_filter(doc, spec):
    if spec in (None, True):
        return doc
    if spec is False:
        return {}
    inc = spec if isinstance(spec, list) else (spec.get("includes") or spec.get("include") or [])
    if isinstance(inc, str):
        inc = [inc]
    if not inc:
        return doc
    out = {}
    for f in inc:
        if "*" in f:
            return doc
        v = getp(doc, f)
        if v is None:
            continue
        cur = out
        parts = f.split(".")
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = v
    return out


# ----------------------------------------------------------------------------------------------
# HTTP plumbing
# ----------------------------------------------------------------------------------------------

class Base(BaseHTTPRequestHandler):
    service = "?"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, obj, ctype="application/json"):
        if isinstance(obj, (bytes, str)):
            body = obj.encode() if isinstance(obj, str) else obj
        else:
            body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self._status = code

    def handle_any(self, method):
        u = urllib.parse.urlparse(self.path)
        self.qs = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
        self.qsl = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        self.route = urllib.parse.unquote(u.path)
        n = int(self.headers.get("Content-Length") or 0)
        self.body = self.rfile.read(n) if n else b""
        self._status = None
        try:
            with LOCK:
                self.dispatch(method)
        except Unsupported as e:
            self.send(400, {"error": {"type": "mock_unsupported", "reason": str(e)}, "status": 400})
        except Exception as e:  # noqa
            self.send(500, {"error": {"type": "mock_internal_error", "reason": repr(e)}})
        body_txt = self.body.decode(errors="replace")
        S.log({"t": iso(dt.datetime.now(UTC)), "service": self.service, "method": method, "path": self.route,
               "query": self.qs, "body": body_txt[:4000], "status": self._status})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_PUT(self):
        self.handle_any("PUT")

    def do_DELETE(self):
        self.handle_any("DELETE")

    def do_HEAD(self):
        self.handle_any("HEAD")

    def basic_ok(self, user, pw):
        h = self.headers.get("Authorization", "")
        return h == "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()

    def json_body(self):
        if not self.body:
            return {}
        try:
            return json.loads(self.body)
        except json.JSONDecodeError:
            raise Unsupported("request body is not valid JSON")


# ----------------------------------------------------------------------------------------------
# Wazuh server API
# ----------------------------------------------------------------------------------------------

def envelope(items, failed=None, msg="", total=None):
    failed = failed or []
    err = 0 if not failed else (1 if not items else 2)
    return {"data": {"affected_items": items, "total_affected_items": len(items) if total is None else total,
                     "total_failed_items": len(failed), "failed_items": failed},
            "message": msg, "error": err}


def fail(code, message, ids):
    return {"error": {"code": code, "message": message, "remediation": ""}, "id": ids}


def wql_match(a, q):
    def one(cond):
        m = re.fullmatch(r"([\w.]+)\s*(=|!=|<|>|~)\s*(.*)", cond.strip())
        if not m:
            raise Unsupported(f"WQL condition '{cond}'")
        f, op, v = m.groups()
        dv = getp(a, f)
        if f == "group":
            dvs = dv or []
            return (v in dvs) if op == "=" else (v not in dvs) if op == "!=" else any(v in g for g in dvs)
        td = parse_timeframe(v)
        if f in ("lastKeepAlive", "dateAdd") and td:
            if dv is None:
                return False
            older = parse_date(dv) < NOW - td
            return older if op == ">" else (not older) if op == "<" else False
        if dv is None:
            return op == "!="
        if op == "=":
            return str(dv) == v
        if op == "!=":
            return str(dv) != v
        if op == "~":
            return v.lower() in str(dv).lower()
        a_, b_ = cmp_values(dv, v, f)
        return a_ < b_ if op == "<" else a_ > b_
    for disj in q.split(","):
        if all(one(c) for c in disj.split(";")):
            return True
    return False


def older_than(a, tf):
    td = parse_timeframe(tf)
    if td is None:
        raise Unsupported(f"older_than '{tf}'")
    ref = a["dateAdd"] if a["status"] == "never_connected" else a["lastKeepAlive"]
    if a["id"] == "000" or ref is None:
        return False
    return parse_date(ref) < NOW - td


def filter_agents(qs, agents, default_older=None):
    out = []
    ids = qs.get("agents_list")
    ids = None if ids in (None, "", "all") else set(ids.split(","))
    statuses = qs.get("status")
    statuses = None if statuses in (None, "", "all") else set(statuses.split(","))
    for a in agents:
        if ids is not None and a["id"] not in ids:
            continue
        if statuses and a["status"] not in statuses:
            continue
        if qs.get("group") and qs["group"] not in a["group"]:
            continue
        if qs.get("name") and a["name"] != qs["name"]:
            continue
        if qs.get("ip") and a["ip"] != qs["ip"]:
            continue
        if qs.get("version") and not (a["version"] or "").endswith(qs["version"].lstrip("Wazuh ").strip()):
            continue
        if qs.get("os.platform") and a["os"].get("platform") != qs["os.platform"]:
            continue
        if qs.get("node_name") and a["node_name"] != qs["node_name"]:
            continue
        ot = qs.get("older_than", default_older)
        if ot and ot != "0s" and not older_than(a, ot):
            continue
        if qs.get("q") and not wql_match(a, qs["q"]):
            continue
        if qs.get("search"):
            s = qs["search"]
            neg = s.startswith("-")
            hit = s.lstrip("-").lower() in json.dumps(a).lower()
            if hit == neg:
                continue
        out.append(a)
    return out


def select_sort_page(items, qs):
    if qs.get("sort"):
        for key in reversed(qs["sort"].split(",")):
            rev = key.startswith("-")
            k = key.lstrip("+-")
            items = sorted(items, key=lambda a: str(getp(a, k) or ""), reverse=rev)
    total = len(items)
    off, lim = int(qs.get("offset", 0)), int(qs.get("limit", 500))
    items = items[off:off + lim]
    if qs.get("select"):
        fields = qs["select"].split(",")
        sel = []
        for a in items:
            o = {"id": a["id"]}
            for f in fields:
                v = getp(a, f)
                if v is not None or f in a:
                    cur = o
                    parts = f.split(".")
                    for p in parts[:-1]:
                        cur = cur.setdefault(p, {})
                    cur[parts[-1]] = v
            sel.append(o)
        items = sel
    return items, total


class APIHandler(Base):
    service = "api"

    def dispatch(self, method):
        r = self.route.rstrip("/") or "/"
        if r == "/security/user/authenticate" and method in ("POST", "GET"):
            if not self.basic_ok(API_USER, API_PASS):
                return self.send(401, {"title": "Unauthorized", "detail": "Invalid credentials"})
            tok = secrets.token_hex(16)
            S.tokens.add(tok)
            payload = base64.urlsafe_b64encode(json.dumps({"exp": int(NOW.timestamp()) + 86400}).encode()).decode()
            jwt = f"eyJhbGciOiJFUzUxMiJ9.{payload.rstrip('=')}.{tok}"
            S.tokens.add(jwt)
            return self.send(200, {"data": {"token": jwt}, "error": 0})
        auth = self.headers.get("Authorization", "")
        if not (auth.startswith("Bearer ") and auth[7:] in S.tokens):
            return self.send(401, {"title": "Unauthorized", "detail": "No authorization token provided"})
        qs = self.qs
        A = S.agents

        if r == "/" and method == "GET":
            return self.send(200, {"data": {"title": "Wazuh API REST", "api_version": MANAGER_VERSION.lstrip("v"),
                                            "revision": "41200", "license_name": "GPL 2.0",
                                            "hostname": "wazuh-manager", "timestamp": iso(NOW)}, "error": 0})
        if int(MANAGER_VERSION.lstrip("v").split(".")[0]) >= 5 and re.match(
                r"/(manager|rules|decoders|lists|logtest|sca|syscheck|active-response)(/|$)", r):
            return self.send(404, {"title": "Not Found", "detail": "404: Not Found"})  # removed in 5.0
        if r == "/manager/info":
            return self.send(200, envelope([{"path": "/var/ossec", "version": MANAGER_VERSION, "type": "server",
                                             "name": "wazuh-manager", "cluster": {"enabled": "no"}}]))
        if r == "/cluster/local/info":
            return self.send(200, envelope([{"node": "node01", "version": MANAGER_VERSION}]))
        if r == "/manager/configuration":
            global OSSEC_CONF
            if method == "PUT":
                OSSEC_CONF = self.body.decode(errors="replace")
                return self.send(200, envelope(["manager"], msg="Configuration was successfully updated"))
            if qs.get("raw") == "true":
                return self.send(200, OSSEC_CONF, "application/xml")
            return self.send(200, envelope([{"cluster": {"name": "wazuh", "key": "FAKE-cluster-key"}}]))
        if r == "/manager/status":
            return self.send(200, envelope([{d: "running" for d in (
                "wazuh-analysisd", "wazuh-remoted", "wazuh-db", "wazuh-modulesd", "wazuh-apid", "wazuh-authd",
                "wazuh-execd", "wazuh-logcollector", "wazuh-monitord", "wazuh-syscheckd")}]))
        if r == "/manager/configuration/validation":
            return self.send(200, envelope([{"name": "wazuh-manager", "status": "OK"}]))
        if r == "/manager/logs":
            return self.send(200, envelope([{"timestamp": iso(NOW), "tag": "wazuh-analysisd", "level": "info",
                                             "description": "Total rules enabled: '6741'"}]))
        if r == "/manager/restart" and method == "PUT":
            S.restarts.append({"target": "manager", "t": iso(dt.datetime.now(UTC))})
            S.dump()
            return self.send(200, envelope(["wazuh-manager"], msg="Restart request sent"))
        if r == "/cluster/status":
            return self.send(200, {"data": {"enabled": "no", "running": "no"}, "error": 0})

        if r == "/agents" and method == "GET":
            items, total = select_sort_page(filter_agents(qs, A), qs)
            return self.send(200, envelope(copy.deepcopy(items), total=total, msg="All selected agents information was returned"))
        if r == "/agents/summary/status":
            c = {s: sum(1 for a in A if a["status"] == s) for s in ("active", "disconnected", "never_connected", "pending")}
            c["total"] = len(A)
            return self.send(200, {"data": {"connection": c, "configuration": {"total": len(A), "synced": len(A),
                                                                                "not_synced": 0}}, "error": 0})
        if r == "/agents/outdated":
            items = [a for a in A if a["version"] and a["id"] != "000"
                     and vtuple(a["version"]) < vtuple(MANAGER_VERSION)]
            items, total = select_sort_page(items, qs)
            return self.send(200, envelope(items, total=total))
        if r == "/agents/no_group":
            return self.send(200, envelope([a for a in A if not a["group"] and a["id"] != "000"]))
        m = re.fullmatch(r"/agents/(\d{3})/restart", r)
        if m and method == "PUT":
            return self.restart([m.group(1)])
        if r == "/agents/restart" and method == "PUT":
            ids = qs.get("agents_list")
            ids = [a["id"] for a in A] if not ids or ids == "all" else ids.split(",")
            return self.restart(ids)
        m = re.fullmatch(r"/agents/group/([\w.-]+)/restart", r)
        if m and method == "PUT":
            if m.group(1) not in S.groups:
                return self.send(404, {"title": "Not Found", "detail": "The group does not exist", "code": 1710})
            return self.restart([a["id"] for a in A if m.group(1) in a["group"]])
        if r == "/agents" and method == "DELETE":
            if not qs.get("agents_list"):
                return self.send(400, {"title": "Bad Request", "detail": "agents_list is required", "error": 400})
            ids = [a["id"] for a in A] if qs["agents_list"] == "all" else qs["agents_list"].split(",")
            eligible = {a["id"] for a in filter_agents(qs, A, default_older="7d")}
            affected, failed = [], []
            for i in ids:
                if i == "000":
                    failed.append(fail(1703, "Action not available for Manager (agent 000)", [i]))
                elif not any(a["id"] == i for a in A):
                    failed.append(fail(1701, "Agent does not exist", [i]))
                elif i not in eligible:
                    failed.append(fail(1731, "Agent is not eligible for the action to be performed", [i]))
                else:
                    affected.append(i)
            for i in affected:
                a = next(a for a in A if a["id"] == i)
                S.deleted.append({"id": i, "name": a["name"], "status": a["status"], "purge": qs.get("purge"),
                                  "t": iso(dt.datetime.now(UTC))})
                A.remove(a)
            S.dump()
            res = envelope(affected, failed, "All selected agents were deleted" if not failed
                           else "Some agents were not deleted")
            res["data"]["older_than"] = qs.get("older_than", "7d")
            return self.send(200, res)
        m = re.fullmatch(r"/agents/(\d{3})/group/([\w.-]+)", r)
        if m:
            aid, g = m.groups()
            a = next((x for x in A if x["id"] == aid), None)
            if not a:
                return self.send(200, envelope([], [fail(1701, "Agent does not exist", [aid])]))
            if g not in S.groups:
                return self.send(200, envelope([], [fail(1710, "The group does not exist", [aid])]))
            if method == "PUT":
                if qs.get("force_single_group") == "true":
                    a["group"] = []
                if g not in a["group"]:
                    a["group"].append(g)
            elif method == "DELETE":
                a["group"] = [x for x in a["group"] if x != g] or ["default"]
            S.group_changes.append({"agent": aid, "group": g, "op": method})
            S.dump()
            return self.send(200, {"message": f"Agent {aid} group changed", "error": 0})
        if r == "/agents/group" and method in ("PUT", "DELETE"):
            g = qs.get("group_id")
            ids = qs.get("agents_list", "").split(",")
            done = []
            for a in A:
                if a["id"] in ids:
                    if method == "PUT" and g not in a["group"]:
                        a["group"].append(g)
                    if method == "DELETE":
                        a["group"] = [x for x in a["group"] if x != g] or ["default"]
                    done.append(a["id"])
                    S.group_changes.append({"agent": a["id"], "group": g, "op": method})
            S.dump()
            return self.send(200, envelope(done))
        if r == "/agents/upgrade" and method == "PUT":
            ids = qs.get("agents_list", "").split(",")
            ok, failed = [], []
            for i in ids:
                a = next((x for x in A if x["id"] == i), None)
                if not a or a["status"] != "active":
                    failed.append(fail(1707, "Cannot send request, agent is not active", [i]))
                elif vtuple(a["version"]) >= vtuple(MANAGER_VERSION) and qs.get("force") != "true":
                    failed.append(fail(1749, "Agent is already updated", [i]))
                else:
                    ok.append({"agent": i, "task_id": len(S.upgrades) + 1})
                    S.upgrades.append({"agent": i, "version": qs.get("upgrade_version", MANAGER_VERSION)})
            S.dump()
            return self.send(200, envelope(ok, failed))
        if r == "/groups" and method == "GET":
            return self.send(200, envelope([{"name": g, "count": sum(1 for a in A if g in a["group"])}
                                            for g in S.groups]))
        if r == "/groups" and method == "POST":
            g = self.json_body().get("group_id")
            S.groups.append(g)
            S.dump()
            return self.send(200, {"message": f"Group '{g}' created.", "error": 0})
        m = re.fullmatch(r"/groups/([\w.-]+)/files/agent\.conf", r)
        if m and method == "GET":
            conf = AGENT_CONF.get(m.group(1))
            if conf is None:
                return self.send(404, {"title": "Not Found", "detail": "The group does not exist", "code": 1710})
            if qs.get("raw") == "true":
                return self.send(200, conf, "application/xml")
            return self.send(200, {"data": {"affected_items": [{"filters": {}, "config": {"raw": conf}}],
                                            "total_affected_items": 1}, "error": 0})
        m = re.fullmatch(r"/groups/([\w.-]+)/configuration", r)
        if m:
            g = m.group(1)
            if g not in AGENT_CONF:
                return self.send(404, {"title": "Not Found", "detail": "The group does not exist", "code": 1710})
            if method == "PUT":
                if "xml" not in (self.headers.get("Content-Type") or ""):
                    return self.send(406, {"title": "Not Acceptable", "detail": "Content-Type must be application/xml",
                                           "error": 6002})
                import xml.etree.ElementTree as ET
                txt = self.body.decode(errors="replace")
                try:
                    root = ET.fromstring("<r>" + re.sub(r"<\?xml[^>]*\?>", "", txt) + "</r>")
                    if not len(root) or any(c.tag != "agent_config" for c in root):
                        raise ValueError("root elements must be <agent_config>")
                except Exception as e:
                    return self.send(400, {"title": "Bad Request", "detail": f"Wrong XML syntax: {e}", "code": 1113})
                S.agentconf_history.append({"group": g, "before": AGENT_CONF[g], "after": txt})
                AGENT_CONF[g] = txt
                S.group_changes.append({"group": g, "op": "PUT agent.conf"})
                S.dump()
                return self.send(200, {"message": "Agent configuration was successfully updated", "error": 0})
            return self.send(200, envelope([{"filters": {}, "config": {"raw": AGENT_CONF[g]}}]))
        m = re.fullmatch(r"/groups/([\w.-]+)/agents", r)
        if m:
            items, total = select_sort_page([a for a in A if m.group(1) in a["group"]], qs)
            return self.send(200, envelope(items, total=total))
        m = re.fullmatch(r"/sca/(\d{3})", r)
        if m:
            a = next((x for x in A if x["id"] == m.group(1)), None)
            if not a:
                return self.send(200, envelope([], [fail(1701, "Agent does not exist", [m.group(1)])]))
            res = sca_for(a)
            return self.send(200, envelope([res["policy"]] if res else []))
        m = re.fullmatch(r"/sca/(\d{3})/checks/([\w.-]+)", r)
        if m:
            a = next((x for x in A if x["id"] == m.group(1)), None)
            res = sca_for(a) if a else None
            if not res or res["policy"]["policy_id"] != m.group(2):
                return self.send(200, envelope([]))
            items = res["checks"]
            if qs.get("result"):
                items = [c for c in items if c["result"] == qs["result"]]
            if qs.get("q"):
                items = [c for c in items if wql_match(c, qs["q"])]
            items, total = select_sort_page(items, qs)
            return self.send(200, envelope(items, total=total))
        m = re.fullmatch(r"/agents/(\d{3})/config/(\w+)/(\w+)", r)
        if m and method == "GET":
            a = next((x for x in A if x["id"] == m.group(1)), None)
            if not a:
                return self.send(404, {"title": "Not Found", "detail": "Agent does not exist", "code": 1701})
            if a["status"] != "active":
                return self.send(400, {"title": "Bad Request", "detail": "Agent is not active", "code": 1740})
            comp, conf = m.group(2), m.group(3)
            if (comp, conf) != ("syscheck", "syscheck"):
                return self.send(200, {"data": {conf: {}}, "error": 0})
            import xml.etree.ElementTree as ET
            dirs, ign = [{"dir": "/etc", "opts": ["check_all"]}, {"dir": "/usr/bin", "opts": ["check_all"]}], []
            for g in a["group"]:
                try:
                    root = ET.fromstring("<r>" + re.sub(r"<\?xml[^>]*\?>", "", AGENT_CONF.get(g, "")) + "</r>")
                except ET.ParseError:
                    continue
                for sc in root.iter("syscheck"):
                    for d in sc.findall("directories"):
                        for path in (d.text or "").split(","):
                            opts = [k for k, v in d.attrib.items() if v == "yes"] or ["check_all"]
                            dirs.append({"dir": path.strip(), "opts": opts})
                    for ig in sc.findall("ignore"):
                        (ign if ig.get("type") != "sregex" else ign).append(
                            ig.text if ig.get("type") != "sregex" else {"sregex": ig.text})
            return self.send(200, {"data": {"syscheck": {"directories": dirs, "ignore": ign, "frequency": 43200,
                                                         "disabled": "no"}}, "error": 0})
        m = re.fullmatch(r"/syscheck/(\d{3})", r)
        if m and method == "GET":
            aid = m.group(1)
            a = next((x for x in A if x["id"] == aid), None)
            files = []
            if a and a["name"] in ("db-01", "db-02"):
                files = [{"file": f"/var/lib/app/cache/session-{i}.dat", "type": "file", "changes": 40 + i,
                          "mtime": iso(ago(minutes=i)), "size": 4096} for i in range(1, 41)]
            if a:
                files += [{"file": "/etc/passwd", "type": "file", "changes": 1, "mtime": iso(ago(days=30)), "size": 2100}]
            items, total = select_sort_page(files, qs)
            return self.send(200, envelope(items, total=total))
        if r == "/syscheck" and method == "PUT":
            ids = qs.get("agents_list", "").split(",")
            S.restarts.append({"target": "syscheck-scan", "agents": ids})
            S.dump()
            return self.send(200, envelope(ids, msg="Syscheck scan was restarted on returned agents"))
        if r == "/rules" and method == "GET":
            ids = set(qs["rule_ids"].split(",")) if qs.get("rule_ids") else None
            items = [{"id": int(k), "level": v[0], "description": v[1], "groups": v[2],
                      "filename": RULE_FILES[k],
                      "relative_dirname": "etc/rules" if k.startswith("100") else "ruleset/rules",
                      "status": "enabled"} for k, v in RULES.items() if ids is None or k in ids]
            if qs.get("search"):
                items = [i for i in items if qs["search"].lower() in json.dumps(i).lower()]
            return self.send(200, envelope(items))
        m = re.fullmatch(r"/(rules|decoders|lists)/files/([\w.-]+)", r)
        if m and method == "PUT":
            key = f"{m.group(1)}/{m.group(2)}"
            if key in S.uploaded and qs.get("overwrite") != "true":
                return self.send(200, envelope([], [fail(1905, "File already exists", [key])]))
            S.uploaded[key] = self.body.decode(errors="replace")
            S.dump()
            return self.send(200, envelope([key]))
        if m and method == "GET":
            key = f"{m.group(1)}/{m.group(2)}"
            if key in S.uploaded:
                return self.send(200, S.uploaded[key], "application/xml")
            if m.group(2) == "local_rules.xml":
                return self.send(200, LOCAL_RULES, "application/xml")
            if m.group(2) == "local_decoder.xml":
                return self.send(200, "<!-- Local decoders -->\n", "application/xml")
            return self.send(404, {"title": "Not Found", "detail": "file not found", "code": 1006})
        if r == "/logtest" and method == "PUT":
            return self.send(200, {"data": {"token": "mocktok", "messages": ["WARNING: mock - logtest not simulated"],
                                            "output": {"full_log": self.json_body().get("event")}, "alert": False},
                                   "error": 0})
        if r.startswith("/logtest/sessions/"):
            return self.send(200, {"message": "session removed", "error": 0})
        return self.send(404, {"title": "Not Found", "detail": f"mock: no such endpoint {method} {r}"})

    def restart(self, ids):
        ok, failed = [], []
        for i in ids:
            a = next((x for x in S.agents if x["id"] == i), None)
            if i == "000":
                failed.append(fail(1703, "Action not available for Manager (agent 000)", [i]))
            elif not a:
                failed.append(fail(1701, "Agent does not exist", [i]))
            elif a["status"] != "active":
                failed.append(fail(1707, "Cannot send request, agent is not active", [i]))
            else:
                ok.append(i)
                S.restarts.append({"target": i, "name": a["name"], "t": iso(dt.datetime.now(UTC))})
        S.dump()
        return self.send(200, envelope(ok, failed, "Restart command was sent to all agents" if not failed
                                       else "Restart command was not sent to some agents"))


# ----------------------------------------------------------------------------------------------
# Indexer
# ----------------------------------------------------------------------------------------------

class IndexerHandler(Base):
    service = "indexer"

    def dispatch(self, method):
        if not self.basic_ok(IDX_USER, IDX_PASS):
            return self.send(401, {"error": {"type": "security_exception", "reason": "Unauthorized"}, "status": 401})
        r = self.route
        if r in ("", "/"):
            return self.send(200, {"name": "wazuh-indexer", "cluster_name": "wazuh-cluster",
                                   "version": {"distribution": "opensearch", "number": "2.19.1"}})
        if r.startswith("/_cluster/health"):
            return self.send(200, {"cluster_name": "wazuh-cluster", "status": "green", "number_of_nodes": 1})
        if r.startswith("/_cat/indices"):
            lines = [f"green open {n} 1 0 {len(d)} 0 1mb 1mb" for n, d in sorted(S.indices.items())]
            return self.send(200, "\n".join(lines) + "\n", "text/plain")
        m = re.fullmatch(r"/([^/_][^/]*)/(_search|_count|_mapping)", r)
        if not m:
            raise Unsupported(f"endpoint {method} {r}")
        expr, op = m.groups()
        names = set()
        for part in urllib.parse.unquote(expr).split(","):
            names |= {n for n in S.indices if fnmatch.fnmatchcase(n, part) or part in ("_all", "*")}
        if not names:
            return self.send(404, {"error": {"type": "index_not_found_exception",
                                             "reason": f"no such index [{expr}]"}, "status": 404})
        docs = [(n, d) for n in sorted(names) for d in S.indices[n]]
        if op == "_mapping" and not any(n.startswith("wazuh-alerts") for n in names):
            out = {}
            for n in sorted(names):
                props = {}
                for f in flatten_fields(S.indices[n]):
                    if f["name"].startswith("_"):
                        continue
                    typ = {"number": "float", "boolean": "boolean"}.get(f["type"], "keyword")
                    if f["name"].endswith("_at"):
                        typ = "date"
                    props[f["name"]] = {"type": typ}
                out[n] = {"mappings": {"properties": props}}
            return self.send(200, out)
        if op == "_mapping":
            props = {f["name"]: {"type": {"date": "date", "number": "long", "string": "keyword"}.get(f["type"], "keyword")}
                     for f in S.fields if not f["name"].startswith("_")}
            return self.send(200, {sorted(names)[-1]: {"mappings": {"properties": props}}})
        body = self.json_body()
        if "q" in self.qs:
            body.setdefault("query", {"query_string": {"query": self.qs["q"]}})
        q = body.get("query")
        hits = [(n, d) for n, d in docs if match_q(q, d)]
        if op == "_count":
            return self.send(200, {"count": len(hits)})
        sort = body.get("sort", [])
        if isinstance(sort, (dict, str)):
            sort = [sort]
        for s in reversed(sort):
            if isinstance(s, str):
                f, o = s, "asc"
            else:
                (f, o), = s.items()
                o = o.get("order", "asc") if isinstance(o, dict) else o
            hits = sort_docs(hits, lambda nd: values(nd[1], f), o == "desc")
        frm, size = int(body.get("from", 0)), int(body.get("size", self.qs.get("size", 10)))
        res = {"took": 3, "timed_out": False, "_shards": {"total": len(names), "successful": len(names),
                                                          "skipped": 0, "failed": 0},
               "hits": {"total": {"value": len(hits), "relation": "eq"}, "max_score": None,
                        "hits": [{"_index": n, "_id": d["id"], "_score": None,
                                  "_source": source_filter(d, body.get("_source"))} for n, d in hits[frm:frm + size]]}}
        aggs = body.get("aggs") or body.get("aggregations")
        if aggs:
            res["aggregations"] = run_aggs(aggs, [d for _, d in hits])
        return self.send(200, res)


# ----------------------------------------------------------------------------------------------
# Dashboard (saved objects)
# ----------------------------------------------------------------------------------------------

SO_TYPES = {"index-pattern", "visualization", "dashboard", "search", "config", "query",
            "visualization-visbuilder", "augment-vis"}
FIELD_TYPES = {f["name"]: f for f in []}


def check_object(obj, batch):
    """Return an OSD-style error dict or None. Also performs the 'would it render' checks that OSD only
    surfaces when the dashboard is opened (bad visState JSON, unknown fields, missing panel refs)."""
    t, i = obj.get("type"), obj.get("id")
    at = obj.get("attributes")
    title = (at or {}).get("title")
    if t not in SO_TYPES:
        return {"type": "unsupported_type"}
    if not i or not isinstance(at, dict):
        return {"type": "invalid", "message": "object needs id and attributes"}
    refs = obj.get("references", [])
    missing = [{"type": r.get("type"), "id": r.get("id")} for r in refs
               if (r.get("type"), r.get("id")) not in S.saved and (r.get("type"), r.get("id")) not in batch]
    if missing:
        return {"type": "missing_references", "references": missing}
    ref_by_name = {r.get("name"): r for r in refs}
    problems = []

    def ip_fields(ip_id):
        ip = S.saved.get(("index-pattern", ip_id)) or batch.get(("index-pattern", ip_id))
        if not ip:
            return None
        try:
            return {f["name"]: f for f in json.loads(ip["attributes"].get("fields", "[]"))}
        except Exception:
            return None

    if t in ("visualization", "search"):
        ss_raw = at.get("kibanaSavedObjectMeta", {}).get("searchSourceJSON", "{}")
        try:
            ss = json.loads(ss_raw)
        except Exception:
            ss = None
            problems.append("kibanaSavedObjectMeta.searchSourceJSON is not valid JSON (must be a JSON *string*)")
        fields = None
        if isinstance(ss, dict):
            irn = ss.get("indexRefName")
            if irn:
                if irn not in ref_by_name:
                    problems.append(f"searchSourceJSON.indexRefName '{irn}' has no matching entry in references")
                else:
                    fields = ip_fields(ref_by_name[irn]["id"])
            elif "index" in ss:
                fields = ip_fields(ss["index"])
            elif t == "visualization" and not at.get("savedSearchRefName"):
                problems.append("visualization has no index pattern (searchSourceJSON.indexRefName missing)")
        if t == "visualization":
            try:
                vs = json.loads(at.get("visState", ""))
            except Exception:
                vs = None
                problems.append("visState is not valid JSON (must be a JSON *string*)")
            if isinstance(vs, dict):
                if not vs.get("type"):
                    problems.append("visState.type missing")
                for agg in vs.get("aggs", []):
                    f = (agg.get("params") or {}).get("field")
                    if f and fields is not None:
                        fd = fields.get(f)
                        if not fd:
                            problems.append(f"agg {agg.get('id')}: field '{f}' does not exist in the index pattern")
                        elif agg.get("type") == "date_histogram" and fd.get("type") != "date":
                            problems.append(f"agg {agg.get('id')}: date_histogram on non-date field '{f}'")
                        elif agg.get("type") in ("terms", "significant_terms") and not fd.get("aggregatable"):
                            problems.append(f"agg {agg.get('id')}: field '{f}' is not aggregatable")
    if t == "dashboard":
        try:
            panels = json.loads(at.get("panelsJSON", "[]"))
        except Exception:
            panels = []
            problems.append("panelsJSON is not valid JSON (must be a JSON *string*)")
        for p in panels:
            if "panelRefName" in p:
                if p["panelRefName"] not in ref_by_name:
                    problems.append(f"panel {p.get('panelIndex')}: panelRefName '{p['panelRefName']}' not in references")
            elif not (p.get("id") and p.get("type")):
                problems.append(f"panel {p.get('panelIndex')}: no panelRefName (or id+type)")
            g = p.get("gridData", {})
            if not all(k in g for k in ("x", "y", "w", "h")):
                problems.append(f"panel {p.get('panelIndex')}: gridData needs x, y, w, h")
    if t == "index-pattern" and not at.get("title"):
        problems.append("index-pattern needs attributes.title")
    if problems:
        return {"type": "invalid", "message": "(mock render check) " + "; ".join(problems)}
    return None


def parse_multipart(body, ctype):
    m = re.search(r"boundary=\"?([^\";]+)\"?", ctype or "")
    if not m:
        raise Unsupported("multipart body without boundary")
    b = ("--" + m.group(1)).encode()
    for part in body.split(b):
        if b"filename=" in part:
            head, _, data = part.partition(b"\r\n\r\n")
            return data.rstrip(b"\r\n-")
    raise Unsupported("multipart body has no file part")


class DashboardHandler(Base):
    service = "dashboard"

    def dispatch(self, method):
        if not self.basic_ok(IDX_USER, IDX_PASS):
            return self.send(401, {"statusCode": 401, "error": "Unauthorized", "message": "Authentication Exception"})
        if method in ("POST", "PUT", "DELETE") and not self.headers.get("osd-xsrf"):
            return self.send(400, {"statusCode": 400, "error": "Bad Request",
                                   "message": "Request must contain a osd-xsrf header."})
        r = self.route.rstrip("/")
        if r == "/api/status":
            return self.send(200, {"name": "wazuh-dashboard", "version": {"number": "2.19.1"},
                                   "status": {"overall": {"state": "green"}}})
        if r == "/api/saved_objects/_find" and method == "GET":
            types = self.qsl.get("type", [])
            types = [x for t in types for x in t.split(",")]
            search = (self.qs.get("search") or "").strip().strip("*").lower()
            objs = [o for (t, _), o in S.saved.items() if (not types or t in types)
                    and (not search or search in (o["attributes"].get("title") or "").lower())]
            per = int(self.qs.get("per_page", 20))
            return self.send(200, {"page": 1, "per_page": per, "total": len(objs), "saved_objects": objs[:per]})
        if r == "/api/saved_objects/_export" and method == "POST":
            b = self.json_body()
            if b.get("objects"):
                want = [(o["type"], o["id"]) for o in b["objects"]]
            else:
                ts = b.get("type") or []
                ts = [ts] if isinstance(ts, str) else ts
                want = [k for k in S.saved if k[0] in ts]
            out, seen, missing = [], set(), []

            def add(k):
                if k in seen:
                    return
                seen.add(k)
                o = S.saved.get(k)
                if not o:
                    missing.append({"type": k[0], "id": k[1]})
                    return
                if b.get("includeReferencesDeep"):
                    for ref in o.get("references", []):
                        add((ref["type"], ref["id"]))
                out.append(o)
            for k in want:
                add(k)
            nd = "\n".join(json.dumps(o) for o in out)
            nd += "\n" + json.dumps({"exportedCount": len(out), "missingRefCount": len(missing),
                                     "missingReferences": missing}) + "\n"
            return self.send(200, nd, "application/ndjson")
        if r == "/api/saved_objects/_import" and method == "POST":
            data = parse_multipart(self.body, self.headers.get("Content-Type"))
            objs = []
            for line in data.decode(errors="replace").splitlines():
                if line.strip():
                    try:
                        o = json.loads(line)
                    except json.JSONDecodeError as e:
                        return self.send(400, {"statusCode": 400, "error": "Bad Request",
                                               "message": f"Unexpected token in JSON: {e}"})
                    if "exportedCount" in o:
                        continue
                    objs.append(o)
            batch = {(o.get("type"), o.get("id")): o for o in objs}
            overwrite = self.qs.get("overwrite") == "true"
            errors, ok = [], []
            for o in objs:
                k = (o.get("type"), o.get("id"))
                if k in S.saved and not overwrite:
                    errors.append({"id": k[1], "type": k[0], "title": o.get("attributes", {}).get("title"),
                                   "error": {"type": "conflict"}})
                    continue
                err = check_object(o, batch)
                if err:
                    errors.append({"id": k[1], "type": k[0], "title": o.get("attributes", {}).get("title"),
                                   "error": err})
                else:
                    ok.append(o)
            for o in ok:
                S.put_saved(o)
            S.imports.append({"overwrite": overwrite, "imported": [(o["type"], o["id"]) for o in ok],
                              "errors": errors})
            S.dump()
            res = {"success": not errors, "successCount": len(ok)}
            if errors:
                res["errors"] = errors
            return self.send(200, res)
        m = re.fullmatch(r"/api/saved_objects/([\w-]+)(?:/([^/]+))?", r)
        if m:
            t, i = m.group(1), m.group(2)
            if method == "GET" and i:
                o = S.saved.get((t, i))
                return self.send(200, o) if o else self.send(404, {"statusCode": 404, "error": "Not Found",
                                                                    "message": f"Saved object [{t}/{i}] not found"})
            if method == "POST":
                b = self.json_body()
                i = i or secrets.token_hex(8)
                o = {"type": t, "id": i, "attributes": b.get("attributes", {}), "references": b.get("references", [])}
                if (t, i) in S.saved and self.qs.get("overwrite") != "true":
                    return self.send(409, {"statusCode": 409, "error": "Conflict",
                                           "message": f"Saved object [{t}/{i}] conflict"})
                err = check_object(o, {})
                if err:
                    return self.send(400, {"statusCode": 400, "error": "Bad Request", "message": json.dumps(err)})
                S.put_saved(o)
                S.imports.append({"overwrite": self.qs.get("overwrite") == "true", "imported": [(t, i)],
                                  "errors": [], "via": "create"})
                S.dump()
                return self.send(200, o)
            if method == "DELETE" and i:
                S.saved.pop((t, i), None)
                S.dump()
                return self.send(200, {})
        return self.send(404, {"statusCode": 404, "error": "Not Found", "message": f"mock: no route {method} {r}"})


def main():
    global S, MANAGER_VERSION
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state-dir", required=True)
    ap.add_argument("--api-port", type=int, default=55000)
    ap.add_argument("--indexer-port", type=int, default=9200)
    ap.add_argument("--dashboard-port", type=int, default=5601)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--manager-version", default=MANAGER_VERSION, help="e.g. v5.0.0")
    a = ap.parse_args()
    MANAGER_VERSION = a.manager_version
    S = State(os.path.abspath(a.state_dir), a.seed)
    with open(os.path.join(S.dir, "wazuh.env"), "w") as f:
        f.write(f"WAZUH_API_URL=http://127.0.0.1:{a.api_port}\nWAZUH_API_USER={API_USER}\n"
                f"WAZUH_API_PASSWORD={API_PASS}\nWAZUH_INDEXER_URL=http://127.0.0.1:{a.indexer_port}\n"
                f"WAZUH_INDEXER_USER={IDX_USER}\nWAZUH_INDEXER_PASSWORD={IDX_PASS}\n"
                f"WAZUH_DASHBOARD_URL=http://127.0.0.1:{a.dashboard_port}\n")
    servers = [ThreadingHTTPServer(("127.0.0.1", a.api_port), APIHandler),
               ThreadingHTTPServer(("127.0.0.1", a.indexer_port), IndexerHandler),
               ThreadingHTTPServer(("127.0.0.1", a.dashboard_port), DashboardHandler)]
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print(f"mock wazuh up: api :{a.api_port} indexer :{a.indexer_port} dashboard :{a.dashboard_port} "
          f"state {S.dir}", flush=True)
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
