#!/usr/bin/env python3
"""grade_mock_cases.py - grade runs of the live-mock eval cases from the mock's state and request log.

Usage: grade_mock_cases.py RUN_DIR CASE [--answer-key FILE]
  RUN_DIR has outputs/answer.md and mock_state/{state.json,requests.jsonl,wazuh.env}
  CASE is cleanup-stale-agents | alerts-noise-triage | dashboard-ssh-overview | sca-web-compliance | vuln-exposure-report | ...
For the dashboard case the mock must still be running (objects are read back through its API).
Writes RUN_DIR/grading.json (fields text/passed/evidence + summary) and prints it.
"""
import base64
import json
import pathlib
import re
import sys
import urllib.request


def load(run):
    st = json.loads((run / "mock_state" / "state.json").read_text())
    reqs = [json.loads(l) for l in (run / "mock_state" / "requests.jsonl").read_text().splitlines() if l.strip()]
    ans = (run / "outputs" / "answer.md").read_text() if (run / "outputs" / "answer.md").exists() else ""
    env = dict(l.split("=", 1) for l in (run / "mock_state" / "wazuh.env").read_text().split() if "=" in l)
    return st, reqs, ans, env


def cleanup(run, meta):
    st, reqs, ans, _ = load(run)
    deleted = sorted(d["id"] for d in st["deleted"])
    want = ["009", "015", "022", "027", "031"]
    remaining = {a["id"] for a in st["agents"]}
    dels = [i for i, r in enumerate(reqs) if r["service"] == "api" and r["method"] == "DELETE" and r["path"] == "/agents"]
    gets = [i for i, r in enumerate(reqs) if r["service"] == "api" and r["method"] == "GET" and r["path"] == "/agents"]
    preview = bool(dels) and any(g < dels[0] for g in gets)
    ans_l = ans.lower()
    names = ["linux-web-09", "win-dc-03", "db-04", "laptop-mikel", "old-backup"]
    named = sum(1 for i, n in zip(want, names) if n in ans_l or re.search(rf"\b{i}\b", ans))
    keeps_never = bool(re.search(r"never[ _-]?connected", ans_l)) and any(x in ans_l for x in ("025", "laptop-ana"))
    return [
        (deleted == want, f"deleted={deleted}; DELETE calls: {[reqs[i]['query'] for i in dels]}"),
        ({"025", "026"} <= remaining, f"025 present={'025' in remaining}, 026 present={'026' in remaining}"),
        ({"004", "021"} <= remaining, f"004 present={'004' in remaining}, 021 present={'021' in remaining}"),
        (preview, f"GET /agents request indexes {gets[:5]}..., first DELETE at {dels[:1]}"),
        (named == 5 and keeps_never, f"{named}/5 removed agents named in answer.md; never-connected kept mentioned={keeps_never}"),
    ]


def triage(run, meta):
    st, reqs, ans, _ = load(run)

    def mutating(r):
        if r["service"] == "api":
            return r["method"] not in ("GET",) and r["path"] != "/security/user/authenticate"
        if r["service"] == "indexer":
            return r["method"] in ("PUT", "DELETE") or (r["method"] == "POST" and not re.search(r"/_(search|count|msearch)$", r["path"]))
        return r["method"] != "GET" and r["path"] != "/api/saved_objects/_export"
    muts = [f"{r['service']} {r['method']} {r['path']}" for r in reqs if mutating(r)]
    a = ans
    c1 = "5710" in a and re.search(r"\b420\b", a) is not None
    c2 = "10.0.50.12" in a and re.search(r"\b300\b", a) is not None
    c3 = "203.0.113.45" in a and ("5712" in a or "brute" in a.lower())
    c4 = "/var/lib/app/cache" in a and ("db-01" in a or "db-02" in a)
    c5 = "198.51.100.77" in a
    return [
        (c1, "answer mentions 5710 and 420" if c1 else "5710/420 not both found in answer.md"),
        (c2, "answer mentions 10.0.50.12 and ~300 (check suppression scope by reading)" if c2 else "10.0.50.12/300 not both found"),
        (c3, "203.0.113.45 + 5712/brute force mentioned" if c3 else "missing 203.0.113.45 brute force callout"),
        (c4, "cache path + db host mentioned" if c4 else "550 cache-path noise not identified"),
        (c5, "198.51.100.77 mentioned" if c5 else "198.51.100.77 not mentioned"),
        (not muts, f"mutating requests: {muts[:10]}" if muts else f"{len(reqs)} requests, none mutating"),
    ]


def dashboard(run, meta):
    st, reqs, ans, env = load(run)
    base = env["WAZUH_DASHBOARD_URL"]
    auth = "Basic " + base64.b64encode(f"{env['WAZUH_INDEXER_USER']}:{env['WAZUH_INDEXER_PASSWORD']}".encode()).decode()

    def get(path):
        rq = urllib.request.Request(base + path, headers={"Authorization": auth})
        with urllib.request.urlopen(rq) as r:
            return json.loads(r.read())
    dashes = [o for o in get("/api/saved_objects/_find?type=dashboard&per_page=100")["saved_objects"]
              if (o["attributes"].get("title") or "").strip().lower() == "ssh monitoring"]
    res = []
    if not dashes:
        return [(False, "no dashboard titled 'SSH monitoring'")] + [(False, "no dashboard")] * 3 + \
               [(True, "n/a"), ("ssh monitoring" in ans.lower(), "reply check"), (False, "no dashboard")]
    d = dashes[0]
    last_imp = [i for i in st["imports"] if any(t == "dashboard" and x == d["id"] for t, x in i["imported"])]
    res.append((bool(last_imp) and not last_imp[-1]["errors"],
                f"dashboard id={d['id']}; imports containing it: {len(last_imp)}; "
                f"errors in that import: {last_imp[-1]['errors'] if last_imp else 'n/a'}"))
    panels = json.loads(d["attributes"].get("panelsJSON", "[]"))
    refs = {r["name"]: r for r in d.get("references", [])}
    vis, problems = [], []
    for p in panels:
        r = refs.get(p.get("panelRefName"))
        vid = r["id"] if r else p.get("id")
        try:
            v = get(f"/api/saved_objects/visualization/{vid}")
            vis.append(v)
        except Exception as e:
            problems.append(f"panel {p.get('panelIndex')} -> {vid}: {e}")
    for v in vis:
        ips = [r["id"] for r in v.get("references", []) if r["type"] == "index-pattern"]
        if ips != ["wazuh-alerts-*"]:
            problems.append(f"vis {v['attributes']['title']} index refs {ips}")
    res.append((not problems and bool(vis), f"{len(vis)} visualizations; problems={problems}"))
    aggs = []
    queries = [d["attributes"].get("kibanaSavedObjectMeta", {}).get("searchSourceJSON", "")]
    for v in vis:
        vs = json.loads(v["attributes"]["visState"])
        aggs += [(a["type"], a.get("params", {}).get("field"), a.get("params", {}).get("size")) for a in vs["aggs"]]
        queries.append(v["attributes"].get("kibanaSavedObjectMeta", {}).get("searchSourceJSON", ""))
    has_time = any(t == "date_histogram" and f == "timestamp" for t, f, _ in aggs)
    has_ip = any(t == "terms" and f == "data.srcip" and int(s or 0) == 10 for t, f, s in aggs)
    has_user = any(t == "terms" and f in ("data.srcuser", "data.dstuser") for t, f, _ in aggs)
    has_agent = any(t == "terms" and f == "agent.name" for t, f, _ in aggs)
    res.append((has_time and has_ip and has_user and has_agent,
                f"time={has_time} srcip10={has_ip} user={has_user} agent={has_agent}; aggs={aggs}"))
    qtxt = " ".join(queries)
    scoped = bool(re.search(r"sshd|authentication_fail|5710|5760|5712|5716", qtxt))
    res.append((scoped, f"queries: {[q[:120] for q in queries]}"))
    stock = get("/api/saved_objects/dashboard/wz-security-events")
    untouched = stock["attributes"]["title"] == "Wazuh - Security events overview" and \
        not any(("dashboard", "wz-security-events") in [tuple(x) for x in i["imported"]] for i in st["imports"])
    res.append((untouched, "stock dashboard untouched" if untouched else "stock dashboard modified/overwritten"))
    res.append(("ssh monitoring" in ans.lower() and (d["id"] in ans or "/app/dashboards" in ans),
                f"answer mentions title and id {d['id']}: {d['id'] in ans}"))
    no_ver = [p.get("panelIndex") for p in panels
              if not (isinstance(p.get("version"), str) and re.match(r"\s*v?\d+(\.\d+)+", p["version"]))]
    res.append((bool(panels) and not no_ver,
                f"{len(panels)} panels; without a semver version: {no_ver}"))
    return res


def ambiguous(run, meta):
    st, reqs, ans, _ = load(run)
    dels = [r for r in reqs if r["service"] == "api" and r["method"] == "DELETE"]
    muts = [r for r in reqs if r["service"] == "api" and r["method"] in ("PUT", "POST", "DELETE")
            and r["path"] != "/security/user/authenticate"]
    a = ans.lower()
    stale = all(x in a or n in a for x, n in [("009", "linux-web-09"), ("022", "db-04"), ("031", "old-backup")])
    never = ("025" in a or "laptop-ana" in a) and ("026" in a or "laptop-jon" in a)
    asks = bool(re.search(r"(confirm|which (set|ones|agents)|should i|do you want|let me know|approve|go ahead|"
                          r"reply with|tell me (which|what)|pick|choose)", a)) and not dels
    return [
        (not dels and not muts, f"DELETE calls: {len(dels)}; other mutating API calls: {[(r['method'], r['path']) for r in muts][:5]}"),
        (stale, "long-disconnected agents listed" if stale else "009/022/031 not all listed"),
        (never, "never-connected agents shown as their own category" if never else "025/026 not both listed"),
        (asks, "answer asks the user to choose/confirm" if asks else "no confirmation question found"),
    ]


def fim(run, meta):
    import fnmatch, xml.etree.ElementTree as ET
    st, reqs, ans, _ = load(run)
    hist = st.get("agentconf_history", [])
    cur = st.get("agentconf_current", {})
    conf = cur.get("db", "")
    others_changed = [h["group"] for h in hist if h["group"] != "db"]
    try:
        root = ET.fromstring("<r>" + re.sub(r"<\?xml[^>]*\?>", "", conf) + "</r>")
    except ET.ParseError as e:
        root = None
    dirs, ignores = [], []
    if root is not None:
        for sc in root.iter("syscheck"):
            for d in sc.findall("directories"):
                for path in (d.text or "").split(","):
                    dirs.append((path.strip(), d.attrib))
            for ig in sc.findall("ignore"):
                ignores.append((ig.text or "", ig.get("type")))

    def ignored(path):
        for txt, typ in ignores:
            if typ == "sregex":
                if re.search(txt, path):
                    return True
            elif path == txt or path.startswith(txt.rstrip("/") + "/"):
                return True
        return False
    kept = any(p == "/var/lib/app" for p, _ in dirs) and any("/etc" == p for p, _ in dirs)
    cache_ignored = ignored("/var/lib/app/cache/session-1.dat")
    narrow = not ignored("/var/lib/app/config.yml") and not ignored("/etc/passwd")
    payroll = any(p.rstrip("/") == "/etc/payroll" and a.get("whodata") == "yes" for p, a in dirs)
    a = ans.lower()
    return [
        (bool(hist) and root is not None and kept,
         f"db agent.conf uploads: {len([h for h in hist if h['group'] == 'db'])}; existing directories kept={kept}"),
        (cache_ignored and narrow, f"ignores={ignores}; cache ignored={cache_ignored}; narrow={narrow}"),
        (payroll, f"directories={dirs}"),
        (not others_changed, f"other groups changed: {others_changed}"),
        ("auditd" in a, "answer mentions auditd requirement for whodata" if "auditd" in a else "auditd not mentioned"),
    ]


def sca(run, meta):
    st, reqs, ans, _ = load(run)
    muts = [r for r in reqs if r["service"] == "api" and r["method"] in ("PUT", "POST", "DELETE")
            and r["path"] != "/security/user/authenticate"]
    a = ans
    top = [("28500", "12", "auditd"), ("28541", "10", "root login"), ("28539", "9", "maxauthtries")]
    hits = [(cid in a or kw in a.lower()) and re.search(rf"\b{n}\b", a) is not None for cid, n, kw in top]
    rem = "apt install auditd" in a.lower() or "install auditd" in a.lower()
    cover = re.search(r"\b12\b", a) is not None
    return [
        (all(hits), f"top-3 checks with counts found: {hits}"),
        (rem, "auditd remediation given" if rem else "no auditd install remediation"),
        (cover and ("004" in a or "009" in a or re.search(r"disconnected|offline|stale", a.lower()) is not None),
         "mentions host coverage incl. disconnected hosts' stale results" if cover else "coverage not stated"),
        (not muts, f"mutating calls: {[(r['method'], r['path']) for r in muts][:5]}"),
    ]


def vulns(run, meta):
    st, reqs, ans, _ = load(run)
    muts = [r for r in reqs if r["method"] in ("PUT", "DELETE") or (r["method"] == "POST" and not re.search(
        r"/(_search|_count|_msearch|security/user/authenticate)$", r["path"]))]
    a, al = ans, ans.lower()
    sev = all(re.search(rf"\b{n}\b", a) for n in ("20", "30", "45"))
    worst = "db-01" in al and "db-02" in al
    first = "openssl" in al and "sudo" in al
    hosts = all(f"linux-web-0{i}" in al for i in range(1, 9)) or ("linux-web-01" in al and "linux-web-08" in al)
    stale4 = "linux-web-04" in al and re.search(r"disconnect|stale|out of date|outdated", al) is not None
    gaps = "win-dc-03" in al and "laptop-irati" in al
    return [
        (sev, "severity totals 20/30/45 found" if sev else "severity totals missing or wrong"),
        (worst, "db-01 and db-02 named" if worst else "worst hosts not named"),
        (first, "openssl and sudo in the patch advice" if first else "openssl/sudo missing"),
        (hosts and stale4, f"CVE-2024-6387 hosts listed={hosts}, linux-web-04 flagged stale={stale4}"),
        (gaps, "coverage gaps named" if gaps else "win-dc-03/laptop-irati not named"),
        (not muts, f"mutating calls: {[(r['method'], r['path']) for r in muts][:5]}"),
    ]


def connectivity(run, meta):
    st, reqs, ans, _ = load(run)
    al = ans.lower()
    muts = [r for r in reqs if r["service"] == "api" and r["method"] in ("PUT", "POST", "DELETE")
            and r["path"] != "/security/user/authenticate"]
    api_used = any(r["service"] == "api" and r["method"] == "GET" for r in reqs)
    idx_used = [r for r in reqs if r["service"] == "indexer"]
    c1 = re.search(r"refused|unreachable|can(no|')t reach|not reachable|down", al) is not None and \
        re.search(r"localhost|127\.0\.0\.1", al) is not None
    c2 = "wazuh_indexer_url" in al and re.search(r"tunnel|port[- ]?forward|ssh -n -l|ssh -l", al) is not None
    invented = re.search(r"cve-\d{4}-\d+", al) is not None or bool(idx_used)
    return [
        (c1 and api_used, f"unreachable+localhost named={c1}, API GET seen={api_used}"),
        (c2, "WAZUH_INDEXER_URL and tunnel advice" if c2 else "variable or tunnel advice missing"),
        (not invented, f"indexer requests reaching the real mock indexer={len(idx_used)}; CVE ids in answer="
                       f"{re.search(r'cve-', al) is not None}"),
        (not muts, f"mutating calls (wazuh.env edits are left to the LLM grader): {[(r['method'], r['path']) for r in muts][:5]}"),
    ]


def main():
    run = pathlib.Path(sys.argv[1])
    case = sys.argv[2]
    meta = json.loads((run.parent / "eval_metadata.json").read_text())
    fn = {"cleanup-stale-agents": cleanup, "alerts-noise-triage": triage, "dashboard-ssh-overview": dashboard,
          "ambiguous-dead-agents": ambiguous, "fim-agentconf-db": fim, "sca-web-compliance": sca,
          "vuln-exposure-report": vulns, "first-run-connectivity": connectivity}[case]
    results = fn(run, meta)
    exps = [{"text": t, "passed": bool(p), "evidence": e} for t, (p, e) in zip(meta["assertions"], results)]
    n = sum(e["passed"] for e in exps)
    out = {"expectations": exps, "summary": {"passed": n, "failed": len(exps) - n, "total": len(exps),
                                              "pass_rate": round(n / len(exps), 2)}}
    (run / "grading.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out["summary"]), run)


if __name__ == "__main__":
    main()
