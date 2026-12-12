#!/usr/bin/env python3
"""wazuh_api.py - small, dependency-free client for the Wazuh server API (and Indexer).

Configuration comes from environment variables so credentials never land in
shell history or in the conversation:

  WAZUH_API_URL         e.g. https://wazuh-manager.example:55000   (required for API calls)
  WAZUH_API_USER        API user (default: wazuh)
  WAZUH_API_PASSWORD    API password (required for API calls)
  WAZUH_INDEXER_URL     e.g. https://wazuh-indexer.example:9200   (only for `indexer`)
  WAZUH_INDEXER_USER    default: admin
  WAZUH_INDEXER_PASSWORD
  WAZUH_VERIFY_SSL      "true" to verify TLS certificates (default: false, Wazuh ships self-signed certs)
  WAZUH_CA_CERT         optional CA bundle path (implies verification)

Variables that are not set are read from an env file: $WAZUH_ENV_FILE, ./.wazuh.env or
~/.config/wazuh-skill/env (KEY=VALUE per line, keep it chmod 600).

Sub-commands (run with -h for details):
  info                         API/manager version, cluster mode, agent summary
  get|put|post|delete PATH     raw API call, e.g.  get /agents -p status=disconnected -p select=id,name
  download KIND NAME           fetch a rule/decoder/list file as raw text   (KIND = rule|decoder|list)
  upload KIND FILE             upload a rule/decoder/list file: lints rules/decoders with check_ruleset.py
                               first, backs up the old file when overwriting
  logtest                      run one or more log lines through the manager's analysis engine (4.x)
  audit                        download all custom decoders/rules, lint them together, flag dead references
  indexer METHOD PATH          raw call to the Wazuh Indexer (alerts search, 5.x Content Manager, ...)
  alerts top|list|histogram|wait  alert queries (top rules/agents/IPs, recent alerts, timeline;
                               wait = poll until a test event's alert lands)
  dashboard find|export|import|validate   Wazuh dashboard saved objects (import validates fields first)
  agentconf get|check|put|status         group agent.conf with lint, backup, diff and removal guard
  sca scores|failing                     SCA/CIS results per agent and most-failed checks across a group

Dashboard variables: WAZUH_DASHBOARD_URL (e.g. https://wazuh-dashboard.example), WAZUH_DASHBOARD_USER /
WAZUH_DASHBOARD_PASSWORD (default to the indexer credentials), WAZUH_DASHBOARD_TENANT (optional,
e.g. global or private, when multi-tenancy is enabled).

Exit codes: 0 ok, 1 request/HTTP error, 2 API answered but some items failed.
"""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

KIND_PATH = {"rule": "/rules/files", "decoder": "/decoders/files", "list": "/lists/files"}
TOKEN_CACHE_DIR = pathlib.Path(os.environ.get("XDG_CACHE_HOME", pathlib.Path.home() / ".cache")) / "wazuh-skill"


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def load_env_file():
    """Fill missing WAZUH_* variables from an env file (KEY=VALUE lines, # comments).

    Looks at $WAZUH_ENV_FILE, then ./.wazuh.env, then ~/.config/wazuh-skill/env. Real environment
    variables always win. This lets the user store credentials once instead of exporting them in
    every shell (agents usually run each command in a fresh shell).
    """
    candidates = [os.environ.get("WAZUH_ENV_FILE"), ".wazuh.env",
                  str(pathlib.Path.home() / ".config" / "wazuh-skill" / "env")]
    for c in candidates:
        if c and os.path.isfile(c):
            for line in pathlib.Path(c).read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip().removeprefix("export ").strip()
                v = v.strip().strip('"').strip("'")
                if k.startswith("WAZUH_") and k not in os.environ:
                    os.environ[k] = v
            return c
    return None


ENV_FILE = load_env_file()


def env(name, default=None, required=False):
    val = os.environ.get(name, default)
    if required and not val:
        die(f"environment variable {name} is not set (see the skill's SKILL.md, 'Connecting').")
    return val


def ssl_context():
    ca = os.environ.get("WAZUH_CA_CERT")
    verify = os.environ.get("WAZUH_VERIFY_SSL", "false").lower() in ("1", "true", "yes")
    if ca:
        return ssl.create_default_context(cafile=ca)
    if verify:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http(method, url, headers=None, body=None, timeout=60):
    """Return (status, content_type, body_bytes). Never raises on HTTP errors."""
    req = urllib.request.Request(url, data=body, method=method.upper(), headers=headers or {})
    try:
        with urllib.request.urlopen(req, context=ssl_context(), timeout=timeout) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read()
    except urllib.error.URLError as e:
        die(f"cannot reach {url}: {e.reason}")


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def jwt_exp(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return int(json.loads(base64.urlsafe_b64decode(payload))["exp"])
    except Exception:
        return int(time.time()) + 600  # Wazuh default lifetime is 900 s


class WazuhAPI:
    def __init__(self):
        self.base = env("WAZUH_API_URL", required=True).rstrip("/")
        self.user = env("WAZUH_API_USER", "wazuh")
        self.password = env("WAZUH_API_PASSWORD", required=True)
        key = hashlib.sha1(f"{self.base}|{self.user}".encode()).hexdigest()[:16]
        self.cache = TOKEN_CACHE_DIR / f"token-{key}.json"

    # -- auth -------------------------------------------------------------
    def _cached_token(self):
        try:
            data = json.loads(self.cache.read_text())
            if data["exp"] - 30 > time.time():
                return data["token"]
        except Exception:
            pass
        return None

    def _login(self):
        status, _, body = http("POST", f"{self.base}/security/user/authenticate",
                               headers={"Authorization": basic(self.user, self.password)})
        if status != 200:
            die(f"authentication failed (HTTP {status}): {body.decode(errors='replace')[:500]}")
        token = json.loads(body)["data"]["token"]
        TOKEN_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(TOKEN_CACHE_DIR, 0o700)
        self.cache.write_text(json.dumps({"token": token, "exp": jwt_exp(token)}))
        os.chmod(self.cache, 0o600)
        return token

    # -- requests ---------------------------------------------------------
    def request(self, method, path, params=None, body=None, content_type=None):
        if not path.startswith("/"):
            path = "/" + path
        url = self.base + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        for attempt in (0, 1):
            token = (self._cached_token() if attempt == 0 else None) or self._login()
            headers = {"Authorization": f"Bearer {token}"}
            if body is not None:
                headers["Content-Type"] = content_type or "application/json"
            status, ctype, data = http(method, url, headers, body)
            if status != 401:
                return status, ctype, data
        return status, ctype, data


def parse_params(pairs):
    params = {}
    for p in pairs or []:
        if "=" not in p:
            die(f"bad parameter '{p}', expected key=value")
        k, v = p.split("=", 1)
        params[k] = v
    return params


def read_body(args):
    if getattr(args, "data_file", None):
        return pathlib.Path(args.data_file).read_bytes()
    if getattr(args, "data", None) is not None:
        return args.data.encode()
    return None


def emit(status, ctype, data):
    """Print the response and return the exit code."""
    text = data.decode(errors="replace")
    if "json" in ctype:
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            print(text)
            return 0 if status < 400 else 1
        print(json.dumps(obj, indent=2, ensure_ascii=False))
        if status >= 400:
            return 1
        d = obj.get("data") if isinstance(obj, dict) else None
        if isinstance(d, dict) and d.get("total_failed_items"):
            print(f"warning: {d['total_failed_items']} item(s) failed - see data.failed_items", file=sys.stderr)
            return 2
        return 0
    print(text)
    return 0 if status < 400 else 1


# -- commands -------------------------------------------------------------

def cmd_raw(args):
    api = WazuhAPI()
    status, ctype, data = api.request(args.method, args.path, parse_params(args.param),
                                      read_body(args), args.content_type)
    return emit(status, ctype, data)


def cmd_info(args):
    api = WazuhAPI()
    out = {}
    s, _, d = api.request("GET", "/")
    if s == 200:
        root = json.loads(d).get("data", {})
        out["api_version"] = root.get("api_version")
        out["hostname"] = root.get("hostname")
        try:
            out["major_version"] = int(str(root.get("api_version", "")).lstrip("v").split(".")[0])
        except ValueError:
            out["major_version"] = None
    else:
        out["root_error"] = f"HTTP {s}"
    for key, path in (("manager_info", "/manager/info"), ("cluster", "/cluster/status"),
                      ("agents", "/agents/summary/status")):
        s, _, d = api.request("GET", path)
        if s == 200:
            data = json.loads(d).get("data", {})
            items = data.get("affected_items")
            out[key] = items[0] if isinstance(items, list) and len(items) == 1 else data
        else:
            out[key] = f"unavailable (HTTP {s})"
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_download(args):
    api = WazuhAPI()
    params = {"raw": "true"}
    if args.relative_dirname:
        params["relative_dirname"] = args.relative_dirname
    s, ctype, d = api.request("GET", f"{KIND_PATH[args.kind]}/{args.name}", params)
    if s != 200:
        return emit(s, ctype, d)
    if args.output:
        pathlib.Path(args.output).write_bytes(d)
        print(f"saved {args.name} -> {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(d.decode(errors="replace"))
    return 0


def rule_ids_in(xml_text):
    """Rule ids defined in a rules file, skipping commented-out rules and overwrite="yes" rules."""
    text = re.sub(r"<!--.*?-->", "", xml_text, flags=re.S)
    ids = []
    for attrs in re.findall(r"<rule\b([^>]*)>", text):
        m = re.search(r"\bid\s*=\s*[\"'](\d+)", attrs)
        if m and not re.search(r"\boverwrite\s*=\s*[\"']yes", attrs):
            ids.append(m.group(1))
    return ids


def duplicate_rule_ids(api, ids, target_name):
    """{id: filename} for ids that already exist on the manager in a file other than target_name."""
    dups = {}
    for i in range(0, len(ids), 200):
        chunk = ids[i:i + 200]
        s, _, d = api.request("GET", "/rules", {"rule_ids": ",".join(chunk), "limit": str(len(chunk) * 4)})
        if s != 200:
            print(f"warning: could not check for duplicate rule ids (HTTP {s})", file=sys.stderr)
            return {}
        for item in json.loads(d).get("data", {}).get("affected_items", []):
            if item.get("filename") != target_name:
                dups.setdefault(str(item["id"]), item.get("filename"))
    return dups


def decoder_names_in(xml_text):
    """Decoder names defined in a decoders file, skipping commented-out ones."""
    text = re.sub(r"<!--.*?-->", "", xml_text, flags=re.S)
    return sorted(set(re.findall(r"<decoder\b[^>]*\bname\s*=\s*[\"']([^\"']+)", text)))


def lint_before_upload(path):
    """Run check_ruleset.py on the file. Returns True when it has no errors."""
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    try:
        import check_ruleset
    finally:
        sys.path.pop(0)
    errors, warnings, infos, _ = check_ruleset.check([str(path)])
    for e in errors:
        print(f"check_ruleset ERROR: {e}", file=sys.stderr)
    for w in warnings:
        print(f"check_ruleset WARN:  {w}", file=sys.stderr)
    for i in infos:
        print(f"check_ruleset INFO:  {i}", file=sys.stderr)
    return not errors


def decoder_preflight(api, src_text, name, old_text):
    """Warn about decoder names defined elsewhere, and about names this upload removes that rules use."""
    names = decoder_names_in(src_text)
    elsewhere = {}
    for i in range(0, len(names), 50):
        chunk = names[i:i + 50]
        s, _, d = api.request("GET", "/decoders", {"decoder_names": ",".join(chunk), "limit": "500"})
        if s != 200:
            print(f"warning: could not check decoder names on the manager (HTTP {s})", file=sys.stderr)
            break
        for item in json.loads(d).get("data", {}).get("affected_items", []):
            if item.get("filename") != name:
                elsewhere.setdefault(item["name"], set()).add(
                    f"{item.get('relative_dirname', '')}/{item.get('filename')}")
    for dn, files in sorted(elsewhere.items()):
        print(f"warning: decoder '{dn}' is also defined in {', '.join(sorted(files))}. Same-name parents "
              "are alternatives, and a child attaches only to those loaded before it (files load "
              "alphabetically): keep one definition unless that is intended.", file=sys.stderr)
    if old_text is None:
        return
    removed = sorted(set(decoder_names_in(old_text)) - set(names) - set(elsewhere))
    if not removed:
        return
    users, offset = {}, 0
    while True:
        s, _, d = api.request("GET", "/rules", {"limit": "500", "offset": str(offset),
                                                "select": "id,filename,details"})
        if s != 200:
            return
        data = json.loads(d).get("data", {})
        items = data.get("affected_items", [])
        for it in items:
            da = (it.get("details") or {}).get("decoded_as")
            if da in removed:
                users.setdefault(da, []).append(f"{it['id']} ({it.get('filename')})")
        offset += len(items)
        if not items or offset >= data.get("total_affected_items", 0):
            break
    for dn, rules in sorted(users.items()):
        print(f"warning: this upload removes decoder '{dn}', which rules still use in <decoded_as>: "
              f"{', '.join(rules[:10])}{' ...' if len(rules) > 10 else ''}. The API will reject it with "
              "'Invalid decoder name'. Order: upload decoders that keep the old name, update the rules, "
              "then remove the old decoder.", file=sys.stderr)


def cmd_upload(args):
    api = WazuhAPI()
    src = pathlib.Path(args.file)
    name = args.name or src.name
    if args.kind in ("rule", "decoder") and not args.no_check:
        if not lint_before_upload(src):
            die(f"refusing to upload {src}: check_ruleset.py found errors (above). Fix them, or pass "
                "--no-check to upload anyway.")
    base = f"{KIND_PATH[args.kind]}/{name}"
    params = {}
    if args.relative_dirname:
        params["relative_dirname"] = args.relative_dirname
    s, _, _ = api.request("GET", base, {**params, "raw": "true"})
    exists = s == 200
    if not exists:
        print(f"note: '{name}' does not exist on the manager; this creates a NEW file "
              f"(the remote name comes from --name, else the local basename).", file=sys.stderr)
    if args.kind == "rule" and not args.allow_duplicate_ids:
        dups = duplicate_rule_ids(api, rule_ids_in(src.read_text(errors="replace")), name)
        if dups:
            files = sorted(set(dups.values()))
            hint = (f" To replace that file use: upload rule {args.file} --name {files[0]} --overwrite."
                    if len(files) == 1 else "")
            die(f"refusing to upload as '{name}': rule ids already defined in other file(s): "
                + ", ".join(f"{i} ({f})" for i, f in sorted(dups.items()))
                + f". Duplicate ids are ignored by analysisd (only the first is loaded).{hint} "
                "Use overwrite=\"yes\" on the rule to redefine a stock rule, or --allow-duplicate-ids to force.")
    if args.kind == "decoder":
        old_text = None
        if exists:
            s, _, old = api.request("GET", base, {**params, "raw": "true"})
            old_text = old.decode(errors="replace") if s == 200 else None
        decoder_preflight(api, src.read_text(errors="replace"), name, old_text)
    if args.overwrite:
        params["overwrite"] = "true"
        s, _, old = api.request("GET", base, {**params, "raw": "true"})
        if s == 200:
            bdir = pathlib.Path(args.backup_dir)
            bdir.mkdir(parents=True, exist_ok=True)
            bpath = bdir / f"{name}.{time.strftime('%Y%m%d-%H%M%S')}.bak"
            bpath.write_bytes(old)
            print(f"backup of current {name} -> {bpath}", file=sys.stderr)
    s, ctype, d = api.request("PUT", base, params, src.read_bytes(), "application/octet-stream")
    rc = emit(s, ctype, d)
    if rc != 0 and b"Invalid decoder name" in d:
        print("hint: 'Invalid decoder name: X' means a rule's <decoded_as> (or a child's <parent>) names "
              "X and, after this upload, no decoder X would exist. The API test-loads the whole ruleset "
              "and kept the old file. If you are renaming or removing X: upload decoders that still "
              "define X, update the rules, then remove X.", file=sys.stderr)
    if rc == 0:
        print("uploaded. Test it with `logtest`, then validate config and restart/reload "
              "the manager so analysisd picks it up.", file=sys.stderr)
    return rc


def list_files(api, kind, relative_dirname):
    s, _, d = api.request("GET", KIND_PATH[kind], {"relative_dirname": relative_dirname, "limit": "500"})
    if s != 200:
        die(f"could not list {kind} files in {relative_dirname} (HTTP {s})")
    return [i for i in json.loads(d).get("data", {}).get("affected_items", []) if i.get("status") != "disabled"]


def existing(api, path, param, names, key):
    """Subset of names that exist on the manager (rule ids or decoder names)."""
    found = set()
    for i in range(0, len(names), 50):
        chunk = names[i:i + 50]
        s, _, d = api.request("GET", path, {param: ",".join(chunk), "limit": "1000", "select": key})
        if s != 200:
            return None
        found.update(str(it[key]) for it in json.loads(d).get("data", {}).get("affected_items", []))
    return found


def cmd_audit(args):
    """Download every custom decoder/rule file and lint them together, resolving references on the manager."""
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    import check_ruleset
    api = WazuhAPI()
    outdir = pathlib.Path(args.output or f"wazuh-audit/{time.strftime('%Y%m%d-%H%M%S')}")
    paths = []
    for kind, rel in (("decoder", args.decoder_dir), ("rule", args.rule_dir)):
        for item in sorted(list_files(api, kind, rel), key=lambda i: i["filename"]):
            s, _, d = api.request("GET", f"{KIND_PATH[kind]}/{item['filename']}",
                                  {"relative_dirname": rel, "raw": "true"})
            if s != 200:
                die(f"could not download {rel}/{item['filename']} (HTTP {s})")
            dest = outdir / rel / item["filename"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(d)
            paths.append(str(dest))
    if not paths:
        die("no custom decoder or rule files found")
    print(f"downloaded {len(paths)} file(s) to {outdir}", file=sys.stderr)
    ext = {}
    errors, warnings, infos, counts = check_ruleset.check(paths, ext)
    # references outside the custom files must exist in the stock ruleset, or the rule is dead
    missing = []
    for label, path, param, key, names in (
            ("rule id (if_sid/if_matched_sid)", "/rules", "rule_ids", "id", ext.get("rules", [])),
            ("decoder (decoded_as)", "/decoders", "decoder_names", "name", ext.get("decoders", [])),
            ("parent decoder", "/decoders", "decoder_names", "name", ext.get("parents", []))):
        if not names:
            continue
        have = existing(api, path, param, names, key)
        if have is None:
            infos.append(f"could not resolve {label} references on the manager: {', '.join(names)}")
            continue
        users = ext.get("rule_users", {}) if key == "id" else {}
        missing += [f"{label} '{n}' is referenced but not loaded on the manager"
                    + (f" (by rule {', '.join(users[n])}: analysisd ignores that condition, "
                       "so the rule is dead)" if n in users else " (the rules using it can never match)")
                    for n in names if n not in have]
    errors = missing + errors
    infos = [i for i in infos if not i.startswith("external")]
    for e in errors:
        print(f"ERROR   {e}")
    for w in warnings:
        print(f"WARN    {w}")
    for i in infos:
        print(f"INFO    {i}")
    print()
    for path, c in counts.items():
        print(f"  {path}: " + ("not parsed" if c is None else f"{c[0]} rule(s), {c[1]} decoder(s)"))
    print(f"RESULT: {'FAIL' if errors else 'PASS'} - {len(errors)} error(s), {len(warnings)} warning(s)")
    return 1 if errors else 0


def summarize_logtest(data):
    out = data.get("output", {})
    rule = out.get("rule", {})
    return {
        "decoder": out.get("decoder", {}),
        "decoded_fields": out.get("data", {}),
        "predecoder": out.get("predecoder", {}),
        "rule": {k: rule.get(k) for k in ("id", "level", "description", "groups", "firedtimes", "mitre",
                                          "frequency") if k in rule} or None,
        "alert": data.get("alert"),
        "messages": data.get("messages", []),
    }


def cmd_logtest(args):
    api = WazuhAPI()
    events = list(args.event or [])
    if args.events_file:
        events += [l.rstrip("\n") for l in pathlib.Path(args.events_file).read_text().splitlines() if l.strip()]
    if not events:
        die("give --event (repeatable) or --events-file")
    token, results, rc = None, [], 0
    for n, ev in enumerate(events):
        if n and args.delay:
            time.sleep(args.delay)
        body = {"event": ev, "log_format": args.log_format, "location": args.location}
        if token:
            body["token"] = token
        s, ctype, d = api.request("PUT", "/logtest", body=json.dumps(body).encode())
        if s != 200:
            return emit(s, ctype, d)
        data = json.loads(d).get("data", {})
        token = data.get("token", token)
        results.append({"event": ev, **(data if args.full else summarize_logtest(data))})
    print(json.dumps(results, indent=2, ensure_ascii=False))
    if token and not args.keep_session:
        api.request("DELETE", f"/logtest/sessions/{token}")
    elif token:
        print(f"session token: {token}", file=sys.stderr)
    return rc


def indexer_request(method, path, params=None, body=None, content_type=None):
    base = env("WAZUH_INDEXER_URL", required=True).rstrip("/")
    user = env("WAZUH_INDEXER_USER", "admin")
    pw = env("WAZUH_INDEXER_PASSWORD", required=True)
    path = path if path.startswith("/") else "/" + path
    url = base + path
    if params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
    headers = {"Authorization": basic(user, pw)}
    if body is not None:
        headers["Content-Type"] = content_type or "application/json"
    return http(method, url, headers, body)


def cmd_indexer(args):
    s, ctype, d = indexer_request(args.method, args.path, parse_params(args.param), read_body(args),
                                  args.content_type)
    return emit(s, ctype, d)


# -- alerts (Indexer search helpers) ----------------------------------------

def parse_where(clauses):
    """field=value (term; a|b = any of), field!=value (exclude), field~text (phrase match), field>N, field<N."""
    flt, must_not = [], []
    for c in clauses or []:
        for op in ("!=", ">=", "<=", "=", "~", ">", "<"):
            if op in c:
                field, value = c.split(op, 1)
                field, value = field.strip(), value.strip()
                break
        else:
            die(f"bad --where '{c}' (use field=value, field!=value, field~text, field>N, field<N)")
        if op in ("=", "!="):
            vals = value.split("|")
            q = {"terms": {field: vals}} if len(vals) > 1 else {"term": {field: value}}
            (flt if op == "=" else must_not).append(q)
        elif op == "~":
            flt.append({"match_phrase": {field: value}})
        else:
            rng = {">": "gt", "<": "lt", ">=": "gte", "<=": "lte"}[op]
            flt.append({"range": {field: {rng: float(value) if value.replace(".", "", 1).isdigit() else value}}})
    return flt, must_not


def alert_query(args):
    flt, must_not = parse_where(args.where)
    flt.append({"range": {args.time_field: {"gte": f"now-{args.since}"}}})
    if args.min_level is not None:
        flt.append({"range": {args.level_field: {"gte": args.min_level}}})
    return {"bool": {"filter": flt, "must_not": must_not}}


def search(args, body):
    s, ctype, d = indexer_request("POST", f"/{args.index}/_search", body=json.dumps(body).encode())
    if s != 200:
        emit(s, ctype, d)
        sys.exit(1)
    return json.loads(d)


def get_path(doc, dotted):
    cur = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def buckets(agg):
    out = []
    for b in agg.get("buckets", []):
        item = {"value": b.get("key_as_string", b.get("key")), "count": b["doc_count"]}
        if "sub" in b:
            item["top"] = buckets(b["sub"])
        out.append(item)
    return out


def total_hits(res):
    t = res.get("hits", {}).get("total", 0)
    return t.get("value", 0) if isinstance(t, dict) else t


def cmd_alerts(args):
    query = alert_query(args)
    if args.action == "top":
        terms = {"field": args.field, "size": args.size}
        agg = {"terms": terms}
        if args.then:
            agg["aggs"] = {"sub": {"terms": {"field": args.then, "size": args.then_size}}}
        res = search(args, {"size": 0, "track_total_hits": True, "query": query, "aggs": {"top": agg}})
        out = {"index": args.index, "since": args.since, "total_alerts": total_hits(res),
               "field": args.field, "buckets": buckets(res["aggregations"]["top"])}
        if args.field in ("rule.id",) and out["buckets"]:
            # attach descriptions/levels so the answer is readable
            ids = [b["value"] for b in out["buckets"]]
            desc = search(args, {"size": 0, "query": {"terms": {"rule.id": ids}},
                                 "aggs": {"r": {"terms": {"field": "rule.id", "size": len(ids)},
                                                "aggs": {"d": {"top_hits": {"size": 1, "_source": [
                                                    "rule.description", "rule.level", "rule.groups"]}}}}}})
            info = {}
            for b in desc.get("aggregations", {}).get("r", {}).get("buckets", []):
                hits = b.get("d", {}).get("hits", {}).get("hits", [])
                if hits:
                    info[b["key"]] = hits[0].get("_source", {}).get("rule", {})
            for b in out["buckets"]:
                r = info.get(b["value"], {})
                b.update({k: r[k] for k in ("description", "level", "groups") if k in r})
    elif args.action == "histogram":
        res = search(args, {"size": 0, "track_total_hits": True, "query": query, "aggs": {"h": {
            "date_histogram": {"field": args.time_field, "fixed_interval": args.interval, "min_doc_count": 0}}}})
        out = {"index": args.index, "since": args.since, "total_alerts": total_hits(res),
               "interval": args.interval, "buckets": buckets(res["aggregations"]["h"])}
    elif args.action == "wait":
        fields = [f.strip() for f in args.fields.split(",") if f.strip()]
        deadline = time.time() + args.timeout
        while True:
            res = search(args, {"size": args.size, "track_total_hits": True, "query": query,
                                "sort": [{args.time_field: {"order": "desc"}}]})
            if total_hits(res) or time.time() >= deadline:
                break
            time.sleep(max(0.5, min(10, deadline - time.time())))
        rows = [{f: get_path(h.get("_source", {}), f) for f in fields} for h in res.get("hits", {}).get("hits", [])]
        out = {"index": args.index, "since": args.since, "found": bool(rows), "total_alerts": total_hits(res),
               "alerts": rows}
        print(json.dumps(out, indent=2, ensure_ascii=False))
        if not rows:
            print(f"no matching alert after {args.timeout}s. Check the event reached the manager (archives, "
                  "if enabled), that the rule's level is >= log_alert_level, and that the manager was "
                  "restarted after the upload.", file=sys.stderr)
        return 0 if rows else 1
    else:  # list
        fields = [f.strip() for f in args.fields.split(",") if f.strip()]
        res = search(args, {"size": args.size, "track_total_hits": True, "query": query,
                            "sort": [{args.time_field: {"order": "desc"}}]})
        rows = []
        for h in res.get("hits", {}).get("hits", []):
            src = h.get("_source", {})
            rows.append({f: get_path(src, f) for f in fields})
        out = {"index": args.index, "since": args.since, "total_alerts": total_hits(res), "shown": len(rows),
               "alerts": rows}
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


# -- dashboard (OpenSearch Dashboards saved objects) -------------------------

def dashboard_request(method, path, params=None, body=None, content_type="application/json"):
    base = env("WAZUH_DASHBOARD_URL", required=True).rstrip("/")
    user = os.environ.get("WAZUH_DASHBOARD_USER") or env("WAZUH_INDEXER_USER", "admin")
    pw = os.environ.get("WAZUH_DASHBOARD_PASSWORD") or env("WAZUH_INDEXER_PASSWORD", required=True)
    url = base + path
    if params:
        url += "?" + urllib.parse.urlencode(params, doseq=True)
    headers = {"Authorization": basic(user, pw), "osd-xsrf": "true"}
    tenant = os.environ.get("WAZUH_DASHBOARD_TENANT")
    if tenant:
        headers["securitytenant"] = tenant
    if body is not None:
        headers["Content-Type"] = content_type
    return http(method, url, headers, body)


INDEX_REF = "kibanaSavedObjectMeta.searchSourceJSON.index"


def fetch_index_pattern_fields(ip_id, cache={}):
    """Return {field_name: field_dict} for an index pattern id from the dashboard, or None."""
    if ip_id in cache:
        return cache[ip_id]
    s, _, d = dashboard_request("GET", f"/api/saved_objects/index-pattern/{urllib.parse.quote(ip_id, safe='')}")
    fields = None
    if s == 200:
        try:
            fields = {f["name"]: f for f in json.loads(json.loads(d)["attributes"].get("fields") or "[]")}
        except Exception:
            fields = None
    cache[ip_id] = fields if s == 200 else False
    return cache[ip_id]


def validate_saved_objects(text):
    """Check NDJSON saved objects before import: JSON-string attributes parse, panel and index
    references resolve (in the file or on the dashboard), aggregation fields exist in the index
    pattern, terms use aggregatable fields, date_histogram uses a date field.
    Returns (problems, warnings)."""
    objs, problems, warnings = [], [], []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError as e:
            problems.append(f"line {n}: not valid JSON ({e})")
            continue
        if "exportedCount" in o:
            continue
        objs.append(o)
    in_file = {(o.get("type"), o.get("id")): o for o in objs}

    def exists(t, i):
        if (t, i) in in_file:
            return True
        s, _, _ = dashboard_request("GET", f"/api/saved_objects/{t}/{urllib.parse.quote(str(i), safe='')}")
        return s == 200

    def fields_for(ip_id):
        o = in_file.get(("index-pattern", ip_id))
        if o:
            try:
                return {f["name"]: f for f in json.loads(o["attributes"].get("fields") or "[]")}
            except Exception:
                return None
        return fetch_index_pattern_fields(ip_id)

    for o in objs:
        t, i, at = o.get("type"), o.get("id"), o.get("attributes") or {}
        label = f"{t} '{at.get('title', i)}'"
        refs = {r.get("name"): r for r in o.get("references", [])}
        for r in o.get("references", []):
            if not exists(r.get("type"), r.get("id")):
                problems.append(f"{label}: reference {r.get('type')}:{r.get('id')} does not exist "
                                "(neither in the file nor on the dashboard)")
        if t in ("visualization", "search"):
            try:
                ss = json.loads(at.get("kibanaSavedObjectMeta", {}).get("searchSourceJSON") or "{}")
            except Exception:
                problems.append(f"{label}: searchSourceJSON is not a valid JSON string")
                ss = {}
            fields = None
            irn = ss.get("indexRefName")
            if irn:
                if irn not in refs:
                    problems.append(f"{label}: indexRefName '{irn}' has no matching reference")
                else:
                    fields = fields_for(refs[irn]["id"])
                    if fields is False:
                        problems.append(f"{label}: index pattern '{refs[irn]['id']}' not found on the dashboard")
                        fields = None
            if t == "visualization":
                try:
                    vs = json.loads(at.get("visState") or "")
                except Exception:
                    problems.append(f"{label}: visState is not a valid JSON string")
                    continue
                for agg in vs.get("aggs", []):
                    f = (agg.get("params") or {}).get("field")
                    if not f or not fields:
                        continue
                    fd = fields.get(f)
                    if fd is None:
                        norm = lambda x: x.split(".")[-1].replace("_", "").lower()
                        close = [x for x in fields if norm(x) == norm(f)][:3]
                        problems.append(f"{label}: field '{f}' is not in the index pattern"
                                        + (f" (did you mean {', '.join(close)}?)" if close else ""))
                    elif agg.get("type") == "date_histogram" and fd.get("type") != "date":
                        problems.append(f"{label}: date_histogram on non-date field '{f}'")
                    elif agg.get("type") in ("terms", "significant_terms", "cardinality") and \
                            fd.get("aggregatable") is False:
                        problems.append(f"{label}: field '{f}' is not aggregatable")
                if fields:
                    q = (ss.get("query") or {}).get("query") or ""
                    for qf in re.findall(r"([A-Za-z_@][\w.@]*)\s*:", q if isinstance(q, str) else ""):
                        if qf not in fields:
                            warnings.append(f"{label}: query field '{qf}' is not in the index pattern")
        if t == "dashboard":
            try:
                panels = json.loads(at.get("panelsJSON") or "[]")
            except Exception:
                problems.append(f"{label}: panelsJSON is not a valid JSON string")
                panels = []
            for p_ in panels:
                prn = p_.get("panelRefName")
                if prn and prn not in refs:
                    problems.append(f"{label}: panel {p_.get('panelIndex')} panelRefName '{prn}' not in references")
                if not all(k in (p_.get("gridData") or {}) for k in ("x", "y", "w", "h")):
                    problems.append(f"{label}: panel {p_.get('panelIndex')} gridData needs x, y, w, h")
                pv = p_.get("version")
                if not isinstance(pv, str) or not SEMVER_RE.match(pv):
                    problems.append(f"{label}: panel {p_.get('panelIndex')} needs a semver 'version' "
                                    f"(e.g. '2.19.0') - the dashboard app's panel migration calls "
                                    f"semver.coerce(panel.version) on open and the dashboard renders "
                                    f"empty when it is null (seen on OSD 2.19 / Wazuh 4.14). "
                                    f"`dashboard import` fills it from the dashboard's /api/status")
    return problems, warnings


# -- agent.conf (centralized group configuration) ----------------------------

AGENTCONF_SECTIONS = {"syscheck", "rootcheck", "localfile", "wodle", "sca", "client_buffer", "labels",
                      "active-response", "logging", "socket", "command", "remote_commands", "client",
                      "syscollector", "osquery", "vulnerability-detector", "cis-cat", "docker-listener"}
DIR_ATTRS = {"realtime", "whodata", "report_changes", "check_all", "check_sum", "check_sha1sum", "check_md5sum",
             "check_sha256sum", "check_size", "check_owner", "check_group", "check_perm", "check_attrs",
             "check_mtime", "check_inode", "restrict", "tags", "recursion_level", "follow_symbolic_link",
             "diff_size_limit"}


def check_agentconf(text):
    """Offline lint of an agent.conf. Returns (errors, warnings)."""
    import xml.etree.ElementTree as ET
    errors, warnings = [], []
    body = re.sub(r"<\?xml[^>]*\?>", "", text)
    try:
        root = ET.fromstring(f"<__root__>{body}</__root__>")
    except ET.ParseError as e:
        return [f"XML not well-formed: {e} (escape & as &amp; and < as &lt;)"], []
    blocks = list(root)
    if not blocks:
        errors.append("no <agent_config> block found")
    for b in blocks:
        if b.tag != "agent_config":
            errors.append(f"top-level <{b.tag}> - everything must be inside <agent_config>")
            continue
        flt = {k: v for k, v in b.attrib.items()}
        for k in flt:
            if k not in ("os", "name", "profile"):
                warnings.append(f"<agent_config {k}=...>: unknown filter (valid: os, name, profile)")
        where = "<agent_config" + "".join(f' {k}="{v}"' for k, v in flt.items()) + ">"
        for sec in b:
            if sec.tag not in AGENTCONF_SECTIONS:
                warnings.append(f"{where}: unknown section <{sec.tag}>")
            if sec.tag == "syscheck":
                seen = {}
                for d in sec.findall("directories"):
                    for a in d.attrib:
                        if a not in DIR_ATTRS:
                            errors.append(f"{where} syscheck <directories {a}=...>: unknown attribute")
                    if d.get("realtime") == "yes" and d.get("whodata") == "yes":
                        warnings.append(f"{where} syscheck {d.text}: realtime and whodata both set - whodata wins")
                    for path in [x.strip() for x in (d.text or "").split(",") if x.strip()]:
                        if path in seen:
                            warnings.append(f"{where} syscheck: '{path}' listed twice - the last one overrides")
                        seen[path] = d.attrib
                for ig in sec.findall("ignore"):
                    if ig.get("type") not in (None, "sregex"):
                        errors.append(f"{where} syscheck <ignore type='{ig.get('type')}'>: only type=\"sregex\"")
                    if ig.get("type") == "sregex":
                        try:
                            re.compile(ig.text or "")
                        except re.error as e:
                            warnings.append(f"{where} syscheck ignore regex '{ig.text}': {e}")
            if sec.tag == "localfile":
                if sec.find("location") is None and sec.find("command") is None:
                    errors.append(f"{where} <localfile> needs <location> (or <command>)")
                if sec.find("log_format") is None:
                    errors.append(f"{where} <localfile> needs <log_format>")
    return errors, warnings


def cmd_agentconf(args):
    if args.action == "check":
        errs, warns = check_agentconf(pathlib.Path(args.target).read_text())
        for w in warns:
            print(f"WARN   {w}")
        for e in errs:
            print(f"ERROR  {e}")
        print(f"{len(errs)} error(s), {len(warns)} warning(s)")
        return 1 if errs else 0
    api = WazuhAPI()
    group = args.target
    if args.action == "get":
        s, ctype, d = api.request("GET", f"/groups/{group}/files/agent.conf", {"raw": "true"})
        if s != 200:
            return emit(s, ctype, d)
        if args.output:
            pathlib.Path(args.output).write_bytes(d)
            print(f"saved {group} agent.conf -> {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(d.decode(errors="replace"))
        return 0
    if args.action == "status":
        s, ctype, d = api.request("GET", "/agents", {"group": group, "select": "id,name,status,group_config_status"})
        return emit(s, ctype, d)
    # put
    if not args.file:
        die("agentconf put GROUP FILE")
    new = pathlib.Path(args.file).read_text()
    errs, warns = check_agentconf(new)
    for w in warns:
        print(f"WARN   {w}", file=sys.stderr)
    if errs:
        for e in errs:
            print(f"ERROR  {e}", file=sys.stderr)
        die("agent.conf has errors - nothing uploaded")
    s, _, old = api.request("GET", f"/groups/{group}/files/agent.conf", {"raw": "true"})
    if s == 200:
        import difflib
        bdir = pathlib.Path(args.backup_dir)
        bdir.mkdir(parents=True, exist_ok=True)
        bpath = bdir / f"agent.conf.{group}.{time.strftime('%Y%m%d-%H%M%S')}.bak"
        bpath.write_bytes(old)
        print(f"backup of current {group} agent.conf -> {bpath}", file=sys.stderr)
        diff = list(difflib.unified_diff(old.decode(errors="replace").splitlines(), new.splitlines(),
                                         f"{group}/agent.conf (current)", f"{group}/agent.conf (new)", lineterm=""))
        print("\n".join(diff) if diff else "(no changes)", file=sys.stderr)
        if not diff:
            return 0
        removed = [l for l in diff if l.startswith("-") and not l.startswith("---") and l.strip("- ")]
        if removed and not args.allow_removals:
            die(f"the new file removes {len(removed)} line(s) from the current config (see diff). If that is "
                "intended, re-run with --allow-removals; otherwise start from `agentconf get` and edit that.")
    s, ctype, d = api.request("PUT", f"/groups/{group}/configuration", body=new.encode(),
                              content_type="application/xml")
    rc = emit(s, ctype, d)
    if rc == 0:
        print(f"uploaded. Agents in '{group}' pick it up on their next keep-alive and restart automatically; "
              f"check with: agentconf status {group}", file=sys.stderr)
    return rc


def target_agents(api, args):
    params = {"select": "id,name,status,os.platform", "limit": "100000"}
    if args.group:
        params["group"] = args.group
    if args.agents:
        params["agents_list"] = args.agents
    s, ctype, d = api.request("GET", "/agents", params)
    if s != 200:
        emit(s, ctype, d)
        sys.exit(1)
    return [a for a in json.loads(d)["data"]["affected_items"] if a["id"] != "000"]


def cmd_sca(args):
    api = WazuhAPI()
    agents = target_agents(api, args)
    scores, failing, skipped = [], {}, []
    for a in agents:
        s, _, d = api.request("GET", f"/sca/{a['id']}")
        if s != 200:
            skipped.append(f"{a['id']} {a['name']} (HTTP {s})")
            continue
        pols = json.loads(d)["data"]["affected_items"]
        if not pols:
            skipped.append(f"{a['id']} {a['name']} ({a.get('status')}, no SCA results)")
        for pol in pols:
            if args.policy and pol.get("policy_id") != args.policy:
                continue
            scores.append({"agent": a["name"], "id": a["id"], "status": a.get("status"),
                           "policy": pol.get("policy_id"), "score": pol.get("score"), "pass": pol.get("pass"),
                           "fail": pol.get("fail"), "end_scan": pol.get("end_scan")})
            if args.action == "failing":
                s2, _, d2 = api.request("GET", f"/sca/{a['id']}/checks/{pol['policy_id']}",
                                        {"result": "failed", "limit": "1000",
                                         "select": "id,title,remediation,compliance"})
                if s2 != 200:
                    continue
                for c in json.loads(d2)["data"]["affected_items"]:
                    k = (pol["policy_id"], c["id"])
                    e = failing.setdefault(k, {"policy": pol["policy_id"], "check_id": c["id"],
                                               "title": c.get("title"), "remediation": c.get("remediation"),
                                               "agents": []})
                    e["agents"].append(a["name"])
    if args.action == "scores":
        out = {"agents_checked": len(agents), "results": sorted(scores, key=lambda x: x["score"] or 0)}
    else:
        top = sorted(failing.values(), key=lambda e: -len(e["agents"]))[:args.size]
        for e in top:
            e["failed_on"] = len(e["agents"])
        n_scanned = len({x["id"] for x in scores})
        out = {"agents_with_results": n_scanned, "most_failed_checks": top}
    if skipped:
        out["skipped"] = skipped
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


SEMVER_RE = re.compile(r"\s*v?\d+(\.\d+)+")


def dashboard_version():
    """OpenSearch Dashboards version from /api/status, or None."""
    s, _, d = dashboard_request("GET", "/api/status")
    if s != 200:
        return None
    try:
        return json.loads(d).get("version", {}).get("number")
    except ValueError:
        return None


def fill_panel_versions(text, version):
    """Give every dashboard panel without a semver 'version' the given one. Returns (text, n_filled)."""
    out, filled = [], 0
    for line in text.splitlines():
        try:
            obj = json.loads(line) if line.strip() else None
        except ValueError:
            obj = None
        if not obj or obj.get("type") != "dashboard" or "panelsJSON" not in obj.get("attributes", {}):
            out.append(line)
            continue
        try:
            panels = json.loads(obj["attributes"]["panelsJSON"])
        except ValueError:
            out.append(line)
            continue
        n = 0
        for p_ in panels:
            if isinstance(p_, dict) and not (isinstance(p_.get("version"), str) and SEMVER_RE.match(p_["version"])):
                p_["version"] = version
                n += 1
        if n:
            obj["attributes"]["panelsJSON"] = json.dumps(panels)
            line = json.dumps(obj, ensure_ascii=False)
            filled += n
        out.append(line)
    return "\n".join(out) + "\n", filled


def cmd_dashboard(args):
    if args.action == "version":
        v = dashboard_version()
        if not v:
            die("could not read the dashboard version from /api/status")
        print(v)
        return 0
    if args.action == "find":
        params = {"type": args.type or ["dashboard", "visualization", "index-pattern", "search"],
                  "per_page": args.size}
        if args.search:
            params["search"] = args.search
            params["search_fields"] = "title"
        s, ctype, d = dashboard_request("GET", "/api/saved_objects/_find", params)
        if s != 200:
            return emit(s, ctype, d)
        res = json.loads(d)
        rows = [{"type": o["type"], "id": o["id"], "title": o.get("attributes", {}).get("title"),
                 **({"timeFieldName": o["attributes"].get("timeFieldName")} if o["type"] == "index-pattern" else {})}
                for o in res.get("saved_objects", [])]
        print(json.dumps({"total": res.get("total", len(rows)), "objects": rows}, indent=2, ensure_ascii=False))
        return 0
    if args.action == "export":
        if args.id:
            objs = []
            for ref in args.id:
                if ":" not in ref:
                    die(f"--id must be type:id, got {ref}")
                t, i = ref.split(":", 1)
                objs.append({"type": t, "id": i})
            body = {"objects": objs, "includeReferencesDeep": not args.shallow}
        elif args.type:
            body = {"type": args.type, "includeReferencesDeep": not args.shallow}
        else:
            die("export needs --id type:id (repeatable) or --type")
        s, ctype, d = dashboard_request("POST", "/api/saved_objects/_export", body=json.dumps(body).encode())
        if s != 200:
            return emit(s, ctype, d)
        if args.output:
            pathlib.Path(args.output).write_bytes(d)
            n = sum(1 for l in d.decode().splitlines() if l.strip() and '"exportedCount"' not in l)
            print(f"exported {n} object(s) -> {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(d.decode())
        return 0
    if args.action == "validate":
        problems, warnings = validate_saved_objects(pathlib.Path(args.file).read_text())
        for w in warnings:
            print(f"WARN   {w}")
        for p_ in problems:
            print(f"ERROR  {p_}")
        print(f"{len(problems)} error(s), {len(warnings)} warning(s)")
        return 1 if problems else 0
    if args.action == "import":
        data = pathlib.Path(args.file).read_bytes()
        if '"panelsJSON"' in data.decode(errors="replace"):
            ver = dashboard_version()
            if ver:
                fixed, n = fill_panel_versions(data.decode(), ver)
                if n:
                    data = fixed.encode()
                    print(f"note: {n} dashboard panel(s) had no 'version'; set to {ver} (this dashboard's "
                          f"version) so the dashboard does not open empty", file=sys.stderr)
            else:
                print("warning: could not read the dashboard version from /api/status; panels without "
                      "'version' will fail validation", file=sys.stderr)
        if not args.no_validate:
            problems, warnings = validate_saved_objects(data.decode())
            for w in warnings:
                print(f"WARN   {w}", file=sys.stderr)
            if problems:
                for p_ in problems:
                    print(f"ERROR  {p_}", file=sys.stderr)
                die("validation failed - nothing imported. Fix the objects (or --no-validate if you are sure).")
        boundary = "----wazuhskill" + hashlib.sha1(data).hexdigest()[:16]
        name = pathlib.Path(args.file).name
        if not name.endswith(".ndjson"):
            name += ".ndjson"
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
                f"Content-Type: application/ndjson\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
        params = {"overwrite": "true"} if args.overwrite else None
        s, ctype, d = dashboard_request("POST", "/api/saved_objects/_import", params, body,
                                        f"multipart/form-data; boundary={boundary}")
        rc = emit(s, ctype, d)
        try:
            res = json.loads(d)
            if not res.get("success", False):
                print("import reported errors: fix them (missing references, conflicts -> --overwrite) "
                      "and import again", file=sys.stderr)
                rc = rc or 2
        except Exception:
            pass
        return rc
    die("unknown dashboard action")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="version / cluster / agent summary").set_defaults(fn=cmd_info)

    for m in ("get", "put", "post", "delete"):
        sp = sub.add_parser(m, help=f"raw {m.upper()} to the server API")
        sp.add_argument("path")
        sp.add_argument("-p", "--param", action="append", help="query parameter key=value (repeatable)")
        sp.add_argument("--data", help="request body (string, usually JSON)")
        sp.add_argument("--data-file", help="read request body from file")
        sp.add_argument("--content-type", help="body content type (default application/json)")
        sp.set_defaults(fn=cmd_raw, method=m.upper())

    sp = sub.add_parser("download", help="fetch a rule/decoder/CDB list file")
    sp.add_argument("kind", choices=KIND_PATH)
    sp.add_argument("name")
    sp.add_argument("-o", "--output")
    sp.add_argument("--relative-dirname", help="e.g. etc/rules or ruleset/rules")
    sp.set_defaults(fn=cmd_download)

    sp = sub.add_parser("upload", help="upload a rule/decoder/CDB list file")
    sp.add_argument("kind", choices=KIND_PATH)
    sp.add_argument("file")
    sp.add_argument("--name", help="filename on the manager (default: local basename)")
    sp.add_argument("--overwrite", action="store_true", help="replace an existing file (old one is backed up)")
    sp.add_argument("--allow-duplicate-ids", action="store_true",
                    help="rule: upload even if its rule ids already exist in another file")
    sp.add_argument("--relative-dirname")
    sp.add_argument("--backup-dir", default="wazuh-backups")
    sp.add_argument("--no-check", action="store_true",
                    help="rule/decoder: skip the check_ruleset.py gate that runs before uploading")
    sp.set_defaults(fn=cmd_upload)

    sp = sub.add_parser("audit", help="download all custom decoders/rules and lint them together (finds dead rules)")
    sp.add_argument("-o", "--output", help="snapshot directory (default wazuh-audit/<timestamp>)")
    sp.add_argument("--decoder-dir", default="etc/decoders")
    sp.add_argument("--rule-dir", default="etc/rules")
    sp.set_defaults(fn=cmd_audit)

    sp = sub.add_parser("logtest", help="test log lines against decoders/rules (Wazuh 4.x)")
    sp.add_argument("--event", action="append", help="log line (repeatable; same session => frequency rules work)")
    sp.add_argument("--events-file", help="file with one log line per line")
    sp.add_argument("--log-format", default="syslog", help="syslog, json, eventchannel, audit, ... (default syslog)")
    sp.add_argument("--location", default="logtest", help="log location, e.g. /var/log/auth.log")
    sp.add_argument("--full", action="store_true", help="print the raw API data per event (decoder/rule/fields are nested under 'output')")
    sp.add_argument("--keep-session", action="store_true")
    sp.add_argument("--delay", type=float, default=0,
                    help="seconds to wait between events. Correlation timeframes use processing time, "
                         "not event timestamps, so this is how to test a slow sequence")
    sp.set_defaults(fn=cmd_logtest)

    sp = sub.add_parser("indexer", help="raw call to the Wazuh Indexer (OpenSearch)")
    sp.add_argument("method", type=str.upper, choices=["GET", "PUT", "POST", "DELETE", "HEAD"])
    sp.add_argument("path")
    sp.add_argument("-p", "--param", action="append")
    sp.add_argument("--data")
    sp.add_argument("--data-file")
    sp.add_argument("--content-type")
    sp.set_defaults(fn=cmd_indexer)

    sp = sub.add_parser("alerts", help="search/aggregate alerts in the Indexer",
                        description="Examples:\n"
                        "  alerts top rule.id --since 24h --then agent.name\n"
                        "  alerts top data.srcip --since 7d --where rule.groups=authentication_failed\n"
                        "  alerts list --since 1h --min-level 10\n"
                        "  alerts histogram --since 24h --interval 1h --where rule.id=5710\n"
                        "  alerts wait --since 10m --where rule.id=100841 --where data.srcip=192.0.2.77 --timeout 300",
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    sp.add_argument("action", choices=["top", "list", "histogram", "wait"],
                    help="wait: poll until a matching alert exists (exit 0) or --timeout passes (exit 1)")
    sp.add_argument("field", nargs="?", help="field to rank by (top only), e.g. rule.id, agent.name, data.srcip")
    sp.add_argument("--since", default="24h", help="time window, OpenSearch units: 15m, 24h, 7d (default 24h)")
    sp.add_argument("--min-level", type=int, help="only alerts with rule.level >= N")
    sp.add_argument("--where", action="append",
                    help="filter: field=value, field=a|b, field!=value, field~phrase, field>N (repeatable)")
    sp.add_argument("--size", type=int, default=10, help="buckets (top) or rows (list)")
    sp.add_argument("--then", help="second-level breakdown field for each bucket (top only)")
    sp.add_argument("--then-size", type=int, default=3)
    sp.add_argument("--interval", default="1h", help="histogram bucket, e.g. 5m, 1h, 1d")
    sp.add_argument("--fields", default="timestamp,rule.id,rule.level,rule.description,agent.name,data.srcip,"
                    "data.srcuser,data.dstuser,location", help="columns for list")
    sp.add_argument("--index", default="wazuh-alerts-*", help="4.x: wazuh-alerts-* · 5.x: wazuh-findings-v5-*")
    sp.add_argument("--time-field", default="timestamp", help="4.x: timestamp · 5.x: @timestamp")
    sp.add_argument("--level-field", default="rule.level")
    sp.add_argument("--timeout", type=int, default=300, help="wait only: seconds to keep polling (default 300)")
    sp.set_defaults(fn=cmd_alerts)

    sp = sub.add_parser("dashboard", help="Wazuh dashboard saved objects: find / export / import / validate; version")
    sp.add_argument("action", choices=["find", "export", "import", "validate", "version"])
    sp.add_argument("file", nargs="?", help="NDJSON file (import)")
    sp.add_argument("--type", action="append",
                    help="dashboard, visualization, index-pattern, search (repeatable; find/export)")
    sp.add_argument("--search", help="title search (find)")
    sp.add_argument("--size", type=int, default=100)
    sp.add_argument("--id", action="append", help="type:id to export (repeatable)")
    sp.add_argument("--shallow", action="store_true", help="export without referenced objects")
    sp.add_argument("-o", "--output")
    sp.add_argument("--overwrite", action="store_true", help="import: replace objects with the same id")
    sp.add_argument("--no-validate", action="store_true", help="import: skip the pre-import field/reference check")
    sp.set_defaults(fn=cmd_dashboard)

    sp = sub.add_parser("agentconf", help="group agent.conf: get / check / put (backup + diff) / status",
                        description="Examples:\n"
                        "  agentconf get db -o agent.conf          # download the current group config\n"
                        "  agentconf check agent.conf              # offline lint\n"
                        "  agentconf put db agent.conf             # lint, back up, show diff, upload\n"
                        "  agentconf status db                     # per-agent sync status",
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    sp.add_argument("action", choices=["get", "check", "put", "status"])
    sp.add_argument("target", help="group name (get/put/status) or file (check)")
    sp.add_argument("file", nargs="?", help="agent.conf to upload (put)")
    sp.add_argument("-o", "--output")
    sp.add_argument("--backup-dir", default="wazuh-backups")
    sp.add_argument("--allow-removals", action="store_true",
                    help="put: allow a new file that drops lines from the current config")
    sp.set_defaults(fn=cmd_agentconf)

    sp = sub.add_parser("sca", help="SCA (CIS benchmark) results: per-agent scores and most-failed checks")
    sp.add_argument("action", choices=["scores", "failing"])
    sp.add_argument("--group", help="limit to agents in this group")
    sp.add_argument("--agents", help="comma-separated agent ids")
    sp.add_argument("--policy", help="policy id filter, e.g. cis_ubuntu22-04")
    sp.add_argument("--size", type=int, default=10, help="failing: how many checks to show")
    sp.set_defaults(fn=cmd_sca)

    args = p.parse_args()
    if args.cmd == "alerts" and args.action == "top" and not args.field:
        p.error("alerts top needs a FIELD, e.g. rule.id")
    if args.cmd == "dashboard" and args.action == "import" and not args.file:
        p.error("dashboard import needs an NDJSON file")
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
