#!/usr/bin/env python3
"""wazuh_api.py - small, dependency-free client for the Wazuh server API (and Indexer).

Configuration comes from environment variables so credentials never land in
shell history or in the conversation:

  WAZUH_API_URL         e.g. https://wazuh-manager.example:55000   (required for API calls)
  WAZUH_API_USER        API user (default: wazuh)
  WAZUH_API_PASSWORD    API password (required for API calls)
  WAZUH_INDEXER_URL     e.g. https://wazuh-indexer.example:9200   (indexer, alerts, vulns, monitor, ism,
                        ar history, 5.x content)
  WAZUH_INDEXER_USER    default: admin
  WAZUH_INDEXER_PASSWORD
  WAZUH_VERIFY_SSL      "true" to verify TLS certificates. Not verified by default (Wazuh ships self-signed
                        certs), with a warning; set it to "false" to accept that explicitly
  WAZUH_CA_CERT         optional CA bundle path (implies verification), e.g. a copy of Wazuh's root-ca.pem

Variables that are not set are read from an env file: $WAZUH_ENV_FILE, ./.wazuh.env or
~/.config/wazuh-skill/env (KEY=VALUE per line, keep it chmod 600). If $WAZUH_ENV_FILE is set, only that
file is used, and a missing one is an error.

Sub-commands (run with -h for details):
  doctor                       which components (API, indexer, dashboard) work right now, and why not
  info                         API/manager version, cluster mode, agent summary
  get|put|post|delete PATH     raw API call, e.g.  get /agents -p status=disconnected -p select=id,name
                               (secrets in configuration responses are redacted on stdout; -o FILE saves the
                               full response with mode 600)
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
  vulns summary|top|list                 vulnerability detection state (4.8+): worst hosts, CVEs, packages
  monitor channels|check|run|put|...     Indexer Alerting monitors (dry run before save) and Notifications
  ism show|check|apply                   retention (Index State Management) with a deletion preview
  enrollment check|duplicates|log|key-line  re-enrollment risk, duplicate agents, authd decisions, key restore
  ar list|check|run|history              active response: config lint with impact preview, manual run, history

Dashboard variables: WAZUH_DASHBOARD_URL (e.g. https://wazuh-dashboard.example), WAZUH_DASHBOARD_USER /
WAZUH_DASHBOARD_PASSWORD (default to the indexer credentials), WAZUH_DASHBOARD_TENANT (optional,
e.g. global or private, when multi-tenancy is enabled).

Exit codes: 0 ok; 1 request/HTTP error, or a check found problems (audit, check, validate, enrollment
check/duplicates); 2 API answered but some items failed (doctor: a component failed).
"""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

KIND_PATH = {"rule": "/rules/files", "decoder": "/decoders/files", "list": "/lists/files"}
# Advisories: https://github.com/wazuh/wazuh/security/advisories. Update these three together.
ADVISORIES_CHECKED = "2026-12-16"
MIN_SAFE_4X = (4, 14, 10)      # lowest 4.x with every fix published by that date
LATEST_4X = "4.14.11"
REDACTED = "REDACTED-BY-WAZUH-SKILL"
TOKEN_CACHE_DIR = pathlib.Path(os.environ.get("XDG_CACHE_HOME", pathlib.Path.home() / ".cache")) / "wazuh-skill"


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def load_env_file():
    """Fill missing WAZUH_* variables from an env file (KEY=VALUE lines, # comments).

    Looks at $WAZUH_ENV_FILE, then ./.wazuh.env, then ~/.config/wazuh-skill/env. Real environment
    variables always win. This lets the user store credentials once instead of exporting them in
    every shell (agents usually run each command in a fresh shell).

    An explicit $WAZUH_ENV_FILE never falls back to the others: a mistyped path would otherwise run
    the command against a different deployment. main() stops when that file is missing.
    """
    explicit = os.environ.get("WAZUH_ENV_FILE")
    candidates = [explicit] if explicit else [
        ".wazuh.env", str(pathlib.Path.home() / ".config" / "wazuh-skill" / "env")]
    for c in candidates:
        if os.path.isfile(c):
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


def write_private(path, data):
    """Write str or bytes to a file only the current user can read (configs and backups hold secrets)."""
    path = pathlib.Path(path)
    data = data.encode() if isinstance(data, str) else data
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        if path.is_file():
            os.fchmod(f.fileno(), 0o600)  # the file may have existed with a wider mode
        f.write(data)


def tls_verified():
    return bool(os.environ.get("WAZUH_CA_CERT")) or \
        os.environ.get("WAZUH_VERIFY_SSL", "false").lower() in ("1", "true", "yes")


def warn_tls(url, seen=set()):
    """Warn once per run when credentials go over unverified TLS and the user hasn't opted out."""
    if seen or tls_verified() or os.environ.get("WAZUH_VERIFY_SSL") or not url.startswith("https:"):
        return
    if urllib.parse.urlsplit(url).hostname in ("localhost", "127.0.0.1", "::1"):
        return
    seen.add(1)
    print("warning: TLS certificates are NOT verified, so credentials could be intercepted. Set "
          "WAZUH_CA_CERT=/path/to/root-ca.pem (or WAZUH_VERIFY_SSL=true for a public CA). "
          "WAZUH_VERIFY_SSL=false accepts the risk and hides this warning.", file=sys.stderr)


def ssl_context():
    ca = os.environ.get("WAZUH_CA_CERT")
    verify = tls_verified()
    if ca:
        return ssl.create_default_context(cafile=ca)
    if verify:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class Unreachable(Exception):
    """No HTTP answer at all. The message names the env var behind the URL and what to check."""


URL_VARS = {"WAZUH_API_URL": ("server API", "`host` in /var/ossec/api/configuration/api.yaml", 55000),
            "WAZUH_INDEXER_URL": ("indexer", "`network.host` in /etc/wazuh-indexer/opensearch.yml", 9200),
            "WAZUH_DASHBOARD_URL": ("dashboard", "`server.host` in /etc/wazuh-dashboard/opensearch_dashboards.yml",
                                    443)}
HTTP_TIMEOUT = [60]   # doctor lowers it
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def url_var(url):
    for var in URL_VARS:
        base = os.environ.get(var, "").rstrip("/")
        if base and url.startswith(base):
            return var
    return None


def connection_hint(url, reason):
    """One actionable sentence for a connection failure: what is wrong and which variable to change."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname or "?"
    try:
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        port = "?"
    var = url_var(url)
    where = var or "the URL"
    _, bind, remote = URL_VARS.get(var, (None, "the service's listen address", port))
    text = str(reason)
    if isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in text:
        return (f"The certificate didn't verify: WAZUH_CA_CERT is not the CA that signed it, or the host in {where} "
                "is not in the certificate. Fix those; don't turn verification off.")
    if isinstance(reason, ssl.SSLError):
        return f"TLS handshake failed: check http vs https and the port in {where}."
    if isinstance(reason, ConnectionRefusedError):
        if host in LOCAL_HOSTS:
            return (f"{where} points at this machine ({host}:{port}) and nothing listens there. If the service runs "
                    f"on the manager host and you reach it through a port-forward, the tunnel is down: start it "
                    f"(e.g. `ssh -N -L {port}:127.0.0.1:{remote} user@manager`), or set {where} to an address this "
                    "machine can reach.")
        return (f"Nothing accepts connections on {host}:{port}: check the host and port in {where}, that the "
                f"service is running, and its binding ({bind}).")
    if isinstance(reason, socket.gaierror):
        return f"'{host}' doesn't resolve: check the host in {where}, DNS or /etc/hosts."
    if isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in text:
        return (f"No answer from {host}:{port}: a firewall, routing or VPN in between, or a wrong host in {where}. "
                f"A service bound to loopback ({bind}) is reachable only from its own host or through a tunnel.")
    if "No route to host" in text or "Network is unreachable" in text:
        return f"No route to {host}: VPN, routing or a firewall, or a wrong host in {where}."
    return f"Check {where}, the network path, and that the service is running."


def http(method, url, headers=None, body=None, timeout=None):
    """Return (status, content_type, body_bytes). Never raises on HTTP errors; raises Unreachable when there
    is no HTTP answer at all (main() reports it with the hint)."""
    warn_tls(url)
    req = urllib.request.Request(url, data=body, method=method.upper(), headers=headers or {})
    try:
        with urllib.request.urlopen(req, context=ssl_context(), timeout=timeout or HTTP_TIMEOUT[0]) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read()
    except urllib.error.URLError as e:
        raise Unreachable(f"cannot reach {url}: {e.reason}. {connection_hint(url, e.reason)}") from None
    except (TimeoutError, socket.timeout, ConnectionError) as e:
        raise Unreachable(f"cannot reach {url}: {e}. {connection_hint(url, e)}") from None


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
        write_private(self.cache, json.dumps({"token": token, "exp": jwt_exp(token)}))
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


def require_4x(api, what):
    """Stop with a clear message on 5.x, where the endpoints behind `what` no longer exist."""
    s, _, d = api.request("GET", "/")
    try:
        version = json.loads(d)["data"]["api_version"]
        major = int(version.lstrip("v").split(".")[0])
    except (ValueError, KeyError, TypeError, AttributeError):
        return  # can't tell: let the real call report its own error
    if major >= 5:
        die(f"`{what}` is for Wazuh 4.x only; this manager runs {version}, which replaced that API or "
            "behaviour. See references/wazuh-5x.md for the 5.x way.")


SECRET_NAME = re.compile(r"(?i)^(?!ssl_|use_)(?:.*[._-])?(?:key|pass|passwd|password|secret|token|hook_url)$")
SECRET_PATHS = re.compile(r"^/(?:manager/configuration(?:/|$)|cluster/(?:local/config|[^/]+/configuration(?:/|$))"
                          r"|agents/[^/]+/(?:config/|key$)|groups/[^/]+/(?:files/|configuration$))")
MASKED_VALUE = re.compile(r">\s*\*{4,}\s*<|" + REDACTED)


def redact_text(text):
    """Hide secret element values in ossec.conf / agent.conf XML, and passwords inside URLs."""
    def sub(m):
        return f"{m[1]}{REDACTED}{m[4]}" if SECRET_NAME.match(m[2]) and m[3].strip() else m[0]
    text = re.sub(r"(<([\w.-]+)(?:\s[^<>]*)?>)([^<]*)(</\2\s*>)", sub, text)
    return re.sub(r"(://[^/\s:@<>\"]+:)[^/\s@<>\"]+@", rf"\1{REDACTED}@", text)


def redact_obj(obj):
    if isinstance(obj, dict):
        return {k: REDACTED if SECRET_NAME.match(k) and isinstance(v, str) and v else redact_obj(v)
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    return redact_text(obj) if isinstance(obj, str) else obj


def redact_response(ctype, data):
    if "json" in ctype:
        try:
            return json.dumps(redact_obj(json.loads(data))).encode()
        except ValueError:
            pass
    return redact_text(data.decode(errors="replace")).encode()


def refuse_masked(text, what):
    if MASKED_VALUE.search(text):
        die(f"refusing to upload {what}: it contains masked secrets (***** or {REDACTED}), which would replace "
            "the real ones. Download it again with -o FILE, as a user allowed to read them, and redo the edit.")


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
    body = read_body(args)
    path = "/" + args.path.split("?")[0].strip("/")
    secret = bool(SECRET_PATHS.match(path))
    if args.method == "PUT" and secret and body:
        refuse_masked(body.decode(errors="replace"), path)
    status, ctype, data = api.request(args.method, args.path, parse_params(args.param), body, args.content_type)
    if args.output and status < 400:
        write_private(args.output, data)
        print(f"saved the full response -> {args.output} (mode 600; it may contain secrets)", file=sys.stderr)
        return 0
    if args.method == "GET" and secret and status < 400:
        shown = redact_response(ctype, data)
        if REDACTED.encode() in shown:
            print("note: secrets redacted. Commands and arguments may still contain some. To edit and re-upload "
                  "this, save the original with -o FILE.", file=sys.stderr)
        data = shown
    return emit(status, ctype, data)


def version_tuple(v):
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", str(v or ""))
    return tuple(int(x) for x in m.groups()) if m else None


def security_status(version):
    """Compare the manager's version with the published advisories (see ADVISORIES_CHECKED)."""
    out = {"advisories_checked": ADVISORIES_CHECKED,
           "advisories": "https://github.com/wazuh/wazuh/security/advisories"}
    v = version_tuple(version)
    if v is None:
        out["status"] = "unknown version"
    elif v[0] == 4 and v < MIN_SAFE_4X:
        out["status"] = "outdated"
        out["action"] = (f"{version} lacks published security fixes: upgrade to {LATEST_4X} or later "
                         f"(minimum {'.'.join(map(str, MIN_SAFE_4X))}). Upgrade the agents too.")
        if v[:2] == (4, 10):
            out["note"] = "4.10.x gets some backported fixes; check each advisory."
    elif v[0] == 4:
        out["status"] = "no known advisory on that date"
    else:
        out["status"] = "check the advisories"
        out["note"] = "5.x advisories aren't tracked here. GHSA-r3pp-6jmj-frmq (>= 5.0.0-beta5) listed no fixed version."
    return out


def cmd_info(args):
    api = WazuhAPI()
    out = {"api_url": api.base, "env_file": ENV_FILE or "none (only the process environment)"}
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
    out["security"] = security_status(out.get("api_version"))
    out["tls_verified"] = tls_verified()
    info_path = "/cluster/local/info" if (out.get("major_version") or 4) >= 5 else "/manager/info"
    for key, path in (("manager_info", info_path), ("cluster", "/cluster/status"),
                      ("agents", "/agents/summary/status")):
        s, _, d = api.request("GET", path)
        if s == 200:
            data = json.loads(d).get("data", {})
            items = data.get("affected_items")
            out[key] = items[0] if isinstance(items, list) and len(items) == 1 else data
        else:
            out[key] = f"unavailable (HTTP {s})"
    print(json.dumps(out, indent=2, ensure_ascii=False))
    if out["security"].get("action"):
        print(f"warning: {out['security']['action']}", file=sys.stderr)
    return 0


# -- doctor: what can be used right now --------------------------------------
# The API, the indexer and the dashboard are reached independently: `info` only proves the API.

UNLOCKS = {
    "api": "info, get/put/post/delete, download/upload, audit, logtest, agentconf, sca, ar, enrollment, "
           "vulns --group and coverage",
    "indexer": "indexer, alerts, vulns, monitor, ism, ar history and check --since, 5.x content",
    "dashboard": "dashboard",
}
COMPONENT_VARS = {
    "api": [("WAZUH_API_URL", True), ("WAZUH_API_USER", False), ("WAZUH_API_PASSWORD", True)],
    "indexer": [("WAZUH_INDEXER_URL", True), ("WAZUH_INDEXER_USER", False), ("WAZUH_INDEXER_PASSWORD", True)],
    "dashboard": [("WAZUH_DASHBOARD_URL", True)],
}


def probe(fn):
    """Run a request; return (status, body) or (None, hint) when there is no HTTP answer."""
    try:
        s, _, d = fn()
        return s, d
    except Unreachable as e:
        return None, str(e)


def doctor_api(major_box):
    url = env("WAZUH_API_URL").rstrip("/")
    user = env("WAZUH_API_USER", "wazuh")
    s, d = probe(lambda: http("POST", f"{url}/security/user/authenticate",
                              headers={"Authorization": basic(user, env("WAZUH_API_PASSWORD"))}))
    if s is None:
        return {"status": "UNREACHABLE", "hint": d}
    if s in (401, 403):
        return {"status": "AUTH FAILED", "user": user,
                "hint": f"HTTP {s}: wrong WAZUH_API_USER/WAZUH_API_PASSWORD, or the user has no API role."}
    if s != 200:
        return {"status": "ERROR", "hint": f"login answered HTTP {s}: is WAZUH_API_URL the API (port 55000)?"}
    token = json.loads(d)["data"]["token"]
    s, d = probe(lambda: http("GET", f"{url}/", headers={"Authorization": f"Bearer {token}"}))
    out = {"status": "OK", "user": user}
    if s == 200:
        version = json.loads(d).get("data", {}).get("api_version")
        out["version"] = version
        try:
            major_box.append(version_tuple(version))
        except (ValueError, TypeError):
            pass
        sec = security_status(version)
        if sec.get("action"):
            out["security"] = sec["action"]
    s, d = probe(lambda: http("GET", f"{url}/cluster/status", headers={"Authorization": f"Bearer {token}"}))
    if s == 200:
        out["cluster"] = json.loads(d).get("data", {}).get("enabled")
    if user in ("wazuh", "wazuh-wui"):
        out["note"] = (f"`{user}` is an API administrator{'' if os.environ.get('WAZUH_API_USER') else ' (the default)'};"
                       " a user with the readonly role is safer for reading")
    return out


def doctor_indexer(version):
    s, d = probe(lambda: indexer_request("GET", "/"))
    if s is None:
        return {"status": "UNREACHABLE", "hint": d}
    if s in (401, 403):
        return {"status": "AUTH FAILED", "user": env("WAZUH_INDEXER_USER", "admin"),
                "hint": f"HTTP {s}: wrong WAZUH_INDEXER_USER/WAZUH_INDEXER_PASSWORD."}
    if s != 200:
        return {"status": "ERROR", "hint": f"HTTP {s}: is WAZUH_INDEXER_URL the indexer (port 9200)?"}
    # no version here: Wazuh's indexer reports a 7.10.2 compatibility version for Filebeat
    out = {"status": "OK", "user": env("WAZUH_INDEXER_USER", "admin")}
    if out["user"] == "admin":
        out["note"] = "`admin` is the indexer superuser; a user that can only read wazuh-* is safer for reading"
    five = bool(version) and version >= (5,)
    alerts, tfield = ("wazuh-findings-v5-*", "@timestamp") if five else ("wazuh-alerts-*", "timestamp")
    checks = [("alerts", alerts, {"size": 0, "aggs": {"last": {"max": {"field": tfield}}}})]
    if not version or version >= (4, 8):
        checks.append(("vulnerabilities", VULN_INDEX, {"size": 0, "track_total_hits": True}))
    for name, pattern, body in checks:
        s, d = probe(lambda: indexer_request("POST", f"/{pattern}/_search", body=json.dumps(body).encode()))
        res = json.loads(d) if s == 200 else {}
        if s == 200 and res.get("_shards", {}).get("total"):
            item = {"index": pattern, "present": True}
            if name == "alerts":
                item["latest"] = res.get("aggregations", {}).get("last", {}).get("value_as_string")
            else:
                item["records"] = total_hits(res)
        elif s in (200, 404):
            item = {"index": pattern, "present": False}
            if name == "vulnerabilities":
                item["hint"] = "vulns won't work: vulnerability detection is off or not indexed (references/vulnerabilities.md §5)"
        elif s == 403:
            item = {"index": pattern, "present": None, "hint": f"no read permission on {pattern} for this user"}
            out["status"] = "PARTIAL"
        else:
            item = {"index": pattern, "present": None, "hint": f"HTTP {s}" if s else d}
            out["status"] = "PARTIAL"
        out[name] = item
    s, d = probe(lambda: indexer_request("GET", "/_cluster/health"))
    if s == 200:
        out["cluster_health"] = json.loads(d).get("status")
    return out


def doctor_dashboard():
    s, d = probe(lambda: dashboard_request("GET", "/api/status"))
    if s is None:
        return {"status": "UNREACHABLE", "hint": d}
    if s in (401, 403):
        return {"status": "AUTH FAILED", "hint": f"HTTP {s}: check WAZUH_DASHBOARD_USER/WAZUH_DASHBOARD_PASSWORD "
                                                "(they default to the indexer credentials)."}
    if s != 200:
        return {"status": "ERROR", "hint": f"HTTP {s}: is WAZUH_DASHBOARD_URL the dashboard's base URL?"}
    try:
        version = json.loads(d).get("version", {}).get("number")
    except ValueError:
        version = None
    return {"status": "OK", "version": version}


def cmd_doctor(args):
    HTTP_TIMEOUT[0] = 15
    out = {"env_file": ENV_FILE or "none (only the process environment)"}
    if ENV_FILE:
        mode = os.stat(ENV_FILE).st_mode & 0o777
        if mode & 0o077:
            out["env_file_warning"] = f"mode {oct(mode)}: others can read the credentials, run chmod 600"
    out["tls_verified"] = tls_verified()
    if not tls_verified():
        out["tls_hint"] = "certificates aren't verified; set WAZUH_CA_CERT to the Wazuh root-ca.pem"
    version_box, failed = [], []
    for comp in ("api", "indexer", "dashboard"):
        need = [v for v, req in COMPONENT_VARS[comp] if req]
        if comp == "dashboard" and os.environ.get("WAZUH_DASHBOARD_URL"):
            need += ["WAZUH_DASHBOARD_PASSWORD or WAZUH_INDEXER_PASSWORD"]
        missing = [v for v in need if not any(os.environ.get(x.strip()) for x in v.split(" or "))]
        if comp != "api" and not os.environ.get(COMPONENT_VARS[comp][0][0]):
            res = {"status": "NOT CONFIGURED", "missing": missing, "unlocks": UNLOCKS[comp]}
            if args.strict:
                failed.append(comp)
        elif missing:
            res = {"status": "NOT CONFIGURED", "missing": missing, "unlocks": UNLOCKS[comp]}
            failed.append(comp)
        elif comp == "api":
            res = doctor_api(version_box)
        elif comp == "indexer":
            res = doctor_indexer(version_box[0] if version_box else None)
        else:
            res = doctor_dashboard()
        if res["status"] not in ("OK", "NOT CONFIGURED"):
            failed.append(comp)
            res["unusable"] = UNLOCKS[comp]
        if comp in ("api", "indexer", "dashboard") and res["status"] != "NOT CONFIGURED":
            res["url"] = os.environ.get({"api": "WAZUH_API_URL", "indexer": "WAZUH_INDEXER_URL",
                                         "dashboard": "WAZUH_DASHBOARD_URL"}[comp])
        out[comp] = res
    out["summary"] = ", ".join(f"{c}: {out[c]['status']}" for c in ("api", "indexer", "dashboard"))
    print(json.dumps(out, indent=2, ensure_ascii=False))
    for c in failed:
        print(f"{c}: {out[c]['status']}. {out[c].get('hint') or ('missing ' + ', '.join(out[c].get('missing', [])))}",
              file=sys.stderr)
    return 2 if failed else 0


def cmd_download(args):
    api = WazuhAPI()
    require_4x(api, "download")
    params = {"raw": "true"}
    if args.relative_dirname:
        params["relative_dirname"] = args.relative_dirname
    s, ctype, d = api.request("GET", f"{KIND_PATH[args.kind]}/{args.name}", params)
    if s != 200:
        return emit(s, ctype, d)
    if args.output:
        write_private(args.output, d)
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
    require_4x(api, "upload")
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
            write_private(bpath, old)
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
    require_4x(api, "audit")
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
            write_private(dest, d)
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
    require_4x(api, "logtest")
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
            if sec.tag == "client" and sec.find("enrollment") is not None:
                errors.append(f"{where} <client><enrollment>: not allowed in agent.conf (the API rejects it; an agent "
                              "given it logs 'remote configuration is corrupted'). Set <agent_name> and other "
                              "enrollment options in the agent's own ossec.conf")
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
            write_private(args.output, d)
            print(f"saved {group} agent.conf -> {args.output}", file=sys.stderr)
        else:
            shown = redact_text(d.decode(errors="replace"))
            sys.stdout.write(shown)
            if REDACTED in shown:
                print("note: secrets redacted; use -o FILE to get a file you can edit and upload", file=sys.stderr)
        return 0
    if args.action == "status":
        s, ctype, d = api.request("GET", "/agents", {"group": group, "select": "id,name,status,group_config_status"})
        rc = emit(s, ctype, d)
        print("note: 'synced' means the agent received the file, not that it accepted it. An agent that rejects "
              "it does not restart and logs '(1207) ... remote configuration ... is corrupted' in its "
              "ossec.log.", file=sys.stderr)
        return rc
    # put
    if not args.file:
        die("agentconf put GROUP FILE")
    new = pathlib.Path(args.file).read_text()
    refuse_masked(new, args.file)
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
        write_private(bpath, old)
        print(f"backup of current {group} agent.conf -> {bpath}", file=sys.stderr)
        diff = list(difflib.unified_diff(old.decode(errors="replace").splitlines(), new.splitlines(),
                                         f"{group}/agent.conf (current)", f"{group}/agent.conf (new)", lineterm=""))
        print(redact_text("\n".join(diff)) if diff else "(no changes)", file=sys.stderr)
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
    require_4x(api, "sca")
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


# -- vulnerability detection state (4.8+: wazuh-states-vulnerabilities-*) -------------------
# One document per (agent, package, CVE) that is vulnerable *now*. Fixed ones are deleted, so there is
# no history here: alerts (rule.groups=vulnerability-detector, 4.x) carry the detected/solved events.
# 5.x keeps agent fields under wazuh.agent.*: AGENT_PREFIX is probed from a sample document.

VULN_INDEX = "wazuh-states-vulnerabilities*"   # 4.x: -<cluster name or manager hostname>; 5.x: no suffix
SEVERITIES = ["Critical", "High", "Medium", "Low", "None", "-"]   # None and - : not scored yet (score -1)
VULN_FIELDS = ("agent.id,agent.name,vulnerability.id,vulnerability.severity,vulnerability.score.base,"
               "package.name,package.version,vulnerability.detected_at,vulnerability.under_evaluation")


def vuln_severity(text):
    out = []
    for s in text.split(","):
        s = s.strip()
        hit = [x for x in SEVERITIES if x.lower() == s.lower()]
        if s.lower() in ("untriaged", "unknown", "unscored"):
            hit = ["-"]
        if not hit:
            die(f"unknown severity '{s}' (use {', '.join(SEVERITIES)}; 'None' and '-' mean no CVSS score yet)")
        out += hit
    return out


def af(args, name):
    """Agent field name for this schema: agent.id (4.x) or wazuh.agent.id (5.x)."""
    return getattr(args, "agent_prefix", "agent.") + name


def vuln_probe(args):
    s, _, d = indexer_request("POST", f"/{args.index}/_search",
                              body=json.dumps({"size": 1, "_source": ["wazuh.agent.id", "agent.id"]}).encode())
    hits = json.loads(d).get("hits", {}).get("hits", []) if s == 200 else []
    src = hits[0].get("_source", {}) if hits else {}
    args.agent_prefix = "wazuh.agent." if get_path(src, "wazuh.agent.id") is not None else "agent."
    if args.agent_prefix != "agent." and args.fields == VULN_FIELDS:
        args.fields = VULN_FIELDS.replace("agent.", args.agent_prefix)


def vuln_query(args, api=None):
    flt, must_not = parse_where(args.where)
    if args.agent:
        vals = [v.strip() for v in args.agent.split(",") if v.strip()]
        by_id = all(re.fullmatch(r"\d{1,5}", v) for v in vals)
        field = af(args, "id" if by_id else "name")
        if by_id:
            vals = [v.zfill(3) for v in vals]
        flt.append({"terms": {field: vals}})
    if args.group:
        api = api or WazuhAPI()
        ids = [a["id"] for a in target_agents(api, args)]
        if not ids:
            die(f"group '{args.group}' has no agents")
        flt.append({"terms": {af(args, "id"): ids}})
    if args.severity:
        flt.append({"terms": {"vulnerability.severity": vuln_severity(args.severity)}})
    if args.cve:
        flt.append({"terms": {"vulnerability.id": [c.strip().upper() for c in args.cve.split(",")]}})
    if args.package:
        flt.append({"terms": {"package.name": [p.strip() for p in args.package.split(",")]}})
    if args.min_score is not None:  # unscored CVEs carry -1, so they drop out here
        flt.append({"range": {"vulnerability.score.base": {"gte": args.min_score}}})
    if args.since:
        flt.append({"range": {"vulnerability.detected_at": {"gte": f"now-{args.since}"}}})
    return {"bool": {"filter": flt, "must_not": must_not}}


def vuln_search(args, body):
    s, ctype, d = indexer_request("POST", f"/{args.index}/_search", body=json.dumps(body).encode())
    if s == 200 and json.loads(d).get("_shards", {}).get("total") == 0:
        s = 404  # a wildcard that matches no index answers 200 with no shards
    if s == 404:
        die(f"no index matches {args.index}. Vulnerability detection is off, the indexer connector "
            "(<indexer> in ossec.conf) is not set up, or the manager is older than 4.8 (then use "
            "`get /vulnerability/{agent_id}`). Check `get /manager/configuration -p "
            "section=vulnerability-detection` and the vulnerability-scanner log.")
    if s != 200:
        emit(s, ctype, d)
        sys.exit(1)
    res = json.loads(d)
    if res.get("_shards", {}).get("failed"):
        print("warning: some shards failed, counts are too low", file=sys.stderr)
    return res


def unscored(score):
    return None if score is None or score < 0 else score


def sev_counts(agg):
    c = {b["key"]: b["doc_count"] for b in agg.get("buckets", [])}
    return {k: c[k] for k in SEVERITIES + sorted(set(c) - set(SEVERITIES)) if c.get(k)}


def sev_rank(agent):
    c = agent["by_severity"]
    return tuple(-c.get(s, 0) for s in SEVERITIES[:4]) + (-agent["total"], agent["id"])


def vuln_coverage(args, seen_ids):
    """Agents the server API knows that have no vulnerability record (None if the API can't be used)."""
    try:
        api = WazuhAPI()
        agents = all_agents(api, "id,name,status,lastKeepAlive,os.platform,os.name")
        if args.group:
            ids = {a["id"] for a in target_agents(api, args)}
            agents = [a for a in agents if a["id"] in ids]
    except (SystemExit, Unreachable):
        return None
    if args.agent:
        want = {v.strip() for v in args.agent.split(",")}
        want |= {v.zfill(3) for v in want if v.isdigit()}
        agents = [a for a in agents if a["id"] in want or a["name"] in want]
    stale = [a for a in agents if a["id"] in seen_ids and a.get("status") != "active"]
    never = [a for a in agents if a.get("status") == "never_connected"]
    missing = [a for a in agents if a["id"] not in seen_ids and a not in never]
    return {"agents_considered": len(agents), "never_connected": len(never),
            "results_not_current": [{"id": a["id"], "name": a.get("name"), "status": a.get("status"),
                                     "last_keep_alive": a.get("lastKeepAlive")} for a in stale],
            "agents_without_results": [{"id": a["id"], "name": a.get("name"), "status": a.get("status"),
                                        "os": (a.get("os") or {}).get("name") or (a.get("os") or {}).get("platform")}
                                       for a in missing]}


def cmd_vulns(args):
    vuln_probe(args)
    query = vuln_query(args)
    aid, aname = af(args, "id"), af(args, "name")
    if args.action == "summary":
        aggs = {
            "sev": {"terms": {"field": "vulnerability.severity", "size": 10}},
            "cves": {"cardinality": {"field": "vulnerability.id"}},
            "agents_n": {"cardinality": {"field": aid}},
            "evaluating": {"filter": {"term": {"vulnerability.under_evaluation": True}}},
            "newest": {"max": {"field": "vulnerability.detected_at"}},
            "agents": {"terms": {"field": aid, "size": 10000},
                       "aggs": {"sev": {"terms": {"field": "vulnerability.severity", "size": 10}},
                                "name": {"terms": {"field": aname, "size": 1}}}},
            "pkgs": {"terms": {"field": "package.name", "size": args.size},
                     "aggs": {"cves": {"cardinality": {"field": "vulnerability.id"}},
                              "hosts": {"cardinality": {"field": aid}}}},
            "top_cves": {"terms": {"field": "vulnerability.id", "size": args.size},
                         "aggs": {"hosts": {"cardinality": {"field": aid}},
                                  "d": {"top_hits": {"size": 1, "_source": [
                                      "vulnerability.severity", "vulnerability.score.base", "package.name"]}}}},
        }
        res = vuln_search(args, {"size": 0, "track_total_hits": True, "query": query, "aggs": aggs})
        a = res.get("aggregations", {})
        agents = []
        for b in a["agents"]["buckets"]:
            names = b.get("name", {}).get("buckets", [])
            agents.append({"id": b["key"], "name": names[0]["key"] if names else None,
                           "total": b["doc_count"], "by_severity": sev_counts(b["sev"])})
        agents.sort(key=sev_rank)
        top_cves = []
        for b in a["top_cves"]["buckets"]:
            hits = b["d"]["hits"]["hits"]
            src = hits[0]["_source"] if hits else {}
            v = src.get("vulnerability", {})
            top_cves.append({"cve": b["key"], "hosts": b["hosts"]["value"], "severity": v.get("severity"),
                             "score": unscored((v.get("score") or {}).get("base")),
                             "package": (src.get("package") or {}).get("name")})
        out = {"index": args.index,
               "note": "current state: one record per agent+package+CVE; fixed ones are removed. "
                       "Severity '-' or 'None' = not scored yet (under_evaluation, score -1)",
               "records": total_hits(res), "distinct_cves": a["cves"]["value"],
               "agents_affected": a["agents_n"]["value"], "by_severity": sev_counts(a["sev"]),
               "under_evaluation": a["evaluating"]["doc_count"],
               "newest_detection": a["newest"].get("value_as_string"),
               "top_agents": agents[:args.size],
               "top_packages": [{"package": b["key"], "records": b["doc_count"], "cves": b["cves"]["value"],
                                 "hosts": b["hosts"]["value"]} for b in a["pkgs"]["buckets"]],
               "most_widespread_cves": top_cves}
        if not args.no_coverage:
            cov = vuln_coverage(args, {x["id"] for x in agents})
            if cov is not None:
                out["coverage"] = cov
    elif args.action == "top":
        agg = {"terms": {"field": args.field, "size": args.size},
               "aggs": {"sev": {"terms": {"field": "vulnerability.severity", "size": 10}},
                        "hosts": {"cardinality": {"field": aid}},
                        "cves": {"cardinality": {"field": "vulnerability.id"}}}}
        res = vuln_search(args, {"size": 0, "track_total_hits": True, "query": query, "aggs": {"top": agg}})
        out = {"index": args.index, "records": total_hits(res), "field": args.field,
               "buckets": [{"value": b["key"], "records": b["doc_count"], "hosts": b["hosts"]["value"],
                            "cves": b["cves"]["value"], "by_severity": sev_counts(b["sev"])}
                           for b in res["aggregations"]["top"]["buckets"]]}
    else:  # list
        fields = [f.strip() for f in args.fields.split(",") if f.strip()]
        sort = [{"vulnerability.score.base": {"order": "desc", "missing": "_last"}},
                {"vulnerability.detected_at": {"order": "desc"}}]
        res = vuln_search(args, {"size": args.size, "track_total_hits": True, "query": query, "sort": sort,
                                 "_source": fields})
        rows = [{f: (unscored(get_path(h.get("_source", {}), f)) if f.endswith("score.base")
                     else get_path(h.get("_source", {}), f)) for f in fields} for h in res["hits"]["hits"]]
        out = {"index": args.index, "records": total_hits(res), "shown": len(rows), "vulnerabilities": rows}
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
            write_private(args.output, d)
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


# -- Indexer Alerting monitors and Notifications channels ---------------------
# Verified on Wazuh 4.14.10 (OpenSearch 2.19.6): see references/monitors-and-retention.md.

MONITOR_TYPES = {"query_level_monitor": "query_level_trigger", "bucket_level_monitor": "bucket_level_trigger",
                 "doc_level_monitor": "document_level_trigger"}
QUERY_LEAVES = ("term", "terms", "range", "match", "match_phrase", "prefix", "wildcard", "regexp")
UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def indexer_json(method, path, params=None, body=None, ok=(200, 201)):
    data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
    s, ctype, d = indexer_request(method, path, params, data)
    try:
        obj = json.loads(d) if d else {}
    except json.JSONDecodeError:
        obj = {"raw": d.decode(errors="replace")}
    if s not in ok:
        reason = obj.get("error", {}).get("reason") if isinstance(obj.get("error"), dict) else obj.get("error")
        return s, obj, reason or d.decode(errors="replace")[:500]
    return s, obj, None


def read_json_file(path, unwrap=None):
    try:
        obj = json.loads(pathlib.Path(path).read_text())
    except json.JSONDecodeError as e:
        die(f"{path}: not valid JSON ({e})")
    if unwrap and isinstance(obj, dict) and unwrap in obj and len(obj) <= 6 and isinstance(obj[unwrap], dict):
        obj = obj[unwrap]       # accept the GET form ({"_id":..., "monitor": {...}}) as well
    return obj


def duration_seconds(text):
    m = re.fullmatch(r"\s*(\d+)\s*([smhdw])\s*", str(text or ""))
    return int(m.group(1)) * UNIT_SECONDS[m.group(2)] if m else None


def walk(obj, path=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield path + (k,), k, v
            yield from walk(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk(v, path + (i,))


def query_fields(search):
    """(fields used by aggregations, fields used by query clauses, range clauses) of a search body."""
    agg_fields, q_fields, ranges = set(), set(), []
    for path, k, v in walk(search):
        in_aggs = any(p in ("aggs", "aggregations") for p in path[:-1])
        if k == "field" and isinstance(v, str) and in_aggs and "exists" not in path:
            agg_fields.add(v)
        elif k in QUERY_LEAVES and isinstance(v, dict) and not in_aggs:
            for f in v:
                if f not in ("boost", "_name"):
                    q_fields.add(f)
                    if k == "range":
                        ranges.append((f, v[f]))
        elif k == "exists" and isinstance(v, dict) and isinstance(v.get("field"), str):
            q_fields.add(v["field"])
    return agg_fields, q_fields, ranges


def range_window(spec):
    """Seconds covered by a range like {"gte": "{{period_end}}||-10m"} or {"gte": "now-1h"}."""
    if not isinstance(spec, dict):
        return None
    lo = str(spec.get("gte", spec.get("gt", spec.get("from", ""))))
    m = re.search(r"(?:now|\}\}\|\|)\s*-\s*(\d+[smhdw])", lo)
    return duration_seconds(m.group(1)) if m else None


def field_caps(indices, fields):
    s, obj, err = indexer_json("GET", "/" + ",".join(indices) + "/_field_caps",
                               {"fields": ",".join(sorted(fields)), "ignore_unavailable": "true"})
    return None if err else obj.get("fields", {})


def all_field_names(indices):
    s, obj, err = indexer_json("GET", "/" + ",".join(indices) + "/_field_caps",
                               {"fields": "*", "ignore_unavailable": "true"})
    return sorted(obj.get("fields", {})) if not err else []


def check_monitor(mon, online=True, time_field="timestamp"):
    errors, warns = [], []
    mtype = mon.get("monitor_type", "query_level_monitor")
    if mon.get("type") != "monitor":
        errors.append('"type" must be "monitor"')
    if mtype not in MONITOR_TYPES:
        errors.append(f"monitor_type '{mtype}' unknown; use one of {', '.join(MONITOR_TYPES)}")
        return errors, warns
    if not mon.get("name"):
        errors.append("monitor has no name")
    period = (mon.get("schedule") or {}).get("period") or {}
    interval = None
    if period:
        unit = str(period.get("unit", "")).upper()
        mult = {"MINUTES": 60, "HOURS": 3600, "DAYS": 86400}.get(unit)
        interval = int(period.get("interval", 0)) * mult if mult else None
        if not mult:
            errors.append(f"schedule.period.unit '{period.get('unit')}' should be MINUTES, HOURS or DAYS")
    elif not (mon.get("schedule") or {}).get("cron"):
        errors.append("schedule needs period {interval, unit} or cron")
    indices, searches = [], []
    for inp in mon.get("inputs") or []:
        if "search" in inp:
            indices += inp["search"].get("indices") or []
            searches.append(inp["search"].get("query") or {})
        elif "doc_level_input" in inp:
            indices += inp["doc_level_input"].get("indices") or []
    if not indices:
        errors.append("no input indices")
    if mtype == "doc_level_monitor" and any("*" in i for i in indices):
        errors.append("doc-level monitors reject index patterns (wazuh-alerts-* is one). For one notification "
                      "per alert use the manager's <integration> (level/rule_id/group filters); for counts use a "
                      "query- or bucket-level monitor")
    agg_fields, q_fields = set(), set()
    for q in searches:
        a, f, ranges = query_fields(q)
        agg_fields |= a
        q_fields |= f
        trange = [r for fld, r in ranges if fld == time_field]
        if not trange:
            warns.append(f"the query has no range on {time_field}: every run scans all of {', '.join(indices)}. "
                         f"Add {{\"range\": {{\"{time_field}\": {{\"gte\": \"{{{{period_end}}}}||-10m\", "
                         "\"lte\": \"{{period_end}}\", \"format\": \"epoch_millis\"}}}")
        else:
            win = range_window(trange[0])
            if win and interval and win < interval:
                warns.append(f"time window ({win}s) is shorter than the schedule interval ({interval}s): events "
                             "between two runs are never counted")
        top_aggs = q.get("aggregations") or q.get("aggs") or {}
        for name, body in top_aggs.items():
            if "composite" in body and mtype == "bucket_level_monitor":
                warns.append(f"aggregation '{name}' is composite: the monitor pages through it, so "
                             "ctx.results in message templates ends up with no buckets (no counts in the "
                             "notification). A terms aggregation keeps them")
    for t in mon.get("triggers") or []:
        key, body = next(iter(t.items())) if t else (None, {})
        if key != MONITOR_TYPES[mtype]:
            errors.append(f"trigger '{key}' does not fit a {mtype} (use {MONITOR_TYPES[mtype]})")
            continue
        tname = body.get("name", "?")
        if str(body.get("severity", "")) not in ("1", "2", "3", "4", "5"):
            errors.append(f"trigger '{tname}': severity must be \"1\"..\"5\"")
        if mtype == "bucket_level_monitor":
            cond = body.get("condition") or {}
            pbp = cond.get("parent_bucket_path")
            names = set()
            for q in searches:
                names |= set((q.get("aggregations") or q.get("aggs") or {}))
            if not pbp:
                errors.append(f"trigger '{tname}': condition.parent_bucket_path is missing")
            elif pbp not in names:
                errors.append(f"trigger '{tname}': parent_bucket_path '{pbp}' is not a top-level aggregation "
                              f"({', '.join(sorted(names)) or 'none'})")
        actions = body.get("actions") or []
        if not actions:
            warns.append(f"trigger '{tname}' has no actions: alerts are recorded but nobody is notified")
        for a in actions:
            tmpl = json.dumps(a.get("message_template", {})) + json.dumps(a.get("subject_template", {}))
            if "agg_alert_content" in tmpl:
                warns.append(f"action '{a.get('name')}': agg_alert_content renders empty in templates on this "
                             "version. Use {{bucket_keys}} inside {{#ctx.newAlerts}}, and counts from "
                             "ctx.results.0.aggregations.<agg>.buckets")
            if not a.get("destination_id"):
                errors.append(f"action '{a.get('name')}' has no destination_id (a Notifications channel id)")
            if mtype == "query_level_monitor" and not a.get("throttle_enabled"):
                warns.append(f"action '{a.get('name')}' is not throttled: a query-level monitor notifies on "
                             "every run while the condition holds")
    if online and indices:
        caps = field_caps(indices, agg_fields | q_fields) if (agg_fields | q_fields) else {}
        if caps is None:
            errors.append(f"could not read field mappings of {', '.join(indices)} (index missing?)")
        else:
            known = None
            for f in sorted(agg_fields | q_fields):
                types = caps.get(f)
                if not types:
                    known = known if known is not None else all_field_names(indices)
                    import difflib
                    hint = difflib.get_close_matches(f, known, 3, 0.6)
                    if f.endswith(".keyword") and f[:-8] in known:
                        hint = [f[:-8] + " (Wazuh's template already maps it as keyword: no .keyword subfield)"]
                    errors.append(f"field '{f}' does not exist in {', '.join(indices)}"
                                  + (f". Did you mean: {', '.join(hint)}?" if hint else ""))
                    continue
                real = {t: v for t, v in types.items() if t not in ("object", "unmapped")}
                if f in agg_fields and not any(v.get("aggregatable") for v in real.values()):
                    errors.append(f"field '{f}' is not aggregatable ({'/'.join(real)}); use a keyword field")
                if len(real) > 1:
                    bad = {t: v.get("indices", []) for t, v in real.items() if not v.get("aggregatable")}
                    where = "; ".join(f"{t} in {', '.join(ix[:5])}" for t, ix in bad.items())
                    warns.append(f"field '{f}' has conflicting mappings ({', '.join(real)}): {where}. Shards of "
                                 "those indices fail the aggregation and the monitor silently counts less. "
                                 "Usually a composable index template overriding Wazuh's legacy 'wazuh' template")
        dests = {a.get("destination_id") for t in mon.get("triggers") or [] for b in t.values()
                 for a in (b.get("actions") or []) if a.get("destination_id")}
        if dests:
            have = {c["config_id"] for c in list_channels()}
            for d in sorted(dests - have):
                errors.append(f"destination_id '{d}' is not a Notifications channel (see `monitor channels`)")
    return errors, warns


def list_channels():
    s, obj, err = indexer_json("GET", "/_plugins/_notifications/configs", {"max_items": "500"})
    if err:
        die(f"cannot list Notifications channels: {err}")
    return obj.get("config_list", [])


def list_monitors():
    s, obj, err = indexer_json("POST", "/_plugins/_alerting/monitors/_search",
                               body={"size": 1000, "query": {"match_all": {}}}, ok=(200, 404))
    if err:
        die(f"cannot list monitors: {err}")
    return [(h["_id"], h["_source"]) for h in obj.get("hits", {}).get("hits", [])
            if h.get("_source", {}).get("type") == "monitor"]


def find_monitor(ref):
    """ref = monitor id or exact name -> (id, GET body) or (None, None)."""
    s, obj, err = indexer_json("GET", f"/_plugins/_alerting/monitors/{urllib.parse.quote(ref, safe='')}", ok=(200,))
    if not err:
        return obj["_id"], obj
    hits = [i for i, m in list_monitors() if m.get("name") == ref]
    if len(hits) > 1:
        die(f"{len(hits)} monitors are named '{ref}': use the id ({', '.join(hits)})")
    if hits:
        s, obj, err = indexer_json("GET", f"/_plugins/_alerting/monitors/{hits[0]}")
        return hits[0], obj
    return None, None


def summarize_execution(res):
    out = {"monitor": res.get("monitor_name"), "error": res.get("error")}
    if res.get("period_end"):
        out["period_end"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(res["period_end"] / 1000))
    inp = res.get("input_results") or {}
    if inp.get("error"):
        out["input_error"] = inp["error"]
    rc = 1 if (out["error"] or inp.get("error")) else 0
    results = []
    for r in inp.get("results") or []:
        item = {}
        if "hits" in r:
            item["total_hits"] = total_hits(r)
        sh = r.get("_shards") or {}
        if sh.get("failed"):
            item["shards_failed"] = f"{sh['failed']} of {sh.get('total')}"
            item["shard_failures"] = sorted({(f.get("reason") or {}).get("reason", "")[:200]
                                             for f in sh.get("failures", [])})
            rc = rc or 2
        aggs = r.get("aggregations") or {}
        for name, a in aggs.items():
            b = a.get("buckets") if isinstance(a, dict) else None
            if isinstance(b, list):
                item.setdefault("buckets", {})[name] = [{"key": x.get("key"), "count": x.get("doc_count")}
                                                        for x in b[:20]]
            elif isinstance(b, dict):
                item.setdefault("buckets", {})[name] = {k: v.get("doc_count") for k, v in list(b.items())[:20]}
        if r and not item and "hits" not in r:
            item = {"result": str(r)[:300]}       # doc-level inputs report matched doc ids per query
        results.append(item)
    out["inputs"] = results
    trig = []
    for tid, t in (res.get("trigger_results") or {}).items():
        item = {"name": t.get("name"), "triggered": t.get("triggered"), "error": t.get("error")}
        if "agg_result_buckets" in t:
            item["triggered_buckets"] = list(t["agg_result_buckets"])
            item["triggered"] = bool(t["agg_result_buckets"])
        if "triggeredDocs" in t:
            item["triggered_docs"] = len(t["triggeredDocs"])
            item["triggered"] = bool(t["triggeredDocs"])
        if t.get("error"):
            rc = 1
        acts = []
        # query-level: {action_id: result}; bucket/doc-level: {bucket_or_doc: {action_id: result}}
        flat = []
        for v in (t.get("action_results") or {}).values():
            if isinstance(v, dict) and ("output" in v or "throttled" in v):
                flat.append(v)
            elif isinstance(v, dict):
                flat += [x for x in v.values() if isinstance(x, dict)]
        if flat:
            for a in flat:
                acts.append({"action": a.get("name"), "subject": (a.get("output") or {}).get("subject"),
                             "message": (a.get("output") or {}).get("message"), "throttled": a.get("throttled"),
                             "error": a.get("error")})
                if a.get("error"):
                    rc = 1
        if acts:
            item["actions_rendered"] = acts
        trig.append(item)
    out["triggers"] = trig
    return out, rc


def cmd_monitor(args):
    a = args.action
    if a == "channels":
        rows = [{"id": c["config_id"], "type": c["config"].get("config_type"), "name": c["config"].get("name"),
                 "enabled": c["config"].get("is_enabled")} for c in list_channels()]
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    if a == "test-channel":
        if not args.target:
            die("monitor test-channel CHANNEL_ID")
        s, obj, err = indexer_json("POST", f"/_plugins/_notifications/feature/test/{args.target}")
        print(json.dumps(obj, indent=2, ensure_ascii=False))
        st = [x.get("delivery_status", {}) for x in obj.get("status_list", [])]
        return 0 if not err and st and all(str(x.get("status_code")) == "200" for x in st) else 1
    if a == "list":
        rows = []
        for i, m in list_monitors():
            trig = []
            for t in m.get("triggers") or []:
                for body in t.values():
                    trig.append({"name": body.get("name"), "severity": body.get("severity"),
                                 "channels": [x.get("destination_id") for x in body.get("actions") or []]})
            idx = [x for inp in m.get("inputs") or [] for v in inp.values() for x in (v.get("indices") or [])]
            rows.append({"id": i, "name": m.get("name"), "type": m.get("monitor_type"), "enabled": m.get("enabled"),
                         "schedule": m.get("schedule"), "indices": idx, "triggers": trig})
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    if a == "alerts":
        params = {"size": str(args.size), "sortString": "start_time", "sortOrder": "desc"}
        if args.monitor:
            mid, _ = find_monitor(args.monitor)
            if not mid:
                die(f"no monitor '{args.monitor}'")
            params["monitorId"] = mid
        if args.state:
            params["alertState"] = args.state.upper()
        s, obj, err = indexer_json("GET", "/_plugins/_alerting/monitors/alerts", params)
        if err:
            die(err)
        fmt = lambda t: t and time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t / 1000))
        rows = [{"monitor": x.get("monitor_name"), "trigger": x.get("trigger_name"), "state": x.get("state"),
                 "severity": x.get("severity"), "bucket_keys": (x.get("agg_alert_content") or {}).get("bucket_keys"),
                 "start": fmt(x.get("start_time")), "end": fmt(x.get("end_time")),
                 "last_notified": fmt(x.get("last_notification_time")), "error": x.get("error_message")}
                for x in obj.get("alerts", [])]
        print(json.dumps({"total": obj.get("totalAlerts"), "alerts": rows}, indent=2, ensure_ascii=False))
        return 0
    if not args.target:
        die(f"monitor {a} needs a FILE{' or monitor id/name' if a in ('get', 'run') else ''}")
    if a == "get":
        mid, obj = find_monitor(args.target)
        if not mid:
            die(f"no monitor with id or name '{args.target}'")
        text = json.dumps(obj["monitor"], indent=2, ensure_ascii=False) + "\n"
        if args.output:
            write_private(args.output, text)
            print(f"saved monitor {mid} -> {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return 0
    if a == "run":
        if os.path.isfile(args.target):
            mon = read_json_file(args.target, "monitor")
            s, obj, err = indexer_json("POST", "/_plugins/_alerting/monitors/_execute", {"dryrun": "true"}, mon)
        else:
            mid, _ = find_monitor(args.target)
            if not mid:
                die(f"'{args.target}' is neither a file nor a monitor id/name")
            s, obj, err = indexer_json("POST", f"/_plugins/_alerting/monitors/{mid}/_execute", {"dryrun": "true"})
        if err:
            die(f"execute failed (HTTP {s}): {err}")
        out, rc = summarize_execution(obj)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        if rc == 2:
            print("warning: some shards failed, so counts are low. See shard_failures (usually a field mapped "
                  "as text in some indices).", file=sys.stderr)
        print("dry run: nothing was sent and no alert was stored.", file=sys.stderr)
        return rc
    mon = read_json_file(args.target, "monitor")
    if a == "check":
        errs, warns = check_monitor(mon, online=not args.offline, time_field=args.time_field)
        for w in warns:
            print(f"WARN   {w}")
        for e in errs:
            print(f"ERROR  {e}")
        print(f"RESULT: {'FAIL' if errs else 'PASS'} - {len(errs)} error(s), {len(warns)} warning(s)")
        return 1 if errs else 0
    if a == "put":
        mid, old = find_monitor(mon.get("name", ""))
        if mid and not args.overwrite:
            die(f"a monitor named '{mon['name']}' already exists ({mid}). Re-run with --overwrite to "
                "replace it (the current one is backed up first).")
        if not args.no_check:
            errs, warns = check_monitor(mon, time_field=args.time_field)
            for w in warns:
                print(f"WARN   {w}", file=sys.stderr)
            if errs:
                for e in errs:
                    print(f"ERROR  {e}", file=sys.stderr)
                die("monitor check failed - nothing saved (fix it, or --no-check)")
            s, obj, err = indexer_json("POST", "/_plugins/_alerting/monitors/_execute", {"dryrun": "true"}, mon)
            if err:
                die(f"dry run failed, nothing saved: {err}")
            out, rc = summarize_execution(obj)
            if rc == 1:
                print(json.dumps(out, indent=2, ensure_ascii=False), file=sys.stderr)
                die("dry run reported errors - nothing saved")
            print(f"dry run ok: triggers {[(t['name'], t['triggered']) for t in out['triggers']]}", file=sys.stderr)
        if mid:
            bdir = pathlib.Path(args.backup_dir)
            bdir.mkdir(parents=True, exist_ok=True)
            safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", mon["name"])
            bpath = bdir / f"monitor.{safe}.{time.strftime('%Y%m%d-%H%M%S')}.json"
            write_private(bpath, json.dumps(old["monitor"], indent=2, ensure_ascii=False))
            print(f"backup of current monitor -> {bpath}", file=sys.stderr)
            s, obj, err = indexer_json("PUT", f"/_plugins/_alerting/monitors/{mid}",
                                       {"if_seq_no": old["_seq_no"], "if_primary_term": old["_primary_term"]}, mon)
        else:
            s, obj, err = indexer_json("POST", "/_plugins/_alerting/monitors", None, mon)
        if err:
            die(f"saving the monitor failed (HTTP {s}): {err}")
        print(json.dumps({"id": obj.get("_id"), "name": mon.get("name"), "version": obj.get("_version"),
                          "enabled": mon.get("enabled")}, indent=2))
        print("saved. It runs on its schedule; prove it end to end with a synthetic burst, then "
              "`monitor alerts --monitor <id>` and the channel.", file=sys.stderr)
        return 0
    die("unknown monitor action")


# -- Index State Management (retention) --------------------------------------
# A retention policy deletes data: everything here previews before it changes anything.

STATE_INDEX_SAMPLES = ["wazuh-states-vulnerabilities-wazuh.manager", "wazuh-states-inventory-packages-x",
                       ".kibana_1", ".opendistro_security", ".opendistro-alerting-alerts",
                       ".opendistro-job-scheduler-lock", ".plugins-ml-config"]
DAILY_SAMPLES = ["wazuh-alerts-4.x-2026.01.01", "wazuh-archives-4.x-2026.01.01"]


def policy_body(obj):
    return obj.get("policy", obj) if isinstance(obj, dict) else {}


def delete_age(pol):
    """Index age at which the policy reaches a state with a delete action (None if never)."""
    states = {s.get("name"): s for s in pol.get("states") or []}
    deleting = {n for n, s in states.items() if any("delete" in a for a in s.get("actions") or [])}
    best = None
    for s in states.values():
        for t in s.get("transitions") or []:
            if t.get("state_name") in deleting:
                cond = t.get("conditions") or {}
                if not cond:
                    return 0          # transition without conditions: delete as soon as it is reached
                age = duration_seconds(cond.get("min_index_age"))
                if age is None:
                    continue          # other condition (doc count, size, cron) or a bad duration
                best = age if best is None else min(best, age)
    if pol.get("default_state") in deleting:
        return 0
    return best


def human_age(sec):
    if sec is None:
        return None
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if sec >= n:
            return f"{sec / n:.1f}{unit}".replace(".0", "")
    return f"{int(sec)}s"


def matches_any(name, patterns):
    import fnmatch
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def index_inventory(pattern):
    s, obj, err = indexer_json("GET", f"/_cat/indices/{pattern}",
                               {"format": "json", "bytes": "b", "h": "index,creation.date,store.size,docs.count,health",
                                "expand_wildcards": "open"})
    if err:
        return []
    now = time.time()
    rows = []
    for r in obj if isinstance(obj, list) else []:
        cd = int(r.get("creation.date") or 0) / 1000
        rows.append({"index": r["index"], "age_s": now - cd if cd else None, "bytes": int(r.get("store.size") or 0),
                     "docs": int(r.get("docs.count") or 0)})
    return sorted(rows, key=lambda r: r["index"])


def ism_explain(pattern):
    s, obj, err = indexer_json("GET", f"/_plugins/_ism/explain/{pattern}", ok=(200, 404))
    out = {k: v for k, v in (obj or {}).items() if isinstance(v, dict)} if not err else {}
    for v in out.values():      # policy_id only appears once ISM has initialized the index
        v["policy_id"] = v.get("policy_id") or v.get("index.plugins.index_state_management.policy_id")
    return out


def list_policies():
    s, obj, err = indexer_json("GET", "/_plugins/_ism/policies", {"size": "1000"}, ok=(200, 404))
    if err:
        die(f"cannot list ISM policies: {err}")
    return [p for p in obj.get("policies", [])]


def check_policy(pol, pid, online=True):
    errors, warns = [], []
    states = pol.get("states") or []
    names = [s.get("name") for s in states]
    if not states:
        errors.append("policy has no states")
    if len(set(names)) != len(names):
        errors.append("duplicate state names")
    if pol.get("default_state") not in names:
        errors.append(f"default_state '{pol.get('default_state')}' is not one of the states {names}")
    reach, todo = set(), [pol.get("default_state")]
    while todo:
        n = todo.pop()
        if n in reach or n not in names:
            continue
        reach.add(n)
        for s in states:
            if s.get("name") == n:
                for t in s.get("transitions") or []:
                    if t.get("state_name") not in names:
                        errors.append(f"state '{n}' transitions to unknown state '{t.get('state_name')}'")
                    todo.append(t.get("state_name"))
                    cond = t.get("conditions") or {}
                    for k in ("min_index_age", "min_rollover_age"):
                        if k in cond and duration_seconds(cond[k]) is None:
                            errors.append(f"state '{n}': {k} '{cond[k]}' is not a duration like 90d, 12h")
    for n in names:
        if n not in reach:
            warns.append(f"state '{n}' is unreachable from default_state")
    patterns = [p for t in pol.get("ism_template") or [] for p in (t.get("index_patterns") or [])]
    age = delete_age(pol)
    uses_rollover = any("rollover" in a for s in states for a in s.get("actions") or [])
    if uses_rollover and any(matches_any(x, patterns) for x in DAILY_SAMPLES):
        errors.append("rollover on wazuh-alerts/archives: Wazuh writes daily indices with no rollover alias, so "
                      "the action fails on every index. Age them out with min_index_age instead")
    if age is not None:
        bad = [x for x in STATE_INDEX_SAMPLES if matches_any(x, patterns)]
        if bad:
            errors.append(f"ism_template {patterns} would also delete indices such as {', '.join(bad)} "
                          "(inventory/vulnerability state or system indices). Use wazuh-alerts-4.x-* and "
                          "wazuh-archives-4.x-* explicitly")
        if age < 86400:
            warns.append(f"deletes indices younger than a day ({human_age(age)})")
    if not patterns:
        warns.append("no ism_template: the policy applies only to indices you attach explicitly")
    priorities = [t.get("priority", 0) for t in pol.get("ism_template") or []]
    if online:
        for other in list_policies():
            if other.get("_id") == pid:
                continue
            op = other.get("policy", {})
            for t in op.get("ism_template") or []:
                for p in t.get("index_patterns") or []:
                    for mine in pol.get("ism_template") or []:
                        shared = [x for x in DAILY_SAMPLES + STATE_INDEX_SAMPLES
                                  if matches_any(x, [p]) and matches_any(x, mine.get("index_patterns") or [])]
                        if not shared and not set(mine.get("index_patterns") or []) & {p}:
                            continue
                        if t.get("priority", 0) == mine.get("priority", 0):
                            errors.append(f"policy '{other['_id']}' has an overlapping ism_template ({p}) with the "
                                          f"same priority {t.get('priority', 0)}: the API refuses it. Pick a "
                                          "different priority")
                        elif t.get("priority", 0) > mine.get("priority", 0):
                            warns.append(f"policy '{other['_id']}' ({p}, priority {t.get('priority', 0)}) "
                                         "wins over this one for new indices matching both")
        for p in patterns:
            if not index_inventory(p):
                warns.append(f"pattern '{p}' matches no index right now "
                             + ("(normal while archives indexing is off)" if "archives" in p else "(typo?)"))
    return errors, warns, patterns, age, priorities


def ism_preview(pid, patterns, age):
    """Which existing indices match, who manages them, and which a delete age would remove at once."""
    rows, managed = [], {}
    for p in patterns:
        rows += index_inventory(p)
        managed.update(ism_explain(p))
    seen, out = set(), {"matching": 0, "managed_by_this": [], "managed_by_other": {}, "unmanaged": [],
                        "would_delete_now_if_attached": []}
    for r in rows:
        if r["index"] in seen:
            continue
        seen.add(r["index"])
        out["matching"] += 1
        pol = (managed.get(r["index"]) or {}).get("policy_id")
        if pol == pid:
            out["managed_by_this"].append(r["index"])
        elif pol:
            out["managed_by_other"].setdefault(pol, []).append(r["index"])
        else:
            out["unmanaged"].append(r["index"])
            if age is not None and r["age_s"] is not None and r["age_s"] >= age:
                out["would_delete_now_if_attached"].append(
                    {"index": r["index"], "age": human_age(r["age_s"]), "size_mb": round(r["bytes"] / 1e6, 1)})
    return out


def cmd_ism(args):
    a = args.action
    if a == "show":
        pols = list_policies()
        prow = []
        for p in pols:
            b = p.get("policy", {})
            prow.append({"id": p.get("_id"), "description": b.get("description"),
                         "ism_template": [{"patterns": t.get("index_patterns"), "priority": t.get("priority")}
                                          for t in b.get("ism_template") or []],
                         "states": [s.get("name") for s in b.get("states") or []],
                         "deletes_at_age": human_age(delete_age(b))})
        inv = index_inventory(args.index)
        exp = ism_explain(args.index)
        fams = {}
        problems = []
        for r in inv:
            fam = ("wazuh-states-*" if r["index"].startswith("wazuh-states-")
                   else re.sub(r"\d{4}\.\d{2}(\.\d{2}|\.\d+w)?$|\d{4}\.\d+w$", "*", r["index"]))
            e = exp.get(r["index"]) or {}
            f = fams.setdefault(fam, {"family": fam, "indices": 0, "size_gb": 0.0, "docs": 0,
                                      "oldest_age": None, "managed": 0, "policies": set()})
            f["indices"] += 1
            f["size_gb"] += r["bytes"] / 1e9
            f["docs"] += r["docs"]
            if r["age_s"] is not None:
                f["oldest_age"] = max(f["oldest_age"] or 0, r["age_s"])
            if e.get("policy_id"):
                f["managed"] += 1
                f["policies"].add(e["policy_id"])
            failed = (e.get("action") or {}).get("failed") or (e.get("retry_info") or {}).get("failed")
            msg = str((e.get("info") or {}).get("message", ""))
            if failed or re.search(r"(?i)missing|fail|error|exception|not allowed|denied", msg):
                problems.append({"index": r["index"], "policy": e.get("policy_id"),
                                 "state": (e.get("state") or {}).get("name"),
                                 "action": (e.get("action") or {}).get("name"), "info": e.get("info")})
        frows = [{**f, "size_gb": round(f["size_gb"], 2), "oldest_age": human_age(f["oldest_age"]),
                  "unmanaged": f["indices"] - f["managed"], "policies": sorted(f["policies"])}
                 for f in fams.values()]
        print(json.dumps({"policies": prow, "families": frows, "failed": problems}, indent=2, ensure_ascii=False))
        if problems:
            print(f"warning: {len(problems)} index(es) have a failed ISM action (see 'failed'). ISM retries; "
                  "a failed delete means the data is NOT being removed.", file=sys.stderr)
        return 2 if problems else 0
    if not args.file:
        die(f"ism {a} needs a policy FILE")
    obj = read_json_file(args.file)
    pol = policy_body(obj)
    pid = args.id or pol.get("policy_id") or pathlib.Path(args.file).stem
    pol = {k: v for k, v in pol.items() if k not in ("policy_id", "last_updated_time", "schema_version")}
    errs, warns, patterns, age, _ = check_policy(pol, pid, online=not getattr(args, "offline", False))
    for w in warns:
        print(f"WARN   {w}", file=sys.stderr if a == "apply" else sys.stdout)
    for e in errs:
        print(f"ERROR  {e}", file=sys.stderr if a == "apply" else sys.stdout)
    online = not getattr(args, "offline", False)
    preview = ism_preview(pid, patterns, age) if online and patterns else None
    if a == "check":
        if preview is not None:
            print(json.dumps({"policy_id": pid, "deletes_at_age": human_age(age), "existing": preview},
                             indent=2, ensure_ascii=False))
            print("note: ism_template only adopts indices created AFTER the policy is saved. Existing ones stay "
                  "unmanaged unless attached (`ism apply --attach-existing`). ISM measures age from the index "
                  "creation date in this cluster, not from the date in its name.")
        print(f"RESULT: {'FAIL' if errs else 'PASS'} - {len(errs)} error(s), {len(warns)} warning(s)")
        return 1 if errs else 0
    # apply
    if errs:
        die("policy check failed - nothing changed")
    s, cur, err = indexer_json("GET", f"/_plugins/_ism/policies/{pid}", ok=(200,))
    exists = not err
    if exists and not args.overwrite:
        die(f"policy '{pid}' already exists. Re-run with --overwrite to update it (backed up first).")
    deleting = preview["would_delete_now_if_attached"] if preview else []
    if args.attach_existing and deleting and not args.yes:
        print(json.dumps(deleting, indent=2), file=sys.stderr)
        die(f"--attach-existing would delete {len(deleting)} existing index(es) within minutes (listed above, "
            "older than the policy's delete age). Confirm with the user, then add --yes.")
    def norm(pb):   # the server adds default retry blocks and last_updated_time
        pb = json.loads(json.dumps({k: pb.get(k) for k in ("description", "default_state", "states", "ism_template")}))
        for st in pb.get("states") or []:
            for act in st.get("actions") or []:
                if act.get("retry") == {"count": 3, "backoff": "exponential", "delay": "1m"}:
                    act.pop("retry")
        for t in pb.get("ism_template") or []:
            t.pop("last_updated_time", None)
        return json.dumps(pb, sort_keys=True)
    same = exists and norm(cur.get("policy") or {}) == norm(pol)
    if same:
        print(f"policy '{pid}' is unchanged on the server; not saving a new version.", file=sys.stderr)
        res = {"_seq_no": cur.get("_seq_no")}
    elif exists:
        bdir = pathlib.Path(args.backup_dir)
        bdir.mkdir(parents=True, exist_ok=True)
        bpath = bdir / f"ism-policy.{pid}.{time.strftime('%Y%m%d-%H%M%S')}.json"
        write_private(bpath, json.dumps(cur.get("policy"), indent=2, ensure_ascii=False))
        print(f"backup of current policy -> {bpath}", file=sys.stderr)
        s, res, err = indexer_json("PUT", f"/_plugins/_ism/policies/{pid}",
                                   {"if_seq_no": cur["_seq_no"], "if_primary_term": cur["_primary_term"]},
                                   {"policy": pol})
    else:
        s, res, err = indexer_json("PUT", f"/_plugins/_ism/policies/{pid}", None, {"policy": pol})
    if not same and err:
        die(f"saving policy '{pid}' failed (HTTP {s}): {err}")
    report = {"policy_id": pid, "seq_no": res.get("_seq_no"), "deletes_at_age": human_age(age),
              "created": not exists}
    if preview:
        report["existing_matching"] = preview["matching"]
        report["unmanaged_left"] = len(preview["unmanaged"])

    def batch_post(path, names, body):
        done, failed = 0, []
        for i in range(0, len(names), 50):
            s, r, e = indexer_json("POST", path + ",".join(names[i:i + 50]), None, body)
            if e:
                failed.append(e)
            else:
                done += r.get("updated_indices", 0)
                failed += [f.get("index_name") for f in r.get("failed_indices", [])]
        return done, failed

    if exists and not same and preview and preview["managed_by_this"]:
        if args.update_managed:
            n, failed = batch_post("/_plugins/_ism/change_policy/", preview["managed_by_this"], {"policy_id": pid})
            report["switched_to_new_version"] = n
            report["switch_failed"] = failed
        else:
            report["still_on_old_version"] = len(preview["managed_by_this"])
            print(f"note: {len(preview['managed_by_this'])} index(es) already managed by '{pid}' keep running the "
                  "OLD version of the policy. Re-run with --update-managed to switch them "
                  "(change_policy).", file=sys.stderr)
    if args.attach_existing and preview and preview["unmanaged"]:
        n, failed = batch_post("/_plugins/_ism/add/", preview["unmanaged"], {"policy_id": pid})
        report["attached"] = n
        report["attach_failed"] = failed
        report["unmanaged_left"] = len(preview["unmanaged"]) - n
        if deleting:
            report["deleting_soon"] = [d["index"] for d in deleting]
    elif preview and preview["unmanaged"]:
        print(f"note: {len(preview['unmanaged'])} existing index(es) match but stay unmanaged (ism_template only "
              "adopts new indices). Use --attach-existing to manage them too.", file=sys.stderr)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print("check progress with `ism show` (ISM runs every few minutes; info.message per index).", file=sys.stderr)
    return 0


# -- Active response ----------------------------------------------------------
# Verified on Wazuh 4.14.10 with a real agent: see references/active-response.md.

AR_LOCATIONS = ("local", "server", "defined-agent", "all")
SRCIP_COMMANDS = ("firewall-drop", "host-deny", "route-null", "win_route-null", "netsh", "firewalld-drop",
                  "ipfw", "pf", "npf")


def api_json(api, method, path, params=None, body=None, content_type=None):
    s, _, d = api.request(method, path, params, body, content_type)
    try:
        obj = json.loads(d)
    except json.JSONDecodeError:
        obj = {}
    return s, obj


def parse_ossec_conf(text):
    """commands, active-response blocks and white_list from an ossec.conf with several <ossec_config> roots."""
    import xml.etree.ElementTree as ET
    body = re.sub(r"<\?xml[^>]*\?>", "", text)
    # Wazuh's own parser is laxer than expat: comments may contain "--" and values a bare "&".
    body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    body = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", body)
    try:
        root = ET.fromstring(f"<root>{body}</root>")
    except ET.ParseError as e:
        line, col = e.position
        ctx = body.splitlines()[line - 1].strip() if 0 < line <= len(body.splitlines()) else ""
        die(f"cannot parse ossec.conf ({e}); the line, comments removed: {redact_text(ctx)[:160]!r}. Wazuh may still accept it: "
            "check `get /manager/configuration/validation` before assuming it is broken")
    commands, blocks, white = {}, [], []
    for oc in root.findall("ossec_config"):
        for c in oc.findall("command"):
            name = (c.findtext("name") or "").strip()
            commands[name] = {"executable": (c.findtext("executable") or "").strip(),
                              "timeout_allowed": (c.findtext("timeout_allowed") or "no").strip()}
        for b in oc.findall("active-response"):
            d = {k: (b.findtext(k) or "").strip() for k in
                 ("disabled", "command", "location", "agent_id", "level", "rules_id", "rules_group", "timeout")}
            if d["command"] or d["location"]:     # skip the agent-side block (disabled/ca_store)
                blocks.append({k: v for k, v in d.items() if v})
        for g in oc.findall("global"):
            white += [w.text.strip() for w in g.findall("white_list") if w.text]
    return commands, blocks, white


def in_white_list(ip, white):
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for w in white:
        try:
            if addr in ipaddress.ip_network(w, strict=False):
                return True
        except ValueError:
            continue          # hostname regexes such as ^localhost.localdomain$
    return False


INTERNAL_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
                 "fc00::/7", "fe80::/10", "::1/128")


def private_ip(ip):
    """RFC 1918, loopback, link-local, CGNAT (not TEST-NET, which Python's is_private includes)."""
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n) for n in INTERNAL_NETS if ipaddress.ip_network(n).version == a.version)


def block_label(b):
    trig = ", ".join(f"{k}={b[k]}" for k in ("rules_id", "rules_group", "level") if k in b) or "no trigger"
    return f"{b.get('command')} @ {b.get('location')} ({trig}, timeout={b.get('timeout', 'none')})"


def block_query(b, groups_matched):
    """OpenSearch filter for the alerts a block reacts to, or None when it can't be expressed."""
    keys = [k for k in ("rules_id", "rules_group", "level") if k in b]
    if len(keys) != 1:
        return None
    if "rules_id" in b:
        return {"terms": {"rule.id": [x.strip() for x in re.split(r"[,|]", b["rules_id"]) if x.strip()]}}
    if "rules_group" in b:
        return {"terms": {"rule.groups": groups_matched or ["__none__"]}}
    try:
        return {"range": {"rule.level": {"gte": int(b["level"])}}}
    except ValueError:
        return None


def check_ar(api, text, since=None):
    commands, blocks, white = parse_ossec_conf(text)
    errors, warns, report = [], [], []
    all_groups = None
    for b in blocks:
        label = block_label(b)
        item = {"block": label}
        cmd = b.get("command")
        loc = b.get("location")
        if b.get("disabled") == "yes":
            item["disabled"] = True
            report.append(item)
            continue
        if cmd not in commands:
            errors.append(f"{label}: command '{cmd}' has no <command> definition (the manager refuses the file: 1303)")
        if loc not in AR_LOCATIONS:
            errors.append(f"{label}: location '{loc}' must be one of {', '.join(AR_LOCATIONS)} (1302)")
        if loc == "defined-agent" and not b.get("agent_id"):
            errors.append(f"{label}: defined-agent needs <agent_id> (1304)")
        if not any(k in b for k in ("rules_id", "rules_group", "level")):
            errors.append(f"{label}: no rules_id, rules_group or level. The manager accepts it, but it NEVER fires")
        if "level" in b and "rules_id" not in b and "rules_group" not in b:
            s, obj = api_json(api, "GET", "/rules", {"level": f"{b['level']}-16", "limit": "1"})
            n = obj.get("data", {}).get("total_affected_items")
            warns.append(f"{label}: level-only trigger reacts to every rule of level >= {b['level']}"
                         + (f" ({n} rules loaded)" if n else "") + ", including noisy or spoofable ones. "
                         "Prefer rules_id or an exact rules_group")
        if cmd in commands and commands[cmd]["executable"].split(".")[0] in SRCIP_COMMANDS:
            if not b.get("timeout"):
                warns.append(f"{label}: no <timeout>: blocks are permanent and must be removed by hand on the host")
            elif commands[cmd]["timeout_allowed"] != "yes":
                warns.append(f"{label}: <timeout> set but command '{cmd}' has timeout_allowed=no")
        if loc == "all":
            warns.append(f"{label}: location all runs it on every agent, not only the one that saw the attack")
        matched = None
        if "rules_group" in b:
            if all_groups is None:
                s, obj = api_json(api, "GET", "/rules/groups", {"limit": "100000"})
                all_groups = obj.get("data", {}).get("affected_items", [])
            want = b["rules_group"].strip().strip("|")
            matched = sorted(g for g in all_groups if want and want in g)
            item["groups_matched"] = matched
            extra = [g for g in matched if g != want]
            if extra:
                warns.append(f"{label}: rules_group is a substring match, so '{want}' also matches "
                             f"{', '.join(extra[:8])}{' ...' if len(extra) > 8 else ''}")
            if not matched:
                errors.append(f"{label}: no loaded rule has a group containing '{want}': it never fires")
        if "rules_id" in b:
            ids = [x.strip() for x in re.split(r"[,|]", b["rules_id"]) if x.strip()]
            s, obj = api_json(api, "GET", "/rules", {"rule_ids": ",".join(ids), "limit": "500"})
            found = {str(r["id"]): r for r in obj.get("data", {}).get("affected_items", [])}
            missing = [i for i in ids if i not in found]
            if missing:
                errors.append(f"{label}: rule id(s) {', '.join(missing)} not loaded: that part never fires")
            item["rules"] = [{"id": i, "level": r.get("level"), "description": r.get("description"),
                              "ignore": (r.get("details") or {}).get("ignore")} for i, r in found.items()]
            for i, r in found.items():
                ign = (r.get("details") or {}).get("ignore")
                if ign and b.get("timeout") and int(b["timeout"]) <= int(str(ign).split()[0] or 0):
                    warns.append(f"{label}: timeout {b['timeout']}s <= rule {i} ignore={ign}s: once unblocked, the "
                                 "same source isn't re-detected until the ignore window ends")
        if since and os.environ.get("WAZUH_INDEXER_URL"):
            q = block_query(b, matched)
            if q is None:
                item["impact"] = "not previewed (no trigger, or several trigger kinds combined)"
            else:
                body = {"size": 0, "track_total_hits": True,
                        "query": {"bool": {"filter": [q, {"range": {"timestamp": {"gte": f"now-{since}"}}}]}},
                        "aggs": {"ip": {"terms": {"field": "data.srcip", "size": 500}},
                                 "agents": {"cardinality": {"field": "agent.name"}},
                                 "rules": {"terms": {"field": "rule.id", "size": 10}}}}
                s, ctype, d = indexer_request("POST", "/wazuh-alerts-*/_search", body=json.dumps(body).encode())
                if s == 200:
                    res = json.loads(d)
                    ips = [x["key"] for x in res["aggregations"]["ip"]["buckets"]]
                    total = total_hits(res)
                    with_ip = sum(x["doc_count"] for x in res["aggregations"]["ip"]["buckets"])
                    item["impact"] = {
                        "window": since, "matching_alerts": total, "alerts_without_srcip": total - with_ip,
                        "distinct_srcips": len(ips), "agents": res["aggregations"]["agents"]["value"],
                        "top_rules": [{"id": x["key"], "count": x["doc_count"]}
                                      for x in res["aggregations"]["rules"]["buckets"]],
                        "would_block_private": [ip for ip in ips if private_ip(ip) and not in_white_list(ip, white)][:20],
                        "allowlisted_seen": [ip for ip in ips if in_white_list(ip, white)][:20]}
                    if cmd in commands and commands[cmd]["executable"].split(".")[0] in SRCIP_COMMANDS \
                            and total and with_ip == 0:
                        warns.append(f"{label}: none of the {total} matching alerts in {since} has data.srcip, so "
                                     f"{cmd} has nothing to block")
                    if item["impact"]["would_block_private"] and cmd in commands \
                            and commands[cmd]["executable"].split(".")[0] in SRCIP_COMMANDS:
                        warns.append(f"{label}: would have blocked internal addresses in {since}: "
                                     f"{', '.join(item['impact']['would_block_private'][:5])}. Add the legitimate "
                                     "ones to <white_list>")
        report.append(item)
    if blocks and not [w for w in white if w not in ("127.0.0.1", "^localhost.localdomain$")]:
        warns.append("white_list has only localhost: add the manager, jump hosts, scanners and monitoring "
                     "systems so a response can never cut them off")
    return errors, warns, {"white_list": white, "blocks": report}


def cmd_ar(args):
    a = args.action
    if a == "history":
        flt = [{"term": {"rule.groups": "active_response"}}, {"range": {"timestamp": {"gte": f"now-{args.since}"}}}]
        if args.srcip:
            flt.append({"term": {"data.srcip": args.srcip}})
        if args.agent:
            flt.append({"term": {"agent.name": args.agent}})
        body = {"size": args.size, "track_total_hits": True, "query": {"bool": {"filter": flt}},
                "sort": [{"timestamp": {"order": "desc"}}]}
        s, ctype, d = indexer_request("POST", "/wazuh-alerts-*/_search", body=json.dumps(body).encode())
        if s != 200:
            return emit(s, ctype, d)
        res = json.loads(d)
        rows, last = [], {}
        for h in res["hits"]["hits"]:
            src = h["_source"]
            row = {"time": src.get("timestamp"), "agent": get_path(src, "agent.name"),
                   "program": (get_path(src, "data.parameters.program") or "").split("/")[-1],
                   "command": get_path(src, "data.command"), "srcip": get_path(src, "data.srcip"),
                   "trigger_rule": get_path(src, "data.parameters.alert.rule.id"), "rule": get_path(src, "rule.id")}
            rows.append(row)
            last.setdefault((row["agent"], row["program"], row["srcip"]), row)
        still = [{"agent": k[0], "program": k[1], "srcip": k[2], "since": v["time"], "trigger_rule": v["trigger_rule"]}
                 for k, v in last.items() if v["command"] == "add" and k[2]]
        print(json.dumps({"since": args.since, "total": total_hits(res), "events": rows,
                          "last_event_is_add": still}, indent=2, ensure_ascii=False))
        print("note: 'add' is logged even when execd aborts a duplicate, and permanent (!command) or custom "
              "scripts may log nothing. Confirm on the host before calling something blocked.", file=sys.stderr)
        return 0
    api = WazuhAPI()
    require_4x(api, f"ar {a}")
    if a in ("list", "check"):
        if a == "check" and args.file:
            text = pathlib.Path(args.file).read_text()
        else:
            s, _, d = api.request("GET", "/manager/configuration", {"raw": "true"})
            if s != 200:
                die(f"cannot read the manager's ossec.conf (HTTP {s})")
            text = d.decode(errors="replace")
        if a == "list":
            commands, blocks, white = parse_ossec_conf(text)
            print(json.dumps({"commands": commands, "blocks": [block_label(b) for b in blocks],
                              "white_list": white}, indent=2, ensure_ascii=False))
            if not blocks:
                print("no <active-response> block: nothing runs automatically.", file=sys.stderr)
            return 0
        errs, warns, rep = check_ar(api, text, args.since)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        for w in warns:
            print(f"WARN   {w}")
        for e in errs:
            print(f"ERROR  {e}")
        print(f"RESULT: {'FAIL' if errs else 'PASS'} - {len(errs)} error(s), {len(warns)} warning(s)")
        return 1 if errs else 0
    if a == "run":
        if not (args.agent and args.command and args.srcip):
            die("ar run needs --agent ID --command NAME --srcip IP")
        s, _, d = api.request("GET", "/manager/configuration", {"raw": "true"})
        commands, blocks, white = parse_ossec_conf(d.decode(errors="replace"))
        if in_white_list(args.srcip, white):
            die(f"{args.srcip} is in <white_list>; refusing to act on it")
        if private_ip(args.srcip) and not args.yes:
            die(f"{args.srcip} is an internal address. Confirm with the user, then add --yes")
        timeouts = sorted({b.get("timeout") for b in blocks if b.get("command") == args.command and b.get("timeout")})
        if timeouts:
            name = f"{args.command}{timeouts[0]}"
            note = f"configured response '{name}': undone automatically after {timeouts[0]}s"
        else:
            exe = commands.get(args.command, {}).get("executable") or args.command
            name = f"!{exe}"
            note = (f"no configured block with a timeout for '{args.command}', so this runs '{name}' directly: "
                    "PERMANENT until removed on the host")
            if not args.yes:
                die(note + ". Confirm with the user, then add --yes")
        print(f"{note}; agent {args.agent}, srcip {args.srcip}", file=sys.stderr)
        body = {"command": name, "arguments": [], "alert": {"data": {"srcip": args.srcip}}}
        s, ctype, d = api.request("PUT", "/active-response", {"agents_list": args.agent},
                                  json.dumps(body).encode(), "application/json")
        rc = emit(s, ctype, d)
        if rc == 0:
            print("sent. Check it with `ar history --srcip IP` and on the host (firewall rules).", file=sys.stderr)
        return rc
    die("unknown ar action")


# ---------------------------------------------------------------------------
# Enrollment: spurious re-enrollment, duplicates, authd decisions
# ---------------------------------------------------------------------------

AGENT_FIELDS = "id,name,status,ip,registerIP,dateAdd,lastKeepAlive,disconnection_time,os.uname,os.name,version,node_name"


def all_agents(api, fields=AGENT_FIELDS):
    out, offset = [], 0
    while True:
        s, obj = api_json(api, "GET", "/agents", {"select": fields, "limit": "500", "offset": str(offset)})
        if s != 200:
            die(f"cannot list agents (HTTP {s})")
        items = obj.get("data", {}).get("affected_items", [])
        out += [a for a in items if a.get("id") != "000"]
        offset += len(items)
        if not items or offset >= obj.get("data", {}).get("total_affected_items", 0):
            return out


def agent_hostname(a):
    """OS hostname as the agent reported it (second field of os.uname), lower case."""
    parts = ((a.get("os") or {}).get("uname") or "").split("|")
    return parts[1].strip().lower() if len(parts) > 1 else ""


def short_host(h):
    return h.split(".")[0] if h and not re.fullmatch(r"[\d.]+", h) else h


def find_duplicates(agents):
    """Groups of agents that look like the same host: same OS hostname, or one's name is another's hostname."""
    parent = {a["id"]: a["id"] for a in agents}

    def root(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    by_key = {}
    for a in agents:
        keys = {("host", short_host(agent_hostname(a)))} if agent_hostname(a) else set()
        keys.add(("host", short_host(a["name"].lower())))
        for k in keys:
            by_key.setdefault(k, []).append(a["id"])
    for ids in by_key.values():
        for x in ids[1:]:
            parent[root(x)] = root(ids[0])
    groups = {}
    for a in agents:
        groups.setdefault(root(a["id"]), []).append(a)
    out = []
    for g in groups.values():
        if len(g) < 2:
            continue
        g.sort(key=lambda a: (a.get("dateAdd") or "", a["id"]))
        orig = g[0]
        rows = []
        for a in g:
            rows.append({"id": a["id"], "name": a["name"], "status": a.get("status"),
                         "os_hostname": agent_hostname(a), "ip": a.get("ip"), "registered": a.get("dateAdd"),
                         "last_keepalive": a.get("lastKeepAlive"),
                         "role": "oldest (likely the original)" if a is orig else
                         ("named after the hostname, registered later (likely spurious)"
                          if a["name"].lower() in (agent_hostname(a), short_host(agent_hostname(a)))
                          and a["name"] != orig["name"] else "registered later")})
        out.append(rows)
    return out


def client_config(api, agent_id):
    s, obj = api_json(api, "GET", f"/agents/{agent_id}/config/agent/client")
    if s != 200:
        return None, (obj.get("detail") or obj.get("title") or f"HTTP {s}")
    return obj.get("data", {}).get("client", {}), None


AUTHD_PATTERNS = [
    ("request", re.compile(r"Received request for a new agent \((?P<name>[^)]*)\) from: (?P<ip>\S+)")),
    ("accepted", re.compile(r"Agent key generated for '(?P<name>[^']*)'")),
    ("replaced", re.compile(r"Duplicate (?:name|IP)[^.]*\. Removing old agent '(?P<name>[^']*)' \(id '(?P<id>\d+)'\)")),
    ("rejected", re.compile(r"Duplicate (?P<what>name|IP) '(?P<name>[^']*)', rejecting enrollment\. ?(?P<why>.*)")),
    ("authd_start", re.compile(r"Accepting connections on port")),
]


def manager_logs(api, tag, limit=2000):
    """Newest-first lines of the manager's ossec.log for one daemon (the API serves at most 500 per call)."""
    out = []
    while len(out) < limit:
        s, obj = api_json(api, "GET", "/manager/logs", {"tag": tag, "limit": str(min(500, limit - len(out))),
                                                         "offset": str(len(out)), "sort": "-timestamp"})
        if s != 200:
            return None if not out else out
        items = obj.get("data", {}).get("affected_items", [])
        out += items
        if not items or len(out) >= obj.get("data", {}).get("total_affected_items", 0):
            break
    return out


def authd_force(api):
    """authd's effective <force> settings (defaults included), or None."""
    s, obj = api_json(api, "GET", "/manager/configuration/auth/auth")
    if s != 200:
        return None
    items = obj.get("data", {}).get("affected_items") or [{}]
    return (items[0].get("auth") or {}).get("force")


def cmd_enrollment(args):
    api = WazuhAPI()
    require_4x(api, "enrollment")
    a = args.action
    if a == "duplicates":
        groups = find_duplicates(all_agents(api))
        print(json.dumps({"groups": groups}, indent=2, ensure_ascii=False))
        if groups:
            print(f"{len(groups)} host(s) with more than one agent entry. Before deleting anything, check which "
                  "entry the host's own client.keys uses (first two fields only, never print the key): "
                  "the other entry is the one that is no longer in use. To go back to the original ID, restore "
                  "its key line on the host (see references/enrollment-and-upgrades.md), then delete the new ID.",
                  file=sys.stderr)
        else:
            print("no duplicates found (same OS hostname, or a name equal to another agent's hostname).",
                  file=sys.stderr)
        return 1 if groups else 0

    if a == "check":
        agents = [x for x in all_agents(api) if not args.agent or x["id"] in args.agent.split(",")]
        rows, risky, unknown = [], 0, 0
        force = authd_force(api)
        same_name_safe = not force or force.get("enabled") != "yes" or force.get("key_mismatch") == "yes"
        same_name_risk = ("low: would re-enroll under its own name; authd rejects it while the agent still holds "
                          "its key (key_mismatch)" if same_name_safe else
                          "MEDIUM: would re-enroll under its own name, and with <force><key_mismatch>no</key_mismatch> "
                          "authd can delete the agent and give the name a new ID")
        for x in agents:
            host = agent_hostname(x)
            row = {"id": x["id"], "name": x["name"], "os_hostname": host, "status": x.get("status")}
            if x.get("status") != "active":
                row["risk"] = "unknown (not active: its config can't be read)"
                unknown += 1
                rows.append(row)
                continue
            cfg, err = client_config(api, x["id"])
            if cfg is None:
                row["risk"] = f"unknown ({err})"
                unknown += 1
                rows.append(row)
                continue
            enr = cfg.get("enrollment") or {}
            enabled = enr.get("enabled", "yes") == "yes"
            would = enr.get("agent_name") or host
            servers = cfg.get("server") or []
            row.update({"enrollment": "yes" if enabled else "no", "agent_name": enr.get("agent_name"),
                        "would_enroll_as": would if enabled else None,
                        "fallback_after_s": sum((sv.get("max_retries", 5)) * sv.get("retry_interval", 10)
                                                for sv in servers) or None})
            if not enabled:
                row["risk"] = "none: enrollment disabled (a lost key needs a manual re-enrollment)"
            elif would == x["name"]:
                row["risk"] = same_name_risk
                if not same_name_safe:
                    risky += 1
            else:
                row["risk"] = (f"HIGH: would enroll as '{would}', a new agent with a new ID, if it can't reach "
                               "remoted while authd answers")
                risky += 1
            rows.append(row)
        print(json.dumps({"authd_force": force, "agents": rows}, indent=2, ensure_ascii=False))
        print(f"{risky} agent(s) at risk of duplicate enrollment, {unknown} not checked. Fix for an at-risk "
              "agent: set <client><enrollment><agent_name> to its registered name in the agent's own ossec.conf "
              "(not agent.conf), and keep the manager's <auth><force><key_mismatch> at yes.", file=sys.stderr)
        return 1 if risky else 0

    if a == "log":
        items = manager_logs(api, "wazuh-authd", args.limit)
        if items is None:
            die("cannot read the manager logs (GET /manager/logs)")
        cutoff = None
        secs = duration_seconds(args.since)
        if secs:
            cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - secs))
        events, per_minute, last_ip = [], {}, {}
        counts = {k: 0 for k, _ in AUTHD_PATTERNS}
        for it in reversed(items):
            ts, desc = it.get("timestamp", ""), it.get("description", "").strip()
            if cutoff and ts < cutoff:
                continue
            for kind, rx in AUTHD_PATTERNS:
                m = rx.search(desc)
                if m:
                    counts[kind] += 1
                    ev = {"time": ts, "event": kind, **{k: v for k, v in m.groupdict().items() if v}}
                    if kind == "request":
                        last_ip[ev.get("name")] = ev.get("ip")
                    elif kind in ("accepted", "rejected") and last_ip.get(ev.get("name")):
                        ev["from"] = last_ip[ev.get("name")]
                    events.append(ev)
                    if kind == "request":
                        per_minute[ts[:16]] = per_minute.get(ts[:16], 0) + 1
                    break
        remoted = [it.get("timestamp") for it in (manager_logs(api, "wazuh-remoted", args.limit) or [])
                   if "Started" in it.get("description", "") and (not cutoff or it.get("timestamp", "") >= cutoff)]
        bursts = {k: v for k, v in sorted(per_minute.items()) if v >= args.burst}
        out = {"since": args.since, "counts": counts, "bursts_per_minute": bursts,
               "authd_started": [e["time"] for e in events if e["event"] == "authd_start"],
               "remoted_started": sorted(remoted),
               "accepted": [e for e in events if e["event"] == "accepted"],
               "replaced": [e for e in events if e["event"] == "replaced"],
               "rejected_reasons": {}}
        for e in events:
            if e["event"] == "rejected":
                why = re.sub(r"'\d+'", "'N'", e.get("why", ""))
                out["rejected_reasons"][why] = out["rejected_reasons"].get(why, 0) + 1
        if args.events:
            out["events"] = events
        print(json.dumps(out, indent=2, ensure_ascii=False))
        print("note: reads the manager's current ossec.log only (rotated logs are not included). In a cluster, "
              "authd runs on the master: point the API at it. 'replaced' means authd deleted an agent and gave "
              "its name a new ID.", file=sys.stderr)
        return 0
    if a == "key-line":
        if not args.agent or "," in args.agent:
            die("key-line needs --agent ID (one agent)")
        if sys.stdout.isatty():
            die("refusing to print an agent key on a terminal. Pipe it straight to the host, e.g.\n"
                "  wazuh_api.py enrollment key-line --agent 005 | ssh HOST 'sudo sh -c \"cat > "
                "/var/ossec/etc/client.keys\"'\n(stop the agent first, start it after)")
        s, obj = api_json(api, "GET", f"/agents/{args.agent}/key")
        items = obj.get("data", {}).get("affected_items") or []
        if s != 200 or not items:
            die(f"cannot read the key of agent {args.agent} (HTTP {s}): {obj.get('detail') or obj.get('message')}")
        line = base64.b64decode(items[0]["key"]).decode().strip()
        if line.split()[0] != args.agent:
            die("unexpected key format; nothing written")
        sys.stdout.write(line + "\n")
        print(f"wrote the client.keys line of agent {args.agent} ({line.split()[1]}) to the pipe", file=sys.stderr)
        return 0
    die("unknown enrollment action")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("doctor", help="which components (API, indexer, dashboard) work right now, with a hint "
                        "for each failure; exit 2 if a configured one fails")
    sp.add_argument("--strict", action="store_true",
                    help="also exit 2 when the indexer or dashboard is not configured")
    sp.set_defaults(fn=cmd_doctor)
    sub.add_parser("info", help="version / cluster / agent summary").set_defaults(fn=cmd_info)

    for m in ("get", "put", "post", "delete"):
        sp = sub.add_parser(m, help=f"raw {m.upper()} to the server API")
        sp.add_argument("path")
        sp.add_argument("-p", "--param", action="append", help="query parameter key=value (repeatable)")
        sp.add_argument("--data", help="request body (string, usually JSON)")
        sp.add_argument("--data-file", help="read request body from file")
        sp.add_argument("--content-type", help="body content type (default application/json)")
        sp.add_argument("-o", "--output", help="save the full, unredacted response to a file (mode 600)")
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

    sp = sub.add_parser("vulns", help="vulnerability detection state (4.8+): summary / top / list",
                        description="Reads wazuh-states-vulnerabilities-* (current state, not history).\n"
                        "Examples:\n"
                        "  vulns summary                                  # severity counts, worst hosts, packages, coverage\n"
                        "  vulns summary --group linux-web\n"
                        "  vulns list --agent 003 --severity critical,high   # one host, highest score first\n"
                        "  vulns list --cve CVE-2024-6387 --size 500     # every host with that CVE\n"
                        "  vulns top package.name --severity critical    # packages to patch first\n"
                        "  vulns top agent.name --since 7d               # newly detected in the last 7 days\n"
                        "  vulns top host.os.full                        # by OS",
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    sp.add_argument("action", choices=["summary", "top", "list"])
    sp.add_argument("field", nargs="?", help="top only: agent.name, package.name, vulnerability.id, host.os.full...")
    sp.add_argument("--agent", help="comma-separated agent ids or names (000 is the manager)")
    sp.add_argument("--group", help="agents of this group (resolved through the server API)")
    sp.add_argument("--severity", help="comma-separated: critical,high,medium,low; none or '-' (not scored yet)")
    sp.add_argument("--cve", help="comma-separated CVE ids")
    sp.add_argument("--package", help="comma-separated package names (exact)")
    sp.add_argument("--min-score", type=float, help="CVSS base score >= N")
    sp.add_argument("--since", help="only detected in this window (vulnerability.detected_at), e.g. 7d")
    sp.add_argument("--where", action="append", help="extra filter, same syntax as alerts --where")
    sp.add_argument("--size", type=int, default=10, help="buckets (summary/top) or rows (list, default 10)")
    sp.add_argument("--fields", default=VULN_FIELDS, help="columns for list")
    sp.add_argument("--index", default=VULN_INDEX)
    sp.add_argument("--no-coverage", action="store_true", help="summary: skip the server API agent cross-check")
    sp.set_defaults(fn=cmd_vulns, agents=None)

    sp = sub.add_parser("monitor", help="Indexer Alerting monitors and Notifications channels",
                        description="Examples:\n"
                        "  monitor channels                       # Notifications channels (destination ids)\n"
                        "  monitor test-channel CHANNEL_ID        # send a test message\n"
                        "  monitor list                           # saved monitors\n"
                        "  monitor check m.json                   # lint + field/mapping/channel checks\n"
                        "  monitor run m.json                     # dry run: triggers + rendered messages, sends nothing\n"
                        "  monitor put m.json [--overwrite]       # check, dry run, save (backs up the old one)\n"
                        "  monitor get NAME|ID -o m.json          # download for editing\n"
                        "  monitor alerts [--monitor NAME|ID] [--state ACTIVE]",
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    sp.add_argument("action", choices=["channels", "test-channel", "list", "check", "run", "put", "get", "alerts"])
    sp.add_argument("target", nargs="?", help="monitor JSON file, monitor id/name, or channel id")
    sp.add_argument("-o", "--output")
    sp.add_argument("--overwrite", action="store_true", help="put: replace the monitor with the same name")
    sp.add_argument("--no-check", action="store_true", help="put: skip check and dry run")
    sp.add_argument("--offline", action="store_true", help="check: skip the indexer (fields, channels)")
    sp.add_argument("--time-field", default="timestamp", help="4.x: timestamp · 5.x: @timestamp")
    sp.add_argument("--monitor", help="alerts: only this monitor (id or name)")
    sp.add_argument("--state", help="alerts: ACTIVE, ACKNOWLEDGED, COMPLETED, ERROR")
    sp.add_argument("--size", type=int, default=50)
    sp.add_argument("--backup-dir", default="wazuh-backups")
    sp.set_defaults(fn=cmd_monitor)

    sp = sub.add_parser("ism", help="Index State Management: retention policies (show / check / apply)",
                        description="Examples:\n"
                        "  ism show                               # policies, index families, sizes, ages, failures\n"
                        "  ism check retention.json               # lint + which existing indices match / would go\n"
                        "  ism apply retention.json --id wazuh-alerts-retention\n"
                        "  ism apply retention.json --overwrite --update-managed --attach-existing [--yes]",
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    sp.add_argument("action", choices=["show", "check", "apply"])
    sp.add_argument("file", nargs="?", help="policy JSON ({\"policy\": {...}} or the policy itself)")
    sp.add_argument("--id", help="policy id (default: policy_id in the file, else the file name)")
    sp.add_argument("--index", default="wazuh-*", help="show: index pattern to inventory (default wazuh-*)")
    sp.add_argument("--offline", action="store_true", help="check: lint only")
    sp.add_argument("--overwrite", action="store_true", help="apply: update an existing policy (backed up first)")
    sp.add_argument("--update-managed", action="store_true",
                    help="apply: move indices already on this policy to the new version (change_policy)")
    sp.add_argument("--attach-existing", action="store_true",
                    help="apply: also attach existing unmanaged indices that match the ism_template")
    sp.add_argument("--yes", action="store_true",
                    help="apply: confirm attaching when that deletes existing indices right away")
    sp.add_argument("--backup-dir", default="wazuh-backups")
    sp.set_defaults(fn=cmd_ism)

    sp = sub.add_parser("ar", help="active response: list / check (lint + impact preview) / run / history",
                        description="Examples:\n"
                        "  ar list                                  # commands, response blocks, white_list\n"
                        "  ar check                                 # lint the live config, preview impact over 7d\n"
                        "  ar check new-ossec.conf --since 30d      # lint a proposed ossec.conf before uploading\n"
                        "  ar run --agent 001 --command firewall-drop --srcip 203.0.113.7\n"
                        "  ar history --since 24h [--srcip IP] [--agent NAME]",
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    sp.add_argument("action", choices=["list", "check", "run", "history"])
    sp.add_argument("file", nargs="?", help="check: an ossec.conf to lint instead of the live one")
    sp.add_argument("--since", default="7d", help="check: impact window; history: time window (default 7d)")
    sp.add_argument("--agent", help="run: agent id; history: agent name")
    sp.add_argument("--command", help="run: command name as in <command><name>")
    sp.add_argument("--srcip", help="run/history: source IP")
    sp.add_argument("--yes", action="store_true", help="run: confirm a permanent block or an internal address")
    sp.add_argument("--size", type=int, default=50)
    sp.set_defaults(fn=cmd_ar)

    sp = sub.add_parser("enrollment", help="agent enrollment: check (re-enrollment risk) / duplicates / log",
                        description="Examples:\n"
                        "  enrollment check                 # per agent: would a lost connection make it enroll as a new agent?\n"
                        "  enrollment duplicates            # agents that look like the same host (same OS hostname)\n"
                        "  enrollment log --since 24h       # authd decisions: accepted, rejected (why), replaced, bursts\n"
                        "  enrollment key-line --agent 005 | ssh HOST 'sudo sh -c \"cat > /var/ossec/etc/client.keys\"'\n"
                        "                                   # restore an agent's original key; refuses to print it on a terminal",
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    sp.add_argument("action", choices=["check", "duplicates", "log", "key-line"])
    sp.add_argument("--agent", help="check: comma-separated agent ids (default: all); key-line: one agent id")
    sp.add_argument("--since", default="24h", help="log: time window (default 24h)")
    sp.add_argument("--burst", type=int, default=3, help="log: requests per minute to call a burst (default 3)")
    sp.add_argument("--limit", type=int, default=2000, help="log: log lines to read (default 2000)")
    sp.add_argument("--events", action="store_true", help="log: include every matched event")
    sp.set_defaults(fn=cmd_enrollment)

    args = p.parse_args()
    wanted = os.environ.get("WAZUH_ENV_FILE")
    if wanted and not ENV_FILE:
        die(f"WAZUH_ENV_FILE points to a file that doesn't exist: {os.path.abspath(wanted)}. Fix the path (a "
            "relative one depends on the current directory) or unset it; no other env file was tried.")
    if args.cmd == "alerts" and args.action == "top" and not args.field:
        p.error("alerts top needs a FIELD, e.g. rule.id")
    if args.cmd == "vulns" and args.action == "top" and not args.field:
        p.error("vulns top needs a FIELD, e.g. agent.name, package.name or vulnerability.id")
    if args.cmd == "dashboard" and args.action == "import" and not args.file:
        p.error("dashboard import needs an NDJSON file")
    try:
        sys.exit(args.fn(args))
    except Unreachable as e:
        die(str(e))


if __name__ == "__main__":
    main()
