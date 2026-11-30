"""Generic API access to the rest of the media stack for the nas-vm ops MCP.

Copied to /opt/ops/server/stack.py and registered from server.py with
    stack.register(mcp, _arr_keys, _change_gate, _log_action, _shape)
Credentials come from ~/.arr.env (mounted read-only, re-read on every call, so `needkey NAME` takes effect
immediately). To add a service, add an entry to SERVICES.
"""
import hashlib
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

SERVICES = {
    "audiomuse": {"base": "http://audiomuse-ai-flask-app:8000/api/", "auth": "bearer", "key": "AUDIOMUSE_API_TOKEN",
                  "hint": "POST analysis/start {} | POST clustering/start {} | GET active_tasks, last_task | scheduled tasks under cron"},
    "navidrome": {"base": "http://navidrome:4533/rest/", "auth": "subsonic", "user": "NAVIDROME_USER", "key": "NAVIDROME_PASS",
                  "hint": "Subsonic API: ping, getScanStatus, startScan, getPlaylists, getUsers, getStarred2, search3"},
    "navidrome_api": {"base": "http://navidrome:4533/api/", "auth": "navidrome_jwt", "user": "NAVIDROME_USER",
                      "key": "NAVIDROME_PASS", "hint": "Native API (admin): user, playlist, song, album, library, plugin"},
    "immich": {"base": "http://immich_server:2283/api/", "auth": "header", "header": "x-api-key", "key": "IMMICH_API_KEY",
               "hint": "server/about, server/statistics, jobs, PUT jobs/<name> {command: start}, admin/users, libraries"},
    "jellystat": {"base": "http://jellystat:3000/", "auth": "header", "header": "x-api-token", "key": "JELLYSTAT_API_KEY",
                  "hint": "api/getLibraries, api/getUsers, api/getHistory, stats/* (several are POST with a JSON body)"},
    "cleanuparr": {"base": "http://cleanuparr:11011/api/", "auth": "header", "header": "X-Api-Key", "key": "CLEANUPARR_API_KEY",
                   "hint": "stats?includeEvents=10&includeStrikes=10; other routes as seen in its UI's network tab"},
    "houndarr": {"base": "http://houndarr:8877/api/", "auth": "header", "header": "X-Api-Key", "key": "HOUNDARR_API_KEY",
                 "read_only": True, "hint": "v1/widget only (per-instance library health); Houndarr settings are UI-only"},
    "trailarr": {"base": "http://trailarr:7889/api/v1/", "auth": "header", "header": "X-API-KEY", "key": "TRAILARR_API_KEY",
                 "hint": "media, settings, tasks (OpenAPI docs at :7889/docs)"},
    "jackett": {"base": "http://jackett:9117/api/v2.0/", "auth": "query", "param": "apikey", "key": "JACKETT_API_KEY",
                "hint": "indexers?configured=true, indexers/all/results?Query=..."},
    "romarr": {"base": "http://gluetun:6868/api/", "auth": "header", "header": "X-Api-Key", "key": "ROMARR_API_KEY",
               "optional_key": True, "hint": "unverified API; use paths seen in its UI"},
    "beets": {"base": "http://beets:8337/", "auth": "none", "read_only": True,
              "hint": "beets web plugin: stats, item/query/<q>, album/query/<q>, item/<id>, album/<id>"},
    "gluetun": {"base": "http://gluetun:8000/v1/", "auth": "none", "read_only": True,
                "hint": "vpn/status, publicip/ip, openvpn/portforwarded (only routes its auth config allows)"},
    "jellyfin": {"base": "http://jellyfin:8096/", "auth": "header", "header": "Authorization", "key": "JELLYFIN_API_KEY",
                 "fmt": 'MediaBrowser Token="{}"', "hint": "for changes, e.g. POST Library/Refresh; use jellyfin_api for reads"},
}

# Subsonic does everything with GET; treat anything that isn't a read as a change.
_SUBSONIC_READ = re.compile(r"^(get|ping|search|stream|download|scrobble)", re.I)


def _http(url, method, headers, data, timeout):
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            if not raw:
                return {"ok": True, "status": r.status}
            try:
                return json.loads(raw)
            except ValueError:
                return {"ok": True, "status": r.status, "content_type": r.headers.get("Content-Type", ""),
                        "text": raw.decode("utf-8", "replace")[:4000]}
    except urllib.error.HTTPError as e:
        return {"ok": False, "status": e.code, "body": e.read().decode("utf-8", "replace")[:2000]}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "detail": str(e)[:500]}


def register(mcp, keys_fn, change_gate, log_action, shape):
    jwt_cache = {}

    def missing(svc, k):
        need = [x for x in (svc.get("user"), svc.get("key")) if x and not k.get(x)]
        if svc["auth"] == "none" or (svc.get("optional_key") and not svc.get("user")):
            return []
        return need

    def call(name, path, method, params, body, form, timeout):
        svc, k = SERVICES[name], keys_fn()
        need = missing(svc, k)
        if need:
            return {"ok": False, "detail": "missing from ~/.arr.env; on nas-vm run: " + "; ".join(f"needkey {n}" for n in need)}
        key, user = k.get(svc.get("key", "")), k.get(svc.get("user", ""))
        params, headers, auth = dict(params or {}), {"Accept": "application/json"}, svc["auth"]
        if auth == "bearer":
            headers["Authorization"] = f"Bearer {key}"
        elif auth == "header" and key:
            headers[svc["header"]] = svc.get("fmt", "{}").format(key)
        elif auth == "query":
            params[svc["param"]] = key
        elif auth == "subsonic":
            salt = secrets.token_hex(6)
            params.update(u=user, s=salt, t=hashlib.md5((key + salt).encode()).hexdigest(), v="1.16.1", c="ops-mcp", f="json")
        elif auth == "navidrome_jwt":
            if not jwt_cache.get("t") or time.time() - jwt_cache.get("at", 0) > 3000:
                r = _http("http://navidrome:4533/auth/login", "POST", {"Content-Type": "application/json"},
                          json.dumps({"username": user, "password": key}).encode(), timeout)
                if not (isinstance(r, dict) and r.get("token")):
                    return {"ok": False, "detail": "Navidrome login failed (check NAVIDROME_USER/NAVIDROME_PASS)",
                            "status": r.get("status") if isinstance(r, dict) else None}
                jwt_cache.update(t=r["token"], at=time.time())
            headers["x-nd-authorization"] = f"Bearer {jwt_cache['t']}"
        url = svc["base"] + path.lstrip("/") + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form, doseq=True).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        res = _http(url, method, headers, data, timeout)
        if auth == "navidrome_jwt" and isinstance(res, dict) and res.get("status") == 401:
            jwt_cache.clear()
        return res

    @mcp.tool()
    def stack_services() -> list[dict]:
        """Services reachable through stack_api: base URL, auth type, whether credentials are set (and the exact
        `needkey` command if not), read-only flag, and useful API paths."""
        k = keys_fn()
        out = []
        for n, s in SERVICES.items():
            need = missing(s, k)
            cred = "n/a" if s["auth"] == "none" else ("MISSING: " + "; ".join(f"needkey {x}" for x in need) if need else "set")
            out.append({"service": n, "base": s["base"], "auth": s["auth"], "credentials": cred,
                        "read_only": s.get("read_only", False), "hint": s.get("hint", "")})
        return out

    @mcp.tool()
    def stack_api(service: str, path: str, method: str = "GET", params: dict | None = None,
                  body: dict | list | None = None, form: dict | None = None, reason: str = "",
                  keys: list[str] | None = None, timeout: int = 120) -> object:
        """Call any other app in the stack (see stack_services): audiomuse, navidrome (Subsonic), navidrome_api
        (native), immich, jellystat, cleanuparr, houndarr (widget only), trailarr, jackett, romarr, beets (read-only),
        gluetun (read-only), jellyfin (changes). path is relative to the service's base URL. Reads are always allowed.
        Changes (non-GET, or Subsonic calls that aren't get*/ping/search*) are logged, need a reason and must fit POLICY.
        Credentials are added on the server from ~/.arr.env and never pass through the chat; responses are redacted."""
        method = method.upper()
        svc = SERVICES.get(service)
        if not svc:
            return {"ok": False, "detail": f"unknown service; one of {sorted(SERVICES)}"}
        endpoint = path.lstrip("/").split("?")[0].removesuffix(".view")
        is_change = method != "GET" or (svc["auth"] == "subsonic" and not _SUBSONIC_READ.match(endpoint))
        if is_change and svc.get("read_only"):
            return {"ok": False, "detail": f"{service} is read-only through this tool"}
        gate = change_gate("POST" if is_change else "GET", reason)
        if gate:
            return gate
        res = call(service, path, method, params, body, form, max(5, min(int(timeout), 600)))
        if is_change:
            log_action({"action": "stack_api", "target": f"{service} {method} {endpoint}", "reason": reason,
                        "result": "error" if isinstance(res, dict) and res.get("ok") is False else "ok"})
        return shape(res, keys)
