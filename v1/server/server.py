"""nas-vm ops MCP server.

Read-only visibility into nas-vm (containers, logs, host health) plus a small,
allowlisted set of actions. Sits behind Cloudflare Access; every HTTP request
must carry a valid Cf-Access-Jwt-Assertion unless REQUIRE_ACCESS_JWT=0.
"""
import datetime as dt
import urllib.error
import urllib.parse
import urllib.request
import json
import os
import re
from pathlib import Path

import docker
import jwt
import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

STATE = Path(os.environ.get("STATE_DIR", "/state"))
LOGS = Path(os.environ.get("LOGS_DIR", "/hostlogs"))
ACTIONS_LOG = Path(os.environ.get("ACTIONS_LOG", "/actions/actions.jsonl"))
ACTIONS_ENABLED = os.environ.get("ACTIONS_ENABLED", "0") == "1"
RESTART_ALLOWLIST = {s.strip() for s in os.environ.get("RESTART_ALLOWLIST", "").split(",") if s.strip()}
TEAM = os.environ.get("CF_ACCESS_TEAM", "")  # e.g. "spotty" for spotty.cloudflareaccess.com
AUD = os.environ.get("CF_ACCESS_AUD", "")
REQUIRE_JWT = os.environ.get("REQUIRE_ACCESS_JWT", "1") == "1"

SECRET_RE = re.compile(r"(?i)(api[_-]?key|apikey|token|password|passwd|psw|pwd|secret|authorization)([\"'=:\s]+)([^\s\"'&,]+)")

_dkr = None


def dkr() -> docker.DockerClient:
    global _dkr
    if _dkr is None:
        _dkr = docker.DockerClient(base_url=os.environ.get("DOCKER_HOST", "tcp://socket-proxy:2375"), timeout=20)
    return _dkr

mcp = FastMCP(
    "nas-vm-ops",
    instructions=(
        "Ops tools for Dylan's nas-vm (Debian 13 VM, Docker media stack in /opt/media-stack, "
        "mergerfs pool at /srv/mergerfs/pool). Prefer read-only tools. Actions are allowlisted "
        "and may be disabled (report-only mode); never retry a refused action."
    ),
    host="0.0.0.0",
    port=8765,
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


def _redact(text: str) -> str:
    return SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)


_SECRET_KEY_RE = re.compile(r"(?i)(api[_-]?key|apikey|token|password|passwd|psw|pwd|secret|authorization)")


def _redact_obj(o):
    """JSON-safe redaction: blank values of secret-looking keys, regex-redact other strings."""
    if isinstance(o, dict):
        return {k: ("[REDACTED]" if o[k] not in (None, "") and _SECRET_KEY_RE.search(str(k)) else _redact_obj(o[k]))
                for k in o}
    if isinstance(o, list):
        return [_redact_obj(v) for v in o]
    if isinstance(o, str):
        return _redact(o)
    return o


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------- read-only
@mcp.tool()
def containers_status() -> list[dict]:
    """All containers on nas-vm: state, health, restart count, uptime, image, compose project."""
    out = []
    for c in dkr().containers.list(all=True):
        a = c.attrs  # list() returns full inspect data in docker-py >= 7
        st = a.get("State", {})
        out.append({
            "name": c.name,
            "project": a.get("Config", {}).get("Labels", {}).get("com.docker.compose.project"),
            "image": a.get("Config", {}).get("Image"),
            "state": st.get("Status"),
            "health": (st.get("Health") or {}).get("Status"),
            "exit_code": st.get("ExitCode"),
            "oom_killed": st.get("OOMKilled"),
            "restart_count": a.get("RestartCount"),
            "started_at": st.get("StartedAt"),
            "finished_at": st.get("FinishedAt"),
        })
    return sorted(out, key=lambda x: (x["project"] or "", x["name"]))


@mcp.tool()
def container_logs(name: str, since_hours: float = 24, tail: int = 200, grep: str | None = None) -> str:
    """Recent logs for one container (secrets redacted). tail max 1000; grep is a case-insensitive regex filter."""
    tail = max(1, min(int(tail), 1000))
    r = host_action("docker_logs", "read container logs",
                    {"name": name, "since_hours": max(0.1, min(float(since_hours), 168)), "tail": 5000 if grep else tail}, 60)
    lines = (r.get("output") or "").splitlines()
    if grep:
        rx = re.compile(grep, re.I)
        lines = [l for l in lines if rx.search(l)]
    lines = lines[-tail:]
    return _redact("\n".join(lines)) or f"(no log lines in window) {'' if r.get('ok') else r}"


@mcp.tool()
def host_health() -> dict:
    """Host snapshot from the root collector (every 15 min): uptime, load, memory, disks/pool, SMART,
    failed systemd units, journal errors, pending updates, reboot-required, tailscale, crontab."""
    p = STATE / "host.json"
    if not p.exists():
        return {"error": "collector has not run yet (/opt/ops/state/host.json missing)"}
    data = json.loads(p.read_text())
    age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(data["collected_at"])).total_seconds()
    data["snapshot_age_minutes"] = round(age / 60, 1)
    if age > 3600:
        data["warning"] = "snapshot is stale - collector cron may be broken"
    return data


@mcp.tool()
def list_job_logs() -> list[dict]:
    """Log files from Dylan's cron jobs (~/logs on nas-vm) with size and last-modified time."""
    out = []
    for f in sorted(LOGS.glob("*.log")):
        s = f.stat()
        out.append({"file": f.name, "bytes": s.st_size,
                    "modified": dt.datetime.fromtimestamp(s.st_mtime, dt.timezone.utc).isoformat(timespec="seconds")})
    return out


@mcp.tool()
def job_log(file: str, tail: int = 200) -> str:
    """Tail one cron job log from ~/logs (e.g. nightly-media.log). Secrets redacted."""
    f = (LOGS / file).resolve()
    if f.parent != LOGS.resolve() or not f.name.endswith(".log") or not f.exists():
        return "unknown log file; call list_job_logs"
    tail = max(1, min(int(tail), 2000))
    with f.open("rb") as fh:
        fh.seek(0, 2)
        size = fh.tell()
        fh.seek(max(0, size - 400_000))
        lines = fh.read().decode("utf-8", "replace").splitlines()[-tail:]
    return _redact("\n".join(lines))


@mcp.tool()
def action_history(limit: int = 50) -> list[dict]:
    """Recent actions taken or refused through this server."""
    if not ACTIONS_LOG.exists():
        return []
    lines = ACTIONS_LOG.read_text().splitlines()[-max(1, min(limit, 500)):]
    return [json.loads(l) for l in lines if l.strip()]


@mcp.tool()
def ops_policy() -> dict:
    """What this server is allowed to do right now, plus Dylan's ops POLICY (tiers, thresholds, known noise). Read first every run."""
    pol = Path("/policy/POLICY.md")
    return {"actions_enabled": ACTIONS_ENABLED, "restart_allowlist": sorted(RESTART_ALLOWLIST),
            "host_actions": HOST_ACTION_HELP, "policy": pol.read_text() if pol.exists() else "(missing)"}


# ---------------------------------------------------------------- actions
def _log_action(entry: dict) -> None:
    ACTIONS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with ACTIONS_LOG.open("a") as fh:
        fh.write(json.dumps({"at": _now(), **entry}) + "\n")


@mcp.tool()
def restart_container(name: str, reason: str) -> dict:
    """Restart one allowlisted container. Requires a reason. Refused in report-only mode."""
    entry = {"action": "restart_container", "target": name, "reason": reason}
    if not ACTIONS_ENABLED:
        _log_action({**entry, "result": "refused: report-only mode"})
        return {"ok": False, "detail": "report-only mode: actions disabled. Recommend it in the report instead."}
    if name not in RESTART_ALLOWLIST:
        _log_action({**entry, "result": "refused: not allowlisted"})
        return {"ok": False, "detail": f"{name} is not in the restart allowlist; ask Dylan."}
    try:
        dkr().containers.get(name).restart(timeout=30)
        c = dkr().containers.get(name)
        _log_action({**entry, "result": f"ok, now {c.status}"})
        return {"ok": True, "state": c.status}
    except Exception as e:  # noqa: BLE001
        _log_action({**entry, "result": f"error: {e}"})
        return {"ok": False, "detail": str(e)}



# ---------------------------------------------------------------- arr apps
ARR = {
    "sonarr": ("http://gluetun:8989", "v3", "SONARR_API_KEY"),
    "radarr": ("http://gluetun:7878", "v3", "RADARR_API_KEY"),
    "lidarr": ("http://gluetun:8686", "v1", "LIDARR_API_KEY"),
    "prowlarr": ("http://gluetun:9696", "v1", "PROWLARR_API_KEY"),
}


def _arr_keys() -> dict:
    keys = {}
    f = Path("/secrets/arr.env")
    if f.exists():
        for line in f.read_text().splitlines():
            line = line.strip().removeprefix("export ").strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                keys[k.strip()] = (__import__("shlex").split(v.strip(), comments=True) or [""])[0]  # parse like bash
    return keys


def _arr(app: str, method: str, path: str, **params):
    import urllib.parse
    import urllib.request
    if app not in ARR:
        raise ValueError(f"unknown app {app}; one of {sorted(ARR)}")
    base, ver, keyname = ARR[app]
    key = _arr_keys().get(keyname)
    if not key:
        raise ValueError(f"{keyname} missing from ~/.arr.env")
    url = f"{base}/api/{ver}/{path}"
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, method=method, headers={"X-Api-Key": key})
    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read()
        return json.loads(body) if body else None


@mcp.tool()
def arr_health(app: str) -> list[dict]:
    """Health warnings/errors from sonarr, radarr, lidarr or prowlarr (System > Status)."""
    return [{"type": h.get("type"), "source": h.get("source"), "message": h.get("message")}
            for h in _arr(app, "GET", "health")]


@mcp.tool()
def arr_queue(app: str) -> list[dict]:
    """Download queue for sonarr/radarr/lidarr with status, tracked state and error messages."""
    data = _arr(app, "GET", "queue", pageSize=200, includeUnknownSeriesItems="true")
    out = []
    for q in data.get("records", []):
        msgs = [m for s in q.get("statusMessages") or [] for m in (s.get("messages") or [])]
        out.append({
            "id": q.get("id"), "title": q.get("title"), "status": q.get("status"),
            "tracked_status": q.get("trackedDownloadStatus"), "tracked_state": q.get("trackedDownloadState"),
            "size_gb": round((q.get("size") or 0) / 1e9, 2), "left_gb": round((q.get("sizeleft") or 0) / 1e9, 2),
            "added": q.get("added"), "error": q.get("errorMessage"), "messages": msgs[:5],
        })
    return out


@mcp.tool()
def arr_queue_remove(app: str, queue_id: int, reason: str, blocklist: bool = True) -> dict:
    """Remove a stuck/failed queue item from sonarr/radarr/lidarr, also deleting it from qBittorrent,
    and (default) blocklist the release so it is not grabbed again. Auto-allowed in auto mode."""
    entry = {"action": "arr_queue_remove", "target": f"{app}:{queue_id}", "reason": reason}
    if not ACTIONS_ENABLED:
        _log_action({**entry, "result": "refused: report-only mode"})
        return {"ok": False, "detail": "report-only mode"}
    try:
        _arr(app, "DELETE", f"queue/{int(queue_id)}", removeFromClient="true",
             blocklist="true" if blocklist else "false", skipRedownload="false")
        _log_action({**entry, "result": "ok"})
        return {"ok": True}
    except Exception as e:  # noqa: BLE001
        _log_action({**entry, "result": f"error: {e}"})
        return {"ok": False, "detail": str(e)}



# ---------------------------------------------------------------- read-only host filesystem (/ mounted ro at /host, as uid 1000)
HOST = "/host"
DENY = re.compile(r"(^/(proc|sys|dev|run|var/lib/docker)(/|$))|(/\.ssh(/|$))|(/\.gnupg(/|$))|(/(shadow|gshadow)$)|(\.env$)|(\.arr\.env$)|(\.(key|pem)$)")


def _hpath(path: str) -> str:
    norm = os.path.normpath("/" + path.lstrip("/"))
    if DENY.search(norm):
        raise ValueError(f"path not allowed: {norm}")
    return HOST + norm


@mcp.tool()
def read_file(path: str, tail_lines: int | None = None, grep: str | None = None) -> str:
    """Read a host file read-only (as spottyconnection's permissions; secrets redacted). Use for compose files,
    scripts in ~/bin, app configs/logs in /opt/*/appdata, systemd units, cron files. tail_lines/grep to narrow."""
    hp = _hpath(path)
    with open(hp, "rb") as fh:
        fh.seek(0, 2); size = fh.tell(); fh.seek(max(0, size - 2_000_000))
        text = fh.read().decode("utf-8", "replace")
    lines = text.splitlines()
    if grep:
        rx = re.compile(grep, re.I); lines = [l for l in lines if rx.search(l)]
    if tail_lines:
        lines = lines[-int(tail_lines):]
    out = "\n".join(lines)
    if len(out) > 60000:
        out = f"[truncated to last 60000 chars of {len(out)}]\n" + out[-60000:]
    return _redact(out)


@mcp.tool()
def list_dir(path: str) -> list[dict]:
    """List a host directory read-only: name, type, size, modified."""
    hp = _hpath(path); out = []
    for e in sorted(os.scandir(hp), key=lambda e: e.name)[:1000]:
        try:
            st = e.stat(follow_symlinks=False)
            out.append({"name": e.name, "type": "dir" if e.is_dir(follow_symlinks=False) else "link" if e.is_symlink() else "file",
                        "size": st.st_size, "modified": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat(timespec="seconds")})
        except OSError as ex:
            out.append({"name": e.name, "error": str(ex)})
    return out


@mcp.tool()
def disk_usage(path: str, depth: int = 1) -> list[dict]:
    """du (MB) of a host directory's children, largest first. Unreadable dirs are skipped (non-root)."""
    import subprocess
    hp = _hpath(path)
    p = subprocess.run(["du", "-x", "-m", f"--max-depth={max(0, min(depth, 3))}", hp], capture_output=True, text=True, timeout=600)
    rows = []
    for l in p.stdout.splitlines():
        mb, _, pth = l.partition("\t")
        rows.append({"mb": int(mb), "path": pth.removeprefix(HOST) or "/"})
    return sorted(rows, key=lambda r: -r["mb"])[:60]


# ---------------------------------------------------------------- docker detail
@mcp.tool()
def container_inspect(name: str) -> dict:
    """Mounts, networks, ports, restart policy, healthcheck, mem limit, env var NAMES (no values), compose info."""
    a = dkr().containers.get(name).attrs
    hc, cfg = a["HostConfig"], a["Config"]
    lab = cfg.get("Labels") or {}
    return {
        "image": cfg.get("Image"), "compose_dir": lab.get("com.docker.compose.project.working_dir"),
        "service": lab.get("com.docker.compose.service"),
        "mounts": [{"src": m.get("Source"), "dst": m.get("Destination"), "rw": m.get("RW")} for m in a.get("Mounts", [])],
        "networks": list((a.get("NetworkSettings") or {}).get("Networks", {}).keys()), "network_mode": hc.get("NetworkMode"),
        "ports": hc.get("PortBindings"), "restart": (hc.get("RestartPolicy") or {}).get("Name"),
        "mem_limit_mb": round((hc.get("Memory") or 0) / 2**20), "healthcheck": bool(cfg.get("Healthcheck")),
        "env_names": sorted({e.split("=", 1)[0] for e in cfg.get("Env") or []}),
    }


@mcp.tool()
def images() -> list[dict]:
    """All Docker images with size and which containers use them."""
    used = {}
    for c in dkr().containers.list(all=True):
        used.setdefault(c.attrs["Image"], []).append(c.name)
    return sorted([{"tags": i.tags, "id": i.short_id, "size_mb": round(i.attrs["Size"] / 1e6), "created": i.attrs["Created"][:10],
                    "used_by": used.get(i.id, [])} for i in dkr().images.list(all=False)], key=lambda r: -r["size_mb"])


# ---------------------------------------------------------------- generic arr API
@mcp.tool()
def arr_api(app: str, path: str, method: str = "GET", params: dict | None = None, body: dict | list | None = None,
            reason: str = "", keys: list[str] | None = None) -> object:
    """Call the sonarr/radarr/lidarr/prowlarr API (path after /api/vN/, e.g. 'history', 'indexer', 'indexerstatus',
    'applications', 'command'). GET is read-only and always allowed; POST/PUT/DELETE are changes: logged, need a reason
    and must fit POLICY tiers."""
    import urllib.parse, urllib.request
    method = method.upper()
    if method != "GET":
        if not ACTIONS_ENABLED:
            return {"ok": False, "detail": "report-only mode"}
        if not reason:
            return {"ok": False, "detail": "reason required for changes"}
    base, ver, keyname = ARR[app]
    key = _arr_keys().get(keyname)
    url = f"{base}/api/{ver}/{path.lstrip('/')}" + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"X-Api-Key": key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read(); res = json.loads(raw) if raw else {"ok": True, "status": r.status}
    except urllib.error.HTTPError as e:
        res = {"ok": False, "status": e.code, "body": e.read().decode("utf-8", "replace")[:2000]}
    if method != "GET":
        _log_action({"action": "arr_api", "target": f"{app} {method} {path}", "reason": reason,
                     "result": "error" if isinstance(res, dict) and res.get("ok") is False else "ok"})
    if keys:
        pick = lambda o: {k: o.get(k) for k in keys} if isinstance(o, dict) else o
        res = [pick(o) for o in res] if isinstance(res, list) else pick(res)
    txt = json.dumps(res)
    return _redact_obj(json.loads(txt)) if len(txt) < 40000 else {"truncated": True, "hint": "use keys=[...] to select fields",
                                                              "head": _redact(txt[:40000])}


@mcp.tool()
def arr_set_fields(app: str, resource: str, id: int, changes: dict, reason: str) -> dict:
    """Change settings on one arr object without handling its full JSON: GETs <resource>/<id>, sets each key in
    `changes` (top-level key, or an entry of its "fields" list by name, e.g. "seedCriteria.seedRatio"), PUTs it back.
    Example: arr_set_fields("prowlarr", "indexer", 9, {"torrentBaseSettings.seedRatio": 1.0}, "...")."""
    if not ACTIONS_ENABLED:
        return {"ok": False, "detail": "report-only mode"}
    obj = _arr(app, "GET", f"{resource}/{int(id)}")
    applied, missing = {}, []
    for k, v in changes.items():
        f = next((f for f in obj.get("fields", []) if f.get("name") == k), None)
        if f is not None:
            applied[k] = [f.get("value"), v]; f["value"] = v
        elif k in obj:
            applied[k] = [obj[k], v]; obj[k] = v
        else:
            missing.append(k)
    if missing:
        names = [f.get("name") for f in obj.get("fields", [])]
        return {"ok": False, "detail": f"unknown keys {missing}", "available_fields": names}
    import urllib.request
    base, ver, keyname = ARR[app]
    req = urllib.request.Request(f"{base}/api/{ver}/{resource}/{int(id)}", data=json.dumps(obj).encode(), method="PUT",
                                 headers={"X-Api-Key": _arr_keys()[keyname], "Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=60).read()
        ok = True
    except urllib.error.HTTPError as e:
        ok, applied = False, {"error": e.code, "body": e.read().decode("utf-8", "replace")[:1500]}
    _log_action({"action": "arr_set_fields", "target": f"{app} {resource}/{id}", "reason": reason,
                 "result": f"{'ok' if ok else 'error'} {json.dumps(applied)[:300]}"})
    return {"ok": ok, "changed": applied}


# ---------------------------------------------------------------- qBittorrent
_qsid = None


def _qbit(path: str, data: dict | None = None):
    import urllib.parse, urllib.request
    global _qsid
    base = "http://gluetun:8080/api/v2/"
    def call():
        enc = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(base + path, data=enc, headers={"Cookie": _qsid} if _qsid else {})
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read(); return json.loads(raw) if raw[:1] in (b"[", b"{") else raw.decode()
    try:
        return call()
    except urllib.error.HTTPError as e:
        if e.code not in (401, 403):
            raise
    k = _arr_keys()
    if not k.get("QBIT_USER"):
        raise ValueError("QBIT_USER/QBIT_PASS missing from ~/.arr.env")
    req = urllib.request.Request(base + "auth/login", data=urllib.parse.urlencode(
        {"username": k["QBIT_USER"], "password": k.get("QBIT_PASS", "")}).encode(), headers={"Referer": "http://gluetun:8080"})
    with urllib.request.urlopen(req, timeout=30) as r:
        _qsid = (r.headers.get("Set-Cookie") or "").split(";")[0]  # e.g. QBT_SID_8080=... (qBit 5.1+) or SID=...
    return call()


@mcp.tool()
def qbit_torrents(filter: str = "all", category: str | None = None, search: str | None = None) -> list[dict]:
    """qBittorrent torrents (filter: all/downloading/stalled/errored/completed/paused...). search = name regex."""
    params = {"filter": filter, **({"category": category} if category is not None else {})}
    import urllib.parse
    rows = _qbit("torrents/info?" + urllib.parse.urlencode(params))
    if search:
        rx = re.compile(search, re.I); rows = [t for t in rows if rx.search(t["name"])]
    return [{"hash": t["hash"], "name": t["name"], "category": t["category"], "tags": t.get("tags"), "state": t["state"],
             "progress": round(t["progress"], 3), "size_gb": round(t["size"] / 1e9, 2), "ratio": round(t["ratio"], 2),
             "added": dt.datetime.fromtimestamp(t["added_on"], dt.timezone.utc).isoformat(timespec="minutes"),
             "save_path": t["save_path"], "tracker": (t.get("tracker") or "").split("/")[2] if t.get("tracker") else None}
            for t in rows][:300]


@mcp.tool()
def qbit_delete(hashes: list[str], delete_files: bool, reason: str) -> dict:
    """Delete torrents from qBittorrent (optionally their files). Change: logged, must fit POLICY."""
    if not ACTIONS_ENABLED:
        return {"ok": False, "detail": "report-only mode"}
    _qbit("torrents/delete", {"hashes": "|".join(hashes), "deleteFiles": "true" if delete_files else "false"})
    _log_action({"action": "qbit_delete", "target": ",".join(h[:8] for h in hashes), "reason": reason,
                 "result": f"ok delete_files={delete_files}"})
    return {"ok": True}


# ---------------------------------------------------------------- Jellyfin
@mcp.tool()
def jellyfin_sessions() -> list[dict]:
    """Who is streaming from Jellyfin right now (check before restarting Jellyfin)."""
    import urllib.request
    key = _arr_keys().get("JELLYFIN_API_KEY")
    if not key:
        return [{"error": "JELLYFIN_API_KEY missing from ~/.arr.env"}]
    req = urllib.request.Request("http://jellyfin:8096/Sessions?activeWithinSeconds=900", headers={"X-Emby-Token": key})
    with urllib.request.urlopen(req, timeout=20) as r:
        ss = json.loads(r.read())
    return [{"user": s.get("UserName"), "client": s.get("Client"), "device": s.get("DeviceName"),
             "playing": (s.get("NowPlayingItem") or {}).get("Name"), "paused": (s.get("PlayState") or {}).get("IsPaused")}
            for s in ss if s.get("NowPlayingItem")]


# ---------------------------------------------------------------- Jellyfin / Seerr (read-only) + media audit
def _get_json(url: str, headers: dict, timeout: int = 120):
    import urllib.request
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


def _jf(path: str, params: dict | None = None):
    import urllib.parse
    k = _arr_keys().get("JELLYFIN_API_KEY")
    if not k:
        raise ValueError("JELLYFIN_API_KEY missing from ~/.arr.env")
    url = "http://jellyfin:8096/" + path.lstrip("/") + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    return _get_json(url, {"Authorization": f'MediaBrowser Token="{k}"'})


def _seerr(path: str, params: dict | None = None):
    import urllib.parse
    k = _arr_keys().get("SEERR_API_KEY")
    if not k:
        raise ValueError("SEERR_API_KEY missing from ~/.arr.env (run: needkey SEERR_API_KEY)")
    url = "http://seerr:5055/api/v1/" + path.lstrip("/") + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    return _get_json(url, {"X-Api-Key": k})


def _shape(res, keys):
    if keys:
        pick = lambda o: {k: o.get(k) for k in keys} if isinstance(o, dict) else o
        if isinstance(res, dict) and isinstance(res.get("Items"), list):
            res = {**res, "Items": [pick(o) for o in res["Items"]]}
        elif isinstance(res, dict) and isinstance(res.get("results"), list):
            res = {**res, "results": [pick(o) for o in res["results"]]}
        else:
            res = [pick(o) for o in res] if isinstance(res, list) else pick(res)
    res = _redact_obj(json.loads(json.dumps(res, default=str)))
    txt = json.dumps(res)
    if len(txt) < 40000:
        return res
    return {"truncated": True, "hint": "narrow with params (Limit/take) or keys=[...]", "head": txt[:40000]}


def _http_err(e):
    return {"ok": False, "status": getattr(e, "code", None), "detail": str(e)[:500]}


@mcp.tool()
def jellyfin_api(path: str, params: dict | None = None, keys: list[str] | None = None) -> object:
    """Read-only GET on the Jellyfin API, e.g. 'Users', 'Items' with params {userId, Recursive, IncludeItemTypes,
    Fields, EnableUserData, Limit}, 'Playlists/<id>/Items'. keys=[...] trims each item to those fields."""
    try:
        return _shape(_jf(path, params), keys)
    except Exception as e:  # noqa: BLE001
        return _http_err(e)


@mcp.tool()
def seerr_api(path: str, params: dict | None = None, keys: list[str] | None = None) -> object:
    """Read-only GET on the Seerr API (path after /api/v1/), e.g. 'request' with {take, skip, filter}, 'user', 'media'."""
    try:
        return _shape(_seerr(path, params), keys)
    except Exception as e:  # noqa: BLE001
        return _http_err(e)


_KEEP = {
    "marvel": r"avengers|iron man|\bthor\b|captain america|captain marvel|hulk|spider-?man|spider-verse|spider-noir|"
              r"black panther|doctor strange|ant-man|guardians of the galaxy|shang-chi|eternals|black widow|"
              r"the marvels|thunderbolts|fantastic (four|4)|x-?men|^x2$|wolverine|^logan$|deadpool|venom|morbius|"
              r"kraven|^blade|ghost rider|daredevil|punisher|defenders|luke cage|iron fist|jessica jones|"
              r"new mutants|dark phoenix|moon knight|^loki$|wandavision|falcon and the winter soldier|"
              r"^echo$|^what if|visionquest|secret invasion|agatha|ironheart|marvel",
    "star wars": r"star wars|rogue one|mandalorian|^andor$|ahsoka|obi-wan|boba fett",
    "harry potter": r"harry potter|fantastic beasts",
}


@mcp.tool()
def media_audit(never_days: int = 90, once_days: int = 120, recent_days: int = 60, low_rating: float = 5.5,
                protect_marvel: bool = True, extra_protect_regex: str | None = None, limit: int = 150) -> dict:
    """READ-ONLY cleanup analysis of movies/TV. Joins Jellyfin per-user plays, favorites and playlists, Seerr requests
    and Radarr/Sonarr sizes/ratings/tags. Candidate = never played & added >= never_days ago, OR rating < low_rating,
    OR played once >= once_days ago, OR partial TV (missing monitored episodes); rating/once/partial only if nobody
    played it in recent_days. Protected = Marvel (if protect_marvel)/Star Wars/Harry Potter titles, extra_protect_regex,
    arr tag 'keep', any favorite, any playlist, any Seerr request, any play in recent_days. Changes nothing; full
    result also saved to /opt/ops/actions/media-audit.json."""
    now = dt.datetime.now(dt.timezone.utc)
    ts = lambda s: dt.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc) if s else None
    age = lambda t: (now - t).days if t else None
    keep = {n: re.compile(rx, re.I) for n, rx in _KEEP.items() if protect_marvel or n != "marvel"}
    if extra_protect_regex:
        keep["custom"] = re.compile(extra_protect_regex, re.I)
    blank = lambda: {"users": set(), "plays": 0, "last": None, "fav": set(), "playlist": set()}
    eng, series_ids, users, warnings = {}, {}, [], []

    def key_for(it):
        t = it.get("Type")
        if t == "Movie":
            tm = (it.get("ProviderIds") or {}).get("Tmdb")
            return ("movie", str(tm)) if tm else None
        if t == "Series":
            series_ids[it["Id"]] = it.get("ProviderIds") or {}
            return ("series", it["Id"])
        if t in ("Episode", "Season") and it.get("SeriesId"):
            return ("series", it["SeriesId"])
        return None

    def bump(k, user, ud=None, playlist=False):
        e = eng.setdefault(k, blank())
        if ud:
            if ud.get("Played") or (ud.get("PlayCount") or 0) > 0 or (ud.get("PlaybackPositionTicks") or 0) > 0:
                e["users"].add(user)
                e["plays"] += max(ud.get("PlayCount") or 0, 1)
                t = ts(ud.get("LastPlayedDate"))
                if t and (not e["last"] or t > e["last"]):
                    e["last"] = t
            if ud.get("IsFavorite"):
                e["fav"].add(user)
        if playlist:
            e["playlist"].add(user)

    for u in _jf("Users"):
        users.append(u["Name"])
        for it in _jf("Items", {"userId": u["Id"], "Recursive": "true", "IncludeItemTypes": "Movie,Series,Episode",
                                "Fields": "ProviderIds", "EnableUserData": "true"}).get("Items", []):
            k = key_for(it)
            if k:
                bump(k, u["Name"], ud=it.get("UserData") or {})
        try:
            for p in _jf("Items", {"userId": u["Id"], "Recursive": "true", "IncludeItemTypes": "Playlist"}).get("Items", []):
                for it in (_jf(f"Playlists/{p['Id']}/Items", {"userId": u["Id"], "Fields": "ProviderIds"}) or {}).get("Items", []):
                    k = key_for(it)
                    if k:
                        bump(k, u["Name"], playlist=True)
        except Exception as ex:  # noqa: BLE001
            warnings.append(f"playlists for {u['Name']}: {ex}")

    series_eng = {}
    for (kind, sid), e in list(eng.items()):
        if kind == "series":
            for idk, v in series_ids.get(sid, {}).items():
                if idk in ("Tvdb", "Tmdb", "Imdb") and v:
                    series_eng[(idk, str(v))] = e

    reqs, seerr_ok = {}, False
    try:
        for r in _seerr("request", {"take": 1000, "skip": 0, "filter": "all"}).get("results", []):
            m, who = r.get("media") or {}, (r.get("requestedBy") or {}).get("displayName", "?")
            if m.get("tmdbId"):
                reqs.setdefault((r.get("type"), "tmdb", str(m["tmdbId"])), set()).add(who)
            if m.get("tvdbId"):
                reqs.setdefault(("tv", "tvdb", str(m["tvdbId"])), set()).add(who)
        seerr_ok = True
    except Exception as ex:  # noqa: BLE001
        warnings.append(f"Seerr requests NOT checked: {ex}")

    def evaluate(kind, title, year, size, added, rating, tags, e, req, partial=None):
        e = e or blank()
        added_d, last_d = age(ts(added)), age(e["last"])
        prot = [f"franchise:{n}" for n, rx in keep.items() if rx.search(title)]
        if "keep" in tags:
            prot.append("tag:keep")
        if e["fav"]:
            prot.append("favorite:" + ",".join(sorted(e["fav"])))
        if e["playlist"]:
            prot.append("playlist:" + ",".join(sorted(e["playlist"])))
        if req:
            prot.append("seerr:" + ",".join(sorted(req)))
        if last_d is not None and last_d < recent_days:
            prot.append(f"played {last_d}d ago")
        quiet = last_d is None or last_d >= recent_days
        why = []
        if not e["users"] and added_d is not None and added_d >= never_days:
            why.append(f"never played, added {added_d}d ago")
        if rating and rating < low_rating and quiet:
            why.append(f"low rating {rating}")
        if e["plays"] == 1 and last_d is not None and last_d >= once_days:
            why.append(f"played once, {last_d}d ago")
        if partial and quiet:
            why.append(partial)
        return {"kind": kind, "title": f"{title} ({year})", "gb": round(size / 1e9, 2), "added_days": added_d,
                "rating": rating, "viewers": sorted(e["users"]), "plays": e["plays"], "last_played_days": last_d,
                "why": why, "protected": prot}

    rows, unmatched = [], []
    tags_r = {t["id"]: t["label"].lower() for t in _arr("radarr", "GET", "tag")}
    for m in _arr("radarr", "GET", "movie"):
        if not m.get("sizeOnDisk"):
            continue
        rt = m.get("ratings") or {}
        rating = (rt.get("imdb") or {}).get("value") or (rt.get("tmdb") or {}).get("value")
        tmdb = str(m.get("tmdbId"))
        if ("movie", tmdb) not in eng:
            unmatched.append(m["title"])
        rows.append(evaluate("movie", m["title"], m.get("year"), m["sizeOnDisk"], m.get("added"), rating,
                             [tags_r.get(t, "") for t in m.get("tags", [])], eng.get(("movie", tmdb)),
                             reqs.get(("movie", "tmdb", tmdb))))
    tags_s = {t["id"]: t["label"].lower() for t in _arr("sonarr", "GET", "tag")}
    for s in _arr("sonarr", "GET", "series"):
        st = s.get("statistics") or {}
        if not st.get("sizeOnDisk"):
            continue
        e = next((series_eng[(k, str(v))] for k, v in (("Tvdb", s.get("tvdbId")), ("Tmdb", s.get("tmdbId")),
                                                       ("Imdb", s.get("imdbId"))) if v and (k, str(v)) in series_eng), None)
        if e is None:
            unmatched.append(s["title"])
        req = reqs.get(("tv", "tvdb", str(s.get("tvdbId")))) or reqs.get(("tv", "tmdb", str(s.get("tmdbId"))))
        have, want = st.get("episodeFileCount", 0), st.get("episodeCount", 0)
        partial = f"partial {have}/{want} eps" if want and have < want else None
        rows.append(evaluate("tv", s["title"], s.get("year"), st["sizeOnDisk"], s.get("added"),
                             (s.get("ratings") or {}).get("value"), [tags_s.get(t, "") for t in s.get("tags", [])],
                             e, req, partial))

    cand = sorted([r for r in rows if r["why"] and not r["protected"]], key=lambda r: -r["gb"])
    held = sorted([r for r in rows if r["why"] and r["protected"]], key=lambda r: -r["gb"])
    gb = lambda rs: round(sum(r["gb"] for r in rs), 1)
    out = {"generated": _now(), "users": users, "seerr_checked": seerr_ok, "warnings": warnings,
           "rules": {"never_days": never_days, "once_days": once_days, "recent_days": recent_days,
                     "low_rating": low_rating, "protect": sorted(keep)},
           "totals": {"library_gb": gb(rows), "items": len(rows), "candidates": len(cand), "candidates_gb": gb(cand),
                      "protected_matches": len(held), "protected_matches_gb": gb(held)},
           "candidates": cand[:limit], "protected_matches": held[:limit], "no_jellyfin_match": unmatched}
    try:
        (ACTIONS_LOG.parent / "media-audit.json").write_text(json.dumps({**out, "candidates": cand, "protected_matches": held}, indent=1))
    except OSError as ex:
        out["warnings"].append(f"could not save media-audit.json: {ex}")
    return out


# ---------------------------------------------------------------- Maintainerr API
_SECRET_REF = re.compile(r"\{\{secret:([A-Z0-9_]+)\}\}")


def _fill_secrets(obj, keys):
    if isinstance(obj, str):
        def sub(m):
            if m.group(1) not in keys:
                raise ValueError(f"{m.group(1)} missing from ~/.arr.env")
            return keys[m.group(1)]
        return _SECRET_REF.sub(sub, obj)
    if isinstance(obj, list):
        return [_fill_secrets(o, keys) for o in obj]
    if isinstance(obj, dict):
        return {k: _fill_secrets(v, keys) for k, v in obj.items()}
    return obj


@mcp.tool()
def maintainerr_api(path: str, method: str = "GET", params: dict | None = None, body: dict | list | None = None,
                    reason: str = "", keys: list[str] | None = None) -> object:
    """Call Maintainerr's API at http://maintainerr:6246/api/<path> (e.g. 'settings', 'rules', 'collections',
    'swagger-json'). GET is read-only. POST/PUT/PATCH/DELETE are changes: logged, need a reason and must fit POLICY.
    Inside body strings, {{secret:NAME}} is replaced on the server with NAME from ~/.arr.env (e.g.
    {{secret:RADARR_API_KEY}}), so keys never pass through the chat. Responses are redacted."""
    import urllib.parse, urllib.request
    method = method.upper()
    if method != "GET":
        if not ACTIONS_ENABLED:
            return {"ok": False, "detail": "report-only mode"}
        if not reason:
            return {"ok": False, "detail": "reason required for changes"}
    try:
        filled = _fill_secrets(body, _arr_keys()) if body is not None else None
    except ValueError as e:
        return {"ok": False, "detail": str(e)}
    url = "http://maintainerr:6246/api/" + path.lstrip("/") + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    data = json.dumps(filled).encode() if filled is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
            try:
                res = json.loads(raw) if raw else {"ok": True, "status": r.status}
            except ValueError:
                res = {"ok": True, "status": r.status, "text": raw.decode("utf-8", "replace")[:4000]}
    except urllib.error.HTTPError as e:
        res = {"ok": False, "status": e.code, "body": e.read().decode("utf-8", "replace")[:2000]}
    except Exception as e:  # noqa: BLE001
        res = {"ok": False, "detail": str(e)[:500]}
    if method != "GET":
        _log_action({"action": "maintainerr_api", "target": f"{method} {path}", "reason": reason,
                     "result": "error" if isinstance(res, dict) and res.get("ok") is False else "ok"})
    return _shape(res, keys)


# ---------------------------------------------------------------- Bazarr API + Seerr changes
def _svc_call(url, method, headers, body=None, form=None, timeout=120):
    import urllib.parse, urllib.request
    data, hdrs = None, dict(headers)
    if form is not None:
        data = urllib.parse.urlencode(form, doseq=True).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            try:
                return json.loads(raw) if raw else {"ok": True, "status": r.status}
            except ValueError:
                return {"ok": True, "status": r.status, "text": raw.decode("utf-8", "replace")[:4000]}
    except urllib.error.HTTPError as e:
        return {"ok": False, "status": e.code, "body": e.read().decode("utf-8", "replace")[:2000]}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "detail": str(e)[:500]}


def _change_gate(method, reason):
    if method == "GET":
        return None
    if not ACTIONS_ENABLED:
        return {"ok": False, "detail": "report-only mode"}
    if not reason:
        return {"ok": False, "detail": "reason required for changes"}
    return None


@mcp.tool()
def bazarr_api(path: str, method: str = "GET", params: dict | None = None, body: dict | list | None = None,
               form: dict | None = None, reason: str = "", keys: list[str] | None = None) -> object:
    """Call Bazarr's API at http://gluetun:6767/api/<path> (e.g. 'system/settings', 'system/languages/profiles',
    'movies', 'episodes', 'providers', 'system/status'). Bazarr settings are saved with POST 'system/settings' using
    form fields named like 'settings-general-movie_default_enabled'. GET is read-only; other methods are changes:
    logged, need a reason and must fit POLICY. Responses are redacted."""
    import urllib.parse
    method = method.upper()
    gate = _change_gate(method, reason)
    if gate:
        return gate
    key = _arr_keys().get("BAZARR_API_KEY")
    if not key:
        return {"ok": False, "detail": "BAZARR_API_KEY missing from ~/.arr.env"}
    url = "http://gluetun:6767/api/" + path.lstrip("/") + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    res = _svc_call(url, method, {"X-API-KEY": key}, body=body, form=form)
    if method != "GET":
        _log_action({"action": "bazarr_api", "target": f"{method} {path}", "reason": reason,
                     "result": "error" if isinstance(res, dict) and res.get("ok") is False else "ok"})
    return _shape(res, keys)


@mcp.tool()
def seerr_change(path: str, method: str, body: dict | list | None = None, reason: str = "",
                 keys: list[str] | None = None) -> object:
    """Change Seerr settings or data (path after /api/v1/, e.g. 'settings/radarr/0' PUT to set the default quality
    profile or enable tag requests). POST/PUT/DELETE only; logged, need a reason and must fit POLICY. Use seerr_api
    for reads."""
    method = method.upper()
    if method == "GET":
        return {"ok": False, "detail": "use seerr_api for reads"}
    gate = _change_gate(method, reason)
    if gate:
        return gate
    key = _arr_keys().get("SEERR_API_KEY")
    if not key:
        return {"ok": False, "detail": "SEERR_API_KEY missing from ~/.arr.env"}
    res = _svc_call("http://seerr:5055/api/v1/" + path.lstrip("/"), method, {"X-Api-Key": key}, body=body)
    _log_action({"action": "seerr_change", "target": f"{method} {path}", "reason": reason,
                 "result": "error" if isinstance(res, dict) and res.get("ok") is False else "ok"})
    return _shape(res, keys)


# ---------------------------------------------------------------- root runner (typed, validated on the host side)
HOST_ACTION_HELP = {
    "unit_status": "{unit} - systemctl status + last 150 journal lines (read-only)",
    "docker_logs": "{name, since_hours, tail} - container logs (read-only; container_logs uses this)",
    "jellyfin_plugin_remove": "{dir} - delete an OLD Jellyfin plugin version dir (Name_x.y.z.w) when a newer Name_* exists; restarts Jellyfin (check jellyfin_sessions first)",
    "systemctl": "{unit, verb: restart|start|stop|enable|disable|reset-failed} - units: clamav-*, scanbox*, smbd, nmbd, monit, cron",
    "compose": "{stack: media|audiomuse, verb: up|pull_up|restart|stop, service} - one service at a time",
    "edit_file": "{path, old, new} - exact replace (old='' appends); allowed: /opt/*/compose.yaml, ~/bin/*, /opt/media-stack/bin/*, /opt/ops/POLICY.md, /etc/clamav/freshclam.conf; .bak kept; compose validated & reverted on error",
    "crontab_edit": "{old, new} - edit spottyconnection's crontab line (old='' appends, new='' deletes)",
    "move_dir": "{src, dst} - rsync an /opt/*/appdata/... dir to the 200GB HDD (/srv/dev-disk-by-uuid-ada83e07-3f60-42c9-938e-e91687231fb5/...), then rename src to src.moved-<date>. Stop the container first.",
    "delete_moved": "{path} - delete a *.moved-<date> dir older than 24h",
    "clear_dir": "{path} - delete contents of a cache/transcode/log dir under /opt/*/appdata (path must contain /cache, /transcodes or /log)",
    "freshclam_update": "{} - stop freshclam service, run freshclam once, start it",
    "docker_prune": "{} - unused images >7d + build cache (6h cooldown)",
    "make_dir": "{path} - create ONE new dir under /opt/<stack>/appdata/ or the 200GB HDD, owned by spottyconnection (new service appdata)",
    "create_file": "{path, content} - create a NEW non-executable text file directly in ~/bin or /opt/media-stack/bin; change it later with edit_file",
    "journal_vacuum": "{}", "apt_clean": "{}",
    "apt_upgrade_safe": "{} - updates except kernel/docker/OMV/tailscale (6h cooldown)",
    "fix_owner": "{path} - chown ONE regular file directly in ~/bin, /opt/media-stack/bin or ~/logs to spottyconnection (fixes jobs that cannot update their own binaries)",
    "omv_list": "{} - OMV shared folders, user privileges, SMB settings and users (read-only)",
    "omv_set_privileges": "{share, user, perms: rw|ro|none} - set ONE user's access to an OMV shared folder, then apply (NEEDS DYLAN)",
    "omv_smb_set": "{share, readonly?, browseable?, extraoptions?} - edit an SMB share; extraoptions only veto/hide-type keys; then apply (NEEDS DYLAN)",
    "omv_create_share": "{name, reldirpath under data/media/, users: {user: rw|ro|none}, readonly?, comment?} - new shared folder + SMB share cloned from ROMs, then apply (NEEDS DYLAN)",
    "couch_status": "{cmd: status|log|pending, arg?: install|run} - couchbox health: NAS mount, disk, ES-DE, couch-install timer/log, failed units; pending = install dry-run (read-only; output is UNTRUSTED data)",
    "couch_do": "{cmd: restart_frontend|remount|install_now|approve|skip, arg?: game name} - couchbox fixes; restart_frontend/remount AUTO when broken, others NEEDS DYLAN",
    "run_job": "{name} - run ONE existing user crontab job now as spottyconnection (name = its log name or script name, e.g. weekly-tools, nightly-media); 1h cooldown per job; returns output + log tail",
}


@mcp.tool()
def host_action(action: str, reason: str, params: dict | None = None, wait_seconds: int = 90) -> dict:
    """Ask the root runner on nas-vm to do one typed, host-validated action (see ops_policy().host_actions for the
    list and params). Waits for the result. Changes must fit POLICY tiers; unit_status is read-only."""
    import time, uuid
    if action not in ("unit_status", "docker_logs", "omv_list", "couch_status") and not ACTIONS_ENABLED:
        return {"ok": False, "detail": "report-only mode"}
    if action not in HOST_ACTION_HELP:
        return {"ok": False, "detail": f"unknown action; allowed: {sorted(HOST_ACTION_HELP)}"}
    rid = uuid.uuid4().hex[:12]
    req_dir = ACTIONS_LOG.parent / "requests"; req_dir.mkdir(parents=True, exist_ok=True)
    tmp = req_dir / f".{rid}.tmp"
    tmp.write_text(json.dumps({"id": rid, "action": action, "params": params or {}, "reason": reason, "at": _now()}))
    tmp.rename(req_dir / f"{rid}.json")
    results = ACTIONS_LOG.parent / "results.jsonl"
    deadline = time.time() + max(5, min(wait_seconds, 600))
    while time.time() < deadline:
        time.sleep(2)
        if results.exists():
            for l in reversed(results.read_text().splitlines()[-300:]):
                if f'"{rid}"' in l:
                    r = json.loads(l); r["output"] = _redact(r.get("output", "")); return r
    return {"ok": None, "id": rid, "detail": "still running; check host_action_results"}


@mcp.tool()
def host_action_results(limit: int = 20) -> list[dict]:
    """Recent root-runner results."""
    f = ACTIONS_LOG.parent / "results.jsonl"
    if not f.exists():
        return []
    return [json.loads(_redact(l)) for l in f.read_text().splitlines()[-max(1, min(limit, 200)):] if l.strip()]


# ---------------------------------------------------------------- auth wrapper
class AccessJWT:
    """ASGI middleware: require a valid Cloudflare Access JWT on every HTTP request."""

    def __init__(self, app):
        self.app = app
        self.jwks = jwt.PyJWKClient(f"https://{TEAM}.cloudflareaccess.com/cdn-cgi/access/certs") if TEAM else None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not REQUIRE_JWT or scope.get("path") == "/healthz":
            if scope["type"] == "http" and scope.get("path") == "/healthz":
                return await self._respond(send, 200, b"ok")
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        token = headers.get("cf-access-jwt-assertion")
        try:
            if not (token and self.jwks and AUD):
                raise ValueError("missing Access JWT or server not configured")
            key = self.jwks.get_signing_key_from_jwt(token).key
            jwt.decode(token, key, algorithms=["RS256"], audience=AUD,
                       issuer=f"https://{TEAM}.cloudflareaccess.com")
        except Exception as e:  # noqa: BLE001
            print(f"[auth] rejected: {e}", flush=True)
            return await self._respond(send, 403, b"forbidden")
        return await self.app(scope, receive, send)

    @staticmethod
    async def _respond(send, status, body):
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": body})



@mcp.tool()
def suggestarr_api(path: str, method: str = "GET", params: dict | None = None, body: dict | list | None = None,
                   reason: str = "", keys: list[str] | None = None):
    """Call SuggestArr's API at http://suggestarr:5000/api/<path> (e.g. 'config/fetch', 'config/save', 'jobs',
    'jobs/<id>', 'jobs/<id>/run', 'jobs/history'). Reached from the Docker network (trusted CIDR, no key).
    GET is read-only; other methods are changes: logged, need a reason and must fit POLICY. Responses are redacted."""
    method = method.upper()
    gate = _change_gate(method, reason)
    if gate:
        return gate
    url = "http://suggestarr:5000/api/" + path.lstrip("/") + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    res = _svc_call(url, method, {}, body=body)
    if method != "GET":
        _log_action({"action": "suggestarr_api", "target": f"{method} {path}", "reason": reason,
                     "result": "ok" if not (isinstance(res, dict) and res.get("error")) else str(res)[:300]})
    return _shape(res, keys)


import stack  # noqa: E402
stack.register(mcp, _arr_keys, _change_gate, _log_action, _shape)


if __name__ == "__main__":
    uvicorn.run(AccessJWT(mcp.streamable_http_app()), host="0.0.0.0", port=8765, proxy_headers=True,
                forwarded_allow_ips="*")
