#!/usr/bin/env bash
# ops MCP v6: adds fix_owner + run_job host actions.  Run:  sudo bash ~/bin/ops-v6-install.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
cd /opt/ops
ts=$(date +%Y%m%d-%H%M%S)
cp -a runner.py "runner.py.bak.$ts"
cp -a server/server.py "server/server.py.bak.$ts"
restore() { echo "!! failed - restoring backups"; cp -a "runner.py.bak.$ts" runner.py; cp -a "server/server.py.bak.$ts" server/server.py; }
trap restore ERR

python3 - <<'PY'
from pathlib import Path
r = Path("/opt/ops/runner.py"); t = r.read_text()
if "def a_run_job" not in t:
    add = r'''
LOGS = f"{HOME}/logs"
OWN_DIRS = (f"{HOME}/bin", "/opt/media-stack/bin", LOGS)
RUNJOB_STAMPS = BASE / "runjob-stamps.json"


def a_fix_owner(p):
    """chown ONE regular file directly in ~/bin, /opt/media-stack/bin or ~/logs to USER (mode unchanged)."""
    import pwd
    path = os.path.normpath(p["path"])
    if os.path.dirname(path) not in OWN_DIRS or os.path.islink(path) or not os.path.isfile(path):
        raise ValueError(f"only regular files directly in {OWN_DIRS}")
    st, pw = os.stat(path), pwd.getpwnam(USER)
    before = pwd.getpwuid(st.st_uid).pw_name
    os.chown(path, pw.pw_uid, pw.pw_gid)
    return 0, f"{path}: owner {before} -> {USER} (mode {oct(st.st_mode & 0o7777)} unchanged)"


def a_run_job(p):
    """Run ONE existing user crontab job now, exactly as cron would, as USER. 1h cooldown per job."""
    name = p["name"]
    if not re.match(r"^[\w.-]+$", name):
        raise ValueError("bad job name")
    _, cur = sh(f"crontab -u {USER} -l", 30)
    jobs = [l for l in cur.splitlines() if l.strip() and not l.lstrip().startswith("#") and len(l.split()) > 5]
    rx = re.compile(rf"(logs/{re.escape(name)}\.log|/{re.escape(name)}(\.\w+)?(\s|$))")
    hits = [l for l in jobs if rx.search(l)]
    if len(hits) != 1:
        raise ValueError(f"name must match exactly one crontab job (found {len(hits)})")
    cmd = hits[0].split(None, 5)[5]
    if "%" in cmd:
        raise ValueError("job uses cron % syntax; run it by hand")
    stamps = json.loads(RUNJOB_STAMPS.read_text()) if RUNJOB_STAMPS.exists() else {}
    if time.time() - stamps.get(name, 0) < 3600:
        raise ValueError("cooldown: this job was run via run_job in the last hour")
    stamps[name] = time.time()
    RUNJOB_STAMPS.write_text(json.dumps(stamps))
    rc, out = sh(f"export HOME={HOME}; cd {HOME}; {cmd}", 3 * 3600, user=USER)
    logs = sh(f"ls -l --time-style=+%F_%T {LOGS}/; tail -n 25 {LOGS}/{name}.log 2>/dev/null", 30, user=USER)[1]
    return rc, f"ran: {cmd}\nrc={rc}\n{out}\n--- ~/logs\n{logs}"
'''
    anchor = "ACTIONS = {k[2:]"
    assert t.count(anchor) == 1, "runner anchor not found"
    r.write_text(t.replace(anchor, add + "\n\n" + anchor))

s = Path("/opt/ops/server/server.py"); t = s.read_text()
if '"run_job"' not in t:
    anchor = '"apt_upgrade_safe": "{} - updates except kernel/docker/OMV/tailscale (6h cooldown)",\n'
    assert t.count(anchor) == 1, "server anchor not found"
    t = t.replace(anchor, anchor +
        '    "fix_owner": "{path} - chown ONE regular file directly in ~/bin, /opt/media-stack/bin or ~/logs to spottyconnection (fixes jobs that cannot update their own binaries)",\n'
        '    "run_job": "{name} - run ONE existing user crontab job now as spottyconnection (name = its log name or script name, e.g. weekly-tools, nightly-media); 1h cooldown per job; returns output + log tail",\n')
    s.write_text(t)
PY

python3 -m py_compile runner.py server/server.py
trap - ERR
docker compose up -d --build ops-mcp 2>&1 | tail -3
sleep 5; docker compose ps ops-mcp
echo "ops v6 installed (backups: *.bak.$ts)"
