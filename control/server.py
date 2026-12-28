"""Control connector: health, logs and root commands on this machine ("control") and on the
machines listed in machines.json. Listens on localhost only, behind Cloudflare Access."""
import json, os, re, shlex, subprocess, time, uuid
from pathlib import Path
import jwt, uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

CONFIG = Path(os.environ.get("CONTROL_CONFIG", "/etc/control"))
cfg = json.loads((CONFIG / "config.json").read_text())
HOST = cfg["host"]                                   # public hostname on the tunnel
TEAM = cfg["access_team"].rstrip("/")                # https://<team>.cloudflareaccess.com
AUD = cfg["access_aud"]                              # the Access app's audience tag
EMAIL = cfg["allowed_email"].lower()                 # the one person who may use this
MACHINES = CONFIG / "machines.json"                  # {"name": "root@address"}
KEY = cfg.get("ssh_key", "/root/.ssh/control_ed25519")
TOOL_ONLY = CONFIG / "tool-only.json"               # optional {"name": ["ssh://root@host:port", "key file"]}: no other script reads it
GUARD = str(Path(__file__).with_name("guard.py"))
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,100}$")
certs = jwt.PyJWKClient(f"{TEAM}/cdn-cgi/access/certs", cache_keys=True, lifespan=3600)

mcp = FastMCP("control", host="127.0.0.1", port=8765, stateless_http=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True,
        allowed_hosts=[HOST], allowed_origins=[f"https://{HOST}", "https://claude.ai"]))

def allowed(token):
    try:
        c = jwt.decode(token, certs.get_signing_key_from_jwt(token).key, algorithms=["RS256"],
                       audience=AUD, issuer=TEAM, options={"require": ["exp", "aud", "iss"]})
    except Exception as e:
        print("rejected:", type(e).__name__, flush=True)
        return False
    ok = c.get("email", "").lower() == EMAIL
    if not ok:
        print("rejected: login is not the allowed email", flush=True)
    return ok

class AccessOnly:
    """Every request must carry a valid Cloudflare Access login for EMAIL."""
    def __init__(self, app): self.app = app
    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            import anyio
            token = dict(scope["headers"]).get(b"cf-access-jwt-assertion", b"").decode("latin1")
            if not token or not await anyio.to_thread.run_sync(allowed, token):
                await send({"type": "http.response.start", "status": 403, "headers": [(b"content-type", b"text/plain")]})
                await send({"type": "http.response.body", "body": b"forbidden"})
                return
        await self.app(scope, receive, send)

def sh(*cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL)
        return ((r.stdout + r.stderr).strip() or f"(exit {r.returncode}, no output)")[-20000:]
    except subprocess.TimeoutExpired:
        return f"timed out after {timeout}s"
    except FileNotFoundError:
        return f"{cmd[0]}: not installed"

def targets():
    known = {n: [d, KEY] for n, d in json.loads(MACHINES.read_text()).items()} if MACHINES.exists() else {}
    return known | (json.loads(TOOL_ONLY.read_text()) if TOOL_ONLY.exists() else {})

def remote(machine, command):
    """The argv that runs a bash command on one machine."""
    if machine in ("", "control"):
        return ["/bin/bash", "-c", command]
    known = targets()
    if machine not in known:
        raise ValueError(f"unknown machine; choose control or one of {sorted(known)}")
    dest, key = known[machine]
    return ["/usr/bin/ssh", "-n", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=accept-new", dest, "bash -c " + shlex.quote(command)]

def guard(command):
    r = subprocess.run(["/usr/bin/python3", GUARD], text=True, capture_output=True, timeout=10,
        input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}))
    if r.returncode:
        raise ValueError(r.stderr.strip()[-500:] or "blocked: guard failed")

def unit(command, machine, seconds, *flags):
    guard(command)
    argv = remote(machine, command)
    name = time.strftime("run-%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:4]
    print(name, machine, command[:2000], flush=True)
    return name, ["systemd-run", "--quiet", "--collect", f"--unit={name}", *flags, "-p", f"RuntimeMaxSec={seconds}",
        "-p", "MemoryMax=2G", "--setenv=HOME=/root", "--expand-environment=no", *argv]

@mcp.tool()
def machines() -> dict:
    """The machines this connector can control."""
    return {"control": "this machine", **targets()}

@mcp.tool()
def run(command: str, machine: str = "control", seconds: int = 60) -> str:
    """Run a bash command as root on one machine and return its output (at most 100 seconds)."""
    seconds = max(1, min(seconds, 100))
    _, cmd = unit(command, machine, seconds, "--pipe", "--wait")
    return sh(*cmd, timeout=seconds + 10)

@mcp.tool()
def run_long(command: str, machine: str = "control", minutes: int = 30) -> str:
    """Run a bash command as root in the background. Read it with service_logs(unit) on control."""
    name, cmd = unit(command, machine, max(1, min(minutes, 720)) * 60)
    return f"{name}: {sh(*cmd)}"

@mcp.tool()
def health(machine: str = "control") -> str:
    """Quick check: load, memory, disks, failed services, containers."""
    return sh(*remote(machine, "hostname; uptime; free -h; df -h -x tmpfs -x devtmpfs -x overlay; echo; "
        "echo failed services:; systemctl --failed --no-legend --plain; echo; "
        "command -v docker >/dev/null && docker ps -a --format '{{.Names}}\t{{.Status}}'"), timeout=40)

@mcp.tool()
def service_logs(unit: str, machine: str = "control", lines: int = 100) -> str:
    """Status and recent journal of one systemd service."""
    if not NAME.match(unit):
        raise ValueError("invalid name")
    n = max(1, min(lines, 1000))
    return sh(*remote(machine, f"systemctl status --no-pager -n 0 {unit}; echo; journalctl --no-pager -n {n} -u {unit}"))

if __name__ == "__main__":
    uvicorn.run(AccessOnly(mcp.streamable_http_app()), host="127.0.0.1", port=8765, log_level="warning")
