"""Run with: python -m pytest tests   (needs control/requirements.txt, httpx and pytest)"""
import json
import os
import sys
import threading
import time
from pathlib import Path

import httpx
import jwt
import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parent.parent
os.environ["CONTROL_CONFIG"] = str(ROOT / "tests" / "config")
sys.path.insert(0, str(ROOT / "control"))
import server as s  # noqa: E402

GOOD, OTHER = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
PORT = 18765


class Certs:
    def get_signing_key_from_jwt(self, token):
        return type("Key", (), {"key": GOOD.public_key()})


def token(key=GOOD, **change):
    claims = {"aud": [s.AUD], "iss": s.TEAM, "exp": time.time() + 60, "email": s.EMAIL, **change}
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, algorithm="RS256")


def post(tok, method="tools/list", params=None, host=s.HOST):
    headers = {"Host": host, "Accept": "application/json, text/event-stream"}
    if tok:
        headers["Cf-Access-Jwt-Assertion"] = tok
    return httpx.post(f"http://127.0.0.1:{PORT}/mcp", headers=headers,
                      json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})


def call(tool, **args):
    return post(token(), "tools/call", {"name": tool, "arguments": args}).text


@pytest.fixture(scope="module", autouse=True)
def running():
    s.certs = Certs()
    s.sh = lambda *cmd, timeout=60: "ran: " + json.dumps(cmd)
    app = s.AccessOnly(s.mcp.streamable_http_app())
    threading.Thread(target=lambda: uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="error"), daemon=True).start()
    time.sleep(2)


def test_valid_login_sees_tools():
    r = post(token())
    assert r.status_code == 200 and "run_long" in r.text


@pytest.mark.parametrize("bad", [None, "garbage", token(OTHER), token(email="someone@else.com"), token(email=None),
                                 token(aud=["other-app"]), token(exp=time.time() - 60)])
def test_bad_logins_are_refused(bad):
    assert post(bad).status_code == 403


def test_wrong_host_is_refused():
    assert post(token(), host="evil.example").status_code != 200


def test_run_reaches_the_named_machine():
    assert "root@100.64.0.10" in call("run", command="uptime", machine="media-pc")


def test_unknown_machine_is_refused():
    assert "unknown machine" in call("run", command="id", machine="-oProxyCommand=x")


@pytest.mark.parametrize("cmd", ["mkfs.ext4 /dev/sda", "rm -rf /", "rm -rf /etc", "ufw disable", "tailscale down", "systemctl stop control"])
def test_guard_blocks(cmd):
    assert "Blocked" in call("run", command=cmd)


def test_guard_allows_ordinary_commands():
    assert "ran:" in call("run", command="rm -f /tmp/old.txt && df -h")
