"""Runs self-heal against a pretend machine: no real commands are executed."""
import builtins, importlib.machinery, importlib.util, json, pathlib
import pytest

PATH = str(pathlib.Path(__file__).parent.parent / "self-heal" / "self-heal")


def box(id, name, status="running", health=None, net="bridge", started="2026-01-01T10:00:00.123456789Z"):
    state = {"Status": status, "StartedAt": started, **({"Health": {"Status": health}} if health else {})}
    return {"Id": id, "Name": "/" + name, "State": state,
            "HostConfig": {"NetworkMode": net, "RestartPolicy": {"Name": "unless-stopped"}}}


@pytest.fixture
def run(tmp_path, monkeypatch):
    loader = importlib.machinery.SourceFileLoader("self_heal", PATH)
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("self_heal", loader))
    loader.exec_module(m)
    m.DIR, m.STATE, m.LOG = str(tmp_path), str(tmp_path / "s"), str(tmp_path / "log")

    class Uptime:
        def read(self): return "99999 1"
    m.open = lambda p, *a, **k: Uptime() if p == "/proc/uptime" else builtins.open(p, *a, **k)

    def go(rounds, conf, lan=True, web=True, boxes=(), docker=0, unit="active", tailscale=True, silent=()):
        calls = []

        def sh(*a, timeout=0):
            if a[0] == "ip": return 0, "default via 10.0.0.1 dev eth0"
            if a[0] == "ping": return (0 if (web if a[-1] in ("1.1.1.1", "8.8.8.8") else lan) else 1), ""
            if a[:3] == ("docker", "ps", "-aq"): return docker, " ".join(b["Id"] for b in boxes)
            if a[:2] == ("docker", "inspect"): return 0, json.dumps(list(boxes))
            if a[0] == "tailscale": return 0, json.dumps({"BackendState": "Running", "Self": {"Online": tailscale}})
            if a[:2] == ("systemctl", "is-active"): return 0, unit
            if a[0] in ("docker", "systemctl") and a[1] in ("start", "restart", "reboot"): calls.append(" ".join(a))
            return 0, ""
        m.sh, m.http_ok = sh, lambda url, wait=0: url not in silent
        state = {}
        for _ in range(rounds):
            m.Heal(conf, state).round()
        return calls
    return go


ALL = {"docker": True, "reboot": True, "units": ["tunnel"], "http": [["t", "tunnel"], ["c", "control"]], "internet": ["tunnel", "vpn"]}
VPN = [box("v", "vpn", health="healthy"), box("d", "downloads", net="container:v", started="2026-01-01T10:00:05Z")]


def test_healthy_machine_is_left_alone(run):
    assert run(10, ALL, boxes=VPN) == []


def test_one_bad_round_is_not_enough(run):
    assert run(1, ALL, unit="failed") == [] and run(1, ALL, boxes=[box("a", "app", "exited")]) == []


def test_stopped_container_starts_with_a_limit(run):
    assert run(12, ALL, boxes=[box("a", "app", "exited")]) == ["docker start app"] * 3


def test_network_owner_restarts_before_its_dependents(run):
    sick = [box("v", "vpn", health="unhealthy"), VPN[1]]
    assert run(3, ALL, boxes=sick) == ["docker restart vpn", "docker restart downloads"]


def test_internet_out_leaves_vpn_and_tunnel_alone_but_fixes_the_rest(run):
    boxes = [box("v", "vpn", health="unhealthy"), VPN[1], box("a", "app", "exited")]
    assert run(2, ALL, web=False, boxes=boxes, silent=["t"]) == ["docker start app"]
    assert run(3, ALL, web=False, silent=["c"]) == ["systemctl restart control"]


def test_internet_out_never_reboots(run):
    assert run(50, ALL, web=False, boxes=VPN, tailscale=False) == []


def test_router_gone_reboots_once(run):
    assert run(20, ALL, lan=False, web=False) == ["systemctl reboot"]
    assert run(20, {**ALL, "reboot": False}, lan=False, web=False) == []


def test_docker_dead_restarts_then_reboots(run):
    assert run(8, ALL, docker=1) == ["systemctl restart docker"] * 2 + ["systemctl reboot"]
