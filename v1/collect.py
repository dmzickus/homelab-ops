#!/usr/bin/env python3
"""Root-run host collector for the nas-vm ops MCP. Writes /opt/ops/state/host.json."""
import datetime as dt
import json
import os
import shutil
import subprocess
from pathlib import Path

OUT = Path("/opt/ops/state/host.json")
USER = "spottyconnection"


def sh(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.returncode
    except Exception as e:  # noqa: BLE001
        return f"error: {e}", -1


def meminfo():
    m = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        k, v = line.split(":", 1)
        m[k] = int(v.split()[0]) // 1024
    return {"total_mb": m["MemTotal"], "available_mb": m["MemAvailable"],
            "swap_total_mb": m["SwapTotal"], "swap_free_mb": m["SwapFree"]}


def disks():
    out, _ = sh("df -PT -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs -B1")
    rows = []
    for line in out.splitlines()[1:]:
        p = line.split()
        if len(p) < 7:
            continue
        size, used, avail = int(p[2]), int(p[3]), int(p[4])
        rows.append({"fs": p[0], "type": p[1], "mount": p[6], "size_gb": round(size / 1e9, 1),
                     "free_gb": round(avail / 1e9, 1), "used_pct": round(100 * used / size, 1) if size else 0})
    return rows


def smart():
    if not shutil.which("smartctl"):
        return {"error": "smartmontools not installed"}
    scan, _ = sh("smartctl --scan -j")
    try:
        devs = json.loads(scan).get("devices", [])
    except Exception:  # noqa: BLE001
        return {"error": "smartctl --scan failed"}
    res = []
    for d in devs:
        raw, _ = sh(f"smartctl -H -A -i -j -d {d['type']} {d['name']}")
        try:
            j = json.loads(raw)
        except Exception:  # noqa: BLE001
            res.append({"dev": d["name"], "error": "unparseable"})
            continue
        attrs = {a["name"]: a["raw"]["value"] for a in j.get("ata_smart_attributes", {}).get("table", [])}
        res.append({
            "dev": d["name"], "model": j.get("model_name") or j.get("scsi_model_name"),
            "passed": (j.get("smart_status") or {}).get("passed"),
            "temp_c": (j.get("temperature") or {}).get("current"),
            "power_on_hours": (j.get("power_on_time") or {}).get("hours"),
            "reallocated": attrs.get("Reallocated_Sector_Ct"),
            "pending": attrs.get("Current_Pending_Sector"),
            "offline_uncorrectable": attrs.get("Offline_Uncorrectable"),
            "note": "virtual disk: no SMART inside VM" if "QEMU" in str(j.get("model_name") or j.get("scsi_vendor") or "") else None,
        })
    return res


def docker_df():
    out, rc = sh("docker system df --format json")
    rows = []
    for l in out.splitlines():
        try:
            rows.append(json.loads(l))
        except Exception:  # noqa: BLE001
            pass
    return rows or out[:200]


CACHE = Path("/opt/ops/state/root_usage.json")


def root_usage():
    """du of big dirs on / - refreshed hourly (expensive)."""
    if CACHE.exists() and (dt.datetime.now().timestamp() - CACHE.stat().st_mtime) < 3500:
        return json.loads(CACHE.read_text())
    out, _ = sh("du -xs --block-size=1M /var/lib/docker /opt /var/log /var/cache /home /usr 2>/dev/null | sort -rn | head", timeout=600)
    out2, _ = sh("du -xs --block-size=1M /opt/*/appdata/* /opt/*/bin 2>/dev/null | sort -rn | head -15", timeout=600)
    out = out + "\n" + out2
    rows = [{"mb": int(a), "path": b} for a, b in (l.split(None, 1) for l in out.splitlines() if l.strip() and l.split(None, 1)[0].isdigit())]
    CACHE.write_text(json.dumps(rows))
    return rows


def main():
    failed, _ = sh("systemctl --failed --no-legend --plain | awk '{print $1}'")
    jall, _ = sh("journalctl -p err --since '-24h' -o short-iso --no-pager -q")
    jlines = [l for l in jall.splitlines() if l.strip()]
    load_alerts = [l for l in jlines if "monit" in l and "loadavg" in l]
    noise = ("AF_VSOCK", "systemd-ssh-generator")
    jreal = [l for l in jlines if l not in load_alerts and not any(n in l for n in noise)]
    upg, _ = sh("apt list --upgradable 2>/dev/null | tail -n +2", timeout=120)
    ts, _ = sh("tailscale status --json")
    try:
        tsj = json.loads(ts)
        tailscale = {"backend": tsj.get("BackendState"), "online": tsj.get("Self", {}).get("Online"),
                     "health": tsj.get("Health")}
    except Exception:  # noqa: BLE001
        tailscale = {"error": ts[:200]}
    _, pool_rc = sh("mountpoint -q /srv/mergerfs/pool")
    cron, _ = sh(f"crontab -l -u {USER}")
    load = os.getloadavg()
    data = {
        "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "hostname": os.uname().nodename,
        "uptime_hours": round(float(Path("/proc/uptime").read_text().split()[0]) / 3600, 1),
        "load": [round(x, 2) for x in load], "cpus": os.cpu_count(),
        "memory": meminfo(),
        "disks": disks(),
        "mergerfs_pool_mounted": pool_rc == 0,
        "smart": smart(),
        "failed_units": [u for u in failed.splitlines() if u],
        "journal_errors_24h": len(jreal),
        "journal_errors_sample": jreal[-60:],
        "monit_load_alerts_24h": {"count": len(load_alerts),
                                  "first": load_alerts[0][:60] if load_alerts else None,
                                  "last": load_alerts[-1][:60] if load_alerts else None},
        "docker_df": docker_df(),
        "root_usage": root_usage(),
        "apt_upgradable": [l.split("/")[0] for l in upg.splitlines() if l],
        "reboot_required": Path("/var/run/reboot-required").exists(),
        "tailscale": tailscale,
        "user_crontab": [l for l in cron.splitlines() if l and not l.startswith("#")],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1))
    os.chmod(tmp, 0o644)
    tmp.replace(OUT)


if __name__ == "__main__":
    main()
