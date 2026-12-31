# self-heal

A small Python script on every machine that restarts what stopped, every 5 minutes. It uses no AI and doesn't need the internet.

| Problem | Acts after | What it does | Limit per 24 h |
|---|---|---|---|
| A service or timer stopped | 2 rounds | restart | 3 |
| A connector runs but doesn't answer | 3 | restart | 3 |
| A container stopped, or is unhealthy | 2, 3 | start or restart, plus the ones that share its network | 3 |
| A drive isn't mounted | 2 | mount it; containers wait for it | 3 |
| Tailscale is down while the internet works | 3 | restart it, then reboot | 3, then 1 |
| Docker is dead | 2 | restart it, then reboot | 2, then 1 |
| The router doesn't answer | 3 | reboot, once per outage | 1 |
| The system disk is 90% full | 2 | clear old logs, package cache and unused images | 1 |
| Home Assistant hangs, but its box answers | 6 | restart Home Assistant (from one other machine) | 1 |

When it runs out of tries, it stops and saves logs in `/var/lib/self-heal`, so someone can see what happened.

- **Internet out:** it can tell "no internet" from "no network". Anything listed under `internet` is left alone during an outage, because restarting a VPN container won't bring the internet back. Afterwards the report says how long it was out and what got fixed meanwhile.
- **It stays out of the way** while a backup, restore or package upgrade is running. `self-heal --pause` stops it for 24 hours.
- **It never** installs updates, deletes files, or touches the firewall, keys or tunnels.

`power-cycle.yaml` is the last resort for a frozen server: a Home Assistant automation that cuts and restores its smart plug.

## Setup

```bash
install -m 755 self-heal /usr/local/sbin/
install -m 644 self-heal.service self-heal.timer /etc/systemd/system/
install -m 644 self-heal.example.json /etc/self-heal.json     # edit: every part is optional
self-heal --dry-run                                           # shows what it thinks is wrong, changes nothing
systemctl daemon-reload && systemctl enable --now self-heal.timer
```

Set `"reboot": false` on a machine that people sit in front of.

## Tested

For real: stopped containers, a stopped container with the internet checks blocked, and a server that was shut down and brought back by its plug. The rest is covered by the simulation in `tests/test_self_heal.py`.
