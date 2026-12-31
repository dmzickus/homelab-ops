# homelab-ops

One control machine that lets Claude manage my whole homelab from a chat, plus the monitoring that tells me when something breaks.

The write-up is at [dylanzickus.com/ops-agent](https://dylanzickus.com/ops-agent/).

```
Claude chat / daily run
   │  MCP over HTTPS
   ▼
Cloudflare Access (login) ─► Cloudflare Tunnel ─► control connector (localhost only)
                                                     │ checks the login again, then the guard
                                                     ▼
                                            SSH key ─► every other machine

Uptime Kuma ─► phone alerts          healthchecks.io ─► phone alert if the control machine goes quiet
```

## What's here

| Path | What it does |
|---|---|
| `control/server.py` | The MCP server. Five tools: `machines`, `run`, `run_long`, `health`, `service_logs`, each aimed at a named machine. |
| `control/guard.py` | Refuses commands that look like a disaster: formatting disks, deleting system folders, turning off the firewall, cutting remote access. |
| `monitoring/homelab-summary` | Read-only status of every machine in one call, so the daily check stays cheap. |
| `monitoring/kuma-push` | Looks inside each machine (failed services, full disks, unhealthy containers) and reports to Uptime Kuma. |
| `monitoring/outside-ping` | Heartbeat to an outside service, for when the control machine itself dies. |
| [`self-heal/`](self-heal/) | A script on every machine that restarts what stopped, without AI or internet, plus a Home Assistant automation that power-cycles a frozen server. |
| `systemd/`, `config/` | Units and example config. |
| `tests/` | Login, routing, guard and self-heal tests. |
| `v1/` | The first version: no shell, only typed actions run by a separate root process. |

## Safety model

**This gives an AI root on your machines.** Decide whether you're OK with that before using it.

- No open ports. The server listens on localhost, and Cloudflare Access sits in front.
- The server doesn't trust the tunnel. It checks the signature, audience, expiry and email of the Access login on every request.
- The SSH key is only accepted from the control machine's address, with forwarding turned off.
- Every command goes to the system journal.
- The guard catches mistakes. It is **not** a sandbox, and a determined root user gets around a list of patterns.
- The control machine holds the key to everything, so nothing public runs on it.

If you want tighter limits, `v1/` is the safer design. It can only do what its list of actions allows.

## Setting it up

You need a Linux machine for control, a domain on Cloudflare, and SSH access to the others (I use Tailscale).

1. In Cloudflare, make a tunnel that points a hostname at `http://127.0.0.1:8765`, and an Access app for that hostname that allows only your email, with Managed OAuth on.
2. On the control machine, as root:

   ```bash
   install -d -m 755 /opt/control /etc/control && install -d -m 700 /etc/cloudflared
   cp control/*.py /opt/control/
   python3 -m venv /opt/control/venv && /opt/control/venv/bin/pip install -r control/requirements.txt
   cp config/config.example.json /etc/control/config.json        # fill in
   cp config/machines.example.json /etc/control/machines.json    # fill in
   ssh-keygen -t ed25519 -N '' -f /root/.ssh/control_ed25519
   cp systemd/control.service systemd/cloudflared.service /etc/systemd/system/
   # put the tunnel token in /etc/cloudflared/token (chmod 600)
   systemctl daemon-reload && systemctl enable --now control cloudflared
   ```

   A machine that only the connector should reach (not the summary or status scripts) goes in `/etc/control/tool-only.json` with its own key: `{"name": ["ssh://root@host:port", "/root/.ssh/other_key"]}`. Home Assistant works this way through its Terminal & SSH app.
3. On each other machine, add the public key to root's `authorized_keys`, limited to the control machine:

   ```
   from="CONTROL_ADDRESS",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 AAAA... control
   ```
4. Add `https://your-hostname/mcp` as a custom connector in Claude.

For the monitoring, copy the scripts to `/usr/local/sbin/`, their units to `/etc/systemd/system/`, and enable the timers. `kuma-push` needs one push monitor per machine in Uptime Kuma, with the tokens in `/etc/control/kuma-push.json`. `outside-ping` needs a check link in `/etc/control/healthchecks-url`.

## Tests

```bash
pip install -r control/requirements.txt httpx pytest
python -m pytest tests
```
