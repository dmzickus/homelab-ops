# homelab-ops v1 (retired December 2026)

The first version, kept for reference. The machine it ran on is gone, and the [current version](../README.md) replaced it.

A Claude-run operations agent for my homelab. Every morning, Claude connects to a custom **MCP server** on the NAS VM. It checks the health of the host and every container, fixes what it's allowed to fix, and emails me a short report: what happened, what it fixed, and what needs me.

The design goal is useful autonomy without handing an LLM a root shell.

## How it works
```
Claude (scheduled daily run)
   │  MCP over HTTPS
   ▼
Cloudflare Tunnel + Cloudflare Access (OAuth)  ──►  ops-mcp container (non-root, read-only host view)
                                                        │ queues typed requests
                                                        ▼
                                                   root runner (systemd path unit)
                                                   validates against an allowlist, executes, logs
```
- **`server/server.py`**: the MCP server, with about 30 tools:
  - read-only host health, disk, logs, cron, and container status/inspect/logs
  - app APIs for Jellyfin, Immich, Seerr and others (`server/stack.py`)
  - `host_action`: a small set of *typed* actions, never arbitrary commands
- **`runner.py`**: the only thing that runs as root. It picks up queued actions such as restarting an allowlisted systemd unit or compose service, editing a file (always with a `.bak`), repairing cron, moving caches to the HDD, pruning images or running safe apt upgrades. It validates each one against policy, then runs it and records the result.
- **`collect.py`**: a root collector that snapshots host state every 15 minutes, so the MCP side never needs privileges.
- **`POLICY.md`**: the contract Claude reads at the start of every run. It covers the layout rules (one `/opt/<stack>` per stack, healthchecks, where secrets and logs live), alert thresholds, known noise, and **autonomy tiers**: what Claude may do on its own, what needs my OK, and what it must never touch (e.g. databases, the tunnel, or the ops stack itself).

## Safety model
- The MCP container sees the host read-only, runs non-root, and has secrets redacted from file reads.
- Docker access goes through a socket proxy limited to reads and restarts.
- Every change is a typed, allowlisted action with a log entry and a `.bak`, and big changes wait for a maintenance window.
- The public endpoint sits behind Cloudflare Access, so there's no open port.

## Running it
`compose.yaml` runs the server, and `.env.example` lists the required variables. The runner and collector install as root systemd units and cron jobs (see `scripts/`).

Configs for the machines it manages are in [dmzickus/homelab](https://github.com/dmzickus/homelab).
