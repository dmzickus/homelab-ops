# nas-vm ops policy (read by Claude every run; edit freely, `docker compose restart ops-mcp` not needed)

## Layout contract (everything new must follow this so the ops MCP can see it)
- One stack per dir: `/opt/<stack>/compose.yaml` + `.env` (chmod 600) + `appdata/`. Current: media (/opt/media-stack), audiomuse (/opt/audiomuse), ops (/opt/ops).
- Every service: explicit `container_name`, `restart: unless-stopped`, a `healthcheck` where the image supports one, `mem_limit` for heavy apps.
- Public exposure only via the `nas-vm` cloudflared tunnel (+ Cloudflare Access for admin UIs) or Tailscale Funnel. Never open router ports.
- Secrets: API keys in `~/.arr.env` (600, via `needkey NAME`), never in compose files or logs. New arr-style app -> add `<APP>_API_KEY`/`_URL` there.
- Scheduled jobs: user crontab for Dylan's jobs (never OMV scheduled tasks); root jobs only as `/etc/cron.d/ops-*`. Every job appends to `~/logs/<job>.log` with a date header. No job writes to /dev/null silently.
- 200 GB HDD performance limit (learned 2026-11-22): moving Docker's data-root there saturated it (IO pressure full avg60 ~79%, load 80, containers wedged, Docker API timeouts) and was rolled back. Docker data-root, named volumes and every DB/SQLite stay on NVMe. The HDD is ONLY for low-IO data (caches, cover art, model cache, backups, logs). Before moving anything with steady IO: move one service, then check /proc/pressure/io (full avg60 < 10) before the next. If root runs short, the fix is growing nas-vm's virtual disk in Proxmox (NEEDS DYLAN), not moving Docker.
- Storage tiers: root disk (50 GB NVMe) = OS, compose files, small configs/DBs only. Caches, transcodes, trailers, generated video, backups -> 200 GB HDD (/srv/dev-disk-by-uuid-ada83e07-...). Media -> mergerfs pool.
- Images: `:latest` OK for apps; pin anything stateful/fragile (Jellyfin pinned, DBs pinned by major).
- Scripts live in `~/bin` (user) or `/opt/<stack>/bin`; idempotent, `set -euo pipefail`, log what they changed.

## Thresholds
- Root disk: warn >85%, critical >92%. Pool / any branch: warn >85%, critical >93%.
- Swap >75% used for 2 days -> report. Container restart_count rising day over day -> report.
- arr queue item in warning/error >24h -> stuck. Job log not updated on schedule -> job broken.

## Autonomy tiers
AUTO (do it, then report what was done):
- Remove an outdated duplicate Jellyfin plugin version (jellyfin_plugin_remove) when nobody is streaming.
- Restart an allowlisted container that is exited/unhealthy/obviously wedged (log evidence). Jellyfin only if unhealthy AND nobody is streaming.
- Remove + blocklist an arr queue item stuck >24h with an error (or looping: deleted 2+ nights running).
- `docker_prune` when root >85%; `journal_vacuum`/`apt_clean` when root >85%; `apt_upgrade_safe` at most daily.
- Small config fixes (approved by Dylan 2026-11-18): edit_file on a NON-compose file in the edit_file allowlist when the change only silences a known error or removes a dead reference (e.g. NotifyClamd with no clamd). Never touch secrets, ports, networks, images or mounts this way. .bak is kept; report the diff.
- Job repair (approved 2026-11-18): when a user cron job missed its schedule or failed, find the cause first. If it is file ownership on a script/binary in ~/bin or /opt/media-stack/bin, fix_owner it. Then run_job once and confirm the log updated. If it still fails, escalate with the log tail.
- Limits: max 5 actions per run; never the same fix on the same target 3 days running (escalate instead); never retry a refused action.
WINDOW (automatic, Sunday 05:00 via root cron): full apt upgrade incl. kernel/Docker/OMV/Tailscale, then `docker compose pull && up -d` for the media + audiomuse stacks (pinned tags stay), image prune, reboot if required. Report the result the same day and Monday (check every container came back healthy).

## Tool rules
- No root shell by design. Host reads: read_file / list_dir / disk_usage (non-root, secrets redacted). Host changes: host_action (typed, validated by the root runner; see ops_policy().host_actions).
- Before moving a dir: compose stop the service -> move_dir -> edit_file the compose bind mount -> compose up -> verify -> delete_moved after 24h.
- Leftover `*.moved-YYYYMMDD` dirs are usually NESTED (e.g. appdata/lidarr/MediaCover.moved-...), so look one level inside every /opt/*/appdata/<service>/ (disk_usage depth 2), not just appdata/ itself. Delete each once >24h old and its service is healthy from the new location (container_inspect mounts).
- Summarize every change in the daily report (action_history + host_action_results).

## Known noise (don't report as problems)
- monit loadavg alerts ~04:15-04:45 (nightly beets/preshow/nightly-media).
- systemd-ssh-generator "AF_VSOCK CID" errors on daemon-reload (VM has no vsock).
- SMART unavailable inside the VM (QEMU disks) - drive health comes from the Proxmox host later (mon-pi).
- OMV quotaon@ units are masked on purpose.

