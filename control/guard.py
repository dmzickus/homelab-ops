#!/usr/bin/python3
"""Stops common catastrophic mistakes. A safety net, not a sandbox: root is still root."""
import json
import re
import sys

RULES = [
    (r"\b(mkfs(\.\w+)?|wipefs|sfdisk|fdisk|sgdisk|parted|blkdiscard|lvremove|lvreduce|vgremove|pvremove|shred)\b", "disk changes"),
    (r"\bdd\b.*\bof=/dev/", "writing to a raw disk"),
    (r"\bufw\s+(--force\s+)?(disable|reset)\b", "turning off the firewall"),
    (r"\btailscale\s+(down|logout|funnel|serve)\b|\bcloudflared\s+(tunnel|access|service)\b", "remote access or public exposure"),
    (r"\bsystemctl\b.*\b(stop|disable|mask|kill)\b.*\b(control|cloudflared|tailscaled|ssh)", "stopping remote access"),
    (r"\brm\b.*\s/(srv/backups|opt/control|etc/cloudflared)\b", "deleting a protected folder"),
    (r"\brm\b.*\s/(boot|etc|usr|var|home|opt|srv)/?(\s|\*|$)", "deleting a protected folder"),
    (r"\brm\s+-\S*\s+/(\s|\*|$)", "deleting the whole system"),
]

command = json.load(sys.stdin)["tool_input"]["command"]
for pattern, why in RULES:
    if re.search(pattern, command):
        print(f"Blocked: {why}. Do not work around this. Ask the owner to do it.", file=sys.stderr)
        sys.exit(2)
