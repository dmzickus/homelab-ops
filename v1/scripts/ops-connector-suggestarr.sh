#!/usr/bin/env bash
# Patch 5: suggestarr_api tool + redact *_PSW / pwd fields. Rebuilds ops-mcp.
set -euo pipefail
F=/opt/ops/server/server.py
TS=$(date +%Y%m%d-%H%M%S)
sudo cp "$F" "$F.bak.$TS"
sudo python3 - "$F" <<'PY'
import sys, re
p = sys.argv[1]; s = open(p).read()
# 1) redaction: also catch PSW / pwd style names
s = s.replace('(api[_-]?key|apikey|token|password|passwd|secret|authorization)',
              '(api[_-]?key|apikey|token|password|passwd|psw|pwd|secret|authorization)')
# 2) new tool, inserted before the __main__ block
if "def suggestarr_api" not in s:
    tool = '''
@mcp.tool()
def suggestarr_api(path: str, method: str = "GET", params: dict | None = None, body: dict | list | None = None,
                   reason: str = "", keys: list[str] | None = None):
    """Call SuggestArr's API at http://suggestarr:5000/api/<path> (e.g. 'config/fetch', 'config/save', 'jobs',
    'jobs/<id>', 'jobs/<id>/run', 'jobs/history'). Reached from the Docker network (trusted CIDR, no key).
    GET is read-only; other methods are changes: logged, need a reason and must fit POLICY. Responses are redacted."""
    method = method.upper()
    gate = _change_gate(method, reason)
    if gate:
        return gate
    url = "http://suggestarr:5000/api/" + path.lstrip("/") + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    res = _svc_call(url, method, {}, body=body)
    if method != "GET":
        _log_action({"action": "suggestarr_api", "target": f"{method} {path}", "reason": reason,
                     "result": "ok" if not (isinstance(res, dict) and res.get("error")) else str(res)[:300]})
    return _shape(res, keys)

'''
    i = s.index('\nif __name__ == "__main__":')
    s = s[:i] + "\n" + tool + s[i:]
open(p, "w").write(s)
PY
sudo python3 -m py_compile "$F" && echo "patched server.py (backup $F.bak.$TS)"
cd /opt/ops && sudo docker compose up -d --build ops-mcp 2>&1 | tail -2 && sleep 5 && sudo docker compose ps ops-mcp
