"""Apply Blue's containment.json to nginx within 5 seconds (runs inside the lab proxy).

Loop every 2 s: when the file's revision changes, render the nginx include with the
same code Blue uses for retests (``vpatch.py``), test it with ``nginx -t``, then reload.
A bad file never breaks the proxy: on any error the previous config is restored.
stdlib only, so the proxy image stays small.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from vpatch import render_nginx  # noqa: E402 - copied next to this file in the image

SRC = Path(os.environ.get("CONTAINMENT_FILE", "/var/lib/blue/containment.json"))
DST = Path(os.environ.get("CONTAINMENT_CONF", "/etc/nginx/blue/containment.conf"))
INTERVAL = float(os.environ.get("SYNC_INTERVAL_SEC", "2"))


def log(event: str, **kw) -> None:
    print(json.dumps({"service": "lab-proxy", "event": event, **kw}), flush=True)


def apply(doc: dict) -> bool:
    DST.parent.mkdir(parents=True, exist_ok=True)
    backup = DST.with_suffix(".bak")
    if DST.exists():
        shutil.copyfile(DST, backup)
    tmp = DST.with_suffix(".tmp")
    tmp.write_text(render_nginx(doc), encoding="utf-8")
    os.replace(tmp, DST)
    if subprocess.run(["nginx", "-t", "-q"], check=False).returncode != 0:  # noqa: S603,S607
        if backup.exists():
            os.replace(backup, DST)
        log("config_rejected", revision=doc.get("revision"))
        return False
    subprocess.run(["nginx", "-s", "reload"], check=False)  # noqa: S603,S607
    log("applied", revision=doc.get("revision"), rules=len(doc.get("rules", [])))
    return True


def main() -> None:
    if not DST.exists():
        DST.parent.mkdir(parents=True, exist_ok=True)
        DST.write_text(render_nginx({"revision": 0, "rules": []}), encoding="utf-8")
    if len(sys.argv) > 1 and sys.argv[1] == "--init":
        return
    current = -1
    while True:
        try:
            if SRC.is_file():
                doc = json.loads(SRC.read_text(encoding="utf-8"))
                rev = int(doc.get("revision", 0))
                if rev > current and apply(doc):
                    current = rev
        except (ValueError, OSError) as exc:
            log("read_failed", error=str(exc))
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
