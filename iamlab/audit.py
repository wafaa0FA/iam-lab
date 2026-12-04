"""Append-only audit log (JSON lines). Passwords and tokens are never written."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path

_LOCK = threading.Lock()
SAFE_KEYS = {"event", "actor", "subject", "permission", "decision", "reason", "result", "ip", "detail"}


def record(path: str | Path, event: str, **fields) -> None:
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event}
    rec.update({k: v for k, v in fields.items() if k in SAFE_KEYS})
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK, p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def read(path: str | Path, limit: int = 200) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    lines = p.read_text(encoding="utf-8").splitlines()[-max(1, min(limit, 1000)):]
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return list(reversed(out))
