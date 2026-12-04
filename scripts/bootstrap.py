"""Generate lab secrets (git-ignored) and write deploy/.env.

Creates:
  deploy/.env              container admin passwords (used by docker compose)
  deploy/.lab-users.json   passwords of the synthetic lab users (used by seed_lab.py)
Existing files are never overwritten, so re-running is safe.
"""
import json
import secrets
import string
from pathlib import Path

DEPLOY = Path(__file__).resolve().parent.parent / "deploy"
ALPHABET = string.ascii_letters + string.digits + "!#%+-_=?"


def pw(n: int = 24) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(n))


def main() -> None:
    env = DEPLOY / ".env"
    if not env.exists():
        env.write_text(f"LDAP_ADMIN_PASSWORD={pw()}\nKC_ADMIN_PASSWORD={pw()}\n", encoding="utf-8")
        print("wrote", env)
    users = DEPLOY / ".lab-users.json"
    if not users.exists():
        sample = json.loads((Path(__file__).resolve().parent.parent / "samples" / "directory.json").read_text(encoding="utf-8"))
        creds = {u["uid"]: pw(20) for u in sample["users"]}
        users.write_text(json.dumps(creds, indent=1), encoding="utf-8")
        print("wrote", users, "with", len(creds), "synthetic passwords")


if __name__ == "__main__":
    main()
