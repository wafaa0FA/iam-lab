"""Configuration. Secrets are read from the environment (deploy/.env is loaded for local runs). No secret is hard-coded."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())


@dataclass(frozen=True)
class Settings:
    ldap_url: str = "ldap://127.0.0.1:1389"
    ldap_base: str = "dc=lab,dc=example"
    ldap_bind_dn: str = "cn=admin,dc=lab,dc=example"
    ldap_bind_password: str = ""
    kc_base: str = "http://127.0.0.1:8180"
    kc_realm: str = "lab"
    kc_admin_user: str = "lab-admin"
    kc_admin_password: str = ""
    kc_client_id: str = "iamlab-api"
    audit_path: str = str(ROOT / "data" / "audit.jsonl")
    policy_path: str = str(ROOT / "iamlab" / "policy.json")


def load() -> Settings:
    _load_dotenv(ROOT / "deploy" / ".env")
    e = os.environ
    return Settings(
        ldap_url=e.get("IAMLAB_LDAP_URL", Settings.ldap_url),
        ldap_bind_password=e.get("LDAP_ADMIN_PASSWORD", ""),
        kc_base=e.get("IAMLAB_KC_BASE", Settings.kc_base),
        kc_admin_password=e.get("KC_ADMIN_PASSWORD", ""),
        audit_path=e.get("IAMLAB_AUDIT_PATH", Settings.audit_path),
    )


def lab_user_passwords() -> dict[str, str]:
    p = ROOT / "deploy" / ".lab-users.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
