"""Provision the IAM lab: directory entries, Keycloak realm, LDAP federation, roles and a least-privilege reader client.

Idempotent: running it again reuses existing objects. Requires the containers from deploy/docker-compose.yml and
deploy/.env (created by scripts/bootstrap.py). It writes the reader client secret into deploy/.env (git-ignored).

Usage: python scripts/seed_lab.py
"""
import json
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from ldap3 import ALL, HASHED_SALTED_SHA, MODIFY_REPLACE, Connection, Server
from ldap3.utils.hashed import hashed

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from iamlab import config  # noqa: E402

S = config.load()
DIRECTORY = json.loads((ROOT / "samples" / "directory.json").read_text(encoding="utf-8"))
PASSWORDS = config.lab_user_passwords()
BASE = DIRECTORY["base_dn"]
PLACEHOLDER_MEMBER = f"cn=admin,{BASE}"   # groupOfNames requires at least one member; the bind DN is used as a placeholder


def log(msg: str) -> None:
    print(msg, flush=True)


# ---------------- OpenLDAP ----------------
def seed_ldap() -> None:
    conn = Connection(Server(S.ldap_url, get_info=ALL), user=f"cn=admin,{BASE}", password=S.ldap_bind_password, auto_bind=True)

    def ensure(dn: str, attrs: dict) -> None:
        if conn.search(dn, "(objectClass=*)", attributes=["cn"]) and conn.entries:
            return
        if not conn.add(dn, attributes=attrs):
            raise RuntimeError(f"cannot add {dn}: {conn.result}")
        log(f"  added {dn}")

    ensure(f"ou=people,{BASE}", {"objectClass": ["organizationalUnit"], "ou": "people"})
    ensure(f"ou=groups,{BASE}", {"objectClass": ["organizationalUnit"], "ou": "groups"})
    for g in DIRECTORY["groups"]:
        ensure(f"cn={g['cn']},ou=groups,{BASE}", {"objectClass": ["groupOfNames"], "cn": g["cn"], "description": g["description"], "member": [PLACEHOLDER_MEMBER]})
    members: dict[str, list[str]] = {}
    for u in DIRECTORY["users"]:
        dn = f"uid={u['uid']},ou=people,{BASE}"
        ensure(dn, {"objectClass": ["inetOrgPerson"], "uid": u["uid"], "cn": u["cn"], "sn": u["sn"], "mail": u["mail"],
                    "userPassword": hashed(HASHED_SALTED_SHA, PASSWORDS[u["uid"]])})
        for g in u["groups"]:
            members.setdefault(g, []).append(dn)
    for g, dns in members.items():
        gdn = f"cn={g},ou=groups,{BASE}"
        conn.search(gdn, "(objectClass=*)", attributes=["member"])
        current = set(str(x) for x in conn.entries[0].member.values) if conn.entries else set()
        wanted = current | set(dns) | {PLACEHOLDER_MEMBER}
        if wanted != current:
            conn.modify(gdn, {"member": [(MODIFY_REPLACE, sorted(wanted))]})
            log(f"  group {g}: {len(wanted) - 1} member(s)")
    conn.unbind()


# ---------------- Keycloak ----------------
def kc_request(method: str, path: str, body=None, token: str | None = None, form: dict | None = None, ok_missing=False):
    url = S.kc_base + path
    data, headers = None, {}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            loc = r.headers.get("Location", "")
            return (json.loads(raw) if raw and raw[:1] in b"[{" else raw), loc
    except urllib.error.HTTPError as e:
        if ok_missing and e.code == 404:
            return None, ""
        if e.code == 409:
            return None, "exists"
        raise RuntimeError(f"Keycloak {method} {path} -> {e.code}: {e.read()[:200]!r}") from e


def wait_keycloak() -> None:
    for _ in range(90):
        try:
            with urllib.request.urlopen(S.kc_base + "/realms/master/.well-known/openid-configuration", timeout=3):
                return
        except OSError:
            time.sleep(2)
    raise RuntimeError("Keycloak did not become ready")


def admin_token() -> str:
    d, _ = kc_request("POST", "/realms/master/protocol/openid-connect/token",
                      form={"grant_type": "password", "client_id": "admin-cli", "username": S.kc_admin_user, "password": S.kc_admin_password})
    return d["access_token"]


def seed_keycloak() -> dict:
    t = admin_token()
    kc_request("POST", "/admin/realms", {"realm": S.kc_realm, "enabled": True, "displayName": "IAM Lab", "sslRequired": "none",
                                         "bruteForceProtected": True, "accessTokenLifespan": 900}, t)
    log("  realm ready")
    roles = ["platform-admin", "auditor", "helpdesk", "developer", "viewer"]
    for r in roles:
        kc_request("POST", f"/admin/realms/{S.kc_realm}/roles", {"name": r, "description": f"lab role {r}"}, t)
    # public client used for password-grant logins (lab only)
    kc_request("POST", f"/admin/realms/{S.kc_realm}/clients", {"clientId": DIRECTORY["lab_client"]["clientId"], "publicClient": True,
               "directAccessGrantsEnabled": True, "standardFlowEnabled": False, "enabled": True,
               "description": DIRECTORY["lab_client"]["description"]}, t)
    # least-privilege reader: confidential client with a service account that can only read users and groups
    reader_secret = secrets.token_urlsafe(32)
    _, status = kc_request("POST", f"/admin/realms/{S.kc_realm}/clients", {"clientId": "iamlab-reader", "publicClient": False, "serviceAccountsEnabled": True,
               "standardFlowEnabled": False, "directAccessGrantsEnabled": False, "secret": reader_secret,
               "description": "Read-only client used by the IAM lab API (view users and groups only)"}, t)
    clients, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/clients?clientId=iamlab-reader", token=t)
    cid = clients[0]["id"]
    if status == "exists":   # already created by an earlier run: rotate the secret so the stored value matches
        kc_request("PUT", f"/admin/realms/{S.kc_realm}/clients/{cid}", {**clients[0], "secret": reader_secret}, t)
    svc, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/clients/{cid}/service-account-user", token=t)
    rm, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/clients?clientId=realm-management", token=t)
    rm_id = rm[0]["id"]
    avail, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/users/{svc['id']}/role-mappings/clients/{rm_id}/available", token=t)
    wanted = [r for r in avail if r["name"] in ("view-users", "query-groups", "query-users")]
    if wanted:
        kc_request("POST", f"/admin/realms/{S.kc_realm}/users/{svc['id']}/role-mappings/clients/{rm_id}", wanted, t)
    current, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/users/{svc['id']}/role-mappings/clients/{rm_id}", token=t)
    log(f"  reader client roles: {sorted(r['name'] for r in current)}")
    # Keycloak groups mirror directory groups; realm roles are granted to the groups
    groups_by_name = {}
    for g in DIRECTORY["groups"]:
        gl, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/groups?search={g['cn']}", token=t)
        gid = next((x["id"] for x in gl if x["name"] == g["cn"]), None)
        if gid is None:
            kc_request("POST", f"/admin/realms/{S.kc_realm}/groups", {"name": g["cn"]}, t)
            gl, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/groups?search={g['cn']}", token=t)
            gid = next(x["id"] for x in gl if x["name"] == g["cn"])
        groups_by_name[g["cn"]] = gid
    policy = json.loads((ROOT / "iamlab" / "policy.json").read_text(encoding="utf-8"))
    for grp, role_names in policy["group_roles"].items():
        if grp not in groups_by_name:
            continue
        realm_roles, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/roles", token=t)
        mapping = [r for r in realm_roles if r["name"] in role_names]
        kc_request("POST", f"/admin/realms/{S.kc_realm}/groups/{groups_by_name[grp]}/role-mappings/realm", mapping, t)
    log("  group -> realm role mappings applied")
    # Provision IdP accounts from the directory (see docs: LDAP federation was attempted but login returned user_not_found)
    ldap_users = {u["uid"]: u for u in DIRECTORY["users"]}
    for uid, u in ldap_users.items():
        kc_request("POST", f"/admin/realms/{S.kc_realm}/users", {"username": uid, "enabled": True, "emailVerified": True, "email": u["mail"],
                   "firstName": u["cn"].split(" ")[0], "lastName": u["sn"], "requiredActions": []}, t)
        found, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/users?username={uid}&exact=true", token=t)
        kid = found[0]["id"]
        kc_request("PUT", f"/admin/realms/{S.kc_realm}/users/{kid}/reset-password", {"type": "password", "value": PASSWORDS[uid], "temporary": False}, t)
        for g in u["groups"]:
            kc_request("PUT", f"/admin/realms/{S.kc_realm}/users/{kid}/groups/{groups_by_name[g]}", token=t)
    log(f"  provisioned {len(ldap_users)} accounts with group memberships")
    # Keycloak-only account (deliberate finding: exists in the IdP, not in the directory)
    for acc in DIRECTORY["keycloak_only_accounts"]:
        kc_request("POST", f"/admin/realms/{S.kc_realm}/users", {"username": acc["username"], "enabled": acc["enabled"], "emailVerified": True,
                   "requiredActions": [], "attributes": {"note": [acc["note"]]}}, t)   # 409 if it exists (ignored)
        users, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/users?username={acc['username']}&exact=true", token=t)
        uid = users[0]["id"]
        kc_request("PUT", f"/admin/realms/{S.kc_realm}/users/{uid}/reset-password", {"type": "password", "value": PASSWORDS.get(acc["username"], secrets.token_urlsafe(16)), "temporary": False}, t)
        realm_roles, _ = kc_request("GET", f"/admin/realms/{S.kc_realm}/roles", token=t)
        kc_request("POST", f"/admin/realms/{S.kc_realm}/users/{uid}/role-mappings/realm", [r for r in realm_roles if r["name"] in acc["roles"]], t)
        log(f"  keycloak-only account {acc['username']} created")
    return {"reader_secret": reader_secret}


def write_reader_secret(secret: str) -> None:
    env = ROOT / "deploy" / ".env"
    lines = [l for l in env.read_text(encoding="utf-8").splitlines() if not l.startswith("IAMLAB_READER_SECRET=")]
    lines.append(f"IAMLAB_READER_SECRET={secret}")
    env.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    log("LDAP:")
    seed_ldap()
    log("Keycloak:")
    wait_keycloak()
    out = seed_keycloak()
    write_reader_secret(out["reader_secret"])
    log("done. Reader client secret stored in deploy/.env (git-ignored).")


if __name__ == "__main__":
    main()
