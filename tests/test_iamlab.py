import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from iamlab.assessment import Identity, assess
from iamlab.rbac import Policy, check, effective_permissions, roles_for
from iamlab.app import create_app
from iamlab import audit, config

ROOT = Path(__file__).resolve().parent.parent
POLICY = Policy.load(ROOT / "iamlab" / "policy.json")
LIVE = os.environ.get("IAMLAB_LIVE") == "1"


# ---------------- RBAC ----------------
def test_policy_loads_and_validates():
    assert POLICY.group_roles["it-admins"] == ["platform-admin"]
    assert "platform-admin" in POLICY.privileged_roles


def test_policy_rejects_undefined_role(tmp_path):
    bad = tmp_path / "p.json"
    bad.write_text(json.dumps({"group_roles": {"g": ["nope"]}, "role_permissions": {"viewer": ["x:y"]}}))
    with pytest.raises(Exception, match="undefined role"):
        Policy.load(bad)


def test_policy_rejects_single_group_sod(tmp_path):
    bad = tmp_path / "p.json"
    bad.write_text(json.dumps({"group_roles": {}, "role_permissions": {}, "separation_of_duties": [{"name": "x", "groups": ["a"]}]}))
    with pytest.raises(Exception, match="at least two"):
        Policy.load(bad)


def test_default_deny_for_unknown_group_and_permission():
    d = check(POLICY, [], "directory:read")
    assert not d.allowed and "no role" in d.reasons[0]
    assert not check(POLICY, ["finance"], "deploy:staging").allowed


def test_least_privilege_viewer_and_developer():
    assert check(POLICY, ["finance"], "directory:read").allowed
    assert not check(POLICY, ["finance"], "directory:write").allowed
    assert check(POLICY, ["developers"], "deploy:staging").granting_groups == ["developers"]


def test_mfa_required_for_privileged_roles():
    no_mfa = check(POLICY, ["it-admins"], "directory:write", mfa=False)
    assert not no_mfa.allowed and "multi-factor" in no_mfa.reasons[0]
    assert check(POLICY, ["it-admins"], "directory:write", mfa=True).allowed
    assert check(POLICY, ["developers"], "deploy:staging", mfa=False).allowed   # not an MFA-required role


def test_group_union_and_explanations():
    perms = effective_permissions(POLICY, ["developers", "auditors"])
    assert "audit:read" in perms and "deploy:staging" in perms
    assert roles_for(POLICY, ["developers", "auditors"]) == {"developer": ["developers"], "auditor": ["auditors"]}


# ---------------- assessment (pure) ----------------
def ident(**kw):
    base = dict(uid="u", groups=[], in_directory=True, kc_enabled=True, kc_groups=[], mfa_enrolled=True, kc_only_roles=[])
    base.update(kw)
    return Identity(**base)


def ids_of(findings):
    return sorted({(f.id, f.subject) for f in findings})


def test_orphan_directory_account():
    f = assess(POLICY, [ident(uid="heidi", groups=[], kc_groups=[])], {})
    assert ids_of(f) == [("IAM-001", "heidi")]


def test_unmanaged_privileged_idp_account_is_critical():
    f = assess(POLICY, [ident(uid="legacy", in_directory=False, kc_groups=[], mfa_enrolled=False, kc_only_roles=["platform-admin"])], {})
    crit = [x for x in f if x.id == "IAM-002"]
    assert crit and crit[0].severity == "critical"
    assert not any(x.id == "IAM-001" for x in f)            # not reported as an orphan: it is not in the directory at all


def test_contractor_with_privilege_and_no_mfa():
    f = assess(POLICY, [ident(uid="frank", groups=["contractors", "it-admins"], kc_groups=["contractors", "it-admins"], mfa_enrolled=False)], {})
    kinds = {x.id: x.severity for x in f}
    assert kinds["IAM-003"] == "critical" and kinds["IAM-004"] == "high"


def test_mfa_finding_only_for_privileged_or_mfa_roles():
    assert not any(x.id == "IAM-004" for x in assess(POLICY, [ident(groups=["developers"], mfa_enrolled=False, kc_groups=["developers"])], {}))
    assert any(x.id == "IAM-004" for x in assess(POLICY, [ident(groups=["helpdesk"], mfa_enrolled=False, kc_groups=["helpdesk"])], {}))


def test_separation_of_duties_conflict_and_drift():
    f = assess(POLICY, [ident(uid="grace", groups=["developers", "auditors"], kc_groups=["developers"])], {})
    assert ("IAM-005", "grace") in ids_of(f) and ("IAM-006", "grace") in ids_of(f)


def test_no_findings_for_clean_identity():
    assert assess(POLICY, [ident(groups=["developers"], kc_groups=["developers"], mfa_enrolled=True)], {}) == []


def test_reader_overscope_finding_only_when_probe_positive():
    assert any(x.id == "IAM-007" for x in assess(POLICY, [], {"can_read_clients": True}))
    assert not any(x.id == "IAM-007" for x in assess(POLICY, [], {"can_read_clients": False}))


def test_findings_are_sorted_by_severity():
    f = assess(POLICY, [ident(uid="a", groups=[], kc_groups=[]), ident(uid="b", in_directory=False, kc_enabled=True, kc_only_roles=["platform-admin"], kc_groups=[], mfa_enrolled=False)], {"can_read_clients": True})
    order = [x.severity for x in f]
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    assert order == sorted(order, key=lambda s: rank[s])


# ---------------- audit ----------------
def test_audit_never_records_secrets(tmp_path):
    p = tmp_path / "a.jsonl"
    audit.record(p, "login-failed", subject="alice", password="hunter2", token="abc", result="failure")
    text = p.read_text()
    assert "hunter2" not in text and "abc" not in text and "login-failed" in text
    assert audit.read(p)[0]["subject"] == "alice"


# ---------------- API with fakes ----------------
class FakeDirectory:
    def __init__(self, users):
        self._u = users

    def users(self):
        return self._u


class FakeKc:
    def __init__(self, users=None, valid=None, reader_clients=False):
        self._u = users or []
        self.valid = valid or {}
        self.reader_clients = reader_clients
        self.issuer = "http://idp/realms/lab"

    def users(self):
        return self._u

    def reader_can_read(self, path):
        return self.reader_clients

    def password_login(self, username, password):
        from iamlab.keycloak import InvalidCredentials
        if self.valid.get(username) != password:
            raise InvalidCredentials("bad")
        return {"access_token": f"tok-{username}", "expires_in": 300}

    def verify(self, token):
        import jwt
        if not token.startswith("tok-"):
            raise jwt.InvalidTokenError("not a token this fake issued")
        user = token.replace("tok-", "")
        roles = {"alice": ["platform-admin"], "carol": ["auditor"], "dave": ["helpdesk"], "bob": ["developer"]}.get(user, [])
        return {"sub": user, "preferred_username": user, "realm_access": {"roles": roles}, "amr": ["pwd"]}


def fake_dir_users():
    from iamlab.directory import DirUser
    return [DirUser("alice", "Alice", "a@x", ["it-admins"]), DirUser("bob", "Bob", "b@x", ["developers"]),
            DirUser("carol", "Carol", "c@x", ["auditors"]), DirUser("dave", "Dave", "d@x", ["helpdesk"]),
            DirUser("frank", "Frank", "f@x", ["contractors", "it-admins"]), DirUser("heidi", "Heidi", "h@x", [])]


def fake_kc_users():
    from iamlab.keycloak import KcUser
    return [KcUser("1", "alice", True, "", ["it-admins"], True, ["platform-admin"]),
            KcUser("2", "bob", True, "", ["developers"], False, ["developer"]),
            KcUser("3", "carol", True, "", ["auditors"], False, ["auditor"]),
            KcUser("4", "dave", True, "", ["helpdesk"], False, ["helpdesk"]),
            KcUser("5", "frank", True, "", ["contractors", "it-admins"], False, ["platform-admin"]),
            KcUser("6", "heidi", True, "", [], False, []),
            KcUser("7", "legacy-svc", True, "", [], False, ["platform-admin"])]


@pytest.fixture()
def client(tmp_path):
    valid = {"alice": "a-pass", "carol": "c-pass", "dave": "d-pass", "bob": "b-pass"}
    app = create_app(settings=config.Settings(), directory=FakeDirectory(fake_dir_users()),
                     keycloak=FakeKc(fake_kc_users(), valid, reader_clients=True), policy=POLICY, audit_path=str(tmp_path / "audit.jsonl"))
    return TestClient(app)


def login(c, u, p):
    return c.post("/api/auth/login", json={"username": u, "password": p})


def bearer(c, u, p):
    return {"Authorization": "Bearer " + login(c, u, p).json()["access_token"]}


def test_login_success_and_failure_audited(client, tmp_path):
    assert login(client, "alice", "a-pass").status_code == 200
    assert login(client, "alice", "wrong").status_code == 401
    events = [r["event"] for r in audit.read(tmp_path / "audit.jsonl")]
    assert "login-succeeded" in events and "login-failed" in events


def test_protected_routes_require_token_and_permission(client):
    assert client.get("/api/assessment").status_code == 401
    assert client.get("/api/assessment", headers={"Authorization": "Bearer garbage"}).status_code == 401
    assert client.get("/api/assessment", headers=bearer(client, "carol", "c-pass")).status_code == 200   # auditor
    assert client.get("/api/audit", headers=bearer(client, "dave", "d-pass")).status_code == 403          # helpdesk
    assert client.get("/api/audit", headers=bearer(client, "alice", "a-pass")).status_code == 200


def test_access_check_explains_decision(client):
    h = bearer(client, "alice", "a-pass")
    r = client.post("/api/access/check", json={"username": "bob", "permission": "deploy:staging"}, headers=h).json()
    assert r["allowed"] is True and r["granting_groups"] == ["developers"]
    r2 = client.post("/api/access/check", json={"username": "frank", "permission": "directory:write"}, headers=h).json()
    assert r2["allowed"] is False and "multi-factor" in r2["reasons"][0]
    r3 = client.post("/api/access/check", json={"username": "ghost", "permission": "directory:read"}, headers=h).json()
    assert r3["allowed"] is False and "no directory record" in r3["reasons"][0]
    assert client.post("/api/access/check", json={"username": "x", "permission": "bad permission"}, headers=h).status_code == 422


def test_assessment_result_shape(client):
    a = client.get("/api/assessment", headers=bearer(client, "alice", "a-pass")).json()
    ids = {f["id"] for f in a["findings"]}
    assert {"IAM-001", "IAM-002", "IAM-003", "IAM-007"} <= ids
    assert a["counts"]["critical"] >= 2 and a["reader_probe"] == {"can_read_clients": True}


def test_identities_merge_sources(client):
    rows = {r["uid"]: r for r in client.get("/api/identities").json()}
    assert rows["legacy-svc"]["in_directory"] is False and rows["legacy-svc"]["kc_only_roles"] == ["platform-admin"]
    assert rows["alice"]["mfa_enrolled"] is True and "platform-admin" in rows["alice"]["roles"]
    assert "directory:write" in rows["legacy-svc"]["permissions"]      # IdP-only account: permissions from its realm roles
    assert "directory:write" in rows["alice"]["permissions"]


def test_identity_provider_outage_is_503(tmp_path):
    class Down(FakeKc):
        def users(self):
            from iamlab.keycloak import KeycloakError
            raise KeycloakError("identity provider unreachable: OSError")
    app = create_app(settings=config.Settings(), directory=FakeDirectory(fake_dir_users()), keycloak=Down(), policy=POLICY,
                     audit_path=str(tmp_path / "a.jsonl"))
    assert TestClient(app).get("/api/identities").status_code == 503


def test_directory_outage_is_503(tmp_path):
    from iamlab.directory import DirectoryError

    class DownDir(FakeDirectory):
        def users(self):
            raise DirectoryError("directory unreachable")
    app = create_app(settings=config.Settings(), directory=DownDir([]), keycloak=FakeKc(fake_kc_users()), policy=POLICY,
                     audit_path=str(tmp_path / "a.jsonl"))
    assert TestClient(app).get("/api/identities").status_code == 503


def test_policy_view_exposes_no_credentials(client):
    body = client.get("/api/policy").text.lower()
    assert "secret" not in body and "bindcredential" not in body and "client_secret" not in body
    assert "password:reset-request" in body                  # a permission name, not a credential


# ---------------- live (real containers) ----------------
live = pytest.mark.skipif(not LIVE, reason="set IAMLAB_LIVE=1 with the Docker lab running and seeded")


@live
def test_live_login_assessment_and_reader_limits():
    from iamlab.keycloak import Keycloak
    s = config.load()
    c = TestClient(create_app(audit_path=str(ROOT / "data" / "test-audit.jsonl")))
    pw = config.lab_user_passwords()
    assert login(c, "alice", pw["alice"]).status_code == 200
    assert login(c, "alice", "not-the-password").status_code == 401
    a = c.get("/api/assessment", headers=bearer(c, "alice", pw["alice"])).json()
    assert any(f["id"] == "IAM-002" and f["subject"] == "legacy-svc" for f in a["findings"])
    assert a["reader_probe"]["can_read_clients"] is True          # measured: the reader client over-reads client config
    kc = Keycloak(s.kc_base, s.kc_realm, "iamlab-reader", _read_secret())
    # the reader may not create users
    import urllib.request
    import urllib.error
    req = urllib.request.Request(s.kc_base + f"/admin/realms/{s.kc_realm}/users", data=json.dumps({"username": "probe-x"}).encode(),
                                 method="POST", headers={"Authorization": "Bearer " + kc.reader_token(), "Content-Type": "application/json"})
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req, timeout=20)
    assert e.value.code == 403


def _read_secret() -> str:
    env = ROOT / "deploy" / ".env"
    for line in env.read_text().splitlines():
        if line.startswith("IAMLAB_READER_SECRET="):
            return line.split("=", 1)[1]
    raise RuntimeError("reader secret missing; run scripts/seed_lab.py")
