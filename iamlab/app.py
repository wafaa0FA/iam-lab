"""FastAPI application: identity overview, login, token-protected RBAC checks, assessment and audit."""
from __future__ import annotations

from pathlib import Path

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, audit, config
from .assessment import Identity, assess, identity_view
from .directory import Directory, DirectoryError
from .keycloak import InvalidCredentials, Keycloak, KeycloakError
from .rbac import Policy, check, effective_permissions

STATIC = Path(__file__).parent / "static"


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class AccessIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    permission: str = Field(min_length=3, max_length=64, pattern=r"^[a-z\-]+:[a-z\-]+$")


def create_app(settings: config.Settings | None = None, directory: Directory | None = None, keycloak: Keycloak | None = None,
               policy: Policy | None = None, audit_path: str | None = None) -> FastAPI:
    s = settings or config.load()
    pol = policy or Policy.load(s.policy_path)
    ad = directory or Directory(s.ldap_url, s.ldap_base, s.ldap_bind_dn, s.ldap_bind_password)
    kc = keycloak or Keycloak(s.kc_base, s.kc_realm, "iamlab-reader", _reader_secret(), s.kc_client_id)
    log_path = audit_path or s.audit_path
    app = FastAPI(title="IAM Lab", version=__version__)
    app.state.policy, app.state.directory, app.state.keycloak = pol, ad, kc

    def ip(req: Request) -> str:
        return req.client.host if req.client else ""

    def current_claims(authorization: str | None = Header(default=None)) -> dict:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "bearer token required")
        try:
            return kc.verify(authorization.split(" ", 1)[1].strip())
        except jwt.PyJWTError as exc:
            raise HTTPException(401, f"token rejected: {type(exc).__name__}")
        except KeycloakError:
            raise HTTPException(503, "identity provider unavailable")

    def require(permission: str):
        def dep(req: Request, claims: dict = Depends(current_claims)) -> dict:
            roles = (claims.get("realm_access") or {}).get("roles", [])
            granted = {p for r in roles for p in pol.role_permissions.get(r, [])}
            who = claims.get("preferred_username", "?")
            if permission not in granted:
                audit.record(log_path, "authorization-denied", actor=who, permission=permission, ip=ip(req))
                raise HTTPException(403, f"requires permission {permission}")
            return claims
        return dep

    def ldap_users() -> list:
        try:
            return ad.users()
        except DirectoryError as exc:
            raise HTTPException(503, str(exc))

    def kc_users() -> dict:
        try:
            return {u.username: u for u in kc.users()}
        except KeycloakError as exc:
            raise HTTPException(503, str(exc))

    def build_identities() -> list[Identity]:
        dir_users = {u.uid: u for u in ldap_users()}
        kcu = kc_users()
        ids = []
        for uid in sorted(set(dir_users) | set(kcu)):
            du, ku = dir_users.get(uid), kcu.get(uid)
            ids.append(Identity(uid=uid, groups=du.groups if du else [], in_directory=du is not None,
                                kc_enabled=ku.enabled if ku else None, kc_groups=ku.groups if ku else [],
                                mfa_enrolled=ku.otp_enrolled if ku else None,
                                kc_only_roles=ku.realm_roles if (ku and du is None) else []))
        return ids

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "realm": s.kc_realm}

    @app.get("/api/policy")
    def policy_view():
        return {"group_roles": pol.group_roles, "role_permissions": pol.role_permissions, "privileged_roles": pol.privileged_roles,
                "require_mfa_for_roles": pol.require_mfa_for_roles, "separation_of_duties": pol.separation_of_duties}

    @app.get("/api/identities")
    def identities():
        return [identity_view(pol, i) for i in build_identities()]

    @app.post("/api/auth/login")
    def login(p: LoginIn, req: Request):
        try:
            tokens = kc.password_login(p.username, p.password)
        except InvalidCredentials:
            audit.record(log_path, "login-failed", subject=p.username, result="failure", ip=ip(req))
            raise HTTPException(401, "invalid username or password")
        except KeycloakError as exc:
            raise HTTPException(503, str(exc))
        try:
            claims = kc.verify(tokens["access_token"])
        except jwt.PyJWTError as exc:
            raise HTTPException(502, f"issued token failed verification: {type(exc).__name__}")
        audit.record(log_path, "login-succeeded", subject=p.username, result="success", ip=ip(req))
        return {"access_token": tokens["access_token"], "expires_in": tokens.get("expires_in"), "claims": _claims_view(claims)}

    @app.get("/api/auth/me")
    def me(claims: dict = Depends(current_claims)):
        return _claims_view(claims)

    @app.post("/api/access/check")
    def access_check(p: AccessIn, req: Request, claims: dict = Depends(require("access:check"))):
        target = {u.uid: u for u in ldap_users()}.get(p.username)
        if target is None:
            audit.record(log_path, "access-check", actor=claims.get("preferred_username"), subject=p.username,
                         permission=p.permission, decision="deny", reason="no directory record", ip=ip(req))
            return {"username": p.username, "permission": p.permission, "allowed": False,
                    "reasons": ["no directory record for this user"], "granting_groups": [], "granting_roles": []}
        kc_account = kc_users().get(p.username)
        mfa = bool(kc_account and kc_account.otp_enrolled)
        d = check(pol, target.groups, p.permission, mfa=mfa)
        audit.record(log_path, "access-check", actor=claims.get("preferred_username"), subject=p.username, permission=p.permission,
                     decision="allow" if d.allowed else "deny", reason=d.reasons[0], ip=ip(req))
        return {"username": p.username, "permission": p.permission, "allowed": d.allowed, "reasons": d.reasons,
                "granting_groups": d.granting_groups, "granting_roles": d.granting_roles, "mfa_enrolled": mfa,
                "effective_permissions": sorted(effective_permissions(pol, target.groups))}

    @app.get("/api/assessment")
    def assessment(req: Request, claims: dict = Depends(require("assessment:run"))):
        ids = build_identities()
        probe = {"can_read_clients": kc.reader_can_read("/clients")}   # admin_get adds the realm prefix
        findings = assess(pol, ids, probe)
        audit.record(log_path, "assessment-run", actor=claims.get("preferred_username"), result=f"{len(findings)} findings", ip=ip(req))
        counts = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {"identities": len(ids), "findings": [f.__dict__ for f in findings], "counts": counts,
                "reader_probe": probe, "checked": ["directory membership (LDAP)", "identity-provider accounts and MFA (Keycloak)",
                                                  "policy (RBAC, separation of duties, contractor rule)", "reader client scope (live probe)"]}

    @app.get("/api/audit")
    def audit_log(claims: dict = Depends(require("audit:read"))):
        return audit.read(log_path)

    if (STATIC / "index.html").exists():
        app.mount("/static", StaticFiles(directory=STATIC), name="static")

        @app.get("/")
        def index():
            return FileResponse(STATIC / "index.html")
    return app


def _claims_view(c: dict) -> dict:
    return {"subject": c.get("sub"), "username": c.get("preferred_username"), "email": c.get("email"),
            "roles": (c.get("realm_access") or {}).get("roles", []), "issuer": c.get("iss"), "expires": c.get("exp"),
            "amr": c.get("amr", []), "mfa": any(a in ("otp", "totp", "mfa") for a in c.get("amr", []))}


def _reader_secret() -> str:
    import os
    return os.environ.get("IAMLAB_READER_SECRET", "")
