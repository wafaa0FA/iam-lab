"""Keycloak access: read-only admin calls (least-privilege reader client), password-grant login, JWT verification."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

import jwt


class KeycloakError(RuntimeError):
    pass


class InvalidCredentials(KeycloakError):
    pass


@dataclass
class KcUser:
    id: str
    username: str
    enabled: bool
    email: str
    groups: list[str]
    otp_enrolled: bool
    realm_roles: list[str]


class Keycloak:
    def __init__(self, base: str, realm: str, reader_id: str, reader_secret: str, client_id: str = "iamlab-api", timeout: int = 10) -> None:
        self.base = base.rstrip("/")
        self.realm = realm
        self.reader_id = reader_id
        self.reader_secret = reader_secret
        self.client_id = client_id
        self.timeout = timeout
        self._token: tuple[str, float] | None = None
        self._jwks: jwt.PyJWKClient | None = None

    @property
    def issuer(self) -> str:
        return f"{self.base}/realms/{self.realm}"

    # ---- low level
    def _post_form(self, path: str, form: dict[str, str]) -> dict[str, Any]:
        req = urllib.request.Request(self.base + path, data=urllib.parse.urlencode(form).encode(), method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise KeycloakError(f"token request failed with HTTP {e.code}") from e
        except OSError as e:
            raise KeycloakError(f"identity provider unreachable: {type(e).__name__}") from e

    def _get(self, path: str, token: str) -> Any:
        req = urllib.request.Request(self.base + path, headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise KeycloakError(f"admin read {path.split('?')[0]} denied or failed (HTTP {e.code})") from e
        except OSError as e:
            raise KeycloakError(f"identity provider unreachable: {type(e).__name__}") from e

    def reader_token(self) -> str:
        """Client-credentials token of the read-only reader client (cached until shortly before expiry)."""
        if self._token and self._token[1] > time.time() + 30:
            return self._token[0]
        d = self._post_form(f"/realms/{self.realm}/protocol/openid-connect/token",
                            {"grant_type": "client_credentials", "client_id": self.reader_id, "client_secret": self.reader_secret})
        self._token = (d["access_token"], time.time() + int(d.get("expires_in", 60)))
        return self._token[0]

    def admin_get(self, path: str) -> Any:
        return self._get(f"/admin/realms/{self.realm}{path}", self.reader_token())

    # ---- directory-level reads used by the assessment
    def users(self) -> list[KcUser]:
        out = []
        for u in self.admin_get("/users?max=1000"):
            groups = [g["name"] for g in self.admin_get(f"/users/{u['id']}/groups")]
            creds = self.admin_get(f"/users/{u['id']}/credentials")
            roles = [r["name"] for r in self.admin_get(f"/users/{u['id']}/role-mappings/realm")]
            out.append(KcUser(u["id"], u["username"], bool(u.get("enabled")), u.get("email", ""), sorted(groups),
                              any(c.get("type") == "otp" for c in creds), sorted(roles)))
        return sorted(out, key=lambda x: x.username)

    def reader_can_read(self, path: str) -> bool:
        try:
            self.admin_get(path)
            return True
        except KeycloakError:
            return False

    # ---- authentication
    def password_login(self, username: str, password: str) -> dict[str, Any]:
        form = {"grant_type": "password", "client_id": self.client_id, "username": username, "password": password, "scope": "openid"}
        try:
            return self._post_form(f"/realms/{self.realm}/protocol/openid-connect/token", form)
        except KeycloakError as e:
            if "HTTP 401" in str(e) or "HTTP 400" in str(e):
                raise InvalidCredentials("invalid username or password") from e
            raise

    def verify(self, token: str) -> dict[str, Any]:
        """Verify signature (RS256 via the realm JWKS), issuer and expiry. Raises jwt exceptions on failure."""
        if self._jwks is None:
            self._jwks = jwt.PyJWKClient(f"{self.issuer}/protocol/openid-connect/certs", cache_keys=True)
        key = self._jwks.get_signing_key_from_jwt(token).key
        return jwt.decode(token, key, algorithms=["RS256"], issuer=self.issuer, options={"verify_aud": False})
