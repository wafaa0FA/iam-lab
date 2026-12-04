"""OpenLDAP directory access (read via the lab's bind account; seeding is in seed_lab.py)."""
from __future__ import annotations

from dataclasses import dataclass, field

from ldap3 import ALL, Connection, Server
from ldap3.core.exceptions import LDAPException


class DirectoryError(RuntimeError):
    pass


@dataclass
class DirUser:
    uid: str
    cn: str
    mail: str
    groups: list[str] = field(default_factory=list)


class Directory:
    def __init__(self, url: str, base: str, bind_dn: str, password: str, timeout: int = 5) -> None:
        self.base = base
        self._server = Server(url, get_info=ALL, connect_timeout=timeout)
        self._bind = (bind_dn, password)
        self._timeout = timeout

    def _conn(self) -> Connection:
        try:
            c = Connection(self._server, user=self._bind[0], password=self._bind[1], auto_bind=True, receive_timeout=self._timeout)
        except LDAPException as exc:
            raise DirectoryError(f"directory unreachable or bind failed: {type(exc).__name__}") from exc
        return c

    def users(self) -> list[DirUser]:
        c = self._conn()
        try:
            c.search(f"ou=people,{self.base}", "(objectClass=inetOrgPerson)", attributes=["uid", "cn", "mail"])
            users = {str(e.uid.value): DirUser(str(e.uid.value), str(e.cn.value), str(e.mail.value or "")) for e in c.entries}
            c.search(f"ou=groups,{self.base}", "(objectClass=groupOfNames)", attributes=["cn", "member"])
            for g in c.entries:
                gname = str(g.cn.value)
                for dn in g.member.values:
                    uid = str(dn).split(",", 1)[0].split("=", 1)[1]
                    if uid in users:
                        users[uid].groups.append(gname)
            return sorted(users.values(), key=lambda u: u.uid)
        except LDAPException as exc:
            raise DirectoryError(f"directory query failed: {type(exc).__name__}") from exc
        finally:
            c.unbind()

    def groups(self) -> list[str]:
        c = self._conn()
        try:
            c.search(f"ou=groups,{self.base}", "(objectClass=groupOfNames)", attributes=["cn"])
            return sorted(str(e.cn.value) for e in c.entries)
        finally:
            c.unbind()
