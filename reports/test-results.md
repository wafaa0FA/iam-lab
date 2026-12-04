# Test results - IAM Lab 0.1.0

Environment: Windows 11 (10.0.26300), Python 3.13.17, Docker Desktop 29.10, OpenLDAP `osixia/openldap:1.5.0`, Keycloak `26.0`, FastAPI, ldap3 2.9, PyJWT, cryptography 50, Edge via Playwright. Date: 2026-12-02.

| Check | Command | Result |
|---|---|---|
| Offline suite (fakes) | `python -m pytest -q` | 24 passed, 2 skipped (live + mocked E2E gated) |
| Live suite (real containers) | `IAMLAB_LIVE=1 python -m pytest -q` | 1 passed |
| Browser E2E (live API) | `IAMLAB_E2E=1 python -m pytest tests/e2e -q` | 1 passed (sign-in, failed sign-in, assessment, access check, audit) |
| Dependency audit | `pip-audit -r requirements.txt` | Initially flagged cryptography 49.0.0 (PYSEC-2026-3552); upgraded to 50.x; now no known vulnerabilities |
| Secret scan | `gitleaks git .` / `gitleaks dir .` | Repository history: no leaks. Working tree: one finding in `deploy/.env` (generated local secrets, git-ignored, never committed) |

Live measurements (recorded, not assumed):
- Password login for alice succeeded; wrong password returned 401 and was audited without the password.
- Token verification: RS256 signature checked against the realm JWKS; issuer enforced.
- The reader client (client credentials) can read users, groups, roles, clients and realm settings in `lab`; it is denied the `master` realm, and a POST to create a user returned 403.
- Assessment on the seeded lab: 2 critical, 7 high, 1 medium, 1 low (11 findings) - the expected seeded anomalies (IdP-only privileged account, contractor with privilege, separation-of-duties conflict, orphan account) and the reader over-read were all detected.

Defects found and fixed during development:
1. Keycloak LDAP federation: the object-class filter combined `inetOrgPerson` and `organizationalPerson` with AND, so no user matched (user_not_found). Corrected; federation login still failed afterwards, so federation was abandoned and accounts are provisioned from the directory (documented limitation).
2. The reader-probe path was built twice (`/admin/realms/lab/admin/...`), so the over-read was reported as absent. Fixed; the probe now reports the measured over-read.
3. Keycloak-only accounts' realm roles were dropped (placeholder), understating `legacy-svc` as high instead of critical. Fixed, with a test.
4. Permissions for IdP-only accounts were computed from directory groups only. Fixed, with a test.
5. The reader secret was regenerated on re-runs without being updated in Keycloak. Seed now rotates it.
6. Fake verifier accepted any token; now rejects tokens it did not issue.

Not tested: LDAP over TLS, Keycloak production mode, MFA enrolment flows (no OTP is enrolled by the lab), SAML/OIDC clients beyond the password grant, clean-machine install, load.
