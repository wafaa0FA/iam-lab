# IAM Lab

![Identities](screenshots/identities.png)

A local identity and access lab: an OpenLDAP directory holds the synthetic people, Keycloak 26 issues tokens, and a small FastAPI service checks those tokens, applies a default-deny role policy with MFA rules and separation of duties, runs an identity assessment, and writes an append-only audit log.

> **Synthetic data only.** Users, groups and passwords are invented (`samples/directory.json`). Passwords are generated locally into `deploy/.env` and `deploy/.lab-users.json`, which are git-ignored. Nothing here is a production configuration.

## Problem statement
Identity is where most cloud and enterprise breaches start: stale accounts, privileged accounts without MFA, contractors with administrator rights, and read-only tools that can read more than they need. This lab builds a small, realistic identity stack and measures those risks on it, so the checks can be explained and demonstrated.

## Objectives
- Run a directory (OpenLDAP) and an identity provider (Keycloak) in containers, bound to loopback.
- Verify tokens the way a relying service should: signature against the realm's JWKS, issuer and expiry.
- Apply role-based access with default-deny, MFA requirements for privileged roles, and separation-of-duties rules.
- Assess the identities for common findings (IAM-001 to IAM-007) and record every sign-in attempt and access decision in an audit log without storing passwords.
- Measure, not assume, what a read-only client can see.

## Features
| Area | Detail |
|---|---|
| Directory | OpenLDAP 1.5.0 (`osixia/openldap`) with synthetic users and groups; loopback only |
| Identity provider | Keycloak 26.0 in dev mode, realm `lab`, clients `iamlab-api` (public, password grant) and `iamlab-reader` (client credentials) |
| Token checks | RS256 signature against JWKS, issuer and expiry enforced; tokens not issued by the realm are rejected |
| Access | `/api/access/check` returns allow or deny with the rule that decided it; default deny |
| Assessment | `/api/assessment`: IAM-001 directory account with no group membership, IAM-002 enabled identity-provider account with no directory record (critical when privileged), IAM-003 contractor holding a privileged role, IAM-004 privileged account without MFA, IAM-005 separation-of-duties conflict, IAM-006 group drift between directory and IdP, IAM-007 read-only client can read client configuration |
| Audit | `/api/audit`: append-only JSON lines; passwords are never written |
| UI | single page served by FastAPI; sign-in, assessment, access check and audit views |

## Architecture
```mermaid
flowchart LR
  U[User or tester] --> API[FastAPI service]
  API -->|password grant| KC[Keycloak 26 realm lab]
  API -->|client credentials| KC
  KC -->|user federation: not working| LDAP[(OpenLDAP)]
  SEED[seed_lab.py] -->|users and groups| LDAP
  SEED -->|clients, roles, reader secret| KC
  API -->|JWKS, RS256 verify| KC
  API --> POL[policy.json: RBAC, MFA, SoD]
  API --> AUD[(audit.jsonl)]
  API --> ASM[assessment rules IAM-001..007]
```
Note: Keycloak's LDAP federation did not authenticate users in this build. Accounts are provisioned from the directory into Keycloak by the seed script. See Known limitations.

## Technology stack
Python 3.13, FastAPI, Uvicorn, ldap3, PyJWT, cryptography, httpx; Docker Compose with OpenLDAP 1.5.0 and Keycloak 26.0; pytest; pip-audit; Playwright (Edge channel, E2E only).

## Installation
Prerequisites: Docker Desktop (with Compose), Python 3.13.
```powershell
cd 17-iam-lab
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python scripts/bootstrap.py                 # writes deploy/.env and deploy/.lab-users.json (git-ignored)
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d
python scripts/seed_lab.py                  # waits for both services, provisions users, clients and the reader secret
```
Start the API:
```powershell
python -m uvicorn iamlab.app:create_app --factory --host 127.0.0.1 --port 8170
```

## Usage
```powershell
curl.exe http://127.0.0.1:8170/api/health
curl.exe http://127.0.0.1:8170/api/assessment
curl.exe -X POST -H "Content-Type: application/json" -d "{\"username\":\"alice\",\"password\":\"<from deploy/.lab-users.json>\"}" http://127.0.0.1:8170/api/auth/login
curl.exe http://127.0.0.1:8170/api/audit
```

## Testing
```powershell
python -m pytest -q                                       # offline suite with fakes (24 pass, 2 gated skips)
$env:IAMLAB_LIVE="1"; python -m pytest -q                 # live suite against the running containers
$env:IAMLAB_E2E="1"; python -m pytest tests/e2e -q        # browser run against the live API
python -m pip_audit -r requirements.txt
gitleaks dir .
```

## Actual test results
Recorded 2026-12-02 in [reports/test-results.md](reports/test-results.md). Re-run for this documentation pass: see the verification section of the portfolio report.
- Offline suite: 24 passed, 2 skipped (live and browser suites are gated).
- Live suite against the containers: 1 passed.
- Browser E2E: 1 passed (sign-in, failed sign-in, assessment, access check, audit).
- Assessment on the seeded lab: 11 findings (2 critical, 7 high, 1 medium, 1 low).
- `pip-audit`: cryptography 49.0.0 was flagged (PYSEC-2026-3552) and upgraded; now no known vulnerabilities.

## Security considerations
- Containers bind to 127.0.0.1 only; the API has no authentication of its own and must stay on loopback.
- Secrets are generated locally and read from the environment; none is hard-coded in code or committed.
- The reader client's measured over-read is reported as a finding (IAM-007), not hidden.
- The audit log records outcomes and identities, never passwords or tokens.
- Dev-mode Keycloak and plain LDAP (no TLS) are lab choices, documented as limits.

## Known limitations
- LDAP federation in Keycloak failed to authenticate federated users (user_not_found, then a sync error); the root cause was not isolated. Accounts are provisioned from the directory instead, so Keycloak does not reflect live directory changes.
- No MFA enrolment flow is set up; MFA rules are evaluated from the token claims in the lab.
- LDAP over TLS, Keycloak production mode, SAML or OIDC beyond the password grant, and load behaviour are not tested.
- The synthetic directory is small; assessment rules are heuristics on that data.

## Future improvements
Fix or replace the LDAP federation (test with a clean Keycloak realm and LDAP TLS), enrol a TOTP factor and test the MFA rule against real claims, add a time-bound access review, and export findings in a standard format.

## Repository layout
`iamlab/` (`app`, `keycloak`, `directory`, `rbac`, `assessment`, `audit`, `config`, `policy.json`, `static/`) · `deploy/` (compose file; secrets generated locally) · `scripts/` (`bootstrap`, `seed_lab`, `record_demo`) · `samples/` (synthetic directory) · `tests/` (+`tests/e2e`) · `reports/` · `screenshots/` · `SECURITY.md` · `CHANGELOG.md` · `LICENSE`
