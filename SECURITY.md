# Security Policy

Defensive, educational project. Report vulnerabilities via a private security advisory once published.

- Lab identities are synthetic. Do not connect this lab to real directories or identity providers.
- All services bind to `127.0.0.1`. Keycloak runs with `start-dev` (development mode) and OpenLDAP without TLS: both are lab-only.
- Secrets (`deploy/.env`, `deploy/.lab-users.json`) are generated locally and git-ignored. Never commit them.
- The reader client secret is least-privilege by design, but the probe shows it can read client configuration (finding IAM-007).
