# Changelog

## 0.1.0 - 2026-12-02
- Initial release: OpenLDAP directory and Keycloak 26.0 in Docker, provisioning script, read-only reader client, token-verified login (RS256/JWKS), default-deny RBAC with MFA rules and separation of duties, identity assessment (IAM-001 to IAM-007), access-check explanations, append-only audit log, web UI, tests and demo materials.
- Known gap: LDAP federation in Keycloak returned user_not_found on login; accounts are provisioned from the directory instead (see README).
