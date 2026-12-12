# Security Policy

## Guardrails Built Into OpsSentinel MCP

1. **Namespace Scope Allowlist:** Automated mutation is restricted to configured `ALLOWED_NAMESPACES` (`sandbox-apps`, `default`). Protected namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `prod-db`) return `403 Forbidden`.
2. **Human-in-the-Loop Approval:** AI diagnosis never mutates workload configuration until a human operator calls `/api/incidents/:id/approve`.
3. **Strict Content-Security-Policy:** UI enforces `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`.
4. **Database Network Isolation:** PostgreSQL runs only on an internal Docker network (`backend_net` with `internal: true`) with no public port mapping.
5. **Non-Root Container Execution:** The application container runs as the non-root `node` user with `no-new-privileges:true`.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories or open a minimal issue without sharing exploitable secrets.
