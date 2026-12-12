# OpsSentinel MCP — Guardrailed Agentic AIOps & DevSecOps Control Plane

![OpsSentinel MCP Banner](docs/images/opssentinel-banner.svg)

> **What this project does (in plain English):** Imagine letting an AI assistant help fix broken cloud servers at 3 AM. Without safety limits, an AI could accidentally delete system files or break healthy services. **OpsSentinel MCP** solves that by giving AI tools (via the official Model Context Protocol) a strict safety harness: AI can **inspect**, **diagnose**, and **propose a minimal fix**, but **a human must click Approve before anything changes**, system namespaces like `kube-system` are **blocked with HTTP 403**, every fix saves a **before-snapshot for 1-click rollback**, and every action is recorded in an **immutable PostgreSQL audit trail**.

---

## Live Interactive Control Plane

![OpsSentinel Live Control Plane Dashboard](docs/images/live-dashboard.png)

*Live verified dashboard running on Docker Compose + PostgreSQL (`http://localhost:8088/`), showing real-time SSE state updates, incident workflow state machine, and one-click guardrail verification.*

---

## How the Guardrails Work

![OpsSentinel Guardrails Architecture Flow](docs/images/aiops-guardrails-flow.svg)

OpsSentinel MCP enforces **6 non-negotiable production guardrails** across both the Web UI and MCP server tools:

1. **Human-in-the-Loop Approval Gate:** Diagnosing an incident moves it to `AWAITING_APPROVAL`. Nothing mutates until a human explicitly calls Approve & Apply (or rejects it).
2. **Namespace Scope Allowlist (`kube-system` Blocked):** Only workloads inside `ALLOWED_NAMESPACES` (`sandbox-apps`, `default`) can be modified. Attempting to approve or mutate `kube-system`, `kube-public`, `kube-node-lease`, or `prod-db` returns `HTTP 403 Guardrail Scope Block`.
3. **Pre-Patch Snapshot Rollback:** Before applying any fix, OpsSentinel saves the pod's `before_snapshot` so operators can revert any `VERIFIED` remediation back to `ROLLED_BACK` in one click.
4. **Immutable Audit Trail & Export:** Every fault injection, diagnosis, approval, scope block, DevSecOps scan, CI failure RCA, and Ansible dry-run is persisted in PostgreSQL and exportable via `/api/report`.
5. **Retry Ceiling (Max 3 Attempts):** Prevents infinite AI diagnosis loops (`HTTP 429` enforced once `retry_count >= 3`).
6. **Automatic Escalation for Unfixable Secrets:** Issues involving missing credentials (`CreateContainerConfigError`) or blocked namespaces automatically transition to `ESCALATED` rather than guessing fixes.

---

## Key Capabilities & Interactive Features

| Module | What It Does | Interactive Endpoints / Controls |
|---|---|---|
| **AIOps Incident State Machine** | Real-time lifecycle (`DETECTED -> AWAITING_APPROVAL -> VERIFIED -> ROLLED_BACK` or `ESCALATED`) with live SSE push updates. | `Inject Image Typo`, `Inject OOM`, `Inject Secret Fault`, `Test Scope Block (kube-system)`, `Diagnose`, `Approve & Apply`, `Reject`, `Rollback`, `Reset Lab` |
| **Official MCP Server (`stdio`)** | Uses `@modelcontextprotocol/sdk` so Claude, Cursor, or IDE agents can inspect clusters and propose guarded fixes over MCP. | `node app/src/mcp-server.js` (7 tools listed below) |
| **DevSecOps YAML Scanner** | Scores Kubernetes manifests (`0-100`, Grade `A-F`) against 7 checks (`GOV-001`, `SEC-001..SEC-004`, `REL-001..REL-002`) and auto-generates hardened patch YAML. | `POST /api/devsecops/scan` + Live YAML Scanner card |
| **CI/CD Failure Log Analyzer** | Detects Trivy critical CVEs, container OOM (`ExitCode 137`), `ErrImagePull`, and registry auth failures with actionable remediation steps. | `POST /api/ci/analyze` + Live CI Analyzer card |
| **Ansible `--check --diff` Preview** | Safely inspects Ansible remediation playbooks (`disk-cleanup.yml`, `nginx-health-recover.yml`) in check mode without modifying hosts. | `GET /api/ansible/playbooks`, `POST /api/ansible/dry-run` |

---

## Official MCP Tools Exposed (`app/src/mcp-server.js`)

| Tool Name | Mode | Description |
|---|---|---|
| `scan_cluster_pods` | Read-only | Inspect current cluster pod health, statuses, restarts, and resource limits. |
| `diagnose_incident` | Read-only + State | Diagnose a pod incident, verify namespace guardrails, and propose a minimal patch. |
| `scan_manifest_devsecops` | Read-only | Scan Kubernetes YAML manifests for security & reliability policy violations. |
| `analyze_ci_failure` | Read-only | Classify raw CI/CD / Trivy / Kubernetes failure logs and return fix steps. |
| `approve_and_apply_fix` | Guarded Mutation | Human-approved gate: checks namespace allowlist & applies `AWAITING_APPROVAL` patch. |
| `rollback_fix` | Guarded Mutation | Restores a `VERIFIED` fix back to its saved `before_snapshot`. |
| `dry_run_ansible_playbook` | Read-only Preview | Runs Ansible playbooks in safe `--check --diff` dry-run mode. |

Example MCP client entry (for Claude Desktop / Cursor / IDE):

```json
{
  "mcpServers": {
    "opssentinel": {
      "command": "node",
      "args": ["C:/path/to/opssentinel-mcp/app/src/mcp-server.js"]
    }
  }
}
```

---

## Quick Start (Docker Compose)

```bash
git clone https://github.com/DEBJITTECH/opssentinel-mcp.git
cd opssentinel-mcp
cp .env.example .env
docker compose -f compose.yaml up --build
```

Then open **http://localhost:8088/** in your browser.

To run the automated unit, HTTP, SSE, and MCP integration test suite locally:

```bash
cd app
npm install
npm run lint
node --check public/app.js
npm test
```

---

## Architecture & Security Design

- **UI Security:** Strict `Content-Security-Policy` (`default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`), zero inline JS/CSS, zero unsafe HTML interpolation.
- **Container & Network Isolation:** `database` (`postgres:16-alpine`) runs exclusively on an internal Docker network (`backend_net`, `internal: true`) with no host port exposure. `opssentinel-app` runs as non-root `node` with `no-new-privileges:true`.
- **Kubernetes & Ansible Samples:** Includes `k8s/kind-config.yml`, `k8s/broken-pods-demo.yaml`, and `ansible/playbooks/*.yml` aligned with production DevSecOps practices.
- **DevSecOps CI Pipeline:** `.github/workflows/devsecops-ci.yml` enforces lint + `node --check` + `npm test` + `docker compose config --quiet` + Docker build + Trivy vulnerability scan.
- **Inspired By:** Days 49, 68–72, and 87–89 of `DEBJITTECH/90DaysOfDevOps/2026`.

## License

MIT — see [LICENSE](LICENSE).
