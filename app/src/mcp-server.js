import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import pg from 'pg';
import { z } from 'zod';
import { dryRunPlaybook } from './ansible.js';
import { analyzeCiFailure } from './ci-analyzer.js';
import { scanManifestDevSecOps } from './scanner.js';
import { createMemoryStore, createPostgresStore } from './store.js';

const { Pool } = pg;

export const MCP_TOOL_CATALOG = [
  { name: 'scan_cluster_pods', description: 'List pods and detect CrashLoopBackOff, ImagePullBackOff, OOMKilled, or protected scope issues.' },
  { name: 'diagnose_incident', description: 'Run root-cause analysis on an incident and propose a minimal patch (or escalate if unfixable).' },
  { name: 'scan_manifest_devsecops', description: 'Scan Kubernetes YAML against DevSecOps policies (root user, privilege escalation, :latest tag, limits, probes).' },
  { name: 'analyze_ci_failure', description: 'Diagnose failed GitHub Actions, Trivy, Docker, or test logs into root cause and fix steps.' },
  { name: 'approve_and_apply_fix', description: 'Apply an AWAITING_APPROVAL fix after verifying namespace scope guardrails.' },
  { name: 'rollback_fix', description: 'Revert a VERIFIED fix back to its saved pre-patch snapshot.' },
  { name: 'dry_run_ansible_playbook', description: 'Preview an Ansible remediation playbook in safe --check --diff mode.' },
];

export function createOpsSentinelMcpServer(store) {
  const server = new McpServer({
    name: 'opssentinel-mcp',
    version: '1.0.0',
  });

  const textResult = (obj) => ({
    content: [{ type: 'text', text: JSON.stringify(obj, null, 2) }],
  });

  server.tool(
    'scan_cluster_pods',
    'List cluster pods and active incident workflows, optionally filtered by Kubernetes namespace.',
    { namespace: z.string().optional() },
    async ({ namespace }) => {
      const [pods, incidents] = await Promise.all([store.listPods(namespace), store.listIncidents()]);
      return textResult({ pods, incidents });
    }
  );

  server.tool(
    'diagnose_incident',
    'Analyze a broken pod incident, generate a minimal strategic-merge patch, and move workflow to AWAITING_APPROVAL or ESCALATED.',
    { incidentId: z.number().int().positive() },
    async ({ incidentId }) => {
      const res = await store.diagnoseIncident(incidentId, 'mcp-agent');
      if (!res) return textResult({ error: `Incident #${incidentId} not found.` });
      return textResult(res);
    }
  );

  server.tool(
    'scan_manifest_devsecops',
    'Scan a Kubernetes YAML manifest for DevSecOps security and reliability violations.',
    { yaml: z.string().min(1) },
    async ({ yaml }) => {
      const result = scanManifestDevSecOps(yaml);
      if (!result.error) await store.recordScan(result, 'mcp-agent');
      return textResult(result);
    }
  );

  server.tool(
    'analyze_ci_failure',
    'Diagnose failed CI/CD, Trivy, Docker, or Kubernetes logs and propose remediation steps.',
    { logText: z.string().min(1) },
    async ({ logText }) => {
      const analysis = analyzeCiFailure(logText);
      if (!analysis.error) {
        await store.recordExternalAudit('mcp-agent', 'CI_FAILURE_ANALYZED', analysis.category, analysis.severity, analysis.rootCause);
      }
      return textResult(analysis);
    }
  );

  server.tool(
    'approve_and_apply_fix',
    'Human-approved remediation tool: enforces namespace scope guardrails and applies an AWAITING_APPROVAL patch.',
    {
      incidentId: z.number().int().positive(),
      approver: z.string().min(1).default('mcp-human-approver'),
    },
    async ({ incidentId, approver }) => {
      const res = await store.approveAndApplyFix(incidentId, approver);
      if (!res) return textResult({ error: `Incident #${incidentId} not found.` });
      return textResult(res);
    }
  );

  server.tool(
    'rollback_fix',
    'Roll back a VERIFIED remediation fix using its saved before-snapshot.',
    {
      incidentId: z.number().int().positive(),
      actor: z.string().min(1).default('mcp-operator'),
    },
    async ({ incidentId, actor }) => {
      const res = await store.rollbackFix(incidentId, actor);
      if (!res) return textResult({ error: `Incident #${incidentId} not found.` });
      return textResult(res);
    }
  );

  server.tool(
    'dry_run_ansible_playbook',
    'Run an Ansible remediation playbook in safe --check --diff preview mode.',
    { playbook: z.string().min(1) },
    async ({ playbook }) => {
      const res = await dryRunPlaybook(playbook);
      if (!res.error) {
        await store.recordExternalAudit('mcp-agent', 'ANSIBLE_DRY_RUN', res.playbook, 'OK', `Previewed ${res.tasks.length} tasks`);
      }
      return textResult(res);
    }
  );

  return server;
}

async function main() {
  let store;
  if ((process.env.STORAGE_MODE || 'memory').toLowerCase() === 'postgres' && process.env.DATABASE_URL) {
    const pool = new Pool({ connectionString: process.env.DATABASE_URL });
    store = createPostgresStore(pool);
    await store.ensureSchema();
  } else {
    store = createMemoryStore();
  }

  const server = createOpsSentinelMcpServer(store);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

// Run stdio server only when executed directly
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/'))) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
