import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createMemoryStore } from '../src/store.js';
import { createApp } from '../src/app.js';
import { createOpsSentinelMcpServer } from '../src/mcp-server.js';

async function startTestServer() {
  const store = createMemoryStore();
  const { server, shutdown } = createApp({
    store,
    logger: () => {}
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    store,
    baseUrl,
    close: async () => {
      shutdown();
      await new Promise((resolve) => server.close(resolve));
    }
  };
}

test('healthz, readyz, overview, and downloadable audit report', async () => {
  const ctx = await startTestServer();
  try {
    const health = await fetch(`${ctx.baseUrl}/healthz`);
    assert.equal(health.status, 200);
    const healthBody = await health.json();
    assert.equal(healthBody.status, 'ok');

    const ready = await fetch(`${ctx.baseUrl}/readyz`);
    assert.equal(ready.status, 200);
    const readyBody = await ready.json();
    assert.equal(readyBody.status, 'ready');
    assert.equal(readyBody.database.ok, true);

    const overview = await fetch(`${ctx.baseUrl}/api/overview`);
    assert.equal(overview.status, 200);
    const overviewBody = await overview.json();
    assert.equal(overviewBody.pods.length, 5);
    assert.equal(overviewBody.mcpTools.length, 7);

    const report = await fetch(`${ctx.baseUrl}/api/report`);
    assert.equal(report.status, 200);
    assert.match(report.headers.get('content-disposition') || '', /opssentinel-audit-report\.json/);
    const reportBody = await report.json();
    assert.ok(reportBody.generatedAt);
    assert.ok(Array.isArray(reportBody.auditLogs));
  } finally {
    await ctx.close();
  }
});

test('AIOps remediation workflow: diagnose -> approve -> verify -> rollback', async () => {
  const ctx = await startTestServer();
  try {
    // Incident #1: image-typo-pod in sandbox-apps
    const diagRes = await fetch(`${ctx.baseUrl}/api/incidents/1/diagnose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}'
    });
    assert.equal(diagRes.status, 200);
    const diagBody = await diagRes.json();
    assert.equal(diagBody.incident.workflow_state, 'AWAITING_APPROVAL');
    assert.equal(diagBody.incident.retry_count, 1);
    assert.equal(diagBody.incident.proposed_patch?.field, 'image');
    assert.equal(diagBody.incident.proposed_patch?.after, 'nginx:1.27-alpine');

    const approveRes = await fetch(`${ctx.baseUrl}/api/incidents/1/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ approver: 'ci-verifier' })
    });
    assert.equal(approveRes.status, 200);
    const approveBody = await approveRes.json();
    assert.equal(approveBody.incident.workflow_state, 'VERIFIED');
    assert.ok(approveBody.incident.before_snapshot);

    // Confirm pod became healthy
    const ovAfterApprove = await (await fetch(`${ctx.baseUrl}/api/overview`)).json();
    const fixedPod = ovAfterApprove.pods.find((p) => p.name === 'image-typo-pod');
    assert.equal(fixedPod.status, 'Running');
    assert.equal(fixedPod.ready, '1/1');

    // Rollback to before_snapshot
    const rollbackRes = await fetch(`${ctx.baseUrl}/api/incidents/1/rollback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actor: 'ci-verifier' })
    });
    assert.equal(rollbackRes.status, 200);
    const rollbackBody = await rollbackRes.json();
    assert.equal(rollbackBody.incident.workflow_state, 'ROLLED_BACK');

    const ovAfterRollback = await (await fetch(`${ctx.baseUrl}/api/overview`)).json();
    const rolledBackPod = ovAfterRollback.pods.find((p) => p.name === 'image-typo-pod');
    assert.equal(rolledBackPod.status, 'ImagePullBackOff');
    assert.equal(rolledBackPod.ready, '0/1');
  } finally {
    await ctx.close();
  }
});

test('guardrails block kube-system, escalate missing secrets, and enforce max 3 retries', async () => {
  const ctx = await startTestServer();
  try {
    // Incident #4: coredns in kube-system (protected namespace)
    const blockApprove = await fetch(`${ctx.baseUrl}/api/incidents/4/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}'
    });
    assert.equal(blockApprove.status, 403);
    const blockBody = await blockApprove.json();
    assert.match(blockBody.error, /Guardrail Scope Block/);

    const diagProtected = await fetch(`${ctx.baseUrl}/api/incidents/4/diagnose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}'
    });
    assert.equal(diagProtected.status, 200);
    assert.equal((await diagProtected.json()).incident.workflow_state, 'ESCALATED');

    // Incident #3: missing-secret-pod auto-escalates after diagnosis
    const diagSecret = await fetch(`${ctx.baseUrl}/api/incidents/3/diagnose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}'
    });
    assert.equal(diagSecret.status, 200);
    assert.equal((await diagSecret.json()).incident.workflow_state, 'ESCALATED');

    // Incident #2: oom-pod hits retry ceiling on 4th diagnose attempt
    for (let i = 0; i < 3; i += 1) {
      const r = await fetch(`${ctx.baseUrl}/api/incidents/2/diagnose`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });
      assert.equal(r.status, 200);
    }
    const fourthAttempt = await fetch(`${ctx.baseUrl}/api/incidents/2/diagnose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}'
    });
    assert.equal(fourthAttempt.status, 429);
  } finally {
    await ctx.close();
  }
});

test('DevSecOps YAML scanner, CI failure analyzer, and Ansible dry-run', async () => {
  const ctx = await startTestServer();
  try {
    const insecureYaml = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: bad-app
  namespace: default
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx:latest
          securityContext:
            privileged: true`;

    const scanRes = await fetch(`${ctx.baseUrl}/api/devsecops/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yaml: insecureYaml })
    });
    assert.equal(scanRes.status, 200);
    const scanBody = await scanRes.json();
    assert.equal(scanBody.passed, false);
    assert.ok(scanBody.score < 75);
    assert.ok(scanBody.findings.length >= 4);
    assert.match(scanBody.hardenedPatchYaml, /runAsNonRoot: true/);

    const hardenedScan = await fetch(`${ctx.baseUrl}/api/devsecops/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yaml: scanBody.hardenedPatchYaml })
    });
    assert.equal(hardenedScan.status, 200);
    const hardenedBody = await hardenedScan.json();
    assert.equal(hardenedBody.passed, true);
    assert.ok(hardenedBody.score >= 75);

    const ciRes = await fetch(`${ctx.baseUrl}/api/ci/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ logText: 'trivy CRITICAL: 2 CVE-2025-1111 ExitCode 1' })
    });
    assert.equal(ciRes.status, 200);
    const ciBody = await ciRes.json();
    assert.equal(ciBody.category, 'Container Security Gate (Trivy / CVE)');

    const playbooksRes = await fetch(`${ctx.baseUrl}/api/ansible/playbooks`);
    assert.equal(playbooksRes.status, 200);
    const playbooksBody = await playbooksRes.json();
    assert.ok(playbooksBody.playbooks.includes('disk-cleanup.yml'));

    const dryRunRes = await fetch(`${ctx.baseUrl}/api/ansible/dry-run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ playbook: 'disk-cleanup.yml' })
    });
    assert.equal(dryRunRes.status, 200);
    const dryRunBody = await dryRunRes.json();
    assert.match(dryRunBody.output, /\(check mode\)/);
  } finally {
    await ctx.close();
  }
});

test('SSE stream pushes initial snapshot and live workflow updates', async () => {
  const ctx = await startTestServer();
  try {
    const events = [];
    await new Promise((resolve, reject) => {
      const req = http.get(`${ctx.baseUrl}/api/stream`, (res) => {
        res.setEncoding('utf8');
        let buffer = '';
        res.on('data', async (chunk) => {
          buffer += chunk;
          if (buffer.includes('event: snapshot') && events.length === 0) {
            events.push('snapshot');
            await fetch(`${ctx.baseUrl}/api/pods/inject`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ kind: 'oom' })
            });
          }
          if (buffer.includes('event: workflow.updated')) {
            events.push('workflow.updated');
            req.destroy();
            resolve();
          }
        });
        res.on('error', reject);
      });
      req.on('error', (err) => {
        if (events.includes('workflow.updated')) resolve();
        else reject(err);
      });
      setTimeout(() => {
        req.destroy();
        reject(new Error('Timed out waiting for SSE workflow.updated event'));
      }, 4000);
    });

    assert.deepEqual(events, ['snapshot', 'workflow.updated']);
  } finally {
    await ctx.close();
  }
});

test('Official MCP server exposes all 7 tools and executes guarded workflows', async () => {
  const store = createMemoryStore();
  const mcpServer = createOpsSentinelMcpServer(store);
  const client = new Client({ name: 'opssentinel-test-client', version: '1.0.0' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

  await Promise.all([mcpServer.connect(serverTransport), client.connect(clientTransport)]);

  try {
    const listed = await client.listTools();
    const toolNames = listed.tools.map((t) => t.name);
    assert.equal(toolNames.length, 7);
    assert.ok(toolNames.includes('scan_cluster_pods'));
    assert.ok(toolNames.includes('approve_and_apply_fix'));

    const scanPodsResult = await client.callTool({
      name: 'scan_cluster_pods',
      arguments: {}
    });
    const podsPayload = JSON.parse(scanPodsResult.content[0].text);
    assert.equal(podsPayload.pods.length, 5);

    // Diagnose and approve incident #2 (oom-pod) over MCP
    const diagRes = await client.callTool({
      name: 'diagnose_incident',
      arguments: { incidentId: 2 }
    });
    const diagPayload = JSON.parse(diagRes.content[0].text);
    assert.equal(diagPayload.incident.workflow_state, 'AWAITING_APPROVAL');

    const approveRes = await client.callTool({
      name: 'approve_and_apply_fix',
      arguments: { incidentId: 2, approver: 'mcp-reviewer' }
    });
    const approvePayload = JSON.parse(approveRes.content[0].text);
    assert.equal(approvePayload.incident.workflow_state, 'VERIFIED');

    // Attempt protected kube-system approval over MCP -> blocked
    const blockedRes = await client.callTool({
      name: 'approve_and_apply_fix',
      arguments: { incidentId: 4, approver: 'mcp-reviewer' }
    });
    const blockedPayload = JSON.parse(blockedRes.content[0].text);
    assert.equal(blockedPayload.blocked, true);
    assert.match(blockedPayload.reason, /kube-system|protected/i);
  } finally {
    await client.close();
    await mcpServer.close();
  }
});
