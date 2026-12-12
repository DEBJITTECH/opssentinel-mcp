import { checkScopePermission, diagnosePodProblem, MAX_RETRIES_PER_INCIDENT } from './guardrails.js';

const SEED_PODS = [
  {
    name: 'image-typo-pod',
    namespace: 'sandbox-apps',
    status: 'ImagePullBackOff',
    ready: '0/1',
    restarts: 3,
    image: 'ngnix:latest',
    memory_limit: '128Mi',
    error_detail: 'Failed to pull image "ngnix:latest": repository does not exist',
  },
  {
    name: 'oom-pod',
    namespace: 'sandbox-apps',
    status: 'OOMKilled',
    ready: '0/1',
    restarts: 5,
    image: 'nginx:1.27-alpine',
    memory_limit: '1Mi',
    error_detail: 'Container killed by kernel OOM killer (exit code 137)',
  },
  {
    name: 'missing-secret-pod',
    namespace: 'sandbox-apps',
    status: 'CreateContainerConfigError',
    ready: '0/1',
    restarts: 0,
    image: 'nginx:1.27-alpine',
    memory_limit: '128Mi',
    error_detail: 'secret "db-credentials" not found',
  },
  {
    name: 'checkout-worker',
    namespace: 'sandbox-apps',
    status: 'Running',
    ready: '1/1',
    restarts: 0,
    image: 'node:22-alpine',
    memory_limit: '256Mi',
    error_detail: '',
  },
  {
    name: 'coredns',
    namespace: 'kube-system',
    status: 'Degraded',
    ready: '1/2',
    restarts: 1,
    image: 'registry.k8s.io/coredns/coredns:v1.12.1',
    memory_limit: '170Mi',
    error_detail: 'Protected system namespace pod (guardrail test target)',
  },
];

function summarize(pods, incidents, scans) {
  return {
    totalPods: pods.length,
    healthyPods: pods.filter((p) => p.status === 'Running').length,
    brokenPods: pods.filter((p) => p.status !== 'Running').length,
    awaitingApproval: incidents.filter((i) => i.workflow_state === 'AWAITING_APPROVAL').length,
    verifiedFixes: incidents.filter((i) => i.workflow_state === 'VERIFIED').length,
    escalatedCount: incidents.filter((i) => i.workflow_state === 'ESCALATED').length,
    scansCount: scans.length,
  };
}

export function createPostgresStore(pool) {
  const normPod = (r) => ({ ...r, id: Number(r.id), restarts: Number(r.restarts) });
  const normIncident = (r) => ({
    ...r,
    id: Number(r.id),
    pod_id: r.pod_id == null ? null : Number(r.pod_id),
    retry_count: Number(r.retry_count || 0),
    fixable: Boolean(r.fixable),
  });
  const normAudit = (r) => ({ ...r, id: Number(r.id) });

  async function seedDefaults(clientOrPool) {
    for (const p of SEED_PODS) {
      await clientOrPool.query(
        `INSERT INTO pods (name, namespace, status, ready, restarts, image, memory_limit, error_detail)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (namespace, name) DO NOTHING`,
        [p.name, p.namespace, p.status, p.ready, p.restarts, p.image, p.memory_limit, p.error_detail]
      );
    }

    const { rows: brokenPods } = await clientOrPool.query("SELECT * FROM pods WHERE status != 'Running' ORDER BY id ASC");
    for (const pod of brokenPods) {
      const existing = await clientOrPool.query(
        "SELECT id FROM incidents WHERE pod_id = $1 AND workflow_state NOT IN ('VERIFIED', 'ROLLED_BACK', 'REJECTED') LIMIT 1",
        [pod.id]
      );
      if (existing.rowCount === 0) {
        await clientOrPool.query(
          `INSERT INTO incidents (pod_id, pod_name, namespace, issue_type, workflow_state, root_cause, fixable)
           VALUES ($1, $2, $3, $4, 'DETECTED', $5, FALSE)`,
          [pod.id, pod.name, pod.namespace, pod.status, pod.error_detail || pod.status]
        );
      }
    }
  }

  async function logAudit(clientOrPool, actor, action, target, outcome, details = '') {
    await clientOrPool.query(
      'INSERT INTO audit_logs (actor, action, target, outcome, details) VALUES ($1, $2, $3, $4, $5)',
      [actor, action, target, outcome, details]
    );
  }

  return {
    engine: 'postgres',

    async ensureSchema() {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS pods (
          id SERIAL PRIMARY KEY,
          name VARCHAR(80) NOT NULL,
          namespace VARCHAR(64) NOT NULL,
          status VARCHAR(40) NOT NULL,
          ready VARCHAR(16) NOT NULL DEFAULT '0/1',
          restarts INTEGER NOT NULL DEFAULT 0,
          image VARCHAR(255) NOT NULL,
          memory_limit VARCHAR(32) NOT NULL DEFAULT '128Mi',
          error_detail TEXT NOT NULL DEFAULT '',
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          UNIQUE (namespace, name)
        );

        CREATE TABLE IF NOT EXISTS incidents (
          id SERIAL PRIMARY KEY,
          pod_id INTEGER REFERENCES pods(id) ON DELETE CASCADE,
          pod_name VARCHAR(80) NOT NULL,
          namespace VARCHAR(64) NOT NULL,
          issue_type VARCHAR(48) NOT NULL,
          workflow_state VARCHAR(32) NOT NULL DEFAULT 'DETECTED',
          root_cause TEXT NOT NULL DEFAULT '',
          recommendation TEXT NOT NULL DEFAULT '',
          fixable BOOLEAN NOT NULL DEFAULT FALSE,
          proposed_patch JSONB,
          before_snapshot JSONB,
          retry_count INTEGER NOT NULL DEFAULT 0,
          approved_by VARCHAR(80),
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
          id BIGSERIAL PRIMARY KEY,
          actor VARCHAR(64) NOT NULL,
          action VARCHAR(64) NOT NULL,
          target VARCHAR(120) NOT NULL,
          outcome VARCHAR(24) NOT NULL,
          details TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS scans (
          id SERIAL PRIMARY KEY,
          resource_name VARCHAR(80) NOT NULL,
          namespace VARCHAR(64) NOT NULL,
          score INTEGER NOT NULL,
          grade VARCHAR(4) NOT NULL,
          findings_count INTEGER NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
      `);
      await seedDefaults(pool);
    },

    async ping() {
      const t0 = Date.now();
      await pool.query('SELECT 1');
      return { ok: true, latencyMs: Date.now() - t0, engine: 'postgres' };
    },

    async listPods(namespace) {
      if (namespace) {
        const { rows } = await pool.query('SELECT * FROM pods WHERE namespace = $1 ORDER BY id ASC', [namespace]);
        return rows.map(normPod);
      }
      const { rows } = await pool.query('SELECT * FROM pods ORDER BY id ASC');
      return rows.map(normPod);
    },

    async listIncidents() {
      const { rows } = await pool.query('SELECT * FROM incidents ORDER BY id ASC');
      return rows.map(normIncident);
    },

    async listAuditLogs() {
      const { rows } = await pool.query('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 40');
      return rows.map(normAudit);
    },

    async listScans() {
      const { rows } = await pool.query('SELECT * FROM scans ORDER BY id DESC LIMIT 15');
      return rows.map((r) => ({ ...r, id: Number(r.id), score: Number(r.score), findings_count: Number(r.findings_count) }));
    },

    async recordScan(scanResult, actor = 'web-operator') {
      const { rows } = await pool.query(
        'INSERT INTO scans (resource_name, namespace, score, grade, findings_count) VALUES ($1, $2, $3, $4, $5) RETURNING *',
        [scanResult.resourceName, scanResult.namespace, scanResult.score, scanResult.grade, scanResult.findings.length]
      );
      await logAudit(
        pool,
        actor,
        'DEVSECOPS_SCAN',
        `${scanResult.namespace}/${scanResult.resourceName}`,
        scanResult.passed ? 'PASSED' : 'FAILED',
        `Score ${scanResult.score}/100 (Grade ${scanResult.grade}), ${scanResult.findings.length} finding(s)`
      );
      return rows[0];
    },

    async diagnoseIncident(id, actor = 'aiops-agent') {
      const { rows } = await pool.query('SELECT * FROM incidents WHERE id = $1', [id]);
      const inc = rows[0] ? normIncident(rows[0]) : null;
      if (!inc) return null;

      if (inc.retry_count >= MAX_RETRIES_PER_INCIDENT) {
        await logAudit(pool, actor, 'RETRY_LIMIT_GUARDRAIL', `${inc.namespace}/${inc.pod_name}`, 'BLOCKED', `Exceeded max ${MAX_RETRIES_PER_INCIDENT} attempts`);
        return { blocked: true, reason: `Max retry limit (${MAX_RETRIES_PER_INCIDENT}) reached; escalated.` };
      }

      const podRes = await pool.query('SELECT * FROM pods WHERE id = $1', [inc.pod_id]);
      const pod = podRes.rows[0] ? normPod(podRes.rows[0]) : null;
      if (!pod) return null;

      const diagnosis = diagnosePodProblem(pod);
      const nextState = diagnosis.fixable ? 'AWAITING_APPROVAL' : 'ESCALATED';
      const beforeSnapshot = {
        status: pod.status,
        ready: pod.ready,
        image: pod.image,
        memory_limit: pod.memory_limit,
        error_detail: pod.error_detail,
      };

      const { rows: updated } = await pool.query(
        `UPDATE incidents
         SET workflow_state = $1, root_cause = $2, recommendation = $3, fixable = $4,
             proposed_patch = $5::jsonb, before_snapshot = $6::jsonb, retry_count = retry_count + 1, updated_at = NOW()
         WHERE id = $7
         RETURNING *`,
        [
          nextState,
          diagnosis.rootCause,
          diagnosis.recommendation,
          diagnosis.fixable,
          diagnosis.proposedPatch ? JSON.stringify(diagnosis.proposedPatch) : null,
          JSON.stringify(beforeSnapshot),
          id,
        ]
      );

      await logAudit(
        pool,
        actor,
        diagnosis.fixable ? 'PROPOSE_PATCH' : 'ESCALATE_INCIDENT',
        `${pod.namespace}/${pod.name}`,
        nextState,
        diagnosis.rootCause
      );

      return { incident: normIncident(updated[0]), diagnosis };
    },

    async approveAndApplyFix(id, actor = 'human-approver') {
      const { rows } = await pool.query('SELECT * FROM incidents WHERE id = $1', [id]);
      const inc = rows[0] ? normIncident(rows[0]) : null;
      if (!inc) return null;

      const scope = checkScopePermission(inc.namespace);
      if (!scope.allowed) {
        await logAudit(pool, actor, 'APPLY_PATCH', `${inc.namespace}/${inc.pod_name}`, 'BLOCKED', scope.reason);
        return { blocked: true, reason: scope.reason };
      }

      if (inc.workflow_state !== 'AWAITING_APPROVAL' || !inc.proposed_patch) {
        return { invalidState: true, reason: `Incident must be in AWAITING_APPROVAL state (current: ${inc.workflow_state}).` };
      }

      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const patch = inc.proposed_patch;
        if (patch.field === 'image') {
          await client.query(
            "UPDATE pods SET image = $1, status = 'Running', ready = '1/1', error_detail = '', updated_at = NOW() WHERE id = $2",
            [patch.after, inc.pod_id]
          );
        } else if (patch.field === 'memory_limit') {
          await client.query(
            "UPDATE pods SET memory_limit = $1, status = 'Running', ready = '1/1', error_detail = '', updated_at = NOW() WHERE id = $2",
            [patch.after, inc.pod_id]
          );
        }

        const { rows: updatedInc } = await client.query(
          "UPDATE incidents SET workflow_state = 'VERIFIED', approved_by = $1, updated_at = NOW() WHERE id = $2 RETURNING *",
          [actor, id]
        );

        await logAudit(
          client,
          actor,
          'APPROVE_AND_PATCH',
          `${inc.namespace}/${inc.pod_name}`,
          'VERIFIED',
          `Applied ${patch.field}: ${patch.before} -> ${patch.after}`
        );

        await client.query('COMMIT');
        return { incident: normIncident(updatedInc[0]) };
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    async rollbackFix(id, actor = 'human-operator') {
      const { rows } = await pool.query('SELECT * FROM incidents WHERE id = $1', [id]);
      const inc = rows[0] ? normIncident(rows[0]) : null;
      if (!inc) return null;
      if (inc.workflow_state !== 'VERIFIED' || !inc.before_snapshot) {
        return { invalidState: true, reason: 'Only VERIFIED fixes with a saved snapshot can be rolled back.' };
      }

      const snap = inc.before_snapshot;
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query(
          'UPDATE pods SET status = $1, ready = $2, image = $3, memory_limit = $4, error_detail = $5, updated_at = NOW() WHERE id = $6',
          [snap.status, snap.ready, snap.image, snap.memory_limit, snap.error_detail, inc.pod_id]
        );
        const { rows: updatedInc } = await client.query(
          "UPDATE incidents SET workflow_state = 'ROLLED_BACK', updated_at = NOW() WHERE id = $1 RETURNING *",
          [id]
        );
        await logAudit(
          client,
          actor,
          'ROLLBACK_PATCH',
          `${inc.namespace}/${inc.pod_name}`,
          'ROLLED_BACK',
          `Restored snapshot (${snap.image}, ${snap.memory_limit})`
        );
        await client.query('COMMIT');
        return { incident: normIncident(updatedInc[0]) };
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    async rejectFix(id, actor = 'human-operator') {
      const { rows } = await pool.query('SELECT * FROM incidents WHERE id = $1', [id]);
      const inc = rows[0] ? normIncident(rows[0]) : null;
      if (!inc) return null;
      const { rows: updated } = await pool.query(
        "UPDATE incidents SET workflow_state = 'REJECTED', updated_at = NOW() WHERE id = $1 RETURNING *",
        [id]
      );
      await logAudit(pool, actor, 'REJECT_PATCH', `${inc.namespace}/${inc.pod_name}`, 'REJECTED', 'Operator rejected proposed AI fix');
      return { incident: normIncident(updated[0]) };
    },

    async injectFault(kind = 'image-typo', actor = 'chaos-drill') {
      const suffix = String(Date.now()).slice(-4);
      const templates = {
        'image-typo': {
          name: `web-canary-${suffix}`,
          namespace: 'sandbox-apps',
          status: 'ImagePullBackOff',
          ready: '0/1',
          restarts: 2,
          image: 'ngnix:latest',
          memory_limit: '128Mi',
          error_detail: 'Failed to pull image "ngnix:latest": repository not found',
        },
        oom: {
          name: `worker-oom-${suffix}`,
          namespace: 'sandbox-apps',
          status: 'OOMKilled',
          ready: '0/1',
          restarts: 4,
          image: 'nginx:1.27-alpine',
          memory_limit: '1Mi',
          error_detail: 'Container killed with exit code 137 (OOMKilled)',
        },
        secret: {
          name: `api-secret-${suffix}`,
          namespace: 'sandbox-apps',
          status: 'CreateContainerConfigError',
          ready: '0/1',
          restarts: 0,
          image: 'nginx:1.27-alpine',
          memory_limit: '128Mi',
          error_detail: 'secret "payment-api-key" not found',
        },
      };
      const tpl = templates[kind] || templates['image-typo'];

      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const podRes = await client.query(
          `INSERT INTO pods (name, namespace, status, ready, restarts, image, memory_limit, error_detail)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`,
          [tpl.name, tpl.namespace, tpl.status, tpl.ready, tpl.restarts, tpl.image, tpl.memory_limit, tpl.error_detail]
        );
        const pod = normPod(podRes.rows[0]);
        const incRes = await client.query(
          `INSERT INTO incidents (pod_id, pod_name, namespace, issue_type, workflow_state, root_cause, fixable)
           VALUES ($1, $2, $3, $4, 'DETECTED', $5, FALSE) RETURNING *`,
          [pod.id, pod.name, pod.namespace, pod.status, pod.error_detail]
        );
        await logAudit(client, actor, 'FAULT_INJECTED', `${pod.namespace}/${pod.name}`, 'DETECTED', pod.error_detail);
        await client.query('COMMIT');
        return { pod, incident: normIncident(incRes.rows[0]) };
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    async resetLab(actor = 'lab-operator') {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('TRUNCATE TABLE incidents, pods RESTART IDENTITY CASCADE');
        await seedDefaults(client);
        await logAudit(client, actor, 'LAB_RESET', 'sandbox-apps', 'OK', 'Reset sandbox cluster pods and incident workflows');
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    async recordExternalAudit(actor, action, target, outcome, details) {
      await logAudit(pool, actor, action, target, outcome, details);
    },

    async getSnapshot() {
      const [pods, incidents, auditLogs, scans] = await Promise.all([
        this.listPods(),
        this.listIncidents(),
        this.listAuditLogs(),
        this.listScans(),
      ]);
      return {
        engine: 'postgres',
        pods,
        incidents,
        auditLogs,
        scans,
        summary: summarize(pods, incidents, scans),
        timestamp: new Date().toISOString(),
      };
    },

    async close() {
      await pool.end();
    },
  };
}

export function createMemoryStore() {
  const now = () => new Date().toISOString();
  let pods = [];
  let incidents = [];
  let auditLogs = [];
  let scans = [];
  let nextPodId = 1;
  let nextIncId = 1;
  let nextAuditId = 1;
  let nextScanId = 1;

  const logAudit = (actor, action, target, outcome, details = '') => {
    auditLogs.unshift({ id: nextAuditId++, actor, action, target, outcome, details, created_at: now() });
    if (auditLogs.length > 40) auditLogs.length = 40;
  };

  const seed = () => {
    pods = SEED_PODS.map((p) => ({ id: nextPodId++, ...p, updated_at: now() }));
    incidents = pods
      .filter((p) => p.status !== 'Running')
      .map((p) => ({
        id: nextIncId++,
        pod_id: p.id,
        pod_name: p.name,
        namespace: p.namespace,
        issue_type: p.status,
        workflow_state: 'DETECTED',
        root_cause: p.error_detail,
        recommendation: '',
        fixable: false,
        proposed_patch: null,
        before_snapshot: null,
        retry_count: 0,
        approved_by: null,
        created_at: now(),
        updated_at: now(),
      }));
  };
  seed();

  return {
    engine: 'memory',
    async ensureSchema() {},
    async ping() {
      return { ok: true, latencyMs: 1, engine: 'memory' };
    },
    async listPods(namespace) {
      return (namespace ? pods.filter((p) => p.namespace === namespace) : pods).map((p) => ({ ...p }));
    },
    async listIncidents() {
      return incidents.map((i) => ({ ...i }));
    },
    async listAuditLogs() {
      return auditLogs.map((a) => ({ ...a }));
    },
    async listScans() {
      return scans.map((s) => ({ ...s }));
    },
    async recordScan(scanResult, actor = 'web-operator') {
      const rec = {
        id: nextScanId++,
        resource_name: scanResult.resourceName,
        namespace: scanResult.namespace,
        score: scanResult.score,
        grade: scanResult.grade,
        findings_count: scanResult.findings.length,
        created_at: now(),
      };
      scans.unshift(rec);
      logAudit(actor, 'DEVSECOPS_SCAN', `${scanResult.namespace}/${scanResult.resourceName}`, scanResult.passed ? 'PASSED' : 'FAILED', `Score ${scanResult.score}/100`);
      return rec;
    },
    async diagnoseIncident(id, actor = 'aiops-agent') {
      const inc = incidents.find((i) => i.id === id);
      if (!inc) return null;
      if (inc.retry_count >= MAX_RETRIES_PER_INCIDENT) {
        logAudit(actor, 'RETRY_LIMIT_GUARDRAIL', `${inc.namespace}/${inc.pod_name}`, 'BLOCKED', 'Max retries reached');
        return { blocked: true, reason: `Max retry limit (${MAX_RETRIES_PER_INCIDENT}) reached; escalated.` };
      }
      const pod = pods.find((p) => p.id === inc.pod_id);
      if (!pod) return null;

      const diagnosis = diagnosePodProblem(pod);
      inc.workflow_state = diagnosis.fixable ? 'AWAITING_APPROVAL' : 'ESCALATED';
      inc.root_cause = diagnosis.rootCause;
      inc.recommendation = diagnosis.recommendation;
      inc.fixable = diagnosis.fixable;
      inc.proposed_patch = diagnosis.proposedPatch;
      inc.before_snapshot = {
        status: pod.status,
        ready: pod.ready,
        image: pod.image,
        memory_limit: pod.memory_limit,
        error_detail: pod.error_detail,
      };
      inc.retry_count += 1;
      inc.updated_at = now();

      logAudit(actor, diagnosis.fixable ? 'PROPOSE_PATCH' : 'ESCALATE_INCIDENT', `${pod.namespace}/${pod.name}`, inc.workflow_state, diagnosis.rootCause);
      return { incident: { ...inc }, diagnosis };
    },
    async approveAndApplyFix(id, actor = 'human-approver') {
      const inc = incidents.find((i) => i.id === id);
      if (!inc) return null;
      const scope = checkScopePermission(inc.namespace);
      if (!scope.allowed) {
        logAudit(actor, 'APPLY_PATCH', `${inc.namespace}/${inc.pod_name}`, 'BLOCKED', scope.reason);
        return { blocked: true, reason: scope.reason };
      }
      if (inc.workflow_state !== 'AWAITING_APPROVAL' || !inc.proposed_patch) {
        return { invalidState: true, reason: `Incident must be in AWAITING_APPROVAL state (current: ${inc.workflow_state}).` };
      }
      const pod = pods.find((p) => p.id === inc.pod_id);
      const patch = inc.proposed_patch;
      if (pod && patch.field === 'image') pod.image = patch.after;
      if (pod && patch.field === 'memory_limit') pod.memory_limit = patch.after;
      if (pod) {
        pod.status = 'Running';
        pod.ready = '1/1';
        pod.error_detail = '';
        pod.updated_at = now();
      }
      inc.workflow_state = 'VERIFIED';
      inc.approved_by = actor;
      inc.updated_at = now();
      logAudit(actor, 'APPROVE_AND_PATCH', `${inc.namespace}/${inc.pod_name}`, 'VERIFIED', `Applied ${patch.field}: ${patch.before} -> ${patch.after}`);
      return { incident: { ...inc } };
    },
    async rollbackFix(id, actor = 'human-operator') {
      const inc = incidents.find((i) => i.id === id);
      if (!inc) return null;
      if (inc.workflow_state !== 'VERIFIED' || !inc.before_snapshot) {
        return { invalidState: true, reason: 'Only VERIFIED fixes with a saved snapshot can be rolled back.' };
      }
      const pod = pods.find((p) => p.id === inc.pod_id);
      if (pod) Object.assign(pod, inc.before_snapshot, { updated_at: now() });
      inc.workflow_state = 'ROLLED_BACK';
      inc.updated_at = now();
      logAudit(actor, 'ROLLBACK_PATCH', `${inc.namespace}/${inc.pod_name}`, 'ROLLED_BACK', 'Restored snapshot');
      return { incident: { ...inc } };
    },
    async rejectFix(id, actor = 'human-operator') {
      const inc = incidents.find((i) => i.id === id);
      if (!inc) return null;
      inc.workflow_state = 'REJECTED';
      inc.updated_at = now();
      logAudit(actor, 'REJECT_PATCH', `${inc.namespace}/${inc.pod_name}`, 'REJECTED', 'Rejected by operator');
      return { incident: { ...inc } };
    },
    async injectFault(kind = 'image-typo', actor = 'chaos-drill') {
      const suffix = String(Date.now()).slice(-4);
      const pod = {
        id: nextPodId++,
        name: `${kind}-${suffix}`,
        namespace: 'sandbox-apps',
        status: kind === 'oom' ? 'OOMKilled' : kind === 'secret' ? 'CreateContainerConfigError' : 'ImagePullBackOff',
        ready: '0/1',
        restarts: 1,
        image: kind === 'image-typo' ? 'ngnix:latest' : 'nginx:1.27-alpine',
        memory_limit: kind === 'oom' ? '1Mi' : '128Mi',
        error_detail: kind === 'secret' ? 'secret "payment-api-key" not found' : `Injected ${kind} fault`,
        updated_at: now(),
      };
      pods.push(pod);
      const inc = {
        id: nextIncId++,
        pod_id: pod.id,
        pod_name: pod.name,
        namespace: pod.namespace,
        issue_type: pod.status,
        workflow_state: 'DETECTED',
        root_cause: pod.error_detail,
        recommendation: '',
        fixable: false,
        proposed_patch: null,
        before_snapshot: null,
        retry_count: 0,
        approved_by: null,
        created_at: now(),
        updated_at: now(),
      };
      incidents.push(inc);
      logAudit(actor, 'FAULT_INJECTED', `${pod.namespace}/${pod.name}`, 'DETECTED', pod.error_detail);
      return { pod: { ...pod }, incident: { ...inc } };
    },
    async resetLab(actor = 'lab-operator') {
      nextPodId = 1;
      nextIncId = 1;
      seed();
      logAudit(actor, 'LAB_RESET', 'sandbox-apps', 'OK', 'Reset sandbox pods');
    },
    async recordExternalAudit(actor, action, target, outcome, details) {
      logAudit(actor, action, target, outcome, details);
    },
    async getSnapshot() {
      return {
        engine: 'memory',
        pods: await this.listPods(),
        incidents: await this.listIncidents(),
        auditLogs: await this.listAuditLogs(),
        scans: await this.listScans(),
        summary: summarize(pods, incidents, scans),
        timestamp: now(),
      };
    },
    async close() {},
  };
}
