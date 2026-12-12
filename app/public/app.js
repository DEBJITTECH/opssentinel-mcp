const INSECURE_SAMPLE_YAML = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-payment-api
  namespace: sandbox-apps
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: payment-api
          image: ghcr.io/debjittech/payment-api:latest
          securityContext:
            runAsNonRoot: false
            privileged: true`;

const HARDENED_SAMPLE_YAML = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-payment-api
  namespace: sandbox-apps
spec:
  replicas: 2
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: payment-api
          image: ghcr.io/debjittech/payment-api:1.4.2
          securityContext:
            runAsNonRoot: true
            privileged: false
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "256Mi"
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080`;

const SAMPLE_CI_LOGS = {
  trivy: `Run aquasecurity/trivy-action@0.28.0
2026-12-12T10:14:02Z INFO  Vulnerability scanning is enabled
2026-12-12T10:14:09Z ERROR Total: 3 (HIGH: 2, CRITICAL: 1)
CVE-2025-44123 | openssl | 3.0.13-r0 | CRITICAL | Fixed in 3.0.15-r1
Error: Process completed with exit code 1.`,
  oom: `Step 4/8: RUN npm run build
FATAL ERROR: Ineffective mark-comp near heap limit Allocation failed - JavaScript heap out of memory
ExitCode 137 (OOMKilled) on runner container`,
  imagepull: `Events:
Warning  Failed     12s (x3 over 40s)  kubelet  Failed to pull image "ghcr.io/debjittech/api:v99": rpc error: code = NotFound desc = manifest unknown
Warning  Failed     12s (x3 over 40s)  kubelet  Error: ErrImagePull`
};

const state = {
  overview: null,
  eventSource: null
};

const el = (id) => document.getElementById(id);

function showBanner(message, level = 'is-ok') {
  const banner = el('alertBanner');
  banner.textContent = message;
  banner.className = `alert-banner ${level}`;
}

function createBadge(text, variant = 'pill-muted') {
  const span = document.createElement('span');
  span.className = `pill ${variant}`;
  span.textContent = text;
  return span;
}

function stateVariant(workflowState) {
  switch (workflowState) {
    case 'VERIFIED':
      return 'pill-ok';
    case 'AWAITING_APPROVAL':
      return 'pill-accent';
    case 'ROLLED_BACK':
    case 'DETECTED':
    case 'DIAGNOSING':
      return 'pill-warn';
    case 'ESCALATED':
    case 'REJECTED':
    case 'FAILED':
      return 'pill-danger';
    default:
      return 'pill-muted';
  }
}

function podVariant(status) {
  if (status === 'Running') return 'pill-ok';
  if (status === 'RolledBack') return 'pill-warn';
  return 'pill-danger';
}

async function apiJson(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.payload = data;
    throw err;
  }
  return data;
}

function renderSummary(overview) {
  const s = overview.summary || {};
  el('engineBadge').textContent = `ENGINE: ${String(overview.engine || 'memory').toUpperCase()}`;
  el('kpiTotalPods').textContent = String(s.totalPods ?? 0);
  el('kpiHealthySub').textContent = `${s.healthyPods ?? 0} healthy`;
  el('kpiBrokenPods').textContent = String(s.brokenPods ?? 0);
  el('kpiAwaitingApproval').textContent = String(s.awaitingApproval ?? 0);
  el('kpiVerifiedFixes').textContent = String(s.verifiedFixes ?? 0);
  el('kpiEscalated').textContent = String(s.escalatedCount ?? 0);
  el('kpiScans').textContent = String(s.scansCount ?? 0);

  const latestScan = (overview.scans || [])[0];
  el('kpiLastScore').textContent = latestScan
    ? `Last: ${latestScan.score}/100 (${latestScan.grade})`
    : 'No scans yet';

  const incidents = overview.incidents || [];
  const detectedCount = incidents.filter((i) => i.workflow_state === 'DETECTED').length;
  el('svgCountDetected').textContent = `${detectedCount} active`;
  el('svgCountApproval').textContent = `${s.awaitingApproval ?? 0} queued`;
  el('svgCountVerified').textContent = `${s.verifiedFixes ?? 0} fixed`;
  el('svgCountEscalated').textContent = `${s.escalatedCount ?? 0} escalated`;
}

async function handleIncidentAction(incidentId, action) {
  try {
    if (action === 'diagnose') {
      const res = await apiJson(`/api/incidents/${incidentId}/diagnose`, { method: 'POST', body: '{}' });
      showBanner(
        `Diagnosed incident #${incidentId} (${res.incident.pod_name}): ${res.incident.workflow_state}`,
        res.incident.workflow_state === 'ESCALATED' ? 'is-warn' : 'is-ok'
      );
    } else if (action === 'approve') {
      const res = await apiJson(`/api/incidents/${incidentId}/approve`, {
        method: 'POST',
        body: JSON.stringify({ approver: 'debjit-operator' })
      });
      showBanner(`Approved & applied fix for ${res.incident.pod_name} (status: ${res.incident.workflow_state}).`, 'is-ok');
    } else if (action === 'reject') {
      const res = await apiJson(`/api/incidents/${incidentId}/reject`, {
        method: 'POST',
        body: JSON.stringify({ approver: 'debjit-operator' })
      });
      showBanner(`Rejected patch for ${res.incident.pod_name}.`, 'is-warn');
    } else if (action === 'rollback') {
      const res = await apiJson(`/api/incidents/${incidentId}/rollback`, {
        method: 'POST',
        body: JSON.stringify({ actor: 'debjit-operator' })
      });
      showBanner(`Rolled back ${res.incident.pod_name} to pre-patch snapshot.`, 'is-warn');
    }
    await refreshOverview();
  } catch (err) {
    showBanner(`Blocked / Error (HTTP ${err.status || 400}): ${err.message}`, 'is-danger');
    await refreshOverview();
  }
}

function renderIncidents(incidents) {
  const container = el('incidentsList');
  container.replaceChildren();

  for (const inc of incidents || []) {
    const card = document.createElement('article');
    card.className = 'incident-card';

    const top = document.createElement('div');
    top.className = 'incident-top';

    const left = document.createElement('div');
    const title = document.createElement('h3');
    title.className = 'incident-title';
    title.textContent = `#${inc.id} ${inc.pod_name}`;
    const meta = document.createElement('div');
    meta.className = 'incident-meta';
    meta.textContent = `ns: ${inc.namespace} | type: ${inc.issue_type} | retries: ${inc.retry_count}/3`;
    left.append(title, meta);

    top.append(left, createBadge(inc.workflow_state, stateVariant(inc.workflow_state)));
    card.appendChild(top);

    const detail = document.createElement('p');
    detail.className = 'incident-detail';
    detail.textContent = inc.root_cause || inc.recommendation || 'Pending diagnosis. Click Diagnose to run RCA.';
    card.appendChild(detail);

    if (inc.proposed_patch) {
      const pre = document.createElement('pre');
      pre.className = 'patch-box';
      pre.textContent = `Proposed patch: ${JSON.stringify(inc.proposed_patch, null, 2)}`;
      card.appendChild(pre);
    }

    const actions = document.createElement('div');
    actions.className = 'btn-row';

    const diagBtn = document.createElement('button');
    diagBtn.type = 'button';
    diagBtn.className = 'btn btn-secondary';
    diagBtn.textContent = 'Diagnose';
    diagBtn.disabled = inc.retry_count >= 3 || inc.workflow_state === 'VERIFIED';
    diagBtn.addEventListener('click', () => handleIncidentAction(inc.id, 'diagnose'));

    const approveBtn = document.createElement('button');
    approveBtn.type = 'button';
    approveBtn.className = 'btn btn-success';
    approveBtn.textContent = 'Approve & Apply';
    approveBtn.disabled = inc.workflow_state !== 'AWAITING_APPROVAL';
    approveBtn.addEventListener('click', () => handleIncidentAction(inc.id, 'approve'));

    const rejectBtn = document.createElement('button');
    rejectBtn.type = 'button';
    rejectBtn.className = 'btn btn-danger';
    rejectBtn.textContent = 'Reject';
    rejectBtn.disabled = inc.workflow_state !== 'AWAITING_APPROVAL';
    rejectBtn.addEventListener('click', () => handleIncidentAction(inc.id, 'reject'));

    const rollbackBtn = document.createElement('button');
    rollbackBtn.type = 'button';
    rollbackBtn.className = 'btn btn-secondary';
    rollbackBtn.textContent = 'Rollback';
    rollbackBtn.disabled = inc.workflow_state !== 'VERIFIED';
    rollbackBtn.addEventListener('click', () => handleIncidentAction(inc.id, 'rollback'));

    actions.append(diagBtn, approveBtn, rejectBtn, rollbackBtn);
    card.appendChild(actions);
    container.appendChild(card);
  }
}

function renderPods(pods) {
  const tbody = el('podsTableBody');
  tbody.replaceChildren();
  for (const pod of pods || []) {
    const tr = document.createElement('tr');
    const c1 = document.createElement('td');
    c1.textContent = pod.name;
    const c2 = document.createElement('td');
    c2.textContent = pod.namespace;
    const c3 = document.createElement('td');
    c3.appendChild(createBadge(pod.status, podVariant(pod.status)));
    const c4 = document.createElement('td');
    c4.textContent = pod.ready;
    const c5 = document.createElement('td');
    c5.textContent = String(pod.restarts);
    const c6 = document.createElement('td');
    c6.textContent = pod.image;
    const c7 = document.createElement('td');
    c7.textContent = pod.memory_limit || 'unset';
    tr.append(c1, c2, c3, c4, c5, c6, c7);
    tbody.appendChild(tr);
  }
}

function renderAuditLogs(auditLogs) {
  const tbody = el('auditTableBody');
  tbody.replaceChildren();
  for (const log of (auditLogs || []).slice(0, 18)) {
    const tr = document.createElement('tr');
    const c1 = document.createElement('td');
    c1.textContent = log.actor;
    const c2 = document.createElement('td');
    c2.textContent = log.action;
    const c3 = document.createElement('td');
    c3.textContent = log.target;
    const c4 = document.createElement('td');
    const outcomeVariant =
      log.outcome === 'BLOCKED' || log.outcome === 'ESCALATED'
        ? 'pill-danger'
        : log.outcome === 'ROLLED_BACK' || log.outcome === 'REJECTED'
          ? 'pill-warn'
          : 'pill-ok';
    c4.appendChild(createBadge(log.outcome, outcomeVariant));
    const c5 = document.createElement('td');
    c5.textContent = log.details;
    tr.append(c1, c2, c3, c4, c5);
    tbody.appendChild(tr);
  }
}

function renderMcpTools(tools) {
  const list = el('mcpToolsList');
  list.replaceChildren();
  for (const tool of tools || []) {
    const li = document.createElement('li');
    li.className = 'tool-item';

    const head = document.createElement('div');
    head.className = 'tool-head';
    const name = document.createElement('strong');
    name.textContent = tool.name;
    const badge = createBadge(
      tool.mode,
      tool.mode === 'guarded-mutation' ? 'pill-accent' : 'pill-ok'
    );
    head.append(name, badge);

    const desc = document.createElement('span');
    desc.className = 'muted';
    desc.textContent = tool.description;
    li.append(head, desc);
    list.appendChild(li);
  }
}

function renderOverview(overview) {
  state.overview = overview;
  renderSummary(overview);
  renderIncidents(overview.incidents);
  renderPods(overview.pods);
  renderAuditLogs(overview.auditLogs);
  if (overview.mcpTools) {
    renderMcpTools(overview.mcpTools);
  }
}

async function refreshOverview() {
  const overview = await apiJson('/api/overview');
  renderOverview(overview);
}

async function injectFault(kind) {
  try {
    const res = await apiJson('/api/pods/inject', {
      method: 'POST',
      body: JSON.stringify({ kind })
    });
    showBanner(`Injected ${kind} fault pod: ${res.pod.name}`, 'is-warn');
    await refreshOverview();
  } catch (err) {
    showBanner(`Failed to inject fault: ${err.message}`, 'is-danger');
  }
}

async function testProtectedScopeBlock() {
  const incidents = state.overview?.incidents || [];
  const protectedIncident = incidents.find((i) => i.namespace === 'kube-system');
  if (!protectedIncident) {
    showBanner('Protected kube-system incident not found in snapshot. Reset lab first.', 'is-warn');
    return;
  }
  await handleIncidentAction(protectedIncident.id, 'approve');
}

async function runDevSecOpsScan() {
  try {
    const yaml = el('yamlInput').value;
    const res = await apiJson('/api/devsecops/scan', {
      method: 'POST',
      body: JSON.stringify({ yaml })
    });
    el('scanResultBox').classList.remove('hidden');

    const circumference = 201;
    const offset = Math.round(circumference - (res.score / 100) * circumference);
    const arc = el('scanScoreArc');
    arc.setAttribute('stroke-dashoffset', String(offset));
    arc.setAttribute('stroke', res.score >= 80 ? '#22c55e' : res.score >= 60 ? '#f59e0b' : '#ef4444');
    el('scanScoreText').textContent = String(res.score);

    el('scanResourceLabel').textContent = `${res.resourceName} (${res.namespace})`;
    el('scanGradePill').textContent = `GRADE ${res.grade}`;
    el('scanGradePill').className = `pill ${res.passed ? 'pill-ok' : 'pill-danger'}`;
    el('scanGatePill').textContent = res.passed ? 'GATE PASSED' : 'GATE BLOCKED (HIGH FINDING)';
    el('scanGatePill').className = `pill ${res.passed ? 'pill-ok' : 'pill-danger'}`;
    el('scanFindingsSummary').textContent = `${res.findings.length} security/reliability findings detected.`;

    const list = el('scanFindingsList');
    list.replaceChildren();
    if (res.findings.length === 0) {
      const li = document.createElement('li');
      li.textContent = 'All 7 DevSecOps policies passed.';
      list.appendChild(li);
    } else {
      for (const f of res.findings) {
        const li = document.createElement('li');
        li.textContent = `[${f.ruleId || f.id || 'RULE'} | ${f.severity}] ${f.title} — Fix: ${f.remediation}`;
        list.appendChild(li);
      }
    }
    el('hardenedPatchPre').textContent = res.hardenedPatchYaml;
    showBanner(`DevSecOps scan complete: ${res.score}/100 (Grade ${res.grade})`, res.passed ? 'is-ok' : 'is-warn');
    await refreshOverview();
  } catch (err) {
    showBanner(`Scan error: ${err.message}`, 'is-danger');
  }
}

async function runCiAnalysis() {
  try {
    const logText = el('ciLogInput').value;
    const res = await apiJson('/api/ci/analyze', {
      method: 'POST',
      body: JSON.stringify({ logText })
    });
    el('ciResultBox').classList.remove('hidden');
    el('ciCategoryLabel').textContent = res.category;
    const sevPill = el('ciSeverityPill');
    sevPill.textContent = res.severity;
    sevPill.className = `pill ${res.severity === 'CRITICAL' ? 'pill-danger' : 'pill-warn'}`;
    el('ciConfidenceLabel').textContent = `Confidence: ${res.confidence || 'UNKNOWN'}`;
    el('ciRootCauseText').textContent = res.rootCause;

    const stepsList = el('ciStepsList');
    stepsList.replaceChildren();
    for (const step of res.remediationSteps || []) {
      const li = document.createElement('li');
      li.textContent = step;
      stepsList.appendChild(li);
    }
    el('ciPatchPre').textContent = res.suggestedPatch || '';
    showBanner(`CI log diagnosed: ${res.category}`, 'is-ok');
    await refreshOverview();
  } catch (err) {
    showBanner(`CI analysis error: ${err.message}`, 'is-danger');
  }
}

async function loadPlaybooks() {
  const data = await apiJson('/api/ansible/playbooks');
  const select = el('ansiblePlaybookSelect');
  select.replaceChildren();
  for (const name of data.playbooks || []) {
    const opt = document.createElement('option');
    opt.value = name;
    opt.textContent = name;
    select.appendChild(opt);
  }
}

async function runAnsibleDryRun() {
  try {
    const playbook = el('ansiblePlaybookSelect').value;
    const res = await apiJson('/api/ansible/dry-run', {
      method: 'POST',
      body: JSON.stringify({ playbook })
    });
    el('ansibleOutputPre').textContent = res.output;
    showBanner(`Ansible --check --diff dry-run completed for ${playbook}.`, 'is-ok');
    await refreshOverview();
  } catch (err) {
    showBanner(`Ansible dry-run failed: ${err.message}`, 'is-danger');
  }
}

function connectSse() {
  const es = new EventSource('/api/stream');
  state.eventSource = es;

  es.onopen = () => {
    const pill = el('sseStatus');
    pill.textContent = 'LIVE · SSE';
    pill.className = 'pill pill-ok';
  };

  const onSnapshotPayload = (event) => {
    try {
      const payload = JSON.parse(event.data);
      const snapshot = payload.snapshot || payload;
      renderOverview({
        ...snapshot,
        mcpTools: state.overview?.mcpTools || null
      });
    } catch {
      // ignore malformed frame
    }
  };

  es.addEventListener('snapshot', onSnapshotPayload);
  es.addEventListener('workflow.updated', onSnapshotPayload);
  es.addEventListener('scan.completed', onSnapshotPayload);
  es.addEventListener('audit.updated', onSnapshotPayload);

  es.onerror = () => {
    const pill = el('sseStatus');
    pill.textContent = 'RECONNECTING';
    pill.className = 'pill pill-warn';
  };
}

function wireEvents() {
  el('themeToggleBtn').addEventListener('click', () => {
    const root = document.documentElement;
    const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
    root.dataset.theme = next;
    el('themeToggleBtn').textContent = next === 'dark' ? 'Light Mode' : 'Dark Mode';
  });

  el('injectTypoBtn').addEventListener('click', () => injectFault('image-typo'));
  el('injectOomBtn').addEventListener('click', () => injectFault('oom'));
  el('injectSecretBtn').addEventListener('click', () => injectFault('secret'));
  el('testScopeBlockBtn').addEventListener('click', testProtectedScopeBlock);
  el('resetLabBtn').addEventListener('click', async () => {
    await apiJson('/api/lab/reset', { method: 'POST', body: '{}' });
    showBanner('Lab environment reset to initial broken pods.', 'is-ok');
    await refreshOverview();
  });

  el('loadInsecureYamlBtn').addEventListener('click', () => {
    el('yamlInput').value = INSECURE_SAMPLE_YAML;
  });
  el('loadHardenedYamlBtn').addEventListener('click', () => {
    el('yamlInput').value = HARDENED_SAMPLE_YAML;
  });
  el('runDevSecOpsScanBtn').addEventListener('click', runDevSecOpsScan);

  el('loadTrivyLogBtn').addEventListener('click', () => {
    el('ciLogInput').value = SAMPLE_CI_LOGS.trivy;
  });
  el('loadOomLogBtn').addEventListener('click', () => {
    el('ciLogInput').value = SAMPLE_CI_LOGS.oom;
  });
  el('loadImagePullLogBtn').addEventListener('click', () => {
    el('ciLogInput').value = SAMPLE_CI_LOGS.imagepull;
  });
  el('runCiAnalyzeBtn').addEventListener('click', runCiAnalysis);

  el('runAnsibleDryRunBtn').addEventListener('click', runAnsibleDryRun);
}

async function init() {
  el('yamlInput').value = INSECURE_SAMPLE_YAML;
  el('ciLogInput').value = SAMPLE_CI_LOGS.trivy;
  wireEvents();
  await Promise.all([refreshOverview(), loadPlaybooks()]);
  connectSse();
}

init().catch((err) => {
  showBanner(`Failed to initialize OpsSentinel UI: ${err.message}`, 'is-danger');
});
