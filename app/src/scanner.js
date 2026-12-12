const PROTECTED_NS = new Set(['kube-system', 'kube-public', 'kube-node-lease', 'prod-db']);

/**
 * Scan a Kubernetes YAML manifest against DevSecOps security & reliability rules.
 */
export function scanManifestDevSecOps(yamlText) {
  const text = String(yamlText || '').trim();
  if (!text) {
    return { error: 'Manifest YAML cannot be empty.' };
  }

  const findings = [];
  let score = 100;

  const nsMatch = text.match(/^\s*namespace:\s*["']?([a-zA-Z0-9._-]+)["']?/m);
  const namespace = nsMatch ? nsMatch[1].toLowerCase() : 'default';
  const nameMatch = text.match(/^\s*name:\s*["']?([a-zA-Z0-9._-]+)["']?/m);
  const resourceName = nameMatch ? nameMatch[1] : 'app-workload';

  if (PROTECTED_NS.has(namespace)) {
    score -= 25;
    findings.push({
      ruleId: 'GOV-001',
      severity: 'HIGH',
      title: `Protected namespace "${namespace}" targeted`,
      remediation: 'Deploy application workloads into a scoped application namespace such as "sandbox-apps".',
    });
  }

  if (!/runAsNonRoot:\s*true/i.test(text)) {
    score -= 20;
    findings.push({
      ruleId: 'SEC-001',
      severity: 'HIGH',
      title: 'Container may run as root (runAsNonRoot: true missing)',
      remediation: 'Add securityContext.runAsNonRoot: true and a non-root runAsUser.',
    });
  }

  if (!/allowPrivilegeEscalation:\s*false/i.test(text)) {
    score -= 20;
    findings.push({
      ruleId: 'SEC-002',
      severity: 'HIGH',
      title: 'Privilege escalation not disabled (allowPrivilegeEscalation: false missing)',
      remediation: 'Set container securityContext.allowPrivilegeEscalation: false.',
    });
  }

  if (!/drop:\s*\[\s*["']?ALL["']?\s*\]/i.test(text) && !/drop:\s*\n\s*-\s*ALL/i.test(text)) {
    score -= 10;
    findings.push({
      ruleId: 'SEC-003',
      severity: 'MEDIUM',
      title: 'Linux capabilities not dropped (capabilities.drop: ["ALL"] missing)',
      remediation: 'Drop all Linux capabilities under container securityContext.capabilities.',
    });
  }

  const imageMatch = text.match(/image:\s*["']?([^\s"']+)["']?/);
  const imageRef = imageMatch ? imageMatch[1] : '';
  if (imageRef && (imageRef.endsWith(':latest') || !imageRef.includes(':'))) {
    score -= 10;
    findings.push({
      ruleId: 'SEC-004',
      severity: 'MEDIUM',
      title: `Mutable image tag detected (${imageRef})`,
      remediation: 'Pin an immutable version tag or SHA digest (e.g. nginx:1.27-alpine).',
    });
  }

  if (!/resources:\s*\n[\s\S]*requests:/i.test(text) || !/limits:/i.test(text)) {
    score -= 10;
    findings.push({
      ruleId: 'REL-001',
      severity: 'MEDIUM',
      title: 'Missing CPU/Memory requests or limits',
      remediation: 'Define both resources.requests and resources.limits to prevent OOM/noisy-neighbor outages.',
    });
  }

  if (!/readinessProbe:/i.test(text) || !/livenessProbe:/i.test(text)) {
    score -= 5;
    findings.push({
      ruleId: 'REL-002',
      severity: 'LOW',
      title: 'Missing readinessProbe or livenessProbe',
      remediation: 'Add HTTP or TCP readinessProbe and livenessProbe for zero-downtime rollouts.',
    });
  }

  score = Math.max(0, score);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : 'F';

  const hardenedPatchYaml = [
    `# DevSecOps Hardened Patch for ${resourceName}`,
    `spec:`,
    `  template:`,
    `    spec:`,
    `      securityContext:`,
    `        runAsNonRoot: true`,
    `        runAsUser: 1000`,
    `      containers:`,
    `        - name: ${resourceName}`,
    `          securityContext:`,
    `            allowPrivilegeEscalation: false`,
    `            capabilities:`,
    `              drop: ["ALL"]`,
    `          resources:`,
    `            requests: { cpu: "100m", memory: "128Mi" }`,
    `            limits: { cpu: "500m", memory: "256Mi" }`,
  ].join('\n');

  return {
    resourceName,
    namespace,
    score,
    grade,
    passed: findings.filter((f) => f.severity === 'HIGH').length === 0,
    findings,
    hardenedPatchYaml,
  };
}
