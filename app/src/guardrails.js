export const MAX_RETRIES_PER_INCIDENT = 3;

export const ALLOWED_NAMESPACES = new Set(
  (process.env.ALLOWED_NAMESPACES || 'sandbox-apps,default')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
);

export const PROTECTED_NAMESPACES = new Set(
  (process.env.PROTECTED_NAMESPACES || 'kube-system,kube-public,kube-node-lease,prod-db')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
);

export function checkScopePermission(namespace) {
  const ns = String(namespace || '').trim().toLowerCase();
  if (PROTECTED_NAMESPACES.has(ns)) {
    return {
      allowed: false,
      reason: `Guardrail Scope Block: namespace "${ns}" is protected and cannot be modified autonomously.`,
    };
  }
  if (!ALLOWED_NAMESPACES.has(ns)) {
    return {
      allowed: false,
      reason: `Guardrail Scope Block: namespace "${ns}" is outside allowed namespaces (${[...ALLOWED_NAMESPACES].join(', ')}).`,
    };
  }
  return { allowed: true };
}

/**
 * Deterministic AIOps root-cause analyzer and minimal-patch generator.
 * Separates safely auto-fixable issues (with human approval) from unfixable issues (must escalate).
 */
export function diagnosePodProblem(pod) {
  const scope = checkScopePermission(pod.namespace);
  if (!scope.allowed) {
    return {
      fixable: false,
      mustEscalate: true,
      rootCause: `Pod ${pod.namespace}/${pod.name} is in status ${pod.status}, inside a protected namespace.`,
      recommendation: scope.reason,
      proposedPatch: null,
    };
  }

  if (pod.status === 'ImagePullBackOff') {
    const fixedImage = pod.image.replace(/\bngnix\b/i, 'nginx').replace(/:latest$/, ':1.27-alpine');
    const finalImage = fixedImage === pod.image ? 'nginx:1.27-alpine' : fixedImage;
    return {
      fixable: true,
      mustEscalate: false,
      rootCause: `Container image "${pod.image}" failed to pull (repository typo / invalid tag).`,
      recommendation: `Patch container image to "${finalImage}" and preserve pod spec.`,
      proposedPatch: {
        kind: 'PodPatch',
        field: 'image',
        before: pod.image,
        after: finalImage,
        kubectlEquivalent: `kubectl patch pod ${pod.name} -n ${pod.namespace} -p '{"spec":{"containers":[{"name":"${pod.name}","image":"${finalImage}"}]}}'`,
      },
    };
  }

  if (pod.status === 'OOMKilled') {
    return {
      fixable: true,
      mustEscalate: false,
      rootCause: `Container terminated with OOMKilled because memory limit (${pod.memory_limit}) is too small.`,
      recommendation: 'Raise memory limit from 1Mi to 256Mi via minimal strategic-merge patch.',
      proposedPatch: {
        kind: 'PodPatch',
        field: 'memory_limit',
        before: pod.memory_limit,
        after: '256Mi',
        kubectlEquivalent: `kubectl patch pod ${pod.name} -n ${pod.namespace} -p '{"spec":{"containers":[{"name":"${pod.name}","resources":{"limits":{"memory":"256Mi"}}}]}}'`,
      },
    };
  }

  if (pod.status === 'CreateContainerConfigError') {
    return {
      fixable: false,
      mustEscalate: true,
      rootCause: `Pod "${pod.name}" references a missing Secret or ConfigMap (${pod.error_detail || 'db-credentials'}).`,
      recommendation: 'AI agents must NEVER invent secrets or credentials. Escalating to a human operator to provision the missing Secret.',
      proposedPatch: null,
    };
  }

  return {
    fixable: false,
    mustEscalate: true,
    rootCause: `Pod "${pod.name}" is in state "${pod.status}" which requires manual investigation.`,
    recommendation: 'Escalate to on-call engineer.',
    proposedPatch: null,
  };
}
