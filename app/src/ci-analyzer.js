const SIGNATURES = [
  {
    category: 'Container Security Gate (Trivy / CVE)',
    severity: 'HIGH',
    pattern: /(trivy|CVE-\d{4}-\d+|CRITICAL:\s*\d+|vulnerability scan failed)/i,
    rootCause: 'DevSecOps Trivy scanner blocked the build due to unpatched Critical/High CVEs in the base image or dependencies.',
    remediationSteps: [
      'Upgrade the base image tag (e.g. node:22-alpine -> latest patch or distroless) and run `npm audit fix`.',
      'Re-run Trivy locally (`trivy fs --severity HIGH,CRITICAL .`) before pushing.',
    ],
    suggestedPatch: 'FROM node:22.14-alpine\nRUN apk upgrade --no-cache',
  },
  {
    category: 'Kubernetes ImagePullBackOff / Registry Typo',
    severity: 'HIGH',
    pattern: /(ImagePullBackOff|ErrImagePull|manifest unknown|pull access denied|ngnix)/i,
    rootCause: 'Kubernetes could not pull the container image because the repository name/tag is misspelled or private registry credentials are missing.',
    remediationSteps: [
      'Verify exact image spelling and tag on DockerHub / GHCR (e.g. `ngnix` -> `nginx:1.27-alpine`).',
      'If pulling from a private registry, verify `imagePullSecrets` in the target namespace.',
    ],
    suggestedPatch: 'image: nginx:1.27-alpine',
  },
  {
    category: 'OOMKilled / Exit Code 137',
    severity: 'HIGH',
    pattern: /(OOMKilled|exit code 137|JavaScript heap out of memory|Cannot allocate memory)/i,
    rootCause: 'Container exceeded its cgroup memory limit and was terminated by the Linux kernel OOM killer (exit 137).',
    remediationSteps: [
      'Increase `resources.limits.memory` (e.g. from `1Mi`/`128Mi` to `256Mi` or `512Mi`).',
      'Check for unbounded in-memory caches or set `--max-old-space-size` for Node.js.',
    ],
    suggestedPatch: 'resources:\n  requests: { memory: "128Mi" }\n  limits: { memory: "256Mi" }',
  },
  {
    category: 'Dependency or Module Resolution Error',
    severity: 'MEDIUM',
    pattern: /(ERR_MODULE_NOT_FOUND|Cannot find module|npm ERR!|ModuleNotFoundError|ENOENT)/i,
    rootCause: 'A required dependency or file path is missing from the container build context or lockfile.',
    remediationSteps: [
      'Verify the package is listed under `dependencies` (not only `devDependencies`) in `package.json`.',
      'Check `.dockerignore` to ensure required runtime files are not accidentally excluded.',
    ],
    suggestedPatch: 'npm install --save <missing-package> && git add package.json package-lock.json',
  },
  {
    category: 'Automated Test / Lint Gate Failure',
    severity: 'MEDIUM',
    pattern: /(not ok \d+|AssertionError|FAIL\s+|SyntaxError|✖ failing tests)/i,
    rootCause: 'Blocking CI unit/integration tests or syntax checks failed, stopping the release before image push.',
    remediationSteps: [
      'Inspect the failing test assertion in the extracted lines below.',
      'Reproduce locally with `npm test` (or `pytest`) and commit the fix.',
    ],
    suggestedPatch: 'npm run lint && npm test',
  },
  {
    category: 'Permission Denied / Non-Root Filesystem Error',
    severity: 'MEDIUM',
    pattern: /(EACCES|permission denied|Read-only file system)/i,
    rootCause: 'Unprivileged container user attempted to write to a root-owned path or read-only volume.',
    remediationSteps: [
      'Use `COPY --chown=node:node` in the Dockerfile or mount an `emptyDir` volume at the writable path.',
    ],
    suggestedPatch: 'COPY --chown=node:node src ./src',
  },
];

/**
 * Diagnose CI/CD build, Docker, or Kubernetes log text into a structured root-cause report.
 */
export function analyzeCiFailure(rawLogText) {
  const text = String(rawLogText || '').trim();
  if (!text) return { error: 'Log text cannot be empty.' };

  const lines = text.split(/\r?\n/);
  const errorLines = lines
    .filter((l) => /(error|fail|fatal|exception|oom|cve|eacces|denied|backoff|✖)/i.test(l))
    .slice(0, 8);

  for (const sig of SIGNATURES) {
    if (sig.pattern.test(text)) {
      return {
        category: sig.category,
        severity: sig.severity,
        confidence: 'HIGH',
        rootCause: sig.rootCause,
        remediationSteps: sig.remediationSteps,
        suggestedPatch: sig.suggestedPatch,
        matchedLines: errorLines.length ? errorLines : lines.slice(-5),
      };
    }
  }

  return {
    category: 'Unclassified Pipeline Failure',
    severity: 'MEDIUM',
    confidence: 'LOW',
    rootCause: 'The log exited with an error without matching a known signature; review the extracted failure lines and escalate if needed.',
    remediationSteps: [
      'Inspect the last failing step and environment variables in the workflow run.',
      'Re-run with debug logging enabled if the root cause is unclear.',
    ],
    suggestedPatch: '# Review extracted log lines and apply targeted fix',
    matchedLines: errorLines.length ? errorLines : lines.slice(-6),
  };
}
