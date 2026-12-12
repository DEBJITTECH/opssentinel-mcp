import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { dryRunPlaybook, listPlaybooks } from './ansible.js';
import { analyzeCiFailure } from './ci-analyzer.js';
import { ALLOWED_NAMESPACES, PROTECTED_NAMESPACES } from './guardrails.js';
import { MCP_TOOL_CATALOG } from './mcp-server.js';
import { scanManifestDevSecOps } from './scanner.js';
import { createSseBroker } from './sse.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../public');
const MAX_BODY_BYTES = 64 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';",
};

function sendJson(res, status, payload, extraHeaders = {}) {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Cache-Control': 'no-store',
    'Content-Type': 'application/json; charset=utf-8',
    ...extraHeaders,
  });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Payload exceeds 64KB limit.'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error('Malformed JSON body.'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function parsePositiveId(segment) {
  const id = Number(segment);
  return Number.isInteger(id) && id > 0 ? id : null;
}

export function createApp({ store, logger = (entry) => console.log(JSON.stringify(entry)) } = {}) {
  const sse = createSseBroker();

  const broadcastSnapshot = async (eventName, extra = {}) => {
    const snapshot = await store.getSnapshot();
    sse.broadcast(eventName, { ...extra, snapshot });
    return snapshot;
  };

  const server = http.createServer(async (req, res) => {
    const started = Date.now();
    const method = req.method || 'GET';
    const url = new URL(req.url || '/', 'http://localhost');
    const pathname = url.pathname;

    res.on('finish', () => {
      if (pathname === '/api/stream') return;
      logger({
        timestamp: new Date().toISOString(),
        level: res.statusCode >= 500 ? 'error' : 'info',
        method,
        path: pathname,
        status: res.statusCode,
        durationMs: Date.now() - started,
      });
    });

    try {
      if (method === 'GET' && pathname === '/healthz') {
        return sendJson(res, 200, { status: 'ok', service: 'opssentinel-mcp', sseClients: sse.clientCount() });
      }

      if (method === 'GET' && pathname === '/readyz') {
        const db = await store.ping();
        return sendJson(res, 200, { status: 'ready', database: db });
      }

      if (method === 'GET' && pathname === '/api/stream') {
        const snapshot = await store.getSnapshot();
        sse.addClient(req, res, snapshot);
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const snapshot = await store.getSnapshot();
        return sendJson(res, 200, {
          ...snapshot,
          guardrails: {
            allowedNamespaces: [...ALLOWED_NAMESPACES],
            protectedNamespaces: [...PROTECTED_NAMESPACES],
          },
          mcpTools: MCP_TOOL_CATALOG,
        });
      }

      if (method === 'GET' && pathname === '/api/report') {
        const snapshot = await store.getSnapshot();
        return sendJson(
          res,
          200,
          { generatedAt: snapshot.timestamp, ...snapshot },
          { 'Content-Disposition': 'attachment; filename="opssentinel-audit-report.json"' }
        );
      }

      if (method === 'GET' && pathname === '/api/mcp/tools') {
        return sendJson(res, 200, {
          transport: 'stdio',
          command: 'node app/src/mcp-server.js',
          tools: MCP_TOOL_CATALOG,
        });
      }

      if (method === 'GET' && pathname === '/api/ansible/playbooks') {
        const playbooks = await listPlaybooks();
        return sendJson(res, 200, { playbooks });
      }

      if (method === 'POST' && pathname === '/api/ansible/dry-run') {
        const body = await readJsonBody(req);
        const result = await dryRunPlaybook(body?.playbook);
        if (result.error) return sendJson(res, 400, { error: result.error });
        await store.recordExternalAudit('web-operator', 'ANSIBLE_DRY_RUN', result.playbook, 'OK', `Previewed ${result.tasks.length} tasks`);
        await broadcastSnapshot('audit.updated');
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/devsecops/scan') {
        const body = await readJsonBody(req);
        const result = scanManifestDevSecOps(body?.yaml);
        if (result.error) return sendJson(res, 400, { error: result.error });
        await store.recordScan(result, 'web-operator');
        await broadcastSnapshot('scan.completed', { scan: result });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/ci/analyze') {
        const body = await readJsonBody(req);
        const analysis = analyzeCiFailure(body?.logText);
        if (analysis.error) return sendJson(res, 400, { error: analysis.error });
        await store.recordExternalAudit('web-operator', 'CI_FAILURE_ANALYZED', analysis.category, analysis.severity, analysis.rootCause);
        await broadcastSnapshot('audit.updated');
        return sendJson(res, 200, analysis);
      }

      if (method === 'POST' && pathname === '/api/pods/inject') {
        const body = await readJsonBody(req);
        const created = await store.injectFault(body?.kind || 'image-typo', 'web-operator');
        await broadcastSnapshot('workflow.updated', created);
        return sendJson(res, 201, created);
      }

      if (method === 'POST' && pathname === '/api/lab/reset') {
        await store.resetLab('web-operator');
        const snapshot = await broadcastSnapshot('workflow.updated', { reset: true });
        return sendJson(res, 200, { reset: true, snapshot });
      }

      const diagnoseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/diagnose$/);
      if (method === 'POST' && diagnoseMatch) {
        const id = parsePositiveId(diagnoseMatch[1]);
        if (!id) return sendJson(res, 400, { error: 'Invalid incident ID.' });
        const result = await store.diagnoseIncident(id, 'aiops-agent');
        if (!result) return sendJson(res, 404, { error: 'Incident not found.' });
        await broadcastSnapshot('workflow.updated', result);
        if (result.blocked) return sendJson(res, 429, { error: result.reason });
        return sendJson(res, 200, result);
      }

      const approveMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/approve$/);
      if (method === 'POST' && approveMatch) {
        const id = parsePositiveId(approveMatch[1]);
        if (!id) return sendJson(res, 400, { error: 'Invalid incident ID.' });
        const body = await readJsonBody(req);
        const actor = typeof body?.approver === 'string' && body.approver.trim() ? body.approver.trim().slice(0, 60) : 'DEBJIT-SRE';
        const result = await store.approveAndApplyFix(id, actor);
        if (!result) return sendJson(res, 404, { error: 'Incident not found.' });
        await broadcastSnapshot('workflow.updated', result);
        if (result.blocked) return sendJson(res, 403, { error: result.reason });
        if (result.invalidState) return sendJson(res, 409, { error: result.reason });
        return sendJson(res, 200, result);
      }

      const rejectMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/reject$/);
      if (method === 'POST' && rejectMatch) {
        const id = parsePositiveId(rejectMatch[1]);
        if (!id) return sendJson(res, 400, { error: 'Invalid incident ID.' });
        const result = await store.rejectFix(id, 'DEBJIT-SRE');
        if (!result) return sendJson(res, 404, { error: 'Incident not found.' });
        await broadcastSnapshot('workflow.updated', result);
        return sendJson(res, 200, result);
      }

      const rollbackMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/rollback$/);
      if (method === 'POST' && rollbackMatch) {
        const id = parsePositiveId(rollbackMatch[1]);
        if (!id) return sendJson(res, 400, { error: 'Invalid incident ID.' });
        const result = await store.rollbackFix(id, 'DEBJIT-SRE');
        if (!result) return sendJson(res, 404, { error: 'Incident not found.' });
        await broadcastSnapshot('workflow.updated', result);
        if (result.invalidState) return sendJson(res, 409, { error: result.reason });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && !pathname.startsWith('/api/')) {
        const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const resolved = path.resolve(PUBLIC_DIR, rel);
        if (!resolved.startsWith(PUBLIC_DIR)) return sendJson(res, 403, { error: 'Forbidden' });
        try {
          const content = await fs.readFile(resolved);
          const ext = path.extname(resolved);
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
          });
          res.end(content);
          return;
        } catch {
          return sendJson(res, 404, { error: 'Not found' });
        }
      }

      return sendJson(res, 404, { error: 'Route not found.' });
    } catch (err) {
      if (err.statusCode === 400 || err.statusCode === 413) {
        return sendJson(res, err.statusCode, { error: err.message });
      }
      return sendJson(res, 500, { error: 'Internal server error.' });
    }
  });

  return {
    server,
    sse,
    async shutdown() {
      sse.closeAll();
      await new Promise((resolve) => server.close(resolve));
      await store.close();
    },
  };
}
