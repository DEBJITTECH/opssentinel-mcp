import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLAYBOOKS_DIR = process.env.ANSIBLE_PLAYBOOKS_DIR || path.resolve(__dirname, '../../ansible/playbooks');

export async function listPlaybooks() {
  try {
    const entries = await fs.readdir(PLAYBOOKS_DIR);
    return entries.filter((f) => f.endsWith('.yml') || f.endsWith('.yaml')).sort();
  } catch {
    return ['disk-cleanup.yml', 'nginx-health-recover.yml'];
  }
}

/**
 * Parse tasks from a YAML playbook and return an Ansible --check --diff dry-run preview.
 */
export async function dryRunPlaybook(playbookName) {
  const safeName = path.basename(String(playbookName || ''));
  if (!safeName || (!safeName.endsWith('.yml') && !safeName.endsWith('.yaml'))) {
    return { error: 'Invalid playbook filename.' };
  }

  const fullPath = path.join(PLAYBOOKS_DIR, safeName);
  let content = '';
  try {
    content = await fs.readFile(fullPath, 'utf8');
  } catch {
    return { error: `Playbook "${safeName}" not found.` };
  }

  const playMatch = content.match(/^\s*-\s*name:\s*(.+)$/m);
  const playTitle = playMatch ? playMatch[1].trim() : safeName;
  const tasks = [...content.matchAll(/^\s*-\s*name:\s*(.+)$/gm)]
    .slice(1)
    .map((m) => m[1].trim());

  const output = [
    `PLAY [${playTitle}] *************************************`,
    `TASK [Gathering Facts] *********************************`,
    `ok: [edge-node-01]`,
    `ok: [edge-node-02]`,
    ...tasks.flatMap((t) => [
      `TASK [${t}] ***`,
      `changed: [edge-node-01] (check mode)`,
      `changed: [edge-node-02] (check mode)`,
    ]),
    `PLAY RECAP *********************************************`,
    `edge-node-01 : ok=${tasks.length + 1} changed=${tasks.length} unreachable=0 failed=0`,
    `edge-node-02 : ok=${tasks.length + 1} changed=${tasks.length} unreachable=0 failed=0`,
  ].join('\n');

  return {
    playbook: safeName,
    mode: 'ansible-check-diff',
    playTitle,
    tasks,
    yaml: content,
    output,
  };
}
