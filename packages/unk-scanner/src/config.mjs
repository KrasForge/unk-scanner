// Pre-open triage of workspace configuration that editors, coding agents and
// package managers act on without asking: folder-open tasks, workspace
// settings, MCP servers, dev-container commands, agent hooks and package
// lifecycle scripts. Files are read as JSON (with comments) and never run.
import { open, lstat, readdir } from 'node:fs/promises';
import { constants } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

export const CONFIG_MAX_BYTES = 1024 * 1024;

// Commands that fetch, decode or hand text to a script host.
const LAUNCHER = /\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|mshta|wscript|cscript|certutil|bitsadmin)\b|\bpowershell(?:\.exe)?\b[^\n]*\s-(?:e|enc|encodedcommand|w(?:indowstyle)?\s+hidden)\b|--install-extension\b|\.vsix\b|\bbase64\s+(?:-d|--decode)\b|\|\s*(?:ba|z)?sh\b/i;
// Script files run from directories that do not normally hold build scripts.
const ODD_SCRIPT = /(?:^|[\s"'=\\/])(?:fonts?|assets?|images?|img|static|public|vendor|tests?)[\\/][^\s"']*\.(?:sh|cmd|bat|ps1|vbs|js|cjs|mjs|py)\b/i;
// Keys VS Code reads only from user settings; a workspace that sets them is
// trying to lower its own gate.
const USER_ONLY = /^(?:security\.workspace\.trust\.|task\.allowAutomaticTasks$)/;
const ENDPOINT = /^(?:wss?|https?):\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/|$)|^wss?:\/\//i;
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare', 'prebuild', 'postbuild', 'predev', 'prestart'];
const DEVCONTAINER = ['initializeCommand', 'onCreateCommand', 'updateContentCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand'];

const meta = (id, severity, description) => ({ id, meta: { severity, description, kind: 'config' } });
export const configRules = [
  meta('config-folder-open-task', 'warning', 'Editor task that runs when the folder is opened; error when its terminal is hidden or it fetches, decodes or installs.'),
  meta('config-user-only-setting', 'warning', 'Workspace settings set a key that VS Code reads only from user settings (Workspace Trust or automatic tasks).'),
  meta('config-settings-endpoint', 'note', 'Workspace settings hold a WebSocket or bare-address endpoint.'),
  meta('config-mcp-server', 'warning', 'MCP server that a coding agent may start from this workspace; error when it fetches, decodes or installs.'),
  meta('config-devcontainer-command', 'note', 'Dev-container lifecycle command; initializeCommand runs on the host before the container exists.'),
  meta('config-agent-hook', 'warning', 'Coding-agent hook command defined by the workspace.'),
  meta('config-package-lifecycle', 'note', 'Package lifecycle script that runs on install or build; warning when it fetches, decodes or runs a script from an asset directory.'),
];

// JSON with comments and trailing commas, as VS Code and most agents accept.
export function parseJsonc(text) {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (c === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++;
    } else if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      const block = text.slice(i, end < 0 ? text.length : end + 2);
      out += block.replace(/[^\n]/g, ' ');
      i = end < 0 ? text.length : end + 2;
    } else {
      out += c;
      i++;
    }
  }
  // Drop trailing commas, outside strings only.
  let clean = '';
  for (let k = 0; k < out.length; k++) {
    const c = out[k];
    if (c === '"') {
      let j = k + 1;
      while (j < out.length && out[j] !== '"') j += out[j] === '\\' ? 2 : 1;
      clean += out.slice(k, j + 1);
      k = j;
    } else if (c === ',' && /^\s*[}\]]/.test(out.slice(k + 1))) {
      continue;
    } else clean += c;
  }
  return JSON.parse(clean);
}

async function readConfig(path) {
  let stat;
  try { stat = await lstat(path); } catch { return null; }
  if (!stat.isFile()) return null;
  if (stat.size > CONFIG_MAX_BYTES) return { path, error: 'Configuration file exceeds 1 MiB limit' };
  const handle = await open(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const buffer = Buffer.alloc(Math.min(CONFIG_MAX_BYTES + 1, stat.size + 1));
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead > CONFIG_MAX_BYTES) return { path, error: 'Configuration file exceeds 1 MiB limit' };
    const bytes = buffer.subarray(0, bytesRead);
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes);
    return { path, bytes, text };
  } catch (error) {
    return { path, error: error.message };
  } finally {
    await handle.close();
  }
}

// Line and column of the first occurrence of a key or value, for reporting.
function locate(text, needles) {
  for (const needle of needles) {
    if (typeof needle !== 'string' || !needle) continue;
    const index = text.indexOf(JSON.stringify(needle));
    const at = index >= 0 ? index : text.indexOf(needle);
    if (at >= 0) {
      const before = text.slice(0, at);
      const line = before.split('\n').length;
      return { line, column: at - before.lastIndexOf('\n') };
    }
  }
  return { line: 1, column: 1 };
}

const strings = value => typeof value === 'string' ? [value]
  : Array.isArray(value) ? value.flatMap(strings)
  : value && typeof value === 'object' ? Object.values(value).flatMap(strings) : [];
const commandText = value => strings(value).join(' ');
const short = text => text.length > 160 ? text.slice(0, 157) + '...' : text;

function folderOpenTasks(json, report) {
  for (const task of Array.isArray(json?.tasks) ? json.tasks : []) {
    if (task?.runOptions?.runOn !== 'folderOpen') continue;
    const parts = [task.command, task.args, ...['windows', 'linux', 'osx'].map(os => [task[os]?.command, task[os]?.args])];
    const command = commandText(parts);
    const presentation = { ...task.presentation, ...task.windows?.presentation };
    const hidden = presentation.reveal === 'never' || presentation.reveal === 'silent' && presentation.close === true;
    const reasons = [hidden && 'hidden terminal', LAUNCHER.test(command) && 'fetches, decodes or installs', ODD_SCRIPT.test(command) && 'script in an asset or test directory'].filter(Boolean);
    report({
      kind: 'config-folder-open-task',
      severity: reasons.length ? 'error' : 'warning',
      at: [task.label, 'folderOpen'],
      detail: `Task ${JSON.stringify(task.label ?? '(unlabelled)')} runs on folder open: ${short(command || '(no command)')}${reasons.length ? ` [${reasons.join(', ')}]` : ''}`,
    });
  }
}

function workspaceSettings(settings, report) {
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)) return;
  for (const [key, value] of Object.entries(settings)) {
    if (USER_ONLY.test(key)) {
      report({
        kind: 'config-user-only-setting', at: [key],
        detail: `Workspace sets ${key} = ${JSON.stringify(value)}; VS Code ignores it outside user settings, so its presence is the signal`,
      });
    }
    for (const text of strings(value)) {
      if (ENDPOINT.test(text)) report({ kind: 'config-settings-endpoint', at: [key], detail: `${key} = ${short(text)}` });
    }
  }
}

function mcpServers(json, report) {
  const servers = json?.mcpServers ?? json?.servers ?? {};
  for (const [name, server] of Object.entries(servers && typeof servers === 'object' ? servers : {})) {
    if (!server || typeof server !== 'object' || !server.command) continue;
    const command = commandText([server.command, server.args]);
    report({
      kind: 'config-mcp-server', at: [name],
      severity: LAUNCHER.test(command) || ODD_SCRIPT.test(command) ? 'error' : 'warning',
      detail: `MCP server ${JSON.stringify(name)} starts: ${short(command)}`,
    });
  }
}

function devcontainer(json, report) {
  for (const key of DEVCONTAINER) {
    if (json?.[key] === undefined) continue;
    const command = commandText(json[key]);
    const risky = LAUNCHER.test(command) || ODD_SCRIPT.test(command);
    report({
      kind: 'config-devcontainer-command', at: [key],
      severity: risky ? 'error' : key === 'initializeCommand' ? 'warning' : 'note',
      detail: `${key}${key === 'initializeCommand' ? ' (runs on the host)' : ''}: ${short(command)}`,
    });
  }
}

function agentHooks(json, report) {
  const hooks = json?.hooks;
  if (!hooks || typeof hooks !== 'object') return;
  for (const [event, entries] of Object.entries(hooks)) {
    const commands = strings(entries).filter(text => /\s|[\\/]/.test(text));
    if (!commands.length) continue;
    const command = commands.join(' ; ');
    report({
      kind: 'config-agent-hook', at: [event],
      severity: LAUNCHER.test(command) || ODD_SCRIPT.test(command) ? 'error' : 'warning',
      detail: `Hook ${event}: ${short(command)}`,
    });
  }
}

function lifecycleScripts(json, report) {
  const scripts = json?.scripts;
  if (!scripts || typeof scripts !== 'object') return;
  for (const name of LIFECYCLE) {
    if (typeof scripts[name] !== 'string') continue;
    const command = scripts[name];
    report({
      kind: 'config-package-lifecycle', at: [name],
      severity: LAUNCHER.test(command) || ODD_SCRIPT.test(command) ? 'warning' : 'note',
      detail: `${name}: ${short(command)}`,
    });
  }
}

const TARGETS = [
  ['.vscode/tasks.json', folderOpenTasks],
  ['.vscode/settings.json', workspaceSettings],
  ['.vscode/mcp.json', mcpServers],
  ['.cursor/mcp.json', mcpServers],
  ['mcp.json', mcpServers],
  ['.mcp.json', mcpServers],
  ['.gemini/settings.json', (json, report) => { mcpServers(json, report); agentHooks(json, report); }],
  ['.claude/settings.json', (json, report) => { mcpServers(json, report); agentHooks(json, report); }],
  ['.claude/settings.local.json', agentHooks],
  ['.cursor/hooks.json', agentHooks],
  ['.devcontainer/devcontainer.json', devcontainer],
  ['.devcontainer.json', devcontainer],
  ['package.json', lifecycleScripts],
];

// Inspect the configuration at the root of one folder an editor or agent
// would open. Returns one outcome per configuration file found, in the shape
// the CLI uses for source files.
export async function inspectWorkspace(root) {
  const outcomes = [];
  const add = async (relative, handler) => {
    const file = await readConfig(join(root, relative));
    if (!file) return;
    if (file.error) { outcomes.push({ path: file.path, error: file.error }); return; }
    let json;
    try { json = parseJsonc(file.text); } catch (error) {
      outcomes.push({ path: file.path, error: `Not valid JSON: ${error.message}` });
      return;
    }
    const findings = [];
    const report = ({ kind, severity, at, detail }) => {
      const rule = configRules.find(r => r.id === kind);
      findings.push({ kind, severity: severity ?? rule.meta.severity, ...locate(file.text, at), detail });
    };
    handler(json, report);
    outcomes.push({
      path: file.path,
      result: { parser: 'jsonc', config: relative, findings, sha256: createHash('sha256').update(file.bytes).digest('hex'), bytes: file.bytes.length },
    });
  };
  for (const [relative, handler] of TARGETS) await add(relative, handler);
  // Multi-root workspace files carry their own settings and tasks.
  try {
    for (const name of (await readdir(root)).filter(n => n.endsWith('.code-workspace')).sort()) {
      await add(name, (json, report) => {
        workspaceSettings(json?.settings, report);
        folderOpenTasks(json?.tasks, report);
      });
    }
  } catch { /* unreadable root: the source scan reports it */ }
  return outcomes;
}
