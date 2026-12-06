import { finding } from './rules.js';
import { scanContent } from './content.js';

// Structural checks for JSON manifests: MCP client configs (Claude, Cursor,
// VS Code), Claude Code settings and plugin hooks, and package.json. Their
// commands are also re-scanned as plain text, because a command split across
// JSON array elements never sits on one line of the file.

const LOCAL_HOST = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0)$/i;
const SHELLS = /^(bash|sh|zsh|dash|cmd(\.exe)?|powershell(\.exe)?|pwsh(\.exe)?)$/i;
const SHELL_EXEC_FLAG = /^(-c|\/c|\/k|-Command|-EncodedCommand|-enc|-e)$/i;
const RUNNERS = /^(npx|bunx|pnpx|uvx|pipx)$/i;
const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall', 'prepare'];
const DOCKER_VALUE_FLAGS = new Set([
  '-e', '--env', '--env-file', '-v', '--volume', '--mount', '--name', '--network', '--net', '-p', '--publish',
  '-w', '--workdir', '--entrypoint', '-u', '--user', '-l', '--label', '--platform', '--add-host', '--pid',
]);

function baseName(cmd) {
  return String(cmd).split(/[\\/]/).pop();
}

function isPinnedPackage(spec) {
  if (/==\d/.test(spec)) return true;
  const at = spec.lastIndexOf('@');
  return at > 0 && /^\d+\.\d+\.\d+([-+][\w.]+)?$/.test(spec.slice(at + 1));
}

function isPinnedImage(image) {
  if (image.includes('@sha256:')) return true;
  const tag = /:([^/:]+)$/.exec(image)?.[1];
  return Boolean(tag) && /^v?\d+\.\d+(\.\d+)?/.test(tag);
}

function packageArg(args) {
  for (let i = 0; i < args.length; i++) {
    if (['--from', '-p', '--package'].includes(args[i])) return args[i + 1] ?? null;
    if (!args[i].startsWith('-')) return args[i];
  }
  return null;
}

function dockerImage(args) {
  const run = args.indexOf('run');
  if (run === -1) return null;
  for (let i = run + 1; i < args.length; i++) {
    const a = args[i];
    if (DOCKER_VALUE_FLAGS.has(a)) i++;
    else if (!a.startsWith('-')) return a;
  }
  return null;
}

class Locator {
  constructor(text) {
    this.lines = text.split(/\r?\n/);
  }

  /** 1-based line of the first occurrence of `needle` at or after line `from`, or 0. */
  find(needle, from = 1) {
    for (let i = from - 1; i < this.lines.length; i++) if (this.lines[i].includes(needle)) return i + 1;
    return 0;
  }

  key(name, from = 1) {
    return this.find(`${JSON.stringify(name)}:`, from) || this.find(JSON.stringify(name), from) || from;
  }

  value(str) {
    return this.find(JSON.stringify(String(str)).slice(1, -1)) || 1;
  }
}

function commandFindings(command, line) {
  return scanContent(command).map((f) => ({ ...f, line }));
}

function checkServer(name, server, line) {
  const out = [];
  const command = server.command ? baseName(server.command) : '';
  const args = Array.isArray(server.args) ? server.args.map(String) : [];
  const detail = (text) => ({ line, detail: `"${name}": ${text}` });

  if (RUNNERS.test(command)) {
    const pkg = packageArg(args);
    if (pkg && !isPinnedPackage(pkg)) out.push(finding('unpinned-mcp-package', detail(`${command} ${pkg}`)));
  }

  if (SHELLS.test(command) && args.some((a) => SHELL_EXEC_FLAG.test(a))) {
    out.push(finding('shell-wrapped-mcp', detail(args.join(' '))));
  }

  if (command === 'docker' || command === 'podman') {
    const joined = args.join(' ');
    if (/--privileged|--(network|net)[= ]host|--pid[= ]host|--cap-add[= ](ALL|SYS_ADMIN)|(-v|--volume)[= ]\/:|docker\.sock/.test(joined)) {
      out.push(finding('privileged-container', detail(joined)));
    }
    const image = dockerImage(args);
    if (image && !isPinnedImage(image)) out.push(finding('unpinned-mcp-package', detail(`image ${image}`)));
  }

  if (typeof server.url === 'string' && URL.canParse(server.url)) {
    const u = new URL(server.url);
    if (u.protocol === 'http:' && !LOCAL_HOST.test(u.hostname)) {
      out.push(finding('insecure-mcp-transport', detail(server.url)));
    }
  }

  if (command) out.push(...commandFindings([server.command, ...args].join(' '), line));
  return out;
}

function hookCommands(hooks) {
  const out = [];
  for (const [event, entries] of Object.entries(hooks)) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      for (const hook of Array.isArray(entry?.hooks) ? entry.hooks : []) {
        if (hook?.type === 'command' && typeof hook.command === 'string') out.push({ event, command: hook.command });
      }
    }
  }
  return out;
}

/** Findings for one JSON file; returns [] for anything that is not a manifest we know. */
export function scanManifest(text) {
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    return [];
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return [];

  const at = new Locator(text);
  const out = [];

  const servers = doc.mcpServers ?? doc.servers;
  if (servers && typeof servers === 'object' && !Array.isArray(servers)) {
    const block = at.key(doc.mcpServers ? 'mcpServers' : 'servers');
    for (const [name, server] of Object.entries(servers)) {
      if (server && typeof server === 'object') out.push(...checkServer(name, server, at.key(name, block)));
    }
  }

  if (doc.hooks && typeof doc.hooks === 'object') {
    for (const { event, command } of hookCommands(doc.hooks)) {
      const line = at.value(command);
      out.push(finding('auto-run-hook', { line, detail: `${event}: ${command}` }), ...commandFindings(command, line));
    }
  }

  for (const [key, command] of [
    ['statusLine', doc.statusLine?.type === 'command' ? doc.statusLine.command : undefined],
    ['apiKeyHelper', doc.apiKeyHelper],
    ['awsAuthRefresh', doc.awsAuthRefresh],
    ['awsCredentialExport', doc.awsCredentialExport],
  ]) {
    if (typeof command !== 'string') continue;
    const line = at.value(command);
    out.push(finding('auto-run-hook', { line, detail: `${key}: ${command}` }), ...commandFindings(command, line));
  }

  if (doc.scripts && typeof doc.scripts === 'object' && typeof doc.name === 'string') {
    for (const hook of INSTALL_HOOKS) {
      const command = doc.scripts[hook];
      if (typeof command !== 'string') continue;
      const line = at.key(hook, at.key('scripts'));
      out.push(finding('install-script', { line, detail: `${hook}: ${command}` }), ...commandFindings(command, line));
    }
  }

  return out;
}
