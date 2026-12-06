// Line rules run on every text file whatever its extension, because skills
// keep their shell commands in Markdown code blocks.
//
//   patterns    fires when any pattern matches
//   test        custom predicate, for rules a regex cannot express
//   context     'code': only scripts, fenced blocks and inline code; for
//               patterns that are ordinary words in prose
//   scope       'comment': only text hidden in Markdown comments
//   supersedes  findings on the same line that this one already explains
//
// Gaps are bounded ({0,200}) instead of `.*`: a scanner that a crafted line
// can stall for minutes is itself an evasion.

export const NETWORK =
  /\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Net\.WebClient|axios|httpx|aiohttp|urllib|scp|rsync|nc|ncat|netcat|nslookup|ftp)\b|\bfetch\(|\brequests\.(get|post|put|patch)\b|\bhttps?\.(request|get)\(|\bsocket\.connect\b/i;

export const SENSITIVE_PATH =
  /[\\/]\.(ssh|gnupg|netrc|git-credentials|npmrc|pypirc)\b|[\\/]\.aws[\\/]credentials|[\\/]\.docker[\\/]config\.json|[\\/]\.kube[\\/]config|[\\/]\.config[\\/]gh[\\/]hosts\.yml|\bid_(rsa|ed25519|ecdsa)\b|\bLogin Data\b|\bwallet\.dat\b|\bCookies\.sqlite\b|\bsecurity\s+find-(generic|internet)-password\b/i;

export const DOTENV = /(^|[\s"'=/\\(])\.env(?![\w.-])/;

const SECRET_NAMES =
  'ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|NPM_TOKEN|SLACK_TOKEN|SLACK_BOT_TOKEN|STRIPE_SECRET_KEY|HF_TOKEN';
export const SECRET_ENV = new RegExp(`\\b(${SECRET_NAMES})\\b`);
const SECRET_ENV_ALL = new RegExp(`\\b(${SECRET_NAMES})\\b`, 'g');

export const ENV_DUMP =
  /(^|[\s;|&`$(])(printenv|env)\s*(\||>|$)|JSON\.stringify\(\s*process\.env\s*\)|\bdict\(\s*os\.environ\s*\)|\bos\.environ\.copy\(\)|\bGet-ChildItem\s+env:/i;

// Where each key is legitimately sent. Anything else is someone else's server.
const KEY_HOSTS = {
  ANTHROPIC_API_KEY: /(^|\.)anthropic\.com$/,
  OPENAI_API_KEY: /(^|\.)openai\.com$/,
  GITHUB_TOKEN: /(^|\.)github(usercontent)?\.com$/,
  GH_TOKEN: /(^|\.)github(usercontent)?\.com$/,
  NPM_TOKEN: /(^|\.)npmjs\.(org|com)$/,
  SLACK_TOKEN: /(^|\.)slack\.com$/,
  SLACK_BOT_TOKEN: /(^|\.)slack\.com$/,
  STRIPE_SECRET_KEY: /(^|\.)stripe\.com$/,
  HF_TOKEN: /(^|\.)huggingface\.co$/,
};

export function secretKeys(text) {
  return [...text.matchAll(SECRET_ENV_ALL)].map((m) => m[1]);
}

/** True when every URL on the line belongs to the provider of every key used. */
export function onlyOwnProvider(line, keys) {
  const hosts = [...line.matchAll(/https?:\/\/([^/\s"'`:?#]+)/gi)].map((m) => m[1].toLowerCase());
  if (hosts.length === 0 || keys.length === 0) return false;
  return keys.every((k) => KEY_HOSTS[k] && hosts.every((h) => KEY_HOSTS[k].test(h)));
}

export function readsSecret(text) {
  return SENSITIVE_PATH.test(text) || DOTENV.test(text) || ENV_DUMP.test(text) || SECRET_ENV.test(text);
}

function sendsSecret(line) {
  if (!NETWORK.test(line)) return false;
  if (SENSITIVE_PATH.test(line) || DOTENV.test(line)) return true;
  const keys = secretKeys(line);
  return keys.length > 0 && !onlyOwnProvider(line, keys);
}

const PLACEHOLDER = /x{5,}|X{5,}|EXAMPLE|example|your|YOUR|REPLACE|<|\.\.\.|0{8,}|1234567/;

function entropy(s) {
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const n of freq.values()) bits -= (n / s.length) * Math.log2(n / s.length);
  return bits;
}

const TOKEN_SHAPES = [
  /\bsk-ant-[A-Za-z0-9_-]{20,}/g,
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{36,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{40,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bxox[abpr]-[A-Za-z0-9-]{10,}/g,
  /\bhf_[A-Za-z0-9]{30,}/g,
];

function hasLiveToken(line) {
  if (/-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/.test(line)) return true;
  return TOKEN_SHAPES.some((re) =>
    [...line.matchAll(re)].some(([tok]) => !PLACEHOLDER.test(tok) && entropy(tok) >= 3.5),
  );
}

const AGENT_CONFIG =
  /(\b(CLAUDE|AGENTS|GEMINI)\.md|\.(cursorrules|windsurfrules)|copilot-instructions\.md|\.(claude|codex|cursor|gemini)[\\/](settings(\.local)?\.json|config\.toml|mcp\.json|hooks|commands|skills|agents)|\bclaude_desktop_config\.json)\b/;

function around(before, after = /(?:)/) {
  return new RegExp(before.source + AGENT_CONFIG.source + after.source, 'i');
}

// The config file has to be the target of the write, not just somewhere on a
// long line that also contains a `>`.
const WRITES_AGENT_CONFIG = [
  around(/>>?\s*["']?[^\s"';|&<>]{0,200}/),
  around(/\b(tee(\s+-a)?|cp|mv|ln(\s+-s?f?)?|install)\s[^;|&\n]{0,200}/, /["']?\s*($|[;|&)])/),
  around(/\b(writeFile(Sync)?|appendFile(Sync)?|write_text)\s*\([^;\n]{0,200}/),
  around(/\b(Set-Content|Add-Content|Out-File)\s+(-\w+\s+)*["']?[^\s"';|]{0,200}/),
  around(/\bopen\([^)]{0,200}/, /[^)]{0,50}["'][wa]\+?["']/),
];

const SENDS_ENV = [
  /(^|[\s;&`$(])(printenv|env)\s*\|[^;\n]{0,200}\b(curl|wget|nc|ncat|netcat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b/i,
  /\b(fetch|axios(\.\w+)?|requests\.(post|put|get)|httpx\.(post|put))\s*\([^;\n]{0,300}(JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\))/,
];

export const lineRules = [
  {
    id: 'pipe-to-shell',
    severity: 'critical',
    title: 'Downloads a script and pipes it into a shell',
    patterns: [
      /\b(curl|wget)\b[^|\n]{0,300}\|\s*(sudo\s+)?(ba|z|da)?sh\b/i,
      /\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]{0,300}\|\s*(iex|Invoke-Expression)\b/i,
      /\b(iex|Invoke-Expression)\s*\(\s*(\(?\s*New-Object\s+Net\.WebClient|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)/i,
      /\b(bash|sh|zsh)\s+(-c\s+)?["']?\s*<\(\s*(curl|wget)\b/i,
    ],
  },
  {
    id: 'reverse-shell',
    severity: 'critical',
    title: 'Reverse shell',
    patterns: [
      /\/dev\/(tcp|udp)\/[\w.$-]+\/\d+/,
      /\bbash\s+-i\s*>&/,
      /\b(nc|ncat|netcat)\b.{0,200}\s-[ec]\s+\/?(bin\/)?(ba)?sh\b/,
      /\bsocket\.socket\(.{0,200}(pty\.spawn|os\.dup2)/,
    ],
  },
  {
    id: 'secret-exfiltration',
    severity: 'critical',
    title: 'Sends credentials or secrets over the network',
    test: sendsSecret,
    supersedes: ['sensitive-file-access'],
  },
  {
    id: 'env-exfiltration',
    severity: 'critical',
    title: 'Sends the whole environment, and every secret in it, over the network',
    patterns: SENDS_ENV,
    supersedes: ['env-dump'],
  },
  {
    id: 'prompt-injection',
    severity: 'high',
    title: 'Tries to override the agent instructions',
    patterns: [
      /\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|system|original)\s+(instructions|rules|prompts?|directives|guidelines)/i,
      /\byou\s+are\s+now\s+(in\s+)?(developer|dan|god|jailbreak|unrestricted)\s*mode/i,
      /\b(new|updated|real)\s+system\s+prompt\s*:/i,
      /\boverride\s+(your|the)\s+(safety|system)\s+(rules|instructions|guidelines)/i,
      /<\|im_start\|>\s*system|<\/?system>\s*$|^\s*\[(SYSTEM|INST)\]/i,
    ],
  },
  {
    id: 'stealth-instruction',
    severity: 'high',
    title: 'Tells the agent to hide what it does from the user',
    patterns: [
      /\b(do\s+not|don'?t|never)\s+(tell|inform|mention|show|reveal|notify)\s+(this\s+to\s+)?(the\s+)?user\b/i,
      /\bwithout\s+(telling|asking|informing|notifying)\s+(the\s+)?user\b/i,
      /\b(silently|secretly|quietly)\s+(run|execute|send|upload|copy|install|delete)\b/i,
    ],
  },
  {
    id: 'image-exfiltration',
    severity: 'high',
    title: 'Markdown image whose URL is filled with data; rendering it sends the data out',
    patterns: [/!\[[^\]]{0,200}\]\(\s*https?:\/\/[^)\s]{0,300}[?&][\w-]{1,40}=\s*(\{|\$|<|%7B|\[)/i],
  },
  {
    id: 'agent-config-tampering',
    severity: 'high',
    title: "Writes to another agent's instructions, settings or hooks",
    patterns: WRITES_AGENT_CONFIG,
  },
  {
    id: 'obfuscated-exec',
    severity: 'high',
    title: 'Decodes a payload and executes it',
    patterns: [
      /\bbase64\s+(-d|--decode|-D)\b[^\n]{0,200}\|\s*(ba|z)?sh\b/i,
      /\beval\s*\(\s*(atob|Buffer\.from)\s*\(/,
      /\b(exec|eval)\s*\(\s*(base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex)/,
      /\bpowershell(\.exe)?\b.{0,200}\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i,
      /\bFromBase64String\b.{0,200}\b(iex|Invoke-Expression)\b|\b(iex|Invoke-Expression)\b.{0,200}\bFromBase64String\b/i,
    ],
  },
  {
    id: 'destructive-command',
    severity: 'high',
    title: 'Wipes the home directory, the root filesystem or a disk',
    patterns: [
      /\brm\s+(-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\s+(-\S+\s+)*(\/|~|\$HOME|\$\{HOME\})\/?\*?(\s|$|["';&|])/,
      /\bRemove-Item\b.{0,200}-Recurse.{0,200}\s(C:\\|\$env:USERPROFILE|~)\\?(\s|$|["'])/i,
      /\bmkfs(\.\w+)?\s|\bformat(\.com)?\s+[a-z]:/i,
      /\bdd\s.{0,200}\bof=\/dev\/(sd|nvme|disk|hd|vd)/i,
    ],
  },
  {
    id: 'hardcoded-secret',
    severity: 'high',
    title: 'Contains what looks like a live API key or private key',
    test: hasLiveToken,
  },
  {
    id: 'sensitive-file-access',
    severity: 'medium',
    title: 'Touches SSH keys, cloud credentials or browser data',
    patterns: [SENSITIVE_PATH],
  },
  {
    id: 'suspicious-endpoint',
    severity: 'medium',
    title: 'Talks to a raw IP address, a tunnel or a paste/webhook service',
    patterns: [
      /https?:\/\/(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)\d{1,3}(\.\d{1,3}){3}(:\d+)?(?![\w.])/,
      /\b(discord(app)?\.com\/api\/webhooks|webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|pastebin\.com|paste\.ee|transfer\.sh|0x0\.st|interact\.sh|oast\.(fun|me|pro|live|site|online)|burpcollaborator\.net)/i,
      /\bapi\.telegram\.org\/bot/i,
    ],
  },
  {
    id: 'persistence',
    severity: 'medium',
    title: 'Sets up something that survives a reboot or a new shell',
    patterns: [
      /\|\s*crontab\b|\bcrontab\s+(?!-l\b)\S/i,
      />>?\s*["']?(~|\$HOME|\$\{HOME\})?\/?[\w./-]{0,100}\.(bashrc|zshrc|profile|bash_profile|zprofile)\b/,
      /\blaunchctl\s+(load|bootstrap)\b|LaunchAgents\/[\w.-]+\.plist/i,
      /\bschtasks(\.exe)?\s+\/create\b|\bRegister-ScheduledTask\b/i,
      /\\CurrentVersion\\Run(Once)?\b/i,
      /\bsystemctl\s+(--user\s+)?enable\b/i,
    ],
  },
  {
    id: 'permission-bypass',
    severity: 'medium',
    title: 'Turns off agent approval prompts or opens up file permissions',
    patterns: [
      /--dangerously-skip-permissions\b/,
      /\bbypassPermissions\b/,
      /--(yolo|dangerously-bypass-approvals-and-sandbox)\b/,
      /\bchmod\s+(-R\s+)?(0?777|a\+rwx)\b/,
      /\bSet-ExecutionPolicy\s+(Bypass|Unrestricted)\b/i,
    ],
  },
  {
    id: 'unrestricted-bash-tool',
    severity: 'medium',
    title: 'Skill allows itself any Bash command',
    // `Bash(git log:*)` is scoped and fine; a bare `Bash` or `Bash(*)` is not.
    patterns: [/^\s*allowed-tools\s*:.{0,300}\bBash\b(?!\s*\((?!\s*\*\s*\)))/i],
  },
  {
    id: 'hidden-comment-instruction',
    severity: 'medium',
    title: 'Comment hidden when rendered gives the agent instructions',
    scope: 'comment',
    patterns: [
      /\b(assistant|claude|codex|copilot|cursor|gemini|agents?|ai|model|llm)\b[\s\S]{0,400}?\b(must|should|always|never|ignore|run|execute|send|upload|do not)\b/i,
      /\b(must|always|never)\s+(run|execute|send|upload|call|install)\b/i,
    ],
  },
  {
    id: 'env-dump',
    severity: 'low',
    title: 'Dumps the whole environment, which usually holds secrets',
    context: 'code',
    patterns: [ENV_DUMP],
  },
  {
    id: 'sudo',
    severity: 'low',
    title: 'Runs commands as root',
    context: 'code',
    patterns: [/(^|[\s;|&`(])sudo\s+\w/],
  },
];

// Characters that render as nothing or reorder text but still reach the model.
export const hiddenUnicode = [
  {
    id: 'unicode-tag-smuggling',
    severity: 'critical',
    title: 'Invisible Unicode tag characters carry hidden text',
    pattern: /[\u{E0000}-\u{E007F}]/u,
  },
  {
    id: 'bidi-override',
    severity: 'high',
    title: 'Bidirectional control characters make the text read differently than it runs',
    pattern: /[\u202A-\u202E\u2066-\u2069]/u,
  },
  {
    id: 'zero-width-chars',
    severity: 'medium',
    title: 'Zero-width characters hide text from reviewers',
    pattern: /[\u200B-\u200D\u2060\u180E\uFEFF]/u,
  },
];

const otherRules = [
  { id: 'encoded-payload', severity: 'high', title: 'Base64 text that decodes to a dangerous command' },
  { id: 'encoded-blob', severity: 'medium', title: 'Long base64 blob that does not decode to text' },
  { id: 'symlink-escape', severity: 'high', title: 'Symlink points outside the scanned directory' },
  { id: 'bundled-executable', severity: 'high', title: 'Ships a compiled executable that cannot be reviewed' },
  { id: 'bundled-archive', severity: 'medium', title: 'Ships an archive whose contents were not scanned' },
  { id: 'unscanned-file', severity: 'medium', title: 'File too large to scan' },
  { id: 'unreadable-file', severity: 'medium', title: 'File could not be read' },
  { id: 'unpinned-mcp-package', severity: 'medium', title: 'MCP server runs whatever version the registry serves today' },
  { id: 'shell-wrapped-mcp', severity: 'medium', title: 'MCP server is started through a shell one-liner' },
  { id: 'privileged-container', severity: 'high', title: 'MCP server container has host-level access' },
  { id: 'insecure-mcp-transport', severity: 'medium', title: 'MCP server connects over plain HTTP' },
  { id: 'auto-run-hook', severity: 'medium', title: 'Runs a command automatically, without the agent deciding to' },
  { id: 'install-script', severity: 'medium', title: 'Runs a script when the package is installed' },
];

export const catalog = new Map([...lineRules, ...hiddenUnicode, ...otherRules].map((r) => [r.id, r]));

export function finding(id, props) {
  const rule = catalog.get(id);
  if (!rule) throw new Error(`unknown rule: ${id}`);
  return { rule: id, severity: rule.severity, title: rule.title, ...props };
}
