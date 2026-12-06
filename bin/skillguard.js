#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { scan } from '../src/scan.js';
import { SEVERITIES, upTo } from '../src/severity.js';
import { toText, toJson, toSarif } from '../src/report.js';

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

const HELP = `skillguard ${version}
Scan agent skills and MCP server configs for risky behaviour.

Usage
  skillguard [scan] <path...> [options]

Options
  -f, --format <text|json|sarif>  output format (default: text)
      --fail-on <level>           exit 1 if any finding is at this level or worse:
                                  critical, high, medium, low or none (default: high)
      --min-severity <level>      hide findings below this level (default: low)
  -i, --ignore <pattern>          skip a file or directory name, or a glob relative
                                  to the scanned path; repeatable
      --ignore-rule <id>          drop findings of this rule; repeatable
  -h, --help
  -v, --version

Exit codes
  0  nothing at or above --fail-on
  1  findings at or above --fail-on
  2  bad arguments or unreadable path

Examples
  skillguard ./my-skill
  skillguard ~/.claude/skills --fail-on critical
  skillguard .mcp.json -f sarif > skillguard.sarif
`;

function die(message) {
  process.stderr.write(`skillguard: ${message}\n`);
  process.exit(2);
}

let args;
try {
  args = parseArgs({
    allowPositionals: true,
    options: {
      format: { type: 'string', short: 'f', default: 'text' },
      'fail-on': { type: 'string', default: 'high' },
      'min-severity': { type: 'string', default: 'low' },
      ignore: { type: 'string', short: 'i', multiple: true, default: [] },
      'ignore-rule': { type: 'string', multiple: true, default: [] },
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'v' },
    },
  });
} catch (err) {
  die(err.message);
}

const { values: opts, positionals } = args;

if (opts.help) {
  process.stdout.write(HELP);
  process.exit(0);
}
if (opts.version) {
  process.stdout.write(`${version}\n`);
  process.exit(0);
}

const targets = positionals[0] === 'scan' ? positionals.slice(1) : positionals;
if (targets.length === 0) die('no path given, see --help');
if (!['text', 'json', 'sarif'].includes(opts.format)) die(`unknown format: ${opts.format}`);
if (opts['fail-on'] !== 'none' && !SEVERITIES.includes(opts['fail-on'])) die(`unknown level: ${opts['fail-on']}`);
if (!SEVERITIES.includes(opts['min-severity'])) die(`unknown level: ${opts['min-severity']}`);

const shown = upTo(opts['min-severity']);
const blocking = opts['fail-on'] === 'none' ? [] : upTo(opts['fail-on']);
const results = [];
let blocked = false;
for (const target of targets) {
  let result;
  try {
    result = await scan(target, { ignore: opts.ignore, ignoreRules: opts['ignore-rule'] });
  } catch (err) {
    die(err.code === 'ENOENT' ? `${target}: no such file or directory` : err.message);
  }
  blocked ||= result.findings.some((f) => blocking.includes(f.severity));
  // --min-severity only trims the report; the score and exit code still see everything.
  result.findings = result.findings.filter((f) => shown.includes(f.severity));
  results.push(result);
}

const render = { text: toText, json: toJson, sarif: (r) => toSarif(r, version) }[opts.format];
process.stdout.write(`${render(results)}\n`);
// exitCode instead of exit() so a large report piped elsewhere is flushed first.
process.exitCode = blocked ? 1 : 0;
