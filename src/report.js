import { catalog } from './rules.js';
import { SEVERITIES } from './severity.js';

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const sgr = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = sgr('1');
const dim = sgr('2');
const red = sgr('31');
const green = sgr('32');
const yellow = sgr('33');
const blue = sgr('34');
const magenta = sgr('35');

const severityStyle = { critical: (s) => bold(magenta(s)), high: red, medium: yellow, low: blue };
const gradeStyle = { A: green, B: green, C: yellow, D: red, F: (s) => bold(red(s)) };
const INDENT = ' '.repeat(11);

function plural(n, word) {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

function location(f) {
  return f.line ? `${f.file}:${f.line}` : f.file;
}

export function toText(results) {
  const out = [];
  for (const r of results) {
    out.push(bold(`skillguard  ${r.target}`));
    out.push(dim(`${plural(r.files, 'file')} scanned${r.skipped ? `, ${r.skipped} binary skipped` : ''}`));
    out.push('');

    if (r.findings.length === 0) out.push(green('  No findings.'));
    for (const f of r.findings) {
      const label = severityStyle[f.severity](f.severity.toUpperCase().padEnd(8));
      out.push(`  ${label} ${bold(location(f))}  ${f.title} ${dim(`[${f.rule}]`)}`);
      if (f.detail) out.push(`${INDENT}${f.detail}`);
      if (f.decoded) out.push(`${INDENT}decodes to: ${bold(JSON.stringify(f.decoded))}`);
      if (f.related) out.push(`${INDENT}line ${f.related.line}: ${f.related.note}`);
      if (f.snippet) out.push(`${INDENT}${dim(f.snippet)}`);
    }

    const tally = SEVERITIES.map((s) => [s, r.findings.filter((f) => f.severity === s).length])
      .filter(([, n]) => n > 0)
      .map(([s, n]) => `${n} ${s}`)
      .join(', ');
    out.push('');
    out.push(`  Score ${gradeStyle[r.grade](`${r.score}/100 (${r.grade})`)}${tally ? dim(`  ${tally}`) : ''}`);
    out.push('');
  }
  return out.join('\n');
}

export function toJson(results) {
  return JSON.stringify(results.length === 1 ? results[0] : results, null, 2);
}

const SARIF_LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
const SECURITY_SEVERITY = { critical: '9.5', high: '7.5', medium: '5.0', low: '2.0' };

function sarifLocation(file, line) {
  return { physicalLocation: { artifactLocation: { uri: file }, ...(line && { region: { startLine: line } }) } };
}

// SARIF 2.1.0 is what GitHub code scanning reads to annotate pull requests.
export function toSarif(results, version) {
  const rules = [...catalog.values()].map((r) => ({
    id: r.id,
    shortDescription: { text: r.title },
    defaultConfiguration: { level: SARIF_LEVEL[r.severity] },
    properties: { 'security-severity': SECURITY_SEVERITY[r.severity], tags: ['security'] },
  }));

  const sarifResults = results.flatMap((r) =>
    r.findings.map((f) => ({
      ruleId: f.rule,
      level: SARIF_LEVEL[f.severity],
      message: { text: [f.title, f.detail, f.decoded && `decodes to "${f.decoded}"`].filter(Boolean).join(': ') },
      locations: [sarifLocation(f.file, f.line)],
      ...(f.related && {
        relatedLocations: [{ id: 1, message: { text: f.related.note }, ...sarifLocation(f.file, f.related.line) }],
      }),
    })),
  );

  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'skillguard', version, rules } }, results: sarifResults }],
    },
    null,
    2,
  );
}
