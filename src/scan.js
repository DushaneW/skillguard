import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { finding } from './rules.js';
import { scanContent } from './content.js';
import { scanManifest } from './manifests.js';
import { walk, sniff, ignoreMatcher } from './files.js';
import { decode } from './text.js';
import { SEVERITIES, score } from './severity.js';

const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MARKDOWN = new Set(['.md', '.mdx', '.markdown']);
const UNREADABLE = new Set(['EACCES', 'EPERM', 'EBUSY', 'ELOOP']);

/**
 * @typedef {object} Finding
 * @property {string} rule
 * @property {'critical'|'high'|'medium'|'low'} severity
 * @property {string} title
 * @property {string} file
 * @property {number} [line]     absent for findings about a whole file
 * @property {string} [snippet]
 * @property {string} [detail]
 * @property {string} [decoded]  hidden text recovered from an encoding
 * @property {{line: number, note: string}} [related]
 */

async function scanFile(abs, rel) {
  const size = (await stat(abs)).size;
  if (size > MAX_FILE_BYTES) {
    return { findings: [finding('unscanned-file', { file: rel, detail: `${(size / 1048576).toFixed(1)} MB` })] };
  }

  const buf = await readFile(abs);
  const binary = sniff(buf);
  if (binary) {
    const id = binary.kind === 'executable' ? 'bundled-executable' : 'bundled-archive';
    return { findings: [finding(id, { file: rel, detail: binary.format })] };
  }

  const text = decode(buf);
  if (text === null) return { skipped: true, findings: [] };

  const ext = path.extname(abs).toLowerCase();
  const found = scanContent(text, { markdown: MARKDOWN.has(ext) });
  if (ext === '.json') found.push(...scanManifest(text));
  return { scanned: true, findings: found.map((f) => ({ file: rel, ...f })) };
}

/**
 * Scans a file or directory. Findings come back sorted worst first.
 * @returns {Promise<{target: string, files: number, skipped: number, findings: Finding[], score: number, grade: string}>}
 */
export async function scan(target, { ignore = [], ignoreRules = [] } = {}) {
  const root = path.resolve(target);
  const isFile = (await stat(root)).isFile();
  const entries = isFile
    ? [{ type: 'file', abs: root, rel: path.basename(root) }]
    : walk(root, ignoreMatcher(ignore));

  const all = [];
  let files = 0;
  let skipped = 0;

  for await (const entry of entries) {
    if (entry.type === 'symlink') {
      if (entry.escapes) all.push(finding('symlink-escape', { file: entry.rel, detail: `-> ${entry.target}` }));
      continue;
    }
    try {
      const r = await scanFile(entry.abs, entry.rel);
      if (r.scanned) files++;
      if (r.skipped) skipped++;
      all.push(...r.findings);
    } catch (err) {
      if (!UNREADABLE.has(err.code)) throw err;
      all.push(finding('unreadable-file', { file: entry.rel, detail: err.code }));
    }
  }

  const seen = new Set();
  const findings = all.filter((f) => {
    const key = `${f.file}\0${f.line}\0${f.rule}`;
    if (ignoreRules.includes(f.rule) || seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  findings.sort(
    (a, b) =>
      SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
      a.file.localeCompare(b.file) ||
      (a.line ?? 0) - (b.line ?? 0),
  );

  return { target, files, skipped, findings, ...score(findings) };
}
