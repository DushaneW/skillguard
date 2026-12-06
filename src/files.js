import { readdir, readlink } from 'node:fs/promises';
import path from 'node:path';

const SKIP_DIRS = new Set(['.git', '.hg', '.svn', 'node_modules', '.venv', 'venv', '__pycache__']);

const EXECUTABLE_MAGIC = [
  ['ELF', [0x7f, 0x45, 0x4c, 0x46]],
  ['Mach-O', [0xfe, 0xed, 0xfa, 0xce]],
  ['Mach-O', [0xfe, 0xed, 0xfa, 0xcf]],
  ['Mach-O', [0xce, 0xfa, 0xed, 0xfe]],
  ['Mach-O', [0xcf, 0xfa, 0xed, 0xfe]],
  ['Mach-O universal or Java class', [0xca, 0xfe, 0xba, 0xbe]],
  ['WebAssembly', [0x00, 0x61, 0x73, 0x6d]],
];

const ARCHIVE_MAGIC = [
  ['zip', [0x50, 0x4b, 0x03, 0x04]],
  ['gzip', [0x1f, 0x8b]],
  ['bzip2', [0x42, 0x5a, 0x68]],
  ['xz', [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]],
  ['7z', [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]],
  ['rar', [0x52, 0x61, 0x72, 0x21]],
  ['zstd', [0x28, 0xb5, 0x2f, 0xfd]],
];

function startsWith(buf, bytes) {
  return bytes.every((b, i) => buf[i] === b);
}

/** Identifies executables and archives by content, not by extension. */
export function sniff(buf) {
  for (const [format, magic] of EXECUTABLE_MAGIC) if (startsWith(buf, magic)) return { kind: 'executable', format };
  // A PE file starts with MZ and points to a "PE\0\0" header.
  if (buf[0] === 0x4d && buf[1] === 0x5a && buf.length > 0x40) {
    const pe = buf.readUInt32LE(0x3c);
    if (pe + 4 <= buf.length && buf.toString('latin1', pe, pe + 4) === 'PE\0\0') return { kind: 'executable', format: 'PE' };
  }
  for (const [format, magic] of ARCHIVE_MAGIC) if (startsWith(buf, magic)) return { kind: 'archive', format };
  if (buf.length > 262 && buf.toString('latin1', 257, 262) === 'ustar') return { kind: 'archive', format: 'tar' };
  return null;
}

function globToRegExp(glob) {
  const re = glob
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*\/?/g, '\u0000')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/\u0000/g, '.*');
  return new RegExp(`^${re}$`);
}

/**
 * Patterns are matched against the path relative to the scan root: a plain
 * name matches any path segment, a pattern with `/` or `*` is a glob.
 */
export function ignoreMatcher(patterns) {
  const tests = patterns.map((p) => {
    const clean = p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/$/, '');
    if (!/[*?/]/.test(clean)) return (rel) => rel.split('/').includes(clean);
    const re = globToRegExp(clean);
    return (rel) => re.test(rel) || rel.startsWith(`${clean}/`);
  });
  return (rel) => tests.some((t) => t(rel));
}

function inside(root, target) {
  const rel = path.relative(root, target);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Yields every file under `root` without following symlinks. Following them
 * would let a skill point the scanner at the user's own home directory.
 */
export async function* walk(root, isIgnored, dir = root) {
  const entries = await readdir(dir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const abs = path.join(dir, entry.name);
    const rel = path.relative(root, abs).split(path.sep).join('/');
    if (isIgnored(rel)) continue;

    if (entry.isSymbolicLink()) {
      const target = path.resolve(dir, await readlink(abs));
      yield { type: 'symlink', abs, rel, target, escapes: !inside(root, target) };
    } else if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(root, isIgnored, abs);
    } else if (entry.isFile()) {
      yield { type: 'file', abs, rel };
    }
  }
}
