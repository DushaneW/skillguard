const MAX_SNIPPET = 120;
const WINDOW = 8192;
const OVERLAP = 1024;

const INVISIBLE = /[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069\u200B-\u200D\u2060\u180E\uFEFF]/gu;
const TAG_RUN = /[\u{E0020}-\u{E007E}]+/gu;

/**
 * Decodes a file's bytes to text, or returns null for binary data.
 * UTF-16 gets decoded rather than skipped: models read it fine, and a
 * scanner that treats it as binary is trivially bypassed.
 */
export function decode(buf) {
  if (buf[0] === 0xff && buf[1] === 0xfe) return new TextDecoder('utf-16le').decode(buf.subarray(2));
  if (buf[0] === 0xfe && buf[1] === 0xff) return new TextDecoder('utf-16be').decode(buf.subarray(2));
  if (looksUtf16le(buf)) return new TextDecoder('utf-16le').decode(buf);
  const head = buf.subarray(0, 8000);
  if (head.includes(0)) return null;
  return new TextDecoder('utf-8').decode(buf);
}

function looksUtf16le(buf) {
  const n = Math.min(buf.length & ~1, 512);
  if (n < 8) return false;
  let asciiPairs = 0;
  for (let i = 0; i < n; i += 2) if (buf[i] !== 0 && buf[i + 1] === 0) asciiPairs++;
  return asciiPairs >= (n / 2) * 0.9;
}

/**
 * Undoes cheap shell obfuscation so `c'u'rl`, `c\url`, `cu""rl`, `${IFS}` and
 * full-width letters match the same rules as the plain command.
 */
export function deobfuscate(line) {
  return line
    .normalize('NFKC')
    .replace(/\$\{IFS\}|\$IFS(\$\d)?/g, ' ')
    .split(/(\s+)/)
    .map((tok) => (/['"\\]/.test(tok) && /^[\w'"\\~./-]+$/.test(tok) ? tok.replace(/['"\\]/g, '') : tok))
    .join('');
}

/** Long lines are matched in overlapping windows to keep regex cost linear. */
export function windows(text) {
  if (text.length <= WINDOW) return [text];
  const out = [];
  for (let i = 0; i < text.length; i += WINDOW - OVERLAP) out.push(text.slice(i, i + WINDOW));
  return out;
}

/**
 * Splits text into logical lines: continuation lines are joined, and in
 * Markdown each line knows whether it is code (fenced block) or prose, with
 * the prose's inline code spans pulled out.
 */
export function logicalLines(text, { markdown = false } = {}) {
  const out = [];
  let fence = null;
  let pending = null;

  text.split(/\r?\n/).forEach((raw, i) => {
    if (markdown && !pending) {
      const marker = /^\s{0,3}(`{3,}|~{3,})/.exec(raw)?.[1];
      if (marker && !fence) {
        fence = marker;
        out.push({ text: raw, line: i + 1, code: false, inline: [] });
        return;
      }
      if (marker && fence && marker[0] === fence[0] && marker.length >= fence.length && /^\s*[`~]+\s*$/.test(raw)) {
        fence = null;
        return;
      }
    }

    const code = !markdown || fence !== null;
    // A space before the marker keeps `C:\` and trailing inline code from
    // being read as continuations.
    if (code && /\s[\\`]$/.test(raw)) {
      pending ??= { text: '', line: i + 1 };
      pending.text += `${raw.slice(0, -1)} `;
      return;
    }

    const joined = pending ? { text: pending.text + raw, line: pending.line } : { text: raw, line: i + 1 };
    pending = null;
    out.push({ ...joined, code, inline: code ? [] : [...joined.text.matchAll(/`([^`]+)`/g)].map((m) => m[1]) });
  });

  if (pending) out.push({ ...pending, code: true, inline: [] });
  return out;
}

/** Markdown content that renders as nothing: HTML comments and `[//]: # (...)` links. */
export function hiddenComments(text) {
  const out = [];
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  const lineAt = (index) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
  for (const m of text.matchAll(/<!--([\s\S]*?)-->/g)) out.push({ text: m[1], line: lineAt(m.index) });
  for (const m of text.matchAll(/^[ \t]{0,3}\[[^\]\n]*\]:[ \t]*#[ \t]*(?:"([^"\n]*)"|'([^'\n]*)'|\(([^)\n]*)\))[ \t]*$/gm)) {
    out.push({ text: m[1] ?? m[2] ?? m[3], line: lineAt(m.index) });
  }
  return out;
}

// Tag characters U+E0020..U+E007E mirror printable ASCII, so the hidden
// message can be shown to the reviewer as plain text.
export function decodeTags(text) {
  return (text.match(TAG_RUN) ?? [])
    .map((run) => String.fromCodePoint(...[...run].map((ch) => ch.codePointAt(0) - 0xe0000)))
    .join(' ');
}

export function snippet(text) {
  const visible = text
    .slice(0, MAX_SNIPPET * 4)
    .replace(INVISIBLE, (ch) => `<U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>`)
    .replace(/\s+/g, ' ')
    .trim();
  return visible.length > MAX_SNIPPET ? `${visible.slice(0, MAX_SNIPPET - 1)}…` : visible;
}
