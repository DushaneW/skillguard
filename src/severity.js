export const SEVERITIES = ['critical', 'high', 'medium', 'low'];

/** Severities from `critical` down to and including `level`. */
export function upTo(level) {
  return SEVERITIES.slice(0, SEVERITIES.indexOf(level) + 1);
}

const WEIGHTS = { critical: 40, high: 20, medium: 8, low: 2 };

// Repeats of a rule cost a quarter of its weight, capped at twice the weight,
// so one noisy rule cannot sink an otherwise clean skill.
export function score(findings) {
  const counts = new Map();
  for (const f of findings) {
    counts.set(f.rule, { severity: f.severity, n: (counts.get(f.rule)?.n ?? 0) + 1 });
  }

  let penalty = 0;
  for (const { severity, n } of counts.values()) {
    const w = WEIGHTS[severity];
    penalty += Math.min(w + (n - 1) * (w / 4), w * 2);
  }

  const value = Math.max(0, Math.round(100 - penalty));
  const grade = value >= 90 ? 'A' : value >= 75 ? 'B' : value >= 50 ? 'C' : value >= 25 ? 'D' : 'F';
  return { score: value, grade };
}
