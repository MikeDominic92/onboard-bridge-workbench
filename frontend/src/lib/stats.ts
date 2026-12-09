// Statistics for the eval gate: Wilson score intervals and multi-class Brier Skill Score.

export function wilson(successes: number, trials: number, z = 1.959964): { low: number; high: number } {
  if (trials === 0) return { low: 0, high: 1 };
  const p = successes / trials;
  const z2 = z * z;
  const denom = 1 + z2 / trials;
  const center = (p + z2 / (2 * trials)) / denom;
  const half = (z * Math.sqrt((p * (1 - p)) / trials + z2 / (4 * trials * trials))) / denom;
  return { low: Math.max(0, center - half), high: Math.min(1, center + half) };
}

export interface ProbabilisticPrediction {
  classes: readonly string[];
  predicted: string;
  confidence: number;
  actual: string;
}

function brier(pred: ProbabilisticPrediction, dist: (c: string) => number): number {
  return pred.classes.reduce((sum, c) => {
    const o = c === pred.actual ? 1 : 0;
    return sum + (dist(c) - o) ** 2;
  }, 0);
}

/**
 * BSS = 1 - BS_model / BS_reference, where the reference forecaster predicts the
 * per-domain class frequencies observed in the suite (climatology).
 */
export function brierSkillScore(preds: ProbabilisticPrediction[]): number {
  if (preds.length === 0) return 0;
  const freq = new Map<string, Map<string, number>>();
  for (const p of preds) {
    const key = p.classes.join("|");
    const m = freq.get(key) ?? new Map<string, number>();
    m.set(p.actual, (m.get(p.actual) ?? 0) + 1);
    freq.set(key, m);
  }
  let bsModel = 0;
  let bsRef = 0;
  for (const p of preds) {
    const k = p.classes.length;
    const m = freq.get(p.classes.join("|")) as Map<string, number>;
    const n = [...m.values()].reduce((a, b) => a + b, 0);
    bsModel += brier(p, (c) => (c === p.predicted ? p.confidence : (1 - p.confidence) / (k - 1)));
    bsRef += brier(p, (c) => (m.get(c) ?? 0) / n);
  }
  return bsRef === 0 ? 0 : 1 - bsModel / bsRef;
}
